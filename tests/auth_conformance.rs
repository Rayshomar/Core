//! Conformance tests, pending #33: Main API Bearer authentication (`src/Design.md` §2, §4, §8:
//! "Main API tokens: rotatable"; "Secrets … never appear in logs"), with the Proposed rules of
//! `rayshomar_core::auth::main_api`.

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::{Body, Bytes};
use axum::extract::Extension;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::{Router, http};
use http_body_util::BodyExt;
use rayshomar_core::auth::{MainApiAuth, MainApiCaller};
use rayshomar_core::config::{Config, ConfigError};
use rayshomar_core::http::{AppState, observe, router};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use tracing_subscriber::fmt::MakeWriter;

/// 40 bytes each, in the allowed range.
const TOKEN_A: &str = "tok-A.0123456789abcdef0123456789abcdef#!";
const TOKEN_B: &str = "tok-B.fedcba9876543210fedcba9876543210~$";

fn lookup(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
    let vars: Vec<(String, String)> = vars
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |name| vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
}

fn inline(tokens: &str) -> Result<MainApiAuth, ConfigError> {
    MainApiAuth::from_lookup(lookup(&[("MAIN_API_TOKENS", tokens)]))
}

/// A fresh file under the test target directory.
fn temp_file(contents: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "main-api-tokens-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, contents).unwrap();
    path
}

fn from_file(path: &std::path::Path) -> Result<MainApiAuth, ConfigError> {
    MainApiAuth::from_lookup(lookup(&[("MAIN_API_TOKENS_FILE", path.to_str().unwrap())]))
}

/// A Main API sub-router whose one route returns the caller's label, behind the request tracing.
fn app(auth: &MainApiAuth) -> Router {
    observe(auth.protect(Router::new().route(
        "/v1/caller",
        get(|Extension(caller): Extension<MainApiCaller>| async move { caller.label }),
    )))
}

struct Answer {
    status: StatusCode,
    www_authenticate: Option<String>,
    body: Bytes,
}

/// `GET /v1/caller` with these `Authorization` header values.
async fn call(app: &Router, authorization: &[&[u8]]) -> Answer {
    let mut req = Request::builder().uri("/v1/caller");
    for value in authorization {
        req = req.header(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_bytes(value).unwrap(),
        );
    }
    let res = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    Answer {
        status: res.status(),
        www_authenticate: res
            .headers()
            .get(http::header::WWW_AUTHENTICATE)
            .map(|v| v.to_str().unwrap().to_owned()),
        body: res.into_body().collect().await.unwrap().to_bytes(),
    }
}

fn bearer(token: &str) -> Vec<u8> {
    format!("Bearer {token}").into_bytes()
}

/// The label of the caller `token` authenticates as, or the status of the refusal.
async fn label_of(app: &Router, token: &str) -> Result<String, StatusCode> {
    let a = call(app, &[&bearer(token)]).await;
    match a.status {
        StatusCode::OK => Ok(String::from_utf8(a.body.to_vec()).unwrap()),
        s => Err(s),
    }
}

fn assert_refused(err: &ConfigError, case: &str) {
    assert!(
        err.problems()
            .iter()
            .any(|p| p.starts_with("MAIN_API_TOKENS")),
        "{case}: {err}"
    );
}

/// Several tokens are accepted at once and each request carries its own token's label to the
/// handler as `MainApiCaller` (§8 "Rotatable"; Proposed label rule). The scheme `Bearer` is
/// matched case-insensitively (Proposed).
#[tokio::test]
#[ignore = "pending #33"]
async fn each_configured_token_passes_with_its_label() {
    let auth = inline(&format!("interface:{TOKEN_A},interface-next:{TOKEN_B}")).unwrap();
    let app = app(&auth);
    assert_eq!(label_of(&app, TOKEN_A).await.unwrap(), "interface");
    assert_eq!(label_of(&app, TOKEN_B).await.unwrap(), "interface-next");
    for scheme in ["bearer", "BEARER", "bEaReR"] {
        let a = call(&app, &[format!("{scheme} {TOKEN_A}").as_bytes()]).await;
        assert_eq!(a.status, StatusCode::OK, "{scheme}");
        assert_eq!(a.body, "interface", "{scheme}");
    }
}

/// Every refused request is a 401 with one identical body and `WWW-Authenticate: Bearer`, so the
/// answer does not say why (Proposed middleware rule; §4 "the Main API uses a Bearer token").
#[tokio::test]
#[ignore = "pending #33"]
async fn every_failure_is_the_same_401() {
    let auth = inline(&format!("interface:{TOKEN_A},next:{TOKEN_B}")).unwrap();
    let app = app(&auth);
    let a = bearer(TOKEN_A);
    let b = bearer(TOKEN_B);
    let prefix = bearer(&TOKEN_A[..TOKEN_A.len() - 1]);
    let longer = bearer(&format!("{TOKEN_A}x"));
    let wrong = bearer(&TOKEN_A.replace('A', "C"));
    let basic = format!("Basic {TOKEN_A}").into_bytes();
    let no_space = format!("Bearer{TOKEN_A}").into_bytes();
    let cases: [(&str, Vec<&[u8]>); 10] = [
        ("no header", vec![]),
        ("other scheme", vec![&basic]),
        ("scheme only", vec![b"Bearer".as_slice()]),
        ("empty token", vec![b"Bearer ".as_slice()]),
        ("no space", vec![&no_space]),
        ("wrong token", vec![&wrong]),
        ("prefix of a token", vec![&prefix]),
        ("token plus one byte", vec![&longer]),
        ("two headers, same token", vec![&a, &a]),
        ("two headers, two tokens", vec![&a, &b]),
    ];
    let mut bodies = Vec::new();
    for (case, headers) in cases {
        let answer = call(&app, &headers).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{case}");
        assert_eq!(answer.www_authenticate.as_deref(), Some("Bearer"), "{case}");
        let json: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
        assert_eq!(json["error"], "unauthorized", "{case}");
        bodies.push((case, answer.body));
    }
    for (case, body) in &bodies {
        assert_eq!(body, &bodies[0].1, "{case} differs from {}", bodies[0].0);
    }
}

/// `/v1/health`, `/v1/ready` and `/docs` need no token: operations endpoints are restricted at
/// the deployment level (§4), and the Bearer layer sits on the Main API sub-router only
/// (Proposed).
#[tokio::test]
#[ignore = "pending #33"]
async fn operations_routes_and_docs_need_no_token() {
    let config = Config::from_lookup(lookup(&[
        ("DATABASE_URL", "postgresql://u:p@127.0.0.1:1/db"),
        (
            "CORE_INSTANCE_ID",
            "0x0000000000000000000000000000000000000000000000000000000000000001",
        ),
        ("BACKUP_RETENTION_DAYS", "7"),
    ]))
    .unwrap();
    // Nothing listens on port 1: /v1/ready answers 503, but not 401.
    let db = PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_secs(1))
        .connect_lazy("postgresql://u:p@127.0.0.1:1/db")
        .unwrap();
    let auth = inline(&format!("interface:{TOKEN_A}")).unwrap();
    let app = router(AppState::new(db, Arc::new(config), auth));
    for uri in [
        "/v1/health",
        "/v1/ready",
        "/docs/",
        "/api-docs/openapi.json",
    ] {
        let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_ne!(res.status(), StatusCode::UNAUTHORIZED, "{uri}");
        assert!(res.headers().get(http::header::WWW_AUTHENTICATE).is_none());
    }
}

/// Rotation: tokens A and B pass; once A is removed from the file, `reload()` refuses A and keeps
/// B (§8 "Rotatable"; Proposed reload rule). The file format skips comments and blank lines.
#[tokio::test]
#[ignore = "pending #33"]
async fn reload_rotates_the_file_source() {
    let path = temp_file(&format!(
        "# Main API tokens\n\ninterface:{TOKEN_A}\n# the next one\ninterface-next:{TOKEN_B}\n"
    ));
    let auth = from_file(&path).unwrap();
    let app = app(&auth);
    assert_eq!(label_of(&app, TOKEN_A).await.unwrap(), "interface");
    assert_eq!(label_of(&app, TOKEN_B).await.unwrap(), "interface-next");

    std::fs::write(&path, format!("interface-next:{TOKEN_B}\n")).unwrap();
    auth.reload().unwrap();
    assert_eq!(label_of(&app, TOKEN_A).await, Err(StatusCode::UNAUTHORIZED));
    assert_eq!(label_of(&app, TOKEN_B).await.unwrap(), "interface-next");
}

/// A reload that fails (invalid content, an empty set, a missing file) returns an error and keeps
/// the current set (Proposed reload rule).
#[tokio::test]
#[ignore = "pending #33"]
async fn a_failed_reload_keeps_the_current_set() {
    let path = temp_file(&format!("a:{TOKEN_A}\nb:{TOKEN_B}\n"));
    let auth = from_file(&path).unwrap();
    let app = app(&auth);
    for bad in [
        format!("a:{TOKEN_A}\na:{TOKEN_B}\n"),
        "# nothing left\n".to_owned(),
        format!("a:{TOKEN_A}\nb:short\n"),
    ] {
        std::fs::write(&path, &bad).unwrap();
        assert_refused(&auth.reload().unwrap_err(), &bad);
        assert_eq!(label_of(&app, TOKEN_A).await.unwrap(), "a", "{bad}");
        assert_eq!(label_of(&app, TOKEN_B).await.unwrap(), "b", "{bad}");
    }
    std::fs::remove_file(&path).unwrap();
    assert!(auth.reload().is_err());
    assert_eq!(label_of(&app, TOKEN_A).await.unwrap(), "a");
}

/// Exactly one of `MAIN_API_TOKENS` and `MAIN_API_TOKENS_FILE` is set; a missing file is an error
/// (Proposed token-source rule).
#[test]
#[ignore = "pending #33"]
fn exactly_one_token_source() {
    let entry = format!("interface:{TOKEN_A}");
    let path = temp_file(&format!("{entry}\n"));
    let file = path.to_str().unwrap();
    assert_refused(
        &MainApiAuth::from_lookup(lookup(&[])).unwrap_err(),
        "neither",
    );
    assert_refused(
        &MainApiAuth::from_lookup(lookup(&[
            ("MAIN_API_TOKENS", &entry),
            ("MAIN_API_TOKENS_FILE", file),
        ]))
        .unwrap_err(),
        "both",
    );
    assert_refused(
        &from_file(&path.with_extension("missing")).unwrap_err(),
        "missing file",
    );
    inline(&entry).unwrap();
    from_file(&path).unwrap();
}

/// A token is 32 to 256 bytes (Proposed token rule).
#[test]
#[ignore = "pending #33"]
fn token_length_is_32_to_256_bytes() {
    for len in [32, 256] {
        inline(&format!("a:{}", "t".repeat(len))).unwrap();
    }
    for len in [1, 31, 257] {
        assert_refused(
            &inline(&format!("a:{}", "t".repeat(len))).unwrap_err(),
            &len.to_string(),
        );
    }
}

/// A token's bytes are 0x21–0x7E except `,` and `:` (Proposed token rule), in either source.
#[test]
#[ignore = "pending #33"]
fn token_bytes_are_visible_ascii_without_comma_or_colon() {
    let base = "t".repeat(40);
    inline(&format!("a:{base}!~\"#")).unwrap();
    for bad in [' ', '\t', ':', '\u{7f}', 'é', '\u{0}'] {
        let token = format!("{base}{bad}");
        assert_refused(&inline(&format!("a:{token}")).unwrap_err(), &token);
        let path = temp_file(&format!("a:{token}\n"));
        assert_refused(&from_file(&path).unwrap_err(), &token);
    }
    // In the inline source a comma separates entries; in a file it is a forbidden byte.
    let path = temp_file(&format!("a:{base},x\n"));
    assert_refused(&from_file(&path).unwrap_err(), "comma");
}

/// A label is `[a-z0-9_-]{1,32}` and unique (Proposed label rule).
#[test]
#[ignore = "pending #33"]
fn labels_are_short_lowercase_and_unique() {
    let long = "l".repeat(32);
    for label in ["a", "z9_-x", long.as_str()] {
        inline(&format!("{label}:{TOKEN_A}")).unwrap();
    }
    let too_long = "l".repeat(33);
    for label in ["", "Interface", "a.b", "a b", "ä", too_long.as_str()] {
        assert_refused(&inline(&format!("{label}:{TOKEN_A}")).unwrap_err(), label);
    }
    assert_refused(&inline(TOKEN_A).unwrap_err(), "no label");
    assert_refused(
        &inline(&format!("a:{TOKEN_A},a:{TOKEN_B}")).unwrap_err(),
        "duplicate label",
    );
}

/// Tokens are unique, and an empty set refuses start-up (Proposed token rules).
#[test]
#[ignore = "pending #33"]
fn duplicate_tokens_and_an_empty_set_are_refused() {
    assert_refused(
        &inline(&format!("a:{TOKEN_A},b:{TOKEN_A}")).unwrap_err(),
        "duplicate token",
    );
    assert_refused(&inline("").unwrap_err(), "empty variable");
    let path = temp_file("# no tokens yet\n\n");
    assert_refused(&from_file(&path).unwrap_err(), "empty file");
}

/// No error text or `Debug` output contains a token (§8 "Secrets … never appear in logs";
/// Proposed rule).
#[test]
#[ignore = "pending #33"]
fn errors_and_debug_never_contain_a_token() {
    const SENTINEL: &str = "SENTINEL";
    let ok = format!("{SENTINEL}-0123456789abcdef0123456789abcdef");
    let failures = [
        format!("a:{SENTINEL}-short"),
        format!("a:{SENTINEL}-{} ", "x".repeat(40)),
        format!("a:{SENTINEL}-{}", "x".repeat(300)),
        format!("a:{ok},b:{ok}"),
        format!("a:{ok},a:{ok}x"),
        format!("Bad:{ok}"),
        ok.clone(),
    ];
    for entries in &failures {
        let err = inline(entries).unwrap_err();
        let text = format!("{err} {err:?}");
        assert!(!text.contains(SENTINEL), "{entries}: {text}");
        let err = from_file(&temp_file(&format!("{}\n", entries.replace(',', "\n")))).unwrap_err();
        let text = format!("{err} {err:?}");
        assert!(!text.contains(SENTINEL), "{entries}: {text}");
    }
    let auth = inline(&format!("interface:{ok}")).unwrap();
    let debug = format!("{auth:?}");
    assert!(!debug.contains(SENTINEL), "{debug}");
}

/// Collects what a `tracing` subscriber writes.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Captured {
        self.clone()
    }
}

/// One global subscriber at TRACE for the whole test binary (as in `tests/http.rs`).
fn init_logs() -> &'static Captured {
    static LOGS: OnceLock<Captured> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(logs.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        logs
    })
}

/// No log line, at any level, of an accepted or a refused request, of loading or of reloading,
/// contains a token (§8 "Secrets … never appear in logs"; Proposed rule).
#[tokio::test]
#[ignore = "pending #33"]
async fn logs_never_contain_a_token() {
    let logs = init_logs();
    let good = "LOGSENTINEL-good-0123456789abcdef0123456789";
    let bad = "LOGSENTINEL-bad-0123456789abcdef01234567890";
    let path = temp_file(&format!("interface:{good}\n"));
    let auth = from_file(&path).unwrap();
    let app = app(&auth);
    assert_eq!(label_of(&app, good).await.unwrap(), "interface");
    assert_eq!(label_of(&app, bad).await, Err(StatusCode::UNAUTHORIZED));
    std::fs::write(&path, format!("interface:{good}\nnext:{good}\n")).unwrap();
    assert!(auth.reload().is_err());

    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("request finished"), "no request was logged");
    assert!(!text.contains("LOGSENTINEL"), "a token was logged: {text}");
}
