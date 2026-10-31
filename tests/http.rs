//! HTTP-level tests of the foundations: operations routes, JSON errors and request logs.

use std::io;
use std::sync::{Arc, Mutex, OnceLock};

use axum::Router;
use axum::body::Body;
use axum::extract::DefaultBodyLimit;
use axum::http::{Request, Response, StatusCode};
use axum::routing::{get, post};
use http_body_util::BodyExt;
use rayshomar_core::auth::MainApiAuth;
use rayshomar_core::config::Config;
use rayshomar_core::error::{ApiError, ApiJson, ApiPath, ApiQuery};
use rayshomar_core::http::{AppState, observe, record_attempt_id, router};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

const INSTANCE_ID: &str = "0x0000000000000000000000000000000000000000000000000000000000000001";

fn state(db: PgPool) -> AppState {
    let config = Config::from_lookup(|name| match name {
        "DATABASE_URL" => Some("postgresql://u:p@127.0.0.1:1/db".to_owned()),
        "CORE_INSTANCE_ID" => Some(INSTANCE_ID.to_owned()),
        "BACKUP_RETENTION_DAYS" => Some("7".to_owned()),
        _ => None,
    })
    .unwrap();
    let main_api = MainApiAuth::from_lookup(|name| {
        (name == "MAIN_API_TOKENS").then(|| format!("test:{}", "t".repeat(32)))
    })
    .unwrap();
    AppState::new(db, Arc::new(config), main_api)
}

/// A pool that never connects: nothing listens on port 1.
fn unreachable_pool() -> PgPool {
    PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_secs(1))
        .connect_lazy("postgresql://u:p@127.0.0.1:1/db")
        .unwrap()
}

async fn send(app: &Router, method: &str, uri: &str) -> Response<Body> {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    app.clone().oneshot(req).await.unwrap()
}

async fn json_body(res: Response<Body>) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn health_is_200_and_the_old_path_is_gone() {
    let app = router(state(unreachable_pool()));
    let res = send(&app, "GET", "/v1/health").await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await, json!({"status": "ok"}));

    let res = send(&app, "GET", "/health").await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = false)]
async fn ready_is_200_with_a_database(pool: PgPool) {
    let res = send(&router(state(pool)), "GET", "/v1/ready").await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        json_body(res).await,
        json!({"status": "ready", "checks": {"database": "ok"}})
    );
}

#[tokio::test]
async fn ready_is_503_without_a_database() {
    let res = send(&router(state(unreachable_pool())), "GET", "/v1/ready").await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        json_body(res).await,
        json!({"error": "service_unavailable", "message": "not ready: database"})
    );
}

#[tokio::test]
async fn unknown_route_and_wrong_method_are_json() {
    let app = router(state(unreachable_pool()));
    let res = send(&app, "GET", "/v1/nope").await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert_eq!(json_body(res).await["error"], "not_found");

    let res = send(&app, "POST", "/v1/health").await;
    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(json_body(res).await["error"], "method_not_allowed");
}

#[tokio::test]
async fn swagger_ui_and_openapi_document_are_served() {
    let app = router(state(unreachable_pool()));
    let res = send(&app, "GET", "/api-docs/openapi.json").await;
    assert_eq!(res.status(), StatusCode::OK);
    let doc = json_body(res).await;
    assert!(doc["paths"]["/v1/health"].is_object());
    assert!(doc["paths"]["/v1/ready"].is_object());
    assert!(doc["components"]["schemas"]["ErrorBody"].is_object());
    let board = &doc["paths"]["/v1/attempts/{attempt_id}/board"]["get"];
    assert_eq!(board["security"][0]["bearer"], json!([]));
    assert!(send(&app, "GET", "/docs/").await.status().is_success());
}

/// Routes that exercise the extractors, behind the same tracing as the real router.
fn extractor_app() -> Router {
    #[derive(serde::Deserialize)]
    struct Page {
        #[allow(dead_code)]
        n: u32,
    }
    observe(
        Router::new()
            .route(
                "/v1/things/{id}",
                get(
                    |ApiPath(id): ApiPath<u32>, ApiQuery(_): ApiQuery<Page>| async move {
                        record_attempt_id(format!("attempt-{id}"));
                        "ok"
                    },
                ),
            )
            .route(
                "/v1/body",
                post(|ApiJson(v): ApiJson<Page>| async move { v.n.to_string() })
                    .layer(DefaultBodyLimit::max(16)),
            )
            .route(
                "/v1/boom",
                get(|| async {
                    Err::<(), _>(ApiError::internal(io::Error::other("db password=hunter2")))
                }),
            ),
    )
}

#[tokio::test]
async fn extractor_rejections_are_api_errors_that_do_not_echo_the_input() {
    let app = extractor_app();

    let res = send(&app, "GET", "/v1/things/secret-id?n=1").await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body = json_body(res).await;
    assert_eq!(body["error"], "bad_request");
    assert!(!body.to_string().contains("secret-id"));

    let res = send(&app, "GET", "/v1/things/1?n=leaked").await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(!json_body(res).await.to_string().contains("leaked"));

    let post = |body: &'static str| {
        Request::builder()
            .method("POST")
            .uri("/v1/body")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let res = app.clone().oneshot(post("{\"n\":1}")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app.clone().oneshot(post("{\"n\":\"x\"}")).await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(res).await["error"], "bad_request");
    let res = app
        .clone()
        .oneshot(post("{\"n\":1,\"pad\":\"xxxxxxxx\"}"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(json_body(res).await["error"], "payload_too_large");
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

impl Captured {
    /// The log lines written inside the request with this ID.
    fn lines_of(&self, request_id: &str) -> Vec<Value> {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .filter(|l| l["span"]["request_id"] == request_id)
            .collect()
    }
}

/// One global subscriber for the whole test binary: scoped subscribers race over the callsite
/// cache when tests run in parallel and leave a span disabled. Tests pick their lines by request ID.
fn init_logs() -> &'static Captured {
    static LOGS: OnceLock<Captured> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(logs.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        logs
    })
}

fn request_id(res: &Response<Body>) -> String {
    res.headers()["x-request-id"].to_str().unwrap().to_owned()
}

#[tokio::test]
async fn request_log_has_the_route_template_and_the_id_but_not_the_values() {
    let logs = init_logs();

    let req = Request::builder()
        .uri("/v1/things/4242?n=7&token=query-secret")
        .header("x-request-id", "client-chosen")
        .header("authorization", "Bearer header-secret")
        .body(Body::empty())
        .unwrap();
    let res = extractor_app().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let id = request_id(&res);
    assert_ne!(id, "client-chosen");
    assert_eq!(Uuid::parse_str(&id).unwrap().get_version_num(), 7);

    let lines = logs.lines_of(&id);
    let text = lines
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    let line = lines
        .iter()
        .find(|l| l["fields"]["message"] == "request finished")
        .expect("no `request finished` line");
    let span = &line["span"];
    assert_eq!(span["route"], "/v1/things/{id}");
    assert_eq!(span["method"], "GET");
    assert_eq!(span["status"], 200);
    assert!(span["latency_ms"].is_u64());
    assert_eq!(span["attempt_id"], "attempt-4242");
    for hidden in [
        "4242?",
        "query-secret",
        "header-secret",
        "client-chosen",
        "n=7",
    ] {
        assert!(
            !text.contains(hidden),
            "the log contains `{hidden}`: {text}"
        );
    }
    // The path parameter appears only in the attempt ID the handler chose to record.
    assert_eq!(
        text.matches("4242").count(),
        text.matches("attempt-4242").count()
    );
}

#[tokio::test]
async fn internal_errors_are_logged_with_the_request_id_and_not_returned() {
    let logs = init_logs();

    let res = send(&extractor_app(), "GET", "/v1/boom").await;
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let id = request_id(&res);
    let body = json_body(res).await;
    assert_eq!(
        body,
        json!({"error": "internal", "message": "internal server error"})
    );

    let lines = logs.lines_of(&id);
    let line = lines
        .iter()
        .find(|l| l["level"] == "ERROR")
        .expect("no error line with the request ID");
    assert!(
        line["fields"]["error"]
            .as_str()
            .unwrap()
            .contains("hunter2")
    );
}
