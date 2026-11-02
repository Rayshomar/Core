//! Request tracing: a request ID per request and one span per request.
//!
//! Logged per request: the ID, the method, the matched route template (`/v1/things/{id}`), the
//! status and the latency. Never the URI, the query string, headers, bodies or the client IP:
//! paths will carry external IDs (P1, BA-27 point 5).

use std::fmt::Display;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderName, HeaderValue, Response};
use axum::middleware::{self, Next};
use tower_http::trace::TraceLayer;
use tracing::field::{self, Empty};
use tracing::{Span, info, info_span};
use uuid::Uuid;

/// The response header that carries the request ID.
const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

/// A request's ID, a UUID v7 that Core makes up itself; handlers read it as an `Extension`.
#[derive(Clone, Copy, Debug)]
pub struct RequestId(pub Uuid);

/// Wraps `router` so that every request, 404s included, gets a request ID (returned in
/// `x-request-id`) and a `request` span with the fields above plus an empty `attempt_id`
/// that handlers fill with [`record_attempt_id`].
pub fn observe<S: Clone + Send + Sync + 'static>(router: Router<S>) -> Router<S> {
    let trace = TraceLayer::new_for_http()
        .make_span_with(|req: &Request| {
            let id = req.extensions().get::<RequestId>().map(|id| id.0);
            let route = req
                .extensions()
                .get::<MatchedPath>()
                .map_or("<unmatched>", MatchedPath::as_str);
            info_span!(
                "request",
                request_id = id.map(field::display),
                method = %req.method(),
                route,
                status = Empty,
                latency_ms = Empty,
                attempt_id = Empty,
            )
        })
        .on_request(())
        .on_response(|res: &Response<Body>, latency: Duration, span: &Span| {
            span.record("status", res.status().as_u16());
            span.record("latency_ms", latency.as_millis() as u64);
            info!("request finished");
        })
        .on_failure(());
    // The later layer is the outer one: the ID exists before the span is made.
    router.layer(trace).layer(middleware::from_fn(request_id))
}

/// Ignores any incoming `x-request-id` (no client-chosen values in logs, Proposed) and sets a
/// fresh UUID v7, in the request extensions and on the response.
async fn request_id(mut req: Request, next: Next) -> axum::response::Response {
    let id = Uuid::now_v7();
    req.headers_mut().remove(&REQUEST_ID_HEADER);
    req.extensions_mut().insert(RequestId(id));
    let mut res = next.run(req).await;
    if let Ok(value) = HeaderValue::from_str(&id.to_string()) {
        res.headers_mut().insert(REQUEST_ID_HEADER, value);
    }
    res
}

/// Records the attempt a handler works on in the current request's span (`attempt_id`).
pub fn record_attempt_id(attempt_id: impl Display) {
    Span::current().record("attempt_id", field::display(attempt_id));
}
