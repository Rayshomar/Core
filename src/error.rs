//! The API error type: one enum, one JSON body, one place that maps errors to HTTP.
//!
//! The body is `{"error": "<snake_case code>", "message": "..."}` ([`ErrorBody`], Proposed).
//! Messages are for the caller: they never carry an internal cause, a secret or a value taken from
//! the request path (P1).

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;
use utoipa::ToSchema;

/// Any error a handler returns; implements [`IntoResponse`].
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// 400: the request is malformed or a value is invalid.
    #[error("bad request: {0}")]
    BadRequest(String),
    /// 401: missing or invalid credentials.
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    /// 403: authenticated, but not allowed.
    #[error("forbidden: {0}")]
    Forbidden(String),
    /// 404: no such route or resource.
    #[error("not found: {0}")]
    NotFound(String),
    /// 405: the route exists, the method does not.
    #[error("method not allowed")]
    MethodNotAllowed,
    /// 409: the request conflicts with the current state.
    #[error("conflict: {0}")]
    Conflict(String),
    /// 409 with its own code: a transition the attempt's state or a guard refuses (e.g.
    /// `not_ready`, `authorities_missing`); the message never carries an external ID.
    #[error("refused: {message}")]
    Refused {
        /// The snake_case error code.
        code: &'static str,
        /// Why, for the caller.
        message: String,
    },
    /// 413: the request body is too large.
    #[error("payload too large")]
    PayloadTooLarge,
    /// 422: well-formed JSON with values the endpoint refuses. `code` is `validation_failed`, or
    /// the staging code of a feature that a later issue lifts (e.g. `target_pending_52`); the
    /// message lists every problem by field name and never echoes a value.
    #[error("unprocessable: {message}")]
    Unprocessable {
        /// The snake_case error code.
        code: &'static str,
        /// The problems, separated by `; `.
        message: String,
    },
    /// 503: a dependency is not available.
    #[error("service unavailable: {0}")]
    ServiceUnavailable(String),
    /// 500: an unexpected failure. The source is logged, never returned.
    #[error("internal error")]
    Internal(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// The JSON body of every error response.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorBody {
    /// Stable machine-readable code in snake_case, e.g. `not_found`.
    pub error: String,
    /// Human-readable explanation for the caller.
    pub message: String,
}

impl ApiError {
    /// Wraps an unexpected failure as [`ApiError::Internal`].
    pub fn internal(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Internal(Box::new(source))
    }

    fn parts(&self) -> (StatusCode, &'static str, String) {
        match self {
            Self::BadRequest(m) => (StatusCode::BAD_REQUEST, "bad_request", m.clone()),
            Self::Unauthorized(m) => (StatusCode::UNAUTHORIZED, "unauthorized", m.clone()),
            Self::Forbidden(m) => (StatusCode::FORBIDDEN, "forbidden", m.clone()),
            Self::NotFound(m) => (StatusCode::NOT_FOUND, "not_found", m.clone()),
            Self::MethodNotAllowed => (
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "method not allowed".into(),
            ),
            Self::Conflict(m) => (StatusCode::CONFLICT, "conflict", m.clone()),
            Self::Refused { code, message } => (StatusCode::CONFLICT, code, message.clone()),
            Self::PayloadTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "payload too large".into(),
            ),
            Self::Unprocessable { code, message } => {
                (StatusCode::UNPROCESSABLE_ENTITY, code, message.clone())
            }
            Self::ServiceUnavailable(m) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                m.clone(),
            ),
            Self::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "internal server error".into(),
            ),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Self::Internal(source) = &self {
            // Runs inside the request's span, so the line carries the request ID.
            tracing::error!(error = %source, "internal error");
        }
        let (status, code, message) = self.parts();
        let body = ErrorBody {
            error: code.into(),
            message,
        };
        (status, Json(body)).into_response()
    }
}

// The rejections' own texts can quote the offending input, so only a fixed message is returned.
impl From<JsonRejection> for ApiError {
    fn from(r: JsonRejection) -> Self {
        match r.status() {
            StatusCode::PAYLOAD_TOO_LARGE => Self::PayloadTooLarge,
            _ => Self::BadRequest("invalid JSON body".into()),
        }
    }
}

impl From<PathRejection> for ApiError {
    fn from(_: PathRejection) -> Self {
        Self::BadRequest("invalid path parameter".into())
    }
}

impl From<QueryRejection> for ApiError {
    fn from(_: QueryRejection) -> Self {
        Self::BadRequest("invalid query string".into())
    }
}

/// `Json` whose rejection is an [`ApiError`].
pub struct ApiJson<T>(pub T);

/// `Path` whose rejection is an [`ApiError`].
pub struct ApiPath<T>(pub T);

/// `Query` whose rejection is an [`ApiError`].
pub struct ApiQuery<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for ApiJson<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, ApiError> {
        Ok(Self(Json::<T>::from_request(req, state).await?.0))
    }
}

impl<S: Send + Sync, T: DeserializeOwned + Send> FromRequestParts<S> for ApiPath<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        Ok(Self(Path::<T>::from_request_parts(parts, state).await?.0))
    }
}

impl<S: Send + Sync, T: DeserializeOwned> FromRequestParts<S> for ApiQuery<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        Ok(Self(Query::<T>::from_request_parts(parts, state).await?.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    async fn render(e: ApiError) -> (StatusCode, serde_json::Value) {
        let res = e.into_response();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn every_variant_has_its_status_and_body() {
        let cases = [
            (ApiError::BadRequest("m".into()), 400, "bad_request", "m"),
            (ApiError::Unauthorized("m".into()), 401, "unauthorized", "m"),
            (ApiError::Forbidden("m".into()), 403, "forbidden", "m"),
            (ApiError::NotFound("m".into()), 404, "not_found", "m"),
            (
                ApiError::MethodNotAllowed,
                405,
                "method_not_allowed",
                "method not allowed",
            ),
            (ApiError::Conflict("m".into()), 409, "conflict", "m"),
            (
                ApiError::Refused {
                    code: "not_ready",
                    message: "m".into(),
                },
                409,
                "not_ready",
                "m",
            ),
            (
                ApiError::PayloadTooLarge,
                413,
                "payload_too_large",
                "payload too large",
            ),
            (
                ApiError::Unprocessable {
                    code: "validation_failed",
                    message: "m".into(),
                },
                422,
                "validation_failed",
                "m",
            ),
            (
                ApiError::ServiceUnavailable("m".into()),
                503,
                "service_unavailable",
                "m",
            ),
            (
                ApiError::internal(std::io::Error::other("boom")),
                500,
                "internal",
                "internal server error",
            ),
        ];
        for (error, status, code, message) in cases {
            let (s, body) = render(error).await;
            assert_eq!(s.as_u16(), status);
            assert_eq!(body, serde_json::json!({"error": code, "message": message}));
        }
    }

    #[tokio::test]
    async fn internal_hides_its_source() {
        let source = std::io::Error::other("password=hunter2 refused");
        let (_, body) = render(ApiError::internal(source)).await;
        assert!(!body.to_string().contains("hunter2"));
    }
}
