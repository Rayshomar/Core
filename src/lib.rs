//! Core-API: orchestrates Rayshomar elections (see `src/Design.md`).
//!
//! The library holds the modules of `src/Design.md` §3 as they are implemented, so integration
//! tests reach them; `main.rs` only starts [`run`].

pub mod auth;
pub mod config;
pub mod error;
pub mod http;
pub mod logging;
pub mod secrets;
pub mod storage;

use std::sync::Arc;

use config::Config;
use http::AppState;
use tokio::net::TcpListener;

/// Connects to the database, applies the migrations if `RUN_MIGRATIONS` asks for it, and serves
/// until SIGTERM or Ctrl-C, finishing the requests in flight.
pub async fn run(config: Config) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let db = storage::create_pool(config.database_url()).await?;
    tracing::info!("database connection established");

    if config.run_migrations {
        let applied = storage::run_migrations(&db).await?;
        tracing::info!(applied, "migrations applied");
    } else {
        tracing::info!("RUN_MIGRATIONS is not true: skipping migrations");
    }

    let listener = TcpListener::bind(config.bind_addr).await?;
    tracing::info!(addr = %listener.local_addr()?, "listening");
    let app = http::router(AppState {
        db: db.clone(),
        config: Arc::new(config),
    });
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    db.close().await;
    tracing::info!("stopped");
    Ok(())
}

/// Resolves on SIGTERM or Ctrl-C.
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install the Ctrl-C handler");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install the SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
