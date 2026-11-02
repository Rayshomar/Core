//! Core-API: orchestrates Rayshomar elections (see `src/Design.md`).
//!
//! The library holds the modules of `src/Design.md` §3 as they are implemented, so integration
//! tests reach them; `main.rs` only starts [`run`].

pub mod auth;
pub mod bulletin;
pub mod config;
pub mod elections;
pub mod error;
pub mod http;
pub mod logging;
pub mod registration;
pub mod registry;
pub mod secrets;
pub mod storage;

use std::sync::Arc;

use auth::MainApiAuth;
use config::Config;
use http::AppState;
use secrets::{SecretConfig, Secrets};
use tokio::net::TcpListener;

/// Loads the configured secrets (failing on an invalid one), connects to the database, applies
/// the migrations if `RUN_MIGRATIONS` asks for it, and serves until SIGTERM or Ctrl-C, finishing
/// the requests in flight. SIGHUP reloads the Main API tokens.
pub async fn run(
    config: Config,
    main_api: MainApiAuth,
    secret_config: SecretConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let secrets = Secrets::load(secret_config.backend(), secret_config).await?;
    tracing::info!("secrets loaded");
    #[cfg(unix)]
    reload_on_sighup(main_api.clone())?;

    let db = storage::create_pool(config.database_url()).await?;
    tracing::info!("database connection established");

    if config.run_migrations {
        let applied = storage::run_migrations(&db).await?;
        tracing::info!(applied, "migrations applied");
    } else {
        tracing::info!("RUN_MIGRATIONS is not true: skipping migrations");
    }

    // The boards are signed with the operator key: without it no board was written. This also
    // initializes the boards of attempts left in `starting` before their `initialize`.
    if let Some(signer) = &secrets.operator_signer {
        let core_instance_id = config.core_instance_id.parse()?;
        let lifecycle = elections::transitions::Lifecycle::no_chain(
            db.clone(),
            signer.clone(),
            core_instance_id,
        );
        let reconciled = lifecycle.reconcile_all().await?;
        tracing::info!(reconciled, "attempts reconciled with their boards");
    }

    let listener = TcpListener::bind(config.bind_addr).await?;
    tracing::info!(addr = %listener.local_addr()?, "listening");
    let app =
        http::router(AppState::new(db.clone(), Arc::new(config), main_api).with_secrets(secrets));
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    db.close().await;
    tracing::info!("stopped");
    Ok(())
}

/// Reloads the Main API tokens on every SIGHUP; [`MainApiAuth::reload`] logs the outcome.
#[cfg(unix)]
fn reload_on_sighup(main_api: MainApiAuth) -> std::io::Result<()> {
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    tokio::spawn(async move {
        while hangup.recv().await.is_some() {
            let _ = main_api.reload();
        }
    });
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
