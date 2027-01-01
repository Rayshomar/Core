//! Core-API: orchestrates Rayshomar elections (see `src/Design.md`).
//!
//! The library holds the modules of `src/Design.md` §3 as they are implemented, so integration
//! tests reach them; `main.rs` only starts [`run`].

pub mod auth;
pub mod bulletin;
pub mod clock;
pub mod config;
#[cfg(not(target_arch = "wasm32"))]
pub mod dkg;
pub mod elections;
pub mod error;
pub mod http;
pub mod logging;
pub mod registration;
pub mod registry;
pub mod secrets;
pub mod storage;
pub mod wasm;
pub mod workers;

use std::sync::Arc;
use std::time::Duration;

use auth::MainApiAuth;
use config::Config;
use http::AppState;
use secrets::{SecretConfig, Secrets};
use tokio::net::TcpListener;
use tokio::sync::watch;
use workers::scheduler::{NoTally, Scheduler, TallyHook, system_clock};

/// Loads the configured secrets (failing on an invalid one), connects to the database, applies
/// the migrations if `RUN_MIGRATIONS` asks for it, and starts the background workers with the
/// configured operator and DKG backend. Serves until SIGTERM or Ctrl-C, finishing the requests
/// and worker ticks in flight. SIGHUP reloads the Main API tokens.
pub async fn run(
    config: Config,
    main_api: MainApiAuth,
    secret_config: SecretConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let secrets = Secrets::load(secret_config.backend(), secret_config).await?;
    if config.dkg_ipfs_rpc.is_some() && (secrets.operator_signer.is_none() || secrets.kek.is_none())
    {
        return Err(
            std::io::Error::other("DKG_BACKEND requires OPERATOR_KEY_REF and KEK_REF").into(),
        );
    }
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

    let wasm = if let Some((dir, trust)) = &config.wasm {
        let registry = wasm::Registry::load(dir, trust)?;
        registry.register(&db).await?;
        Some(Arc::new(registry))
    } else {
        None
    };

    // The boards are signed with the operator key: without it no board was written and the
    // scheduler cannot run a transition. This also initializes the boards of attempts left in
    // `starting` before their `initialize`.
    let (stop_workers, stopped) = watch::channel(false);
    let mut workers = Vec::new();
    let mut http_lifecycle = None;
    if let Some(signer) = &secrets.operator_signer {
        let core_instance_id = config.core_instance_id.parse()?;
        let clock = system_clock();
        use elections::transitions::{DkgHook, Lifecycle, NoDkg};

        let dkg: Arc<dyn DkgHook> = Arc::new(NoDkg);
        #[cfg(feature = "insecure-dev")]
        let coordinator = if let (Some(endpoint), Some(kek)) = (&config.dkg_ipfs_rpc, &secrets.kek)
        {
            tracing::warn!("explicitly enabled insecure-dev DKG for no-chain attempts");
            Some(Arc::new(dkg::Coordinator::new(
                db.clone(),
                signer.clone(),
                clock.clone(),
                dkg::Custody::new(db.clone(), kek.clone()),
                Arc::new(::dkg::insecure_dev::InsecureDev),
                Arc::new(dkg::Ipfs::new(endpoint.clone())),
            )))
        } else {
            None
        };
        #[cfg(feature = "insecure-dev")]
        let dkg = coordinator.as_ref().map_or(dkg, |coordinator| {
            Arc::clone(coordinator) as Arc<dyn DkgHook>
        });
        let lifecycle = Lifecycle::no_chain_with_dkg(
            db.clone(),
            signer.clone(),
            core_instance_id,
            clock.clone(),
            dkg,
        )
        .with_wasm(wasm.clone());
        http_lifecycle = Some(lifecycle.clone());
        let reconciled = lifecycle.reconcile_at_startup().await?;
        tracing::info!(reconciled, "attempts reconciled with their boards");
        let every = Duration::from_secs(config.scheduler_tick_secs);
        let tally: Arc<dyn TallyHook> = Arc::new(NoTally);
        #[cfg(feature = "insecure-dev")]
        let tally = if let Some(coordinator) = coordinator {
            let verifier = workers::verifier::Verifier::new(
                db.clone(),
                lifecycle.clone(),
                coordinator.clone(),
            );
            let recovery = workers::verifier::RECOVERY_INTERVAL;
            workers.push(tokio::spawn(verifier.run(recovery, stopped.clone())));
            tracing::info!(
                recovery_secs = recovery.as_secs(),
                "ballot verifier started"
            );
            Arc::new(workers::finishing::Finishing::new(
                db.clone(),
                lifecycle.clone(),
                coordinator,
            )) as Arc<dyn TallyHook>
        } else {
            tally
        };
        let worker = Scheduler::new(db.clone(), lifecycle, clock, tally);
        workers.push(tokio::spawn(worker.run(every, stopped)));
        tracing::info!(tick_secs = config.scheduler_tick_secs, "scheduler started");
    } else {
        tracing::warn!("no operator key: the scheduler does not run");
    }

    let listener = TcpListener::bind(config.bind_addr).await?;
    tracing::info!(addr = %listener.local_addr()?, "listening");
    let mut state = AppState::new(db.clone(), Arc::new(config), main_api).with_secrets(secrets);
    if let Some(registry) = wasm {
        state = state.with_wasm(registry);
    }
    if let Some(lifecycle) = http_lifecycle {
        state = state.with_lifecycle(lifecycle);
    }
    let app = http::router(state);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    // Ticks in progress finish before the pool closes.
    let _ = stop_workers.send(true);
    for worker in workers {
        let _ = worker.await;
    }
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
