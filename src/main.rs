//! Core-API binary: loads `.env`, reads the configuration, starts logging and runs the server.

use std::process::ExitCode;

use rayshomar_core::auth::MainApiAuth;
use rayshomar_core::config::Config;
use rayshomar_core::secrets::SecretConfig;

#[tokio::main]
async fn main() -> ExitCode {
    dotenvy::dotenv().ok();

    // Logging is set up from the configuration, so a configuration error goes to stderr.
    let env = |name: &str| std::env::var(name).ok();
    let (config, main_api, secrets) = match (
        Config::from_env(),
        MainApiAuth::from_lookup(env),
        SecretConfig::from_lookup(env),
    ) {
        (Ok(config), Ok(main_api), Ok(secrets)) => (config, main_api, secrets),
        (config, main_api, secrets) => {
            for e in [config.err(), main_api.err(), secrets.err()]
                .into_iter()
                .flatten()
            {
                eprintln!("{e}");
            }
            return ExitCode::FAILURE;
        }
    };
    rayshomar_core::logging::init(&config);

    match rayshomar_core::run(config, main_api, secrets).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "Core-API stopped with an error");
            ExitCode::FAILURE
        }
    }
}
