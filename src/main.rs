//! Core-API binary: loads `.env`, reads the configuration, starts logging and runs the server.

use std::process::ExitCode;

use rayshomar_core::config::Config;

#[tokio::main]
async fn main() -> ExitCode {
    dotenvy::dotenv().ok();

    // Logging is set up from the configuration, so a configuration error goes to stderr.
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    rayshomar_core::logging::init(&config);

    match rayshomar_core::run(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "Core-API stopped with an error");
            ExitCode::FAILURE
        }
    }
}
