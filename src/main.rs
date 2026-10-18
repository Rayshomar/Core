//! Core-API: orchestrates Rayshomar elections (see `src/Design.md`).
//!
//! This is the skeleton: it loads `.env`, opens the PostgreSQL pool, optionally
//! runs the migrations (`RUN_MIGRATIONS`) and serves the router from [`routes`]. The election modules of
//! `src/Design.md` §3 are added here as they are implemented.

mod db;
mod routes;

use dotenvy::dotenv;

#[tokio::main]
async fn main() {
    dotenv().ok();

    println!("Connecting to database...");
    let dbpool = db::create_pool()
        .await
        .expect("Failed to connect to database");
    println!("Database connection established");

    if db::run_migrations_requested() {
        let applied = db::run_migrations(&dbpool)
            .await
            .expect("Failed to run migrations");
        println!("Migrations applied: {applied}");
    } else {
        println!("RUN_MIGRATIONS is not true: skipping migrations");
    }

    let app = routes::create_router(dbpool);

    println!("Starting server on 0.0.0.0:4591");
    let listener = tokio::net::TcpListener::bind("0.0.0.0:4591")
        .await
        .expect("Failed to bind to address");

    axum::serve(listener, app)
        .await
        .expect("Failed to start server");
}

fn ci_negative_test()   {   let unused = 1;   }
