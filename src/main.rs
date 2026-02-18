mod crypto;
mod db;
mod handlers;
mod models;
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

    let app = routes::create_router(dbpool);

    println!("Starting server on 0.0.0.0:4591");
    let listener = tokio::net::TcpListener::bind("0.0.0.0:4591")
        .await
        .expect("Failed to bind to address");

    axum::serve(listener, app)
        .await
        .expect("Failed to start server");
}
