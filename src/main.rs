use axum::{Router, routing::get};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use std::{error, str::FromStr, sync::Arc};
use tracing::info;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use crate::handlers::user::user_routes;
use crate::middlewares::auth_middleware::AuthLayer;
use crate::{handlers::auth::auth_routes, repository::user_repo::UserCrud};
mod db;
mod extractors;
mod handlers;
mod middlewares;
mod models;
mod repository;
mod utils;

struct AppState {
    pub pool: SqlitePool,
    pub jwt_secret: String,
    pub user_service: Arc<dyn UserCrud + Send + Sync>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn error::Error>> {
    dotenvy::dotenv().ok();

    let jwt_secret = std::env::var("JWT_SECRET").expect("JWT_SECRET must be set");
    let database_url = std::env::var("DATABASE_URL")?;
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "jwt_train=debug,tower_http=debug".into()),
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(
            SqliteConnectOptions::from_str(database_url.as_str())?.create_if_missing(true),
        )
        .await?;

    db::init::run_migrations(&pool).await?;

    let app_state = Arc::new({
        let jwt_secret = std::env::var("JWT_SECRET").expect("JWT_SECRET must be set");
        let user_service = Arc::new(repository::user_repo::UserService::new(pool.clone()));
        AppState {
            pool,
            jwt_secret,
            user_service,
        }
    });

    let app = Router::new()
        .route("/health", get(health_check))
        .nest("/api/auth", auth_routes())
        .nest(
            "/api",
            user_routes() // Routes protégées
                .layer(AuthLayer::new(jwt_secret.clone())),
        )
        .layer(tower_http::timeout::TimeoutLayer::new(
            std::time::Duration::from_secs(10),
        ))
        .with_state(app_state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:5000").await?;
    let addr = listener.local_addr()?;

    info!("app running on port  {}!", addr);

    axum::serve(listener, app)
        .await
        .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;
    Ok(())
}

async fn health_check() -> &'static str {
    "OK"
}
