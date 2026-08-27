mod auth;
mod routes;
mod state;

use std::net::SocketAddr;
use std::path::PathBuf;

use axum::extract::DefaultBodyLimit;
use axum::Router;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

use state::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("pqc_dump_server=info".parse()?))
        .init();

    let token = std::env::var("PQC_DUMP_TOKEN")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "PQC_DUMP_TOKEN must be set (copy from .env.example into your shell or environment)"
            )
        })?;

    let data_dir = std::env::var("PQC_DUMP_DATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| dirs_fallback());

    let demo = std::env::var("PQC_DUMP_DEMO")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let state = AppState::new(data_dir, token, demo)?;

    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin, _| {
            auth::origin_allowed(origin.to_str().unwrap_or(""))
        }))
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
            axum::http::Method::OPTIONS,
        ])
        .allow_headers([
            axum::http::header::AUTHORIZATION,
            axum::http::header::CONTENT_TYPE,
            axum::http::header::ACCEPT,
        ]);

    // REST gets CORS; WebSocket is merged without CORS (browser Upgrade + CorsLayer breaks WS).
    let app = Router::new()
        .merge(routes::ws_router())
        .merge(routes::router().layer(cors))
        .layer(TraceLayer::new_for_http())
        .layer(DefaultBodyLimit::max(512 * 1024 * 1024))
        .with_state(state);

    let host = std::env::var("PQC_DUMP_BIND").unwrap_or_else(|_| "0.0.0.0".into());
    let port: u16 = std::env::var("PQC_DUMP_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8787);
    let addr: SocketAddr = format!("{host}:{port}")
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], port)));
    tracing::info!("PQC Dump API listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

fn dirs_fallback() -> PathBuf {
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        return PathBuf::from(home).join(".pqc-dump");
    }
    PathBuf::from("./.pqc-dump")
}
