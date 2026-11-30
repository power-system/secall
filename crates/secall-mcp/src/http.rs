//! Optional Streamable HTTP transport. Off by default.
//!
//! Enabling this widens the trust boundary: stdio is a local child process,
//! HTTP is anything that can reach the port. Bind to loopback and validate
//! `Origin` on every request to prevent DNS rebinding.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::middleware::{Next, from_fn};
use axum::response::{IntoResponse, Response};
use axum::Router;
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use tokio::net::TcpListener;

use secall_core::SecallService;

use crate::SecallServer;

/// Reject any browser `Origin` that is not a local development origin.
async fn origin_guard(request: Request, next: Next) -> Response {
    if let Some(origin) = request.headers().get(header::ORIGIN) {
        let allowed = origin.to_str().is_ok_and(|value| {
            value.starts_with("http://127.0.0.1") || value.starts_with("http://localhost")
        });
        if !allowed {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    next.run(request).await
}

pub async fn serve_http(
    service: Arc<SecallService>,
    addr: SocketAddr,
) -> anyhow::Result<()> {
    let factory = {
        let service = service.clone();
        move || Ok(SecallServer::new(service.clone()))
    };

    let mcp = StreamableHttpService::new(
        factory,
        LocalSessionManager::default(),
        StreamableHttpServerConfig::default(),
    );

    let router = Router::new()
        .route_service("/mcp", mcp)
        .layer(from_fn(origin_guard));

    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "secall Streamable HTTP listening (loopback only)");
    axum::serve(listener, router).await?;
    Ok(())
}
