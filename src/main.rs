use std::net::SocketAddr;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr: SocketAddr = "127.0.0.1:3000".parse()?;
    secall_gateway::serve_gateway(addr).await?;
    Ok(())
}
