use std::convert::Infallible;
use std::net::SocketAddr;

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

pub async fn serve_gateway(addr: SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    serve(listener).await
}

async fn serve(listener: TcpListener) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            if let Err(err) = http1::Builder::new()
                .serve_connection(io, service_fn(handle))
                .await
            {
                eprintln!("connection error: {err}");
            }
        });
    }
}

async fn handle<B>(req: Request<B>) -> Result<Response<Full<Bytes>>, Infallible> {
    let status = if req.uri().path() == "/health" {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    };

    Ok(Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()))
        .expect("valid response"))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    async fn fetch(path: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener));

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();

        server.abort();
        String::from_utf8(response).unwrap()
    }

    #[tokio::test]
    async fn health_returns_200() {
        let response = fetch("/health").await;
        assert!(response.starts_with("HTTP/1.1 200"), "response: {response}");
    }

    #[tokio::test]
    async fn unknown_path_returns_404() {
        let response = fetch("/nope").await;
        assert!(response.starts_with("HTTP/1.1 404"), "response: {response}");
    }
}
