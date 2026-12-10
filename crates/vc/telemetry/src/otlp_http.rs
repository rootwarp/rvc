//! HTTP client of the OTLP span exporter, with a limit on the response body.
//!
//! The default client of `opentelemetry-otlp` reads the whole response body.
//! [`CappedBlockingClient`] reads at most [`MAX_OTLP_RESPONSE_BODY_BYTES`].

use std::io::Read;
use std::time::Duration;

use opentelemetry_http::{Bytes, HttpClient, HttpError, Request, Response};

/// The largest OTLP response body that is read. The exporter reads the body
/// only for the error text of a failed export.
pub(crate) const MAX_OTLP_RESPONSE_BODY_BYTES: usize = 64 * 1024;

/// Why a capped body read did not return a body.
#[derive(Debug, thiserror::Error)]
pub(crate) enum BodyReadError {
    #[error("response body is larger than the limit of {limit} bytes")]
    TooLarge { limit: usize },
    #[error(transparent)]
    Read(#[from] reqwest::Error),
    #[error("response body read failed: {0}")]
    Io(#[from] std::io::Error),
}

/// True when the `Content-Length` of a response is over `limit`.
pub(crate) fn advertises_more_than(content_length: Option<u64>, limit: usize) -> bool {
    content_length.is_some_and(|len| len > limit as u64)
}

/// The OTLP exporter client: a blocking `reqwest` client, as the default of
/// `opentelemetry-otlp`, that reads at most [`MAX_OTLP_RESPONSE_BODY_BYTES`].
#[derive(Debug)]
pub(crate) struct CappedBlockingClient(reqwest::blocking::Client);

impl CappedBlockingClient {
    /// Builds the client with the request `timeout`.
    ///
    /// The blocking client starts its own runtime. That runtime must not
    /// start or stop in the context of a Tokio runtime, thus a new thread
    /// builds the client, as `opentelemetry-otlp` does.
    pub(crate) fn new(timeout: Duration) -> anyhow::Result<Self> {
        let client = std::thread::spawn(move || {
            reqwest::blocking::Client::builder().timeout(timeout).build()
        })
        .join()
        .map_err(|_| anyhow::anyhow!("the OTLP HTTP client build panicked"))??;
        Ok(Self(client))
    }
}

#[async_trait::async_trait]
impl HttpClient for CappedBlockingClient {
    async fn send_bytes(&self, request: Request<Bytes>) -> Result<Response<Bytes>, HttpError> {
        let mut response = self.0.execute(request.try_into()?)?.error_for_status()?;
        let headers = std::mem::take(response.headers_mut());
        let status = response.status();
        let body = read_blocking_body_capped(&mut response, MAX_OTLP_RESPONSE_BODY_BYTES)?;
        let mut http_response = Response::builder().status(status).body(body)?;
        *http_response.headers_mut() = headers;
        Ok(http_response)
    }
}

/// Reads the body of `response`, but stops at more than `limit` bytes.
fn read_blocking_body_capped(
    response: &mut reqwest::blocking::Response,
    limit: usize,
) -> Result<Bytes, BodyReadError> {
    if advertises_more_than(response.content_length(), limit) {
        return Err(BodyReadError::TooLarge { limit });
    }
    let mut body = Vec::new();
    response.take(limit as u64 + 1).read_to_end(&mut body)?;
    if body.len() > limit {
        return Err(BodyReadError::TooLarge { limit });
    }
    Ok(body.into())
}

/// The OTLP trace request timeout, from the environment as
/// `opentelemetry-otlp` reads it for its default client.
pub(crate) fn otlp_traces_timeout() -> Duration {
    resolve_timeout(
        std::env::var("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT").ok(),
        std::env::var("OTEL_EXPORTER_OTLP_TIMEOUT").ok(),
    )
}

/// The first of `traces_ms` and `general_ms` that is a number of
/// milliseconds, else the default of `opentelemetry-otlp`.
fn resolve_timeout(traces_ms: Option<String>, general_ms: Option<String>) -> Duration {
    [traces_ms, general_ms]
        .into_iter()
        .find_map(|ms| ms?.parse().ok())
        .map_or(opentelemetry_otlp::OTEL_EXPORTER_OTLP_TIMEOUT_DEFAULT, Duration::from_millis)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A raw HTTP/1.1 server for one request. It reads the request head,
    /// sends `response` and then waits until the client closes the
    /// connection. The request of the tests has no body.
    pub(crate) fn raw_http_server(response: Vec<u8>) -> std::net::SocketAddr {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else { return };
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => request.extend_from_slice(&buf[..n]),
                }
            }
            if stream.write_all(&response).is_err() {
                return;
            }
            while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
        });
        addr
    }

    /// A chunked response with one chunk of `len` bytes and no last chunk.
    pub(crate) fn unended_chunked_response(len: usize) -> Vec<u8> {
        let mut response =
            format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{len:x}\r\n")
                .into_bytes();
        response.extend(std::iter::repeat_n(b'x', len));
        response.extend_from_slice(b"\r\n");
        response
    }

    /// Sends one trace request to a raw server with a 2 s client timeout. The
    /// server keeps the connection open, thus a read that waits for more bytes
    /// ends in a timeout.
    fn send_to_raw(response: Vec<u8>) -> Result<Response<Bytes>, HttpError> {
        let addr = raw_http_server(response);
        let client = CappedBlockingClient::new(Duration::from_secs(2)).unwrap();
        let request = Request::post(format!("http://{addr}/v1/traces")).body(Bytes::new());
        poll_once(client.send_bytes(request.unwrap()))
    }

    /// Polls `future` one time on this thread. The blocking client does its
    /// I/O in that poll, thus the future is ready after it.
    pub(crate) fn poll_once<F: std::future::Future>(future: F) -> F::Output {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match std::pin::pin!(future).poll(&mut cx) {
            std::task::Poll::Ready(out) => out,
            std::task::Poll::Pending => panic!("the blocking client does not wait"),
        }
    }

    #[test]
    fn capped_client_refuses_an_advertised_length_over_the_limit_at_once() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 1073741824\r\n\r\n".to_vec();
        let err = send_to_raw(response).expect_err("advertised length over the limit");
        let text = err.to_string();
        assert!(text.contains(&format!("limit of {MAX_OTLP_RESPONSE_BODY_BYTES} bytes")), "{text}");
    }

    #[test]
    fn capped_client_stops_a_chunked_body_at_the_limit() {
        let response = unended_chunked_response(MAX_OTLP_RESPONSE_BODY_BYTES + 1);
        let err = send_to_raw(response).expect_err("chunked body over the limit");
        let text = err.to_string();
        assert!(text.contains(&format!("limit of {MAX_OTLP_RESPONSE_BODY_BYTES} bytes")), "{text}");
    }

    #[test]
    fn capped_client_returns_a_body_at_the_limit() {
        let mut response =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {MAX_OTLP_RESPONSE_BODY_BYTES}\r\n\r\n")
                .into_bytes();
        response.extend(std::iter::repeat_n(b'x', MAX_OTLP_RESPONSE_BODY_BYTES));
        let response = send_to_raw(response).expect("a body at the limit");
        assert_eq!(response.body().len(), MAX_OTLP_RESPONSE_BODY_BYTES);
    }

    #[test]
    fn resolve_timeout_takes_traces_then_general_then_the_default() {
        let ms = |v: &str| Some(v.to_string());
        assert_eq!(resolve_timeout(ms("1500"), ms("2500")), Duration::from_millis(1500));
        assert_eq!(resolve_timeout(None, ms("2500")), Duration::from_millis(2500));
        assert_eq!(resolve_timeout(ms("x"), ms("2500")), Duration::from_millis(2500));
        assert_eq!(
            resolve_timeout(None, None),
            opentelemetry_otlp::OTEL_EXPORTER_OTLP_TIMEOUT_DEFAULT
        );
    }
}
