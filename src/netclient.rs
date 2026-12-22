use bytes::Bytes;
use futures_util::StreamExt;
use http_body::Body;
use http_body_util::BodyStream;
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use std::time::Duration;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type BoxBody = http_body_util::combinators::BoxBody<Bytes, BoxError>;

pub fn box_body<B>(body: B) -> BoxBody
where
    B: Body<Data = Bytes> + Send + Sync + 'static,
    B::Error: Into<BoxError>,
{
    use http_body_util::BodyExt as _;
    BoxBody::new(body.map_err(|e| e.into()))
}

pub fn full_body(data: Bytes) -> BoxBody {
    box_body(http_body_util::Full::new(data))
}

pub fn empty_body() -> BoxBody {
    full_body(Bytes::new())
}

pub type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, BoxBody>;

#[allow(deprecated)]
pub fn build_client(pool_max_idle_per_host: usize) -> HttpsClient {
    // Go's net package enables TCP_NODELAY by default; hyper-util's
    // HttpConnector defaults it off, which can add Nagle/delayed-ACK latency
    // to proxied requests.
    let mut http = HttpConnector::new();
    http.set_nodelay(true);
    http.enforce_http(false);
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(pool_max_idle_per_host)
        .build(https)
}

#[derive(Debug)]
pub enum CollectError {
    TooLarge,
    Body(BoxError),
}

impl std::fmt::Display for CollectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CollectError::TooLarge => write!(f, "body exceeds limit"),
            CollectError::Body(e) => write!(f, "body error: {e}"),
        }
    }
}

/// Collect a body fully, failing once more than `limit` bytes arrive.
pub async fn collect_body_limited<B>(body: B, limit: usize) -> Result<Bytes, CollectError>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    let mut stream = Box::pin(BodyStream::new(body));
    let mut out = Vec::new();
    while let Some(frame) = stream.next().await {
        let frame = frame.map_err(|e| CollectError::Body(e.into()))?;
        if let Ok(data) = frame.into_data() {
            if out.len() + data.len() > limit {
                return Err(CollectError::TooLarge);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(out))
}
