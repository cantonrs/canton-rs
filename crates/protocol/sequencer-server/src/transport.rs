//! The transport limits of the sequencer's gRPC listeners, with Canton's defaults.
//!
//! [CANTON-NOTE: SEMANTICS] The public API takes messages up to the synchronizer's `max_request_size` (`DynamicGrpcServer`:
//! `maxInboundMessageSize(serverConfig.overrideMaxRequestSize.getOrElse(maxRequestSize.value))`, 10 MiB by default), the admin API up to
//! `ServerConfig.defaultMaxInboundMessageSize` (10 MiB). Both keep connections alive as `BasicKeepAliveServerConfig` (a ping after 40 s
//! of silence, 20 s to answer it) and allow `defaultMaxConcurrentCallsPerConnection` (100000) calls and `defaultMaxInboundMetadataSize`
//! (8 KiB) of headers per call.
//!
//! [CANTON-NOTE: LIMITATION] The bound is fixed at the default `max_request_size`: Canton rebuilds its public server when the parameter
//! changes; here a synchronizer that raised it past 10 MiB has larger requests refused by the transport (OUT_OF_RANGE).
use std::time::Duration;

/// The largest request message a listener reads.
pub const MAX_INBOUND_MESSAGE_SIZE: usize = 10 * 1024 * 1024;

/// A server builder with Canton's transport limits (the message size is per service: see [`MAX_INBOUND_MESSAGE_SIZE`]).
pub fn server() -> tonic::transport::Server {
    tonic::transport::Server::builder()
        .max_concurrent_streams(100_000)
        .http2_max_header_list_size(8 * 1024)
        .http2_keepalive_interval(Some(Duration::from_secs(40)))
        .http2_keepalive_timeout(Some(Duration::from_secs(20)))
}

/// Logs the path of every HTTP/2 request before the service sees it.
#[derive(Clone)]
pub(crate) struct LogPaths<S> {
    pub(crate) inner: S,
}

impl<S, B> tower::Service<tonic::codegen::http::Request<B>> for LogPaths<S>
where
    S: tower::Service<tonic::codegen::http::Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: tonic::codegen::http::Request<B>) -> Self::Future {
        let path = request.uri().path();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() % 1_000_000)
            .unwrap_or(0);
        if path.ends_with("/Subscribe") || path.ends_with("/GetTime") {
            crate::diag::diag_poll_eprintln!("PATH {path} at {now}");
        } else {
            crate::diag::diag_eprintln!("PATH {path} at {now}");
        }
        self.inner.call(request)
    }
}
