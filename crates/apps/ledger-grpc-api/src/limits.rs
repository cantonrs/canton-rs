//! The transport limits of the node's two gRPC listeners, with Canton's defaults.
//!
//! [CANTON-NOTE: SEMANTICS] `ServerConfig` (`base/.../config/ServerConfig.scala`): `defaultMaxInboundMessageSize` 10 MiB,
//! `defaultMaxInboundMetadataSize` 8 KiB, `defaultMaxConcurrentCallsPerConnection` 100000; the Ledger API keeps the connection alive with
//! `LedgerApiKeepAliveServerConfig` (a ping after 10 minutes of silence, 20 s to answer it), the Admin API with
//! `BasicKeepAliveServerConfig` (40 s, 20 s).
//!
//! [CANTON-NOTE: LIMITATION] No `permitKeepAliveTime` (the most frequent ping a client may send; Canton: 10 s on the Ledger API, 20 s on the
//! Admin API, never without calls): neither tonic 0.14, hyper's HTTP/2 server nor h2 0.4 police the client's pings, so no
//! `ENHANCE_YOUR_CALM` "too_many_pings" GOAWAY is sent.
use std::time::Duration;

use crate::server::Listener;

/// Default max inbound message size for the Ledger API (`10 MiB`, matching Canton's
/// `ServerConfig.defaultMaxInboundMessageSize`).
pub const DEFAULT_LEDGER_MAX_INBOUND_MESSAGE_SIZE: usize = 10 * 1024 * 1024;

/// Default max inbound message size for the Admin API (`64 MiB`), sized for large DevNet DAR
/// uploads (`PackageService/UploadDar`) and topology snapshot imports (`TopologyManagerWriteService`).
pub const DEFAULT_ADMIN_MAX_INBOUND_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

/// Default max outbound (encoded) message size (`64 MiB`) for both listeners, ensuring large
/// `GetDar`, `ListAllV2`, and `GetUpdates` responses never hit tonic's 4 MiB default ceiling.
pub const DEFAULT_MAX_OUTBOUND_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

/// Default max concurrent calls per connection on the Admin API (`256`), bounded well below the
/// Ledger API's `100_000` to mitigate 64 MiB message memory amplification over a single connection.
pub const DEFAULT_ADMIN_MAX_CONCURRENT_CALLS: u32 = 256;

/// Default global cap on concurrent in-flight Admin API calls across all connections (`64`).
pub const DEFAULT_ADMIN_MAX_IN_FLIGHT_CALLS: usize = 64;

/// Default max total decoded bytes across all frames of a single client-streaming Admin RPC
/// (`64 MiB`), preventing unbounded `Vec<DynamicMessage>` accumulation OOM.
pub const DEFAULT_MAX_CLIENT_STREAM_BYTES: usize = DEFAULT_ADMIN_MAX_INBOUND_MESSAGE_SIZE;

/// Default max frame count for a single client-streaming RPC (`4096` frames).
pub const DEFAULT_MAX_CLIENT_STREAM_FRAMES: usize = 4_096;

/// The limits of one gRPC listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrpcLimits {
    /// The largest request message (`max-inbound-message-size`).
    pub max_inbound_message_size: usize,
    /// The largest response message encoded by the server (`max_encoding_message_size`).
    pub max_outbound_message_size: usize,
    /// The largest header list of a call (`max-inbound-metadata-size`).
    pub max_inbound_metadata_size: u32,
    /// The most calls open at once on one connection (`max-concurrent-calls-per-connection`).
    pub max_concurrent_calls_per_connection: u32,
    /// The most Admin API calls executing concurrently across all connections.
    pub max_admin_in_flight_calls: usize,
    /// Maximum cumulative decoded bytes accepted across all frames of one client-streaming RPC.
    pub max_client_stream_bytes: usize,
    /// Maximum number of frames accepted in one client-streaming RPC.
    pub max_client_stream_frames: usize,
    /// How long a connection may be silent before the server pings it (`keep-alive-server.time`).
    pub keepalive_time: Duration,
    /// How long the server waits for the ping's answer before it closes the connection (`keep-alive-server.timeout`).
    pub keepalive_timeout: Duration,
}

impl GrpcLimits {
    /// `ledger-api` of a participant.
    pub const LEDGER_API: Self = Self {
        max_inbound_message_size: DEFAULT_LEDGER_MAX_INBOUND_MESSAGE_SIZE,
        max_outbound_message_size: DEFAULT_MAX_OUTBOUND_MESSAGE_SIZE,
        max_inbound_metadata_size: 8 * 1024,
        max_concurrent_calls_per_connection: 100_000,
        max_admin_in_flight_calls: DEFAULT_ADMIN_MAX_IN_FLIGHT_CALLS,
        max_client_stream_bytes: DEFAULT_LEDGER_MAX_INBOUND_MESSAGE_SIZE,
        max_client_stream_frames: DEFAULT_MAX_CLIENT_STREAM_FRAMES,
        keepalive_time: Duration::from_secs(10 * 60),
        keepalive_timeout: Duration::from_secs(20),
    };

    /// `admin-api` of a node.
    ///
    /// [CANTON-NOTE: SEMANTICS] `BasicKeepAliveServerConfig` uses 40 s interval / 20 s timeout.
    /// `max_inbound_message_size` is raised to 64 MiB (above Canton's 10 MiB `ServerConfig`
    /// default and tonic's 4 MiB default) so Splice `validator-app` can upload large DevNet DARs
    /// (`PackageService/UploadDar`) and topology snapshots without hitting `RESOURCE_EXHAUSTED`.
    /// [CANTON-NOTE: DEFENSIVE] `max_concurrent_calls_per_connection` is capped at 256 and
    /// `max_admin_in_flight_calls` at 64 to prevent 64 MiB request memory amplification OOM.
    pub const ADMIN_API: Self = Self {
        max_inbound_message_size: DEFAULT_ADMIN_MAX_INBOUND_MESSAGE_SIZE,
        max_concurrent_calls_per_connection: DEFAULT_ADMIN_MAX_CONCURRENT_CALLS,
        max_admin_in_flight_calls: DEFAULT_ADMIN_MAX_IN_FLIGHT_CALLS,
        max_client_stream_bytes: DEFAULT_MAX_CLIENT_STREAM_BYTES,
        max_client_stream_frames: DEFAULT_MAX_CLIENT_STREAM_FRAMES,
        keepalive_time: Duration::from_secs(40),
        ..Self::LEDGER_API
    };

    /// The defaults of the listener.
    pub const fn of(listener: Listener) -> Self {
        match listener {
            Listener::LedgerApi => Self::LEDGER_API,
            Listener::AdminApi => Self::ADMIN_API,
        }
    }

    /// Returns a copy with `max_inbound_message_size` overridden.
    pub const fn with_max_inbound_message_size(mut self, bytes: usize) -> Self {
        self.max_inbound_message_size = bytes;
        self
    }

    /// Returns a copy with `max_outbound_message_size` overridden.
    pub const fn with_max_outbound_message_size(mut self, bytes: usize) -> Self {
        self.max_outbound_message_size = bytes;
        self
    }

    /// Returns a copy with `max_concurrent_calls_per_connection` overridden.
    pub const fn with_max_concurrent_calls_per_connection(mut self, calls: u32) -> Self {
        self.max_concurrent_calls_per_connection = calls;
        self
    }

    /// Returns a copy with `max_admin_in_flight_calls` overridden.
    pub const fn with_max_admin_in_flight_calls(mut self, calls: usize) -> Self {
        self.max_admin_in_flight_calls = calls;
        self
    }

    /// Returns a copy with `max_client_stream_bytes` overridden.
    pub const fn with_max_client_stream_bytes(mut self, bytes: usize) -> Self {
        self.max_client_stream_bytes = bytes;
        self
    }

    /// Returns a copy with `max_client_stream_frames` overridden.
    pub const fn with_max_client_stream_frames(mut self, frames: usize) -> Self {
        self.max_client_stream_frames = frames;
        self
    }

    /// A server builder with these limits (the message sizes are the service's: [`crate::server::GrpcService`] applies them).
    pub fn server(&self) -> tonic::transport::Server {
        tonic::transport::Server::builder()
            .max_concurrent_streams(self.max_concurrent_calls_per_connection)
            .http2_max_header_list_size(self.max_inbound_metadata_size)
            .http2_keepalive_interval(Some(self.keepalive_time))
            .http2_keepalive_timeout(Some(self.keepalive_timeout))
            .http2_adaptive_window(Some(true))
    }
}

/// The answer to a request message over `limit` bytes as grpc-java gives it, in place of tonic's.
///
/// [CANTON-NOTE: SEMANTICS] grpc-java's `MessageDeframer` refuses the frame with RESOURCE_EXHAUSTED "gRPC message exceeds maximum size
/// <limit>: <length>" (Canton's `InvalidRequestSequencerIntegrationTest`); tonic's decoder answers OUT_OF_RANGE "Error, decoded message length
/// too large: found <length> bytes, the limit is: <limit> bytes", as a trailers-only response.
pub(crate) fn as_resource_exhausted(
    mut response: http::Response<tonic::body::Body>,
    limit: usize,
) -> http::Response<tonic::body::Body> {
    let Some(status) = tonic::Status::from_header_map(response.headers()) else {
        return response;
    };
    if status.code() != tonic::Code::OutOfRange {
        return response;
    }
    let Some(length) = status
        .message()
        .strip_prefix("Error, decoded message length too large: found ")
        .and_then(|rest| rest.split(' ').next())
    else {
        return response;
    };
    let refused = tonic::Status::resource_exhausted(format!(
        "gRPC message exceeds maximum size {limit}: {length}"
    ));
    let headers = response.headers_mut();
    headers.remove("grpc-message");
    headers.remove("grpc-status-details-bin");
    if refused.add_header(headers).is_err() {
        return tonic::Status::internal("the refusal of an oversized message").into_http();
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limits_match_canton_and_devnet_requirements() {
        let ledger = GrpcLimits::of(Listener::LedgerApi);
        assert_eq!(ledger.max_inbound_message_size, 10 * 1024 * 1024);
        assert_eq!(ledger.max_outbound_message_size, 64 * 1024 * 1024);
        assert_eq!(ledger.keepalive_time, Duration::from_secs(600));
        assert_eq!(ledger.keepalive_timeout, Duration::from_secs(20));

        let admin = GrpcLimits::of(Listener::AdminApi);
        assert_eq!(admin.max_inbound_message_size, 64 * 1024 * 1024);
        assert_eq!(admin.max_outbound_message_size, 64 * 1024 * 1024);
        assert_eq!(
            admin.max_concurrent_calls_per_connection,
            DEFAULT_ADMIN_MAX_CONCURRENT_CALLS
        );
        assert_eq!(
            admin.max_admin_in_flight_calls,
            DEFAULT_ADMIN_MAX_IN_FLIGHT_CALLS
        );
        assert_eq!(admin.max_client_stream_bytes, 64 * 1024 * 1024);
        assert_eq!(
            admin.max_client_stream_frames,
            DEFAULT_MAX_CLIENT_STREAM_FRAMES
        );
        assert_eq!(admin.keepalive_time, Duration::from_secs(40));
        assert_eq!(admin.keepalive_timeout, Duration::from_secs(20));
    }

    #[test]
    fn custom_limit_builders_override_message_sizes() {
        let custom = GrpcLimits::ADMIN_API
            .with_max_inbound_message_size(32 * 1024 * 1024)
            .with_max_outbound_message_size(16 * 1024 * 1024)
            .with_max_concurrent_calls_per_connection(128)
            .with_max_admin_in_flight_calls(16)
            .with_max_client_stream_bytes(8 * 1024 * 1024)
            .with_max_client_stream_frames(64);
        assert_eq!(custom.max_inbound_message_size, 32 * 1024 * 1024);
        assert_eq!(custom.max_outbound_message_size, 16 * 1024 * 1024);
        assert_eq!(custom.max_concurrent_calls_per_connection, 128);
        assert_eq!(custom.max_admin_in_flight_calls, 16);
        assert_eq!(custom.max_client_stream_bytes, 8 * 1024 * 1024);
        assert_eq!(custom.max_client_stream_frames, 64);
        assert_eq!(custom.keepalive_time, Duration::from_secs(40));
    }
}
