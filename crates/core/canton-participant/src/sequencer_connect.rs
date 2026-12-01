//! A real gRPC client of the official Canton 3.7.2 sequencer's `SequencerConnectService` (G5, S-NET-001).
//!
//! The messages and the client stub are the ones generated from the vendored official `.proto` files (`canton-proto`, feature
//! `grpc`); this module only connects, calls and decodes.
//!
//! [CANTON-NOTE: SEMANTICS] The sequencer's public API answers four calls without authentication: `Handshake` (protocol version
//! negotiation: the client lists the versions it speaks, the server answers the one it picked or refuses), `GetSynchronizerId`
//! (the physical synchronizer id and the sequencer's UID), `GetSynchronizerParameters` (the static synchronizer parameters of the
//! protocol version in force) and `VerifyActive` (whether the sequencer is active). Everything after it (authentication with a
//! participant's keys) needs the participant's identity: [`SequencerConnect::challenge`] and [`SequencerConnect::authenticate`] do it
//! with a key exported from the node; the topology onboarding and sending submission requests are not done here.
//!
//! [CANTON-NOTE: LIMITATION] No retry, a blocking wrapper over a private runtime. Plaintext HTTP/2 or WebPKI public-CA TLS
//! (auto-selected from the `http://` / `https://` scheme) by [`SequencerConnect::connect`], explicit public-CA TLS by
//! [`SequencerConnect::connect_tls_public`], custom-CA TLS by [`SequencerConnect::connect_tls`], and custom transport tuning by
//! [`SequencerConnect::connect_with_config`].
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use canton_proto::com::digitalasset::canton::crypto::v30::{
    Signature, SignatureFormat, SigningAlgorithmSpec, SigningPrivateKey,
};
use canton_proto::com::digitalasset::canton::sequencer::api::v30::{
    sequencer_authentication::{AuthenticateRequest, ChallengeRequest},
    sequencer_authentication_service_client::SequencerAuthenticationServiceClient,
    sequencer_connect::{
        get_synchronizer_parameters_response::Parameters, GetSynchronizerIdRequest,
        GetSynchronizerParametersRequest, HandshakeRequest,
        RegisterOnboardingTopologyTransactionsRequest, VerifyActiveRequest,
    },
    sequencer_connect_service_client::SequencerConnectServiceClient,
    // (the API-info service of `connection::v30` is imported where it is used)
    sequencer_service_client::SequencerServiceClient,
    DownloadTopologyStateForInitRequest,
    GetTimeRequest,
    SendAsyncRequest,
    SubscriptionRequest,
};
use tonic::transport::Channel;

#[derive(Debug)]
pub enum ConnectError {
    Transport(String),
    Status(String),
    /// The answer has a shape this client does not understand.
    Unexpected(String),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "transport: {e}"),
            Self::Status(e) => write!(f, "the sequencer answered with an error: {e}"),
            Self::Unexpected(e) => write!(f, "unexpected answer: {e}"),
        }
    }
}

impl std::error::Error for ConnectError {}

impl ConnectError {
    /// Whether the sequencer answered that the caller is not authenticated (no token, or one it does not know).
    pub fn is_unauthenticated(&self) -> bool {
        match self {
            Self::Status(text) => {
                let lower = text.to_ascii_lowercase();
                lower.contains("valid authentication credentials")
                    || lower.contains("unauthenticated")
            }
            _ => false,
        }
    }

    /// Whether this error represents a transient transport/stream interruption, server restart,
    /// or authentication expiry that can be recovered by reconnecting and resuming (`S-DEVNET-005`).
    pub fn is_reconnectable(&self) -> bool {
        match self {
            Self::Transport(_) => true,
            Self::Status(text) => {
                if self.is_unauthenticated() {
                    return true;
                }
                let lower = text.to_ascii_lowercase();
                lower.contains("unavailable")
                    || lower.contains("h2 protocol error")
                    || lower.contains("http2 error")
                    || lower.contains("error reading a body")
                    || lower.contains("connection reset")
                    || lower.contains("broken pipe")
                    || lower.contains("unexpected eof")
                    || lower.contains("transport error")
                    || lower.contains("connection refused")
                    || lower.contains("connection closed")
                    || lower.contains("stream closed")
                    || lower.contains("channel closed")
                    || lower.contains("unknown error")
                    || lower.starts_with("unknown:")
                    || lower.contains("was cancelled")
                    || lower.starts_with("cancelled:")
                    || lower.contains("was aborted")
                    || lower.starts_with("aborted:")
            }
            Self::Unexpected(_) => false,
        }
    }
}

impl From<tonic::Status> for ConnectError {
    fn from(s: tonic::Status) -> Self {
        Self::Status(format!("{}: {}", s.code(), s.message()))
    }
}

/// What a handshake with the sequencer settled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handshake {
    /// The protocol version the server picked (a major version number, 34 for the 3.7 line's newest).
    pub server_protocol_version: i32,
    pub success: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynchronizerId {
    pub physical_synchronizer_id: String,
    pub sequencer_uid: String,
}

/// The challenge the sequencer gives a member that wants to authenticate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub nonce: Vec<u8>,
    /// The fingerprints of the signing keys the sequencer will accept the answer from.
    pub fingerprints: Vec<String>,
}

/// The Ed25519 key a member authenticates with (its `sequencer-auth` key).
pub struct AuthKey {
    /// The fingerprint the key is registered under (`1220...`).
    pub fingerprint: String,
    key: ed25519_dalek::SigningKey,
}

impl AuthKey {
    /// From a serialized `SigningPrivateKey` (the message the node's key export holds): a DER PKCS#8 Ed25519 key.
    pub fn from_private_key_proto(bytes: &[u8]) -> Result<Self, ConnectError> {
        use ed25519_dalek::pkcs8::DecodePrivateKey;
        use prost::Message;
        let pk = SigningPrivateKey::decode(bytes)
            .map_err(|e| ConnectError::Unexpected(format!("private key proto: {e}")))?;
        let key = ed25519_dalek::SigningKey::from_pkcs8_der(&pk.private_key)
            .map_err(|e| ConnectError::Unexpected(format!("PKCS#8 key: {e}")))?;
        Ok(Self {
            fingerprint: pk.id,
            key,
        })
    }

    /// What the member signs to answer a challenge: the multihash (`1220` + SHA-256) of the `AuthenticationToken` hash purpose,
    /// the nonce (without a length prefix) and the physical synchronizer id (a length-prefixed string).
    pub fn challenge_hash(
        nonce: &[u8],
        synchronizer_id: &str,
    ) -> Result<Vec<u8>, canton_algo::HashBuildError> {
        // HashPurpose 14 is `AuthenticationToken` (canton-algo's table)
        let mut h = canton_algo::hash::PurposeHash::new(14);
        h.add_without_length_prefix(nonce)?;
        h.add_string(synchronizer_id)?;
        let digest = h.finish()?;
        let mut out = vec![0x12, 0x20];
        out.extend_from_slice(&digest);
        Ok(out)
    }

    /// The signature message the sequencer checks: Ed25519 over the challenge hash, `r || s` (the format the node itself
    /// produced for this key, measured), signed by this key's fingerprint.
    pub fn sign_challenge(
        &self,
        nonce: &[u8],
        synchronizer_id: &str,
    ) -> Result<Signature, canton_algo::HashBuildError> {
        use ed25519_dalek::Signer;
        let signature = self
            .key
            .sign(&Self::challenge_hash(nonce, synchronizer_id)?);
        Ok(Signature {
            format: SignatureFormat::Concat as i32,
            signature: signature.to_bytes().to_vec(),
            signed_by: self.fingerprint.clone(),
            signing_algorithm_spec: SigningAlgorithmSpec::Ed25519 as i32,
            signature_delegation: None,
        })
    }
}

/// The token a sequencer gave a member that authenticated.
#[derive(Clone, PartialEq, Eq)]
pub struct Token {
    pub token: Vec<u8>,
    /// Seconds since the epoch.
    pub expires_at_seconds: i64,
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token")
            .field("token", &"<redacted>")
            .field("expires_at_seconds", &self.expires_at_seconds)
            .finish()
    }
}

/// An error with every cause below it (`transport error: ...: invalid peer certificate: UnknownIssuer`): tonic's own text for a failed TLS
/// handshake is only "transport error", and the reason is in the sources.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// A member's traffic state: extra traffic purchased, extra traffic consumed, base traffic remainder, last consumed cost, the time, the serial.
pub type TrafficFigures = (i64, i64, i64, u64, i64, Option<u32>);

/// Sequencer protocol versions advertised by `canton-rs` during `Challenge` and re-authentication.
///
/// [CANTON-NOTE: SEMANTICS] Official Canton 3.7.2 synchronizers may operate at PV 36 (DevNet/3.4-compat)
/// or PV 37 (3.7.2 native); advertising both allows seamless authentication against either synchronizer.
pub const SUPPORTED_SEQUENCER_PROTOCOL_VERSIONS: &[i32] = &[36, 37];

/// Default TCP + TLS handshake timeout for sequencer connections.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default per-RPC timeout applied to unary sequencer calls (never applied to server streams).
pub const DEFAULT_UNARY_TIMEOUT: Duration = Duration::from_secs(30);
/// Default HTTP/2 PING keepalive interval (below AWS ALB's 60 s idle timeout).
pub const DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// Default HTTP/2 PING keepalive acknowledgement timeout.
pub const DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default maximum gRPC decoding message size (64 MiB) for large DevNet topology snapshots and payloads.
pub const DEFAULT_MAX_DECODING_MESSAGE_SIZE: usize = 64 * 1024 * 1024;
/// Default maximum consecutive reconnect attempts before failing a resilient subscription.
pub const DEFAULT_RECONNECT_MAX_RETRIES: usize = 8;
/// Default initial backoff delay before the first reconnect attempt.
pub const DEFAULT_RECONNECT_INITIAL_BACKOFF: Duration = Duration::from_millis(200);
/// Default upper bound on exponential reconnect backoff.
pub const DEFAULT_RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Default jitter percentage (`0..=100`) applied to reconnect backoff.
pub const DEFAULT_RECONNECT_JITTER_PERCENT: u8 = 20;
/// Bounded minimum wall-clock floor given to proactive or first-attempt `UNAUTHENTICATED`
/// re-authentication inside short subscription polling slices (`READ_SLICE = 2 ms`, `M-017`).
const REAUTH_MIN_DEADLINE: Duration = Duration::from_millis(500);

fn current_unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Returns `true` when a token with a finite, known lifetime has reached `>= 75%` elapsed TTL so
/// callers refresh before hitting sequencer `UNAUTHENTICATED` rejections (`M-017`).
fn should_proactively_refresh(
    token: &Token,
    issued_at_seconds: Option<i64>,
    now_seconds: i64,
) -> bool {
    if token.expires_at_seconds <= 0 || token.expires_at_seconds == i64::MAX {
        return false;
    }
    let Some(issued) = issued_at_seconds else {
        return false;
    };
    let ttl = token.expires_at_seconds.saturating_sub(issued);
    if ttl <= 0 {
        return false;
    }
    let threshold_offset = i64::try_from(((i128::from(ttl) * 3) / 4).max(1)).unwrap_or(i64::MAX);
    now_seconds >= issued.saturating_add(threshold_offset)
}

fn compute_bounded_reauth_deadline(
    unary_timeout: Duration,
    deadline: Option<Instant>,
) -> Option<Instant> {
    deadline.map(|d| d.max(Instant::now() + unary_timeout.min(REAUTH_MIN_DEADLINE)))
}

/// Exponential-backoff retry policy for resilient sequencer reconnection and subscription resume (`S-DEVNET-005`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectPolicy {
    /// Maximum consecutive reconnect attempts after a stream drop before returning `Err` (`0` disables retries).
    pub max_retries: usize,
    /// Delay before the first reconnect attempt.
    pub initial_backoff: Duration,
    /// Upper bound on exponential backoff delay.
    pub max_backoff: Duration,
    /// Jitter percentage (`0..=100`) added on top of exponential backoff (capped at `max_backoff`).
    pub jitter_percent: u8,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            max_retries: DEFAULT_RECONNECT_MAX_RETRIES,
            initial_backoff: DEFAULT_RECONNECT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_RECONNECT_MAX_BACKOFF,
            jitter_percent: DEFAULT_RECONNECT_JITTER_PERCENT,
        }
    }
}

impl ReconnectPolicy {
    /// Validates reconnect parameters upfront before entering a retry loop.
    pub fn validate(&self) -> Result<(), ConnectError> {
        if self.max_retries > 0 && self.initial_backoff.is_zero() {
            return Err(ConnectError::Transport(
                "reconnect initial_backoff must be non-zero when retries are enabled".into(),
            ));
        }
        if self.max_retries > 0 && self.max_backoff < self.initial_backoff {
            return Err(ConnectError::Transport(
                "reconnect max_backoff must be >= initial_backoff".into(),
            ));
        }
        if self.jitter_percent > 100 {
            return Err(ConnectError::Transport(
                "reconnect jitter_percent must be <= 100".into(),
            ));
        }
        Ok(())
    }

    /// Computes the backoff delay for 0-indexed retry `attempt`, capped at `max_backoff`.
    pub fn backoff_for_attempt(&self, attempt: usize) -> Duration {
        let shift = u32::try_from(attempt).unwrap_or(u32::MAX).min(30);
        let mult = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        let base = self
            .initial_backoff
            .saturating_mul(mult)
            .min(self.max_backoff);
        if self.jitter_percent == 0 || base.is_zero() {
            return base;
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0u64, |d| u64::from(d.subsec_nanos()));
        let mix = (attempt as u64)
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(nanos);
        let jitter_pct = mix % (u64::from(self.jitter_percent) + 1);
        let base_nanos = base.as_nanos();
        let extra = base_nanos
            .saturating_mul(u128::from(jitter_pct))
            .saturating_div(100);
        let total = base_nanos.saturating_add(extra);
        let total_u64 = u64::try_from(total).unwrap_or(u64::MAX);
        Duration::from_nanos(total_u64).min(self.max_backoff)
    }
}

/// Parameters for [`SequencerConnect::subscribe_resilient`].
pub struct ResilientSubscribeRequest<'a> {
    pub member: &'a str,
    pub synchronizer_id: &'a str,
    pub token: &'a Token,
    /// Inclusive starting timestamp (`None` starts from the sequencer's beginning).
    pub after_micros: Option<i64>,
    /// Stop once this many events have been delivered (`None`: run until `wait`, `cancel`, EOF, or `on_event` returns `false`).
    pub max_events: Option<usize>,
    /// Optional wall-clock budget for the subscription (`None`: run indefinitely until stopped).
    pub wait: Option<Duration>,
    /// Reconnect/backoff policy applied on mid-stream drops and authentication expiry.
    pub policy: ReconnectPolicy,
    /// Optional cooperative cancellation flag checked while streaming and during backoff sleeps.
    pub cancel: Option<Arc<AtomicBool>>,
}

/// Summary returned when [`SequencerConnect::subscribe_resilient`] completes cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResilientSubscribeOutcome {
    /// Total number of deduplicated events delivered to the callback.
    pub events_delivered: usize,
    /// Number of reconnect/re-authentication recovery cycles performed.
    pub reconnects: usize,
    /// Next inclusive cursor timestamp (`last_ts + 1`) for subsequent resumption.
    pub next_cursor: Option<i64>,
    /// Whether the subscription stopped because `cancel` was signalled.
    pub cancelled: bool,
}

/// TLS verification policy for a [`SequencerConnect`] transport connection.
#[derive(Clone, PartialEq, Eq, Default)]
pub enum SequencerTlsConfig {
    /// Automatically verify `https://` endpoints against bundled WebPKI public roots and use plaintext for `http://`.
    #[default]
    Auto,
    /// Require `https://` and verify the server certificate against bundled Mozilla WebPKI public roots.
    PublicRoots {
        /// Optional SNI / certificate domain override; defaults to the endpoint URI host.
        domain: Option<String>,
    },
    /// Require `https://` and verify the server certificate against a caller-supplied PEM CA bundle (plus optional mTLS identity).
    CustomCa {
        ca_pem: String,
        domain: String,
        client_identity: Option<(String, String)>,
    },
}

impl std::fmt::Debug for SequencerTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auto => f.write_str("Auto"),
            Self::PublicRoots { domain } => f
                .debug_struct("PublicRoots")
                .field("domain", domain)
                .finish(),
            Self::CustomCa {
                ca_pem,
                domain,
                client_identity,
            } => f
                .debug_struct("CustomCa")
                .field("ca_pem_len", &ca_pem.len())
                .field("domain", domain)
                .field(
                    "client_identity",
                    &client_identity.as_ref().map(|_| "<redacted>"),
                )
                .finish(),
        }
    }
}

/// Transport tuning for [`SequencerConnect`].
///
/// [CANTON-NOTE: WHY] External Canton DevNet sequencers sit behind AWS ALB (`awselb/2.0`) with a 60 s idle timeout
/// and serve large topology snapshots and sequenced events (> 4 MiB tonic default). HTTP/2 keepalive PINGs keep
/// long-lived subscriptions alive across load balancers, while `unary_timeout` is enforced per unary RPC rather than
/// on the channel so server-streaming RPCs (`Subscribe`, `DownloadTopologyStateForInit`) are never killed mid-flight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencerTransportConfig {
    pub connect_timeout: Duration,
    /// Timeout applied to each unary RPC. Never applied to server-streaming RPCs.
    pub unary_timeout: Duration,
    /// Interval between HTTP/2 PING frames (`None` disables HTTP/2 keepalive).
    pub http2_keep_alive_interval: Option<Duration>,
    /// Timeout waiting for an HTTP/2 PING ACK before closing the connection.
    pub http2_keep_alive_timeout: Duration,
    /// Whether to send HTTP/2 PING frames while no active RPC stream is in flight.
    pub keep_alive_while_idle: bool,
    /// Maximum gRPC message size (in bytes) accepted by all four sequencer service clients.
    pub max_decoding_message_size: usize,
    /// TLS verification policy for the connection.
    pub tls: SequencerTlsConfig,
}

impl Default for SequencerTransportConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            unary_timeout: DEFAULT_UNARY_TIMEOUT,
            http2_keep_alive_interval: Some(DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL),
            http2_keep_alive_timeout: DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT,
            keep_alive_while_idle: true,
            max_decoding_message_size: DEFAULT_MAX_DECODING_MESSAGE_SIZE,
            tls: SequencerTlsConfig::Auto,
        }
    }
}

impl SequencerTransportConfig {
    /// Validates transport parameters upfront before opening a socket or building a TLS connector.
    pub fn validate(&self) -> Result<(), ConnectError> {
        if self.connect_timeout.is_zero() {
            return Err(ConnectError::Transport(
                "connect_timeout must be non-zero".into(),
            ));
        }
        if self.unary_timeout.is_zero() {
            return Err(ConnectError::Transport(
                "unary_timeout must be non-zero".into(),
            ));
        }
        if self.max_decoding_message_size == 0 {
            return Err(ConnectError::Transport(
                "max_decoding_message_size must be non-zero".into(),
            ));
        }
        if let Some(interval) = self.http2_keep_alive_interval {
            if interval.is_zero() {
                return Err(ConnectError::Transport(
                    "http2_keep_alive_interval must be non-zero when enabled".into(),
                ));
            }
            if self.http2_keep_alive_timeout.is_zero() {
                return Err(ConnectError::Transport(
                    "http2_keep_alive_timeout must be non-zero when keepalive is enabled".into(),
                ));
            }
        }
        match &self.tls {
            SequencerTlsConfig::Auto => {}
            SequencerTlsConfig::PublicRoots { domain } => {
                if let Some(domain) = domain {
                    if domain.trim().is_empty() {
                        return Err(ConnectError::Transport(
                            "TLS domain override must not be empty".into(),
                        ));
                    }
                }
            }
            SequencerTlsConfig::CustomCa {
                ca_pem,
                domain,
                client_identity,
            } => {
                if ca_pem.trim().is_empty() {
                    return Err(ConnectError::Transport(
                        "custom CA PEM must not be empty".into(),
                    ));
                }
                validate_pem_blocks(
                    ca_pem,
                    &["CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"],
                    "custom CA certificate",
                )?;
                if domain.trim().is_empty() {
                    return Err(ConnectError::Transport(
                        "custom CA TLS domain must not be empty".into(),
                    ));
                }
                if let Some((cert, key)) = client_identity {
                    if cert.trim().is_empty() || key.trim().is_empty() {
                        return Err(ConnectError::Transport(
                            "mTLS client certificate and private key PEM must not be empty".into(),
                        ));
                    }
                    validate_pem_blocks(
                        cert,
                        &["CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"],
                        "mTLS client certificate",
                    )?;
                    validate_pem_blocks(
                        key,
                        &[
                            "PRIVATE KEY",
                            "RSA PRIVATE KEY",
                            "EC PRIVATE KEY",
                            "ENCRYPTED PRIVATE KEY",
                        ],
                        "mTLS client private key",
                    )?;
                }
            }
        }
        Ok(())
    }
}

/// Validates that `pem` contains at least one well-formed PEM block whose label matches
/// `expected_labels` and whose base64 body is non-empty and syntactically valid (`TLS-02`).
fn validate_pem_blocks(
    pem: &str,
    expected_labels: &[&str],
    field_name: &str,
) -> Result<(), ConnectError> {
    let mut current_label: Option<&str> = None;
    let mut body_len: usize = 0;
    let mut padding_seen = false;
    let mut matched_blocks: usize = 0;

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            if current_label.is_some() {
                return Err(ConnectError::Transport(format!(
                    "{field_name} PEM contains nested BEGIN header without closing END"
                )));
            }
            let Some(label) = rest.strip_suffix("-----") else {
                return Err(ConnectError::Transport(format!(
                    "{field_name} PEM has malformed BEGIN header"
                )));
            };
            if label.is_empty() {
                return Err(ConnectError::Transport(format!(
                    "{field_name} PEM has empty BEGIN label"
                )));
            }
            current_label = Some(label);
            body_len = 0;
            padding_seen = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("-----END ") {
            let Some(end_label) = rest.strip_suffix("-----") else {
                return Err(ConnectError::Transport(format!(
                    "{field_name} PEM has malformed END footer"
                )));
            };
            let Some(begin_label) = current_label.take() else {
                return Err(ConnectError::Transport(format!(
                    "{field_name} PEM has unexpected END footer without matching BEGIN"
                )));
            };
            if begin_label != end_label {
                return Err(ConnectError::Transport(format!(
                    "{field_name} PEM label mismatch: BEGIN '{begin_label}' vs END '{end_label}'"
                )));
            }
            if body_len == 0 || !body_len.is_multiple_of(4) {
                return Err(ConnectError::Transport(format!(
                    "{field_name} PEM block '{begin_label}' has empty or invalid base64 payload"
                )));
            }
            if expected_labels.contains(&begin_label) {
                matched_blocks += 1;
            }
            continue;
        }
        if current_label.is_some() {
            if line.is_empty() {
                continue;
            }
            for b in line.bytes() {
                if b == b'=' {
                    padding_seen = true;
                    body_len += 1;
                } else if !padding_seen && (b.is_ascii_alphanumeric() || b == b'+' || b == b'/') {
                    body_len += 1;
                } else {
                    return Err(ConnectError::Transport(format!(
                        "{field_name} PEM block contains invalid base64 characters"
                    )));
                }
            }
        }
    }

    if let Some(unclosed) = current_label {
        return Err(ConnectError::Transport(format!(
            "{field_name} PEM has unclosed BEGIN '{unclosed}' block"
        )));
    }
    if matched_blocks == 0 {
        return Err(ConnectError::Transport(format!(
            "{field_name} PEM does not contain any valid {expected_labels:?} block"
        )));
    }
    Ok(())
}

/// Validates the endpoint URI and checks compatibility with `tls`, returning whether the scheme is `https`.
pub(crate) fn validate_endpoint(
    endpoint: &str,
    tls: &SequencerTlsConfig,
) -> Result<bool, ConnectError> {
    let uri: tonic::transport::Uri = endpoint
        .parse()
        .map_err(|e| ConnectError::Transport(format!("invalid sequencer endpoint URI: {e}")))?;
    let is_https = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        Some(other) => {
            return Err(ConnectError::Transport(format!(
                "unsupported sequencer endpoint scheme '{other}' (expected http or https)"
            )));
        }
        None => {
            return Err(ConnectError::Transport(
                "sequencer endpoint URI must include an http:// or https:// scheme".into(),
            ));
        }
    };
    if uri.host().is_none_or(str::is_empty) {
        return Err(ConnectError::Transport(
            "sequencer endpoint URI must include a host".into(),
        ));
    }
    if !is_https
        && matches!(
            tls,
            SequencerTlsConfig::PublicRoots { .. } | SequencerTlsConfig::CustomCa { .. }
        )
    {
        return Err(ConnectError::Transport(
            "TLS configuration requires an https:// endpoint".into(),
        ));
    }
    Ok(is_https)
}

/// Builds the tonic `ClientTlsConfig` for a validated endpoint and TLS policy.
fn build_client_tls_config(
    is_https: bool,
    tls: &SequencerTlsConfig,
) -> Option<tonic::transport::ClientTlsConfig> {
    match tls {
        SequencerTlsConfig::Auto => {
            is_https.then(|| tonic::transport::ClientTlsConfig::new().with_webpki_roots())
        }
        SequencerTlsConfig::PublicRoots { domain } => {
            let mut cfg = tonic::transport::ClientTlsConfig::new().with_webpki_roots();
            if let Some(domain) = domain {
                cfg = cfg.domain_name(domain);
            }
            Some(cfg)
        }
        SequencerTlsConfig::CustomCa {
            ca_pem,
            domain,
            client_identity,
        } => {
            let mut cfg = tonic::transport::ClientTlsConfig::new()
                .ca_certificate(tonic::transport::Certificate::from_pem(ca_pem))
                .domain_name(domain);
            if let Some((client_cert, client_key)) = client_identity {
                cfg = cfg.identity(tonic::transport::Identity::from_pem(
                    client_cert,
                    client_key,
                ));
            }
            Some(cfg)
        }
    }
}

/// Runs a unary gRPC call bounded by `timeout` on `runtime`.
///
/// [CANTON-NOTE: INVARIANT] `tonic::Request::set_timeout` only attaches the `grpc-timeout` metadata header;
/// wrapping the future in `tokio::time::timeout` guarantees client-side enforcement even if a peer stalls
/// without honouring the header, while leaving server-streaming RPCs unaffected.
fn run_unary<T, F>(
    runtime: &tokio::runtime::Runtime,
    timeout: Duration,
    fut: F,
) -> Result<T, ConnectError>
where
    F: std::future::Future<Output = Result<tonic::Response<T>, tonic::Status>>,
{
    runtime.block_on(async move {
        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(resp)) => Ok(resp.into_inner()),
            Ok(Err(status)) => Err(ConnectError::from(status)),
            Err(_) => Err(ConnectError::from(tonic::Status::deadline_exceeded(
                format!("unary RPC timed out after {timeout:?}"),
            ))),
        }
    })
}

/// Outcome of polling an async operation bounded by cooperative `cancel` and an optional `deadline`.
enum CancelWait<T> {
    Completed(T),
    Cancelled,
    DeadlineExpired,
}

/// Polls `fut` until completion, cooperative `cancel`, or `deadline` expiry (`RT-051`).
async fn poll_cancellable<T, F>(
    fut: F,
    cancel: Option<Arc<AtomicBool>>,
    deadline: Option<Instant>,
) -> CancelWait<T>
where
    F: std::future::Future<Output = T>,
{
    let tokio_deadline = deadline
        .map(|dl| tokio::time::Instant::now() + dl.saturating_duration_since(Instant::now()));
    tokio::pin!(fut);
    loop {
        if cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return CancelWait::Cancelled;
        }
        if tokio_deadline.is_some_and(|dl| tokio::time::Instant::now() >= dl) {
            return CancelWait::DeadlineExpired;
        }
        let tick = match (tokio_deadline, cancel.is_some()) {
            (Some(dl), true) => {
                Some(dl.min(tokio::time::Instant::now() + Duration::from_millis(25)))
            }
            (Some(dl), false) => Some(dl),
            (None, true) => Some(tokio::time::Instant::now() + Duration::from_millis(25)),
            (None, false) => None,
        };
        match tick {
            Some(t) => match tokio::time::timeout_at(t, &mut fut).await {
                Ok(val) => return CancelWait::Completed(val),
                Err(_) => {
                    if tokio_deadline.is_some_and(|dl| tokio::time::Instant::now() >= dl) {
                        return CancelWait::DeadlineExpired;
                    }
                }
            },
            None => return CancelWait::Completed((&mut fut).await),
        }
    }
}

/// Runs a unary gRPC call bounded by `timeout`, cooperative `cancel`, and `deadline` (`RT-051`).
fn run_unary_cancellable<T, F>(
    runtime: &tokio::runtime::Runtime,
    timeout: Duration,
    cancel: Option<&Arc<AtomicBool>>,
    deadline: Option<Instant>,
    fut: F,
) -> CancelWait<Result<T, ConnectError>>
where
    F: std::future::Future<Output = Result<tonic::Response<T>, tonic::Status>>,
{
    let cancel_owned = cancel.map(Arc::clone);
    runtime.block_on(async move {
        let timed = async move {
            match tokio::time::timeout(timeout, fut).await {
                Ok(Ok(resp)) => Ok(resp.into_inner()),
                Ok(Err(status)) => Err(ConnectError::from(status)),
                Err(_) => Err(ConnectError::from(tonic::Status::deadline_exceeded(
                    format!("unary RPC timed out after {timeout:?}"),
                ))),
            }
        };
        poll_cancellable(timed, cancel_owned, deadline).await
    })
}

/// Opens a configured HTTP/2 (optionally TLS) tonic [`Channel`] to `endpoint`, bounded by
/// cooperative `cancel` and `deadline` (`RT-051`).
fn connect_channel_cancellable(
    runtime: &tokio::runtime::Runtime,
    endpoint: &str,
    config: &SequencerTransportConfig,
    cancel: Option<&Arc<AtomicBool>>,
    deadline: Option<Instant>,
) -> CancelWait<Result<Channel, ConnectError>> {
    if let Err(e) = config.validate() {
        return CancelWait::Completed(Err(e));
    }
    let is_https = match validate_endpoint(endpoint, &config.tls) {
        Ok(v) => v,
        Err(e) => return CancelWait::Completed(Err(e)),
    };
    let tls_cfg = build_client_tls_config(is_https, &config.tls);
    let endpoint_owned = endpoint.to_string();
    let connect_timeout = config.connect_timeout;
    let keep_alive_while_idle = config.keep_alive_while_idle;
    let http2_keep_alive_interval = config.http2_keep_alive_interval;
    let http2_keep_alive_timeout = config.http2_keep_alive_timeout;
    let cancel_owned = cancel.map(Arc::clone);
    runtime.block_on(async move {
        let connect_fut = async move {
            // [CANTON-NOTE: INVARIANT] Do NOT set a channel-global `.timeout(...)` here: a channel-wide
            // deadline kills long-lived server streams (`Subscribe`, `DownloadTopologyStateForInit`).
            // Unary RPCs enforce `config.unary_timeout` per call, while HTTP/2 keepalive protects idle streams.
            let mut builder = Channel::from_shared(endpoint_owned)
                .map_err(|e| e.to_string())?
                .connect_timeout(connect_timeout)
                .keep_alive_while_idle(keep_alive_while_idle);
            if let Some(interval) = http2_keep_alive_interval {
                builder = builder
                    .http2_keep_alive_interval(interval)
                    .keep_alive_timeout(http2_keep_alive_timeout);
            }
            if let Some(cfg) = tls_cfg {
                builder = builder.tls_config(cfg).map_err(|e| e.to_string())?;
            }
            builder.connect().await.map_err(|e| error_chain(&e))
        };
        match poll_cancellable(connect_fut, cancel_owned, deadline).await {
            CancelWait::Completed(res) => {
                CancelWait::Completed(res.map_err(ConnectError::Transport))
            }
            CancelWait::Cancelled => CancelWait::Cancelled,
            CancelWait::DeadlineExpired => CancelWait::DeadlineExpired,
        }
    })
}

/// Opens a configured HTTP/2 (optionally TLS) tonic [`Channel`] to `endpoint`.
fn connect_channel(
    runtime: &tokio::runtime::Runtime,
    endpoint: &str,
    config: &SequencerTransportConfig,
) -> Result<Channel, ConnectError> {
    match connect_channel_cancellable(runtime, endpoint, config, None, None) {
        CancelWait::Completed(res) => res,
        CancelWait::Cancelled | CancelWait::DeadlineExpired => Err(ConnectError::Transport(
            "channel connect cancelled unexpectedly".into(),
        )),
    }
}

/// A client of one sequencer's public API.
pub struct SequencerConnect {
    runtime: tokio::runtime::Runtime,
    /// Endpoint URI stored for transparent transport reconnection (`S-DEVNET-005`).
    endpoint: String,
    /// Full transport/TLS/keepalive/message-size config stored for transparent reconnection (`S-DEVNET-005`).
    transport_config: SequencerTransportConfig,
    client: SequencerConnectServiceClient<Channel>,
    authentication: SequencerAuthenticationServiceClient<Channel>,
    service: SequencerServiceClient<Channel>,
    api_info: canton_proto::com::digitalasset::canton::connection::v30::api_info_service_client::ApiInfoServiceClient<Channel>,
    /// Per-request timeout applied to unary RPCs only (never to streaming RPCs).
    unary_timeout: Duration,
    /// How to authenticate again when the sequencer stops accepting the token (see [`SequencerConnect::set_reauth`]).
    reauth: Option<Reauth>,
    /// The token this client got for itself after the sequencer refused the one it was given; it takes the given one's place.
    refreshed: Option<Token>,
    /// `(expires_at_seconds, issued_at_seconds)` of the most recently authenticated token on this client.
    token_issued_at: Option<(i64, i64)>,
    /// Optional reconnect policy used automatically by [`SequencerConnect::subscribe`] (`S-DEVNET-005`).
    reconnect_policy: Option<ReconnectPolicy>,
}

/// What a client needs to authenticate again by itself: who it is, the protocol versions it speaks, and how it signs the sequencer's challenge.
struct Reauth {
    member: String,
    synchronizer: String,
    protocol_versions: Vec<i32>,
    sign: Box<dyn Fn(&[u8]) -> Signature + Send + Sync>,
}

impl SequencerConnect {
    /// Connects to `http://host:port` (plaintext) or `https://host:port` (TLS verified against bundled WebPKI public roots)
    /// using [`SequencerTransportConfig::default`].
    pub fn connect(endpoint: &str) -> Result<Self, ConnectError> {
        Self::connect_with_config(endpoint, SequencerTransportConfig::default())
    }

    /// Connects to `https://host:port` over TLS (rustls) verified against bundled Mozilla WebPKI public roots.
    pub fn connect_tls_public(endpoint: &str) -> Result<Self, ConnectError> {
        Self::connect_with_config(
            endpoint,
            SequencerTransportConfig {
                tls: SequencerTlsConfig::PublicRoots { domain: None },
                ..SequencerTransportConfig::default()
            },
        )
    }

    /// Connects to `https://host:port` over TLS (rustls). `ca_pem` is the PEM of the certificate (chain) the server's certificate
    /// has to chain to, and `domain` the name the certificate has to be valid for (the server name of the handshake).
    ///
    /// [CANTON-NOTE: SEMANTICS] The sequencer's public API uses TLS when its config gives `public-api.tls` (a certificate chain and
    /// a private key); the client then has to trust that certificate (a custom CA, or public roots for a public CA). Only the **server** is
    /// authenticated this way: members still authenticate with the challenge-and-signature of [`SequencerConnect::authenticate`].
    pub fn connect_tls(endpoint: &str, ca_pem: &str, domain: &str) -> Result<Self, ConnectError> {
        Self::connect_with_config(
            endpoint,
            SequencerTransportConfig {
                tls: SequencerTlsConfig::CustomCa {
                    ca_pem: ca_pem.to_string(),
                    domain: domain.to_string(),
                    client_identity: None,
                },
                ..SequencerTransportConfig::default()
            },
        )
    }

    /// Connects to `https://host:port` over mutual TLS (rustls), presenting a client certificate and PKCS#8 private key.
    pub fn connect_mtls(
        endpoint: &str,
        ca_pem: &str,
        domain: &str,
        client_cert_pem: &str,
        client_key_pem: &str,
    ) -> Result<Self, ConnectError> {
        Self::connect_with_config(
            endpoint,
            SequencerTransportConfig {
                tls: SequencerTlsConfig::CustomCa {
                    ca_pem: ca_pem.to_string(),
                    domain: domain.to_string(),
                    client_identity: Some((
                        client_cert_pem.to_string(),
                        client_key_pem.to_string(),
                    )),
                },
                ..SequencerTransportConfig::default()
            },
        )
    }

    /// Connects to `endpoint` with explicit transport, TLS, keepalive, timeout, and message-size settings.
    pub fn connect_with_config(
        endpoint: &str,
        config: SequencerTransportConfig,
    ) -> Result<Self, ConnectError> {
        config.validate()?;
        let _ = validate_endpoint(endpoint, &config.tls)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|e| ConnectError::Transport(e.to_string()))?;
        let channel = connect_channel(&runtime, endpoint, &config)?;
        let max_decode = config.max_decoding_message_size;
        let unary_timeout = config.unary_timeout;
        Ok(Self {
            runtime,
            endpoint: endpoint.to_string(),
            transport_config: config,
            client: SequencerConnectServiceClient::new(channel.clone())
                .max_decoding_message_size(max_decode),
            authentication: SequencerAuthenticationServiceClient::new(channel.clone())
                .max_decoding_message_size(max_decode),
            service: SequencerServiceClient::new(channel.clone())
                .max_decoding_message_size(max_decode),
            api_info: canton_proto::com::digitalasset::canton::connection::v30::api_info_service_client::ApiInfoServiceClient::new(channel)
                .max_decoding_message_size(max_decode),
            unary_timeout,
            reauth: None,
            refreshed: None,
            token_issued_at: None,
            reconnect_policy: None,
        })
    }

    /// Re-establishes the underlying TCP/TLS/HTTP2 channel using the stored endpoint and [`SequencerTransportConfig`],
    /// replacing all four gRPC service stubs cleanly (`S-DEVNET-005`).
    pub fn reconnect(&mut self) -> Result<(), ConnectError> {
        let channel = connect_channel(&self.runtime, &self.endpoint, &self.transport_config)?;
        self.install_channel(channel);
        Ok(())
    }

    fn install_channel(&mut self, channel: Channel) {
        let max_decode = self.transport_config.max_decoding_message_size;
        self.client = SequencerConnectServiceClient::new(channel.clone())
            .max_decoding_message_size(max_decode);
        self.authentication = SequencerAuthenticationServiceClient::new(channel.clone())
            .max_decoding_message_size(max_decode);
        self.service =
            SequencerServiceClient::new(channel.clone()).max_decoding_message_size(max_decode);
        self.api_info = canton_proto::com::digitalasset::canton::connection::v30::api_info_service_client::ApiInfoServiceClient::new(channel)
            .max_decoding_message_size(max_decode);
    }

    /// Reconnects while observing cooperative `cancel` and an optional `deadline` (`RT-051`).
    fn reconnect_cancellable(
        &mut self,
        cancel: Option<&Arc<AtomicBool>>,
        deadline: Option<Instant>,
    ) -> CancelWait<Result<(), ConnectError>> {
        match connect_channel_cancellable(
            &self.runtime,
            &self.endpoint,
            &self.transport_config,
            cancel,
            deadline,
        ) {
            CancelWait::Completed(Ok(channel)) => {
                self.install_channel(channel);
                CancelWait::Completed(Ok(()))
            }
            CancelWait::Completed(Err(err)) => CancelWait::Completed(Err(err)),
            CancelWait::Cancelled => CancelWait::Cancelled,
            CancelWait::DeadlineExpired => CancelWait::DeadlineExpired,
        }
    }

    /// Configures the automatic reconnect/backoff policy used by [`SequencerConnect::subscribe`] (`S-DEVNET-005`).
    pub fn set_reconnect_policy(&mut self, policy: ReconnectPolicy) {
        self.reconnect_policy = Some(policy);
    }

    /// Returns the configured automatic reconnect policy, if any.
    pub fn reconnect_policy(&self) -> Option<&ReconnectPolicy> {
        self.reconnect_policy.as_ref()
    }

    fn unary_request<T>(&self, message: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(message);
        request.set_timeout(self.unary_timeout);
        request
    }

    fn unary_with_auth<T>(
        &self,
        message: T,
        member: &str,
        synchronizer_id: &str,
        token: Option<&Token>,
    ) -> Result<tonic::Request<T>, ConnectError> {
        let mut request = Self::with_auth(message, member, synchronizer_id, token)?;
        request.set_timeout(self.unary_timeout);
        Ok(request)
    }

    /// Second step: answers the challenge with a signature (see [`AuthKey::sign_challenge`]) and gets the member's token.
    pub fn authenticate(
        &mut self,
        member: &str,
        nonce: &[u8],
        signature: Signature,
    ) -> Result<Token, ConnectError> {
        // a token the caller asks for is the one it will use: the one this client got for itself is no longer wanted
        self.refreshed = None;
        self.token_issued_at = None;
        self.authenticate_for_reuse(member, nonce, signature)
    }

    fn authenticate_for_reuse(
        &mut self,
        member: &str,
        nonce: &[u8],
        signature: Signature,
    ) -> Result<Token, ConnectError> {
        let request = self.unary_request(AuthenticateRequest {
            member: member.to_string(),
            signature: Some(signature),
            nonce: nonce.to_vec(),
        });
        let r = run_unary(
            &self.runtime,
            self.unary_timeout,
            self.authentication.authenticate(request),
        )?;
        let expires_at_seconds = r.expires_at.map_or(0, |t| t.seconds);
        self.token_issued_at = Some((expires_at_seconds, current_unix_seconds()));
        Ok(Token {
            token: r.token,
            expires_at_seconds,
        })
    }

    /// First step of authenticating as `member` (`PAR::name::fingerprint`, ...): the sequencer's nonce and the fingerprints of the
    /// keys it will accept a signature from. The second step (`Authenticate`, signing the nonce) is not done here.
    pub fn challenge(&mut self, member: &str, versions: &[i32]) -> Result<Challenge, ConnectError> {
        let request = self.unary_request(ChallengeRequest {
            member: member.to_string(),
            member_protocol_versions: versions.to_vec(),
            client_version: concat!("canton-rs-", env!("CARGO_PKG_VERSION")).into(),
        });
        let r = run_unary(
            &self.runtime,
            self.unary_timeout,
            self.authentication.challenge(request),
        )?;
        Ok(Challenge {
            nonce: r.nonce,
            fingerprints: r.fingerprints,
        })
    }

    /// Offers `versions` (protocol major versions) and the minimum acceptable one.
    pub fn handshake(
        &mut self,
        versions: &[i32],
        minimum: Option<i32>,
    ) -> Result<Handshake, ConnectError> {
        let request = self.unary_request(HandshakeRequest {
            client_protocol_versions: versions.to_vec(),
            minimum_protocol_version: minimum,
            client_version: concat!("canton-rs-", env!("CARGO_PKG_VERSION")).into(),
        });
        let response = run_unary(
            &self.runtime,
            self.unary_timeout,
            self.client.handshake(request),
        )?;
        Ok(Handshake {
            server_protocol_version: response.server_protocol_version,
            success: response.value.is_some(),
        })
    }

    /// The name the endpoint gives itself (`ApiInfoService.GetApiInfo`): a participant calls it first, to learn which API it reached.
    pub fn api_name(&mut self) -> Result<String, ConnectError> {
        use canton_proto::com::digitalasset::canton::connection::v30::GetApiInfoRequest;
        let request = self.unary_request(GetApiInfoRequest {});
        Ok(run_unary(
            &self.runtime,
            self.unary_timeout,
            self.api_info.get_api_info(request),
        )?
        .name)
    }

    pub fn synchronizer_id(&mut self) -> Result<SynchronizerId, ConnectError> {
        let request = self.unary_request(GetSynchronizerIdRequest {});
        let r = run_unary(
            &self.runtime,
            self.unary_timeout,
            self.client.get_synchronizer_id(request),
        )?;
        Ok(SynchronizerId {
            physical_synchronizer_id: r.physical_synchronizer_id,
            sequencer_uid: r.sequencer_uid,
        })
    }

    /// The static synchronizer parameters, as the `Debug` text of the version the server chose (`v31` or `v32` of the
    /// message) together with which one it is.
    pub fn synchronizer_parameters(&mut self) -> Result<(String, String), ConnectError> {
        let request = self.unary_request(GetSynchronizerParametersRequest {});
        let r = run_unary(
            &self.runtime,
            self.unary_timeout,
            self.client.get_synchronizer_parameters(request),
        )?;
        match r.parameters {
            Some(Parameters::V31(p)) => Ok(("v31".into(), format!("{p:?}"))),
            Some(Parameters::V32(p)) => Ok(("v32".into(), format!("{p:?}"))),
            None => Err(ConnectError::Unexpected(
                "no parameters in the answer".into(),
            )),
        }
    }

    /// The schemes the synchronizer's static parameters require of a member (see [`crate::crypto_handshake`]).
    pub fn required_schemes(&mut self) -> Result<crate::crypto_handshake::Required, ConnectError> {
        use crate::crypto_handshake::required_schemes_of;
        let request = self.unary_request(GetSynchronizerParametersRequest {});
        let r = run_unary(
            &self.runtime,
            self.unary_timeout,
            self.client.get_synchronizer_parameters(request),
        )?;
        match r.parameters {
            Some(Parameters::V31(p)) => Ok(required_schemes_of!(&p)),
            Some(Parameters::V32(p)) => {
                let max_keys = p
                    .synchronizer_limits
                    .as_ref()
                    .and_then(|l| l.topology_limits.as_ref())
                    .map(|t| t.max_signing_keys_per_entity)
                    .filter(|&n| n > 0);
                Ok(required_schemes_of!(&p, max_keys))
            }
            None => Err(ConnectError::Unexpected(
                "no parameters in the answer".into(),
            )),
        }
    }

    fn with_auth<T>(
        message: T,
        member: &str,
        synchronizer_id: &str,
        token: Option<&Token>,
    ) -> Result<tonic::Request<T>, ConnectError> {
        use tonic::metadata::{AsciiMetadataValue, BinaryMetadataKey, BinaryMetadataValue};
        let mut request = tonic::Request::new(message);
        let ascii = |v: &str| {
            AsciiMetadataValue::try_from(v)
                .map_err(|e| ConnectError::Unexpected(format!("header value: {e}")))
        };
        request
            .metadata_mut()
            .insert("synchronizerid", ascii(synchronizer_id)?);
        request.metadata_mut().insert("memberid", ascii(member)?);
        if let Some(token) = token {
            request.metadata_mut().insert_bin(
                BinaryMetadataKey::from_bytes(b"authtoken-bin")
                    .map_err(|e| ConnectError::Unexpected(format!("header key: {e}")))?,
                BinaryMetadataValue::from_bytes(&token.token),
            );
        }
        Ok(request)
    }

    /// `SequencerConnectService.RegisterOnboardingTopologyTransactions`: tells the synchronizer who a new member is (its signed
    /// identity transactions), before the member authenticates.
    pub fn register_onboarding(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        transactions: Vec<
            canton_proto::com::digitalasset::canton::protocol::v30::SignedTopologyTransaction,
        >,
    ) -> Result<(), ConnectError> {
        // like `VerifyActive`, the call reads the member from the headers (no token: the member is not known yet)
        let request = self.unary_with_auth(
            RegisterOnboardingTopologyTransactionsRequest {
                topology_transactions: transactions,
            },
            member,
            synchronizer_id,
            None,
        )?;
        run_unary(
            &self.runtime,
            self.unary_timeout,
            self.client
                .register_onboarding_topology_transactions(request),
        )?;
        Ok(())
    }

    /// `SequencerService.DownloadTopologyStateForInit` (authenticated): the synchronizer's topology state as the stored form of
    /// each signed transaction with the time it became valid (microseconds since the epoch), in the order the sequencer sends.
    /// The hash of the topology state the sequencer would give `member` (`DownloadTopologyStateForInitHash`): what a participant compares
    /// the state it downloaded with.
    fn download_topology_state_hash_once(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        token: &Token,
    ) -> Result<Vec<u8>, ConnectError> {
        use canton_proto::com::digitalasset::canton::sequencer::api::v30::DownloadTopologyStateForInitHashRequest;
        let request = self.unary_with_auth(
            DownloadTopologyStateForInitHashRequest {
                member: member.to_string(),
            },
            member,
            synchronizer_id,
            Some(token),
        )?;
        Ok(run_unary(
            &self.runtime,
            self.unary_timeout,
            self.service.download_topology_state_for_init_hash(request),
        )?
        .topology_state_hash)
    }

    fn download_topology_state_once(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        token: &Token,
        rejected: Rejected,
    ) -> Result<Vec<(i64, Vec<u8>)>, ConnectError> {
        let request = Self::with_auth(
            DownloadTopologyStateForInitRequest {
                member: member.to_string(),
            },
            member,
            synchronizer_id,
            Some(token),
        )?;
        self.runtime
            .block_on(async {
                let mut stream = self
                    .service
                    .download_topology_state_for_init(request)
                    .await?
                    .into_inner();
                let mut out = Vec::new();
                while let Some(message) = stream.message().await? {
                    out.extend(served(
                        message
                            .topology_transactions
                            .map(|t| t.items)
                            .unwrap_or_default(),
                        rejected,
                    ));
                }
                Ok::<_, tonic::Status>(out)
            })
            .map_err(ConnectError::from)
    }

    /// `SequencerService.SendAsync` (authenticated): hands a signed submission request (see `sequencing_wire`) to the sequencer.
    /// An `Ok` only says the sequencer accepted the request for sequencing; the delivery arrives on a subscription.
    fn send_async_once(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        token: &Token,
        signed_submission_request: Vec<u8>,
    ) -> Result<(), ConnectError> {
        let request = self.unary_with_auth(
            SendAsyncRequest {
                signed_submission_request,
            },
            member,
            synchronizer_id,
            Some(token),
        )?;
        run_unary(
            &self.runtime,
            self.unary_timeout,
            self.service.send_async(request),
        )?;
        Ok(())
    }

    /// `SequencerService.AcknowledgeSigned` (authenticated): the member has read every event up to `signed_acknowledge_request`'s
    /// timestamp (see `sequencing_wire::signed_acknowledge_request`) and will not read them again, so the sequencer may forget them.
    fn acknowledge_signed_once(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        token: &Token,
        signed_acknowledge_request: Vec<u8>,
    ) -> Result<(), ConnectError> {
        use canton_proto::com::digitalasset::canton::sequencer::api::v30::AcknowledgeSignedRequest;
        let request = self.unary_with_auth(
            AcknowledgeSignedRequest {
                signed_acknowledge_request,
            },
            member,
            synchronizer_id,
            Some(token),
        )?;
        run_unary(
            &self.runtime,
            self.unary_timeout,
            self.service.acknowledge_signed(request),
        )?;
        Ok(())
    }

    /// `SequencerService.Subscribe` (authenticated): the events for `member` after `after_micros` (`None`: from the beginning),
    /// collected until `count` arrived or `wait` passed without reaching it. Each is the `signed_sequenced_event` bytes.
    fn subscribe_once(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        token: &Token,
        after_micros: Option<i64>,
        count: usize,
        wait: Duration,
    ) -> Result<Vec<Vec<u8>>, ConnectError> {
        let request = Self::with_auth(
            SubscriptionRequest {
                member: member.to_string(),
                timestamp: after_micros,
            },
            member,
            synchronizer_id,
            Some(token),
        )?;
        self.runtime
            .block_on(async {
                let deadline = tokio::time::Instant::now() + wait;
                // [CANTON-NOTE: WHY] The wait bounds the opening of the stream too, not only the reading of it. The official sequencer sends
                // the response headers with its first event, so while it has none the call does not return until the caller's deadline;
                // a node that read in 2 ms slices held its lock that long, and the first submission after an idle time waited for it
                // (measured on a Rust participant on the official 3.7.2 synchronizer: a create took 40 s, EQUAL-CONDITIONS step C3).
                let mut stream = match tokio::time::timeout_at(
                    deadline,
                    self.service.subscribe(request),
                )
                .await
                {
                    Ok(opened) => opened?.into_inner(),
                    Err(_) => return Ok(Vec::new()), // no event within the wait: the call is dropped, which cancels it
                };
                let mut out = Vec::new();
                while out.len() < count {
                    match tokio::time::timeout_at(deadline, stream.message()).await {
                        Ok(Ok(Some(m))) => out.push(m.signed_sequenced_event),
                        Ok(Ok(None)) => break,
                        Ok(Err(status)) => return Err(status),
                        Err(_) => break, // nothing more within the wait
                    }
                }
                Ok::<_, tonic::Status>(out)
            })
            .map_err(ConnectError::from)
    }

    /// `SequencerService.GetTime` (an authenticated service): the sequencer's own clock, as microseconds since the epoch
    /// (`None` while it is still initializing).
    /// The traffic state the sequencer keeps for `of` at `timestamp` (`GetTrafficStateForMember`), as the `Debug` text of the message.
    pub fn traffic_state(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        token: &Token,
        of: &str,
        timestamp: i64,
    ) -> Result<TrafficFigures, ConnectError> {
        use canton_proto::com::digitalasset::canton::sequencer::api::v30::GetTrafficStateForMemberRequest;
        let request = self.unary_with_auth(
            GetTrafficStateForMemberRequest {
                member: of.to_string(),
                timestamp,
            },
            member,
            synchronizer_id,
            Some(token),
        )?;
        let r = run_unary(
            &self.runtime,
            self.unary_timeout,
            self.service.get_traffic_state_for_member(request),
        )?;
        let t = r
            .traffic_state
            .ok_or_else(|| ConnectError::Unexpected("no traffic state".into()))?;
        Ok((
            t.extra_traffic_purchased,
            t.extra_traffic_consumed,
            t.base_traffic_remainder,
            t.last_consumed_cost,
            t.timestamp,
            t.serial,
        ))
    }

    fn sequencer_time_once(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        token: Option<&Token>,
    ) -> Result<Option<i64>, ConnectError> {
        let request = self.unary_with_auth(GetTimeRequest {}, member, synchronizer_id, token)?;
        let r = run_unary(
            &self.runtime,
            self.unary_timeout,
            self.service.get_time(request),
        )?;
        Ok(r.sequencing_timestamp)
    }

    /// `VerifyActive` as an authenticated member: the three headers the node's own clients send (`synchronizerId`, `memberId` and
    /// the binary `authToken-bin`).
    pub fn is_active_as(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        token: Option<&Token>,
    ) -> Result<bool, ConnectError> {
        let request =
            self.unary_with_auth(VerifyActiveRequest {}, member, synchronizer_id, token)?;
        let r = run_unary(
            &self.runtime,
            self.unary_timeout,
            self.client.verify_active(request),
        )?;
        Self::active_of(r)
    }

    pub fn is_active(&mut self) -> Result<bool, ConnectError> {
        let request = self.unary_request(VerifyActiveRequest {});
        let r = run_unary(
            &self.runtime,
            self.unary_timeout,
            self.client.verify_active(request),
        )?;
        Self::active_of(r)
    }

    fn active_of(
        r: canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_connect::VerifyActiveResponse,
    ) -> Result<bool, ConnectError> {
        r.value
            .map(|v| {
                use canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_connect::verify_active_response::Value;
                let Value::Success(s) = v;
                s.is_active
            })
            .ok_or_else(|| ConnectError::Unexpected("VerifyActive without a value".into()))
    }
}

impl SequencerConnect {
    /// Lets this client authenticate again **by itself** when the sequencer stops accepting its token (a sequencer that restarted keeps no
    /// tokens): `sign` signs the sequencer's challenge hash with the member's authentication key. A call the sequencer answers as
    /// unauthenticated then gets a new challenge, a new token and one more try; the new token replaces the one the caller holds.
    ///
    /// Advertises [`SUPPORTED_SEQUENCER_PROTOCOL_VERSIONS`] (`&[36, 37]`) during re-authentication.
    pub fn set_reauth(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        sign: Box<dyn Fn(&[u8]) -> Signature + Send + Sync>,
    ) {
        self.set_reauth_with_versions(
            member,
            synchronizer_id,
            SUPPORTED_SEQUENCER_PROTOCOL_VERSIONS.to_vec(),
            sign,
        );
    }

    /// Like [`SequencerConnect::set_reauth`], with an explicit list of sequencer protocol versions to advertise in `Challenge`.
    pub fn set_reauth_with_versions(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        protocol_versions: Vec<i32>,
        sign: Box<dyn Fn(&[u8]) -> Signature + Send + Sync>,
    ) {
        let versions = if protocol_versions.is_empty() {
            SUPPORTED_SEQUENCER_PROTOCOL_VERSIONS.to_vec()
        } else {
            protocol_versions
        };
        self.reauth = Some(Reauth {
            member: member.to_string(),
            synchronizer: synchronizer_id.to_string(),
            protocol_versions: versions,
            sign,
        });
    }

    /// Authenticates again as the member `set_reauth` was told about, and keeps the token as the one to use.
    fn refresh(&mut self) -> Result<Token, ConnectError> {
        match self.refresh_cancellable(None, None) {
            CancelWait::Completed(res) => res,
            CancelWait::Cancelled | CancelWait::DeadlineExpired => Err(ConnectError::Transport(
                "re-authentication cancelled unexpectedly".into(),
            )),
        }
    }

    /// Re-authenticates while bounding both `Challenge` and `Authenticate` RPCs against
    /// cooperative `cancel` and remaining `deadline` (`RT-051`).
    fn refresh_cancellable(
        &mut self,
        cancel: Option<&Arc<AtomicBool>>,
        deadline: Option<Instant>,
    ) -> CancelWait<Result<Token, ConnectError>> {
        let (member, synchronizer, protocol_versions) = match &self.reauth {
            Some(r) => (
                r.member.clone(),
                r.synchronizer.clone(),
                r.protocol_versions.clone(),
            ),
            None => {
                return CancelWait::Completed(Err(ConnectError::Unexpected(
                    "no way to authenticate again".into(),
                )))
            }
        };
        let challenge_req = self.unary_request(ChallengeRequest {
            member: member.clone(),
            member_protocol_versions: protocol_versions,
            client_version: concat!("canton-rs-", env!("CARGO_PKG_VERSION")).into(),
        });
        let challenge = match run_unary_cancellable(
            &self.runtime,
            self.unary_timeout,
            cancel,
            deadline,
            self.authentication.challenge(challenge_req),
        ) {
            CancelWait::Completed(Ok(r)) => Challenge {
                nonce: r.nonce,
                fingerprints: r.fingerprints,
            },
            CancelWait::Completed(Err(err)) => return CancelWait::Completed(Err(err)),
            CancelWait::Cancelled => return CancelWait::Cancelled,
            CancelWait::DeadlineExpired => return CancelWait::DeadlineExpired,
        };
        let hash = match AuthKey::challenge_hash(&challenge.nonce, &synchronizer) {
            Ok(h) => h,
            Err(e) => {
                return CancelWait::Completed(Err(ConnectError::Unexpected(format!(
                    "the challenge hash: {e:?}"
                ))))
            }
        };
        let signature = match &self.reauth {
            Some(r) => (r.sign)(&hash),
            None => {
                return CancelWait::Completed(Err(ConnectError::Unexpected(
                    "no way to authenticate again".into(),
                )))
            }
        };
        let auth_req = self.unary_request(AuthenticateRequest {
            member,
            signature: Some(signature),
            nonce: challenge.nonce,
        });
        match run_unary_cancellable(
            &self.runtime,
            self.unary_timeout,
            cancel,
            deadline,
            self.authentication.authenticate(auth_req),
        ) {
            CancelWait::Completed(Ok(r)) => {
                let token = Token {
                    token: r.token,
                    expires_at_seconds: r.expires_at.map_or(0, |t| t.seconds),
                };
                self.token_issued_at = Some((token.expires_at_seconds, current_unix_seconds()));
                self.refreshed = Some(token.clone());
                CancelWait::Completed(Ok(token))
            }
            CancelWait::Completed(Err(err)) => CancelWait::Completed(Err(err)),
            CancelWait::Cancelled => CancelWait::Cancelled,
            CancelWait::DeadlineExpired => CancelWait::DeadlineExpired,
        }
    }

    fn bounded_reauth_deadline(&self, deadline: Option<Instant>) -> Option<Instant> {
        compute_bounded_reauth_deadline(self.unary_timeout, deadline)
    }

    /// Proactively refreshes the active token once `>= 75%` of its known lifetime has elapsed so
    /// polling and unary RPCs avoid transient `UNAUTHENTICATED` rejections (`M-017`).
    fn maybe_proactive_refresh(
        &mut self,
        token: &Token,
        cancel: Option<&Arc<AtomicBool>>,
        deadline: Option<Instant>,
    ) -> Token {
        let current = self.refreshed.clone().unwrap_or_else(|| token.clone());
        let issued_at = self
            .token_issued_at
            .and_then(|(exp, issued)| (exp == current.expires_at_seconds).then_some(issued));
        if self.reauth.is_some()
            && should_proactively_refresh(&current, issued_at, current_unix_seconds())
        {
            let bounded = self.bounded_reauth_deadline(deadline);
            if let CancelWait::Completed(Ok(fresh)) = self.refresh_cancellable(cancel, bounded) {
                return fresh;
            }
        }
        current
    }

    /// Runs `call` with the token that is good now (the one this client got for itself, else the caller's),
    /// proactively refreshing near expiry and retrying once on `UNAUTHENTICATED`.
    fn authed<T>(
        &mut self,
        token: &Token,
        mut call: impl FnMut(&mut Self, &Token) -> Result<T, ConnectError>,
    ) -> Result<T, ConnectError> {
        let current = self.maybe_proactive_refresh(token, None, None);
        match call(self, &current) {
            Err(e) if self.reauth.is_some() && e.is_unauthenticated() => {
                let fresh = self.refresh()?;
                call(self, &fresh)
            }
            other => other,
        }
    }

    pub fn download_topology_state_hash(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        token: &Token,
    ) -> Result<Vec<u8>, ConnectError> {
        self.authed(token, |c, t| {
            c.download_topology_state_hash_once(member, synchronizer_id, t)
        })
    }

    pub fn download_topology_state(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        token: &Token,
    ) -> Result<Vec<(i64, Vec<u8>)>, ConnectError> {
        self.authed(token, |c, t| {
            c.download_topology_state_once(member, synchronizer_id, t, Rejected::Kept)
        })
    }

    /// The state a node starts to follow: [`SequencerConnect::download_topology_state`] without the transactions the synchronizer rejected
    /// (they carry a rejection reason and never took effect).
    pub fn download_topology_state_in_force(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        token: &Token,
    ) -> Result<Vec<(i64, Vec<u8>)>, ConnectError> {
        self.authed(token, |c, t| {
            c.download_topology_state_once(member, synchronizer_id, t, Rejected::Left)
        })
    }

    pub fn send_async(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        token: &Token,
        signed_submission_request: Vec<u8>,
    ) -> Result<(), ConnectError> {
        self.authed(token, |c, t| {
            c.send_async_once(
                member,
                synchronizer_id,
                t,
                signed_submission_request.clone(),
            )
        })
    }

    pub fn acknowledge_signed(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        token: &Token,
        signed_acknowledge_request: Vec<u8>,
    ) -> Result<(), ConnectError> {
        self.authed(token, |c, t| {
            c.acknowledge_signed_once(
                member,
                synchronizer_id,
                t,
                signed_acknowledge_request.clone(),
            )
        })
    }

    /// Subscribes to `SequencerService.Subscribe` with automatic transport reconnection, re-authentication,
    /// and lossless cursor resumption (`S-DEVNET-005`).
    ///
    /// [CANTON-NOTE: SEMANTICS] Each yielded `signed_sequenced_event` whose timestamp can be peeked
    /// advances `next_cursor = Some(ts.saturating_add(1))` and deduplicates any replayed event with
    /// `ts <= last_yielded_ts`. On a mid-stream transport drop (`h2 protocol error`, `Unavailable`,
    /// `Unknown` stream error) or `Unauthenticated` token expiry, the client backs off exponentially
    /// (bounded by `policy.max_retries` and cooperative `cancel`), rebuilds the HTTP/2+TLS channel with
    /// its stored [`SequencerTransportConfig`], re-runs `Challenge` + `Authenticate` when re-auth is
    /// configured, and resumes `Subscribe` from `next_cursor`.
    pub fn subscribe_resilient(
        &mut self,
        req: ResilientSubscribeRequest<'_>,
        mut on_event: impl FnMut(Vec<u8>) -> bool,
    ) -> Result<ResilientSubscribeOutcome, ConnectError> {
        req.policy.validate()?;

        enum StreamStep {
            Done,
            DeadlineExpired,
            Cancelled,
            Error(ConnectError),
        }

        let deadline = req.wait.map(|w| Instant::now() + w);
        let cancel_flag = req.cancel.as_ref().map(Arc::clone);
        let is_cancelled = || {
            cancel_flag
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
        };

        let mut next_cursor = req.after_micros;
        let mut last_yielded_ts: Option<i64> = None;
        let mut events_delivered: usize = 0;
        let mut reconnects: usize = 0;
        let mut consecutive_failures: usize = 0;
        let mut current_token = self.refreshed.clone().unwrap_or_else(|| req.token.clone());

        loop {
            if is_cancelled() {
                return Ok(ResilientSubscribeOutcome {
                    events_delivered,
                    reconnects,
                    next_cursor,
                    cancelled: true,
                });
            }
            if req.max_events.is_some_and(|max| events_delivered >= max) {
                return Ok(ResilientSubscribeOutcome {
                    events_delivered,
                    reconnects,
                    next_cursor,
                    cancelled: false,
                });
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Ok(ResilientSubscribeOutcome {
                    events_delivered,
                    reconnects,
                    next_cursor,
                    cancelled: false,
                });
            }

            current_token =
                self.maybe_proactive_refresh(&current_token, cancel_flag.as_ref(), deadline);

            let request = Self::with_auth(
                SubscriptionRequest {
                    member: req.member.to_string(),
                    timestamp: next_cursor,
                },
                req.member,
                req.synchronizer_id,
                Some(&current_token),
            )?;

            let step = {
                let remaining = deadline.map(|d| d.saturating_duration_since(Instant::now()));
                let cancel_inner = cancel_flag.as_ref().map(Arc::clone);
                let max_events = req.max_events;
                let service = &mut self.service;
                self.runtime.block_on(async {
                    let tokio_deadline = remaining.map(|r| tokio::time::Instant::now() + r);
                    let open_fut = service.subscribe(request);
                    tokio::pin!(open_fut);

                    let mut stream = loop {
                        if cancel_inner
                            .as_ref()
                            .is_some_and(|f| f.load(Ordering::Acquire))
                        {
                            return StreamStep::Cancelled;
                        }
                        let tick = match (tokio_deadline, cancel_inner.is_some()) {
                            (Some(dl), true) => Some(
                                dl.min(tokio::time::Instant::now() + Duration::from_millis(25)),
                            ),
                            (Some(dl), false) => Some(dl),
                            (None, true) => {
                                Some(tokio::time::Instant::now() + Duration::from_millis(25))
                            }
                            (None, false) => None,
                        };
                        match tick {
                            Some(t) => match tokio::time::timeout_at(t, &mut open_fut).await {
                                Ok(Ok(resp)) => break resp.into_inner(),
                                Ok(Err(status)) => {
                                    return StreamStep::Error(ConnectError::from(status));
                                }
                                Err(_) => {
                                    if tokio_deadline
                                        .is_some_and(|dl| tokio::time::Instant::now() >= dl)
                                    {
                                        return StreamStep::DeadlineExpired;
                                    }
                                }
                            },
                            None => match (&mut open_fut).await {
                                Ok(resp) => break resp.into_inner(),
                                Err(status) => {
                                    return StreamStep::Error(ConnectError::from(status));
                                }
                            },
                        }
                    };

                    loop {
                        if cancel_inner
                            .as_ref()
                            .is_some_and(|f| f.load(Ordering::Acquire))
                        {
                            return StreamStep::Cancelled;
                        }
                        if max_events.is_some_and(|max| events_delivered >= max) {
                            return StreamStep::Done;
                        }
                        if tokio_deadline.is_some_and(|dl| tokio::time::Instant::now() >= dl) {
                            return StreamStep::DeadlineExpired;
                        }
                        let next_fut = stream.message();
                        tokio::pin!(next_fut);
                        let msg_res = loop {
                            if cancel_inner
                                .as_ref()
                                .is_some_and(|f| f.load(Ordering::Acquire))
                            {
                                return StreamStep::Cancelled;
                            }
                            let tick = match (tokio_deadline, cancel_inner.is_some()) {
                                (Some(dl), true) => Some(
                                    dl.min(tokio::time::Instant::now() + Duration::from_millis(25)),
                                ),
                                (Some(dl), false) => Some(dl),
                                (None, true) => {
                                    Some(tokio::time::Instant::now() + Duration::from_millis(25))
                                }
                                (None, false) => None,
                            };
                            match tick {
                                Some(t) => match tokio::time::timeout_at(t, &mut next_fut).await {
                                    Ok(res) => break res,
                                    Err(_) => {
                                        if tokio_deadline
                                            .is_some_and(|dl| tokio::time::Instant::now() >= dl)
                                        {
                                            return StreamStep::DeadlineExpired;
                                        }
                                    }
                                },
                                None => break (&mut next_fut).await,
                            }
                        };
                        match msg_res {
                            Ok(Some(m)) => {
                                let raw = m.signed_sequenced_event;
                                let ts = crate::sequencing_wire::peek_delivered_timestamp(&raw);
                                if let (Some(ts), Some(prev_ts)) = (ts, last_yielded_ts) {
                                    if ts <= prev_ts {
                                        continue;
                                    }
                                }
                                if let Some(ts) = ts {
                                    last_yielded_ts = Some(ts);
                                    next_cursor = Some(ts.saturating_add(1));
                                }
                                consecutive_failures = 0;
                                events_delivered += 1;
                                let keep_going = on_event(raw);
                                if !keep_going
                                    || max_events.is_some_and(|max| events_delivered >= max)
                                {
                                    return StreamStep::Done;
                                }
                            }
                            Ok(None) => return StreamStep::Done,
                            Err(status) => return StreamStep::Error(ConnectError::from(status)),
                        }
                    }
                })
            };

            match step {
                StreamStep::Done | StreamStep::DeadlineExpired => {
                    return Ok(ResilientSubscribeOutcome {
                        events_delivered,
                        reconnects,
                        next_cursor,
                        cancelled: false,
                    });
                }
                StreamStep::Cancelled => {
                    return Ok(ResilientSubscribeOutcome {
                        events_delivered,
                        reconnects,
                        next_cursor,
                        cancelled: true,
                    });
                }
                StreamStep::Error(mut err) => loop {
                    let recoverable = if err.is_unauthenticated() {
                        self.reauth.is_some()
                    } else {
                        err.is_reconnectable()
                    };
                    if !recoverable || consecutive_failures >= req.policy.max_retries {
                        return Err(err);
                    }
                    // [CANTON-NOTE: SEMANTICS] A single `UNAUTHENTICATED` (token expiry or
                    // sequencer restart) must re-authenticate immediately without sleeping so short
                    // `READ_SLICE` polls recover before setting `board.poll_error` / `/readyz` 503 (`M-017`).
                    // Subsequent failures keep exponential backoff to avoid retry storms.
                    let skip_backoff = err.is_unauthenticated() && consecutive_failures == 0;
                    let delay = req.policy.backoff_for_attempt(consecutive_failures);
                    consecutive_failures += 1;
                    if !skip_backoff {
                        let sleep_until = Instant::now() + delay;
                        while Instant::now() < sleep_until {
                            if is_cancelled() {
                                return Ok(ResilientSubscribeOutcome {
                                    events_delivered,
                                    reconnects,
                                    next_cursor,
                                    cancelled: true,
                                });
                            }
                            if deadline.is_some_and(|d| Instant::now() >= d) {
                                if events_delivered > 0 {
                                    return Ok(ResilientSubscribeOutcome {
                                        events_delivered,
                                        reconnects,
                                        next_cursor,
                                        cancelled: false,
                                    });
                                }
                                return Err(err);
                            }
                            let mut step_sleep = sleep_until
                                .saturating_duration_since(Instant::now())
                                .min(Duration::from_millis(25));
                            if let Some(d) = deadline {
                                step_sleep =
                                    step_sleep.min(d.saturating_duration_since(Instant::now()));
                            }
                            if !step_sleep.is_zero() {
                                std::thread::sleep(step_sleep);
                            }
                        }
                    }

                    if !err.is_unauthenticated() {
                        match self.reconnect_cancellable(cancel_flag.as_ref(), deadline) {
                            CancelWait::Completed(Ok(())) => {}
                            CancelWait::Completed(Err(reconnect_err)) => {
                                err = reconnect_err;
                                continue;
                            }
                            CancelWait::Cancelled => {
                                return Ok(ResilientSubscribeOutcome {
                                    events_delivered,
                                    reconnects,
                                    next_cursor,
                                    cancelled: true,
                                });
                            }
                            CancelWait::DeadlineExpired => {
                                if events_delivered > 0 {
                                    return Ok(ResilientSubscribeOutcome {
                                        events_delivered,
                                        reconnects,
                                        next_cursor,
                                        cancelled: false,
                                    });
                                }
                                return Err(err);
                            }
                        }
                    }
                    if self.reauth.is_some() {
                        let auth_deadline = if skip_backoff {
                            self.bounded_reauth_deadline(deadline)
                        } else {
                            deadline
                        };
                        match self.refresh_cancellable(cancel_flag.as_ref(), auth_deadline) {
                            CancelWait::Completed(Ok(fresh)) => current_token = fresh,
                            CancelWait::Completed(Err(auth_err)) => {
                                if auth_err.is_reconnectable() {
                                    err = auth_err;
                                    continue;
                                }
                                return Err(auth_err);
                            }
                            CancelWait::Cancelled => {
                                return Ok(ResilientSubscribeOutcome {
                                    events_delivered,
                                    reconnects,
                                    next_cursor,
                                    cancelled: true,
                                });
                            }
                            CancelWait::DeadlineExpired => {
                                if events_delivered > 0 {
                                    return Ok(ResilientSubscribeOutcome {
                                        events_delivered,
                                        reconnects,
                                        next_cursor,
                                        cancelled: false,
                                    });
                                }
                                return Err(err);
                            }
                        }
                    }
                    reconnects += 1;
                    break;
                },
            }
        }
    }

    pub fn subscribe(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        token: &Token,
        after_micros: Option<i64>,
        count: usize,
        wait: Duration,
    ) -> Result<Vec<Vec<u8>>, ConnectError> {
        if let Some(policy) = self.reconnect_policy.clone() {
            let mut out = Vec::with_capacity(count.min(64));
            let _ = self.subscribe_resilient(
                ResilientSubscribeRequest {
                    member,
                    synchronizer_id,
                    token,
                    after_micros,
                    max_events: Some(count),
                    wait: Some(wait),
                    policy,
                    cancel: None,
                },
                |ev| {
                    out.push(ev);
                    out.len() < count
                },
            )?;
            return Ok(out);
        }
        self.authed(token, |c, t| {
            c.subscribe_once(member, synchronizer_id, t, after_micros, count, wait)
        })
    }

    pub fn sequencer_time(
        &mut self,
        member: &str,
        synchronizer_id: &str,
        token: Option<&Token>,
    ) -> Result<Option<i64>, ConnectError> {
        match token {
            Some(token) => self.authed(token, |c, t| {
                c.sequencer_time_once(member, synchronizer_id, Some(t))
            }),
            None => self.sequencer_time_once(member, synchronizer_id, None),
        }
    }
}

/// What a download does with the transactions the synchronizer rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rejected {
    /// Kept: the download is what the sequencer serves, the transactions `DownloadTopologyStateForInitHash` hashes.
    Kept,
    /// Left out: a rejected transaction never took effect, so the state a node follows does not have it.
    Left,
}

/// The downloaded transactions `(valid from, stored bytes)`, with or without the rejected ones (see [`Rejected`]).
fn served(
    items: Vec<
        canton_proto::com::digitalasset::canton::topology::admin::v30::topology_transactions::Item,
    >,
    rejected: Rejected,
) -> impl Iterator<Item = (i64, Vec<u8>)> {
    items
        .into_iter()
        .filter(move |item| rejected == Rejected::Kept || item.rejection_reason.is_none())
        .map(|item| {
            let valid_from = item
                .valid_from
                .map_or(0, |t| t.seconds * 1_000_000 + i64::from(t.nanos) / 1_000);
            (valid_from, item.transaction)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology_wire::Ed25519Key;
    use std::time::Instant;

    /// T-6: a rejected transaction of a downloaded state is not part of it.
    #[test]
    fn a_rejected_transaction_is_left_out_of_the_downloaded_state() {
        use canton_proto::com::digitalasset::canton::topology::admin::v30::topology_transactions::Item;
        let item = |bytes: u8, rejection_reason: Option<&str>| Item {
            transaction: vec![bytes],
            rejection_reason: rejection_reason.map(str::to_string),
            ..Default::default()
        };
        let items = || vec![item(1, None), item(2, Some("NotAuthorized")), item(3, None)];
        let in_force: Vec<(i64, Vec<u8>)> = served(items(), Rejected::Left).collect();
        assert_eq!(in_force, vec![(0, vec![1]), (0, vec![3])]);
        // what the sequencer serves and hashes keeps it
        assert_eq!(served(items(), Rejected::Kept).count(), 3);
    }

    /// [CANTON-NOTE: WHY] The official sequencer answers a subscription with no event to deliver only when its channel deadline ends (it sends
    /// the response headers with the first event), so the wait of `subscribe_once` has to cover the opening of the stream as well. A server that
    /// accepts the connection and never answers stands in for it: the call must give the stream back on time with nothing, not hold the node
    /// for the channel's 30 s (U-43: a create on a Rust participant took 40 s on the official 3.7.2 synchronizer).
    #[test]
    fn a_subscription_that_is_never_answered_ends_with_the_wait() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            // accept and keep every connection open without a byte of answer
            let mut held = Vec::new();
            for stream in listener.incoming().flatten() {
                held.push(stream);
            }
        });
        let mut client = SequencerConnect::connect(&format!("http://127.0.0.1:{port}"))
            .expect("the connection is made lazily");
        let token = Token {
            token: vec![1],
            expires_at_seconds: i64::MAX,
        };
        let started = Instant::now();
        let events = client
            .subscribe_once(
                "PAR::p::1220",
                "sync::1220",
                &token,
                Some(1),
                1,
                Duration::from_millis(300),
            )
            .expect("an empty wait is not an error");
        assert!(events.is_empty());
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the wait of 300 ms took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn transport_config_defaults_are_devnet_ready() {
        let cfg = SequencerTransportConfig::default();
        assert_eq!(cfg.connect_timeout, DEFAULT_CONNECT_TIMEOUT);
        assert_eq!(cfg.unary_timeout, DEFAULT_UNARY_TIMEOUT);
        assert_eq!(
            cfg.http2_keep_alive_interval,
            Some(DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL)
        );
        assert_eq!(
            cfg.http2_keep_alive_timeout,
            DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT
        );
        assert!(cfg.keep_alive_while_idle);
        assert_eq!(
            cfg.max_decoding_message_size,
            DEFAULT_MAX_DECODING_MESSAGE_SIZE
        );
        assert_eq!(cfg.tls, SequencerTlsConfig::Auto);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn transport_config_rejects_zero_timeouts_and_limits() {
        let cases: [(&str, SequencerTransportConfig); 8] = [
            (
                "zero connect_timeout",
                SequencerTransportConfig {
                    connect_timeout: Duration::ZERO,
                    ..SequencerTransportConfig::default()
                },
            ),
            (
                "zero unary_timeout",
                SequencerTransportConfig {
                    unary_timeout: Duration::ZERO,
                    ..SequencerTransportConfig::default()
                },
            ),
            (
                "zero max_decoding_message_size",
                SequencerTransportConfig {
                    max_decoding_message_size: 0,
                    ..SequencerTransportConfig::default()
                },
            ),
            (
                "zero http2_keep_alive_interval",
                SequencerTransportConfig {
                    http2_keep_alive_interval: Some(Duration::ZERO),
                    ..SequencerTransportConfig::default()
                },
            ),
            (
                "zero http2_keep_alive_timeout when enabled",
                SequencerTransportConfig {
                    http2_keep_alive_interval: Some(Duration::from_secs(10)),
                    http2_keep_alive_timeout: Duration::ZERO,
                    ..SequencerTransportConfig::default()
                },
            ),
            (
                "empty custom CA PEM",
                SequencerTransportConfig {
                    tls: SequencerTlsConfig::CustomCa {
                        ca_pem: "   ".into(),
                        domain: "localhost".into(),
                        client_identity: None,
                    },
                    ..SequencerTransportConfig::default()
                },
            ),
            (
                "empty custom CA domain",
                SequencerTransportConfig {
                    tls: SequencerTlsConfig::CustomCa {
                        ca_pem: "-----BEGIN CERTIFICATE-----".into(),
                        domain: "".into(),
                        client_identity: None,
                    },
                    ..SequencerTransportConfig::default()
                },
            ),
            (
                "empty public roots domain override",
                SequencerTransportConfig {
                    tls: SequencerTlsConfig::PublicRoots {
                        domain: Some(" ".into()),
                    },
                    ..SequencerTransportConfig::default()
                },
            ),
        ];
        for (label, cfg) in cases {
            assert!(cfg.validate().is_err(), "{label} must fail validation");
            assert!(
                SequencerConnect::connect_with_config("https://localhost:443", cfg).is_err(),
                "{label} must fail connect_with_config"
            );
        }
        // Keepalive disabled allows zero keepalive timeout because keepalive is off.
        let disabled_ka = SequencerTransportConfig {
            http2_keep_alive_interval: None,
            http2_keep_alive_timeout: Duration::ZERO,
            ..SequencerTransportConfig::default()
        };
        assert!(disabled_ka.validate().is_ok());
    }

    #[test]
    fn endpoint_validation_enforces_scheme_host_and_tls_compatibility() {
        assert!(!validate_endpoint("http://127.0.0.1:5000", &SequencerTlsConfig::Auto).unwrap());
        assert!(
            validate_endpoint("https://seq.devnet.example:443", &SequencerTlsConfig::Auto).unwrap()
        );
        assert!(validate_endpoint(
            "https://seq.devnet.example:443",
            &SequencerTlsConfig::PublicRoots { domain: None }
        )
        .unwrap());

        for bad in [
            "",
            "not a uri",
            "ftp://seq.example:443",
            "seq.example:443",
            "http://",
            "https://",
        ] {
            assert!(
                validate_endpoint(bad, &SequencerTlsConfig::Auto).is_err(),
                "invalid endpoint '{bad}' must be rejected"
            );
        }

        // PublicRoots and CustomCa reject plaintext http:// endpoints.
        assert!(validate_endpoint(
            "http://127.0.0.1:5000",
            &SequencerTlsConfig::PublicRoots { domain: None }
        )
        .is_err());
        assert!(validate_endpoint(
            "http://127.0.0.1:5000",
            &SequencerTlsConfig::CustomCa {
                ca_pem: "pem".into(),
                domain: "localhost".into(),
                client_identity: None,
            }
        )
        .is_err());
        assert!(SequencerConnect::connect_tls_public("http://127.0.0.1:5000").is_err());
    }

    #[test]
    fn public_roots_tls_config_builds_cleanly_for_https_endpoint() {
        let cfg = build_client_tls_config(true, &SequencerTlsConfig::PublicRoots { domain: None })
            .expect("public roots TLS config");
        let ep = Channel::from_shared("https://sequencer.devnet.example:443".to_string())
            .expect("valid uri")
            .tls_config(cfg);
        assert!(ep.is_ok(), "webpki-roots TLS connector must build cleanly");

        let auto_https = build_client_tls_config(true, &SequencerTlsConfig::Auto)
            .expect("auto https must enable TLS");
        assert!(
            Channel::from_shared("https://sequencer.devnet.example:443".to_string())
                .expect("valid uri")
                .tls_config(auto_https)
                .is_ok()
        );
        assert!(build_client_tls_config(false, &SequencerTlsConfig::Auto).is_none());
    }

    #[test]
    fn reconnect_policy_validation_and_exponential_backoff_bounds() {
        assert_eq!(SUPPORTED_SEQUENCER_PROTOCOL_VERSIONS, &[36, 37]);

        let default = ReconnectPolicy::default();
        assert!(default.validate().is_ok());

        // Zero retries is valid even with zero initial_backoff.
        let disabled = ReconnectPolicy {
            max_retries: 0,
            initial_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
            jitter_percent: 0,
        };
        assert!(disabled.validate().is_ok());

        // Invalid configs fail validation upfront.
        for bad in [
            ReconnectPolicy {
                max_retries: 3,
                initial_backoff: Duration::ZERO,
                max_backoff: Duration::from_secs(1),
                jitter_percent: 0,
            },
            ReconnectPolicy {
                max_retries: 3,
                initial_backoff: Duration::from_secs(5),
                max_backoff: Duration::from_secs(1),
                jitter_percent: 0,
            },
            ReconnectPolicy {
                max_retries: 3,
                initial_backoff: Duration::from_millis(50),
                max_backoff: Duration::from_secs(1),
                jitter_percent: 101,
            },
        ] {
            assert!(bad.validate().is_err());
        }

        // Deterministic backoff (jitter_percent = 0) doubles and caps at max_backoff.
        let det = ReconnectPolicy {
            max_retries: 5,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(350),
            jitter_percent: 0,
        };
        assert_eq!(det.backoff_for_attempt(0), Duration::from_millis(100));
        assert_eq!(det.backoff_for_attempt(1), Duration::from_millis(200));
        assert_eq!(det.backoff_for_attempt(2), Duration::from_millis(350));
        assert_eq!(det.backoff_for_attempt(10), Duration::from_millis(350));

        // Jittered backoff stays within [base, min(base * (1 + jitter%), max_backoff)].
        let jittered = ReconnectPolicy {
            max_retries: 5,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(250),
            jitter_percent: 50,
        };
        for attempt in 0..6 {
            let d = jittered.backoff_for_attempt(attempt);
            assert!(d <= jittered.max_backoff);
            assert!(d >= jittered.initial_backoff);
        }
    }

    #[test]
    fn connect_error_classifies_reconnectable_vs_terminal_errors() {
        assert!(ConnectError::Transport("connection refused".into()).is_reconnectable());
        assert!(ConnectError::from(tonic::Status::unavailable("server down")).is_reconnectable());
        assert!(ConnectError::from(tonic::Status::unauthenticated("expired")).is_reconnectable());
        assert!(ConnectError::from(tonic::Status::unknown("h2 protocol error")).is_reconnectable());
        assert!(ConnectError::from(tonic::Status::internal(
            "error reading a body from connection: broken pipe"
        ))
        .is_reconnectable());
        assert!(ConnectError::from(tonic::Status::cancelled("shutdown")).is_reconnectable());

        // Terminal protocol/validation errors must NOT trigger blind retries.
        assert!(
            !ConnectError::from(tonic::Status::invalid_argument("bad cursor")).is_reconnectable()
        );
        assert!(
            !ConnectError::from(tonic::Status::permission_denied("forbidden")).is_reconnectable()
        );
        assert!(
            !ConnectError::from(tonic::Status::out_of_range("message too large"))
                .is_reconnectable()
        );
        assert!(!ConnectError::Unexpected("bad response".into()).is_reconnectable());
    }

    #[test]
    fn proactive_refresh_triggers_at_75_percent_and_skips_sentinels_and_unknown_issuance() {
        let sentinel_zero = Token {
            token: vec![1],
            expires_at_seconds: 0,
        };
        let sentinel_neg = Token {
            token: vec![1],
            expires_at_seconds: -5,
        };
        let sentinel_max = Token {
            token: vec![1],
            expires_at_seconds: i64::MAX,
        };
        assert!(!should_proactively_refresh(&sentinel_zero, Some(0), 1000));
        assert!(!should_proactively_refresh(&sentinel_neg, Some(-10), 1000));
        assert!(!should_proactively_refresh(
            &sentinel_max,
            Some(100),
            1_000_000
        ));

        // Caller-supplied external/mock tokens with unknown issuance do not pre-refresh.
        let tok_100 = Token {
            token: vec![1],
            expires_at_seconds: 1100,
        };
        assert!(!should_proactively_refresh(&tok_100, None, 1090));
        assert!(!should_proactively_refresh(&tok_100, None, 2000));

        // Known 100s lifetime refreshes at >= 75% elapsed (1075s).
        assert!(!should_proactively_refresh(&tok_100, Some(1000), 1000));
        assert!(!should_proactively_refresh(&tok_100, Some(1000), 1074));
        assert!(should_proactively_refresh(&tok_100, Some(1000), 1075));
        assert!(should_proactively_refresh(&tok_100, Some(1000), 1099));
        assert!(should_proactively_refresh(&tok_100, Some(1000), 1200));

        // Short 2s TTL refreshes at >= 1s; 1s TTL does not self-trigger at issuance second.
        let tok_2 = Token {
            token: vec![1],
            expires_at_seconds: 1002,
        };
        assert!(!should_proactively_refresh(&tok_2, Some(1000), 1000));
        assert!(should_proactively_refresh(&tok_2, Some(1000), 1001));

        let tok_1 = Token {
            token: vec![1],
            expires_at_seconds: 1001,
        };
        assert!(!should_proactively_refresh(&tok_1, Some(1000), 1000));
        assert!(should_proactively_refresh(&tok_1, Some(1000), 1001));

        // Zero or inverted TTL does not trigger.
        assert!(!should_proactively_refresh(&tok_1, Some(1001), 1001));
        assert!(!should_proactively_refresh(&tok_1, Some(1005), 1005));
    }

    #[test]
    fn bounded_reauth_deadline_extends_short_poll_slice_without_changing_long_or_none() {
        assert!(compute_bounded_reauth_deadline(Duration::from_secs(30), None).is_none());

        let now = Instant::now();
        let short = compute_bounded_reauth_deadline(
            Duration::from_secs(30),
            Some(now + Duration::from_millis(2)),
        )
        .expect("bounded short deadline");
        let delta = short.saturating_duration_since(now);
        assert!(
            delta >= Duration::from_millis(450) && delta <= Duration::from_millis(650),
            "expected ~500ms floor for 2ms poll slice, got {delta:?}"
        );

        let long_in = now + Duration::from_secs(5);
        let long_out = compute_bounded_reauth_deadline(Duration::from_secs(30), Some(long_in))
            .expect("long deadline");
        assert_eq!(long_out, long_in);
    }

    #[derive(Clone)]
    struct MockAuthSeqState {
        valid_token: Arc<std::sync::Mutex<Vec<u8>>>,
        next_token_seq: Arc<std::sync::atomic::AtomicUsize>,
        ttl_seconds: i64,
        auth_calls: Arc<std::sync::atomic::AtomicUsize>,
        unauth_rejections: Arc<std::sync::atomic::AtomicUsize>,
        subscribe_calls: Arc<std::sync::atomic::AtomicUsize>,
        reject_first_subscribe: Arc<AtomicBool>,
        reject_all_subscribes_unauth: Arc<AtomicBool>,
    }

    #[tonic::async_trait]
    impl canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_authentication_service_server::SequencerAuthenticationService for MockAuthSeqState {
        async fn challenge(
            &self,
            _request: tonic::Request<ChallengeRequest>,
        ) -> Result<tonic::Response<canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_authentication::ChallengeResponse>, tonic::Status> {
            Ok(tonic::Response::new(
                canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_authentication::ChallengeResponse {
                    nonce: vec![9, 9, 9, 9],
                    fingerprints: vec!["fp-test".to_string()],
                },
            ))
        }

        async fn authenticate(
            &self,
            _request: tonic::Request<AuthenticateRequest>,
        ) -> Result<tonic::Response<canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_authentication::AuthenticateResponse>, tonic::Status> {
            self.auth_calls.fetch_add(1, Ordering::SeqCst);
            let seq = self.next_token_seq.fetch_add(1, Ordering::SeqCst) + 1;
            let new_tok = vec![u8::try_from(seq).unwrap_or(255); 4];
            *self
                .valid_token
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = new_tok.clone();
            let exp = current_unix_seconds().saturating_add(self.ttl_seconds);
            Ok(tonic::Response::new(
                canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_authentication::AuthenticateResponse {
                    token: new_tok,
                    expires_at: Some(prost_types::Timestamp {
                        seconds: exp,
                        nanos: 0,
                    }),
                },
            ))
        }

        async fn logout(
            &self,
            _request: tonic::Request<canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_authentication::LogoutRequest>,
        ) -> Result<tonic::Response<canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_authentication::LogoutResponse>, tonic::Status> {
            Ok(tonic::Response::new(
                canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_authentication::LogoutResponse {},
            ))
        }
    }

    type MockSubStream = std::pin::Pin<
        Box<
            dyn tokio_stream::Stream<
                    Item = Result<
                        canton_proto::com::digitalasset::canton::sequencer::api::v30::SubscriptionResponse,
                        tonic::Status,
                    >,
                > + Send,
        >,
    >;

    #[tonic::async_trait]
    impl canton_proto::com::digitalasset::canton::sequencer::api::v30::sequencer_service_server::SequencerService for MockAuthSeqState {
        async fn get_time(
            &self,
            request: tonic::Request<GetTimeRequest>,
        ) -> Result<tonic::Response<canton_proto::com::digitalasset::canton::sequencer::api::v30::GetTimeResponse>, tonic::Status> {
            let got = request
                .metadata()
                .get_bin("authtoken-bin")
                .and_then(|v| v.to_bytes().ok())
                .map(|b| b.to_vec())
                .unwrap_or_default();
            let expected = self
                .valid_token
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if got != expected {
                self.unauth_rejections.fetch_add(1, Ordering::SeqCst);
                return Err(tonic::Status::unauthenticated(
                    "The request does not have valid authentication credentials",
                ));
            }
            Ok(tonic::Response::new(
                canton_proto::com::digitalasset::canton::sequencer::api::v30::GetTimeResponse {
                    sequencing_timestamp: Some(42_000),
                },
            ))
        }

        async fn get_traffic_state_for_member(
            &self,
            _request: tonic::Request<canton_proto::com::digitalasset::canton::sequencer::api::v30::GetTrafficStateForMemberRequest>,
        ) -> Result<tonic::Response<canton_proto::com::digitalasset::canton::sequencer::api::v30::GetTrafficStateForMemberResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }

        async fn send_async(
            &self,
            _request: tonic::Request<SendAsyncRequest>,
        ) -> Result<tonic::Response<canton_proto::com::digitalasset::canton::sequencer::api::v30::SendAsyncResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }

        type SubscribeStream = MockSubStream;

        async fn subscribe(
            &self,
            _request: tonic::Request<SubscriptionRequest>,
        ) -> Result<tonic::Response<Self::SubscribeStream>, tonic::Status> {
            self.subscribe_calls.fetch_add(1, Ordering::SeqCst);
            if self.reject_all_subscribes_unauth.load(Ordering::SeqCst)
                || self.reject_first_subscribe.swap(false, Ordering::SeqCst)
            {
                self.unauth_rejections.fetch_add(1, Ordering::SeqCst);
                return Err(tonic::Status::unauthenticated(
                    "The request does not have valid authentication credentials",
                ));
            }
            let stream = tokio_stream::pending();
            Ok(tonic::Response::new(Box::pin(stream)))
        }

        async fn acknowledge_signed(
            &self,
            _request: tonic::Request<canton_proto::com::digitalasset::canton::sequencer::api::v30::AcknowledgeSignedRequest>,
        ) -> Result<tonic::Response<canton_proto::com::digitalasset::canton::sequencer::api::v30::AcknowledgeSignedResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }

        type DownloadTopologyStateForInitStream = std::pin::Pin<
            Box<
                dyn tokio_stream::Stream<
                        Item = Result<
                            canton_proto::com::digitalasset::canton::sequencer::api::v30::DownloadTopologyStateForInitResponse,
                            tonic::Status,
                        >,
                    > + Send,
            >,
        >;

        async fn download_topology_state_for_init(
            &self,
            _request: tonic::Request<DownloadTopologyStateForInitRequest>,
        ) -> Result<tonic::Response<Self::DownloadTopologyStateForInitStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }

        async fn download_topology_state_for_init_hash(
            &self,
            _request: tonic::Request<canton_proto::com::digitalasset::canton::sequencer::api::v30::DownloadTopologyStateForInitHashRequest>,
        ) -> Result<tonic::Response<canton_proto::com::digitalasset::canton::sequencer::api::v30::DownloadTopologyStateForInitHashResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
    }

    fn spawn_mock_auth_seq(
        state: MockAuthSeqState,
    ) -> (u16, Arc<tokio::sync::Notify>, std::thread::JoinHandle<()>) {
        use canton_proto::com::digitalasset::canton::sequencer::api::v30::{
            sequencer_authentication_service_server::SequencerAuthenticationServiceServer,
            sequencer_service_server::SequencerServiceServer,
        };
        let shutdown = Arc::new(tokio::sync::Notify::new());
        let shutdown_bg = Arc::clone(&shutdown);
        let (port_tx, port_rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build mock tokio rt");
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind mock sequencer");
                let port = listener.local_addr().expect("mock addr").port();
                let _ = port_tx.send(port);
                let _ = tonic::transport::Server::builder()
                    .add_service(SequencerAuthenticationServiceServer::new(state.clone()))
                    .add_service(SequencerServiceServer::new(state))
                    .serve_with_incoming_shutdown(
                        tokio_stream::wrappers::TcpListenerStream::new(listener),
                        async move { shutdown_bg.notified().await },
                    )
                    .await;
            });
        });
        let port = port_rx.recv().expect("mock port");
        (port, shutdown, handle)
    }

    #[test]
    fn proactive_refresh_and_first_attempt_unauth_skip_backoff_preserve_readiness() {
        let state = MockAuthSeqState {
            valid_token: Arc::new(std::sync::Mutex::new(Vec::new())),
            next_token_seq: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            ttl_seconds: 3,
            auth_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            unauth_rejections: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            subscribe_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            reject_first_subscribe: Arc::new(AtomicBool::new(false)),
            reject_all_subscribes_unauth: Arc::new(AtomicBool::new(false)),
        };
        let (port, shutdown, handle) = spawn_mock_auth_seq(state.clone());

        let url = format!("http://127.0.0.1:{port}");
        let mut client = SequencerConnect::connect(&url).expect("connect mock sequencer");
        let auth_key = Ed25519Key::from_seed([7u8; 32]);
        let seed = auth_key.seed();
        client.set_reauth(
            "PAR::p1::1220test",
            "mysync::1220test::37-0",
            Box::new(move |hash| Ed25519Key::from_seed(seed).sign_bytes(hash)),
        );

        let challenge = client
            .challenge("PAR::p1::1220test", &[37])
            .expect("challenge");
        let hash = AuthKey::challenge_hash(&challenge.nonce, "mysync::1220test::37-0")
            .expect("challenge hash");
        let sig = auth_key.sign_bytes(&hash);
        let token = client
            .authenticate("PAR::p1::1220test", &challenge.nonce, sig)
            .expect("authenticate");
        assert_eq!(state.auth_calls.load(Ordering::SeqCst), 1);

        // 1. Before 75% TTL, RPC uses existing token without extra reauth.
        let t1 = client
            .sequencer_time("PAR::p1::1220test", "mysync::1220test::37-0", Some(&token))
            .expect("get_time with fresh token");
        assert_eq!(t1, Some(42_000));
        assert_eq!(state.auth_calls.load(Ordering::SeqCst), 1);

        // 2. Sleep past 75% of 3s TTL -> client proactively refreshes BEFORE hitting server rejection.
        std::thread::sleep(Duration::from_millis(2150));
        let t2 = client
            .sequencer_time("PAR::p1::1220test", "mysync::1220test::37-0", Some(&token))
            .expect("get_time triggers proactive refresh");
        assert_eq!(t2, Some(42_000));
        assert_eq!(state.auth_calls.load(Ordering::SeqCst), 2);
        assert_eq!(state.unauth_rejections.load(Ordering::SeqCst), 0);

        // 3. First-attempt UNAUTHENTICATED in subscribe_resilient skips long backoff and
        // completes re-auth inside a short 5ms READ_SLICE without returning Err (keeping /readyz 200).
        state.reject_first_subscribe.store(true, Ordering::SeqCst);
        let started = Instant::now();
        let outcome = client
            .subscribe_resilient(
                ResilientSubscribeRequest {
                    member: "PAR::p1::1220test",
                    synchronizer_id: "mysync::1220test::37-0",
                    token: &token,
                    after_micros: Some(0),
                    max_events: Some(1),
                    wait: Some(Duration::from_millis(5)),
                    policy: ReconnectPolicy {
                        max_retries: 3,
                        initial_backoff: Duration::from_millis(400),
                        max_backoff: Duration::from_millis(800),
                        jitter_percent: 0,
                    },
                    cancel: None,
                },
                |_| true,
            )
            .expect("1st UNAUTHENTICATED must re-auth immediately without poisoning poll_error");
        let elapsed = started.elapsed();
        assert!(!outcome.cancelled);
        assert_eq!(outcome.reconnects, 1);
        assert_eq!(state.auth_calls.load(Ordering::SeqCst), 3);
        assert!(
            elapsed < Duration::from_millis(250),
            "1st-attempt UNAUTHENTICATED must skip 400ms backoff, took {elapsed:?}"
        );

        // 4. Negative control: persistent UNAUTHENTICATED on 2nd+ attempts respects backoff and returns Err.
        state
            .reject_all_subscribes_unauth
            .store(true, Ordering::SeqCst);
        let err = client
            .subscribe_resilient(
                ResilientSubscribeRequest {
                    member: "PAR::p1::1220test",
                    synchronizer_id: "mysync::1220test::37-0",
                    token: &token,
                    after_micros: Some(0),
                    max_events: Some(1),
                    wait: Some(Duration::from_millis(250)),
                    policy: ReconnectPolicy {
                        max_retries: 2,
                        initial_backoff: Duration::from_millis(50),
                        max_backoff: Duration::from_millis(50),
                        jitter_percent: 0,
                    },
                    cancel: None,
                },
                |_| true,
            )
            .expect_err("persistent UNAUTHENTICATED must fail so /readyz reports 503");
        assert!(err.is_unauthenticated());

        shutdown.notify_one();
        let _ = handle.join();
    }
}
