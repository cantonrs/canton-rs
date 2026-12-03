//! Non-blocking HTTP `/livez`, `/readyz`, `/status`, `/metrics`, and `/_quiesce` listener for a sequencer.
//!
//! [CANTON-NOTE: INVARIANT] State-changing quiesce controls (`/_quiesce/pause`, `/_quiesce/resume`)
//! strictly require HTTP `POST` (`GET` returns `405 Method Not Allowed`) to prevent CSRF or scraper
//! DoS (`RT-004`). When `OLTENRS_QUIESCE_TOKEN` is set, callers must present `Authorization: Bearer <token>`.
//! When unset, quiesce mutations are restricted to loopback listeners + loopback peers (preserving
//! local `oltenrs daemon snapshot` compatibility while failing closed on non-loopback binds).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::{bft_p2p, sequencing, SynchronizerConfig};

/// Environment variable holding an optional shared bearer token required for `POST /_quiesce/*` mutations (`RT-004`).
pub const QUIESCE_TOKEN_ENV: &str = "OLTENRS_QUIESCE_TOKEN";

/// Spawns a non-blocking HTTP `/livez`, `/readyz`, `/status`, and `/metrics` server for a sequencer.
pub fn spawn_status_http(
    address: SocketAddr,
    config: SynchronizerConfig,
    sequencer: sequencing::Sequencer,
    peer_manager: Option<Arc<bft_p2p::BftPeerManager>>,
    bft_total_peers: usize,
    shutdown: Option<Arc<tokio::sync::Notify>>,
) -> Result<(), String> {
    let quiesce_token = std::env::var(QUIESCE_TOKEN_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    spawn_status_http_with_quiesce_token(
        address,
        config,
        sequencer,
        peer_manager,
        bft_total_peers,
        shutdown,
        quiesce_token,
    )
    .map(|_| ())
}

/// Like [`spawn_status_http`], accepting an explicit optional bearer token for `POST /_quiesce/*`
/// and returning the actual bound socket address (useful for ephemeral-port tests).
pub fn spawn_status_http_with_quiesce_token(
    address: SocketAddr,
    config: SynchronizerConfig,
    sequencer: sequencing::Sequencer,
    peer_manager: Option<Arc<bft_p2p::BftPeerManager>>,
    bft_total_peers: usize,
    shutdown: Option<Arc<tokio::sync::Notify>>,
    quiesce_token: Option<String>,
) -> Result<SocketAddr, String> {
    let listener = TcpListener::bind(address)
        .map_err(|e| format!("cannot bind sequencer metrics HTTP on {address}: {e}"))?;
    let bound_addr = listener
        .local_addr()
        .map_err(|e| format!("cannot read sequencer metrics local_addr: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("cannot configure sequencer metrics listener: {e}"))?;
    let stop_flag = Arc::new(AtomicBool::new(false));
    if let Some(notify) = shutdown {
        let stop_watch = Arc::clone(&stop_flag);
        tokio::spawn(async move {
            notify.notified().await;
            stop_watch.store(true, Ordering::SeqCst);
        });
    }
    let meta = StatusMeta {
        physical: config.physical_synchronizer_id(),
        sync_uid: config.synchronizer_uid(),
        seq_uid: config.sequencer_uid(),
        seq_name: config.sequencer_name,
        bound_addr,
        quiesce_token,
    };
    std::thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, peer_addr)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp = handle_http_request(
                        &req,
                        peer_addr,
                        &meta,
                        &sequencer,
                        peer_manager.as_deref(),
                        bft_total_peers,
                    );
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {}\r\n{}Content-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp.status,
                        resp.extra_headers,
                        resp.content_type,
                        resp.body.len(),
                        resp.body
                    );
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }
    });
    Ok(bound_addr)
}

struct StatusMeta {
    physical: String,
    sync_uid: String,
    seq_uid: String,
    seq_name: String,
    bound_addr: SocketAddr,
    quiesce_token: Option<String>,
}

struct HttpResponse {
    status: &'static str,
    extra_headers: &'static str,
    content_type: &'static str,
    body: String,
}

fn handle_http_request(
    req: &str,
    peer_addr: SocketAddr,
    meta: &StatusMeta,
    sequencer: &sequencing::Sequencer,
    peer_manager: Option<&bft_p2p::BftPeerManager>,
    bft_total_peers: usize,
) -> HttpResponse {
    let mut lines = req.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    let bearer_token = extract_bearer_token(lines);

    let head_offset = sequencer.head_offset();
    let members = sequencer.connected_member_count();
    let bft_quorum = peer_manager.map(|pm| {
        let connected = pm.authenticated_peers_count() as u32;
        let total = bft_total_peers.max(connected as usize) as u32;
        (connected, total)
    });

    match path {
        "/_quiesce/pause" | "/_quiesce_pause" | "/_quiesce/resume" | "/_resume" => {
            if method != "POST" {
                return HttpResponse {
                    status: "405 Method Not Allowed",
                    extra_headers: "Allow: POST\r\n",
                    content_type: "application/json",
                    body: r#"{"error":"method not allowed; use POST"}"#.to_string(),
                };
            }
            if let Some(rejection) = authorize_quiesce_mutation(
                meta.quiesce_token.as_deref(),
                bearer_token.as_deref(),
                meta.bound_addr,
                peer_addr,
            ) {
                return rejection;
            }
            let quiesce = matches!(path, "/_quiesce/pause" | "/_quiesce_pause");
            sequencer.set_quiesced(quiesce);
            HttpResponse {
                status: "200 OK",
                extra_headers: "",
                content_type: "application/json",
                body: format!(
                    "{{\"quiesced\":{quiesce},\"in_flight\":{}}}",
                    sequencer.in_flight_submissions()
                ),
            }
        }
        "/_quiesce" => HttpResponse {
            status: "200 OK",
            extra_headers: "",
            content_type: "application/json",
            body: format!(
                "{{\"quiesced\":{},\"in_flight\":{}}}",
                sequencer.is_quiesced(),
                sequencer.in_flight_submissions()
            ),
        },
        "/livez" => HttpResponse {
            status: "200 OK",
            extra_headers: "",
            content_type: "application/json",
            body: r#"{"status":"ok"}"#.to_string(),
        },
        // a journal fault of the sequencer, or a storage fault that stopped the BFT consensus (U-74 S5)
        "/readyz" => match sequencer.journal_fault().or_else(|| {
            peer_manager
                .and_then(|pm| pm.consensus_storage_fault())
                .map(|f| format!("BFT consensus storage: {f}"))
        }) {
            None => HttpResponse {
                status: "200 OK",
                extra_headers: "",
                content_type: "application/json",
                body: r#"{"status":"ok"}"#.to_string(),
            },
            Some(fault) => HttpResponse {
                status: "503 Service Unavailable",
                extra_headers: "",
                content_type: "application/json",
                body: format!(
                    "{{\"status\":\"not_ready\",\"reason\":\"journal fault: {}\"}}",
                    escape_json_str(&fault)
                ),
            },
        },
        "/status" => {
            let bft_field = match bft_quorum {
                Some((c, t)) => format!("[{c},{t}]"),
                None => "null".to_string(),
            };
            HttpResponse {
                status: "200 OK",
                extra_headers: "",
                content_type: "application/json",
                body: format!(
                    "{{\"sequencer_uid\":\"{}\",\"synchronizer\":\"{}\",\"physical_synchronizer_id\":\"{}\",\"head_offset\":{head_offset},\"connected_members\":{members},\"bft_quorum_peers\":{bft_field}}}",
                    escape_json_str(&meta.seq_uid),
                    escape_json_str(&meta.sync_uid),
                    escape_json_str(&meta.physical),
                ),
            }
        }
        "/metrics" => {
            let sync_uid = &meta.sync_uid;
            let seq_name = &meta.seq_name;
            let mut body = format!(
                "# HELP oltenrs_node_up Sequencer availability (1 = Serving)\n\
                 # TYPE oltenrs_node_up gauge\n\
                 oltenrs_node_up{{synchronizer=\"{sync_uid}\",role=\"sequencer\",node=\"{seq_name}\"}} 1\n\
                 # HELP oltenrs_sequencer_head_offset Sequencer current head offset\n\
                 # TYPE oltenrs_sequencer_head_offset gauge\n\
                 oltenrs_sequencer_head_offset{{synchronizer=\"{sync_uid}\",node=\"{seq_name}\"}} {head_offset}\n\
                 # HELP oltenrs_sequencer_connected_members Registered member count\n\
                 # TYPE oltenrs_sequencer_connected_members gauge\n\
                 oltenrs_sequencer_connected_members{{synchronizer=\"{sync_uid}\",node=\"{seq_name}\"}} {members}\n"
            );
            if let Some((connected, _)) = bft_quorum {
                body.push_str(&format!(
                    "# HELP oltenrs_bft_quorum_peers Active BFT consensus peers\n\
                     # TYPE oltenrs_bft_quorum_peers gauge\n\
                     oltenrs_bft_quorum_peers{{synchronizer=\"{sync_uid}\",node=\"{seq_name}\"}} {connected}\n"
                ));
            }
            HttpResponse {
                status: "200 OK",
                extra_headers: "",
                content_type: "text/plain; version=0.0.4; charset=utf-8",
                body,
            }
        }
        _ => HttpResponse {
            status: "404 Not Found",
            extra_headers: "",
            content_type: "application/json",
            body: "{}".to_string(),
        },
    }
}

fn extract_bearer_token<'a>(headers: impl Iterator<Item = &'a str>) -> Option<String> {
    for line in headers {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("authorization") {
                let value = value.trim();
                let mut parts = value.splitn(2, char::is_whitespace);
                let scheme = parts.next().unwrap_or("");
                let token = parts.next().unwrap_or("").trim();
                if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
                    return Some(token.to_string());
                }
            }
        }
    }
    None
}

fn authorize_quiesce_mutation(
    expected_token: Option<&str>,
    presented_token: Option<&str>,
    bound_addr: SocketAddr,
    peer_addr: SocketAddr,
) -> Option<HttpResponse> {
    if let Some(expected) = expected_token {
        let Some(presented) = presented_token else {
            return Some(HttpResponse {
                status: "401 Unauthorized",
                extra_headers: "WWW-Authenticate: Bearer\r\n",
                content_type: "application/json",
                body: r#"{"error":"missing bearer token for quiesce control"}"#.to_string(),
            });
        };
        if !constant_time_eq(presented.as_bytes(), expected.as_bytes()) {
            return Some(HttpResponse {
                status: "403 Forbidden",
                extra_headers: "",
                content_type: "application/json",
                body: r#"{"error":"invalid bearer token for quiesce control"}"#.to_string(),
            });
        }
        return None;
    }
    // [CANTON-NOTE: DEFENSIVE] When no `OLTENRS_QUIESCE_TOKEN` is configured, fail closed if the
    // metrics listener is exposed on a non-loopback address or reached by a non-loopback peer (`RT-004`).
    if !bound_addr.ip().is_loopback() || !peer_addr.ip().is_loopback() {
        return Some(HttpResponse {
            status: "403 Forbidden",
            extra_headers: "",
            content_type: "application/json",
            body: r#"{"error":"quiesce control requires OLTENRS_QUIESCE_TOKEN on non-loopback listeners"}"#
                .to_string(),
        });
    }
    None
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onboarding::Registry;
    use crate::synchronizer_state::TopologyStore;
    use std::net::{IpAddr, Ipv4Addr};

    fn test_sequencer() -> (SynchronizerConfig, sequencing::Sequencer) {
        let config = crate::new_synchronizer("quiesce-test", "seq1");
        let store = Arc::new(TopologyStore::initial(
            &config.name,
            &config.sequencer_name,
            "rm1",
            &config.keys,
        ));
        let seq = sequencing::Sequencer::new(
            config.physical_synchronizer_id(),
            Arc::clone(&config.keys),
            Arc::new(Registry::default()),
            store,
        );
        (config, seq)
    }

    fn meta(config: &SynchronizerConfig, bound: SocketAddr, token: Option<&str>) -> StatusMeta {
        StatusMeta {
            physical: config.physical_synchronizer_id(),
            sync_uid: config.synchronizer_uid(),
            seq_uid: config.sequencer_uid(),
            seq_name: config.sequencer_name.clone(),
            bound_addr: bound,
            quiesce_token: token.map(str::to_string),
        }
    }

    #[test]
    fn rt004_get_quiesce_pause_returns_405_and_leaves_sequencer_unquiesced() {
        let (config, seq) = test_sequencer();
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090);
        let m = meta(&config, loopback, None);
        for path in [
            "/_quiesce/pause",
            "/_quiesce_pause",
            "/_quiesce/resume",
            "/_resume",
        ] {
            let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            let resp = handle_http_request(&req, loopback, &m, &seq, None, 0);
            assert_eq!(resp.status, "405 Method Not Allowed", "path={path}");
            assert!(!seq.is_quiesced(), "GET {path} must not quiesce sequencer");
        }
        // Positive control: POST on loopback without token succeeds (supervisor snapshot compat).
        let post_pause = "POST /_quiesce/pause HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let resp = handle_http_request(post_pause, loopback, &m, &seq, None, 0);
        assert_eq!(resp.status, "200 OK");
        assert!(seq.is_quiesced());
        let post_resume = "POST /_quiesce/resume HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let resp = handle_http_request(post_resume, loopback, &m, &seq, None, 0);
        assert_eq!(resp.status, "200 OK");
        assert!(!seq.is_quiesced());
    }

    #[test]
    fn rt004_token_auth_and_non_loopback_fail_closed() {
        let (config, seq) = test_sequencer();
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090);
        let non_loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9090);

        // With OLTENRS_QUIESCE_TOKEN set: missing token -> 401, wrong token -> 403, valid token -> 200.
        let m_tok = meta(&config, loopback, Some("super-secret-quiesce-token"));
        let no_tok = "POST /_quiesce/pause HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let resp = handle_http_request(no_tok, loopback, &m_tok, &seq, None, 0);
        assert_eq!(resp.status, "401 Unauthorized");
        assert!(!seq.is_quiesced());

        let wrong_tok =
            "POST /_quiesce/pause HTTP/1.1\r\nAuthorization: Bearer wrong-token\r\n\r\n";
        let resp = handle_http_request(wrong_tok, loopback, &m_tok, &seq, None, 0);
        assert_eq!(resp.status, "403 Forbidden");
        assert!(!seq.is_quiesced());

        let good_tok =
            "POST /_quiesce/pause HTTP/1.1\r\nAuthorization: Bearer super-secret-quiesce-token\r\n\r\n";
        let resp = handle_http_request(good_tok, loopback, &m_tok, &seq, None, 0);
        assert_eq!(resp.status, "200 OK");
        assert!(seq.is_quiesced());
        seq.set_quiesced(false);

        // Without token on non-loopback bind (0.0.0.0): fails closed with 403.
        let m_exposed = meta(&config, non_loopback, None);
        let resp = handle_http_request(no_tok, loopback, &m_exposed, &seq, None, 0);
        assert_eq!(resp.status, "403 Forbidden");
        assert!(!seq.is_quiesced());
    }

    /// U-74 S5: a storage fault that stopped the BFT consensus makes `/readyz` answer 503 with the reason; without one it is ready.
    #[test]
    fn readyz_reports_a_bft_consensus_storage_fault() {
        let (config, seq) = test_sequencer();
        let registry = std::sync::Arc::new(crate::onboarding::Registry::default());
        let consensus = std::sync::Arc::new(crate::bft_p2p::Consensus::new(
            "SEQ::a::1".into(),
            [7u8; 32],
            "1220aa".into(),
            Some(10),
            std::sync::Arc::clone(&registry),
        ));
        let identity = crate::sequencer_identity::SequencerIdentity::generate("rs9");
        let pm = crate::bft_p2p::build_peer_manager(
            "da::1220aa::37-0".into(),
            registry,
            &identity,
            ("127.0.0.1".into(), 1, None),
            Some(std::sync::Arc::clone(&consensus)),
            String::new(),
            None,
            None,
        );
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090);
        let m = meta(&config, loopback, None);
        let req = "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        assert_eq!(
            handle_http_request(req, loopback, &m, &seq, Some(&pm), 0).status,
            "200 OK"
        );
        consensus.inject_storage_fault_for_test("the state file: No space left on device");
        let resp = handle_http_request(req, loopback, &m, &seq, Some(&pm), 0);
        assert_eq!(resp.status, "503 Service Unavailable");
        assert!(resp.body.contains("BFT consensus storage"), "{}", resp.body);
    }

    #[test]
    fn rt035_readyz_escapes_multiline_and_control_characters_in_fault_json() {
        let (config, seq) = test_sequencer();
        let dir =
            std::env::temp_dir().join(format!("canton-status-http-escape-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (journal, _lines) = crate::persistence::Journal::open(&dir).expect("open journal");
        journal.inject_fault_for_test("disk\nfull\r\t\"quoted\"\\slash\x08\x0c\x00\x1f");
        seq.attach(journal);

        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090);
        let m = meta(&config, loopback, None);
        let req = "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let resp = handle_http_request(req, loopback, &m, &seq, None, 0);
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(resp.status, "503 Service Unavailable");
        assert!(
            !resp.body.chars().any(|c| (c as u32) < 0x20),
            "readyz JSON must not contain unescaped control characters: {:?}",
            resp.body
        );
        assert_eq!(
            resp.body,
            r#"{"status":"not_ready","reason":"journal fault: disk\nfull\r\t\"quoted\"\\slash\b\f\u0000\u001f"}"#
        );
    }
}
