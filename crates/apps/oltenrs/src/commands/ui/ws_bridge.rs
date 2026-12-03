//! Participant RFC 6455 WebSocket (`/v2/updates`) -> Browser Server-Sent Events (SSE) bridge (`S-ECO-004`).
//!
//! [CANTON-NOTE: INVARIANT] Enforces a hard concurrency ceiling of `MAX_CONCURRENT_SSE_STREAMS = 16`
//! (returning `HTTP 503 Service Unavailable` when saturated), emits `event: update` and 15-second
//! `event: heartbeat` frames, detects browser disconnect immediately via read-half EOF, and sends
//! a clean RFC 6455 Close frame + bounded drain on either client disconnect or server shutdown
//! (`AGENTS.md` §2.5, `NC-E4-7`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value as Json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;

use crate::commands::exit_code::decode_exit;
use crate::commands::mcp::readonly_guard::{
    redact_token_text, ReadOnlyRoute, DEFAULT_BLOCKING_TIMEOUT,
};
use crate::commands::supervisor::query::{build_event_format, TemplateFilterSpec, WsClient};

use super::api_proxy::format_update_item;
use super::server::{write_json_response, write_sse_head};
use super::snippets::redact_snippets;
use super::UiServer;

/// Maximum simultaneous SSE update streams permitted before returning `503 Service Unavailable`.
pub(crate) const MAX_CONCURRENT_SSE_STREAMS: usize = 16;

/// Keepalive SSE heartbeat interval (`event: heartbeat`).
const SSE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

/// Timeout for establishing the upstream Participant WebSocket handshake.
const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Bounded write timeout for delivering one SSE frame to the local browser socket.
const SSE_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

async fn wait_stop(stop_rx: &mut watch::Receiver<bool>) {
    if *stop_rx.borrow() {
        return;
    }
    while stop_rx.changed().await.is_ok() {
        if *stop_rx.borrow() {
            return;
        }
    }
}

async fn wait_client_disconnect(reader: &mut tokio::net::tcp::ReadHalf<'_>) {
    let mut discard = [0u8; 256];
    loop {
        match reader.read(&mut discard).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

async fn write_sse_frame(
    writer: &mut tokio::net::tcp::WriteHalf<'_>,
    id: Option<u64>,
    event: &str,
    data: &str,
) -> Result<(), std::io::Error> {
    let mut frame = String::with_capacity(data.len() + 64);
    if let Some(ev_id) = id {
        frame.push_str(&format!("id: {ev_id}\n"));
    }
    frame.push_str(&format!("event: {event}\n"));
    for line in data.split('\n') {
        frame.push_str("data: ");
        frame.push_str(line.trim_end_matches('\r'));
        frame.push('\n');
    }
    frame.push('\n');

    let fut = async {
        writer.write_all(frame.as_bytes()).await?;
        writer.flush().await
    };
    match tokio::time::timeout(SSE_WRITE_TIMEOUT, fut).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "SSE frame write timeout",
        )),
    }
}

/// Handles `GET /api/v1/updates/stream?party=<p>&from=<o>[&template=<t>]`.
pub(crate) async fn handle_updates_stream(
    mut stream: TcpStream,
    server: Arc<UiServer>,
    params: &BTreeMap<String, String>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let secret = server.active_secret_token();

    // Enforce hard concurrent SSE stream limit (16) -> 503 Service Unavailable.
    let Ok(_permit) = Arc::clone(server.sse_permits()).try_acquire_owned() else {
        write_json_response(
            &mut stream,
            503,
            "Service Unavailable",
            &[],
            &json!({
                "error": format!(
                    "maximum concurrent SSE streams ({MAX_CONCURRENT_SSE_STREAMS}) reached"
                )
            }),
        )
        .await;
        return;
    };

    let Some(party) = params
        .get("party")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        write_json_response(
            &mut stream,
            400,
            "Bad Request",
            &[],
            &json!({ "error": "missing required 'party' query parameter" }),
        )
        .await;
        return;
    };

    let from_param = match params
        .get("from")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) => Some(v),
            Err(_) => {
                write_json_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    &[],
                    &json!({ "error": "query parameter 'from' must be a non-negative integer" }),
                )
                .await;
                return;
            }
        },
        None => None,
    };

    let tpl_filter = match params
        .get("template")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(TemplateFilterSpec::parse)
        .transpose()
    {
        Ok(f) => f,
        Err(e) => {
            let msg = decode_exit(&e).1.unwrap_or(&e).to_string();
            write_json_response(
                &mut stream,
                400,
                "Bad Request",
                &[],
                &json!({ "error": msg }),
            )
            .await;
            return;
        }
    };

    let (client, _) = match server.resolve_ledger_target().await {
        Ok(resolved) => resolved,
        Err(e) => {
            let clean = redact_token_text(&e, secret.as_deref());
            write_json_response(
                &mut stream,
                502,
                "Bad Gateway",
                &[],
                &json!({ "error": clean }),
            )
            .await;
            return;
        }
    };

    let start_offset = match from_param {
        Some(off) => off,
        None => match client
            .request_ok_async(ReadOnlyRoute::LedgerEnd, None, DEFAULT_BLOCKING_TIMEOUT)
            .await
        {
            Ok(resp) => resp
                .get("offset")
                .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse::<u64>().ok()))
                .unwrap_or(0),
            Err(e) => {
                let clean = redact_token_text(&e, secret.as_deref());
                write_json_response(
                    &mut stream,
                    502,
                    "Bad Gateway",
                    &[],
                    &json!({ "error": clean }),
                )
                .await;
                return;
            }
        },
    };

    if *stop_rx.borrow() {
        write_json_response(
            &mut stream,
            503,
            "Service Unavailable",
            &[],
            &json!({ "error": "server is shutting down" }),
        )
        .await;
        return;
    }

    let ws_connect = WsClient::connect(
        client.host(),
        client.port(),
        "/v2/updates",
        client.token_for_upstream(),
    );
    let mut ws = match tokio::time::timeout(WS_CONNECT_TIMEOUT, ws_connect).await {
        Ok(Ok(ws)) => ws,
        Ok(Err(e)) => {
            let clean = redact_token_text(&e, secret.as_deref());
            write_json_response(
                &mut stream,
                502,
                "Bad Gateway",
                &[],
                &json!({ "error": clean }),
            )
            .await;
            return;
        }
        Err(_) => {
            write_json_response(
                &mut stream,
                502,
                "Bad Gateway",
                &[],
                &json!({ "error": "upstream WebSocket /v2/updates handshake timed out" }),
            )
            .await;
            return;
        }
    };

    let init_req = json!({
        "beginExclusive": start_offset,
        "updateFormat": {
            "includeTransactions": {
                "eventFormat": build_event_format(party, tpl_filter.as_ref(), &[]),
                "transactionShape": "TRANSACTION_SHAPE_LEDGER_EFFECTS"
            }
        }
    });
    let init_bytes = serde_json::to_vec(&init_req).unwrap_or_default();
    if let Err(e) = ws.write_masked_frame(0x81, &init_bytes).await {
        ws.close_and_drain().await;
        let clean = redact_token_text(&e.to_string(), secret.as_deref());
        write_json_response(
            &mut stream,
            502,
            "Bad Gateway",
            &[],
            &json!({ "error": format!("failed to send WS subscription frame: {clean}") }),
        )
        .await;
        return;
    }

    if write_sse_head(&mut stream).await.is_err() {
        ws.close_and_drain().await;
        return;
    }

    let snippets = redact_snippets(
        server
            .snippets_for(Some(&client))
            .for_updates_stream(party, start_offset),
        secret.as_deref(),
    );
    let ready_payload = json!({
        "party": party,
        "from": start_offset,
        "ts": now_unix_ms(),
        "snippets": snippets,
    })
    .to_string();
    let ready_clean = redact_token_text(&ready_payload, secret.as_deref());

    let (mut client_read, mut client_write) = stream.split();
    if write_sse_frame(&mut client_write, None, "ready", &ready_clean)
        .await
        .is_err()
    {
        ws.close_and_drain().await;
        return;
    }

    let mut heartbeat = tokio::time::interval(SSE_HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Consume the immediate first tick so heartbeats fire every 15 seconds after `event: ready`.
    heartbeat.tick().await;

    loop {
        tokio::select! {
            biased;
            _ = wait_stop(&mut stop_rx) => {
                let _ = write_sse_frame(
                    &mut client_write,
                    None,
                    "shutdown",
                    r#"{"reason":"server shutdown"}"#,
                )
                .await;
                break;
            }
            _ = wait_client_disconnect(&mut client_read) => {
                break;
            }
            _ = heartbeat.tick() => {
                let hb = format!(r#"{{"ts":{}}}"#, now_unix_ms());
                if write_sse_frame(&mut client_write, None, "heartbeat", &hb)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            msg = ws.read_message() => {
                match msg {
                    Ok(Some(bytes)) => {
                        if bytes.is_empty() {
                            continue;
                        }
                        let Ok(raw_json) = serde_json::from_slice::<Json>(&bytes) else {
                            continue;
                        };
                        if raw_json.get("code").and_then(Json::as_str).is_some() {
                            let err_text = redact_token_text(&raw_json.to_string(), secret.as_deref());
                            let _ = write_sse_frame(&mut client_write, None, "error", &err_text).await;
                            break;
                        }
                        let formatted = format_update_item(&raw_json);
                        let ev_offset = formatted.get("offset").and_then(Json::as_u64);
                        let serialized = redact_token_text(&formatted.to_string(), secret.as_deref());
                        if write_sse_frame(&mut client_write, ev_offset, "update", &serialized)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(None) => {
                        ws.shutdown_stream().await;
                        let _ = client_write.shutdown().await;
                        return;
                    }
                    Err(_) => {
                        ws.shutdown_stream().await;
                        let _ = client_write.shutdown().await;
                        return;
                    }
                }
            }
        }
    }

    // [CANTON-NOTE: INVARIANT] Always send RFC 6455 Close frame and drain upstream WS before
    // returning so Participant `active_ws_subscriptions` returns promptly to 0 (`NC-E4-7`).
    ws.close_and_drain().await;
    let _ = client_write.shutdown().await;
}
