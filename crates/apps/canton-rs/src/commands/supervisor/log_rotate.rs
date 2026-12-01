//! Line-boundary size-based log rotation (`SizeRotatingWriter`) and multiplexed in-memory log hub.
//!
//! [CANTON-NOTE: INVARIANT] Rotation happens strictly AFTER writing a `\n` newline terminator,
//! guaranteeing that `--log-encoder json` records never split mid-line across `.log` and `.log.1`.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use super::now_unix_ms;

/// Per-node in-memory log ring-buffer capacity (1,000 recent lines).
const MAX_RING_LINES_PER_NODE: usize = 1000;
/// Broadcast channel capacity for live `daemon logs -f` and TUI subscribers.
const BROADCAST_CAPACITY: usize = 512;

/// Parsed log severity level for multiplexed log filtering (`1-4` in TUI, `--level` in `daemon logs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    /// Parses case-insensitive level strings or numbers (`all`/`debug`, `info`, `warn`, `error`),
    /// returning `None` for unrecognized values (`M-017`).
    pub fn parse_strict(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "error" | "err" | "4" => Some(Self::Error),
            "warn" | "warning" | "3" => Some(Self::Warn),
            "info" | "2" => Some(Self::Info),
            "debug" | "all" | "1" => Some(Self::Debug),
            _ => None,
        }
    }

    /// Parses case-insensitive level strings or numbers (`all`/`debug`, `info`, `warn`, `error`).
    pub fn parse_filter(raw: &str) -> Self {
        Self::parse_strict(raw).unwrap_or(Self::Info)
    }

    /// Canonical uppercase tag displayed in terminal and TUI log views.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

/// One log line emitted by a supervised node or by the supervisor itself.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogEvent {
    pub ts_unix_ms: u64,
    pub node: String,
    pub level: LogLevel,
    pub line: String,
}

/// Newline-safe size-rotating file writer for one managed node (`<state-dir>/logs/<node>.log`).
pub struct SizeRotatingWriter {
    active_path: PathBuf,
    max_bytes: u64,
    max_files: usize,
    written_bytes: u64,
    writer: BufWriter<File>,
}

impl SizeRotatingWriter {
    /// Opens `<state_dir>/logs/<node>.log` for append (resuming accurate byte count) and creates
    /// `<state_dir>/<node>.log` symlink for compatibility with existing single-file scripts.
    pub fn open(
        state_dir: &Path,
        node: &str,
        max_bytes: u64,
        max_files: usize,
    ) -> io::Result<Self> {
        let logs_dir = state_dir.join("logs");
        std::fs::create_dir_all(&logs_dir)?;
        let active_path = logs_dir.join(format!("{node}.log"));
        let compat_link = state_dir.join(format!("{node}.log"));
        ensure_compat_symlink(&active_path, &compat_link);

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&active_path)?;
        let written_bytes = file.metadata()?.len();
        Ok(Self {
            active_path,
            max_bytes: max_bytes.max(1024),
            max_files: max_files.max(1),
            written_bytes,
            writer: BufWriter::new(file),
        })
    }

    /// Writes `line` terminated by `\n` and rotates ONLY after the newline is flushed when size >= `max_bytes`.
    pub fn write_line(&mut self, line: &str) -> io::Result<()> {
        let clean = line.trim_end_matches(['\r', '\n']);
        self.writer.write_all(clean.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()?;
        self.written_bytes = self
            .written_bytes
            .saturating_add(u64::try_from(clean.len() + 1).unwrap_or(u64::MAX));
        if self.written_bytes >= self.max_bytes {
            self.rotate()?;
        }
        Ok(())
    }

    /// Returns the active log file path.
    #[cfg(test)]
    pub fn active_path(&self) -> &Path {
        &self.active_path
    }

    /// Returns current active log file size and number of existing log files (active + rotated).
    #[cfg(test)]
    pub fn stats(&self) -> (u64, usize) {
        let mut generations = usize::from(self.active_path.exists());
        for idx in 1..=self.max_files {
            if rotated_path(&self.active_path, idx).exists() {
                generations += 1;
            }
        }
        (self.written_bytes, generations)
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.writer.flush()?;
        let oldest = rotated_path(&self.active_path, self.max_files);
        if oldest.exists() {
            let _ = std::fs::remove_file(&oldest);
        }
        for idx in (1..self.max_files).rev() {
            let src = rotated_path(&self.active_path, idx);
            let dst = rotated_path(&self.active_path, idx + 1);
            if src.exists() {
                std::fs::rename(&src, &dst)?;
            }
        }
        if self.active_path.exists() {
            std::fs::rename(&self.active_path, rotated_path(&self.active_path, 1))?;
        }
        let fresh = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.active_path)?;
        self.writer = BufWriter::new(fresh);
        self.written_bytes = 0;
        Ok(())
    }
}

fn rotated_path(active: &Path, generation: usize) -> PathBuf {
    PathBuf::from(format!("{}.{generation}", active.display()))
}

#[cfg(unix)]
fn ensure_compat_symlink(target: &Path, link_path: &Path) {
    if link_path.exists() || link_path.symlink_metadata().is_ok() {
        return;
    }
    let rel_target = target
        .file_name()
        .map(|name| Path::new("logs").join(name))
        .unwrap_or_else(|| target.to_path_buf());
    let _ = std::os::unix::fs::symlink(rel_target, link_path);
}

#[cfg(not(unix))]
fn ensure_compat_symlink(_target: &Path, _link_path: &Path) {}

/// Shared ring buffer and live broadcast hub for node logs across `daemon logs` and `daemon top`.
#[derive(Clone)]
pub struct LogHub {
    ring_capacity: usize,
    rings: Arc<Mutex<BTreeMap<String, VecDeque<LogEvent>>>>,
    sender: broadcast::Sender<LogEvent>,
}

impl Default for LogHub {
    fn default() -> Self {
        Self::new()
    }
}

impl LogHub {
    /// Creates an empty log hub with the default 1,000-line per-node ring capacity.
    pub fn new() -> Self {
        Self::with_capacity(MAX_RING_LINES_PER_NODE)
    }

    /// Creates an empty log hub with an explicit per-node ring capacity.
    pub fn with_capacity(ring_capacity: usize) -> Self {
        let (sender, _) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            ring_capacity: ring_capacity.max(50),
            rings: Arc::new(Mutex::new(BTreeMap::new())),
            sender,
        }
    }

    /// Records a raw output line, detects severity (`JSON "level"` or text heuristic), appends to the
    /// bounded per-node ring buffer, and notifies live subscribers without blocking.
    pub fn push(&self, node: &str, raw_line: &str) {
        let clean = raw_line.trim_end_matches(['\r', '\n']).to_string();
        let event = LogEvent {
            ts_unix_ms: now_unix_ms(),
            node: node.to_string(),
            level: detect_log_level(&clean),
            line: clean,
        };
        if let Ok(mut guard) = self.rings.lock() {
            let ring = guard.entry(node.to_string()).or_default();
            while ring.len() >= self.ring_capacity {
                ring.pop_front();
            }
            ring.push_back(event.clone());
        }
        let _ = self.sender.send(event);
    }

    /// Returns the last `tail` lines across either one node or all nodes merged chronologically.
    pub fn tail(&self, node: Option<&str>, min_level: LogLevel, tail: usize) -> Vec<LogEvent> {
        let Ok(guard) = self.rings.lock() else {
            return Vec::new();
        };
        let mut collected: Vec<LogEvent> = match node {
            Some(target) => guard
                .get(target)
                .map(|q| q.iter().filter(|e| e.level >= min_level).cloned().collect())
                .unwrap_or_default(),
            None => {
                let mut all: Vec<LogEvent> = guard
                    .values()
                    .flat_map(|q| q.iter())
                    .filter(|e| e.level >= min_level)
                    .cloned()
                    .collect();
                all.sort_by_key(|e| e.ts_unix_ms);
                all
            }
        };
        if collected.len() > tail {
            collected.drain(..collected.len() - tail);
        }
        collected
    }

    /// Subscribes to live log events as they arrive.
    pub fn subscribe(&self) -> broadcast::Receiver<LogEvent> {
        self.sender.subscribe()
    }
}

/// Counts active log file size and rotated generation files for `NodeInspection`.
pub fn inspect_log_file(state_dir: &Path, node: &str, max_files: usize) -> (PathBuf, u64, usize) {
    let active = state_dir.join("logs").join(format!("{node}.log"));
    let bytes = std::fs::metadata(&active).map(|m| m.len()).unwrap_or(0);
    let mut gens = usize::from(active.exists());
    for idx in 1..=max_files {
        if rotated_path(&active, idx).exists() {
            gens += 1;
        }
    }
    (active, bytes, gens)
}

/// Extracts log level from Canton JSON log lines or standard text log markers.
pub fn detect_log_level(line: &str) -> LogLevel {
    let trimmed = line.trim_start();
    if trimmed.starts_with('{') {
        if let Ok(serde_json::Value::Object(map)) =
            serde_json::from_str::<serde_json::Value>(trimmed)
        {
            if let Some(level) = map.get("level").and_then(serde_json::Value::as_str) {
                return LogLevel::parse_filter(level);
            }
        }
    }
    let upper = line.to_ascii_uppercase();
    if upper.contains(" ERROR ")
        || upper.starts_with("ERROR")
        || upper.contains("\"LEVEL\":\"ERROR\"")
    {
        LogLevel::Error
    } else if upper.contains(" WARN ")
        || upper.starts_with("WARN")
        || upper.contains("\"LEVEL\":\"WARN\"")
    {
        LogLevel::Warn
    } else if upper.contains(" DEBUG ") || upper.starts_with("DEBUG") {
        LogLevel::Debug
    } else {
        LogLevel::Info
    }
}

/// Default line limit for supervisor HTTP `GET /logs` queries (`M-017`).
pub const DEFAULT_HTTP_LOGS_LIMIT: usize = 200;
/// Maximum line limit accepted for supervisor HTTP `GET /logs` queries (`M-017`).
pub const MAX_HTTP_LOGS_LIMIT: usize = MAX_RING_LINES_PER_NODE;

/// Validated query parameters for supervisor HTTP `GET /logs` (`M-017`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpLogsQuery {
    pub node: Option<String>,
    pub min_level: LogLevel,
    pub limit: usize,
}

impl Default for HttpLogsQuery {
    fn default() -> Self {
        Self {
            node: None,
            min_level: LogLevel::Info,
            limit: DEFAULT_HTTP_LOGS_LIMIT,
        }
    }
}

/// Parses `GET /logs?node=<name>&level=<min>&limit=<n>` query parameters (`M-017`).
pub fn parse_http_logs_query(raw_query: Option<&str>) -> Result<HttpLogsQuery, String> {
    let mut query = HttpLogsQuery::default();
    let Some(raw) = raw_query.filter(|q| !q.is_empty()) else {
        return Ok(query);
    };
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_query_component(k_raw)?;
        let val = percent_decode_query_component(v_raw)?;
        match key.as_str() {
            "node" => {
                let trimmed = val.trim();
                query.node = (!trimmed.is_empty()).then(|| trimmed.to_string());
            }
            "level" => {
                if !val.trim().is_empty() {
                    query.min_level = LogLevel::parse_strict(&val).ok_or_else(|| {
                        format!("invalid log level '{val}'; expected debug, info, warn, or error\n")
                    })?;
                }
            }
            "limit" => {
                let parsed: usize = val
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid limit '{val}'; expected positive integer\n"))?;
                if parsed == 0 {
                    return Err("invalid limit '0'; expected positive integer\n".to_string());
                }
                query.limit = parsed.min(MAX_HTTP_LOGS_LIMIT);
            }
            _ => {}
        }
    }
    Ok(query)
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("invalid hex digit in query string\n".to_string()),
    }
}

fn percent_decode_query_component(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("incomplete percent-encoding in query string\n".to_string());
                }
                let decoded = (hex_nibble(bytes[i + 1])? << 4) | hex_nibble(bytes[i + 2])?;
                if decoded < 0x20 {
                    return Err("control character not allowed in query string\n".to_string());
                }
                out.push(decoded);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "query string must be valid UTF-8\n".to_string())
}

/// Masks URL passwords, Bearer/Basic credentials, compact JWTs, and sensitive key-value / JSON
/// fields in a supervised node log line before exposing it over HTTP `GET /logs` (`M-017`).
pub fn redact_log_line(line: &str) -> String {
    let pass1 = redact_url_userinfo(line);
    let pass2 = redact_auth_scheme_tokens(&pass1);
    let pass3 = redact_jwt_tokens(&pass2);
    redact_kv_and_json_secrets(&pass3)
}

/// Renders filtered, secret-masked ring-buffer logs as JSON for HTTP `GET /logs` (`M-017`).
pub fn render_http_logs_json(hub: Option<&LogHub>, query: &HttpLogsQuery) -> String {
    let logs: Vec<LogEvent> = hub
        .map(|h| h.tail(query.node.as_deref(), query.min_level, query.limit))
        .unwrap_or_default()
        .into_iter()
        .map(|mut ev| {
            ev.line = redact_log_line(&ev.line);
            ev
        })
        .collect();
    serde_json::json!({
        "logs": logs,
        "count": logs.len(),
    })
    .to_string()
}

fn is_token_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'<' | b'>' | b'&'
        )
}

fn redact_url_userinfo(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = input[cursor..].find("://") {
        let scheme_end = cursor + rel + 3;
        out.push_str(&input[cursor..scheme_end]);
        let mut stop = scheme_end;
        while stop < bytes.len()
            && !matches!(bytes[stop], b'/' | b'?' | b'#')
            && !is_token_delimiter(bytes[stop])
        {
            stop += 1;
        }
        let authority = &input[scheme_end..stop];
        if let Some(at_rel) = authority.find('@') {
            let userinfo = &authority[..at_rel];
            if let Some(colon_rel) = userinfo.find(':') {
                out.push_str(&userinfo[..=colon_rel]);
                out.push_str("****");
                cursor = scheme_end + at_rel;
                continue;
            }
        }
        cursor = scheme_end;
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_auth_scheme_tokens(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    while cursor < bytes.len() {
        let next_bearer = lower[cursor..]
            .find("bearer ")
            .map(|p| (cursor + p, 6usize));
        let next_basic = lower[cursor..].find("basic ").map(|p| (cursor + p, 5usize));
        let found = match (next_bearer, next_basic) {
            (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        let Some((kw_pos, kw_len)) = found else {
            break;
        };
        let boundary_ok = kw_pos == 0
            || (!bytes[kw_pos - 1].is_ascii_alphanumeric()
                && bytes[kw_pos - 1] != b'_'
                && bytes[kw_pos - 1] != b'-');
        if !boundary_ok {
            out.push_str(&input[cursor..kw_pos + kw_len]);
            cursor = kw_pos + kw_len;
            continue;
        }
        let mut val_start = kw_pos + kw_len;
        while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
            val_start += 1;
        }
        let mut val_end = val_start;
        while val_end < bytes.len() && !is_token_delimiter(bytes[val_end]) {
            val_end += 1;
        }
        out.push_str(&input[cursor..val_start]);
        if val_end > val_start {
            out.push_str("****");
            cursor = val_end;
        } else {
            cursor = val_start;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

fn is_jwt_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'=')
}

fn looks_like_compact_jwt(candidate: &str) -> bool {
    if !candidate.starts_with("eyJ") {
        return false;
    }
    let mut parts = candidate.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    h.len() >= 4 && p.len() >= 4 && s.len() >= 4
}

fn redact_jwt_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if is_jwt_byte(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_jwt_byte(bytes[i]) {
                i += 1;
            }
            let run = &input[start..i];
            if looks_like_compact_jwt(run) {
                out.push_str("<redacted-jwt>");
            } else {
                out.push_str(run);
            }
        } else {
            // Advance one full UTF-8 character safely.
            let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&input[i..i + ch_len]);
            i += ch_len;
        }
    }
    out
}

const SENSITIVE_SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "authorization",
    "canton_rs_metrics_token",
    "canton_rs_admin_token",
    "jwt_hmac_secret",
    "private_key",
    "client_secret",
];

fn is_sensitive_key(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    SENSITIVE_SECRET_KEYS.contains(&lower.as_str())
}

fn find_closing_quote(input: &str, bytes: &[u8], content_start: usize, quote: u8) -> usize {
    let mut i = content_start;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == quote {
            return i;
        }
        let step = if bytes[i] < 0x80 {
            1
        } else {
            input[i..].chars().next().map_or(1, char::len_utf8)
        };
        i += step;
    }
    bytes.len()
}

fn redact_kv_and_json_secrets(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            let mut k_start = i;
            while k_start > cursor
                && (bytes[k_start - 1].is_ascii_alphanumeric() || bytes[k_start - 1] == b'_')
            {
                k_start -= 1;
            }
            let boundary_ok = k_start == 0
                || bytes[k_start - 1].is_ascii_whitespace()
                || matches!(
                    bytes[k_start - 1],
                    b'&' | b'?' | b';' | b',' | b'"' | b'\'' | b'(' | b'[' | b'{'
                );
            let key = &input[k_start..i];
            if boundary_ok && !key.is_empty() && is_sensitive_key(key) {
                let val_start = i + 1;
                if val_start < bytes.len() && matches!(bytes[val_start], b'"' | b'\'') {
                    let q = bytes[val_start];
                    let close = find_closing_quote(input, bytes, val_start + 1, q);
                    out.push_str(&input[cursor..=val_start]);
                    out.push_str("****");
                    cursor = close;
                    i = close;
                    continue;
                }
                let mut val_end = val_start;
                while val_end < bytes.len() && !is_token_delimiter(bytes[val_end]) {
                    val_end += 1;
                }
                if val_end > val_start {
                    out.push_str(&input[cursor..val_start]);
                    out.push_str("****");
                    cursor = val_end;
                    i = val_end;
                    continue;
                }
            }
        } else if bytes[i] == b'"' && i > cursor {
            // Check JSON `"key": "value"` pattern ending at `bytes[i] == '"'`.
            let mut colon = i + 1;
            while colon < bytes.len() && matches!(bytes[colon], b' ' | b'\t') {
                colon += 1;
            }
            if colon < bytes.len() && bytes[colon] == b':' {
                let mut q2 = colon + 1;
                while q2 < bytes.len() && matches!(bytes[q2], b' ' | b'\t') {
                    q2 += 1;
                }
                if q2 < bytes.len() && bytes[q2] == b'"' {
                    let mut k_start = i;
                    while k_start > cursor
                        && (bytes[k_start - 1].is_ascii_alphanumeric()
                            || bytes[k_start - 1] == b'_')
                    {
                        k_start -= 1;
                    }
                    if k_start > cursor && bytes[k_start - 1] == b'"' {
                        let key = &input[k_start..i];
                        if !key.is_empty() && is_sensitive_key(key) {
                            let close = find_closing_quote(input, bytes, q2 + 1, b'"');
                            out.push_str(&input[cursor..=q2]);
                            out.push_str("****");
                            cursor = close;
                            i = close;
                            continue;
                        }
                    }
                }
            }
        }
        let step = if bytes[i] < 0x80 {
            1
        } else {
            input[i..].chars().next().map_or(1, char::len_utf8)
        };
        i += step;
    }
    out.push_str(&input[cursor..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new(name: &str) -> Self {
            let p =
                std::env::temp_dir().join(format!("canton-sup-rot-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("create test dir");
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rotation_never_splits_json_lines() {
        let dir = TestDir::new("rotate");
        let mut writer = SizeRotatingWriter::open(dir.path(), "participant1", 1024, 3)
            .expect("open SizeRotatingWriter");

        // Write 30 JSON lines (~90 bytes each) to trigger multiple rotations at 1024 B threshold.
        for i in 0..30 {
            let line = format!(
                r#"{{"ts":"2026-11-19T00:00:00Z","level":"INFO","seq":{i},"msg":"transaction committed offset={i:04}"}}"#
            );
            writer.write_line(&line).expect("write json line");
        }

        let (_, gens) = writer.stats();
        assert!(
            (2..=4).contains(&gens),
            "unexpected generation count {gens}"
        );
        assert!(!rotated_path(writer.active_path(), 4).exists());

        // Verify every line in every generation parses as complete valid JSON.
        let mut files = vec![writer.active_path().to_path_buf()];
        for i in 1..=3 {
            let p = rotated_path(writer.active_path(), i);
            if p.exists() {
                files.push(p);
            }
        }
        for file in files {
            let content = std::fs::read_to_string(&file).expect("read rotated file");
            for raw_line in content.lines() {
                let parsed: serde_json::Value = serde_json::from_str(raw_line)
                    .expect("JSON line must stay intact across rotation");
                assert!(parsed.get("seq").is_some());
            }
        }
        assert!(dir.path().join("participant1.log").exists());
    }

    #[test]
    fn log_hub_tails_and_filters_levels() {
        let hub = LogHub::new();
        hub.push("p1", "2026-11-19 DEBUG detail");
        hub.push("p1", r#"{"level":"INFO","message":"boot ok"}"#);
        hub.push("p1", "2026-11-19 WARN slow query");
        hub.push("p2", "ERROR fatal crash");

        let p1_warns = hub.tail(Some("p1"), LogLevel::Warn, 10);
        assert_eq!(p1_warns.len(), 1);
        assert_eq!(p1_warns[0].level, LogLevel::Warn);

        let all_err = hub.tail(None, LogLevel::Error, 10);
        assert_eq!(all_err.len(), 1);
        assert_eq!(all_err[0].node, "p2");
    }

    #[test]
    fn redact_log_line_masks_urls_bearer_jwts_and_kv_secrets() {
        let pg = redact_log_line(
            "connecting postgres://canton_user:supersecret123@db.internal:5432/app?sslmode=require done",
        );
        assert_eq!(
            pg,
            "connecting postgres://canton_user:****@db.internal:5432/app?sslmode=require done"
        );

        let email_and_url = redact_log_line(
            "operator alice@example.com failed opening postgres://u:s@host:5432/db",
        );
        assert_eq!(
            email_and_url,
            "operator alice@example.com failed opening postgres://u:****@host:5432/db"
        );

        let bearer_jwt = redact_log_line(
            "hdr Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sig123456 rejected",
        );
        assert!(!bearer_jwt.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!bearer_jwt.contains("sig123456"));
        assert!(bearer_jwt.contains("Bearer ****"));

        let standalone_jwt =
            redact_log_line("decoded jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.abcdef123 ok");
        assert_eq!(standalone_jwt, "decoded jwt <redacted-jwt> ok");

        let kv = redact_log_line(
            "opts password=mysecret token=\"tok-xyz\" api_key='k123' token_count=7",
        );
        assert!(!kv.contains("mysecret"));
        assert!(!kv.contains("tok-xyz"));
        assert!(!kv.contains("k123"));
        assert!(kv.contains("password=****"));
        assert!(kv.contains("token=\"****\""));
        assert!(kv.contains("api_key='****'"));
        assert!(kv.contains("token_count=7"));

        let json_line = redact_log_line(
            r#"{"level":"WARN","secret":"s3cr3t","jwt_hmac_secret": "unsafe-dev","message":"ok"}"#,
        );
        assert!(!json_line.contains("s3cr3t"));
        assert!(!json_line.contains("unsafe-dev"));
        assert!(json_line.contains(r#""level":"WARN""#));
    }

    #[test]
    fn parse_strict_and_http_logs_query_validate_and_clamp() {
        assert_eq!(LogLevel::parse_strict("debug"), Some(LogLevel::Debug));
        assert_eq!(LogLevel::parse_strict("WARN"), Some(LogLevel::Warn));
        assert_eq!(LogLevel::parse_strict("err"), Some(LogLevel::Error));
        assert_eq!(LogLevel::parse_strict("bogus"), None);

        let def = parse_http_logs_query(None).expect("default query");
        assert_eq!(def.node, None);
        assert_eq!(def.min_level, LogLevel::Info);
        assert_eq!(def.limit, DEFAULT_HTTP_LOGS_LIMIT);

        let clamped =
            parse_http_logs_query(Some("node=p1&level=warn&limit=5000")).expect("clamped query");
        assert_eq!(clamped.node.as_deref(), Some("p1"));
        assert_eq!(clamped.min_level, LogLevel::Warn);
        assert_eq!(clamped.limit, MAX_HTTP_LOGS_LIMIT);

        assert!(parse_http_logs_query(Some("level=invalid")).is_err());
        assert!(parse_http_logs_query(Some("limit=0")).is_err());
        assert!(parse_http_logs_query(Some("limit=abc")).is_err());
        assert!(parse_http_logs_query(Some("node=%ZZ")).is_err());
    }
}
