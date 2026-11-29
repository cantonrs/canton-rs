//! Deterministic Zero-Network Offline HTML Exporter (`canton-rs simulate export`, `S-SIM-012`).
//!
//! [CANTON-NOTE: INVARIANT]
//! - Zero external resources (`VW-A2`, `VW-03`): exact CSP
//!   `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">`,
//!   zero `http://`/`https://`/`//` links, zero `fetch(`/XHR/WebSocket/`import(`, inline HTML5
//!   `<svg>` without `xmlns="http://..."`.
//! - Injection safety (`VW-A3`, `VW-04`): JSON inside `<script id="simrun-data" type="application/json">`
//!   escapes `</` -> `<\/`, `<!--` -> `\u003c!--`, `-->` -> `--\u003e`, U+2028/U+2029; all Rust
//!   HTML interpolations pass through `escape_html`; inline JS uses strictly `textContent` and
//!   CSS class toggles (zero `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`eval`).
//! - Byte-identical determinism (`VW-A5`, `VW-06`): zero current wall-clock timestamps, zero
//!   relative times, zero randomness, zero `HashMap`/`HashSet`, zero CSS animations.
//! - Atomic write & permissions (`README:858`, `RT-044`): rejects symlink/directory targets
//!   (`EXIT_PREFLIGHT`) after stripping trailing separators, re-validates parent & ancestors
//!   against symlink TOCTOU, writes `tmp` (`OsRng` + `create_new` + `O_NOFOLLOW` + `0600`) ->
//!   `fsync` -> `rename`, always enforcing mode `0600`.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value as Json};

use crate::commands::exit_code::{exit_with_message, EXIT_INTERNAL, EXIT_PREFLIGHT};
use crate::commands::simulate::{canonicalize_json, exceeded_limits_warning_line};
use crate::commands::simulate_diag::parse_diagnostics;
use crate::commands::simulate_record::store::{strip_trailing_separators, PayloadMode};

use super::overview::{
    build_overview_model, format_path, OverviewEdge, OverviewEdgeStatus, OverviewModel, TxTreeNode,
    MAX_TX_TREE_DEPTH, OVERVIEW_N_MAX, OVERVIEW_P_MAX, REASON_PRIORITY,
};
use super::{SimViewRun, MISSING_AUTH_LABEL, NOT_RECORDED_LABEL, SCALE_EXCEEDED_LABEL};

/// Exact Content-Security-Policy header value required by `S-SIM-012` (`VW-A2`).
pub const EXPORT_CSP_CONTENT: &str =
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'";

/// Maximum total size in bytes allowed for a rendered offline HTML export (`RT-042`).
pub const MAX_HTML_EXPORT_BYTES: usize = 32 * 1024 * 1024;

/// Pure-integer SVG vertical pitch per party/node row (px).
const SVG_ROW_PITCH: usize = 44;
/// Pure-integer SVG top anchor offset (px).
const SVG_ROW_OFFSET: usize = 24;
/// Pure-integer SVG viewport width (px).
const SVG_WIDTH: usize = 220;

/// Escapes untrusted text for safe insertion into HTML element bodies and quoted attributes.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

/// Escapes canonical JSON for safe embedding inside `<script type="application/json">` (`VW-A3`).
///
/// [CANTON-NOTE: DEFENSIVE] Single-pass scanner (`RT-042`) replacing `</` with `<\/`, `<!--` with
/// `\u003c!--`, `-->` with `--\u003e`, case-insensitive `<script` with `\u003cscript`, and
/// U+2028/U+2029 with `\u2028`/`\u2029`. Every substitution is strictly valid RFC-8259 JSON string
/// syntax so `JSON.parse()` recovers the exact original strings while guaranteeing zero raw
/// `<script`, `</script>`, or HTML comment breakouts anywhere inside the embedded JSON block.
pub fn escape_json_for_script(raw_json: &str) -> String {
    let bytes = raw_json.as_bytes();
    let mut out = String::with_capacity(raw_json.len());
    let mut last = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'<' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    out.push_str(&raw_json[last..i]);
                    out.push_str("<\\/");
                    i += 2;
                    last = i;
                    continue;
                }
                if i + 3 < bytes.len() && &bytes[i + 1..i + 4] == b"!--" {
                    // Escape `<` as `\u003c` and advance by 1 so overlapping `<!-->` / `<!--->`
                    // sequences still neutralize `-->` on subsequent iterations.
                    out.push_str(&raw_json[last..i]);
                    out.push_str("\\u003c");
                    i += 1;
                    last = i;
                    continue;
                }
                if i + 6 < bytes.len() && bytes[i + 1..i + 7].eq_ignore_ascii_case(b"script") {
                    out.push_str(&raw_json[last..i]);
                    out.push_str("\\u003c");
                    out.push_str(&raw_json[i + 1..i + 7]);
                    i += 7;
                    last = i;
                    continue;
                }
                i += 1;
            }
            b'-' => {
                if i + 2 < bytes.len() && bytes[i + 1] == b'-' && bytes[i + 2] == b'>' {
                    out.push_str(&raw_json[last..i]);
                    out.push_str("--\\u003e");
                    i += 3;
                    last = i;
                    continue;
                }
                i += 1;
            }
            0xE2 if i + 2 < bytes.len() && bytes[i + 1] == 0x80 => {
                if bytes[i + 2] == 0xA8 {
                    out.push_str(&raw_json[last..i]);
                    out.push_str("\\u2028");
                    i += 3;
                    last = i;
                    continue;
                }
                if bytes[i + 2] == 0xA9 {
                    out.push_str(&raw_json[last..i]);
                    out.push_str("\\u2029");
                    i += 3;
                    last = i;
                    continue;
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    out.push_str(&raw_json[last..]);
    out
}

/// Returns `true` ONLY for exact OS root-level directory aliases on macOS (`/tmp`, `/var`, `/etc`)
/// so user paths like `/tmp/<new-dir>/out.html` are not falsely rejected while every user-level
/// symlink component (e.g. `/tmp/foo/sym_parent/existing_sub/out.html`) is strictly refused.
fn is_macos_root_system_alias(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(path.to_str(), Some("/tmp" | "/var" | "/etc"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

/// Validates `--html <OUT>` BEFORE writing: strips trailing `/`, rejects symlink/directory
/// targets, and walks EVERY ancestor prefix consistently (whether `parent` exists or not) to
/// block symlinked ancestors (`sym_parent/existing_sub/out.html` and `sym_parent/new_sub/out.html`)
/// without falsely rejecting OS root aliases (`/tmp`, `/var`, `/etc` on macOS).
pub fn validate_export_target(raw_path: &Path) -> Result<PathBuf, String> {
    if raw_path.as_os_str().is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--html output path must not be empty",
        ));
    }
    let norm = strip_trailing_separators(raw_path);
    if norm.as_os_str().is_empty() || norm == Path::new("/") || norm == Path::new(".") {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("--html output path '{}' is a directory", raw_path.display()),
        ));
    }

    if let Ok(meta) = fs::symlink_metadata(&norm) {
        if meta.file_type().is_symlink() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("refusing symlinked --html target '{}'", norm.display()),
            ));
        }
        if meta.is_dir() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("refusing directory --html target '{}'", norm.display()),
            ));
        }
    }

    let parent = norm
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    // [CANTON-NOTE: DEFENSIVE] Walk every ancestor component top-down regardless of whether
    // `parent` exists so `sym_parent/existing_sub/out.html` cannot bypass the check while
    // non-existent subdirs under `/tmp` remain allowed on macOS.
    let mut prefix = PathBuf::new();
    for comp in parent.components() {
        prefix.push(comp);
        if prefix == Path::new("/") || prefix == Path::new(".") {
            continue;
        }
        match fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if is_macos_root_system_alias(&prefix) {
                        continue;
                    }
                    return Err(exit_with_message(
                        EXIT_PREFLIGHT,
                        format!(
                            "refusing symlinked ancestor '{}' for --html",
                            prefix.display()
                        ),
                    ));
                }
                if !meta.is_dir() {
                    return Err(exit_with_message(
                        EXIT_PREFLIGHT,
                        format!(
                            "ancestor path '{}' for --html is not a directory",
                            prefix.display()
                        ),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Remaining deeper subdirectories do not exist yet and will be created cleanly.
                break;
            }
            Err(e) => {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!("cannot stat ancestor '{}': {e}", prefix.display()),
                ));
            }
        }
    }

    Ok(norm)
}

fn random_hex_16() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Walks `parent` top-down, rejecting any symlinked ancestor (except macOS root aliases) and
/// creating missing subdirectories one component at a time to narrow symlink TOCTOU (`RT-044`).
fn ensure_parent_dirs_no_symlink(parent: &Path) -> Result<(), String> {
    let mut prefix = PathBuf::new();
    for comp in parent.components() {
        prefix.push(comp);
        if prefix == Path::new("/") || prefix == Path::new(".") {
            continue;
        }
        match fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if is_macos_root_system_alias(&prefix) {
                        continue;
                    }
                    return Err(exit_with_message(
                        EXIT_PREFLIGHT,
                        format!(
                            "refusing symlinked ancestor '{}' for --html",
                            prefix.display()
                        ),
                    ));
                }
                if !meta.is_dir() {
                    return Err(exit_with_message(
                        EXIT_PREFLIGHT,
                        format!(
                            "ancestor path '{}' for --html is not a directory",
                            prefix.display()
                        ),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match fs::create_dir(&prefix) {
                Ok(()) => {}
                Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&prefix).map_err(|se| {
                        exit_with_message(
                            EXIT_PREFLIGHT,
                            format!("cannot stat ancestor '{}': {se}", prefix.display()),
                        )
                    })?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(exit_with_message(
                            EXIT_PREFLIGHT,
                            format!(
                                "refusing non-directory or symlinked ancestor '{}' for --html",
                                prefix.display()
                            ),
                        ));
                    }
                }
                Err(ce) => {
                    return Err(exit_with_message(
                        EXIT_INTERNAL,
                        format!("failed to create directory '{}': {ce}", prefix.display()),
                    ));
                }
            },
            Err(e) => {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!("cannot stat ancestor '{}': {e}", prefix.display()),
                ));
            }
        }
    }
    Ok(())
}

/// Atomically writes `bytes` to `target` (`tmp` -> `fsync` -> `rename` -> `fsync(parent)`),
/// re-validating parent/ancestors against symlink TOCTOU (`RT-044`) and enforcing `0600`
/// permissions before `rename` whenever `mode_0600` is `true` (`README:858`).
pub fn write_html_atomic(target: &Path, bytes: &[u8], mode_0600: bool) -> Result<(), String> {
    // [CANTON-NOTE: DEFENSIVE] Re-validate target and every ancestor immediately before creating
    // directories or temp files so a symlink swap during `render_html` (or direct callers) is
    // rejected with `EXIT_PREFLIGHT` (`RT-044`).
    let norm = validate_export_target(target)?;
    let parent = norm
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    ensure_parent_dirs_no_symlink(parent)?;

    // Re-check parent & ancestors immediately prior to temp file creation.
    let _ = validate_export_target(&norm)?;

    let tmp_path = parent.join(format!(
        ".tmp-export-{}-{}.html",
        std::process::id(),
        random_hex_16()
    ));

    let write_res: Result<(), String> = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(if mode_0600 { 0o600 } else { 0o644 })
            .custom_flags(libc::O_NOFOLLOW);
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("create temp HTML '{}': {e}", tmp_path.display()))?;

        #[cfg(unix)]
        if mode_0600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("fchmod 0600 '{}': {e}", tmp_path.display()))?;
        }

        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("write/fsync '{}': {e}", tmp_path.display()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(exit_with_message(EXIT_INTERNAL, err));
    }

    // Re-validate target and ancestors immediately prior to atomic rename.
    if let Err(err) = validate_export_target(&norm) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(e) = fs::rename(&tmp_path, &norm) {
        let _ = fs::remove_file(&tmp_path);
        return Err(exit_with_message(
            EXIT_INTERNAL,
            format!(
                "atomic rename '{}' -> '{}': {e}",
                tmp_path.display(),
                norm.display()
            ),
        ));
    }

    let mut dir_opts = OpenOptions::new();
    dir_opts.read(true);
    #[cfg(unix)]
    dir_opts.custom_flags(libc::O_NOFOLLOW);
    if let Ok(dir_handle) = dir_opts.open(parent) {
        let _ = dir_handle.sync_all();
    }

    Ok(())
}

fn check_html_size_limit(current_bytes: usize) -> Result<(), String> {
    if current_bytes > MAX_HTML_EXPORT_BYTES {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "rendered HTML export exceeds maximum allowed size ({MAX_HTML_EXPORT_BYTES} bytes)"
            ),
        ));
    }
    Ok(())
}

/// Renders a verified or live [`SimViewRun`] into a single byte-deterministic offline HTML document.
pub fn render_html(run: &SimViewRun) -> Result<String, String> {
    let overview = build_overview_model(run);

    let embedded_doc = canonicalize_json(json!({
        "id": run.id,
        "input": run.input,
        "manifest": run.manifest,
        "report": run.report,
        "trace": run.trace,
        "visibility": run.visibility,
    }));
    let embedded_raw = serde_json::to_string(&embedded_doc)
        .map_err(|e| exit_with_message(EXIT_INTERNAL, format!("serialize embedded JSON: {e}")))?;
    check_html_size_limit(embedded_raw.len())?;
    let embedded_safe = escape_json_for_script(&embedded_raw);
    drop(embedded_raw);
    check_html_size_limit(embedded_safe.len())?;

    let initial_cap = embedded_safe
        .len()
        .saturating_add(16 * 1024)
        .min(MAX_HTML_EXPORT_BYTES);
    let mut out = String::with_capacity(initial_cap);
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    let _ = writeln!(
        out,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"{EXPORT_CSP_CONTENT}\">"
    );
    let _ = writeln!(
        out,
        "<title>canton-rs simulate export - {}</title>",
        escape_html(&overview.run_id)
    );
    out.push_str("<style>\n");
    out.push_str(INLINE_CSS);
    out.push_str("</style>\n</head>\n<body>\n");

    render_overview_section(&mut out, run, &overview);
    check_html_size_limit(out.len())?;
    render_tree_section(&mut out, run, &overview)?;
    check_html_size_limit(out.len())?;
    render_cost_section(&mut out, run);
    render_visibility_section(&mut out, &overview);
    render_trace_section(&mut out, run, &overview);
    render_limits_section(&mut out, run);
    check_html_size_limit(out.len().saturating_add(embedded_safe.len()))?;

    out.push_str("<script id=\"simrun-data\" type=\"application/json\">");
    out.push_str(&embedded_safe);
    out.push_str("</script>\n");

    out.push_str("<script>\n");
    out.push_str(INLINE_JS);
    out.push_str("</script>\n</body>\n</html>\n");
    check_html_size_limit(out.len())?;
    Ok(out)
}

fn render_overview_section(out: &mut String, run: &SimViewRun, overview: &OverviewModel) {
    let cost_total_str = overview
        .cost_total
        .map_or_else(|| "none".to_string(), |c| c.to_string());
    let payload_str = match run.manifest.payload {
        PayloadMode::Redacted => "redacted",
        PayloadMode::Included => "included",
    };

    out.push_str("<section id=\"section-overview\" class=\"overview-section\"");
    let _ = writeln!(
        out,
        " data-p-max=\"{OVERVIEW_P_MAX}\" data-n-max=\"{OVERVIEW_N_MAX}\">"
    );
    out.push_str("<h1>Simulation Overview</h1>\n");

    // Header bar (`manifest.json` + `report.json` values only; zero wall-clock/relative time).
    out.push_str("<div class=\"overview-header\">\n");
    append_meta_pill(out, "id", &overview.run_id);
    append_meta_pill(out, "cantonRsCommit", &overview.canton_rs_commit);
    append_meta_pill(out, "baseState", &overview.base_state_summary);
    append_meta_pill(out, "outcome", &overview.outcome);
    append_meta_pill(out, "cost.total", &cost_total_str);
    append_meta_pill(out, "trafficControl", &overview.traffic_control);
    append_meta_pill(out, "payload", payload_str);
    out.push_str("</div>\n");

    out.push_str("<div id=\"overview-selection\" class=\"selection-bar\"></div>\n");
    out.push_str("<div class=\"overview-grid\">\n");

    // Left column: Parties in exact `visibility.json` order (or deterministic fallback order).
    out.push_str("<div class=\"overview-col overview-parties\">\n<h2>Parties</h2>\n");
    if overview.parties.is_empty() {
        out.push_str("<p class=\"muted\">(none)</p>\n");
    } else {
        for (idx, p) in overview.parties.iter().enumerate() {
            let esc_party = escape_html(&p.party);
            let _ = write!(
                out,
                "<button type=\"button\" class=\"card party-card\" data-party=\"{esc_party}\" data-index=\"{idx}\" title=\"{esc_party}\"><span class=\"card-title\">{esc_party}</span><span class=\"badges\">"
            );
            for role in &p.roles {
                let esc_role = escape_html(role);
                let _ = write!(out, "<span class=\"badge badge-role\">{esc_role}</span>");
            }
            if p.missing_auth {
                let _ = write!(
                    out,
                    "<span class=\"badge badge-danger\">{}</span>",
                    escape_html(MISSING_AUTH_LABEL)
                );
            }
            out.push_str("</span></button>\n");
        }
    }
    out.push_str("</div>\n");

    // Edge pane between Parties and Nodes (`VW-A7`, `VW-A8`, `VW-A9`).
    out.push_str("<div class=\"overview-col overview-edges\">\n<h2>Visibility Edges</h2>\n");
    match &overview.edge_status {
        OverviewEdgeStatus::NotRecorded => {
            let _ = writeln!(
                out,
                "<div class=\"notice notice-missing\" data-edge-status=\"not-recorded\">{}</div>",
                escape_html(NOT_RECORDED_LABEL)
            );
        }
        OverviewEdgeStatus::ScaleExceeded {
            party_count,
            node_count,
        } => {
            let _ = writeln!(
                out,
                "<div class=\"notice notice-scale\" data-edge-status=\"scale-exceeded\"><strong>{}</strong> (parties={party_count}, P_MAX={OVERVIEW_P_MAX}; nodes={node_count}, N_MAX={OVERVIEW_N_MAX}) — <a href=\"#section-visibility\">Jump to Visibility Matrix</a></div>",
                escape_html(SCALE_EXCEEDED_LABEL)
            );
        }
        OverviewEdgeStatus::Rendered { edges } => {
            render_overview_svg(out, overview.parties.len(), overview.nodes.len(), edges);
        }
    }
    out.push_str("</div>\n");

    // Middle column: Transaction tree nodes (root expanded, children collapsed).
    out.push_str("<div class=\"overview-col overview-nodes\">\n<h2>Nodes</h2>\n");
    if overview.nodes.is_empty() {
        out.push_str("<p class=\"muted\">(none)</p>\n");
    } else {
        for (idx, node) in overview.nodes.iter().enumerate() {
            let esc_path = escape_html(&node.path_str);
            let esc_kind = escape_html(&node.kind);
            let esc_tpl = escape_html(&node.template_id);
            let open_attr = if node.depth == 0 { " open" } else { "" };
            let _ = write!(
                out,
                "<details class=\"card node-card\" data-path=\"{esc_path}\" data-index=\"{idx}\"{open_attr}><summary><span class=\"mono\">{esc_path}</span> <span class=\"badge\">{esc_kind}</span> <span>{esc_tpl}</span>"
            );
            if let Some(ref ch) = node.choice {
                let _ = write!(out, " <span class=\"mono\">:{}</span>", escape_html(ch));
            }
            if let Some(steps) = node.steps_inclusive {
                let _ = write!(out, " <span class=\"badge\">steps={steps}</span>");
            }
            if node.is_failure {
                out.push_str(" <span class=\"badge badge-danger\">failure</span>");
            }
            out.push_str("</summary><div class=\"node-meta\">");
            let _ = write!(
                out,
                "cid=<span class=\"mono\">{}</span>",
                escape_html(&node.contract_id)
            );
            out.push_str("</div></details>\n");
        }
    }
    out.push_str("</div>\n");

    // Right column: Trace list in `path` order.
    out.push_str("<div class=\"overview-col overview-trace\">\n<h2>Trace</h2>\n");
    if run.trace.as_ref().is_none_or(Json::is_null) {
        let _ = writeln!(
            out,
            "<div class=\"notice notice-missing\">{}</div>",
            escape_html(NOT_RECORDED_LABEL)
        );
    } else if overview.trace_nodes.is_empty() {
        out.push_str("<p class=\"muted\">(empty trace)</p>\n");
    } else {
        out.push_str("<ul class=\"trace-list\">\n");
        for tn in &overview.trace_nodes {
            let esc_path = escape_html(&tn.path_str);
            let esc_auth = escape_html(&tn.auth_status);
            let cls = if tn.is_failure {
                " class=\"trace-item trace-failure\""
            } else {
                " class=\"trace-item\""
            };
            let _ = writeln!(
                out,
                "<li{cls} data-path=\"{esc_path}\"><span class=\"mono\">{esc_path}</span> steps=(inc={}, exc={}) auth=<span class=\"mono\">{esc_auth}</span></li>",
                tn.steps_inclusive, tn.steps_exclusive
            );
        }
        out.push_str("</ul>\n");
    }
    out.push_str("</div>\n");

    out.push_str("</div>\n</section>\n");
}

fn render_overview_svg(
    out: &mut String,
    party_count: usize,
    node_count: usize,
    edges: &[OverviewEdge],
) {
    let rows = party_count.max(node_count).max(1);
    let svg_height = rows * SVG_ROW_PITCH + 16;

    // [CANTON-NOTE: INVARIANT] HTML5 inline `<svg>` omits `xmlns="http://..."` so zero external
    // URLs exist anywhere in the exported document (`VW-A2`).
    let _ = writeln!(
        out,
        "<svg class=\"overview-svg\" viewBox=\"0 0 {SVG_WIDTH} {svg_height}\" data-edge-status=\"rendered\" data-p-max=\"{OVERVIEW_P_MAX}\" data-n-max=\"{OVERVIEW_N_MAX}\">"
    );
    for edge in edges {
        let y1 = SVG_ROW_OFFSET + edge.party_index * SVG_ROW_PITCH;
        let y2 = SVG_ROW_OFFSET + edge.node_index * SVG_ROW_PITCH;
        let esc_party = escape_html(&edge.party);
        let esc_path = escape_html(&edge.path_str);
        let esc_reason = escape_html(&edge.primary_reason);
        let esc_all = escape_html(&edge.all_reasons.join(", "));
        let _ = writeln!(
            out,
            "<path class=\"vis-edge reason-{esc_reason}\" d=\"M 0 {y1} C 90 {y1}, 130 {y2}, {SVG_WIDTH} {y2}\" data-party=\"{esc_party}\" data-path=\"{esc_path}\" data-reason=\"{esc_reason}\"><title>{esc_party} -&gt; {esc_path}: {esc_all}</title></path>"
        );
    }
    out.push_str("</svg>\n");

    out.push_str("<div class=\"edge-legend\">");
    for &reason in &REASON_PRIORITY {
        let esc_r = escape_html(reason);
        let _ = write!(
            out,
            "<span class=\"legend-item reason-{esc_r}\">{esc_r}</span>"
        );
    }
    out.push_str("</div>\n");
}

fn append_meta_pill(out: &mut String, key: &str, val: &str) {
    let _ = writeln!(
        out,
        "<span class=\"meta-pill\"><span class=\"meta-key\">{}</span>=<span class=\"meta-val\" data-meta=\"{}\">{}</span></span>",
        escape_html(key),
        escape_html(key),
        escape_html(val)
    );
}

fn render_tree_section(
    out: &mut String,
    run: &SimViewRun,
    overview: &OverviewModel,
) -> Result<(), String> {
    out.push_str("<details open id=\"section-tree\" class=\"panel\">\n<summary>1. Transaction Tree</summary>\n<div class=\"panel-body\">\n");

    if let Some(ref err) = run.report.error {
        let _ = writeln!(
            out,
            "<div class=\"notice notice-danger\"><strong>Error:</strong> {} (category={}): {}</div>",
            escape_html(&err.code),
            err.category,
            escape_html(&err.message)
        );
    }

    if overview.nodes.is_empty() {
        out.push_str("<p class=\"muted\">(no transaction events)</p>\n");
    } else {
        out.push_str("<div class=\"tx-tree\">\n");
        let roots: Vec<usize> = overview
            .nodes
            .iter()
            .filter(|n| n.parent_index.is_none())
            .map(|n| n.index)
            .collect();
        for root_idx in roots {
            render_tx_tree_iterative(out, &overview.nodes, root_idx)?;
        }
        out.push_str("</div>\n");
    }

    // Created contracts table
    let _ = writeln!(out, "<h3>Created ({})</h3>", run.report.created.len());
    if !run.report.created.is_empty() {
        out.push_str("<table><thead><tr><th>Contract ID</th><th>Template</th><th>Signatories</th><th>Observers</th></tr></thead><tbody>\n");
        for entry in &run.report.created {
            let _ = writeln!(
                out,
                "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&entry.contract_id),
                escape_html(&entry.template_id),
                escape_html(&entry.signatories.join(", ")),
                escape_html(&entry.observers.join(", "))
            );
        }
        out.push_str("</tbody></table>\n");
    }

    // Archived contracts table
    let _ = writeln!(out, "<h3>Archived ({})</h3>", run.report.archived.len());
    if !run.report.archived.is_empty() {
        out.push_str(
            "<table><thead><tr><th>Contract ID</th><th>Template</th></tr></thead><tbody>\n",
        );
        for entry in &run.report.archived {
            let _ = writeln!(
                out,
                "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                escape_html(&entry.contract_id),
                escape_html(&entry.template_id)
            );
        }
        out.push_str("</tbody></table>\n");
    }

    // Views table
    let _ = writeln!(out, "<h3>Views ({})</h3>", run.report.views.len());
    if !run.report.views.is_empty() {
        out.push_str("<table><thead><tr><th>Index</th><th>Informees</th></tr></thead><tbody>\n");
        for view in &run.report.views {
            let _ = writeln!(
                out,
                "<tr><td class=\"mono\">{}</td><td>{}</td></tr>",
                view.index,
                escape_html(&view.informees.join(", "))
            );
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("</div>\n</details>\n");
    Ok(())
}

enum TreeRenderFrame {
    Enter { idx: usize, depth: usize },
    Exit,
}

/// Renders a transaction tree iteratively with an explicit stack and `MAX_TX_TREE_DEPTH` guard
/// so deeply nested `ExercisedEvent` chains can never stack-overflow (`RT-042`).
fn render_tx_tree_iterative(
    out: &mut String,
    nodes: &[TxTreeNode],
    root_idx: usize,
) -> Result<(), String> {
    let mut stack = vec![TreeRenderFrame::Enter {
        idx: root_idx,
        depth: 0,
    }];

    while let Some(frame) = stack.pop() {
        match frame {
            TreeRenderFrame::Exit => {
                out.push_str("</div>\n</details>\n");
            }
            TreeRenderFrame::Enter { idx, depth } => {
                let Some(node) = nodes.get(idx) else {
                    continue;
                };
                check_html_size_limit(out.len())?;

                let open_attr = if node.depth == 0 { " open" } else { "" };
                let _ = write!(
                    out,
                    "<details class=\"tree-node\"{open_attr} data-path=\"{}\"><summary><span class=\"mono\">{}</span> <span class=\"badge\">{}</span> <span class=\"mono\">{}</span>",
                    escape_html(&node.path_str),
                    escape_html(&node.path_str),
                    escape_html(&node.kind),
                    escape_html(&node.template_id)
                );
                if let Some(ref ch) = node.choice {
                    let _ = write!(out, " <span class=\"mono\">:{}</span>", escape_html(ch));
                }
                if let Some(steps) = node.steps_inclusive {
                    let _ = write!(out, " <span class=\"badge\">steps={steps}</span>");
                }
                if node.is_failure {
                    out.push_str(" <span class=\"badge badge-danger\">failure</span>");
                }
                out.push_str("</summary>\n<div class=\"tree-node-body\">\n");
                let _ = writeln!(
                    out,
                    "<div>contractId=<span class=\"mono\">{}</span></div>",
                    escape_html(&node.contract_id)
                );
                if !node.signatories.is_empty() {
                    let _ = writeln!(
                        out,
                        "<div>signatories={}</div>",
                        escape_html(&node.signatories.join(", "))
                    );
                }
                if !node.observers.is_empty() {
                    let _ = writeln!(
                        out,
                        "<div>observers={}</div>",
                        escape_html(&node.observers.join(", "))
                    );
                }
                if !node.acting_parties.is_empty() {
                    let _ = writeln!(
                        out,
                        "<div>actingParties={}</div>",
                        escape_html(&node.acting_parties.join(", "))
                    );
                }
                if !node.payload_fields.is_empty() {
                    out.push_str("<div class=\"payload-box\">");
                    for (k, v) in &node.payload_fields {
                        let pretty = serde_json::to_string(&canonicalize_json(v.clone()))
                            .unwrap_or_default();
                        let _ = writeln!(
                            out,
                            "<div><span class=\"meta-key\">{}</span>: <code class=\"payload-val\">{}</code></div>",
                            escape_html(k),
                            escape_html(&pretty)
                        );
                    }
                    out.push_str("</div>\n");
                }

                stack.push(TreeRenderFrame::Exit);
                if !node.children.is_empty() {
                    if depth >= MAX_TX_TREE_DEPTH {
                        let _ = writeln!(
                            out,
                            "<div class=\"muted\">(max tree depth {MAX_TX_TREE_DEPTH} reached; {} child node(s) omitted)</div>",
                            node.children.len()
                        );
                    } else {
                        for &child_idx in node.children.iter().rev() {
                            stack.push(TreeRenderFrame::Enter {
                                idx: child_idx,
                                depth: depth + 1,
                            });
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn render_cost_section(out: &mut String, run: &SimViewRun) {
    out.push_str("<details open id=\"section-cost\" class=\"panel\">\n<summary>2. Cost &amp; Size</summary>\n<div class=\"panel-body\">\n");
    out.push_str("<table><thead><tr><th>Metric</th><th>Value</th></tr></thead><tbody>\n");
    match &run.report.cost {
        Some(cost) => {
            append_kv_row(out, "cost.trafficControl", cost.traffic_control.as_str());
            append_kv_row(out, "cost.request", &cost.request.to_string());
            append_kv_row(out, "cost.response", &cost.response.to_string());
            append_kv_row(out, "cost.total", &cost.total.to_string());
        }
        None => {
            append_kv_row(out, "cost", "none");
        }
    }
    append_kv_row(
        out,
        "size.requestEnvelopeBytes",
        &run.report.size.request_envelope_bytes.to_string(),
    );
    append_kv_row(
        out,
        "size.envelopes",
        &run.report.size.envelopes.to_string(),
    );
    append_kv_row(out, "engine.steps", &run.report.engine.steps.to_string());
    append_kv_row(
        out,
        "engine.evalMicros",
        &run.report.engine.eval_micros.to_string(),
    );
    out.push_str("</tbody></table>\n");

    if let Some(ref raw_diag) = run.report.diagnostics {
        if let Some(diag) = parse_diagnostics(raw_diag) {
            if let Some(ref traffic) = diag.traffic {
                if !traffic.envelopes.is_empty() {
                    out.push_str("<h3>Envelopes</h3>\n<table><thead><tr><th>Kind</th><th>Plain Bytes</th><th>Recipients</th><th>Cost Bytes</th></tr></thead><tbody>\n");
                    for env in &traffic.envelopes {
                        let _ = writeln!(
                            out,
                            "<tr><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                            escape_html(&env.kind),
                            env.plain_bytes,
                            env.recipients,
                            env.cost_bytes
                        );
                    }
                    out.push_str("</tbody></table>\n");
                }
            }
        }
    }

    out.push_str("</div>\n</details>\n");
}

fn append_kv_row(out: &mut String, key: &str, val: &str) {
    let _ = writeln!(
        out,
        "<tr><td>{}</td><td class=\"mono\" data-metric=\"{}\">{}</td></tr>",
        escape_html(key),
        escape_html(key),
        escape_html(val)
    );
}

fn render_visibility_section(out: &mut String, overview: &OverviewModel) {
    out.push_str("<details open id=\"section-visibility\" class=\"panel\">\n<summary>3. Visibility Matrix</summary>\n<div class=\"panel-body\">\n");
    let Some(ref matrix) = overview.visibility_matrix else {
        let _ = writeln!(
            out,
            "<div class=\"notice notice-missing\">{}</div>\n</div>\n</details>",
            escape_html(NOT_RECORDED_LABEL)
        );
        return;
    };

    out.push_str("<table><thead><tr><th>Event</th><th>Path</th><th>Kind</th><th>Target</th>");
    for party in &matrix.parties {
        let _ = write!(out, "<th>{}</th>", escape_html(party));
    }
    out.push_str("</tr></thead><tbody>\n");

    for row in &matrix.events {
        let target = match row.choice.as_deref() {
            Some(ch) => format!("{}:{ch}", row.template_id),
            None => row.template_id.clone(),
        };
        let _ = write!(
            out,
            "<tr><td class=\"mono\">#{} (n{})</td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td>",
            row.event_index,
            row.node_id,
            escape_html(&format_path(&row.path)),
            escape_html(row.kind.as_str()),
            escape_html(&target)
        );
        for party in &matrix.parties {
            let cell_text = match row.cells.get(party) {
                Some(cell) if cell.visible => {
                    let reasons: Vec<&str> = cell.reasons.iter().map(|r| r.as_str()).collect();
                    format!("YES ({})", reasons.join(", "))
                }
                _ => "-".to_string(),
            };
            let _ = write!(out, "<td>{}</td>", escape_html(&cell_text));
        }
        out.push_str("</tr>\n");
    }

    out.push_str("</tbody></table>\n</div>\n</details>\n");
}

fn render_trace_section(out: &mut String, run: &SimViewRun, overview: &OverviewModel) {
    out.push_str("<details open id=\"section-trace\" class=\"panel\">\n<summary>4. Execution Trace</summary>\n<div class=\"panel-body\">\n");
    if run.trace.as_ref().is_none_or(Json::is_null) {
        let _ = writeln!(
            out,
            "<div class=\"notice notice-missing\">{}</div>\n</div>\n</details>",
            escape_html(NOT_RECORDED_LABEL)
        );
        return;
    }

    if let Some(ref fail) = overview.trace_failure {
        let loc_str = fail
            .location
            .as_deref()
            .map_or_else(String::new, |l| format!(" ({l})"));
        let _ = writeln!(
            out,
            "<div class=\"notice notice-danger\"><strong>Failure:</strong> {} at path={}{}: {}</div>",
            escape_html(&fail.kind),
            escape_html(&fail.path_str),
            escape_html(&loc_str),
            escape_html(&fail.message)
        );
    }

    out.push_str("<table><thead><tr><th>Path</th><th>Kind</th><th>Template</th><th>Choice</th><th>Steps (inc/exc)</th><th>Auth</th><th>Location</th></tr></thead><tbody>\n");
    for tn in &overview.trace_nodes {
        let _ = writeln!(
            out,
            "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{} / {}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
            escape_html(&tn.path_str),
            escape_html(&tn.kind),
            escape_html(&tn.template_id),
            escape_html(tn.choice.as_deref().unwrap_or("-")),
            tn.steps_inclusive,
            tn.steps_exclusive,
            escape_html(&tn.auth_status),
            escape_html(tn.location.as_deref().unwrap_or("-"))
        );
    }
    out.push_str("</tbody></table>\n</div>\n</details>\n");
}

fn render_limits_section(out: &mut String, run: &SimViewRun) {
    out.push_str("<details open id=\"section-limits\" class=\"panel\">\n<summary>5. Limits</summary>\n<div class=\"panel-body\">\n");
    if let Some(warn) = exceeded_limits_warning_line(&run.report.limits) {
        let _ = writeln!(
            out,
            "<div class=\"notice notice-danger\">{}</div>",
            escape_html(&warn)
        );
    }
    if run.report.limits.is_empty() {
        out.push_str("<p class=\"muted\">(none)</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>ID</th><th>Name</th><th>Observed</th><th>Limit</th><th>Verdict</th></tr></thead><tbody>\n");
        for entry in &run.report.limits {
            let _ = writeln!(
                out,
                "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                escape_html(&entry.id),
                escape_html(entry.name.as_deref().unwrap_or("-")),
                entry.observed,
                entry.limit,
                escape_html(entry.verdict.as_str())
            );
        }
        out.push_str("</tbody></table>\n");
    }
    out.push_str("</div>\n</details>\n");
}

const INLINE_CSS: &str = r#"
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { font-family: system-ui, -apple-system, sans-serif; margin: 16px; line-height: 1.45; max-width: 1600px; }
h1 { font-size: 22px; margin: 0 0 10px 0; }
h2 { font-size: 15px; margin: 0 0 8px 0; }
h3 { font-size: 14px; margin: 12px 0 6px 0; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.muted { opacity: 0.7; }
.overview-section { border: 1px solid rgba(128,128,128,0.45); border-radius: 8px; padding: 14px; margin-bottom: 16px; }
.overview-header { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
.meta-pill { border: 1px solid rgba(128,128,128,0.45); border-radius: 4px; padding: 2px 8px; font-size: 12px; max-width: 100%; overflow-wrap: anywhere; }
.meta-key { font-weight: 600; }
.selection-bar { min-height: 20px; font-size: 12.5px; opacity: 0.85; margin-bottom: 10px; overflow-wrap: anywhere; }
.overview-grid { display: grid; grid-template-columns: minmax(190px, 240px) 220px minmax(300px, 1fr) minmax(240px, 290px); gap: 14px; align-items: start; }
@media (max-width: 1080px) { .overview-grid { grid-template-columns: 1fr; } }
.overview-col { min-width: 0; overflow: hidden; }
.card { display: block; width: 100%; max-width: 100%; overflow: hidden; overflow-wrap: anywhere; text-align: left; border: 1px solid rgba(128,128,128,0.45); border-radius: 6px; padding: 8px 10px; margin-bottom: 8px; background: transparent; color: inherit; }
.party-card { cursor: pointer; min-height: 44px; }
.party-card .card-title { display: block; width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; font-weight: 600; margin-bottom: 4px; }
.node-card { min-height: 44px; }
.node-card > summary { cursor: pointer; overflow-wrap: anywhere; word-break: break-word; font-size: 12.5px; line-height: 1.45; }
.node-meta { margin-top: 6px; padding-top: 5px; border-top: 1px dashed rgba(128,128,128,0.4); font-size: 11.5px; opacity: 0.85; overflow-wrap: anywhere; word-break: break-all; }
.card.selected { outline: 2px solid #2563eb; border-color: #2563eb; }
.badges { display: inline-flex; flex-wrap: wrap; gap: 4px; }
.badge { display: inline-block; border: 1px solid rgba(128,128,128,0.55); border-radius: 3px; padding: 0 5px; font-size: 11px; white-space: nowrap; }
.badge-role { border-color: #2563eb; color: #2563eb; }
.badge-danger { border-color: #dc2626; color: #dc2626; font-weight: 600; }
.overview-svg { width: 220px; height: auto; display: block; }
.vis-edge { fill: none; stroke-width: 2; opacity: 0.85; }
.vis-edge.dimmed { opacity: 0.12; }
.vis-edge.highlighted { stroke-width: 3.5; opacity: 1; }
.reason-signatory { stroke: #2563eb; color: #2563eb; }
.reason-observer { stroke: #059669; color: #059669; }
.reason-actor { stroke: #d97706; color: #d97706; }
.reason-choice-observer { stroke: #7c3aed; color: #7c3aed; }
.reason-witness-by-ancestor { stroke: #0891b2; color: #0891b2; }
.reason-divulged { stroke: #dc2626; color: #dc2626; }
.edge-legend { display: flex; flex-wrap: wrap; gap: 5px; font-size: 11px; margin-top: 8px; }
.legend-item { border: 1px solid currentColor; border-radius: 3px; padding: 1px 5px; }
.notice { border: 1px solid rgba(128,128,128,0.5); border-radius: 4px; padding: 8px; margin: 6px 0; font-size: 12.5px; overflow-wrap: anywhere; }
.notice-danger { border-color: #dc2626; color: #dc2626; }
.notice-scale { border-color: #d97706; }
.trace-list { list-style: none; padding: 0; margin: 0; }
.trace-item { border: 1px solid rgba(128,128,128,0.45); border-radius: 5px; padding: 5px 8px; margin-bottom: 6px; font-size: 12px; overflow-wrap: anywhere; }
.trace-failure { border-color: #dc2626; }
.panel { border: 1px solid rgba(128,128,128,0.45); border-radius: 8px; padding: 10px 14px; margin-bottom: 12px; }
.panel > summary { cursor: pointer; font-weight: 600; font-size: 15px; }
.panel-body { margin-top: 8px; overflow-x: auto; }
.tree-node { margin-left: 14px; border-left: 1px solid rgba(128,128,128,0.45); padding-left: 8px; margin-top: 6px; overflow-wrap: anywhere; }
.payload-box { margin: 4px 0; padding: 4px 6px; border: 1px dashed rgba(128,128,128,0.5); font-size: 12px; overflow-wrap: anywhere; }
table { border-collapse: collapse; width: 100%; font-size: 12.5px; margin: 6px 0; }
th, td { border: 1px solid rgba(128,128,128,0.4); padding: 5px 8px; text-align: left; overflow-wrap: anywhere; word-break: break-word; }
"#;

const INLINE_JS: &str = r#"
(function () {
  const P_MAX = 8;
  const N_MAX = 24;
  const dataEl = document.getElementById("simrun-data");
  const statusEl = document.getElementById("overview-selection");
  if (!dataEl) { return; }
  let parsed = null;
  try {
    parsed = JSON.parse(dataEl.textContent || "{}");
  } catch (_err) {
    return;
  }
  const edges = Array.prototype.slice.call(document.querySelectorAll(".vis-edge"));
  const partyCards = Array.prototype.slice.call(document.querySelectorAll(".party-card"));
  const nodeCards = Array.prototype.slice.call(document.querySelectorAll(".node-card"));
  let activeFilter = null;

  function applySelection() {
    partyCards.forEach(function (el) {
      const matched = activeFilter && activeFilter.kind === "party" && el.getAttribute("data-party") === activeFilter.value;
      el.classList.toggle("selected", Boolean(matched));
    });
    nodeCards.forEach(function (el) {
      const matched = activeFilter && activeFilter.kind === "node" && el.getAttribute("data-path") === activeFilter.value;
      el.classList.toggle("selected", Boolean(matched));
    });
    edges.forEach(function (edge) {
      if (!activeFilter) {
        edge.classList.remove("highlighted");
        edge.classList.remove("dimmed");
        return;
      }
      const attr = activeFilter.kind === "party" ? "data-party" : "data-path";
      const match = edge.getAttribute(attr) === activeFilter.value;
      edge.classList.toggle("highlighted", match);
      edge.classList.toggle("dimmed", !match);
    });
    if (statusEl) {
      if (!activeFilter) {
        statusEl.textContent = "Run " + (parsed.id || "") + " (P_MAX=" + P_MAX + ", N_MAX=" + N_MAX + ") - click a party or node to highlight edges";
      } else {
        statusEl.textContent = "Selected " + activeFilter.kind + ": " + activeFilter.value;
      }
    }
  }

  partyCards.forEach(function (el) {
    el.addEventListener("click", function () {
      const val = el.getAttribute("data-party") || "";
      if (activeFilter && activeFilter.kind === "party" && activeFilter.value === val) {
        activeFilter = null;
      } else {
        activeFilter = { kind: "party", value: val };
      }
      applySelection();
    });
  });

  nodeCards.forEach(function (el) {
    el.addEventListener("click", function () {
      const val = el.getAttribute("data-path") || "";
      if (activeFilter && activeFilter.kind === "node" && activeFilter.value === val) {
        activeFilter = null;
      } else {
        activeFilter = { kind: "node", value: val };
      }
      applySelection();
    });
  });

  applySelection();
})();
"#;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::time::{SystemTime, UNIX_EPOCH};

    use serde_json::json;

    use crate::commands::simulate::SimulationReport;
    use crate::commands::simulate_record::store::{
        BaseStateRef, PayloadMode, SimRunManifest, SIMRUN_FORMAT_VERSION,
    };
    use crate::commands::simulate_view::SimViewRun;

    use super::{
        escape_html, escape_json_for_script, render_html, write_html_atomic, EXPORT_CSP_CONTENT,
        MAX_HTML_EXPORT_BYTES,
    };

    fn synthetic_run_with_events(events: serde_json::Value) -> SimViewRun {
        let report: SimulationReport = serde_json::from_value(json!({
            "outcome": "accepted",
            "error": null,
            "transaction": { "updateId": "sim-rt042", "events": events },
            "created": [],
            "archived": [],
            "views": [],
            "cost": { "request": 100, "response": 20, "total": 120, "trafficControl": "on" },
            "size": { "requestEnvelopeBytes": 64, "envelopes": 1 },
            "engine": { "steps": 10, "evalMicros": 5 },
            "limits": []
        }))
        .expect("parse report");
        SimViewRun {
            id: "20261128T000000Z-rt042".to_string(),
            manifest: SimRunManifest {
                base_state: BaseStateRef::Instance {
                    acs_digest: "0".repeat(64),
                    instance: "test".to_string(),
                    ledger_end: 1,
                },
                canton_rs_commit: "deadbeef".to_string(),
                created_at: "2026-11-28T00:00:00Z".to_string(),
                dar_sha256: Vec::new(),
                format_version: SIMRUN_FORMAT_VERSION.to_string(),
                hints: None,
                mode: "instance".to_string(),
                party_mapping: BTreeMap::new(),
                payload: PayloadMode::Redacted,
                traffic_params: None,
            },
            input: json!({ "actAs": ["alice::1220"], "commands": [] }),
            report,
            trace: None,
            visibility: None,
            live: None,
        }
    }

    #[test]
    fn json_script_escape_neutralizes_script_and_comment_breakouts_and_parses_cleanly() {
        let attack = serde_json::json!({
            "templateId": "pkg:Main:</script><ScRiPt>alert(1)</script>",
            "comment": "<!-- breakout --> <!--> <!---> \u{2028}\u{2029}"
        });
        let raw = serde_json::to_string(&attack).expect("serialize");
        let safe = escape_json_for_script(&raw);
        assert!(!safe.contains("</"), "must escape </: {safe}");
        assert!(!safe.contains("<!--"), "must escape <!--: {safe}");
        assert!(!safe.contains("-->"), "must escape -->: {safe}");
        assert!(
            !safe.to_ascii_lowercase().contains("<script"),
            "must escape <script: {safe}"
        );
        assert!(!safe.contains('\u{2028}'));
        assert!(!safe.contains('\u{2029}'));
        let reparsed: serde_json::Value =
            serde_json::from_str(&safe).expect("escaped JSON must remain strictly valid RFC-8259");
        assert_eq!(reparsed, attack);
    }

    #[test]
    fn html_escape_and_csp_constants_are_strict() {
        let escaped = escape_html("<script>\"'&</script>");
        assert_eq!(escaped, "&lt;script&gt;&quot;&#x27;&amp;&lt;/script&gt;");
        assert_eq!(
            EXPORT_CSP_CONTENT,
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"
        );
    }

    #[test]
    fn rt042_deep_10000_exercised_chain_renders_iteratively_without_stack_overflow() {
        let n = 10_000usize;
        let events: Vec<serde_json::Value> = (0..n)
            .map(|i| {
                json!({
                    "ExercisedEvent": {
                        "nodeId": i as u64,
                        "lastDescendantNodeId": (n - 1) as u64,
                        "contractId": format!("#c-{i}"),
                        "templateId": "pkg1:Main:Deep",
                        "choice": "Step",
                        "consuming": false,
                        "actingParties": ["alice::1220"]
                    }
                })
            })
            .collect();
        let run = synthetic_run_with_events(serde_json::Value::Array(events));
        let html = render_html(&run).expect("10,000-deep chain must render without stack overflow");
        assert!(html.len() <= MAX_HTML_EXPORT_BYTES);
        assert!(html.contains("id=\"section-tree\""));
    }

    #[test]
    fn rt042_html_export_rejects_payload_exceeding_max_bytes() {
        let mut run = synthetic_run_with_events(json!([]));
        run.input = json!({ "oversized": "A".repeat(MAX_HTML_EXPORT_BYTES + 1024) });
        let err = render_html(&run).expect_err("oversized export must be rejected");
        assert!(err.contains("exceeds maximum allowed size"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn rt044_write_html_atomic_rejects_symlinks_directly_and_sets_0600() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root =
            std::env::temp_dir().join(format!("crs-rt044-unit-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&root).expect("mkdir");

        let real_dir = root.join("real");
        fs::create_dir_all(&real_dir).expect("mkdir real");
        let sym_dir = root.join("sym-dir");
        symlink(&real_dir, &sym_dir).expect("symlink dir");

        let err_parent = write_html_atomic(&sym_dir.join("out.html"), b"<html></html>", true)
            .expect_err("symlinked parent must be rejected");
        assert!(err_parent.contains("refusing symlinked"), "{err_parent}");
        assert!(!real_dir.join("out.html").exists());

        let sym_target = root.join("sym-file.html");
        symlink(real_dir.join("redirected.html"), &sym_target).expect("symlink file");
        let err_target = write_html_atomic(&sym_target, b"<html></html>", true)
            .expect_err("symlinked target must be rejected");
        assert!(err_target.contains("refusing symlinked"), "{err_target}");

        let ok_target = real_dir.join("nested").join("ok.html");
        write_html_atomic(&ok_target, b"<html>ok</html>", true).expect("write valid target");
        let mode = fs::metadata(&ok_target).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let _ = fs::remove_dir_all(&root);
    }
}
