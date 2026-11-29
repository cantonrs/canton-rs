//! Interactive 5-Tab `ratatui` TUI Viewer and Headless `TestBackend` Renderer (`S-SIM-012`).
//!
//! [CANTON-NOTE: INVARIANT]
//! - Reuses `supervisor::tui::theme` (`Color::Reset` + `Modifier::REVERSED | Modifier::BOLD`) and
//!   `supervisor::tui::backend` (`CrosstermBackend`, `TerminalGuard`, `read_key_timeout`, `Key`)
//!   so dark, light, navy, and Solarized themes stay legible with zero extra Cargo dependencies.
//! - Clean shutdown (`VW-A6`, `VW-07`): RAII `TerminalGuard` + Unix `SIGINT`/`SIGTERM` `sigaction`
//!   flag + panic hook guarantee raw mode and alternate screen are restored in `< 1s` with zero
//!   dangling server connections.
//! - Headless rendering (`render_tui_to_string`) uses `ratatui_core::backend::TestBackend` with
//!   zero TTY required (`VW-01`, `VW-05`).
//! - Never recomputes numbers from `report.json`, `trace.json`, or `visibility.json` (`VW-A1`, `A6`).

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

use crossterm::cursor::Show;
use crossterm::execute;
use crossterm::terminal::{disable_raw_mode, LeaveAlternateScreen};
use ratatui_core::backend::TestBackend;
use ratatui_core::buffer::Buffer;
use ratatui_core::layout::{Constraint, Direction, Layout, Rect};
use ratatui_core::style::{Color, Modifier, Style};
use ratatui_core::terminal::{Frame, Terminal};
use ratatui_core::text::{Line, Span};
use ratatui_widgets::block::Block;
use ratatui_widgets::borders::Borders;
use ratatui_widgets::paragraph::Paragraph;

use crate::commands::simulate::exceeded_limits_warning_line;
use crate::commands::simulate_diag::parse_diagnostics;
use crate::commands::simulate_record::store::PayloadMode;
use crate::commands::supervisor::tui::backend::{
    read_key_timeout, CrosstermBackend, Key, TerminalGuard,
};
use crate::commands::supervisor::tui::theme::{
    active_tab_style, focused_selected_style, inactive_tab_style, normal_text_style,
    panel_border_style,
};
use crate::commands::supervisor::tx_explain::{render_matrix_text, VisibilityMatrix};

use super::overview::{build_overview_model, OverviewModel};
use super::{SimViewRun, SimViewTab, NOT_RECORDED_LABEL};

/// Maximum visual indentation depth in the TUI Tree tab (`RT-042`).
///
/// [CANTON-NOTE: DEFENSIVE] Prevents $O(N^2)$ whitespace allocation on deeply nested trees.
pub const MAX_DISPLAY_DEPTH: usize = 16;

/// Strips ANSI/VT escape sequences (CSI, OSC, DCS/SOS/PM/APC, 2-byte ESC, 8-bit C1 sequences),
/// C0/DEL/C1 control characters, and Unicode bidi override characters from untrusted `.simrun/1`
/// text before rendering to interactive TUI or `--headless-tab` (`RT-043`).
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            // 7-bit ESC sequence (`0x1B`).
            '\x1b' => match chars.peek().copied() {
                // CSI: `ESC [` followed by params (`0x30..=0x3F`), intermediates (`0x20..=0x2F`), final (`0x40..=0x7E`).
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                // OSC (`ESC ]`), DCS (`ESC P`), SOS (`ESC X`), PM (`ESC ^`), APC (`ESC _`):
                // terminated by BEL (`\x07`), 7-bit ST (`ESC \`), or 8-bit ST (`U+009C`).
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' || c == '\u{009c}' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                // Any other 2-byte ESC sequence (`ESC <printable>`).
                Some(next) if (' '..='~').contains(&next) => {
                    let _ = chars.next();
                }
                _ => {}
            },
            // 8-bit C1 CSI (`U+009B`).
            '\u{009b}' => {
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            // 8-bit C1 OSC/DCS/SOS/PM/APC (`U+009D`, `U+0090`, `U+0098`, `U+009E`, `U+009F`).
            '\u{009d}' | '\u{0090}' | '\u{0098}' | '\u{009e}' | '\u{009f}' => {
                while let Some(c) = chars.next() {
                    if c == '\x07' || c == '\u{009c}' {
                        break;
                    }
                    if c == '\x1b' && chars.peek() == Some(&'\\') {
                        let _ = chars.next();
                        break;
                    }
                }
            }
            // Normalize safe whitespace that would otherwise break single-line TUI layout.
            '\t' | '\r' | '\n' => out.push(' '),
            // Strip remaining C0 (< 0x20), DEL (0x7F), C1 (U+0080..=U+009F), and bidi overrides.
            c if c.is_control()
                || matches!(
                    c,
                    '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{200e}'
                        | '\u{200f}'
                        | '\u{061c}'
                ) => {}
            other => out.push(other),
        }
    }

    out
}

fn sanitize_joined(items: &[String]) -> String {
    items
        .iter()
        .map(|s| sanitize_terminal_text(s))
        .collect::<Vec<_>>()
        .join(", ")
}

static STOP_SIGNALED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_stop_signal(_sig: libc::c_int) {
    // Async-signal-safe atomic flag write only; main loop exits cleanly and drops TerminalGuard.
    STOP_SIGNALED.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
struct SignalGuard {
    prev_int: libc::sigaction,
    prev_term: libc::sigaction,
}

#[cfg(unix)]
impl SignalGuard {
    fn install() -> Self {
        STOP_SIGNALED.store(false, Ordering::SeqCst);
        let mut act: libc::sigaction = unsafe {
            // SAFETY: `libc::sigaction` is a plain C POD struct valid for zero-initialization.
            std::mem::zeroed()
        };
        act.sa_sigaction = handle_stop_signal as *const () as usize;
        act.sa_flags = 0; // Deliberately omit SA_RESTART so `libc::poll` wakes immediately with EINTR.
        unsafe {
            // SAFETY: `act.sa_mask` is a valid mutable pointer to a stack `sigset_t`.
            libc::sigemptyset(&mut act.sa_mask);
        }
        let mut prev_int: libc::sigaction = unsafe {
            // SAFETY: `libc::sigaction` is a plain C POD struct valid for zero-initialization.
            std::mem::zeroed()
        };
        let mut prev_term: libc::sigaction = unsafe {
            // SAFETY: `libc::sigaction` is a plain C POD struct valid for zero-initialization.
            std::mem::zeroed()
        };
        unsafe {
            // SAFETY: Installing an async-signal-safe `SIGINT` handler with valid stack structs.
            libc::sigaction(libc::SIGINT, &act, &mut prev_int);
        }
        unsafe {
            // SAFETY: Installing an async-signal-safe `SIGTERM` handler with valid stack structs.
            libc::sigaction(libc::SIGTERM, &act, &mut prev_term);
        }
        Self {
            prev_int,
            prev_term,
        }
    }
}

#[cfg(unix)]
impl Drop for SignalGuard {
    fn drop(&mut self) {
        unsafe {
            // SAFETY: Restoring previous `SIGINT` handler captured during `install()`.
            libc::sigaction(libc::SIGINT, &self.prev_int, std::ptr::null_mut());
        }
        unsafe {
            // SAFETY: Restoring previous `SIGTERM` handler captured during `install()`.
            libc::sigaction(libc::SIGTERM, &self.prev_term, std::ptr::null_mut());
        }
        STOP_SIGNALED.store(false, Ordering::SeqCst);
    }
}

/// Interactive state for the 5-tab simulation viewer.
pub struct ViewerState {
    pub active_tab: SimViewTab,
    pub selected_line: usize,
    pub scroll_offset: usize,
    pub status_banner: Option<String>,
    pub overview: OverviewModel,
}

impl ViewerState {
    /// Initializes viewer state on `tab` from a verified or live [`SimViewRun`].
    pub fn new(run: &SimViewRun, tab: SimViewTab) -> Self {
        Self {
            active_tab: tab,
            selected_line: 0,
            scroll_offset: 0,
            status_banner: None,
            overview: build_overview_model(run),
        }
    }

    fn switch_tab(&mut self, tab: SimViewTab) {
        if self.active_tab != tab {
            self.active_tab = tab;
            self.selected_line = 0;
            self.scroll_offset = 0;
        }
    }

    fn move_selection(&mut self, delta: isize, total_lines: usize) {
        if total_lines == 0 {
            self.selected_line = 0;
            self.scroll_offset = 0;
            return;
        }
        let max_idx = total_lines.saturating_sub(1);
        let next = if delta < 0 {
            self.selected_line.saturating_sub(delta.unsigned_abs())
        } else {
            self.selected_line
                .saturating_add(delta as usize)
                .min(max_idx)
        };
        self.selected_line = next;
    }
}

/// Builds the exact display lines for `tab` directly from recorded/live JSON values (`VW-A1`).
///
/// [CANTON-NOTE: DEFENSIVE] Every untrusted field and final display line passes through
/// [`sanitize_terminal_text`] so raw ANSI/CSI/OSC/C1 sequences can never reach the terminal
/// (`RT-043`).
pub fn build_tab_lines(run: &SimViewRun, overview: &OverviewModel, tab: SimViewTab) -> Vec<String> {
    let lines = match tab {
        SimViewTab::Tree => build_tree_tab_lines(run, overview),
        SimViewTab::Cost => build_cost_tab_lines(run),
        SimViewTab::Visibility => build_visibility_tab_lines(run, overview),
        SimViewTab::Trace => build_trace_tab_lines(run, overview),
        SimViewTab::Limits => build_limits_tab_lines(run),
    };
    lines.iter().map(|l| sanitize_terminal_text(l)).collect()
}

fn build_tree_tab_lines(run: &SimViewRun, overview: &OverviewModel) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!("Outcome : {}", run.report.outcome.display_label()));
    if let Some(ref err) = run.report.error {
        lines.push(format!(
            "Error   : {} (category={}): {}",
            sanitize_terminal_text(&err.code),
            err.category,
            sanitize_terminal_text(&err.message)
        ));
    }

    lines.push(format!(
        "Transaction Tree ({} nodes):",
        overview.nodes.len()
    ));
    if overview.nodes.is_empty() {
        lines.push("  (no transaction events)".to_string());
    } else {
        for node in &overview.nodes {
            let clamped_depth = node.depth.min(MAX_DISPLAY_DEPTH);
            let indent = "  ".repeat(clamped_depth + 1);
            let mut row = format!(
                "{indent}{} {} {} cid={}",
                sanitize_terminal_text(&node.path_str),
                sanitize_terminal_text(&node.kind),
                sanitize_terminal_text(&node.template_id),
                sanitize_terminal_text(&node.contract_id)
            );
            if let Some(ref ch) = node.choice {
                row.push_str(&format!(" choice={}", sanitize_terminal_text(ch)));
            }
            if let Some(steps) = node.steps_inclusive {
                row.push_str(&format!(" steps={steps}"));
            }
            if node.is_failure {
                row.push_str(" [FAILURE]");
            }
            lines.push(row);
        }
    }

    lines.push(format!("Created ({}):", run.report.created.len()));
    for entry in &run.report.created {
        lines.push(format!(
            "  - {}  {}  signatories=[{}]  observers=[{}]",
            sanitize_terminal_text(&entry.contract_id),
            sanitize_terminal_text(&entry.template_id),
            sanitize_joined(&entry.signatories),
            sanitize_joined(&entry.observers),
        ));
    }

    lines.push(format!("Archived ({}):", run.report.archived.len()));
    for entry in &run.report.archived {
        lines.push(format!(
            "  - {}  {}",
            sanitize_terminal_text(&entry.contract_id),
            sanitize_terminal_text(&entry.template_id)
        ));
    }

    lines.push(format!("Views ({}):", run.report.views.len()));
    for view in &run.report.views {
        lines.push(format!(
            "  - view[{}]  informees=[{}]",
            view.index,
            sanitize_joined(&view.informees),
        ));
    }

    lines
}

fn build_cost_tab_lines(run: &SimViewRun) -> Vec<String> {
    let mut lines = Vec::new();
    // [CANTON-NOTE: INVARIANT] Display exact verbatim `u64` values from `report.json` (VW-A1).
    // NEVER recompute `total` from `request + response`.
    match &run.report.cost {
        Some(cost) => {
            lines.push(format!(
                "trafficControl       : {}",
                sanitize_terminal_text(cost.traffic_control.as_str())
            ));
            lines.push(format!("cost.request         : {}", cost.request));
            lines.push(format!("cost.response        : {}", cost.response));
            lines.push(format!("cost.total           : {}", cost.total));
        }
        None => {
            lines.push("trafficControl       : none".to_string());
            lines.push("cost                 : none".to_string());
        }
    }
    lines.push(format!(
        "requestEnvelopeBytes : {}",
        run.report.size.request_envelope_bytes
    ));
    lines.push(format!(
        "envelopes            : {}",
        run.report.size.envelopes
    ));
    lines.push(format!(
        "engine.steps         : {}",
        run.report.engine.steps
    ));
    lines.push(format!(
        "engine.evalMicros    : {}",
        run.report.engine.eval_micros
    ));

    if let Some(ref raw_diag) = run.report.diagnostics {
        if let Some(diag) = parse_diagnostics(raw_diag) {
            if let Some(ref traffic) = diag.traffic {
                if !traffic.envelopes.is_empty() {
                    lines.push(format!("Envelope Breakdown ({}):", traffic.envelopes.len()));
                    for env in &traffic.envelopes {
                        lines.push(format!(
                            "  - {}  plainBytes={}  recipients={}  costBytes={}",
                            sanitize_terminal_text(&env.kind),
                            env.plain_bytes,
                            env.recipients,
                            env.cost_bytes
                        ));
                    }
                }
                if let Some(ref payers) = traffic.payer_breakdown {
                    lines.push("Payer Breakdown:".to_string());
                    if let Some(ref sub) = payers.submitting_participant {
                        lines.push(format!(
                            "  submitter  {}  request={}  response={}  total={}",
                            sanitize_terminal_text(&sub.participant_id),
                            sub.request_cost_bytes,
                            sub.response_cost_bytes,
                            sub.total_cost_bytes
                        ));
                    }
                    for conf in &payers.confirming_participants {
                        lines.push(format!(
                            "  confirmer  {}  response={}",
                            sanitize_terminal_text(&conf.participant_id),
                            conf.response_cost_bytes
                        ));
                    }
                    for obs in &payers.observer_only_participants {
                        lines.push(format!(
                            "  observer   {}  paid={}  addedToSubmitter={}",
                            sanitize_terminal_text(&obs.participant_id),
                            obs.estimated_traffic_paid_bytes,
                            obs.added_request_cost_to_submitter_bytes
                        ));
                    }
                }
            }
        }
    }

    lines
}

fn build_visibility_tab_lines(run: &SimViewRun, overview: &OverviewModel) -> Vec<String> {
    if let Some(ref matrix) = overview.visibility_matrix {
        return render_matrix_text(matrix)
            .lines()
            .map(sanitize_terminal_text)
            .collect();
    }
    if let Some(ref raw_vis) = run.visibility {
        if !raw_vis.is_null() {
            if let Ok(matrix) = serde_json::from_value::<VisibilityMatrix>(raw_vis.clone()) {
                return render_matrix_text(&matrix)
                    .lines()
                    .map(sanitize_terminal_text)
                    .collect();
            }
        }
    }
    vec![NOT_RECORDED_LABEL.to_string()]
}

fn build_trace_tab_lines(run: &SimViewRun, overview: &OverviewModel) -> Vec<String> {
    if run.trace.as_ref().is_none_or(serde_json::Value::is_null) {
        return vec![NOT_RECORDED_LABEL.to_string()];
    }

    let mut lines = Vec::new();
    if let Some(ref fail) = overview.trace_failure {
        match &fail.location {
            Some(loc) => lines.push(format!(
                "Failure : {} at path={} ({}): {}",
                sanitize_terminal_text(&fail.kind),
                sanitize_terminal_text(&fail.path_str),
                sanitize_terminal_text(loc),
                sanitize_terminal_text(&fail.message)
            )),
            None => lines.push(format!(
                "Failure : {} at path={}: {}",
                sanitize_terminal_text(&fail.kind),
                sanitize_terminal_text(&fail.path_str),
                sanitize_terminal_text(&fail.message)
            )),
        }
    }

    lines.push(format!("Trace Nodes ({}):", overview.trace_nodes.len()));
    for node in &overview.trace_nodes {
        let mut row = format!(
            "  {}  kind={}  template={}",
            sanitize_terminal_text(&node.path_str),
            sanitize_terminal_text(&node.kind),
            sanitize_terminal_text(&node.template_id)
        );
        if let Some(ref ch) = node.choice {
            row.push_str(&format!("  choice={}", sanitize_terminal_text(ch)));
        }
        row.push_str(&format!(
            "  steps=(inc={}, exc={})  auth={}",
            node.steps_inclusive,
            node.steps_exclusive,
            sanitize_terminal_text(&node.auth_status)
        ));
        if let Some(ref loc) = node.location {
            row.push_str(&format!("  loc={}", sanitize_terminal_text(loc)));
        }
        if node.is_failure {
            row.push_str("  [FAILURE]");
        }
        lines.push(row);
    }

    lines
}

fn build_limits_tab_lines(run: &SimViewRun) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(warn) = exceeded_limits_warning_line(&run.report.limits) {
        lines.push(sanitize_terminal_text(&warn));
    }
    if run.report.limits.is_empty() {
        lines.push("Limits : (none)".to_string());
    } else {
        lines.push(format!("Limits ({}):", run.report.limits.len()));
        for entry in &run.report.limits {
            let name = entry.name.as_deref().unwrap_or("-");
            lines.push(format!(
                "  {}  {}  observed={}  limit={}  verdict={}",
                sanitize_terminal_text(&entry.id),
                sanitize_terminal_text(name),
                entry.observed,
                entry.limit,
                sanitize_terminal_text(entry.verdict.as_str())
            ));
        }
    }
    lines
}

/// Renders one complete frame of the 5-tab simulation viewer.
pub fn render_viewer_frame(frame: &mut Frame<'_>, run: &SimViewRun, state: &mut ViewerState) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(1),
            Constraint::Min(4),
            Constraint::Length(1),
        ])
        .split(frame.area());

    render_header(frame, layout[0], run, state);
    render_tab_bar(frame, layout[1], state.active_tab);
    render_body(frame, layout[2], run, state);
    render_footer(frame, layout[3], run, state);
}

fn render_header(frame: &mut Frame<'_>, area: Rect, run: &SimViewRun, state: &ViewerState) {
    let cost_str = state
        .overview
        .cost_total
        .map_or_else(|| "none".to_string(), |c| c.to_string());
    let payload_str = match run.manifest.payload {
        PayloadMode::Redacted => "redacted",
        PayloadMode::Included => "included",
    };
    let mode_tag = if run.live.is_some() {
        if run.live.as_ref().is_some_and(|l| l.saved_path.is_some()) {
            "LIVE (saved)"
        } else {
            "LIVE (unsaved)"
        }
    } else {
        "RECORDED"
    };

    let line = Line::from(vec![
        Span::styled(
            " canton-rs simulate tui ",
            Style::default()
                .fg(Color::LightCyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "[{mode_tag}] id={} | outcome={} | cost.total={} (tc={}) | payload={payload_str}",
                sanitize_terminal_text(&run.id),
                sanitize_terminal_text(&state.overview.outcome),
                cost_str,
                sanitize_terminal_text(&state.overview.traffic_control)
            ),
            normal_text_style(),
        ),
    ]);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(panel_border_style(false));
    let header = Paragraph::new(line).block(block).style(normal_text_style());
    frame.render_widget(header, area);
}

fn render_tab_bar(frame: &mut Frame<'_>, area: Rect, active: SimViewTab) {
    let mut spans = Vec::new();
    for (idx, tab) in SimViewTab::ALL.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled("  ", normal_text_style()));
        }
        let style = if *tab == active {
            active_tab_style()
        } else {
            inactive_tab_style()
        };
        spans.push(Span::styled(format!(" {} ", tab.label()), style));
    }
    let bar = Paragraph::new(Line::from(spans)).style(normal_text_style());
    frame.render_widget(bar, area);
}

fn render_body(frame: &mut Frame<'_>, area: Rect, run: &SimViewRun, state: &mut ViewerState) {
    let raw_lines = build_tab_lines(run, &state.overview, state.active_tab);
    let inner_height = area.height.saturating_sub(2) as usize;

    if raw_lines.is_empty() {
        state.selected_line = 0;
        state.scroll_offset = 0;
    } else {
        let max_idx = raw_lines.len().saturating_sub(1);
        if state.selected_line > max_idx {
            state.selected_line = max_idx;
        }
        if inner_height > 0 {
            if state.selected_line < state.scroll_offset {
                state.scroll_offset = state.selected_line;
            } else if state.selected_line >= state.scroll_offset + inner_height {
                state.scroll_offset = state.selected_line + 1 - inner_height;
            }
        }
    }

    let visible_lines: Vec<Line<'_>> = raw_lines
        .iter()
        .enumerate()
        .skip(state.scroll_offset)
        .take(inner_height.max(1))
        .map(|(idx, text)| {
            let style = if idx == state.selected_line {
                focused_selected_style()
            } else {
                normal_text_style()
            };
            Line::from(Span::styled(text.as_str(), style))
        })
        .collect();

    let title = format!(
        " {} ({}/{}) ",
        state.active_tab.label(),
        if raw_lines.is_empty() {
            0
        } else {
            state.selected_line + 1
        },
        raw_lines.len()
    );
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(panel_border_style(true));
    let body = Paragraph::new(visible_lines)
        .block(block)
        .style(normal_text_style());
    frame.render_widget(body, area);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, run: &SimViewRun, state: &ViewerState) {
    let help = if let Some(ref msg) = state.status_banner {
        format!(
            " {}  |  [t]Tree [c]Cost [v]Vis [s]Trace [l]Limits [q/Esc]Quit",
            sanitize_terminal_text(msg)
        )
    } else if run.live.is_some() {
        " [t]Tree [c]Cost [v]Vis [s]Trace [l]Limits [w]Write .simrun [j/k/↑/↓]Scroll [q/Esc/Ctrl-C]Quit".to_string()
    } else {
        " [t]Tree [c]Cost [v]Vis [s]Trace [l]Limits [Tab]Next [j/k/↑/↓]Scroll [q/Esc/Ctrl-C]Quit"
            .to_string()
    };
    let footer = Paragraph::new(Line::from(Span::styled(help, normal_text_style())))
        .style(normal_text_style());
    frame.render_widget(footer, area);
}

/// Renders one tab to an in-memory `ratatui_core::buffer::Buffer` using `TestBackend` (zero TTY).
pub fn render_tui_to_buffer(
    run: &SimViewRun,
    tab: SimViewTab,
    width: u16,
    height: u16,
) -> Result<Buffer, String> {
    let backend = TestBackend::new(width, height);
    let mut terminal =
        Terminal::new(backend).map_err(|e| format!("failed to init TestBackend terminal: {e}"))?;
    let mut state = ViewerState::new(run, tab);
    terminal
        .draw(|f| render_viewer_frame(f, run, &mut state))
        .map_err(|e| format!("failed to draw headless TUI frame: {e}"))?;
    Ok(terminal.backend().buffer().clone())
}

fn symbol_col_width(sym: &str) -> u16 {
    if sym.is_ascii() {
        return 1;
    }
    if sym.chars().any(|c| {
        matches!(
            c as u32,
            0x1100..=0x115F
                | 0x2E80..=0x303E
                | 0x3041..=0x33FF
                | 0x3400..=0x4DBF
                | 0x4E00..=0x9FFF
                | 0xA960..=0xA97C
                | 0xAC00..=0xD7A3
                | 0xF900..=0xFAFF
                | 0xFE10..=0xFE6F
                | 0xFF00..=0xFF60
                | 0xFFE0..=0xFFE6
        )
    }) {
        2
    } else {
        1
    }
}

/// Converts a `ratatui_core::buffer::Buffer` into deterministic newline-separated UTF-8 text.
///
/// [CANTON-NOTE: DEFENSIVE] `ratatui_core::buffer::Buffer::set_stringn` resets the trailing cell
/// following a 2-column CJK/wide glyph to `" "`. Advancing `x` by [`symbol_col_width`] skips
/// those hidden continuation cells so wide-character labels extract verbatim.
pub fn buffer_to_string(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in 0..buf.area.height {
        let mut line = String::with_capacity(buf.area.width as usize);
        let mut x = 0u16;
        while x < buf.area.width {
            if let Some(cell) = buf.cell((x, y)) {
                let sym = cell.symbol();
                if !sym.is_empty() {
                    line.push_str(sym);
                    x = x.saturating_add(symbol_col_width(sym));
                    continue;
                }
            }
            x = x.saturating_add(1);
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// Renders one tab headlessly via `TestBackend` into plain text (`VW-01`, `VW-05`).
pub fn render_tui_to_string(
    run: &SimViewRun,
    tab: SimViewTab,
    width: u16,
    height: u16,
) -> Result<String, String> {
    let buf = render_tui_to_buffer(run, tab, width, height)?;
    Ok(buffer_to_string(&buf))
}

/// Runs the interactive 5-tab TUI event loop with clean RAII terminal & signal restoration (`VW-07`).
pub fn run_interactive_tui(mut run: SimViewRun) -> Result<(), String> {
    let orig_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = execute!(io::stdout(), Show, LeaveAlternateScreen);
        let _ = disable_raw_mode();
        orig_hook(info);
    }));

    #[cfg(unix)]
    let _signal_guard = SignalGuard::install();

    let _terminal_guard =
        TerminalGuard::enter().map_err(|e| format!("failed to enter raw TUI mode: {e}"))?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal =
        Terminal::new(backend).map_err(|e| format!("failed to create ratatui Terminal: {e}"))?;
    terminal.clear().map_err(|e| e.to_string())?;

    let mut state = ViewerState::new(&run, SimViewTab::Tree);
    let mut needs_redraw = true;
    let mut last_size = terminal.size().ok();

    loop {
        if STOP_SIGNALED.load(Ordering::SeqCst) {
            break;
        }

        let cur_size = terminal.size().ok();
        if cur_size != last_size {
            last_size = cur_size;
            needs_redraw = true;
        }

        if needs_redraw {
            terminal
                .draw(|f| render_viewer_frame(f, &run, &mut state))
                .map_err(|e| e.to_string())?;
            needs_redraw = false;
        }

        if STOP_SIGNALED.load(Ordering::SeqCst) {
            break;
        }

        let Some(key) = read_key_timeout(50) else {
            continue;
        };

        let total_lines = build_tab_lines(&run, &state.overview, state.active_tab).len();
        match key {
            Key::CtrlC | Key::Esc | Key::Char('q') | Key::Char('Q') => break,
            Key::Tab | Key::Right => {
                state.switch_tab(state.active_tab.next());
                needs_redraw = true;
            }
            Key::BackTab | Key::Left => {
                state.switch_tab(state.active_tab.prev());
                needs_redraw = true;
            }
            Key::Up | Key::Char('k') => {
                state.move_selection(-1, total_lines);
                needs_redraw = true;
            }
            Key::Down | Key::Char('j') => {
                state.move_selection(1, total_lines);
                needs_redraw = true;
            }
            Key::PageUp => {
                state.move_selection(-10, total_lines);
                needs_redraw = true;
            }
            Key::PageDown => {
                state.move_selection(10, total_lines);
                needs_redraw = true;
            }
            Key::Home => {
                state.selected_line = 0;
                state.scroll_offset = 0;
                needs_redraw = true;
            }
            Key::End => {
                state.selected_line = total_lines.saturating_sub(1);
                needs_redraw = true;
            }
            Key::Char('w') | Key::Char('W') => {
                match run.persist_live_bundle() {
                    Ok(path) => {
                        state.overview = build_overview_model(&run);
                        state.status_banner = Some(format!("Saved .simrun: {}", path.display()));
                    }
                    Err(msg) => {
                        state.status_banner = Some(format!("Save error: {msg}"));
                    }
                }
                needs_redraw = true;
            }
            Key::Char(ch) => {
                if let Some(tab) = SimViewTab::from_key(ch) {
                    state.switch_tab(tab);
                    needs_redraw = true;
                }
            }
            Key::Enter | Key::Backspace => {}
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use crate::commands::simulate::SimulationReport;
    use crate::commands::simulate_record::store::{
        BaseStateRef, PayloadMode, SimRunManifest, SIMRUN_FORMAT_VERSION,
    };
    use crate::commands::simulate_view::{SimViewRun, SimViewTab, NOT_RECORDED_LABEL};

    use super::{
        build_tab_lines, render_tui_to_buffer, render_tui_to_string, sanitize_terminal_text,
        MAX_DISPLAY_DEPTH,
    };
    use crate::commands::simulate_view::overview::build_overview_model;

    fn sample_run(with_trace: bool, with_visibility: bool) -> SimViewRun {
        let report: SimulationReport = serde_json::from_value(json!({
            "outcome": "accepted",
            "error": null,
            "transaction": {
                "updateId": "sim-tx-1",
                "events": [
                    {
                        "CreatedEvent": {
                            "nodeId": 0,
                            "contractId": "#sim-0",
                            "templateId": "pkg1:Main:Asset",
                            "signatories": ["alice::1220"],
                            "observers": ["bob::1220"],
                            "witnessParties": ["alice::1220", "bob::1220"]
                        }
                    }
                ]
            },
            "created": [
                {
                    "contractId": "#sim-0",
                    "templateId": "pkg1:Main:Asset",
                    "signatories": ["alice::1220"],
                    "observers": ["bob::1220"]
                }
            ],
            "archived": [],
            "views": [{ "index": 0, "informees": ["alice::1220", "bob::1220"] }],
            "cost": { "request": 3080, "response": 420, "total": 3500, "trafficControl": "on" },
            "size": { "requestEnvelopeBytes": 1024, "envelopes": 1 },
            "engine": { "steps": 1234, "evalMicros": 420 },
            "limits": [
                { "id": "L1", "name": "max_request_size", "limit": 10485760, "observed": 1024, "verdict": "ok" },
                { "id": "L2", "name": "traffic_balance", "limit": 5000, "observed": 3500, "verdict": "ok" }
            ]
        }))
        .expect("parse report");

        let trace = with_trace.then(|| {
            json!({
                "failure": null,
                "nodes": [
                    {
                        "path": [0],
                        "kind": "create",
                        "templateId": "pkg1:Main:Asset",
                        "authorization": "ok",
                        "steps": { "inclusive": 1234, "exclusive": 1234 }
                    }
                ]
            })
        });
        let visibility = with_visibility.then(|| {
            json!({
                "updateId": "sim-tx-1",
                "parties": ["alice::1220", "bob::1220"],
                "events": [
                    {
                        "eventIndex": 0,
                        "nodeId": 0,
                        "path": [0],
                        "kind": "create",
                        "contractId": "#sim-0",
                        "templateId": "pkg1:Main:Asset",
                        "cells": {
                            "alice::1220": { "visible": true, "reasons": ["signatory"] },
                            "bob::1220": { "visible": true, "reasons": ["observer"] }
                        }
                    }
                ]
            })
        });

        SimViewRun {
            id: "20261128T000000Z-abcdef01".to_string(),
            manifest: SimRunManifest {
                base_state: BaseStateRef::Instance {
                    acs_digest: "0123456789abcdef".to_string(),
                    instance: "dev1".to_string(),
                    ledger_end: 10,
                },
                canton_rs_commit: "abc1234".to_string(),
                created_at: "2026-11-28T00:00:00Z".to_string(),
                dar_sha256: vec![],
                format_version: SIMRUN_FORMAT_VERSION.to_string(),
                hints: None,
                mode: "instance".to_string(),
                party_mapping: BTreeMap::new(),
                payload: PayloadMode::Redacted,
                traffic_params: None,
            },
            input: json!({ "actAs": ["alice::1220"], "commands": [] }),
            report,
            trace,
            visibility,
            live: None,
        }
    }

    #[test]
    fn headless_tui_renders_all_five_tabs_and_not_recorded_fallbacks() {
        let full = sample_run(true, true);
        let tree = render_tui_to_string(&full, SimViewTab::Tree, 120, 30).expect("tree");
        assert!(tree.contains("pkg1:Main:Asset"));
        assert!(tree.contains("#sim-0"));

        let cost = render_tui_to_string(&full, SimViewTab::Cost, 120, 30).expect("cost");
        assert!(cost.contains("3080"));
        assert!(cost.contains("420"));
        assert!(cost.contains("3500"));
        assert!(cost.contains("1024"));
        assert!(cost.contains("1234"));

        let vis = render_tui_to_string(&full, SimViewTab::Visibility, 120, 30).expect("vis");
        assert!(vis.contains("YES (signatory)"));
        assert!(vis.contains("YES (observer)"));

        let trace = render_tui_to_string(&full, SimViewTab::Trace, 120, 30).expect("trace");
        assert!(trace.contains("steps=(inc=1234, exc=1234)"));
        assert!(trace.contains("auth=ok"));

        let limits = render_tui_to_string(&full, SimViewTab::Limits, 120, 30).expect("limits");
        assert!(limits.contains("L1"));
        assert!(limits.contains("10485760"));
        assert!(limits.contains("L2"));

        // Verify theme-safe REVERSED selection highlight on active tab / row.
        let buf = render_tui_to_buffer(&full, SimViewTab::Cost, 120, 30).expect("buf");
        let has_reversed = buf.content().iter().any(|cell| {
            cell.modifier
                .contains(ratatui_core::style::Modifier::REVERSED)
        });
        assert!(
            has_reversed,
            "TUI must use Modifier::REVERSED for selection/tabs"
        );

        // Absent trace & visibility must display NOT_RECORDED_LABEL cleanly.
        let sparse = sample_run(false, false);
        let vis_none =
            render_tui_to_string(&sparse, SimViewTab::Visibility, 120, 30).expect("vis none");
        assert!(vis_none.contains(NOT_RECORDED_LABEL));
        let trace_none =
            render_tui_to_string(&sparse, SimViewTab::Trace, 120, 30).expect("trace none");
        assert!(trace_none.contains(NOT_RECORDED_LABEL));
    }

    #[test]
    fn rt043_sanitize_terminal_text_strips_ansi_osc52_c0_del_c1_and_bidi() {
        let osc52_bel = "alice\x1b]52;c;cHduZWQ=\x07::1220";
        assert_eq!(sanitize_terminal_text(osc52_bel), "alice::1220");

        let osc52_st = "bob\x1b]52;c;cHduZWQ=\x1b\\::1220";
        assert_eq!(sanitize_terminal_text(osc52_st), "bob::1220");

        let csi = "err\x1b[2J\x1b[31mred\x1b[0m";
        assert_eq!(sanitize_terminal_text(csi), "errred");

        let c1 = "a\u{009b}31mb\u{0085}c\x00\x07\x7fd\u{202e}e\r\n\tf";
        assert_eq!(sanitize_terminal_text(c1), "abcde   f");
    }

    #[test]
    fn rt042_tree_tab_clamps_indentation_for_deep_chain() {
        let mut run = sample_run(false, false);
        let n = 1_000usize;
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
        run.report.transaction = Some(json!({ "updateId": "deep", "events": events }));
        let overview = build_overview_model(&run);
        let lines = build_tab_lines(&run, &overview, SimViewTab::Tree);
        let max_leading_spaces = lines
            .iter()
            .map(|l| l.bytes().take_while(|&b| b == b' ').count())
            .max()
            .unwrap_or(0);
        assert!(
            max_leading_spaces <= (MAX_DISPLAY_DEPTH + 1) * 2,
            "indent exceeded cap: {max_leading_spaces}"
        );
    }
}
