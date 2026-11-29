//! Deterministic JSON and aligned text renderers for [`VisibilityMatrix`] (`S-SIM-007`).

use std::fmt::Write as _;

use serde_json::Value as Json;

use crate::commands::simulate::canonicalize_json;

use super::{VisibilityCell, VisibilityMatrix};

/// Renders [`VisibilityMatrix`] as deterministic pretty-printed JSON with sorted keys.
pub fn render_matrix_json(matrix: &VisibilityMatrix) -> Result<String, String> {
    let val = serde_json::to_value(matrix).map_err(|e| e.to_string())?;
    let canonical = canonicalize_json(val);
    serde_json::to_string_pretty(&canonical).map_err(|e| e.to_string())
}

fn format_path(path: &[usize]) -> String {
    let inner: Vec<String> = path.iter().map(usize::to_string).collect();
    format!("[{}]", inner.join(","))
}

fn format_cell_text(cell: &VisibilityCell) -> String {
    if !cell.visible {
        return "-".to_string();
    }
    let reasons: Vec<&str> = cell.reasons.iter().map(|r| r.as_str()).collect();
    format!("YES ({})", reasons.join(", "))
}

/// Renders [`VisibilityMatrix`] as a deterministic human-readable text table.
pub fn render_matrix_text(matrix: &VisibilityMatrix) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Update  : {}", matrix.update_id);
    let _ = writeln!(
        out,
        "Parties : {}",
        if matrix.parties.is_empty() {
            "(none)".to_string()
        } else {
            matrix.parties.join(", ")
        }
    );
    if matrix.events.is_empty() {
        out.push_str("Events  : (none)\n");
        return out;
    }

    let mut headers = vec![
        "EVENT".to_string(),
        "PATH".to_string(),
        "KIND".to_string(),
        "TARGET".to_string(),
    ];
    headers.extend(matrix.parties.iter().cloned());

    let mut table_rows: Vec<Vec<String>> = Vec::with_capacity(matrix.events.len());
    for row in &matrix.events {
        let target = match row.choice.as_deref() {
            Some(choice) => format!("{}:{choice}", row.template_id),
            None => row.template_id.clone(),
        };
        let mut cols = vec![
            format!("#{} (n{})", row.event_index, row.node_id),
            format_path(&row.path),
            row.kind.as_str().to_string(),
            target,
        ];
        for party in &matrix.parties {
            let cell_str = row
                .cells
                .get(party)
                .map_or_else(|| "-".to_string(), format_cell_text);
            cols.push(cell_str);
        }
        table_rows.push(cols);
    }

    let mut widths: Vec<usize> = headers.iter().map(String::len).collect();
    for cols in &table_rows {
        for (i, cell) in cols.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                if cell.len() > *w {
                    *w = cell.len();
                }
            }
        }
    }

    let write_row = |buf: &mut String, cols: &[String], widths: &[usize]| {
        for (i, col) in cols.iter().enumerate() {
            if i > 0 {
                buf.push_str("  ");
            }
            if i + 1 == cols.len() {
                buf.push_str(col);
            } else {
                let w = widths.get(i).copied().unwrap_or(0);
                let _ = write!(buf, "{col:<w$}");
            }
        }
        buf.push('\n');
    };

    write_row(&mut out, &headers, &widths);
    for cols in &table_rows {
        write_row(&mut out, cols, &widths);
    }
    out
}

/// Renders an arbitrary `SimulationReport.visibility` JSON value for `canton-rs simulate --format text`.
pub fn render_visibility_value_text(raw: &Json) -> String {
    if raw.is_null() {
        return String::new();
    }
    if let Ok(matrix) = serde_json::from_value::<VisibilityMatrix>(raw.clone()) {
        let mut out = String::from("Visibility:\n");
        for line in render_matrix_text(&matrix).lines() {
            let _ = writeln!(out, "  {line}");
        }
        return out;
    }
    let canonical = canonicalize_json(raw.clone());
    match serde_json::to_string_pretty(&canonical) {
        Ok(pretty) => format!("Visibility:\n{pretty}\n"),
        Err(_) => String::new(),
    }
}
