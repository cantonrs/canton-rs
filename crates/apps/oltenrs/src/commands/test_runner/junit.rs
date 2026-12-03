//! Strict XML 1.0 JUnit report renderer with zero floating-point formatting (`S-SIM-008`, `TE-A4`, `A6`).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::{ScriptStatus, ScriptTestOutcome};

/// Formats an integer microsecond duration into JUnit XML decimal seconds (`secs.millis`) using
/// pure integer arithmetic (Axiom `A6`: zero `f32`/`f64`).
pub fn format_junit_seconds(micros: u64) -> String {
    let secs = micros / 1_000_000;
    let millis = (micros % 1_000_000) / 1_000;
    format!("{secs}.{millis:03}")
}

/// Returns `true` if `ch` is a legal XML 1.0 character (W3C XML 1.0 §2.2).
const fn is_valid_xml_1_0_char(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
    )
}

/// Escapes text for an XML 1.0 element body, replacing illegal XML 1.0 control characters with
/// `U+FFFD` and escaping `&`, `<`, `>`, `"`, and `'` (neutralizing raw `]]>` sequences as well).
pub fn escape_xml_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if !is_valid_xml_1_0_char(ch) {
            out.push('\u{FFFD}');
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Escapes text for an XML 1.0 attribute value, additionally escaping `\n`, `\r`, and `\t` so
/// attribute values stay single-line and survive XML attribute-value normalization intact.
pub fn escape_xml_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if !is_valid_xml_1_0_char(ch) {
            out.push('\u{FFFD}');
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            '\t' => out.push_str("&#9;"),
            other => out.push(other),
        }
    }
    out
}

/// Renders a deterministic, well-formed JUnit XML 1.0 report from sorted script outcomes (`TE-A4`).
pub fn render_junit(suite_name: &str, results: &BTreeMap<String, ScriptTestOutcome>) -> String {
    let total = results.len();
    let failed = results
        .values()
        .filter(|r| r.status == ScriptStatus::Failed)
        .count();
    let total_micros = results
        .values()
        .fold(0u64, |acc, r| acc.saturating_add(r.duration_micros));
    let total_time = format_junit_seconds(total_micros);

    let mut xml = String::new();
    let _ = writeln!(xml, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = writeln!(
        xml,
        r#"<testsuites tests="{total}" failures="{failed}" errors="0" time="{total_time}">"#
    );
    let _ = writeln!(
        xml,
        r#"  <testsuite name="{}" tests="{total}" failures="{failed}" errors="0" time="{total_time}">"#,
        escape_xml_attr(suite_name)
    );

    for (full_name, outcome) in results {
        let (classname, case_name) = full_name.rsplit_once(':').unwrap_or(("", full_name));
        let case_time = format_junit_seconds(outcome.duration_micros);
        let escaped_class = escape_xml_attr(classname);
        let escaped_name = escape_xml_attr(case_name);
        match outcome.status {
            ScriptStatus::Passed => {
                let _ = writeln!(
                    xml,
                    r#"    <testcase classname="{escaped_class}" name="{escaped_name}" time="{case_time}"/>"#
                );
            }
            ScriptStatus::Failed => {
                let raw_err = outcome.error.as_deref().unwrap_or("script failed");
                let first_line = raw_err.lines().next().unwrap_or(raw_err);
                let _ = writeln!(
                    xml,
                    r#"    <testcase classname="{escaped_class}" name="{escaped_name}" time="{case_time}">"#
                );
                let _ = writeln!(
                    xml,
                    r#"      <failure message="{}">{}</failure>"#,
                    escape_xml_attr(first_line),
                    escape_xml_text(raw_err)
                );
                let _ = writeln!(xml, r#"    </testcase>"#);
            }
        }
    }

    let _ = writeln!(xml, "  </testsuite>");
    let _ = writeln!(xml, "</testsuites>");
    xml
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn junit_seconds_uses_pure_integer_math() {
        assert_eq!(format_junit_seconds(0), "0.000");
        assert_eq!(format_junit_seconds(999), "0.000");
        assert_eq!(format_junit_seconds(1_000), "0.001");
        assert_eq!(format_junit_seconds(1_234_567), "1.234");
        assert_eq!(format_junit_seconds(65_009_999), "65.009");
    }

    #[test]
    fn junit_escapes_xml_injection_and_illegal_control_chars() {
        let mut results = BTreeMap::new();
        results.insert(
            "Sub.Mod:okTest".to_string(),
            ScriptTestOutcome {
                name: "Sub.Mod:okTest".to_string(),
                status: ScriptStatus::Passed,
                error: None,
                duration_micros: 12_500,
                value: Some(serde_json::json!(42)),
            },
        );
        let hostile = "<script>&\"']]> \0\x07\x0B\x0C\x1F\u{FFFE}\u{FFFF}\nsecond line\tkept";
        results.insert(
            "Scripts:hostileFail".to_string(),
            ScriptTestOutcome {
                name: "Scripts:hostileFail".to_string(),
                status: ScriptStatus::Failed,
                error: Some(hostile.to_string()),
                duration_micros: 1_500_000,
                value: None,
            },
        );

        let xml = render_junit("my&suite<1>.dar", &results);
        assert!(xml.starts_with(r#"<?xml version="1.0" encoding="UTF-8"?>"#));
        assert!(xml.contains(r#"<testsuites tests="2" failures="1" errors="0" time="1.512">"#));
        assert!(xml.contains(r#"name="my&amp;suite&lt;1&gt;.dar""#));
        assert!(xml.contains(r#"<testcase classname="Sub.Mod" name="okTest" time="0.012"/>"#));
        assert!(xml.contains(r#"&lt;script&gt;&amp;&quot;&apos;]]&gt;"#));
        assert!(!xml.contains("]]>"));
        assert!(!xml.contains("<script>"));
        for ch in xml.chars() {
            assert!(
                is_valid_xml_1_0_char(ch),
                "XML output must never contain illegal XML 1.0 char U+{:04X}",
                ch as u32
            );
        }
    }
}
