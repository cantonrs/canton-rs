//! Deterministic copyable CLI and Ledger JSON API v2 `curl` snippet generator (`S-ECO-003` & `S-ECO-004`).
//!
//! [CANTON-NOTE: INVARIANT] Every JSON body constructed here uses [`BTreeMap`] for deterministic
//! key ordering (`E5`), and bearer tokens or database passwords are NEVER emitted in plaintext
//! (`E4`, `NC-E3-6`): `curl` uses `$CANTON_RS_TOKEN`, CLI uses `--token-env CANTON_RS_TOKEN`, and
//! PQS commands reference `$CANTON_RS_PQS_PG_URL`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};

use super::readonly_guard::percent_encode;

/// Default placeholder URL used in copyable snippets when no live participant URL is attached.
const DEFAULT_SNIPPET_BASE_URL: &str = "http://127.0.0.1:7575";

/// Structured Ledger API v2 method/path reference paired with copyable CLI and `curl` snippets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LedgerApiRef {
    pub method: String,
    pub path: String,
}

/// Copyable reproduction commands bundled with MCP tool results and Wave 2 UI responses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CopyableSnippets {
    pub cli: String,
    pub curl: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger_api: Option<LedgerApiRef>,
}

/// Deterministic generator for copyable `canton-rs` CLI and `curl` Ledger API v2 snippets.
#[derive(Clone, Debug)]
pub(crate) struct SnippetGenerator {
    base_url: Option<String>,
    has_auth: bool,
}

impl SnippetGenerator {
    /// Creates a snippet generator bound to an optional Ledger JSON API base URL and auth presence flag.
    pub(crate) fn new(base_url: Option<String>, has_auth: bool) -> Self {
        Self {
            base_url: base_url.map(|u| u.trim_end_matches('/').to_string()),
            has_auth,
        }
    }

    fn effective_url(&self) -> &str {
        self.base_url.as_deref().unwrap_or(DEFAULT_SNIPPET_BASE_URL)
    }

    pub(crate) fn curl_auth_flag(&self) -> &'static str {
        if self.has_auth {
            " -H \"Authorization: Bearer $CANTON_RS_TOKEN\""
        } else {
            ""
        }
    }

    pub(crate) fn cli_auth_flag(&self) -> &'static str {
        if self.has_auth {
            " --token-env CANTON_RS_TOKEN"
        } else {
            ""
        }
    }

    fn build_curl_get(&self, path: &str) -> String {
        format!(
            "curl -sS {}{path}{}",
            self.effective_url(),
            self.curl_auth_flag()
        )
    }

    fn build_curl_post(&self, path: &str, body: &BTreeMap<&'static str, Json>) -> String {
        let payload = serde_json::to_string(body).unwrap_or_else(|_| "{}".to_string());
        let escaped = single_quote_escape(&payload);
        format!(
            "curl -sS -X POST {}{path}{} -H \"Content-Type: application/json\" -d '{escaped}'",
            self.effective_url(),
            self.curl_auth_flag()
        )
    }

    /// Snippet for `ledger_status` / UI `/api/v1/health`.
    pub(crate) fn for_ledger_status(&self, participant: Option<&str>) -> CopyableSnippets {
        let mut cli = "canton-rs daemon status --format json".to_string();
        if let Some(p) = participant.filter(|s| !s.trim().is_empty()) {
            cli.push_str(&format!(" # participant {}", shell_quote(p)));
        }
        CopyableSnippets {
            cli,
            curl: self.build_curl_get("/v2/state/ledger-end"),
            ledger_api: Some(LedgerApiRef {
                method: "GET".to_string(),
                path: "/v2/state/ledger-end".to_string(),
            }),
        }
    }

    /// Snippet for `ledger_list_parties` / UI `/api/v1/parties`.
    pub(crate) fn for_list_parties(
        &self,
        limit: usize,
        page_token: Option<&str>,
    ) -> CopyableSnippets {
        let mut params = vec![format!("pageSize={limit}")];
        if let Some(tok) = page_token.filter(|s| !s.is_empty()) {
            params.push(format!("pageToken={}", percent_encode(tok)));
        }
        let path = format!("/v2/parties?{}", params.join("&"));
        CopyableSnippets {
            cli: format!(
                "canton-rs console exec 'parties.list()' # or query {}{path}",
                self.effective_url()
            ),
            curl: self.build_curl_get(&path),
            ledger_api: Some(LedgerApiRef {
                method: "GET".to_string(),
                path: "/v2/parties".to_string(),
            }),
        }
    }

    /// Snippet for `ledger_query_acs` / UI `/api/v1/acs`.
    pub(crate) fn for_query_acs(
        &self,
        party: &str,
        template: Option<&str>,
        at_offset: Option<u64>,
        limit: usize,
    ) -> CopyableSnippets {
        let mut cli = format!(
            "canton-rs daemon contracts ls --url {} --party {}",
            shell_quote(self.effective_url()),
            shell_quote(party),
        );
        if let Some(tpl) = template {
            cli.push_str(&format!(" --template {}", shell_quote(tpl)));
        }
        if let Some(off) = at_offset {
            cli.push_str(&format!(" --at {off}"));
        }
        cli.push_str(self.cli_auth_flag());
        cli.push_str(" --format json");

        let mut body = BTreeMap::new();
        if let Some(off) = at_offset {
            body.insert("activeAtOffset", json!(off));
        }
        body.insert(
            "eventFormat",
            build_deterministic_event_format(party, template),
        );
        body.insert("maxPageSize", json!(limit));

        CopyableSnippets {
            cli,
            curl: self.build_curl_post("/v2/state/active-contracts-page", &body),
            ledger_api: Some(LedgerApiRef {
                method: "POST".to_string(),
                path: "/v2/state/active-contracts-page".to_string(),
            }),
        }
    }

    /// Snippet for UI `/api/v1/contracts/{contract_id}?party=<p>` (`S-ECO-004` reuse).
    #[allow(
        dead_code,
        reason = "shared snippet helper reused by Wave 2 UI contract detail (S-ECO-004)"
    )]
    pub(crate) fn for_contract_events(&self, contract_id: &str, party: &str) -> CopyableSnippets {
        let cli = format!(
            "canton-rs daemon contracts ls --url {} --party {}{} --format json",
            shell_quote(self.effective_url()),
            shell_quote(party),
            self.cli_auth_flag(),
        );
        let mut body = BTreeMap::new();
        body.insert("contractId", json!(contract_id));
        body.insert("eventFormat", build_deterministic_event_format(party, None));
        CopyableSnippets {
            cli,
            curl: self.build_curl_post("/v2/events/events-by-contract-id", &body),
            ledger_api: Some(LedgerApiRef {
                method: "POST".to_string(),
                path: "/v2/events/events-by-contract-id".to_string(),
            }),
        }
    }

    /// Snippet for `ledger_list_updates` / UI `/api/v1/updates`.
    pub(crate) fn for_list_updates(
        &self,
        party: &str,
        begin_exclusive: u64,
        end_inclusive: Option<u64>,
        update_id: Option<&str>,
        offset: Option<u64>,
        limit: usize,
    ) -> CopyableSnippets {
        let update_format = build_deterministic_update_format(party);
        if let Some(uid) = update_id {
            let cli = format!(
                "canton-rs daemon tx replay --url {} --id {} --party {}{} --format json",
                shell_quote(self.effective_url()),
                shell_quote(uid),
                shell_quote(party),
                self.cli_auth_flag(),
            );
            let mut body = BTreeMap::new();
            body.insert("updateFormat", update_format);
            body.insert("updateId", json!(uid));
            return CopyableSnippets {
                cli,
                curl: self.build_curl_post("/v2/updates/update-by-id", &body),
                ledger_api: Some(LedgerApiRef {
                    method: "POST".to_string(),
                    path: "/v2/updates/update-by-id".to_string(),
                }),
            };
        }
        if let Some(off) = offset {
            let cli = format!(
                "canton-rs daemon tx ls --url {} --party {} --from {} --to {off}{} --format json",
                shell_quote(self.effective_url()),
                shell_quote(party),
                off.saturating_sub(1),
                self.cli_auth_flag(),
            );
            let mut body = BTreeMap::new();
            body.insert("offset", json!(off));
            body.insert("updateFormat", update_format);
            return CopyableSnippets {
                cli,
                curl: self.build_curl_post("/v2/updates/update-by-offset", &body),
                ledger_api: Some(LedgerApiRef {
                    method: "POST".to_string(),
                    path: "/v2/updates/update-by-offset".to_string(),
                }),
            };
        }

        let mut cli = format!(
            "canton-rs daemon tx ls --url {} --party {} --from {begin_exclusive}",
            shell_quote(self.effective_url()),
            shell_quote(party),
        );
        if let Some(end) = end_inclusive {
            cli.push_str(&format!(" --to {end}"));
        }
        cli.push_str(self.cli_auth_flag());
        cli.push_str(" --format json");

        let mut body = BTreeMap::new();
        body.insert("beginExclusive", json!(begin_exclusive));
        if let Some(end) = end_inclusive {
            body.insert("endInclusive", json!(end));
        }
        body.insert("updateFormat", update_format);
        let path = format!("/v2/updates?limit={limit}");
        CopyableSnippets {
            cli,
            curl: self.build_curl_post(&path, &body),
            ledger_api: Some(LedgerApiRef {
                method: "POST".to_string(),
                path: "/v2/updates".to_string(),
            }),
        }
    }

    /// Snippet for `ledger_list_packages` / UI `/api/v1/packages`.
    pub(crate) fn for_list_packages(&self, package_id: Option<&str>) -> CopyableSnippets {
        match package_id {
            Some(pid) => {
                let path = format!("/v2/packages/{}/status", percent_encode(pid));
                CopyableSnippets {
                    cli: format!(
                        "curl -sS {}{path}{}",
                        self.effective_url(),
                        self.curl_auth_flag()
                    ),
                    curl: self.build_curl_get(&path),
                    ledger_api: Some(LedgerApiRef {
                        method: "GET".to_string(),
                        path: "/v2/packages/{package_id}/status".to_string(),
                    }),
                }
            }
            None => {
                let body = BTreeMap::new();
                CopyableSnippets {
                    cli: format!(
                        "curl -sS {}/v2/packages{}",
                        self.effective_url(),
                        self.curl_auth_flag()
                    ),
                    curl: self.build_curl_post("/v2/package-vetting/list", &body),
                    ledger_api: Some(LedgerApiRef {
                        method: "POST".to_string(),
                        path: "/v2/package-vetting/list".to_string(),
                    }),
                }
            }
        }
    }

    /// Snippet for `pqs_query_active` (always masks PG connection string with `$CANTON_RS_PQS_PG_URL`).
    pub(crate) fn for_pqs_active(
        &self,
        template: Option<&str>,
        party: Option<&str>,
        filter_json: Option<&str>,
    ) -> CopyableSnippets {
        let mut cli = "canton-rs pqs active --pg-url \"$CANTON_RS_PQS_PG_URL\"".to_string();
        if let Some(t) = template {
            cli.push_str(&format!(" --template {}", shell_quote(t)));
        }
        if let Some(p) = party {
            cli.push_str(&format!(" --party {}", shell_quote(p)));
        }
        if let Some(f) = filter_json {
            cli.push_str(&format!(" --filter-json {}", shell_quote(f)));
        }
        CopyableSnippets {
            cli,
            curl:
                "# PQS queries PostgreSQL directly (BEGIN TRANSACTION READ ONLY); no HTTP endpoint"
                    .to_string(),
            ledger_api: None,
        }
    }

    /// Snippet for `pqs_query_exercises` (always masks PG connection string with `$CANTON_RS_PQS_PG_URL`).
    pub(crate) fn for_pqs_exercises(
        &self,
        template: Option<&str>,
        choice: Option<&str>,
    ) -> CopyableSnippets {
        let mut cli = "canton-rs pqs exercises --pg-url \"$CANTON_RS_PQS_PG_URL\"".to_string();
        if let Some(t) = template {
            cli.push_str(&format!(" --template {}", shell_quote(t)));
        }
        if let Some(c) = choice {
            cli.push_str(&format!(" --choice {}", shell_quote(c)));
        }
        CopyableSnippets {
            cli,
            curl:
                "# PQS queries PostgreSQL directly (BEGIN TRANSACTION READ ONLY); no HTTP endpoint"
                    .to_string(),
            ledger_api: None,
        }
    }

    /// Snippet for `dar_inspect`.
    pub(crate) fn for_dar_inspect(&self, dar_display: &str) -> CopyableSnippets {
        CopyableSnippets {
            cli: format!(
                "canton-rs dar inspect {} --format json",
                shell_quote(dar_display)
            ),
            curl: self.build_curl_get("/v2/packages"),
            ledger_api: None,
        }
    }

    /// Snippet for `dar_diff_and_upgrade_check`.
    pub(crate) fn for_dar_diff(&self, old_dar: &str, new_dar: &str) -> CopyableSnippets {
        CopyableSnippets {
            cli: format!(
                "canton-rs dar diff {} {} --format json",
                shell_quote(old_dar),
                shell_quote(new_dar)
            ),
            curl: self.build_curl_get("/v2/packages"),
            ledger_api: None,
        }
    }

    /// Snippet for `dar_privacy_and_auth_audit`.
    pub(crate) fn for_dar_audit(
        &self,
        mode: &str,
        path_display: &str,
        seeds: Option<usize>,
        steps: Option<usize>,
    ) -> CopyableSnippets {
        let cli = match mode {
            "fuzz" => format!(
                "canton-rs dpm fuzz {} --seeds {} --steps {} --json",
                shell_quote(path_display),
                seeds.unwrap_or(2),
                steps.unwrap_or(6)
            ),
            "capsule" | "verify_audit_capsule" => format!(
                "canton-rs dpm audit-pack verify {} --json",
                shell_quote(path_display)
            ),
            _ => format!(
                "canton-rs dpm privacy-audit {} --json",
                shell_quote(path_display)
            ),
        };
        CopyableSnippets {
            cli,
            curl: "# Offline DAR privacy/authorization audit (no Ledger HTTP mutation)".to_string(),
            ledger_api: None,
        }
    }

    /// Snippet for `daemon_doctor`.
    pub(crate) fn for_daemon_doctor(&self, manifest_display: Option<&str>) -> CopyableSnippets {
        let cli = match manifest_display {
            Some(path) => format!(
                "canton-rs daemon doctor -f {} --format json",
                shell_quote(path)
            ),
            None => "canton-rs daemon doctor --format json".to_string(),
        };
        CopyableSnippets {
            cli,
            curl: format!("curl -sS {}/readyz", self.effective_url()),
            ledger_api: Some(LedgerApiRef {
                method: "GET".to_string(),
                path: "/readyz".to_string(),
            }),
        }
    }
}

fn build_deterministic_event_format(party: &str, template: Option<&str>) -> Json {
    let filter_entry = match template.filter(|t| t.starts_with('#')) {
        Some(tpl) => {
            let mut val = BTreeMap::new();
            val.insert("includeCreatedEventBlob", json!(false));
            val.insert("templateId", json!(tpl));
            let mut tf = BTreeMap::new();
            tf.insert("value", json!(val));
            let mut idf = BTreeMap::new();
            idf.insert("TemplateFilter", json!(tf));
            let mut entry = BTreeMap::new();
            entry.insert("identifierFilter", json!(idf));
            json!(entry)
        }
        None => {
            let mut val = BTreeMap::new();
            val.insert("includeCreatedEventBlob", json!(false));
            let mut wf = BTreeMap::new();
            wf.insert("value", json!(val));
            let mut idf = BTreeMap::new();
            idf.insert("WildcardFilter", json!(wf));
            let mut entry = BTreeMap::new();
            entry.insert("identifierFilter", json!(idf));
            json!(entry)
        }
    };

    let mut party_filter = BTreeMap::new();
    party_filter.insert("cumulative", json!([filter_entry]));

    let mut by_party = BTreeMap::new();
    by_party.insert(party.to_string(), json!(party_filter));

    let mut event_format = BTreeMap::new();
    event_format.insert("filtersByParty", json!(by_party));
    event_format.insert("verbose", json!(false));
    json!(event_format)
}

fn build_deterministic_update_format(party: &str) -> Json {
    let mut include_tx = BTreeMap::new();
    include_tx.insert("eventFormat", build_deterministic_event_format(party, None));
    include_tx.insert(
        "transactionShape",
        json!("TRANSACTION_SHAPE_LEDGER_EFFECTS"),
    );
    let mut update_format = BTreeMap::new();
    update_format.insert("includeTransactions", json!(include_tx));
    json!(update_format)
}

/// Quotes a string safely for POSIX shells using single quotes when needed.
pub(crate) fn shell_quote(raw: &str) -> String {
    if !raw.is_empty()
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'@')
        })
    {
        return raw.to_string();
    }
    format!("'{}'", single_quote_escape(raw))
}

fn single_quote_escape(raw: &str) -> String {
    raw.replace('\'', "'\"'\"'")
}
