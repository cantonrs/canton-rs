//! Copyable Ledger API v2 and `canton-rs` CLI snippet helpers for `canton-rs ui` (`S-ECO-004`).
//!
//! [CANTON-NOTE: INVARIANT] Reuses `S-ECO-003`'s deterministic [`SnippetGenerator`] so every BFF
//! response emits identical `$CANTON_RS_TOKEN`-masked CLI/`curl` reproduction commands and never
//! exposes raw JWTs (`E4`).

use std::collections::BTreeMap;

use serde_json::{json, Value as Json};

use crate::commands::mcp::readonly_guard::{percent_encode, redact_token_text};
use crate::commands::mcp::snippets::{
    shell_quote, CopyableSnippets, LedgerApiRef, SnippetGenerator,
};

/// UI-scoped wrapper around [`SnippetGenerator`] covering all `/api/v1/*` BFF views.
#[derive(Clone, Debug)]
pub(crate) struct UiSnippets {
    inner: SnippetGenerator,
    base_url: String,
    has_auth: bool,
}

impl UiSnippets {
    /// Creates a UI snippet formatter targeting `base_url` and token-presence flag `has_auth`.
    pub(crate) fn new(base_url: Option<String>, has_auth: bool) -> Self {
        let effective = base_url
            .as_deref()
            .map(|u| u.trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:7575".to_string());
        Self {
            inner: SnippetGenerator::new(Some(effective.clone()), has_auth),
            base_url: effective,
            has_auth,
        }
    }

    fn curl_auth_flag(&self) -> &'static str {
        if self.has_auth {
            " -H \"Authorization: Bearer $CANTON_RS_TOKEN\""
        } else {
            ""
        }
    }

    fn cli_auth_flag(&self) -> &'static str {
        if self.has_auth {
            " --token-env CANTON_RS_TOKEN"
        } else {
            ""
        }
    }

    pub(crate) fn for_health(&self, participant: Option<&str>) -> CopyableSnippets {
        self.inner.for_ledger_status(participant)
    }

    pub(crate) fn for_parties(&self, limit: usize, page_token: Option<&str>) -> CopyableSnippets {
        self.inner.for_list_parties(limit, page_token)
    }

    pub(crate) fn for_acs(
        &self,
        party: &str,
        template: Option<&str>,
        at_offset: Option<u64>,
        limit: usize,
    ) -> CopyableSnippets {
        self.inner.for_query_acs(party, template, at_offset, limit)
    }

    pub(crate) fn for_contract(&self, contract_id: &str, party: &str) -> CopyableSnippets {
        self.inner.for_contract_events(contract_id, party)
    }

    pub(crate) fn for_updates(
        &self,
        party: &str,
        begin_exclusive: u64,
        end_inclusive: Option<u64>,
        limit: usize,
    ) -> CopyableSnippets {
        self.inner
            .for_list_updates(party, begin_exclusive, end_inclusive, None, None, limit)
    }

    /// Snippet for `GET /api/v1/updates/stream?party=<p>&from=<o>` (RFC 6455 WS `/v2/updates`).
    pub(crate) fn for_updates_stream(&self, party: &str, from_offset: u64) -> CopyableSnippets {
        let cli = format!(
            "canton-rs daemon contracts watch --url {} --party {} --from {from_offset}{} --format json",
            shell_quote(&self.base_url),
            shell_quote(party),
            self.cli_auth_flag(),
        );

        let mut wf_val = BTreeMap::new();
        wf_val.insert("includeCreatedEventBlob", json!(false));
        let mut wf = BTreeMap::new();
        wf.insert("value", json!(wf_val));
        let mut idf = BTreeMap::new();
        idf.insert("WildcardFilter", json!(wf));
        let mut entry = BTreeMap::new();
        entry.insert("identifierFilter", json!(idf));
        let mut party_filter = BTreeMap::new();
        party_filter.insert("cumulative", json!([entry]));
        let mut by_party = BTreeMap::new();
        by_party.insert(party.to_string(), json!(party_filter));
        let mut event_format = BTreeMap::new();
        event_format.insert("filtersByParty", json!(by_party));
        event_format.insert("verbose", json!(false));
        let mut include_tx = BTreeMap::new();
        include_tx.insert("eventFormat", json!(event_format));
        include_tx.insert(
            "transactionShape",
            json!("TRANSACTION_SHAPE_LEDGER_EFFECTS"),
        );
        let mut update_format = BTreeMap::new();
        update_format.insert("includeTransactions", json!(include_tx));
        let mut body = BTreeMap::new();
        body.insert("beginExclusive", json!(from_offset));
        body.insert("updateFormat", json!(update_format));

        let payload = serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_string());
        let escaped = payload.replace('\'', "'\"'\"'");
        let curl = format!(
            "curl -sS -X POST {}/v2/updates{} -H \"Content-Type: application/json\" -d '{escaped}'",
            self.base_url,
            self.curl_auth_flag()
        );
        CopyableSnippets {
            cli,
            curl,
            ledger_api: Some(LedgerApiRef {
                method: "WS".to_string(),
                path: "/v2/updates".to_string(),
            }),
        }
    }

    pub(crate) fn for_packages(&self) -> CopyableSnippets {
        self.inner.for_list_packages(None)
    }

    /// Snippet for `GET /api/v1/packages/{pkg_id}/inspect`.
    pub(crate) fn for_package_inspect(
        &self,
        package_id: &str,
        local_dar_path: Option<&str>,
    ) -> CopyableSnippets {
        let encoded_id = percent_encode(package_id);
        let dalf_path = format!("/v2/packages/{encoded_id}");
        let cli = match local_dar_path {
            Some(path) => self.inner.for_dar_inspect(path).cli,
            None => format!(
                "curl -sS {}{dalf_path}/status{}",
                self.base_url,
                self.curl_auth_flag()
            ),
        };
        let curl = format!(
            "curl -sS {}{dalf_path}{} -o {}.dalf",
            self.base_url,
            self.curl_auth_flag(),
            shell_quote(package_id)
        );
        CopyableSnippets {
            cli,
            curl,
            ledger_api: Some(LedgerApiRef {
                method: "GET".to_string(),
                path: "/v2/packages/{package_id}".to_string(),
            }),
        }
    }
}

/// Belt-and-suspenders secret redaction over a [`CopyableSnippets`] payload.
pub(crate) fn redact_snippets(snippets: CopyableSnippets, secret: Option<&str>) -> Json {
    let cleaned = CopyableSnippets {
        cli: redact_token_text(&snippets.cli, secret),
        curl: redact_token_text(&snippets.curl, secret),
        ledger_api: snippets.ledger_api,
    };
    serde_json::to_value(cleaned).unwrap_or_else(|_| json!({}))
}
