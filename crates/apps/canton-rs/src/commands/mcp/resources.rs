//! Read-only MCP resource handlers (`resources/list`, `resources/templates/list`, `resources/read`).
//!
//! Exposes the 4 read-only `S-ECO-003` URIs:
//! - `canton://status`
//! - `canton://parties`
//! - `canton://packages`
//! - `canton://acs/{party}`

use serde_json::{json, Value as Json};

use super::readonly_guard::percent_decode;
use super::tools::{
    fetch_ledger_status_data, fetch_list_packages_data, fetch_list_parties_data,
    fetch_query_acs_data,
};
use super::McpServer;

/// Structured resource lookup failure mapped to JSON-RPC error codes by the MCP dispatcher.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ResourceError {
    #[error("Resource not found: {0}")]
    NotFound(String),
    #[error("{0}")]
    InvalidParams(String),
    #[error("{0}")]
    Internal(String),
}

/// Static read-only MCP resources advertised via `resources/list`.
pub(crate) fn resource_definitions() -> Vec<Json> {
    vec![
        json!({
            "uri": "canton://status",
            "name": "Canton Cluster & Participant Status",
            "description": "Read-only cluster status, participant version, ledger end, and connected synchronizers.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "canton://parties",
            "name": "Participant Parties",
            "description": "Read-only list of parties known to the connected participant (capped at --max-items).",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "canton://packages",
            "name": "Participant Packages",
            "description": "Read-only list of uploaded and vetted Daml packages on the connected participant.",
            "mimeType": "application/json"
        }),
    ]
}

/// Parameterized read-only MCP resource templates advertised via `resources/templates/list`.
pub(crate) fn resource_template_definitions() -> Vec<Json> {
    vec![json!({
        "uriTemplate": "canton://acs/{party}",
        "name": "Party Active Contracts (ACS)",
        "description": "Read-only active contract summary visible to {party} at the current ledger end (capped at --max-items).",
        "mimeType": "application/json"
    })]
}

/// Resolves one `resources/read` URI into a deterministic pretty JSON string.
pub(crate) async fn read_resource(server: &McpServer, uri: &str) -> Result<String, ResourceError> {
    let data = match uri {
        "canton://status" => {
            let (val, _) = fetch_ledger_status_data(server, None)
                .await
                .map_err(ResourceError::Internal)?;
            val
        }
        "canton://parties" => {
            let (val, _) = fetch_list_parties_data(server, server.max_items(), None)
                .await
                .map_err(ResourceError::Internal)?;
            val
        }
        "canton://packages" => {
            let (val, _) = fetch_list_packages_data(server, None, server.max_items())
                .await
                .map_err(ResourceError::Internal)?;
            val
        }
        other => {
            if let Some(raw_party) = other.strip_prefix("canton://acs/") {
                let party = percent_decode(raw_party).trim().to_string();
                if party.is_empty() || party.contains('/') {
                    return Err(ResourceError::InvalidParams(format!(
                        "invalid party segment in resource URI '{uri}'"
                    )));
                }
                server
                    .check_party_allowed(&party)
                    .map_err(ResourceError::InvalidParams)?;
                let (val, _, _) =
                    fetch_query_acs_data(server, &party, None, None, server.max_items(), None)
                        .await
                        .map_err(ResourceError::Internal)?;
                val
            } else {
                return Err(ResourceError::NotFound(uri.to_string()));
            }
        }
    };

    serde_json::to_string_pretty(&data).map_err(|e| ResourceError::Internal(e.to_string()))
}
