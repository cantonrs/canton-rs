//! The map from a Ledger API v2 gRPC method to the JSON API request that answers it. Every method of the covered services is
//! a thin adapter: the request message becomes a JSON API request (path, query, body), the JSON API response (or error)
//! becomes the response message (or status).
use std::borrow::Cow;

use serde_json::{json, Map, Value as Json};

pub enum Body {
    None,
    Json(Json),
    Bytes(Vec<u8>),
}

pub struct Plan {
    pub method: &'static str,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub body: Body,
}

#[inline]
fn s<'a>(req: &'a Json, key: &str) -> &'a str {
    req.get(key).and_then(Json::as_str).unwrap_or("")
}

fn q(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for &(k, v) in pairs {
        if !v.is_empty() {
            out.push((k.to_string(), v.to_string()));
        }
    }
    out
}

fn join_str_list(v: Option<&Json>) -> String {
    let Some(items) = v.and_then(Json::as_array) else {
        return String::new();
    };
    let mut out = String::new();
    for item in items.iter().filter_map(Json::as_str) {
        if item.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(item);
    }
    out
}

/// Default `TransactionFormat` when `CommandService/SubmitAndWaitForTransaction` omits
/// `transaction_format` (Canton 3.7.2 `command_service.proto`): `TRANSACTION_SHAPE_ACS_DELTA`
/// with wildcard `filters_by_party` for every `act_as` + `read_as` party and `verbose = true`.
fn default_transaction_format(commands: &Json) -> Json {
    let mut parties = std::collections::BTreeSet::new();
    for key in ["actAs", "readAs"] {
        if let Some(arr) = commands.get(key).and_then(Json::as_array) {
            for p in arr.iter().filter_map(Json::as_str) {
                if !p.is_empty() {
                    parties.insert(p);
                }
            }
        }
    }
    let mut filters_by_party = Map::new();
    for party in parties {
        filters_by_party.insert(
            party.to_string(),
            json!({
                "cumulative": [{
                    "identifierFilter": {
                        "WildcardFilter": {
                            "value": { "includeCreatedEventBlob": false }
                        }
                    }
                }]
            }),
        );
    }
    json!({
        "eventFormat": {
            "filtersByParty": filters_by_party,
            "verbose": true
        },
        "transactionShape": "TRANSACTION_SHAPE_ACS_DELTA"
    })
}

/// Howard Hinnant's `civil_from_days` algorithm converting days since `1970-01-01` to `(year, month, day)`.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn iso_date_from_days(days: i64) -> String {
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

fn rfc3339_from_micros_signed(micros: i64) -> String {
    let secs = micros.div_euclid(1_000_000);
    let subsec_micros = micros.rem_euclid(1_000_000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{subsec_micros:06}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn idp_query(req: &Json) -> Vec<(String, String)> {
    let idp = s(req, "identityProviderId");
    if idp.is_empty() {
        Vec::new()
    } else {
        vec![("identity-provider-id".to_string(), idp.to_string())]
    }
}

fn num<'a>(req: &'a Json, key: &str) -> Cow<'a, str> {
    match req.get(key) {
        Some(Json::String(t)) if t != "0" => Cow::Borrowed(t.as_str()),
        Some(other) => {
            let text = other.to_string();
            if text == "0" {
                Cow::Borrowed("")
            } else {
                Cow::Owned(text)
            }
        }
        None => Cow::Borrowed(""),
    }
}

/// Formats an integer query parameter while preserving explicit `"0"` (unlike [`num`]),
/// omitting only missing or `null` fields.
fn explicit_num<'a>(req: &'a Json, key: &str) -> Cow<'a, str> {
    match req.get(key) {
        Some(Json::String(t)) => Cow::Borrowed(t.as_str()),
        Some(Json::Null) | None => Cow::Borrowed(""),
        Some(other) => Cow::Owned(other.to_string()),
    }
}

fn get(path: String, query: Vec<(String, String)>) -> Plan {
    Plan {
        method: "GET",
        path,
        query,
        body: Body::None,
    }
}

fn post(path: &str, body: Json) -> Plan {
    Plan {
        method: "POST",
        path: path.to_string(),
        query: Vec::new(),
        body: Body::Json(body),
    }
}

fn with(method: &'static str, path: String, body: Json) -> Plan {
    Plan {
        method,
        path,
        query: Vec::new(),
        body: Body::Json(body),
    }
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

pub fn encode(part: &str) -> String {
    if part.is_ascii() {
        let mut out = String::with_capacity(part.len());
        for b in part.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
                out.push(b as char);
            } else {
                out.push('%');
                out.push(HEX_UPPER[(b >> 4) as usize] as char);
                out.push(HEX_UPPER[(b & 0x0F) as usize] as char);
            }
        }
        return out;
    }
    let mut out = String::with_capacity(part.len() * 2);
    for c in part.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
            out.push(c);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{:02X}", c as u32);
        }
    }
    out
}

/// The JSON API request that answers `rpc` (`Service/Method`, the service without its package) for `req` (the request
/// message in the Canton JSON encoding), or `None` for a method this server does not answer.
pub fn plan(rpc: &str, req: &Json, proto: &Json) -> Option<Plan> {
    Some(match rpc {
        "VersionService/GetLedgerApiVersion" => get("/v2/version".into(), Vec::new()),
        "StateService/GetLedgerEnd" => {
            let syncs = join_str_list(req.get("synchronizerId"));
            get(
                "/v2/state/ledger-end".into(),
                q(&[("synchronizer-id", &syncs)]),
            )
        }
        "StateService/GetConnectedSynchronizers" => {
            // [CANTON-NOTE: SEMANTICS] `ApiStateService.getConnectedSynchronizers`
            // (`ApiStateService.scala:213-263`) & `JsStateService.getConnectedSynchronizersEndpoint`
            // (`JsStateService.scala:239-245`): forward `party` -> `"party"`,
            // `participantId` -> `"participant-id"`, and optional `identityProviderId` ->
            // `"identity-provider-id"` (`q` omits empty values).
            get(
                "/v2/state/connected-synchronizers".into(),
                q(&[
                    ("party", s(req, "party")),
                    ("participant-id", s(req, "participantId")),
                    ("identity-provider-id", s(req, "identityProviderId")),
                ]),
            )
        }
        "StateService/GetLatestPrunedOffsets" => {
            get("/v2/state/latest-pruned-offsets".into(), Vec::new())
        }
        "StateService/ConvertRecordTimeToOffset" => get(
            "/v2/state/convert-record-time-to-offset".into(),
            q(&[
                ("record-time", s(req, "recordTime")),
                ("synchronizer-id", s(req, "synchronizerId")),
            ]),
        ),
        "StateService/GetActiveContractsPage" => {
            post("/v2/state/active-contracts-page", req.clone())
        }
        "PackageService/ListPackages" => get("/v2/packages".into(), Vec::new()),
        "PackageService/GetPackage" => get(
            format!("/v2/packages/{}", encode(s(req, "packageId"))),
            Vec::new(),
        ),
        "PackageService/GetPackageStatus" => get(
            format!("/v2/packages/{}/status", encode(s(req, "packageId"))),
            Vec::new(),
        ),
        "PackageService/ListVettedPackages" => {
            // [CANTON-NOTE: SEMANTICS] `ApiPackageService.listVettedPackages`
            // (`ApiPackageService.scala:124-138`) & `JsPackageService.listVettedPackagesEndpoint`
            // (`JsPackageService.scala:247-255,340-347`): forwards `packageMetadataFilter`,
            // `topologyStateFilter` (`participantIds`, `synchronizerIds`), `pageToken`, and
            // `pageSize` directly in protobuf JSON form (`package_service.proto:140-179`).
            post("/v2/package-vetting/list", req.clone())
        }
        "admin.PackageManagementService/ListKnownPackages" => {
            get("/v2/packages/details".into(), Vec::new())
        }
        "admin.PackageManagementService/UploadDarFile" => Plan {
            method: "POST",
            path: "/v2/dars".into(),
            query: Vec::new(),
            body: Body::Bytes(decode_bytes(req.get("darFile"))),
        },
        "admin.PackageManagementService/ValidateDarFile" => Plan {
            method: "POST",
            path: "/v2/dars/validate".into(),
            query: Vec::new(),
            body: Body::Bytes(decode_bytes(req.get("darFile"))),
        },
        "admin.PackageManagementService/UpdateVettedPackages" => {
            post("/v2/package-vetting/update", req.clone())
        }
        "admin.PartyManagementService/GetParticipantId" => {
            get("/v2/parties/participant-id".into(), Vec::new())
        }
        "admin.PartyManagementService/ListKnownParties" => {
            // [CANTON-NOTE: SEMANTICS] `ApiPartyManagementService.listKnownParties`
            // (`ApiPartyManagementService.scala:207-248`) and `JsPartyManagementService.listKnownPartiesEndpoint`
            // (`JsPartyManagementService.scala:205-210`): forward `pageSize` (preserving `0`, negative,
            // and `> 10000` values so `/v2/parties` validates bounds), `pageToken`,
            // `identity-provider-id`, and `filter-party`.
            let ps = explicit_num(req, "pageSize");
            get(
                "/v2/parties".into(),
                q(&[
                    ("pageSize", &ps),
                    ("pageToken", s(req, "pageToken")),
                    ("identity-provider-id", s(req, "identityProviderId")),
                    ("filter-party", s(req, "filterParty")),
                ]),
            )
        }
        "admin.PartyManagementService/AllocateParty" => post("/v2/parties", req.clone()),
        "admin.PartyManagementService/GenerateExternalPartyTopology" => {
            post("/v2/parties/external/generate-topology", req.clone())
        }
        "admin.PartyManagementService/AllocateExternalParty" => {
            post("/v2/parties/external/allocate", req.clone())
        }
        "admin.PartyManagementService/UpdatePartyDetails" => with(
            "PATCH",
            format!(
                "/v2/parties/{}",
                encode(
                    req.pointer("/partyDetails/party")
                        .and_then(Json::as_str)
                        .unwrap_or("")
                )
            ),
            req.clone(),
        ),
        "admin.PartyManagementService/UpdatePartyIdentityProviderId" => with(
            "PATCH",
            format!(
                "/v2/parties/{}/identity-provider-id",
                encode(s(req, "party"))
            ),
            req.clone(),
        ),
        "admin.CommandInspectionService/GetCommandStatus" => {
            post("/v2/commands/status", req.clone())
        }
        "admin.UserManagementService/CreateUser" => post("/v2/users", req.clone()),
        "admin.UserManagementService/GetUser" => get(
            format!("/v2/users/{}", encode(s(req, "userId"))),
            idp_query(req),
        ),
        "admin.UserManagementService/UpdateUser" => with(
            "PATCH",
            format!(
                "/v2/users/{}",
                encode(req.pointer("/user/id").and_then(Json::as_str).unwrap_or(""))
            ),
            req.clone(),
        ),
        "admin.UserManagementService/DeleteUser" => Plan {
            method: "DELETE",
            path: format!("/v2/users/{}", encode(s(req, "userId"))),
            query: idp_query(req),
            body: Body::None,
        },
        "admin.UserManagementService/ListUsers" => {
            let ps = num(req, "pageSize");
            get(
                "/v2/users".into(),
                q(&[("pageSize", &ps), ("pageToken", s(req, "pageToken"))]),
            )
        }
        "admin.UserManagementService/GrantUserRights" => with(
            "POST",
            format!("/v2/users/{}/rights", encode(s(req, "userId"))),
            req.clone(),
        ),
        "admin.UserManagementService/RevokeUserRights" => with(
            "PATCH",
            format!("/v2/users/{}/rights", encode(s(req, "userId"))),
            req.clone(),
        ),
        "admin.UserManagementService/ListUserRights" => get(
            format!("/v2/users/{}/rights", encode(s(req, "userId"))),
            idp_query(req),
        ),
        "admin.UserManagementService/UpdateUserIdentityProviderId" => with(
            "PATCH",
            format!(
                "/v2/users/{}/identity-provider-id",
                encode(s(req, "userId"))
            ),
            req.clone(),
        ),
        "admin.IdentityProviderConfigService/CreateIdentityProviderConfig" => {
            post("/v2/idps", req.clone())
        }
        "admin.IdentityProviderConfigService/GetIdentityProviderConfig" => get(
            format!("/v2/idps/{}", encode(s(req, "identityProviderId"))),
            Vec::new(),
        ),
        "admin.IdentityProviderConfigService/UpdateIdentityProviderConfig" => with(
            "PATCH",
            format!(
                "/v2/idps/{}",
                encode(
                    req.pointer("/identityProviderConfig/identityProviderId")
                        .and_then(Json::as_str)
                        .unwrap_or("")
                )
            ),
            req.clone(),
        ),
        "admin.IdentityProviderConfigService/ListIdentityProviderConfigs" => {
            get("/v2/idps".into(), Vec::new())
        }
        "admin.IdentityProviderConfigService/DeleteIdentityProviderConfig" => Plan {
            method: "DELETE",
            path: format!("/v2/idps/{}", encode(s(req, "identityProviderId"))),
            query: Vec::new(),
            body: Body::None,
        },
        "admin.ParticipantPruningService/Prune" => post(
            "/v2/admin/prune",
            json!({ "pruneUpTo": req.get("pruneUpTo").cloned().unwrap_or(Json::Null) }),
        ),
        "CommandService/SubmitAndWait" => post(
            "/v2/commands/submit-and-wait",
            js_commands(&proto["commands"]),
        ),
        "CommandService/SubmitAndWaitForTransaction" => {
            let commands = js_commands(&proto["commands"]);
            let tx_format = match req.get("transactionFormat") {
                Some(v) if !v.is_null() => v.clone(),
                _ => default_transaction_format(&commands),
            };
            post(
                "/v2/commands/submit-and-wait-for-transaction",
                json!({ "commands": commands, "transactionFormat": tx_format }),
            )
        }
        "CommandService/SubmitAndWaitForReassignment" => {
            post("/v2/commands/submit-and-wait-for-reassignment", req.clone())
        }
        "CommandSubmissionService/Submit" => {
            post("/v2/commands/async/submit", js_commands(&proto["commands"]))
        }
        "CommandSubmissionService/SubmitReassignment" => {
            post("/v2/commands/async/submit-reassignment", req.clone())
        }
        "ContractService/GetContract" => post("/v2/contracts/contract-by-id", req.clone()),
        "EventQueryService/GetEventsByContractId" => {
            post("/v2/events/events-by-contract-id", req.clone())
        }
        "StateService/GetActiveContracts" => {
            // [CANTON-NOTE: SEMANTICS] `active_at_offset` is a required proto3 `int64` whose
            // default value `0` (Genesis) is omitted by `skip_default_fields(true)`; re-insert
            // `0` explicitly so the JSON backend distinguishes Genesis (`0`) from omitted/live end.
            let mut body = req.clone();
            if let Some(obj) = body.as_object_mut() {
                obj.entry("activeAtOffset").or_insert_with(|| json!(0));
            }
            post("/v2/state/active-contracts", body)
        }
        "UpdateService/GetUpdates" => post("/v2/updates", req.clone()),
        "UpdateService/GetUpdatesPage" => post("/v2/updates/get-updates-page", req.clone()),
        "UpdateService/GetUpdateById" => post("/v2/updates/update-by-id", req.clone()),
        "UpdateService/GetUpdateByOffset" => post("/v2/updates/update-by-offset", req.clone()),
        "UpdateService/GetUpdateByHash" => post("/v2/updates/update-by-hash", req.clone()),
        "CommandCompletionService/CompletionStream" => {
            post("/v2/commands/completions", req.clone())
        }
        "CommandCompletionService/GetCompletions" => {
            post("/v2/commands/command-completions", req.clone())
        }
        "CommandCompletionService/GetCompletionByHash" => {
            post("/v2/commands/completion-by-hash", req.clone())
        }
        "JoseService/GetJwks" => get(
            format!(
                "/v2/jose/jwks/synchronizer/{}/party/{}",
                encode(s(req, "synchronizerId")),
                encode(s(req, "partyId"))
            ),
            Vec::new(),
        ),
        "interactive.InteractiveSubmissionService/GetPreferredPackages" => {
            // [CANTON-NOTE: SEMANTICS] `ApiInteractiveSubmissionService.getPreferredPackages`
            // (`ApiInteractiveSubmissionService.scala:151-204`): forwards
            // `packageVettingRequirements` (`parties`, `packageName`), `synchronizerId`, and
            // `vettingValidAt` (`google.protobuf.Timestamp` RFC-3339 string).
            post("/v2/interactive-submission/preferred-packages", req.clone())
        }
        "interactive.InteractiveSubmissionService/GetPreferredPackageVersion" => {
            // [CANTON-NOTE: SEMANTICS] Legacy Canton 3.4/3.5 `GetPreferredPackageVersion`
            // (`server.rs:157-257`): forwards `packageName`, repeated `parties` (comma-joined),
            // `synchronizerId`, and `vettingValidAt` (`google.protobuf.Timestamp` RFC-3339 string).
            let parties = join_str_list(req.get("parties"));
            get(
                "/v2/interactive-submission/preferred-package-version".into(),
                q(&[
                    ("package-name", s(req, "packageName")),
                    ("parties", &parties),
                    ("synchronizer-id", s(req, "synchronizerId")),
                    ("vetting-valid-at", s(req, "vettingValidAt")),
                ]),
            )
        }
        "interactive.InteractiveSubmissionService/PrepareSubmission" => {
            let mut body = js_commands(proto);
            if let Some(m) = body.as_object_mut() {
                m.entry("commandId").or_insert_with(|| json!(""));
                m.entry("actAs").or_insert_with(|| json!([]));
                m.entry("synchronizerId").or_insert_with(|| json!(""));
                m.entry("packageIdSelectionPreference")
                    .or_insert_with(|| json!([]));
            }
            post("/v2/interactive-submission/prepare", body)
        }
        "interactive.InteractiveSubmissionService/ExecuteSubmission"
        | "interactive.InteractiveSubmissionService/ExecuteSubmissionAndWait"
        | "interactive.InteractiveSubmissionService/ExecuteSubmissionAndWaitForTransaction" => {
            let path = match rpc {
                "interactive.InteractiveSubmissionService/ExecuteSubmission" => {
                    "/v2/interactive-submission/execute"
                }
                "interactive.InteractiveSubmissionService/ExecuteSubmissionAndWait" => {
                    "/v2/interactive-submission/executeAndWait"
                }
                _ => "/v2/interactive-submission/executeAndWaitForTransaction",
            };
            let mut body = req.clone();
            let period = deduplication_period(req).unwrap_or_else(|| json!({ "Empty": {} }));
            if let Some(m) = body.as_object_mut() {
                m.remove("deduplicationDuration");
                m.remove("deduplicationOffset");
                m.entry("deduplicationPeriod").or_insert(period);
            }
            post(path, body)
        }
        _ => return None,
    })
}

const B64_ENC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const B64_DEC: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 64 {
        t[B64_ENC[i] as usize] = i as u8;
        i += 1;
    }
    t
};

pub(crate) fn decode_base64_str(text: &str) -> Vec<u8> {
    let trimmed = text.trim_end_matches('=');
    let mut out = Vec::with_capacity((trimmed.len() / 4) * 3 + 3);
    let (mut buf, mut bits) = (0u32, 0u32);
    for b in trimmed.bytes() {
        let v = B64_DEC[b as usize];
        if v == 0xFF {
            continue;
        }
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    out
}

/// A `bytes` field in protobuf JSON is base64.
fn decode_bytes(v: Option<&Json>) -> Vec<u8> {
    decode_base64_str(v.and_then(Json::as_str).unwrap_or(""))
}

/// The JSON API answer as the response message(s) in Canton JSON encoding: a list for a server-streaming method.
pub fn response_items(
    rpc: &str,
    body: &[u8],
    headers: &std::collections::HashMap<String, String>,
) -> Vec<Json> {
    if rpc == "admin.ParticipantPruningService/Prune" {
        return vec![json!({})];
    }
    if rpc == "PackageService/GetPackage" {
        let hash = headers
            .get("Canton-Package-Hash")
            .cloned()
            .unwrap_or_default();
        return vec![json!({
            "hashFunction": "HASH_FUNCTION_SHA256",
            "hash": hash,
            "archivePayload": encode_base64(body)
        })];
    }
    let mut parsed: Json = serde_json::from_slice(body).unwrap_or(Json::Null);
    // [CANTON-NOTE: SEMANTICS] `JoseService/GetJwks` returns `repeated string keys` in protobuf
    // (`jose_service.proto`), whereas the JSON API returns `keys` as an array of JWK JSON objects.
    if rpc == "JoseService/GetJwks" {
        if let Some(keys) = parsed.get_mut("keys").and_then(Json::as_array_mut) {
            for item in keys.iter_mut() {
                if !item.is_string() {
                    *item = Json::String(serde_json::to_string(item).unwrap_or_default());
                }
            }
        }
    }
    match parsed {
        Json::Array(items) => items,
        Json::Null => vec![json!({})],
        other => vec![other],
    }
}

pub(crate) fn encode_base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(B64_ENC[(n >> 18) as usize & 63] as char);
        out.push(B64_ENC[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64_ENC[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_ENC[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// A `Value` message (protobuf JSON) as the Canton JSON API writes a Daml value: records as objects, numerics, 64-bit
/// integers and timestamps as strings, optionals as the value or `null`.
pub fn value_to_json(v: &Json) -> Json {
    let Some(obj) = v.as_object() else {
        return v.clone();
    };
    let Some((kind, x)) = obj.iter().next() else {
        return Json::Null;
    };
    match kind.as_str() {
        "unit" => Json::Object(Map::new()),
        "int64" | "numeric" | "text" | "party" | "contractId" | "bool" => match x {
            Json::Number(n) if kind == "int64" => Json::String(n.to_string()),
            other => other.clone(),
        },
        "timestamp" => {
            // [CANTON-NOTE: SEMANTICS] Protobuf `Value.timestamp` is `sfixed64` microseconds
            // since Unix epoch; the Canton JSON API expects an RFC-3339 UTC timestamp string.
            let micros = x
                .as_i64()
                .or_else(|| x.as_str().and_then(|s| s.parse::<i64>().ok()));
            match micros {
                Some(us) => Json::String(rfc3339_from_micros_signed(us)),
                None => x.clone(),
            }
        }
        "date" => {
            // [CANTON-NOTE: SEMANTICS] Protobuf `Value.date` is `int32` days since 1970-01-01;
            // the Canton JSON API expects an ISO-8601 `YYYY-MM-DD` string.
            let days = x
                .as_i64()
                .or_else(|| x.as_str().and_then(|s| s.parse::<i64>().ok()));
            match days {
                Some(d) => Json::String(iso_date_from_days(d)),
                None => x.clone(),
            }
        }
        "genMap" => Json::Array(
            x.get("entries")
                .and_then(Json::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|e| {
                            Some(Json::Array(vec![
                                value_to_json(e.get("key")?),
                                value_to_json(e.get("value")?),
                            ]))
                        })
                        .collect()
                })
                .unwrap_or_default(),
        ),
        "list" => Json::Array(
            x.get("elements")
                .and_then(Json::as_array)
                .map(|a| a.iter().map(value_to_json).collect())
                .unwrap_or_default(),
        ),
        "optional" => x.get("value").map(value_to_json).unwrap_or(Json::Null),
        "record" => record_to_json(x),
        "textMap" => Json::Object(
            x.get("entries")
                .and_then(Json::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|e| {
                            Some((
                                e.get("key")?.as_str()?.to_string(),
                                value_to_json(e.get("value")?),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default(),
        ),
        "variant" => {
            let mut m = Map::new();
            m.insert(
                "tag".to_string(),
                x.get("constructor").cloned().unwrap_or(Json::Null),
            );
            m.insert(
                "value".to_string(),
                x.get("value").map(value_to_json).unwrap_or(Json::Null),
            );
            Json::Object(m)
        }
        "enum" => x.get("constructor").cloned().unwrap_or(Json::Null),
        _ => x.clone(),
    }
}

/// A `Record` message as a JSON object keyed by field label.
pub fn record_to_json(r: &Json) -> Json {
    let mut out = Map::new();
    if let Some(fields) = r.get("fields").and_then(Json::as_array) {
        for f in fields {
            if let (Some(label), Some(val)) =
                (f.get("label").and_then(Json::as_str), f.get("value"))
            {
                out.insert(label.to_string(), value_to_json(val));
            }
        }
    }
    Json::Object(out)
}

fn template_id(t: &Json) -> String {
    let pkg = s(t, "packageId");
    let module = s(t, "moduleName");
    let entity = s(t, "entityName");
    let mut out = String::with_capacity(pkg.len() + module.len() + entity.len() + 2);
    out.push_str(pkg);
    out.push(':');
    out.push_str(module);
    out.push(':');
    out.push_str(entity);
    out
}

/// Parses a protobuf JSON `google.protobuf.Duration` (`"-1.000000500s"`) into `(seconds, nanos)` without allocating.
pub(crate) fn parse_proto_duration(text: &str) -> Option<(i64, i64)> {
    let body = text.strip_suffix('s')?;
    let (negative, digits) = match body.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, body),
    };
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    if fraction.len() > 9 {
        return None;
    }
    let seconds: i64 = whole.parse().ok()?;
    let mut nanos: i64 = 0;
    for b in fraction.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        nanos = nanos * 10 + i64::from(b - b'0');
    }
    for _ in fraction.len()..9 {
        nanos *= 10;
    }
    let sign = if negative { -1 } else { 1 };
    Some((sign * seconds, sign * nanos))
}

/// A protobuf JSON `google.protobuf.Duration` (`"-1.000000500s"`) as the JSON API's `{seconds, nanos}`.
fn duration_json(v: &Json) -> Option<Json> {
    let (seconds, nanos) = parse_proto_duration(v.as_str()?)?;
    Some(json!({ "seconds": seconds, "nanos": nanos }))
}

/// The `deduplication_period` oneof of a `Commands` or `ExecuteSubmissionRequest` message (protobuf JSON:
/// `deduplicationDuration` a `"1.5s"` string, `deduplicationOffset` an integer) as the JSON API's tagged `deduplicationPeriod`.
fn deduplication_period(m: &Json) -> Option<Json> {
    if let Some(d) = m.get("deduplicationDuration").and_then(duration_json) {
        return Some(json!({ "DeduplicationDuration": { "value": d } }));
    }
    let offset = m.get("deduplicationOffset")?;
    let offset = offset.as_i64().or_else(|| offset.as_str()?.parse().ok())?;
    Some(json!({ "DeduplicationOffset": { "value": offset } }))
}

/// The `Commands` message (protobuf JSON) as the flat `JsCommands` the JSON API takes.
pub fn js_commands(c: &Json) -> Json {
    let mut out = Map::new();
    let mut dedup_duration: Option<&Json> = None;
    let mut dedup_offset: Option<&Json> = None;
    let mut commands = Vec::new();
    if let Some(obj) = c.as_object() {
        for (k, v) in obj {
            match k.as_str() {
                "commandId"
                | "actAs"
                | "readAs"
                | "userId"
                | "workflowId"
                | "submissionId"
                | "synchronizerId"
                | "packageIdSelectionPreference"
                | "maxRecordTime"
                | "minLedgerTime"
                | "minLedgerTimeAbs"
                | "verboseHashing"
                | "hashingSchemeVersion"
                | "prefetchContractKeys"
                | "estimateTrafficCost"
                | "tapsMaxPasses" => {
                    out.insert(k.clone(), v.clone());
                }
                "minLedgerTimeRel" => {
                    if let Some(rel) = duration_json(v) {
                        out.insert("minLedgerTimeRel".into(), rel);
                    }
                }
                "deduplicationDuration" => dedup_duration = Some(v),
                "deduplicationOffset" => dedup_offset = Some(v),
                "disclosedContracts" => {
                    if let Some(dcs) = v.as_array() {
                        let mut converted = Vec::with_capacity(dcs.len());
                        for d in dcs {
                            let mut m = d.as_object().cloned().unwrap_or_default();
                            if let Some(tid) = m.get("templateId").filter(|t| t.is_object()) {
                                m.insert("templateId".into(), Json::String(template_id(tid)));
                            }
                            converted.push(Json::Object(m));
                        }
                        out.insert("disclosedContracts".into(), Json::Array(converted));
                    }
                }
                "commands" => {
                    if let Some(cs) = v.as_array() {
                        commands.reserve(cs.len());
                        for cmd in cs {
                            if let Some(x) = cmd.get("create") {
                                commands.push(json!({ "CreateCommand": {
                                    "templateId": template_id(&x["templateId"]),
                                    "createArguments": record_to_json(&x["createArguments"]) } }));
                            } else if let Some(x) = cmd.get("exercise") {
                                commands.push(json!({ "ExerciseCommand": {
                                    "templateId": template_id(&x["templateId"]),
                                    "contractId": x["contractId"],
                                    "choice": x["choice"],
                                    "choiceArgument": value_to_json(&x["choiceArgument"]) } }));
                            } else if let Some(x) = cmd.get("exerciseByKey") {
                                commands.push(json!({ "ExerciseByKeyCommand": {
                                    "templateId": template_id(&x["templateId"]),
                                    "contractKey": value_to_json(&x["contractKey"]),
                                    "choice": x["choice"],
                                    "choiceArgument": value_to_json(&x["choiceArgument"]) } }));
                            } else if let Some(x) = cmd.get("createAndExercise") {
                                commands.push(json!({ "CreateAndExerciseCommand": {
                                    "templateId": template_id(&x["templateId"]),
                                    "createArguments": record_to_json(&x["createArguments"]),
                                    "choice": x["choice"],
                                    "choiceArgument": value_to_json(&x["choiceArgument"]) } }));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(d) = dedup_duration.and_then(duration_json) {
        out.insert(
            "deduplicationPeriod".into(),
            json!({ "DeduplicationDuration": { "value": d } }),
        );
    } else if let Some(offset) =
        dedup_offset.and_then(|o| o.as_i64().or_else(|| o.as_str()?.parse().ok()))
    {
        out.insert(
            "deduplicationPeriod".into(),
            json!({ "DeduplicationOffset": { "value": offset } }),
        );
    }
    out.insert("commands".into(), Json::Array(commands));
    Json::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_deduplication_period_and_ledger_time_bounds_reach_the_json_api_in_its_shape() {
        let by_duration = js_commands(&json!({
            "commandId": "c", "workflowId": "w", "deduplicationDuration": "1.5s",
            "minLedgerTimeAbs": "2030-01-01T00:00:00Z", "minLedgerTimeRel": "10s"
        }));
        assert_eq!(
            by_duration["deduplicationPeriod"],
            json!({ "DeduplicationDuration": { "value": { "seconds": 1, "nanos": 500_000_000 } } })
        );
        assert_eq!(by_duration["workflowId"], "w");
        assert_eq!(by_duration["minLedgerTimeAbs"], "2030-01-01T00:00:00Z");
        assert_eq!(
            by_duration["minLedgerTimeRel"],
            json!({ "seconds": 10, "nanos": 0 })
        );
        assert!(by_duration.get("deduplicationDuration").is_none());
        let by_offset = js_commands(&json!({ "commandId": "c", "deduplicationOffset": 42 }));
        assert_eq!(
            by_offset["deduplicationPeriod"],
            json!({ "DeduplicationOffset": { "value": 42 } })
        );
        let execute = plan(
            "interactive.InteractiveSubmissionService/ExecuteSubmission",
            &json!({ "submissionId": "s", "deduplicationDuration": "60s" }),
            &json!({}),
        )
        .expect("execute is mapped");
        let Body::Json(body) = execute.body else {
            panic!("execute posts JSON");
        };
        assert_eq!(
            body["deduplicationPeriod"],
            json!({ "DeduplicationDuration": { "value": { "seconds": 60, "nanos": 0 } } })
        );
    }
}
