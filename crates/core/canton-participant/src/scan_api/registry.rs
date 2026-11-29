//! The Token Standard registry of the scan app (`/registry/metadata/v1/*`, `/registry/transfer-instruction/v1/*`,
//! `/registry/allocation-instruction/v1/*`, `/registry/allocation/v1/*`, and official Splice v1/v2 aliases):
//! the endpoints a wallet asks for the instruments an admin issues and for the contracts a transfer or allocation
//! has to disclose (`U-25`, `S-DIAG-003`).
//!
//! [CANTON-NOTE: SEMANTICS] Verified directly against official Splice `0.10.1` Scan Scala handlers
//! (`HttpTokenStandardMetadataHandler`, `HttpTokenStandardTransferInstructionHandler`,
//! `HttpTokenStandardAllocationInstructionHandler`, `HttpTokenStandardAllocationHandler`, and
//! `ChoiceContextBuilder`):
//! - The registry is served at the root `/registry/*` beside `/api/scan`.
//! - For `Amulet`, the admin is the DSO party and the factory is `ExternalPartyAmuletRules`.
//! - `POST /registry/transfer-instruction/v1/transfer-factory` validates `expectedAdmin` (`400` on mismatch),
//!   supports both CIP-0056 V1 string parties and CIP-0112 V2 `{ "owner": ... }` accounts, and sets `transferKind`
//!   to `"self"` if `sender == receiver`, `"direct"` if an active strictly non-expired (`expiresAt > now`)
//!   `Splice.AmuletRules:TransferPreapproval` exists for `receiver`, or `"offer"` otherwise.
//! - For `"direct"`, `choiceContextData.values` includes `"transfer-preapproval"` (`AV_ContractId`) and optional
//!   `"featured-app-right"` (`AV_ContractId`, matched by the preapproval's `provider`), and `disclosedContracts`
//!   follows the exact Splice `0.10.1` `ChoiceContextBuilder` order: `AmuletRules`, `OpenMiningRound`,
//!   `ExternalPartyConfigState`, `TransferPreapproval`, optional `FeaturedAppRight`, `ExternalPartyAmuletRules`.
//! - Allocation endpoints (`allocation-instruction/v1/allocation-factory` and
//!   `allocation{,s}/v1/{cid}/choice-contexts/{withdraw|cancel|execute|execute-transfer}`) serve both Amulet
//!   (`AmuletAllocation`, `AmuletAllocationV2`) and local DA Registry `TestTokenV2` (`TokenRules`,
//!   `TokenAllocationV1`, `TokenAllocationV2`) without mutating any DAR.
//!
//! [CANTON-NOTE: LIMITATION] For `Amulet`, `totalSupply` sums active `Amulet` contracts' `initialAmount`
//! rather than netting round holding fees. GovernanceLock transfer instruction variants are not served.

use std::collections::{BTreeMap, BTreeSet};

use lf_eval::scan_state::ActiveContract;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};

use super::{percent_decode_str, query_param, ContractState, Response, UpdateHistory};

/// Local DA Registry transfer preapproval policy for non-Amulet presets (`da-registry-local`)
/// where preapproval policy is managed in the off-ledger registry layer without mutating any DAR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalTransferPreapproval {
    pub receiver: String,
    pub provider: String,
    pub admin: String,
    /// Instrument id (e.g. `"USDX"`, `"BONDX"`, or `"*"` for all local registry instruments).
    pub instrument_id: String,
    /// Deterministic policy identifier (or contract id if backed by a ledger contract).
    pub policy_id: String,
    pub created_at_micros: i64,
    pub expires_at_micros: i64,
}

fn not_found(what: &str) -> Response {
    Response::json(404, &json!({ "error": what }))
}

fn bad_request(what: &str) -> Response {
    Response::json(400, &json!({ "error": what }))
}

const SUPPORTED_APIS: [&str; 10] = [
    "splice-api-token-allocation-instruction-v1",
    "splice-api-token-allocation-instruction-v2",
    "splice-api-token-allocation-v1",
    "splice-api-token-allocation-v2",
    "splice-api-token-holding-v1",
    "splice-api-token-holding-v2",
    "splice-api-token-metadata-v1",
    "splice-api-token-transfer-events-v2",
    "splice-api-token-transfer-instruction-v1",
    "splice-api-token-transfer-instruction-v2",
];

const TMPL_AMULET_RULES: &str = "Splice.AmuletRules:AmuletRules";
const TMPL_DSO_RULES: &str = "Splice.DsoRules:DsoRules";
const TMPL_OPEN_ROUND: &str = "Splice.Round:OpenMiningRound";
const TMPL_EXT_CONFIG_STATE: &str = "Splice.ExternalPartyConfigState:ExternalPartyConfigState";
const TMPL_EXT_AMULET_RULES: &str = "Splice.ExternalPartyAmuletRules:ExternalPartyAmuletRules";
const TMPL_TRANSFER_PREAPPROVAL: &str = "Splice.AmuletRules:TransferPreapproval";
const TMPL_FEATURED_APP_RIGHT: &str = "Splice.Amulet:FeaturedAppRight";
const TMPL_AMULET: &str = "Splice.Amulet:Amulet";
const TMPL_LOCKED_AMULET: &str = "Splice.Amulet:LockedAmulet";
const TMPL_AMULET_XFER_INST: &str = "Splice.AmuletTransferInstruction:AmuletTransferInstruction";
const TMPL_AMULET_ALLOC_V1: &str = "Splice.AmuletAllocation:AmuletAllocation";
const TMPL_AMULET_ALLOC_V2: &str = "Splice.AmuletAllocationV2:AmuletAllocationV2";

const TMPL_TOKEN_RULES: &str = "Splice.Testing.Tokens.TestTokenV2:TokenRules";
const TMPL_TOKEN_HOLDING: &str = "Splice.Testing.Tokens.TestTokenV2.Holding:Token";
const TMPL_TOKEN_ACCOUNT_CONFIG: &str =
    "Splice.Testing.Tokens.TestTokenV2.AccountConfig:AccountConfig";
const TMPL_TOKEN_XFER_OFFER: &str = "Splice.Testing.Tokens.TestTokenV2.Transfer:TokenTransferOffer";
const TMPL_TOKEN_ALLOC_V1: &str = "Splice.Testing.Tokens.TestTokenV2.Allocation:TokenAllocationV1";
const TMPL_TOKEN_ALLOC_V2: &str = "Splice.Testing.Tokens.TestTokenV2.Allocation:TokenAllocationV2";

const SCALE_10: i128 = 10_000_000_000;

/// Format a fixed-point `i128` scaled by `10^10` as a plain 10-decimal string (zero floats).
fn format_decimal_10(tenth_billionths: i128) -> String {
    let neg = tenth_billionths < 0;
    let abs = tenth_billionths.unsigned_abs();
    let whole = abs / (SCALE_10 as u128);
    let frac = abs % (SCALE_10 as u128);
    if neg {
        format!("-{whole}.{frac:010}")
    } else {
        format!("{whole}.{frac:010}")
    }
}

/// Extract a party ID supporting both CIP-0056 V1 (`"party"`) and CIP-0112 V2 (`{ "owner": "party" }`).
fn extract_party(value: &Json) -> Option<&str> {
    value
        .as_str()
        .or_else(|| value.get("owner").and_then(Json::as_str))
        .filter(|s| !s.is_empty())
}

/// Official Splice `0.10.1` OpenAPI default for `excludeDebugFields` is `false`.
fn include_debug_fields(request: &Json) -> bool {
    request.get("excludeDebugFields").and_then(Json::as_bool) != Some(true)
}

fn av_contract_id(cid: &str) -> Json {
    json!({ "tag": "AV_ContractId", "value": cid })
}

fn av_bool(b: bool) -> Json {
    json!({ "tag": "AV_Bool", "value": b })
}

fn av_text(t: &str) -> Json {
    json!({ "tag": "AV_Text", "value": t })
}

fn av_list(items: Vec<Json>) -> Json {
    json!({ "tag": "AV_List", "value": items })
}

fn supported_apis_map() -> BTreeMap<&'static str, u32> {
    let mut map = BTreeMap::new();
    for api in SUPPORTED_APIS {
        map.insert(api, 1);
    }
    map
}

fn choice_context_json(values: &BTreeMap<String, Json>, disclosed: Vec<Json>) -> Json {
    json!({
        "choiceContextData": { "values": values },
        "disclosedContracts": disclosed,
    })
}

fn parse_optional_json_body(body: &str) -> Result<Json, Response> {
    if body.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str::<Json>(body)
        .map_err(|_| bad_request("The request content was malformed: not JSON"))
}

impl ContractState {
    /// The synchronizer the amulet configuration names as the active one (where contracts are disclosed for).
    fn active_synchronizer(&self) -> Option<String> {
        self.acs
            .of_template(TMPL_AMULET_RULES)
            .first()
            .and_then(|c| {
                c.payload["configSchedule"]["initialValue"]["decentralizedSynchronizer"]
                    ["activeSynchronizer"]
                    .as_str()
                    .map(String::from)
            })
    }

    /// A contract as a `DisclosedContract` of a registry answer (its blob, synchronizer, and optional debug fields).
    fn disclosed(
        &self,
        c: &ActiveContract,
        synchronizer: Option<&str>,
        with_debug: bool,
    ) -> Result<Json, String> {
        let rendered = self.render(c)?;
        let contract = &rendered["contract"];
        Ok(json!({
            "templateId": contract["template_id"],
            "contractId": contract["contract_id"],
            "createdEventBlob": contract["created_event_blob"],
            "synchronizerId": synchronizer.map_or_else(|| c.synchronizer_id.clone(), String::from),
            "debugPackageName": if with_debug { json!(c.package_name) } else { Json::Null },
            "debugPayload": if with_debug { contract["payload"].clone() } else { Json::Null },
            "debugCreatedAt": if with_debug { contract["created_at"].clone() } else { Json::Null },
        }))
    }

    /// The DSO party: the admin of the `Amulet` instrument.
    pub(super) fn dso(&self) -> Option<String> {
        [TMPL_AMULET_RULES, TMPL_DSO_RULES].iter().find_map(|t| {
            self.acs
                .of_template(t)
                .first()
                .and_then(|c| c.payload["dso"].as_str().map(String::from))
        })
    }

    /// Active `TestTokenV2:TokenRules` contract for `admin` (or the latest if `admin` is `None`).
    fn token_rules(&self, admin: Option<&str>) -> Option<&ActiveContract> {
        let rules = self.all_acs.of_template(TMPL_TOKEN_RULES);
        match admin {
            Some(expected) => rules
                .into_iter()
                .rev()
                .find(|c| c.payload["admin"].as_str() == Some(expected)),
            None => rules.last().copied(),
        }
    }

    /// The registry admin party: DSO for Amulet registries, else `TokenRules.admin` for local DA Registry presets.
    fn registry_admin(&self) -> Option<String> {
        self.dso().or_else(|| {
            self.token_rules(None)
                .and_then(|c| c.payload["admin"].as_str().map(String::from))
        })
    }

    /// Sum of initial amounts of active `Amulet` contracts as a fixed-point `Numeric 10` string.
    fn total_supply(&self) -> String {
        let mut tenth_billionths: i128 = 0;
        for c in self.acs.of_template(TMPL_AMULET) {
            if let Some((coeff, scale)) = c.payload["amount"]["initialAmount"]
                .as_str()
                .and_then(|t| lf_eval::typed_json::numeric(t, 10))
            {
                let scaled = coeff.saturating_mul(10i128.pow(10u32.saturating_sub(scale as u32)));
                tenth_billionths = tenth_billionths.saturating_add(scaled);
            }
        }
        format_decimal_10(tenth_billionths)
    }

    /// Sum of active `TestTokenV2` holdings per instrument id as fixed-point `Numeric 10` strings.
    fn token_v2_supplies(&self) -> BTreeMap<String, String> {
        let mut totals: BTreeMap<String, i128> = BTreeMap::new();
        for c in self.all_acs.of_template(TMPL_TOKEN_HOLDING) {
            let Some(inst_id) = c.payload["holding"]["instrumentId"]["id"].as_str() else {
                continue;
            };
            let Some((coeff, scale)) = c.payload["holding"]["amount"]
                .as_str()
                .and_then(|t| lf_eval::typed_json::numeric(t, 10))
            else {
                continue;
            };
            let scaled = coeff.saturating_mul(10i128.pow(10u32.saturating_sub(scale as u32)));
            let entry = totals.entry(inst_id.to_string()).or_insert(0);
            *entry = entry.saturating_add(scaled);
        }
        totals
            .into_iter()
            .map(|(id, total)| (id, format_decimal_10(total)))
            .collect()
    }

    /// Active, strictly non-expired (`expiresAt > now_micros`) `TransferPreapproval` for `receiver`.
    ///
    /// [CANTON-NOTE: INVARIANT] Boundary `expiresAt <= now_micros` MUST be treated as expired
    /// (`NC-DG3-01`) so `transfer-factory` falls back to `"offer"` and lookup returns `404`.
    /// Matches `DbScanStore.lookupTransferPreapprovalByParty` ordering (`validFrom` desc).
    pub(super) fn active_transfer_preapproval(
        &self,
        receiver: &str,
        dso: Option<&str>,
        now_micros: i64,
    ) -> Option<&ActiveContract> {
        let ts = |c: &ActiveContract, field: &str| -> Option<i64> {
            c.payload[field]
                .as_str()
                .and_then(|t| lf_eval::scan_state::parse_micros(t).ok())
        };
        self.acs
            .of_template(TMPL_TRANSFER_PREAPPROVAL)
            .into_iter()
            .filter(|c| c.payload["receiver"].as_str() == Some(receiver))
            .filter(|c| dso.is_none_or(|d| c.payload["dso"].as_str() == Some(d)))
            .filter(|c| ts(c, "expiresAt").is_some_and(|exp| exp > now_micros))
            .max_by(|a, b| {
                ts(a, "validFrom")
                    .cmp(&ts(b, "validFrom"))
                    .then_with(|| ts(a, "expiresAt").cmp(&ts(b, "expiresAt")))
                    .then_with(|| a.contract_id.cmp(&b.contract_id))
            })
    }

    /// Active `FeaturedAppRight` for `provider` (and optional `dso`), if any.
    fn featured_app_right(&self, provider: &str, dso: Option<&str>) -> Option<&ActiveContract> {
        self.acs
            .of_template(TMPL_FEATURED_APP_RIGHT)
            .into_iter()
            .filter(|c| c.payload["provider"].as_str() == Some(provider))
            .filter(|c| dso.is_none_or(|d| c.payload["dso"].as_str() == Some(d)))
            .max_by(|a, b| a.contract_id.cmp(&b.contract_id))
    }

    /// Active `TestTokenV2` `AccountConfig` contracts for `admin` (deterministically ordered by contract id).
    fn token_v2_account_configs(&self, admin: &str) -> Vec<&ActiveContract> {
        let mut configs: Vec<&ActiveContract> = self
            .all_acs
            .of_template(TMPL_TOKEN_ACCOUNT_CONFIG)
            .into_iter()
            .filter(|c| c.payload["admin"].as_str() == Some(admin))
            .collect();
        configs.sort_by(|a, b| a.contract_id.cmp(&b.contract_id));
        configs
    }

    /// The open round a transfer is made in: the round open now with the latest opening, else the highest round.
    fn open_round(&self, now_micros: i64) -> Option<&ActiveContract> {
        let rounds = self.acs.of_template(TMPL_OPEN_ROUND);
        let at = |c: &ActiveContract, f: &str| {
            c.payload[f]
                .as_str()
                .and_then(|t| lf_eval::scan_state::parse_micros(t).ok())
        };
        let number = |c: &ActiveContract| {
            c.payload["round"]["number"]
                .as_str()
                .and_then(|n| n.parse::<i64>().ok())
        };
        rounds
            .iter()
            .copied()
            .filter(|c| {
                at(c, "opensAt").is_some_and(|o| o <= now_micros)
                    && at(c, "targetClosesAt").is_none_or(|t| now_micros < t)
            })
            .max_by_key(|c| (at(c, "opensAt"), number(c)))
            .or_else(|| rounds.into_iter().max_by_key(|c| number(c)))
    }

    /// Disclose a list of contracts in exact order, returning HTTP 500 JSON on render failure.
    fn disclose_all(
        &self,
        contracts: &[&ActiveContract],
        sync: Option<&str>,
        with_debug: bool,
    ) -> Result<Vec<Json>, Response> {
        let mut out = Vec::with_capacity(contracts.len());
        for c in contracts {
            match self.disclosed(c, sync, with_debug) {
                Ok(d) => out.push(d),
                Err(e) => return Err(Response::json(500, &json!({ "error": e }))),
            }
        }
        Ok(out)
    }
}

/// Split `{cid}/choice-contexts/{choice}` after stripping a version prefix.
fn split_choice_context_route<'a>(route: &'a str, prefixes: &[&str]) -> Option<(String, &'a str)> {
    for prefix in prefixes {
        if let Some(rest) = route.strip_prefix(prefix) {
            if let Some((raw_cid, choice)) = rest.split_once("/choice-contexts/") {
                if !raw_cid.is_empty() && !choice.is_empty() {
                    return Some((percent_decode_str(raw_cid), choice));
                }
            }
        }
    }
    None
}

struct TokenV2TransferQuery<'a> {
    admin: &'a str,
    sender: &'a str,
    receiver: &'a str,
    instrument_id: &'a str,
    with_debug: bool,
    now_micros: i64,
}

struct TwoStepContextSpec<'a> {
    locked: Option<&'a ActiveContract>,
    require_locked_amulet: bool,
    featured_provider: Option<&'a str>,
    with_debug: bool,
    now_micros: i64,
    label: &'a str,
}

impl UpdateHistory {
    /// Answer a request under `/registry/` (`route` is what follows `/registry/`) at `now_micros`.
    pub(super) fn registry_endpoint_at(
        &self,
        method: &str,
        route: &str,
        query: &str,
        body: &str,
        now_micros: i64,
    ) -> Response {
        let Some(state) = self.contracts.as_ref() else {
            return not_found(
                "the scan serves no contracts (start it with the DARs of the history)",
            );
        };
        let Some(admin) = state.registry_admin() else {
            return not_found("found no registry admin party (neither DSO nor TokenRules)");
        };
        let as_of = self
            .updates
            .last()
            .and_then(|(_, u)| u["record_time"].as_str().map(String::from))
            .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string());

        if method == "GET" && route == "metadata/v1/info" {
            let mut info_apis = BTreeMap::new();
            info_apis.insert("splice-api-token-metadata-v1", 1u32);
            return Response::json(
                200,
                &json!({ "adminId": admin, "supportedApis": info_apis }),
            );
        }
        if method == "GET" && route == "metadata/v1/instruments" {
            let _ = query_param(query, "pageSize");
            let instruments = self.list_instruments(state, &as_of);
            return Response::json(
                200,
                &json!({ "instruments": instruments, "nextPageToken": null }),
            );
        }
        if method == "GET" {
            if let Some(raw_id) = route.strip_prefix("metadata/v1/instruments/") {
                let id = percent_decode_str(raw_id);
                let instruments = self.list_instruments(state, &as_of);
                if let Some(found) = instruments
                    .into_iter()
                    .find(|inst| inst["id"].as_str() == Some(id.as_str()))
                {
                    return Response::json(200, &found);
                }
                return not_found("no such instrument");
            }
        }
        if method == "POST" {
            match route {
                "transfer-instruction/v1/transfer-factory" => {
                    return self.transfer_factory(state, body, now_micros, false);
                }
                "transfer-instruction/v2/transfer-factory" => {
                    return self.transfer_factory(state, body, now_micros, true);
                }
                "allocation-instruction/v1/allocation-factory" => {
                    return self.allocation_factory(state, body, now_micros, false);
                }
                "allocation-instruction/v2/allocation-factory" => {
                    return self.allocation_factory(state, body, now_micros, true);
                }
                "allocation/v2/settlement-factory" | "allocations/v2/settlement-factory" => {
                    return self.settlement_factory(state, body, now_micros);
                }
                _ => {}
            }
            if let Some((cid, choice)) = split_choice_context_route(
                route,
                &["transfer-instruction/v1/", "transfer-instruction/v2/"],
            ) {
                return self.instruction_choice_context(state, &cid, choice, body, now_micros);
            }
            if let Some((cid, choice)) = split_choice_context_route(
                route,
                &[
                    "allocation/v1/",
                    "allocations/v1/",
                    "allocation/v2/",
                    "allocations/v2/",
                ],
            ) {
                return self.allocation_choice_context(state, &cid, choice, body, now_micros);
            }
        }
        not_found("Not found")
    }

    fn list_instruments(&self, state: &ContractState, as_of: &str) -> Vec<Json> {
        let apis = supported_apis_map();
        let mut instruments = Vec::new();
        if state.dso().is_some() {
            instruments.push(json!({
                "id": "Amulet",
                "name": "Amulet",
                "symbol": "AMT",
                "totalSupply": state.total_supply(),
                "totalSupplyAsOf": as_of,
                "decimals": 10,
                "paused": false,
                "pauseInfo": null,
                "supportedApis": apis,
                "showAccountInputFields": false,
                "accountInputFieldsToShow": null,
            }));
        }
        if state.token_rules(None).is_some() {
            let supplies = state.token_v2_supplies();
            let mut ids: BTreeSet<String> = supplies.keys().cloned().collect();
            {
                let guard = self
                    .local_preapprovals
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for (_, inst) in guard.keys() {
                    if inst != "*" && inst != "Amulet" {
                        ids.insert(inst.clone());
                    }
                }
            }
            for id in ids {
                if id == "Amulet" {
                    continue;
                }
                let supply = supplies
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| "0.0000000000".to_string());
                instruments.push(json!({
                    "id": id,
                    "name": id,
                    "symbol": id,
                    "totalSupply": supply,
                    "totalSupplyAsOf": as_of,
                    "decimals": 10,
                    "paused": false,
                    "pauseInfo": null,
                    "supportedApis": apis,
                    "showAccountInputFields": false,
                    "accountInputFieldsToShow": null,
                }));
            }
        }
        instruments
    }

    /// Choice context for `accept`, `reject`, or `withdraw` on a transfer instruction (`AmuletTransferInstruction` or `TokenTransferOffer`).
    ///
    /// [CANTON-NOTE: SEMANTICS] Matches `HttpTokenStandardTransferInstructionHandler` & `ChoiceContextBuilder.getTwoStepTransferContext`:
    /// when `LockedAmulet` is active, returns `amulet-rules`, `open-round`, `external-party-config-state`, and `expire-lock: true`
    /// with disclosed `[AmuletRules, OpenMiningRound, ExternalPartyConfigState, LockedAmulet]`. When `LockedAmulet` is absent
    /// (already unlocked/expired), `accept` returns `404` while `reject`/`withdraw` return `expire-lock: false` and `[]`.
    fn instruction_choice_context(
        &self,
        state: &ContractState,
        cid: &str,
        choice: &str,
        body: &str,
        now_micros: i64,
    ) -> Response {
        if !matches!(choice, "accept" | "reject" | "withdraw") {
            return not_found("Not found");
        }
        let request = match parse_optional_json_body(body) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        let with_debug = include_debug_fields(&request);

        if let Some(instruction) = state
            .acs
            .of_template(TMPL_AMULET_XFER_INST)
            .into_iter()
            .find(|c| c.contract_id == cid)
        {
            let locked = instruction.payload["lockedAmulet"].as_str().and_then(|l| {
                state
                    .acs
                    .of_template(TMPL_LOCKED_AMULET)
                    .into_iter()
                    .find(|c| c.contract_id == l)
            });
            return self.amulet_two_step_choice_context(
                state,
                &TwoStepContextSpec {
                    locked,
                    require_locked_amulet: choice == "accept",
                    featured_provider: None,
                    with_debug,
                    now_micros,
                    label: "transfer instruction",
                },
            );
        }

        if let Some(offer) = state
            .all_acs
            .of_template(TMPL_TOKEN_XFER_OFFER)
            .into_iter()
            .find(|c| c.contract_id == cid)
        {
            let admin = offer.payload["transfer"]["instrumentId"]["admin"].as_str();
            return self.token_v2_choice_context(state, admin, &[], with_debug);
        }

        not_found(&format!("no transfer instruction {cid}"))
    }

    /// `POST /registry/transfer-instruction/v{1,2}/transfer-factory`.
    fn transfer_factory(
        &self,
        state: &ContractState,
        body: &str,
        now_micros: i64,
        is_v2: bool,
    ) -> Response {
        let Ok(request) = serde_json::from_str::<Json>(body) else {
            return bad_request("The request content was malformed: not JSON");
        };
        let args = &request["choiceArguments"];
        if !args.is_object() {
            return bad_request("The request content was malformed: missing choiceArguments");
        }
        let transfer = &args["transfer"];
        let Some(sender) = extract_party(&transfer["sender"]) else {
            return bad_request("transfer.sender is required");
        };
        let Some(receiver) = extract_party(&transfer["receiver"]) else {
            return bad_request("transfer.receiver is required");
        };
        let instrument_id = transfer["instrumentId"]["id"].as_str();
        let use_token_v2 = match instrument_id {
            Some("Amulet") => false,
            Some(_) => state.token_rules(None).is_some(),
            None => state.dso().is_none() && state.token_rules(None).is_some(),
        };

        let expected_admin_for_registry = if use_token_v2 {
            let Some(rules) = state.token_rules(None) else {
                return not_found("the ledger has no TestTokenV2 TokenRules yet");
            };
            match rules.payload["admin"].as_str() {
                Some(a) => a.to_string(),
                None => return not_found("TokenRules contract is missing admin"),
            }
        } else {
            match state.dso() {
                Some(dso) => dso,
                None => return not_found("found no DSO party"),
            }
        };

        if let Err(resp) = validate_expected_admin(
            args,
            transfer["instrumentId"]["admin"].as_str(),
            &expected_admin_for_registry,
            is_v2,
        ) {
            return resp;
        }

        let with_debug = include_debug_fields(&request);
        if use_token_v2 {
            return self.token_v2_transfer_factory(
                state,
                &TokenV2TransferQuery {
                    admin: &expected_admin_for_registry,
                    sender,
                    receiver,
                    instrument_id: instrument_id.unwrap_or("*"),
                    with_debug,
                    now_micros,
                },
            );
        }

        self.amulet_transfer_factory(
            state,
            &expected_admin_for_registry,
            sender,
            receiver,
            with_debug,
            now_micros,
        )
    }

    fn amulet_transfer_factory(
        &self,
        state: &ContractState,
        dso: &str,
        sender: &str,
        receiver: &str,
        with_debug: bool,
        now_micros: i64,
    ) -> Response {
        let (Some(rules), Some(round), Some(config), Some(factory)) = (
            state.acs.of_template(TMPL_AMULET_RULES).last().copied(),
            state.open_round(now_micros),
            state.acs.of_template(TMPL_EXT_CONFIG_STATE).last().copied(),
            state.acs.of_template(TMPL_EXT_AMULET_RULES).last().copied(),
        ) else {
            return not_found(
                "the ledger has no AmuletRules, open round, external party config state or ExternalPartyAmuletRules yet",
            );
        };

        let is_self = sender == receiver;
        let opt_preapproval = if is_self {
            None
        } else {
            state.active_transfer_preapproval(receiver, Some(dso), now_micros)
        };
        let opt_featured = opt_preapproval
            .and_then(|pre| pre.payload["provider"].as_str())
            .and_then(|provider| state.featured_app_right(provider, Some(dso)));

        let kind = if is_self {
            "self"
        } else if opt_preapproval.is_some() {
            "direct"
        } else {
            "offer"
        };

        // [CANTON-NOTE: SEMANTICS] Exact Splice 0.10.1 `HttpTokenStandardTransferInstructionHandler`
        // disclosure order: AmuletRules, OpenMiningRound, ExternalPartyConfigState, optional
        // TransferPreapproval, optional FeaturedAppRight, ExternalPartyAmuletRules.
        let mut to_disclose: Vec<&ActiveContract> = vec![rules, round, config];
        let mut values: BTreeMap<String, Json> = BTreeMap::new();
        values.insert(
            "amulet-rules".to_string(),
            av_contract_id(&rules.contract_id),
        );
        values.insert(
            "external-party-config-state".to_string(),
            av_contract_id(&config.contract_id),
        );
        values.insert("open-round".to_string(), av_contract_id(&round.contract_id));

        if let Some(preapproval) = opt_preapproval {
            values.insert(
                "transfer-preapproval".to_string(),
                av_contract_id(&preapproval.contract_id),
            );
            to_disclose.push(preapproval);
        }
        if let Some(featured) = opt_featured {
            values.insert(
                "featured-app-right".to_string(),
                av_contract_id(&featured.contract_id),
            );
            to_disclose.push(featured);
        }
        to_disclose.push(factory);

        let sync = state.active_synchronizer();
        let disclosed = match state.disclose_all(&to_disclose, sync.as_deref(), with_debug) {
            Ok(d) => d,
            Err(resp) => return resp,
        };

        Response::json(
            200,
            &json!({
                "factoryId": factory.contract_id,
                "transferKind": kind,
                "choiceContext": choice_context_json(&values, disclosed),
            }),
        )
    }

    fn token_v2_transfer_factory(
        &self,
        state: &ContractState,
        query: &TokenV2TransferQuery<'_>,
    ) -> Response {
        let Some(rules) = state.token_rules(Some(query.admin)) else {
            return not_found(&format!(
                "no TestTokenV2 TokenRules found for admin {}",
                query.admin
            ));
        };
        let is_self = query.sender == query.receiver;
        let opt_policy = if is_self {
            None
        } else {
            self.lookup_local_preapproval(
                query.receiver,
                Some(query.instrument_id),
                query.now_micros,
            )
            .filter(|p| p.admin == query.admin)
        };
        let kind = if is_self {
            "self"
        } else if opt_policy.is_some() {
            "direct"
        } else {
            "offer"
        };

        let configs = state.token_v2_account_configs(query.admin);
        let mut to_disclose: Vec<&ActiveContract> = Vec::with_capacity(1 + configs.len());
        to_disclose.push(rules);
        to_disclose.extend(configs.iter().copied());

        let mut values: BTreeMap<String, Json> = BTreeMap::new();
        values.insert(
            "testTokenV2/accountConfigs".to_string(),
            av_list(
                configs
                    .iter()
                    .map(|c| av_contract_id(&c.contract_id))
                    .collect(),
            ),
        );
        values.insert(
            "testTokenV2/tokenRules".to_string(),
            av_contract_id(&rules.contract_id),
        );
        if let Some(policy) = opt_policy {
            values.insert(
                "transfer-preapproval".to_string(),
                av_text(&policy.policy_id),
            );
        }

        let disclosed = match state.disclose_all(&to_disclose, None, query.with_debug) {
            Ok(d) => d,
            Err(resp) => return resp,
        };

        Response::json(
            200,
            &json!({
                "factoryId": rules.contract_id,
                "transferKind": kind,
                "choiceContext": choice_context_json(&values, disclosed),
            }),
        )
    }

    /// `POST /registry/allocation-instruction/v{1,2}/allocation-factory` (`DG3-04`, `NC-DG3-03`).
    fn allocation_factory(
        &self,
        state: &ContractState,
        body: &str,
        now_micros: i64,
        is_v2: bool,
    ) -> Response {
        let Ok(request) = serde_json::from_str::<Json>(body) else {
            return bad_request("The request content was malformed: not JSON");
        };
        let args = &request["choiceArguments"];
        if !args.is_object() {
            return bad_request("The request content was malformed: missing choiceArguments");
        }
        let alloc = &args["allocation"];
        let v1_inst = alloc["transferLeg"]["instrumentId"]["id"].as_str();
        let v2_inst = alloc["transferLegSides"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|leg| leg["instrumentId"].as_str());
        let instrument_id = v1_inst.or(v2_inst);
        let alloc_admin = alloc["transferLeg"]["instrumentId"]["admin"]
            .as_str()
            .or_else(|| alloc["admin"].as_str());

        let use_token_v2 = match instrument_id {
            Some("Amulet") => false,
            Some(_) => state.token_rules(None).is_some(),
            None => state.dso().is_none() && state.token_rules(None).is_some(),
        };

        let expected_admin = if use_token_v2 {
            let Some(rules) = state.token_rules(None) else {
                return not_found("the ledger has no TestTokenV2 TokenRules yet");
            };
            match rules.payload["admin"].as_str() {
                Some(a) => a.to_string(),
                None => return not_found("TokenRules contract is missing admin"),
            }
        } else {
            match state.dso() {
                Some(dso) => dso,
                None => return not_found("found no DSO party"),
            }
        };

        if let Err(resp) = validate_expected_admin(args, alloc_admin, &expected_admin, is_v2) {
            return resp;
        }

        let with_debug = include_debug_fields(&request);
        if use_token_v2 {
            let Some(rules) = state.token_rules(Some(&expected_admin)) else {
                return not_found(&format!(
                    "no TestTokenV2 TokenRules found for admin {expected_admin}"
                ));
            };
            let configs = state.token_v2_account_configs(&expected_admin);
            let mut to_disclose: Vec<&ActiveContract> = Vec::with_capacity(1 + configs.len());
            to_disclose.push(rules);
            to_disclose.extend(configs.iter().copied());
            let mut values: BTreeMap<String, Json> = BTreeMap::new();
            values.insert(
                "testTokenV2/accountConfigs".to_string(),
                av_list(
                    configs
                        .iter()
                        .map(|c| av_contract_id(&c.contract_id))
                        .collect(),
                ),
            );
            values.insert(
                "testTokenV2/tokenRules".to_string(),
                av_contract_id(&rules.contract_id),
            );
            let disclosed = match state.disclose_all(&to_disclose, None, with_debug) {
                Ok(d) => d,
                Err(resp) => return resp,
            };
            return Response::json(
                200,
                &json!({
                    "factoryId": rules.contract_id,
                    "choiceContext": choice_context_json(&values, disclosed),
                }),
            );
        }

        let (Some(rules), Some(round), Some(config), Some(factory)) = (
            state.acs.of_template(TMPL_AMULET_RULES).last().copied(),
            state.open_round(now_micros),
            state.acs.of_template(TMPL_EXT_CONFIG_STATE).last().copied(),
            state.acs.of_template(TMPL_EXT_AMULET_RULES).last().copied(),
        ) else {
            return not_found(
                "the ledger has no AmuletRules, open round, external party config state or ExternalPartyAmuletRules yet",
            );
        };

        let mut values: BTreeMap<String, Json> = BTreeMap::new();
        let to_disclose: Vec<&ActiveContract> = if is_v2 {
            values.insert(
                "external-party-config-state".to_string(),
                av_contract_id(&config.contract_id),
            );
            vec![config, factory]
        } else {
            values.insert(
                "amulet-rules".to_string(),
                av_contract_id(&rules.contract_id),
            );
            values.insert(
                "external-party-config-state".to_string(),
                av_contract_id(&config.contract_id),
            );
            values.insert("open-round".to_string(), av_contract_id(&round.contract_id));
            vec![rules, round, config, factory]
        };

        let sync = state.active_synchronizer();
        let disclosed = match state.disclose_all(&to_disclose, sync.as_deref(), with_debug) {
            Ok(d) => d,
            Err(resp) => return resp,
        };

        Response::json(
            200,
            &json!({
                "factoryId": factory.contract_id,
                "choiceContext": choice_context_json(&values, disclosed),
            }),
        )
    }

    /// `POST /registry/allocation/v2/settlement-factory`.
    fn settlement_factory(&self, state: &ContractState, body: &str, _now_micros: i64) -> Response {
        let Ok(request) = serde_json::from_str::<Json>(body) else {
            return bad_request("The request content was malformed: not JSON");
        };
        let args = &request["choiceArguments"];
        if !args.is_object() {
            return bad_request("The request content was malformed: missing choiceArguments");
        }
        let with_debug = include_debug_fields(&request);
        let expected_admin_arg = args["expectedAdmin"].as_str();

        if let Some(dso) = state.dso() {
            if expected_admin_arg.is_none() || expected_admin_arg == Some(dso.as_str()) {
                let (Some(config), Some(factory)) = (
                    state.acs.of_template(TMPL_EXT_CONFIG_STATE).last().copied(),
                    state.acs.of_template(TMPL_EXT_AMULET_RULES).last().copied(),
                ) else {
                    return not_found(
                        "the ledger has no ExternalPartyConfigState or ExternalPartyAmuletRules yet",
                    );
                };
                let mut to_disclose: Vec<&ActiveContract> = vec![config, factory];
                if let Some(allocs) = args["allocations"].as_array() {
                    let mut seen_locked = BTreeSet::new();
                    for item in allocs {
                        let Some(alloc_cid) = item["allocationCid"].as_str() else {
                            continue;
                        };
                        let locked_cid = state
                            .all_acs
                            .of_template(TMPL_AMULET_ALLOC_V2)
                            .into_iter()
                            .find(|c| c.contract_id == alloc_cid)
                            .and_then(|c| c.payload["lockedAmulet"].as_str())
                            .or_else(|| {
                                state
                                    .acs
                                    .of_template(TMPL_AMULET_ALLOC_V1)
                                    .into_iter()
                                    .find(|c| c.contract_id == alloc_cid)
                                    .and_then(|c| c.payload["lockedAmulet"].as_str())
                            });
                        if let Some(lcid) = locked_cid {
                            if seen_locked.insert(lcid.to_string()) {
                                if let Some(locked) = state
                                    .acs
                                    .of_template(TMPL_LOCKED_AMULET)
                                    .into_iter()
                                    .find(|c| c.contract_id == lcid)
                                {
                                    to_disclose.push(locked);
                                }
                            }
                        }
                    }
                }
                let mut values: BTreeMap<String, Json> = BTreeMap::new();
                values.insert(
                    "external-party-config-state".to_string(),
                    av_contract_id(&config.contract_id),
                );
                let sync = state.active_synchronizer();
                let disclosed = match state.disclose_all(&to_disclose, sync.as_deref(), with_debug)
                {
                    Ok(d) => d,
                    Err(resp) => return resp,
                };
                return Response::json(
                    200,
                    &json!({
                        "factoryId": factory.contract_id,
                        "choiceContext": choice_context_json(&values, disclosed),
                    }),
                );
            }
        }

        if let Some(rules) = state.token_rules(expected_admin_arg) {
            let Some(admin) = rules.payload["admin"].as_str() else {
                return not_found("TokenRules contract is missing admin");
            };
            let configs = state.token_v2_account_configs(admin);
            let mut to_disclose: Vec<&ActiveContract> = Vec::with_capacity(1 + configs.len());
            to_disclose.push(rules);
            to_disclose.extend(configs.iter().copied());
            let mut values: BTreeMap<String, Json> = BTreeMap::new();
            values.insert(
                "testTokenV2/accountConfigs".to_string(),
                av_list(
                    configs
                        .iter()
                        .map(|c| av_contract_id(&c.contract_id))
                        .collect(),
                ),
            );
            values.insert(
                "testTokenV2/tokenRules".to_string(),
                av_contract_id(&rules.contract_id),
            );
            let disclosed = match state.disclose_all(&to_disclose, None, with_debug) {
                Ok(d) => d,
                Err(resp) => return resp,
            };
            return Response::json(
                200,
                &json!({
                    "factoryId": rules.contract_id,
                    "choiceContext": choice_context_json(&values, disclosed),
                }),
            );
        }

        bad_request("expectedAdmin is not the admin of this registry")
    }

    /// `POST /registry/allocation{,s}/v{1,2}/{cid}/choice-contexts/{withdraw|cancel|execute|execute-transfer}` (`DG3-04`).
    fn allocation_choice_context(
        &self,
        state: &ContractState,
        cid: &str,
        choice: &str,
        body: &str,
        now_micros: i64,
    ) -> Response {
        if !matches!(
            choice,
            "withdraw" | "cancel" | "execute" | "execute-transfer"
        ) {
            return not_found("Not found");
        }
        let request = match parse_optional_json_body(body) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        let with_debug = include_debug_fields(&request);
        let is_execute = matches!(choice, "execute" | "execute-transfer");

        if let Some(alloc) = state
            .acs
            .of_template(TMPL_AMULET_ALLOC_V1)
            .into_iter()
            .find(|c| c.contract_id == cid)
        {
            let locked = alloc.payload["lockedAmulet"].as_str().and_then(|l| {
                state
                    .acs
                    .of_template(TMPL_LOCKED_AMULET)
                    .into_iter()
                    .find(|c| c.contract_id == l)
            });
            let featured_provider = if is_execute {
                alloc.payload["allocation"]["settlement"]["executor"].as_str()
            } else {
                None
            };
            return self.amulet_two_step_choice_context(
                state,
                &TwoStepContextSpec {
                    locked,
                    require_locked_amulet: is_execute,
                    featured_provider,
                    with_debug,
                    now_micros,
                    label: "allocation",
                },
            );
        }

        if let Some(alloc) = state
            .all_acs
            .of_template(TMPL_AMULET_ALLOC_V2)
            .into_iter()
            .find(|c| c.contract_id == cid)
        {
            let locked = alloc.payload["lockedAmulet"].as_str().and_then(|l| {
                state
                    .acs
                    .of_template(TMPL_LOCKED_AMULET)
                    .into_iter()
                    .find(|c| c.contract_id == l)
            });
            return self.amulet_two_step_choice_context(
                state,
                &TwoStepContextSpec {
                    locked,
                    require_locked_amulet: is_execute,
                    featured_provider: None,
                    with_debug,
                    now_micros,
                    label: "allocation",
                },
            );
        }

        if let Some(alloc) = state
            .all_acs
            .of_template(TMPL_TOKEN_ALLOC_V1)
            .into_iter()
            .find(|c| c.contract_id == cid)
        {
            let v2_inner = &alloc.payload["allocationV2"];
            let admin = v2_inner["allocation"]["admin"].as_str();
            let locked = collect_locked_tokens(state, &v2_inner["lockedTokens"]);
            return self.token_v2_choice_context(state, admin, &locked, with_debug);
        }

        if let Some(alloc) = state
            .all_acs
            .of_template(TMPL_TOKEN_ALLOC_V2)
            .into_iter()
            .find(|c| c.contract_id == cid)
        {
            let admin = alloc.payload["allocation"]["admin"].as_str();
            let locked = collect_locked_tokens(state, &alloc.payload["lockedTokens"]);
            return self.token_v2_choice_context(state, admin, &locked, with_debug);
        }

        not_found(&format!("no allocation {cid}"))
    }

    /// Shared `ChoiceContextBuilder.getTwoStepTransferContext` logic for Amulet transfer instructions & allocations.
    fn amulet_two_step_choice_context(
        &self,
        state: &ContractState,
        spec: &TwoStepContextSpec<'_>,
    ) -> Response {
        let (Some(rules), Some(round), Some(config)) = (
            state.acs.of_template(TMPL_AMULET_RULES).last().copied(),
            state.open_round(spec.now_micros),
            state.acs.of_template(TMPL_EXT_CONFIG_STATE).last().copied(),
        ) else {
            return not_found(
                "the ledger has no AmuletRules, open round or external party config state yet",
            );
        };

        let Some(locked_contract) = spec.locked else {
            if spec.require_locked_amulet {
                return not_found(&format!("the {}'s locked amulet is not active", spec.label));
            }
            let mut values = BTreeMap::new();
            values.insert("expire-lock".to_string(), av_bool(false));
            return Response::json(200, &choice_context_json(&values, Vec::new()));
        };

        let dso = state.dso();
        let opt_featured = spec
            .featured_provider
            .and_then(|provider| state.featured_app_right(provider, dso.as_deref()));

        let mut to_disclose: Vec<&ActiveContract> = vec![rules, round, config, locked_contract];
        let mut values: BTreeMap<String, Json> = BTreeMap::new();
        values.insert(
            "amulet-rules".to_string(),
            av_contract_id(&rules.contract_id),
        );
        values.insert("expire-lock".to_string(), av_bool(true));
        values.insert(
            "external-party-config-state".to_string(),
            av_contract_id(&config.contract_id),
        );
        values.insert("open-round".to_string(), av_contract_id(&round.contract_id));
        if let Some(featured) = opt_featured {
            values.insert(
                "featured-app-right".to_string(),
                av_contract_id(&featured.contract_id),
            );
            to_disclose.push(featured);
        }

        let sync = state.active_synchronizer();
        let disclosed = match state.disclose_all(&to_disclose, sync.as_deref(), spec.with_debug) {
            Ok(d) => d,
            Err(resp) => return resp,
        };
        Response::json(200, &choice_context_json(&values, disclosed))
    }

    fn token_v2_choice_context(
        &self,
        state: &ContractState,
        admin: Option<&str>,
        extra_disclose: &[&ActiveContract],
        with_debug: bool,
    ) -> Response {
        let Some(rules) = state.token_rules(admin) else {
            return not_found("the ledger has no TestTokenV2 TokenRules yet");
        };
        let rules_admin = rules.payload["admin"].as_str().unwrap_or_default();
        let configs = state.token_v2_account_configs(rules_admin);
        let mut to_disclose: Vec<&ActiveContract> =
            Vec::with_capacity(1 + configs.len() + extra_disclose.len());
        to_disclose.push(rules);
        to_disclose.extend(configs.iter().copied());
        to_disclose.extend(extra_disclose.iter().copied());

        let mut values: BTreeMap<String, Json> = BTreeMap::new();
        values.insert(
            "testTokenV2/accountConfigs".to_string(),
            av_list(
                configs
                    .iter()
                    .map(|c| av_contract_id(&c.contract_id))
                    .collect(),
            ),
        );
        values.insert(
            "testTokenV2/tokenRules".to_string(),
            av_contract_id(&rules.contract_id),
        );
        let disclosed = match state.disclose_all(&to_disclose, None, with_debug) {
            Ok(d) => d,
            Err(resp) => return resp,
        };
        Response::json(200, &choice_context_json(&values, disclosed))
    }
}

/// Validate `expectedAdmin` (and optional embedded instrument/allocation `admin`) against `registry_admin`.
///
/// [CANTON-NOTE: INVARIANT] `NC-DG3-03`: wrong or missing `expectedAdmin` on V1 factory endpoints
/// MUST be rejected with `400 Bad Request`.
fn validate_expected_admin(
    args: &Json,
    embedded_admin: Option<&str>,
    registry_admin: &str,
    is_v2: bool,
) -> Result<(), Response> {
    let expected = args["expectedAdmin"].as_str();
    match expected {
        Some(actual) if actual == registry_admin => {}
        Some(_) => {
            return Err(bad_request(
                "expectedAdmin is not the admin of this registry",
            ));
        }
        None if !is_v2 => {
            return Err(bad_request(
                "expectedAdmin is not the admin of this registry",
            ));
        }
        None => {
            if embedded_admin != Some(registry_admin) {
                return Err(bad_request(
                    "expectedAdmin is not the admin of this registry",
                ));
            }
        }
    }
    if let Some(admin) = embedded_admin {
        if admin != registry_admin {
            return Err(bad_request(
                "instrument admin does not match the admin of this registry",
            ));
        }
    }
    Ok(())
}

/// Collect active `TestTokenV2` `Token` contracts referenced by `lockedTokens` (`TextMap [ContractId]`).
fn collect_locked_tokens<'a>(
    state: &'a ContractState,
    locked_tokens_json: &Json,
) -> Vec<&'a ActiveContract> {
    let mut cids = BTreeSet::new();
    if let Some(map) = locked_tokens_json.as_object() {
        for arr in map.values() {
            if let Some(items) = arr.as_array() {
                for item in items {
                    if let Some(cid) = item.as_str() {
                        cids.insert(cid.to_string());
                    }
                }
            }
        }
    } else if let Some(pairs) = locked_tokens_json.as_array() {
        for pair in pairs {
            if let Some(items) = pair.get(1).and_then(Json::as_array) {
                for item in items {
                    if let Some(cid) = item.as_str() {
                        cids.insert(cid.to_string());
                    }
                }
            }
        }
    }
    if cids.is_empty() {
        return Vec::new();
    }
    let mut found: Vec<&ActiveContract> = state
        .all_acs
        .of_template(TMPL_TOKEN_HOLDING)
        .into_iter()
        .filter(|c| cids.contains(&c.contract_id))
        .collect();
    found.sort_by(|a, b| a.contract_id.cmp(&b.contract_id));
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_extract_party_supports_v1_string_and_v2_account() {
        assert_eq!(
            extract_party(&json!("alice::1220abcd")),
            Some("alice::1220abcd")
        );
        assert_eq!(
            extract_party(&json!({ "owner": "bob::1220ef01", "provider": null, "id": "" })),
            Some("bob::1220ef01")
        );
        assert_eq!(extract_party(&json!("")), None);
        assert_eq!(extract_party(&json!({ "owner": "" })), None);
        assert_eq!(extract_party(&json!(null)), None);
    }

    #[test]
    fn registry_validate_expected_admin_rejects_mismatch_and_missing() {
        let dso = "DSO::1220aaaa";
        let wrong = "Wrong::1220bbbb";
        assert!(
            validate_expected_admin(&json!({ "expectedAdmin": dso }), Some(dso), dso, false)
                .is_ok()
        );
        assert_eq!(
            validate_expected_admin(&json!({ "expectedAdmin": wrong }), Some(dso), dso, false)
                .expect_err("wrong expectedAdmin must fail")
                .status,
            400
        );
        assert_eq!(
            validate_expected_admin(&json!({}), Some(dso), dso, false)
                .expect_err("missing expectedAdmin on v1 must fail")
                .status,
            400
        );
        assert_eq!(
            validate_expected_admin(&json!({ "expectedAdmin": dso }), Some(wrong), dso, false)
                .expect_err("mismatched instrument admin must fail")
                .status,
            400
        );
        // V2 allows omitting expectedAdmin when embedded admin matches, but still rejects mismatch.
        assert!(validate_expected_admin(&json!({}), Some(dso), dso, true).is_ok());
        assert_eq!(
            validate_expected_admin(&json!({}), Some(wrong), dso, true)
                .expect_err("wrong embedded admin on v2 must fail")
                .status,
            400
        );
    }

    #[test]
    fn registry_format_decimal_10_exact_fixed_point() {
        assert_eq!(format_decimal_10(0), "0.0000000000");
        assert_eq!(format_decimal_10(10 * SCALE_10 + 5), "10.0000000005");
        assert_eq!(
            format_decimal_10(12_664_199 * SCALE_10 + 414_640_000),
            "12664199.0414640000"
        );
    }

    #[test]
    fn registry_local_preapproval_strict_expiry_boundary() {
        let history = UpdateHistory::new(vec![]);
        let exp = 2_000_000_000_i64;
        history.set_local_preapproval(LocalTransferPreapproval {
            receiver: "bob::1220bb".into(),
            provider: "provider::1220pp".into(),
            admin: "RegAdmin::1220aa".into(),
            instrument_id: "USDX".into(),
            policy_id: "local-preapproval-usdx-bob".into(),
            created_at_micros: 1_000_000_000,
            expires_at_micros: exp,
        });
        // 1 microsecond before expiry -> active
        assert!(history
            .lookup_local_preapproval("bob::1220bb", Some("USDX"), exp - 1)
            .is_some());
        // Exact boundary expires_at == now -> expired (NC-DG3-01)
        assert!(history
            .lookup_local_preapproval("bob::1220bb", Some("USDX"), exp)
            .is_none());
        // Past expiry -> expired
        assert!(history
            .lookup_local_preapproval("bob::1220bb", Some("USDX"), exp + 1)
            .is_none());
        // Cancel removes policy
        assert!(history.cancel_local_preapproval("bob::1220bb", Some("USDX")));
        assert!(history
            .lookup_local_preapproval("bob::1220bb", Some("USDX"), exp - 1)
            .is_none());
        assert!(!history.cancel_local_preapproval("bob::1220bb", Some("USDX")));
    }

    #[test]
    fn registry_split_choice_context_route_handles_singular_plural_and_percent_encoding() {
        assert_eq!(
            split_choice_context_route(
                "allocation/v1/00ab%3A1/choice-contexts/execute",
                &["allocation/v1/", "allocations/v1/"],
            ),
            Some(("00ab:1".to_string(), "execute"))
        );
        assert_eq!(
            split_choice_context_route(
                "allocations/v1/00cd/choice-contexts/execute-transfer",
                &["allocation/v1/", "allocations/v1/"],
            ),
            Some(("00cd".to_string(), "execute-transfer"))
        );
        assert_eq!(
            split_choice_context_route(
                "allocation/v1//choice-contexts/cancel",
                &["allocation/v1/"],
            ),
            None
        );
    }
}
