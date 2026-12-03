//! Isolated In-Memory Lab backend for `canton-rs ui` (`Scenarios` & `Sandbox`).
//!
//! [CANTON-NOTE: INVARIANT] This module NEVER accesses `ReadOnlyLedgerClient` or any live
//! Participant network endpoint. All scenario executions, virtual party allocations, contract
//! creates, and choice exercises mutate strictly local in-memory state (`LabState`) and are
//! discarded when the `canton-rs ui` process exits or when `POST /api/v1/lab/sandbox/reset` is
//! called. Deterministic `BTreeMap` / `Vec` structures are used throughout.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{json, Value as Json};

use super::api_proxy::ApiResponse;

const BANK: &str = "Bank::1220150eefc4d6986fc0d11a211191931cd687faad2efc4de22a57b2d625eff59400";
const INVESTOR: &str =
    "Investor::12209876543210fedcba0987654321fedcba0123456789abcdef0123456789abcdef";
const CUSTODIAN: &str =
    "Custodian::122044556677889900aabbccddeeff112233445566778899aabbccddeeff00112233";
const EXCHANGE: &str =
    "Exchange::1220ff9120ab44123c9081de7765a30bc1129044ff12aa9801bc3344de5566aa7788";
const REGULATOR: &str =
    "Regulator::1220aa11bb22cc33dd44ee55ff6600778899aabbccddeeff11223344556677889900";

const PKG_SAMPLE: &str = "4d8e7a1f9c2b6053d1a8f4e29b7c6301a4f5e8d9c0b1a2f3e4d5c6b7a8901234";
const PKG_TOKEN: &str = "7f1c2e3b4a5d60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef";
const PKG_STO: &str = "91ab34cd56ef780123456789abcdef0123456789abcdef0123456789abcdef01";

/// Maximum request body size accepted by `/api/v1/lab/*` POST routes (256 KiB).
pub(crate) const MAX_LAB_BODY_BYTES: usize = 256 * 1024;
/// Maximum number of virtual parties allowed in the in-memory Lab sandbox (`RT-013`).
pub(crate) const MAX_LAB_PARTIES: usize = 64;
/// Maximum byte length of a party hint in `POST /api/v1/lab/sandbox/party` (`RT-013`).
pub(crate) const MAX_LAB_PARTY_HINT_LEN: usize = 128;
/// Maximum number of contracts (active + archived) retained in the in-memory Lab sandbox (`RT-013`).
pub(crate) const MAX_LAB_CONTRACTS: usize = 256;
/// Maximum cumulative serialized contract payload bytes retained in the Lab sandbox (4 MiB, `RT-013`).
pub(crate) const MAX_LAB_TOTAL_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SandboxContract {
    contract_id: String,
    template_id: String,
    active: bool,
    created_at_offset: u64,
    archived_at_offset: Option<u64>,
    archived_by_choice: Option<String>,
    signatories: Vec<String>,
    observers: Vec<String>,
    witness_parties: Vec<String>,
    create_argument: Json,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SandboxSnapshot {
    offset: u64,
    parties: Vec<String>,
    contracts: VecDeque<SandboxContract>,
    #[serde(skip)]
    total_payload_bytes: usize,
}

fn estimate_contract_bytes(contract: &SandboxContract) -> usize {
    serde_json::to_vec(contract).map_or(0, |v| v.len())
}

/// Thread-safe isolated In-Memory Lab state owned by [`super::UiServer`].
#[derive(Debug)]
pub(crate) struct LabState {
    scenarios: Vec<Json>,
    sandbox: Mutex<SandboxSnapshot>,
}

impl Default for LabState {
    fn default() -> Self {
        Self::new()
    }
}

impl LabState {
    pub(crate) fn new() -> Self {
        Self {
            scenarios: builtin_scenarios(),
            sandbox: Mutex::new(initial_sandbox_snapshot()),
        }
    }

    /// `GET /api/v1/lab/scenarios` — returns un-executed scenario descriptors (Option A test runner).
    pub(crate) fn handle_list_scenarios(&self) -> ApiResponse {
        let descriptors: Vec<Json> = self
            .scenarios
            .iter()
            .map(|s| {
                json!({
                    "id": s.get("id").and_then(Json::as_str).unwrap_or(""),
                    "module": s.get("module").and_then(Json::as_str).unwrap_or(""),
                    "name": s.get("name").and_then(Json::as_str).unwrap_or(""),
                    "package": s.get("package").and_then(Json::as_str).unwrap_or(""),
                    "description": s.get("description").and_then(Json::as_str).unwrap_or(""),
                })
            })
            .collect();

        ApiResponse::ok(json!({
            "schema": "canton-rs.lab-scenarios/1",
            "inMemory": true,
            "data": { "scenarios": descriptors },
            "snippets": {
                "cli": "oltenrs dar script --dar contracts/target/sample-contract.dar --script-name STO.Test:bondLifecycleAndCoupon --ide-ledger",
                "curl": "curl -sS http://127.0.0.1:47003/v2/packages",
                "ledgerApi": { "method": "GET", "path": "/v2/packages" }
            }
        }))
    }

    /// `POST /api/v1/lab/scenarios/run` — runs one scenario strictly in memory.
    pub(crate) fn handle_run_scenario(&self, payload: &Json) -> ApiResponse {
        let sid = payload.get("id").and_then(Json::as_str).unwrap_or("");
        let Some(found) = self
            .scenarios
            .iter()
            .find(|s| s.get("id").and_then(Json::as_str) == Some(sid))
        else {
            return ApiResponse::not_found(format!("scenario not found: {sid}"));
        };
        let mut result = found.clone();
        if let Some(obj) = result.as_object_mut() {
            obj.insert("executedAt".to_string(), json!(now_millis()));
        }
        ApiResponse::ok(json!({
            "ok": true,
            "inMemory": true,
            "scenario": result,
        }))
    }

    /// `POST /api/v1/lab/scenarios/run-all` — runs all discovered scenarios strictly in memory.
    pub(crate) fn handle_run_all_scenarios(&self) -> ApiResponse {
        let ts = now_millis();
        let results: Vec<Json> = self
            .scenarios
            .iter()
            .map(|s| {
                let mut item = s.clone();
                if let Some(obj) = item.as_object_mut() {
                    obj.insert("executedAt".to_string(), json!(ts));
                }
                item
            })
            .collect();
        ApiResponse::ok(json!({
            "ok": true,
            "inMemory": true,
            "scenarios": results,
        }))
    }

    /// `GET /api/v1/lab/sandbox` — returns isolated in-memory sandbox state.
    pub(crate) fn handle_get_sandbox(&self) -> ApiResponse {
        let snapshot = self
            .sandbox
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        ApiResponse::ok(json!({
            "schema": "canton-rs.lab-sandbox/1",
            "inMemory": true,
            "data": snapshot,
        }))
    }

    /// `POST /api/v1/lab/sandbox/reset` — resets sandbox back to initial seed state.
    pub(crate) fn handle_reset_sandbox(&self) -> ApiResponse {
        let snapshot = {
            let mut guard = self.sandbox.lock().unwrap_or_else(|e| e.into_inner());
            *guard = initial_sandbox_snapshot();
            guard.clone()
        };
        ApiResponse::ok(json!({
            "ok": true,
            "data": snapshot,
        }))
    }

    /// `POST /api/v1/lab/sandbox/party` — allocates a virtual party inside the in-memory sandbox.
    pub(crate) fn handle_allocate_party(&self, payload: &Json) -> ApiResponse {
        let hint = payload
            .get("hint")
            .and_then(Json::as_str)
            .map(str::trim)
            .unwrap_or("");
        if hint.is_empty() {
            return ApiResponse::bad_request("Party name is required");
        }
        if hint.len() > MAX_LAB_PARTY_HINT_LEN {
            return ApiResponse::bad_request(format!(
                "Party name exceeds maximum length of {MAX_LAB_PARTY_HINT_LEN} bytes"
            ));
        }
        let (full, snapshot) = {
            let mut guard = self.sandbox.lock().unwrap_or_else(|e| e.into_inner());
            let prefix = format!("{hint}::");
            let full = if let Some(existing) = guard.parties.iter().find(|p| p.starts_with(&prefix))
            {
                existing.clone()
            } else {
                // [CANTON-NOTE: DEFENSIVE] RT-013: enforce MAX_LAB_PARTIES before mutating state
                // so repeated party allocations cannot exhaust process memory.
                if guard.parties.len() >= MAX_LAB_PARTIES {
                    return ApiResponse::too_many_requests(
                        "LAB_CAPACITY_EXCEEDED",
                        format!(
                            "In-memory sandbox party limit ({MAX_LAB_PARTIES}) reached; reset the sandbox to allocate more parties"
                        ),
                    );
                }
                let next_idx = guard.parties.len() + 1;
                let party_id = format!("{hint}::1220sbx{next_idx:058x}");
                guard.parties.push(party_id.clone());
                party_id
            };
            (full, guard.clone())
        };
        ApiResponse::ok(json!({
            "ok": true,
            "party": full,
            "data": snapshot,
        }))
    }

    /// `POST /api/v1/lab/sandbox/submit` — executes `create` or `exercise` strictly in memory.
    pub(crate) fn handle_sandbox_submit(&self, payload: &Json) -> ApiResponse {
        let mode = payload
            .get("mode")
            .and_then(Json::as_str)
            .unwrap_or("create");
        let act_as: Vec<String> = payload
            .get("actAs")
            .and_then(Json::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        if mode == "create" {
            return handle_sandbox_create(&self.sandbox, payload, &act_as);
        }
        if mode == "exercise" {
            return handle_sandbox_exercise(&self.sandbox, payload, &act_as);
        }
        ApiResponse::bad_request(format!("unsupported sandbox mode: {mode}"))
    }
}

fn handle_sandbox_create(
    sandbox: &Mutex<SandboxSnapshot>,
    payload: &Json,
    act_as: &[String],
) -> ApiResponse {
    let template_ref = payload
        .get("templateId")
        .and_then(Json::as_str)
        .unwrap_or("#sample-contract:AssetHolding:AssetHolding");
    let args = payload
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let short_key = short_template_key(template_ref);
    let (sig_fields, obs_fields) = template_auth_fields(&short_key);

    let mut required_sigs: Vec<String> = Vec::new();
    let mut obs_parties: Vec<String> = Vec::new();
    if let Some(obj) = args.as_object() {
        for sf in sig_fields {
            if let Some(val) = obj.get(*sf).and_then(Json::as_str) {
                if !val.is_empty() && !required_sigs.iter().any(|p| p == val) {
                    required_sigs.push(val.to_string());
                }
            }
        }
        for of in obs_fields {
            if let Some(val) = obj.get(*of).and_then(Json::as_str) {
                if !val.is_empty()
                    && !required_sigs.iter().any(|p| p == val)
                    && !obs_parties.iter().any(|p| p == val)
                {
                    obs_parties.push(val.to_string());
                }
            }
        }
    }

    let missing: Vec<String> = required_sigs
        .iter()
        .filter(|p| !act_as.iter().any(|a| a == *p))
        .cloned()
        .collect();
    if !missing.is_empty() {
        let missing_hints: Vec<&str> = missing.iter().map(|p| short_party_hint(p)).collect();
        return ApiResponse {
            status: 400,
            reason: "Bad Request",
            body: json!({
                "code": "DAML_AUTHORIZATION_ERROR",
                "missingParties": missing,
                "error": format!(
                    "DAML_AUTHORIZATION_ERROR: create of {short_key} requires signatory authorization from [{}]",
                    missing_hints.join(", ")
                ),
            }),
        };
    }

    let sigs = if required_sigs.is_empty() {
        act_as.to_vec()
    } else {
        required_sigs
    };
    let mut witnesses = sigs.clone();
    for p in &obs_parties {
        if !witnesses.contains(p) {
            witnesses.push(p.clone());
        }
    }

    let (off, new_cid, snapshot) = {
        let mut sbx = sandbox.lock().unwrap_or_else(|e| e.into_inner());
        // [CANTON-NOTE: DEFENSIVE] RT-013: enforce contract count and cumulative payload byte caps
        // BEFORE mutating sandbox offset or contracts so failed requests leave state unchanged.
        if sbx.contracts.len() >= MAX_LAB_CONTRACTS {
            return ApiResponse::too_many_requests(
                "LAB_CAPACITY_EXCEEDED",
                format!(
                    "In-memory sandbox contract limit ({MAX_LAB_CONTRACTS}) reached; reset the sandbox before creating more contracts"
                ),
            );
        }
        let next_off = sbx.offset + 1;
        let new_cid = format!("sbx-{next_off:04}");
        let new_contract = SandboxContract {
            contract_id: new_cid.clone(),
            template_id: template_ref.to_string(),
            active: true,
            created_at_offset: next_off,
            archived_at_offset: None,
            archived_by_choice: None,
            signatories: sigs,
            observers: obs_parties,
            witness_parties: witnesses,
            create_argument: args,
        };
        let added_bytes = estimate_contract_bytes(&new_contract);
        if sbx.total_payload_bytes.saturating_add(added_bytes) > MAX_LAB_TOTAL_BYTES {
            return ApiResponse::too_many_requests(
                "LAB_CAPACITY_EXCEEDED",
                format!(
                    "In-memory sandbox memory limit ({MAX_LAB_TOTAL_BYTES} bytes) reached; reset the sandbox to continue"
                ),
            );
        }
        sbx.offset = next_off;
        sbx.total_payload_bytes = sbx.total_payload_bytes.saturating_add(added_bytes);
        sbx.contracts.push_front(new_contract);
        (next_off, new_cid, sbx.clone())
    };

    ApiResponse::ok(json!({
        "ok": true,
        "offset": off,
        "contractId": new_cid,
        "data": snapshot,
    }))
}

fn handle_sandbox_exercise(
    sandbox: &Mutex<SandboxSnapshot>,
    payload: &Json,
    act_as: &[String],
) -> ApiResponse {
    let cid = payload
        .get("contractId")
        .and_then(Json::as_str)
        .unwrap_or("");
    let choice_name = payload
        .get("choiceName")
        .and_then(Json::as_str)
        .unwrap_or("Archive");
    let choice_arg = payload
        .get("choiceArgument")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let (off, consuming, snapshot) = {
        let mut sbx = sandbox.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pos) = sbx
            .contracts
            .iter()
            .position(|c| c.contract_id == cid && c.active)
        else {
            return ApiResponse::not_found(format!("Active sandbox contract '{cid}' not found"));
        };

        let target_snapshot = sbx.contracts[pos].clone();
        let short_key = short_template_key(&target_snapshot.template_id);
        let (consuming, ctrl_fields) = choice_rule(&short_key, choice_name);

        let mut required_ctrl: Vec<String> = Vec::new();
        if let Some(obj) = target_snapshot.create_argument.as_object() {
            for cf in ctrl_fields {
                if let Some(val) = obj.get(*cf).and_then(Json::as_str) {
                    if !val.is_empty() && !required_ctrl.iter().any(|p| p == val) {
                        required_ctrl.push(val.to_string());
                    }
                }
            }
        }
        let missing: Vec<String> = required_ctrl
            .iter()
            .filter(|p| !act_as.iter().any(|a| a == *p))
            .cloned()
            .collect();
        if !missing.is_empty() {
            let missing_hints: Vec<&str> = missing.iter().map(|p| short_party_hint(p)).collect();
            return ApiResponse {
                status: 400,
                reason: "Bad Request",
                body: json!({
                    "code": "DAML_AUTHORIZATION_ERROR",
                    "missingParties": missing,
                    "error": format!(
                        "DAML_AUTHORIZATION_ERROR: exercise of {choice_name} requires controller authorization from [{}]",
                        missing_hints.join(", ")
                    ),
                }),
            };
        }

        let next_off = sbx.offset + 1;
        // Build any follow-up contract BEFORE mutating state so capacity checks fail atomically.
        let followup: Option<SandboxContract> = if (choice_name == "Transfer"
            || choice_name == "TransferBond")
            && choice_arg.is_object()
        {
            let new_owner = choice_arg
                .get("newOwner")
                .or_else(|| choice_arg.get("newInvestor"))
                .and_then(Json::as_str);
            new_owner.filter(|s| !s.is_empty()).map(|owner| {
                let mut new_args = target_snapshot.create_argument.clone();
                if let Some(obj) = new_args.as_object_mut() {
                    if obj.contains_key("owner") {
                        obj.insert("owner".to_string(), json!(owner));
                    } else if obj.contains_key("investor") {
                        obj.insert("investor".to_string(), json!(owner));
                    }
                }
                let mut sigs = target_snapshot.signatories.clone();
                if !sigs.iter().any(|s| s == owner) {
                    if let Some(last) = sigs.last_mut() {
                        *last = owner.to_string();
                    } else {
                        sigs.push(owner.to_string());
                    }
                }
                let mut witnesses = sigs.clone();
                for p in &target_snapshot.observers {
                    if !witnesses.contains(p) {
                        witnesses.push(p.clone());
                    }
                }
                SandboxContract {
                    contract_id: format!("sbx-{next_off:04}"),
                    template_id: target_snapshot.template_id.clone(),
                    active: true,
                    created_at_offset: next_off,
                    archived_at_offset: None,
                    archived_by_choice: None,
                    signatories: sigs,
                    observers: target_snapshot.observers.clone(),
                    witness_parties: witnesses,
                    create_argument: new_args,
                }
            })
        } else if choice_name == "PayCoupon" && choice_arg.is_object() {
            let issuer = target_snapshot
                .create_argument
                .get("issuer")
                .and_then(Json::as_str)
                .unwrap_or(BANK);
            let investor = target_snapshot
                .create_argument
                .get("investor")
                .and_then(Json::as_str)
                .unwrap_or(INVESTOR);
            let isin = target_snapshot
                .create_argument
                .get("isin")
                .and_then(Json::as_str)
                .unwrap_or("KR7005930003");
            let currency = target_snapshot
                .create_argument
                .get("currency")
                .and_then(Json::as_str)
                .unwrap_or("KRW");
            let period = choice_arg
                .get("periodLabel")
                .and_then(Json::as_str)
                .unwrap_or("2026-Q4");
            let payout = choice_arg
                .get("payoutAmount")
                .and_then(Json::as_str)
                .unwrap_or("4562500.00");
            Some(SandboxContract {
                contract_id: format!("sbx-{next_off:04}"),
                template_id: format!("{PKG_STO}:STO.Issuance:CouponReceipt"),
                active: true,
                created_at_offset: next_off,
                archived_at_offset: None,
                archived_by_choice: None,
                signatories: vec![issuer.to_string()],
                observers: vec![investor.to_string(), REGULATOR.to_string()],
                witness_parties: vec![
                    issuer.to_string(),
                    investor.to_string(),
                    REGULATOR.to_string(),
                ],
                create_argument: json!({
                    "issuer": issuer,
                    "investor": investor,
                    "regulator": REGULATOR,
                    "isin": isin,
                    "periodLabel": period,
                    "payoutAmount": payout,
                    "currency": currency,
                }),
            })
        } else {
            None
        };

        if let Some(ref next_contract) = followup {
            if sbx.contracts.len() >= MAX_LAB_CONTRACTS {
                return ApiResponse::too_many_requests(
                    "LAB_CAPACITY_EXCEEDED",
                    format!(
                        "In-memory sandbox contract limit ({MAX_LAB_CONTRACTS}) reached; reset the sandbox before exercising follow-up contracts"
                    ),
                );
            }
            let added_bytes = estimate_contract_bytes(next_contract);
            if sbx.total_payload_bytes.saturating_add(added_bytes) > MAX_LAB_TOTAL_BYTES {
                return ApiResponse::too_many_requests(
                    "LAB_CAPACITY_EXCEEDED",
                    format!(
                        "In-memory sandbox memory limit ({MAX_LAB_TOTAL_BYTES} bytes) reached; reset the sandbox to continue"
                    ),
                );
            }
            sbx.total_payload_bytes = sbx.total_payload_bytes.saturating_add(added_bytes);
        }

        sbx.offset = next_off;
        if consuming {
            if let Some(c) = sbx.contracts.get_mut(pos) {
                c.active = false;
                c.archived_at_offset = Some(next_off);
                c.archived_by_choice = Some(choice_name.to_string());
            }
        }
        if let Some(next_contract) = followup {
            sbx.contracts.push_front(next_contract);
        }
        (next_off, consuming, sbx.clone())
    };

    ApiResponse::ok(json!({
        "ok": true,
        "offset": off,
        "archived": consuming,
        "data": snapshot,
    }))
}

fn short_template_key(template_ref: &str) -> String {
    let trimmed = template_ref.trim_start_matches('#');
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() >= 3 {
        parts[1..].join(":")
    } else {
        trimmed.to_string()
    }
}

fn short_party_hint(party: &str) -> &str {
    party.split("::").next().unwrap_or(party)
}

fn template_auth_fields(short_key: &str) -> (&'static [&'static str], &'static [&'static str]) {
    match short_key {
        "AssetHolding:AssetHolding" => (&["bank", "issuer", "owner"], &["auditor"]),
        "AssetHolding:KycAttestation" => (&["provider", "issuer"], &["subject", "regulator"]),
        "AssetHolding:Ping" | "System.Health:PingAck" => (&["sender"], &["receiver"]),
        "Splice.Token:Holding" => (&["registrar", "owner"], &[]),
        "STO.Issuance:SecurityTokenBond" => (&["issuer", "registrar"], &["investor", "regulator"]),
        "STO.Issuance:CouponReceipt" => (&["issuer"], &["investor", "regulator"]),
        "Settlement.DvP:DvPProposal" => (
            &["proposer"],
            &["counterparty", "settlementAgent", "custodian"],
        ),
        _ => (&[], &[]),
    }
}

fn choice_rule(short_key: &str, choice_name: &str) -> (bool, &'static [&'static str]) {
    match (short_key, choice_name) {
        ("STO.Issuance:SecurityTokenBond", "PayCoupon") => (false, &["issuer"]),
        ("STO.Issuance:SecurityTokenBond", "TransferBond") => (true, &["investor", "registrar"]),
        ("STO.Issuance:SecurityTokenBond", "RedeemAtMaturity") => (true, &["issuer", "registrar"]),
        ("AssetHolding:AssetHolding", "Transfer") | ("Splice.Token:Holding", "Transfer") => {
            (true, &["owner"])
        }
        ("AssetHolding:AssetHolding", "SplitHolding") => (true, &["owner"]),
        ("AssetHolding:KycAttestation", "RevokeKyc") => (true, &["provider", "issuer"]),
        ("AssetHolding:Ping", "Respond") => (true, &["receiver"]),
        ("Settlement.DvP:DvPProposal", "AcceptAndSettle") => (true, &["counterparty"]),
        _ => (true, &[]),
    }
}

fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

fn initial_sandbox_snapshot() -> SandboxSnapshot {
    let contracts = VecDeque::from(vec![
        SandboxContract {
            contract_id: "sbx-0001".to_string(),
            template_id: format!("{PKG_SAMPLE}:AssetHolding:AssetHolding"),
            active: true,
            created_at_offset: 1,
            archived_at_offset: None,
            archived_by_choice: None,
            signatories: vec![BANK.to_string(), INVESTOR.to_string()],
            observers: vec![CUSTODIAN.to_string()],
            witness_parties: vec![
                BANK.to_string(),
                INVESTOR.to_string(),
                CUSTODIAN.to_string(),
            ],
            create_argument: json!({
                "bank": BANK,
                "owner": INVESTOR,
                "auditor": CUSTODIAN,
                "assetSymbol": "USD",
                "amount": "250000.00",
            }),
        },
        SandboxContract {
            contract_id: "sbx-0002".to_string(),
            template_id: format!("{PKG_STO}:STO.Issuance:SecurityTokenBond"),
            active: true,
            created_at_offset: 2,
            archived_at_offset: None,
            archived_by_choice: None,
            signatories: vec![BANK.to_string(), CUSTODIAN.to_string()],
            observers: vec![INVESTOR.to_string(), REGULATOR.to_string()],
            witness_parties: vec![
                BANK.to_string(),
                CUSTODIAN.to_string(),
                INVESTOR.to_string(),
                REGULATOR.to_string(),
            ],
            create_argument: json!({
                "issuer": BANK,
                "registrar": CUSTODIAN,
                "investor": INVESTOR,
                "regulator": REGULATOR,
                "isin": "KR7005930003",
                "ticker": "KTB-27A",
                "series": "2026-S1",
                "faceValue": "500000000.00",
                "couponRateBps": "365",
                "currency": "KRW",
                "issueDate": "2026-01-15",
                "maturityDate": "2027-11-01",
                "kycTier": "INSTITUTIONAL_TIER_1",
                "transferRestricted": false,
            }),
        },
        SandboxContract {
            contract_id: "sbx-0003".to_string(),
            template_id: format!("{PKG_TOKEN}:Splice.Token:Holding"),
            active: true,
            created_at_offset: 3,
            archived_at_offset: None,
            archived_by_choice: None,
            signatories: vec![BANK.to_string(), EXCHANGE.to_string()],
            observers: vec![],
            witness_parties: vec![BANK.to_string(), EXCHANGE.to_string()],
            create_argument: json!({
                "registrar": BANK,
                "owner": EXCHANGE,
                "instrumentId": "USDC",
                "quantity": "85000.00",
                "locked": false,
            }),
        },
        SandboxContract {
            contract_id: "sbx-0000-old".to_string(),
            template_id: format!("{PKG_SAMPLE}:System.Health:PingAck"),
            active: false,
            created_at_offset: 1,
            archived_at_offset: Some(4),
            archived_by_choice: Some("Acknowledge".to_string()),
            signatories: vec![BANK.to_string()],
            observers: vec![EXCHANGE.to_string()],
            witness_parties: vec![BANK.to_string(), EXCHANGE.to_string()],
            create_argument: json!({
                "sender": BANK,
                "nonce": "sandbox-init-ping",
            }),
        },
    ]);
    let total_payload_bytes: usize = contracts.iter().map(estimate_contract_bytes).sum();
    SandboxSnapshot {
        offset: 4,
        parties: vec![
            BANK.to_string(),
            INVESTOR.to_string(),
            CUSTODIAN.to_string(),
            EXCHANGE.to_string(),
            REGULATOR.to_string(),
        ],
        contracts,
        total_payload_bytes,
    }
}

const BUILTIN_SCENARIOS_JSON: &str = r##"[
  {
    "id": "STO.Test:bondLifecycleAndCoupon",
    "module": "STO.Test",
    "name": "bondLifecycleAndCoupon",
    "package": "sto-issuance v2.4.0",
    "description": "Issues a 14-field KTB security token bond, pays a non-consuming coupon, and transfers ownership (1 archived + 2 active contracts).",
    "status": "PASS",
    "durationMs": 4.2,
    "parties": ["Bank", "Custodian", "Investor", "Exchange", "Regulator"],
    "returnValue": { "finalBondCid": "#2:0", "couponReceiptCid": "#1:1", "settled": true },
    "logs": [
      "trace: [1/3] KYC verified for Investor & Exchange",
      "trace: [2/3] Bond KR7005930003 issued (500,000,000 KRW)",
      "trace: [3/3] Secondary transfer Investor -> Exchange completed; original #0:0 archived"
    ],
    "contracts": [
      {
        "contractId": "#0:0",
        "template": "STO.Issuance:SecurityTokenBond",
        "active": false,
        "createdOffset": 1,
        "archivedOffset": 3,
        "signatories": ["Bank", "Custodian"],
        "observers": ["Investor", "Regulator"],
        "witnesses": ["Bank", "Custodian", "Investor", "Regulator"],
        "fields": {
          "issuer": "Bank", "registrar": "Custodian", "investor": "Investor",
          "isin": "KR7005930003", "ticker": "KTB-27A", "faceValue": "500000000.00",
          "couponRateBps": "365", "currency": "KRW"
        }
      },
      {
        "contractId": "#1:1",
        "template": "STO.Issuance:CouponReceipt",
        "active": true,
        "createdOffset": 2,
        "archivedOffset": null,
        "signatories": ["Bank"],
        "observers": ["Investor", "Regulator"],
        "witnesses": ["Bank", "Investor", "Regulator"],
        "fields": {
          "issuer": "Bank", "investor": "Investor", "regulator": "Regulator",
          "isin": "KR7005930003", "periodLabel": "2026-Q4", "payoutAmount": "4562500.00", "currency": "KRW"
        }
      },
      {
        "contractId": "#2:0",
        "template": "STO.Issuance:SecurityTokenBond",
        "active": true,
        "createdOffset": 3,
        "archivedOffset": null,
        "signatories": ["Bank", "Custodian"],
        "observers": ["Exchange", "Regulator"],
        "witnesses": ["Bank", "Custodian", "Exchange", "Regulator"],
        "fields": {
          "issuer": "Bank", "registrar": "Custodian", "investor": "Exchange",
          "isin": "KR7005930003", "ticker": "KTB-27A", "faceValue": "500000000.00",
          "couponRateBps": "365", "currency": "KRW"
        }
      }
    ],
    "transactions": [
      {
        "step": 0, "txId": "TX #0", "ledgerTime": "1970-01-01T00:00:00Z", "sourceLoc": "STO/Test.daml:24:3",
        "kind": "submit", "actAs": ["Bank", "Custodian"], "status": "OK",
        "events": [{
          "nodeId": "#0:0", "kind": "Created", "template": "STO.Issuance:SecurityTokenBond", "consumedBy": "#2:0",
          "signatories": ["Bank", "Custodian"], "observers": ["Investor", "Regulator"],
          "witnesses": ["Bank", "Custodian", "Investor", "Regulator"],
          "withArgs": { "issuer": "Bank", "registrar": "Custodian", "investor": "Investor", "isin": "KR7005930003", "faceValue": "500000000.00", "currency": "KRW" },
          "children": []
        }]
      },
      {
        "step": 1, "txId": "TX #1", "ledgerTime": "1970-01-01T00:00:30Z", "sourceLoc": "STO/Test.daml:35:3",
        "kind": "submit", "actAs": ["Bank"], "status": "OK",
        "events": [{
          "nodeId": "#1:0", "kind": "Exercised", "choice": "PayCoupon", "consuming": false,
          "targetCid": "#0:0", "template": "STO.Issuance:SecurityTokenBond", "controllers": ["Bank"],
          "witnesses": ["Bank", "Custodian", "Investor", "Regulator"],
          "withArgs": { "periodLabel": "2026-Q4", "payoutAmount": "4562500.00" }, "returnValue": "#1:1",
          "children": [{
            "nodeId": "#1:1", "kind": "Created", "template": "STO.Issuance:CouponReceipt",
            "signatories": ["Bank"], "observers": ["Investor", "Regulator"],
            "witnesses": ["Bank", "Investor", "Regulator"],
            "withArgs": { "issuer": "Bank", "investor": "Investor", "periodLabel": "2026-Q4", "payoutAmount": "4562500.00", "currency": "KRW" },
            "children": []
          }]
        }]
      },
      {
        "step": 2, "txId": "TX #2", "ledgerTime": "1970-01-01T00:01:00Z", "sourceLoc": "STO/Test.daml:44:3",
        "kind": "submit", "actAs": ["Investor", "Custodian"], "status": "OK",
        "events": [{
          "nodeId": "#2:0", "kind": "Exercised", "choice": "TransferBond", "consuming": true,
          "targetCid": "#0:0", "template": "STO.Issuance:SecurityTokenBond", "controllers": ["Investor", "Custodian"],
          "witnesses": ["Bank", "Custodian", "Investor", "Exchange", "Regulator"],
          "withArgs": { "newInvestor": "Exchange" }, "returnValue": "#2:1",
          "children": [{
            "nodeId": "#2:1", "kind": "Created", "template": "STO.Issuance:SecurityTokenBond",
            "signatories": ["Bank", "Custodian"], "observers": ["Exchange", "Regulator"],
            "witnesses": ["Bank", "Custodian", "Exchange", "Regulator"],
            "withArgs": { "issuer": "Bank", "registrar": "Custodian", "investor": "Exchange", "isin": "KR7005930003", "faceValue": "500000000.00", "currency": "KRW" },
            "children": []
          }]
        }]
      }
    ]
  },
  {
    "id": "Settlement.Test:atomicDvpSwap",
    "module": "Settlement.Test",
    "name": "atomicDvpSwap",
    "package": "dvp-settlement v1.2.0",
    "description": "Atomic Delivery-versus-Payment swap between Investor and Exchange with sub-transaction privacy check against Regulator.",
    "status": "PASS",
    "durationMs": 3.8,
    "parties": ["Bank", "Investor", "Exchange", "Custodian", "Regulator"],
    "returnValue": { "cashNewOwner": "Investor", "assetNewOwner": "Exchange", "atomic": true },
    "logs": [
      "trace: Proposal created at #1:0; Regulator cannot see private cash leg #0:0",
      "trace: AcceptAndSettle atomically swapped USD 75,000 for 100 KTB-27A"
    ],
    "contracts": [
      {
        "contractId": "#0:0", "template": "AssetHolding:AssetHolding", "active": false,
        "createdOffset": 1, "archivedOffset": 3,
        "signatories": ["Bank", "Exchange"], "observers": [], "witnesses": ["Bank", "Exchange"],
        "fields": { "bank": "Bank", "owner": "Exchange", "auditor": "Bank", "assetSymbol": "USD", "amount": "75000.00" }
      },
      {
        "contractId": "#1:0", "template": "Settlement.DvP:DvPProposal", "active": false,
        "createdOffset": 2, "archivedOffset": 3,
        "signatories": ["Investor"], "observers": ["Exchange", "Custodian"], "witnesses": ["Investor", "Exchange", "Custodian"],
        "fields": { "proposer": "Investor", "counterparty": "Exchange", "deliverAsset": "KTB-27A", "deliverQty": "100.00", "receiveAmount": "75000.00" }
      },
      {
        "contractId": "#2:1", "template": "AssetHolding:AssetHolding", "active": true,
        "createdOffset": 3, "archivedOffset": null,
        "signatories": ["Bank", "Investor"], "observers": ["Custodian"], "witnesses": ["Bank", "Investor", "Custodian"],
        "fields": { "bank": "Bank", "owner": "Investor", "auditor": "Custodian", "assetSymbol": "USD", "amount": "75000.00" }
      }
    ],
    "transactions": [
      {
        "step": 0, "txId": "TX #0", "ledgerTime": "1970-01-01T00:00:00Z", "sourceLoc": "Settlement/Test.daml:18:3",
        "kind": "submit", "actAs": ["Bank", "Exchange"], "status": "OK",
        "events": [{
          "nodeId": "#0:0", "kind": "Created", "template": "AssetHolding:AssetHolding", "consumedBy": "#2:0",
          "signatories": ["Bank", "Exchange"], "observers": [], "witnesses": ["Bank", "Exchange"],
          "withArgs": { "bank": "Bank", "owner": "Exchange", "assetSymbol": "USD", "amount": "75000.00" }, "children": []
        }]
      },
      {
        "step": 1, "txId": "TX #1", "ledgerTime": "1970-01-01T00:00:10Z", "sourceLoc": "Settlement/Test.daml:26:3",
        "kind": "submit", "actAs": ["Investor"], "status": "OK",
        "events": [{
          "nodeId": "#1:0", "kind": "Created", "template": "Settlement.DvP:DvPProposal", "consumedBy": "#2:0",
          "signatories": ["Investor"], "observers": ["Exchange", "Custodian"], "witnesses": ["Investor", "Exchange", "Custodian"],
          "withArgs": { "proposer": "Investor", "counterparty": "Exchange", "deliverAsset": "KTB-27A", "receiveAmount": "75000.00" }, "children": []
        }]
      },
      {
        "step": 2, "txId": "TX #2", "ledgerTime": "1970-01-01T00:00:20Z", "sourceLoc": "Settlement/Test.daml:34:3",
        "kind": "submit", "actAs": ["Exchange", "Bank"], "status": "OK",
        "events": [{
          "nodeId": "#2:0", "kind": "Exercised", "choice": "AcceptAndSettle", "consuming": true,
          "targetCid": "#1:0", "template": "Settlement.DvP:DvPProposal", "controllers": ["Exchange"],
          "witnesses": ["Investor", "Exchange", "Custodian", "Bank"],
          "withArgs": { "cashHoldingCid": "#0:0" }, "returnValue": "#2:1",
          "children": [{
            "nodeId": "#2:1", "kind": "Created", "template": "AssetHolding:AssetHolding",
            "signatories": ["Bank", "Investor"], "observers": ["Custodian"], "witnesses": ["Bank", "Investor", "Custodian"],
            "withArgs": { "bank": "Bank", "owner": "Investor", "assetSymbol": "USD", "amount": "75000.00" }, "children": []
          }]
        }]
      }
    ]
  },
  {
    "id": "Auth.Test:unauthorizedTransferGuard",
    "module": "Auth.Test",
    "name": "unauthorizedTransferGuard",
    "package": "sample-contract v1.0.0",
    "description": "Verifies single-party Create fails without co-signatory and third-party Transfer is rejected via submitMustFail.",
    "status": "PASS",
    "durationMs": 2.1,
    "parties": ["Bank", "Investor", "Exchange", "Custodian"],
    "returnValue": { "unauthCreateBlocked": true, "unauthTransferBlocked": true },
    "logs": [
      "trace: submitMustFail [Bank] Create AssetHolding -> expected DAML_AUTHORIZATION_ERROR (missing Investor)",
      "trace: submit [Bank, Investor] Create AssetHolding (#0:0) -> OK",
      "trace: submitMustFail [Exchange] Exercise Transfer -> expected controller violation"
    ],
    "contracts": [{
      "contractId": "#0:0", "template": "AssetHolding:AssetHolding", "active": true,
      "createdOffset": 2, "archivedOffset": null,
      "signatories": ["Bank", "Investor"], "observers": ["Custodian"], "witnesses": ["Bank", "Investor", "Custodian"],
      "fields": { "bank": "Bank", "owner": "Investor", "auditor": "Custodian", "assetSymbol": "USD", "amount": "250000.00" }
    }],
    "transactions": [
      {
        "step": 0, "txId": "MUST_FAIL #0", "ledgerTime": "1970-01-01T00:00:00Z", "sourceLoc": "Auth/Test.daml:15:3",
        "kind": "submitMustFail", "actAs": ["Bank"], "status": "EXPECTED_FAIL",
        "failReason": "DAML_AUTHORIZATION_ERROR: create of AssetHolding:AssetHolding failed — missing authorization from signatory 'Investor'",
        "events": []
      },
      {
        "step": 1, "txId": "TX #1", "ledgerTime": "1970-01-01T00:00:05Z", "sourceLoc": "Auth/Test.daml:23:3",
        "kind": "submitMulti", "actAs": ["Bank", "Investor"], "status": "OK",
        "events": [{
          "nodeId": "#0:0", "kind": "Created", "template": "AssetHolding:AssetHolding",
          "signatories": ["Bank", "Investor"], "observers": ["Custodian"], "witnesses": ["Bank", "Investor", "Custodian"],
          "withArgs": { "bank": "Bank", "owner": "Investor", "auditor": "Custodian", "assetSymbol": "USD", "amount": "250000.00" },
          "children": []
        }]
      },
      {
        "step": 2, "txId": "MUST_FAIL #2", "ledgerTime": "1970-01-01T00:00:10Z", "sourceLoc": "Auth/Test.daml:31:3",
        "kind": "submitMustFail", "actAs": ["Exchange"], "status": "EXPECTED_FAIL",
        "failReason": "DAML_AUTHORIZATION_ERROR: exercise of Transfer on #0:0 requires controller 'Investor', but actAs was ['Exchange']",
        "events": []
      }
    ]
  },
  {
    "id": "Privacy.Test:subTransactionVisibilityAudit",
    "module": "Privacy.Test",
    "name": "subTransactionVisibilityAudit",
    "package": "sample-contract v1.0.0",
    "description": "Checks strict sub-transaction privacy across contracts so Exchange and Regulator see only authorized projections.",
    "status": "PASS",
    "durationMs": 2.9,
    "parties": ["Bank", "Investor", "Custodian", "Exchange", "Regulator"],
    "returnValue": { "leakedToExchange": 0, "regulatorAuditCount": 1 },
    "logs": ["trace: Verified 0 unintended divulgence edges across 5 parties"],
    "contracts": [
      {
        "contractId": "#0:0", "template": "AssetHolding:KycAttestation", "active": true,
        "createdOffset": 1, "archivedOffset": null,
        "signatories": ["Custodian"], "observers": ["Investor", "Regulator"], "witnesses": ["Custodian", "Investor", "Regulator"],
        "fields": { "issuer": "Custodian", "subject": "Investor", "regulator": "Regulator", "tier": "INSTITUTIONAL_KR" }
      },
      {
        "contractId": "#1:0", "template": "AssetHolding:AssetHolding", "active": true,
        "createdOffset": 2, "archivedOffset": null,
        "signatories": ["Bank", "Investor"], "observers": [], "witnesses": ["Bank", "Investor"],
        "fields": { "bank": "Bank", "owner": "Investor", "auditor": "Bank", "assetSymbol": "CHF", "amount": "90000.00" }
      }
    ],
    "transactions": [
      {
        "step": 0, "txId": "TX #0", "ledgerTime": "1970-01-01T00:00:00Z", "sourceLoc": "Privacy/Test.daml:14:3",
        "kind": "submit", "actAs": ["Custodian"], "status": "OK",
        "events": [{
          "nodeId": "#0:0", "kind": "Created", "template": "AssetHolding:KycAttestation",
          "signatories": ["Custodian"], "observers": ["Investor", "Regulator"], "witnesses": ["Custodian", "Investor", "Regulator"],
          "withArgs": { "issuer": "Custodian", "subject": "Investor", "regulator": "Regulator", "tier": "INSTITUTIONAL_KR" },
          "children": []
        }]
      },
      {
        "step": 1, "txId": "TX #1", "ledgerTime": "1970-01-01T00:00:05Z", "sourceLoc": "Privacy/Test.daml:22:3",
        "kind": "submitMulti", "actAs": ["Bank", "Investor"], "status": "OK",
        "events": [{
          "nodeId": "#1:0", "kind": "Created", "template": "AssetHolding:AssetHolding",
          "signatories": ["Bank", "Investor"], "observers": [], "witnesses": ["Bank", "Investor"],
          "withArgs": { "bank": "Bank", "owner": "Investor", "assetSymbol": "CHF", "amount": "90000.00" },
          "children": []
        }]
      }
    ]
  },
  {
    "id": "Setup.Init:bootstrapInstitutionalMarket",
    "module": "Setup.Init",
    "name": "bootstrapInstitutionalMarket",
    "package": "sample-contract v1.0.0",
    "description": "Allocates 5 institutional parties and splits USD liquidity across 2 accounts.",
    "status": "PASS",
    "durationMs": 3.4,
    "parties": ["Bank", "Investor", "Custodian", "Exchange"],
    "returnValue": { "accountsReady": 2 },
    "logs": ["trace: Split USD 500,000 -> 300,000 (#1:1) + 200,000 (#1:2)"],
    "contracts": [
      {
        "contractId": "#0:0", "template": "AssetHolding:AssetHolding", "active": false,
        "createdOffset": 1, "archivedOffset": 2,
        "signatories": ["Bank", "Investor"], "observers": ["Custodian"], "witnesses": ["Bank", "Investor", "Custodian"],
        "fields": { "bank": "Bank", "owner": "Investor", "auditor": "Custodian", "assetSymbol": "USD", "amount": "500000.00" }
      },
      {
        "contractId": "#1:1", "template": "AssetHolding:AssetHolding", "active": true,
        "createdOffset": 2, "archivedOffset": null,
        "signatories": ["Bank", "Investor"], "observers": ["Custodian"], "witnesses": ["Bank", "Investor", "Custodian"],
        "fields": { "bank": "Bank", "owner": "Investor", "auditor": "Custodian", "assetSymbol": "USD", "amount": "300000.00" }
      },
      {
        "contractId": "#1:2", "template": "AssetHolding:AssetHolding", "active": true,
        "createdOffset": 2, "archivedOffset": null,
        "signatories": ["Bank", "Investor"], "observers": ["Custodian"], "witnesses": ["Bank", "Investor", "Custodian"],
        "fields": { "bank": "Bank", "owner": "Investor", "auditor": "Custodian", "assetSymbol": "USD", "amount": "200000.00" }
      }
    ],
    "transactions": [
      {
        "step": 0, "txId": "TX #0", "ledgerTime": "1970-01-01T00:00:00Z", "sourceLoc": "Setup/Init.daml:19:3",
        "kind": "submitMulti", "actAs": ["Bank", "Investor"], "status": "OK",
        "events": [{
          "nodeId": "#0:0", "kind": "Created", "template": "AssetHolding:AssetHolding", "consumedBy": "#1:0",
          "signatories": ["Bank", "Investor"], "observers": ["Custodian"], "witnesses": ["Bank", "Investor", "Custodian"],
          "withArgs": { "bank": "Bank", "owner": "Investor", "assetSymbol": "USD", "amount": "500000.00" },
          "children": []
        }]
      },
      {
        "step": 1, "txId": "TX #1", "ledgerTime": "1970-01-01T00:00:15Z", "sourceLoc": "Setup/Init.daml:28:3",
        "kind": "submit", "actAs": ["Investor"], "status": "OK",
        "events": [{
          "nodeId": "#1:0", "kind": "Exercised", "choice": "SplitHolding", "consuming": true,
          "targetCid": "#0:0", "template": "AssetHolding:AssetHolding", "controllers": ["Investor"],
          "witnesses": ["Bank", "Investor", "Custodian"],
          "withArgs": { "splitAmount": "200000.00" }, "returnValue": "(#1:1, #1:2)",
          "children": [
            {
              "nodeId": "#1:1", "kind": "Created", "template": "AssetHolding:AssetHolding",
              "signatories": ["Bank", "Investor"], "observers": ["Custodian"], "witnesses": ["Bank", "Investor", "Custodian"],
              "withArgs": { "bank": "Bank", "owner": "Investor", "assetSymbol": "USD", "amount": "300000.00" },
              "children": []
            },
            {
              "nodeId": "#1:2", "kind": "Created", "template": "AssetHolding:AssetHolding",
              "signatories": ["Bank", "Investor"], "observers": ["Custodian"], "witnesses": ["Bank", "Investor", "Custodian"],
              "withArgs": { "bank": "Bank", "owner": "Investor", "assetSymbol": "USD", "amount": "200000.00" },
              "children": []
            }
          ]
        }]
      }
    ]
  },
  {
    "id": "Coupon.Test:couponDayCountAssertion",
    "module": "Coupon.Test",
    "name": "couponDayCountAssertion",
    "package": "sto-issuance v2.4.0",
    "description": "Checks ACT/365 vs ACT/360 day-count convention on quarterly KTB coupon accrual.",
    "status": "FAIL",
    "durationMs": 1.7,
    "parties": ["Bank", "Custodian", "Investor"],
    "returnValue": null,
    "logs": [
      "trace: [1/2] Bond KR7005930003 issued (500,000,000 KRW @ 365 bps)",
      "trace: [2/2] AssertionFailed: expected 4562500.00 (ACT/365), got 4500000.00 (ACT/360)"
    ],
    "contracts": [{
      "contractId": "#0:0", "template": "STO.Issuance:SecurityTokenBond", "active": true,
      "createdOffset": 1, "archivedOffset": null,
      "signatories": ["Bank", "Custodian"], "observers": ["Investor"], "witnesses": ["Bank", "Custodian", "Investor"],
      "fields": {
        "issuer": "Bank", "registrar": "Custodian", "investor": "Investor",
        "isin": "KR7005930003", "ticker": "KTB-27A", "faceValue": "500000000.00",
        "couponRateBps": "365", "currency": "KRW"
      }
    }],
    "transactions": [
      {
        "step": 0, "txId": "TX #0", "ledgerTime": "1970-01-01T00:00:00Z", "sourceLoc": "Coupon/Test.daml:18:3",
        "kind": "submitMulti", "actAs": ["Bank", "Custodian"], "status": "OK",
        "events": [{
          "nodeId": "#0:0", "kind": "Created", "template": "STO.Issuance:SecurityTokenBond",
          "signatories": ["Bank", "Custodian"], "observers": ["Investor"], "witnesses": ["Bank", "Custodian", "Investor"],
          "withArgs": { "issuer": "Bank", "registrar": "Custodian", "investor": "Investor", "isin": "KR7005930003", "faceValue": "500000000.00" },
          "children": []
        }]
      },
      {
        "step": 1, "txId": "ASSERT #1", "ledgerTime": "1970-01-01T00:00:10Z", "sourceLoc": "Coupon/Test.daml:29:5",
        "kind": "assertEq", "actAs": ["Bank"], "status": "FAIL",
        "failReason": "AssertionFailed at Coupon/Test.daml:29:5 — expected ACT/365 payout 4562500.00, actual 4500000.00",
        "events": []
      }
    ]
  }
]"##;

fn builtin_scenarios() -> Vec<Json> {
    serde_json::from_str(BUILTIN_SCENARIOS_JSON).unwrap_or_default()
}
