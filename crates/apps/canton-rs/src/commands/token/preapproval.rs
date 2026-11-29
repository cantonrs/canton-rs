//! Transfer preapproval management (`canton-rs token preapproval`, `S-DIAG-003`).
//!
//! Supports both:
//! - Amulet (`Splice.AmuletRules:TransferPreapproval` via `AmuletRules_CreateTransferPreapproval`
//!   and `TransferPreapproval_Cancel`, plus optional `--scan-url` Splice Validator HTTP endpoints)
//! - Local DA Registry preset (`da-registry-local`) persistent policy state stored at
//!   `<state_dir>/token-preapprovals.json` with deterministic `BTreeMap` JSON output and strict
//!   expiry comparison (`expires_at_micros > now_micros`, `NC-DG3-01`).

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};

use crate::commands::exit_code::{exit_with_message, EXIT_PREFLIGHT};
use crate::commands::json_http::{call_with_token, error_cause};
use crate::commands::supervisor::registry::is_protected_state_dir;

use super::amulet::{
    find_active_open_round, find_optional_active, to_disclosed, FLT_AMULET_RULES,
    FLT_FEATURED_APP_RIGHT, FLT_TRANSFER_PREAPPROVAL,
};
use super::client::{
    now_unix_micros, parse_rfc3339_micros, percent_encode_segment, rfc3339_from_micros,
    rfc3339_offset, unique_command_id, ActiveContract, TokenClient,
};

/// Persistent local preapproval registry filename inside the instance state directory.
pub const LOCAL_PREAPPROVALS_FILE: &str = "token-preapprovals.json";
/// Schema identifier for `token-preapprovals.json`.
pub const LOCAL_PREAPPROVALS_SCHEMA: &str = "canton-rs.token-preapprovals/1";

/// Top-level `canton-rs token preapproval` CLI arguments.
#[derive(Args, Debug, Clone)]
pub struct PreapprovalArgs {
    #[command(subcommand)]
    pub command: PreapprovalCommand,
}

/// Subcommands under `canton-rs token preapproval`.
#[derive(Subcommand, Debug, Clone)]
pub enum PreapprovalCommand {
    /// Create or renew an incoming transfer preapproval for `--receiver`.
    Create(PreapprovalCreateArgs),
    /// Look up active non-expired transfer preapproval for `--receiver` (404 when absent/cancelled).
    Lookup(PreapprovalLookupArgs),
    /// Cancel an active transfer preapproval for `--receiver`.
    Cancel(PreapprovalCancelArgs),
}

#[derive(Args, Debug, Clone)]
pub struct PreapprovalCreateArgs {
    /// Receiver party ID or unique hint.
    #[arg(long)]
    pub receiver: String,
    /// Provider party ID or hint (defaults to local Validator/RegistryAdmin or receiver).
    #[arg(long)]
    pub provider: Option<String>,
    /// Preapproval lifetime in seconds (must be > 0, default 86400).
    #[arg(long, default_value_t = 86_400)]
    pub expires_secs: u64,
    /// Optional instrument scope (e.g. `Amulet`, `USDX`, `BONDX`).
    #[arg(long)]
    pub instrument: Option<String>,
    /// Optional DSO party hint override for Amulet ledger queries.
    #[arg(long)]
    pub dso: Option<String>,
}

#[derive(Args, Debug, Clone)]
pub struct PreapprovalLookupArgs {
    /// Receiver party ID or unique hint.
    #[arg(long)]
    pub receiver: String,
    /// Optional instrument filter.
    #[arg(long)]
    pub instrument: Option<String>,
    /// Optional DSO party hint override for Amulet ledger queries.
    #[arg(long)]
    pub dso: Option<String>,
}

#[derive(Args, Debug, Clone)]
pub struct PreapprovalCancelArgs {
    /// Receiver party ID or unique hint.
    #[arg(long)]
    pub receiver: String,
    /// Acting party cancelling the preapproval (defaults to receiver; must be receiver or provider).
    #[arg(long)]
    pub actor: Option<String>,
    /// Optional instrument filter.
    #[arg(long)]
    pub instrument: Option<String>,
    /// Optional DSO party hint override for Amulet ledger queries.
    #[arg(long)]
    pub dso: Option<String>,
}

/// Persisted local DA Registry preapproval policy record (`da-registry-local`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPreapprovalEntry {
    pub policy_id: String,
    pub receiver: String,
    pub provider: String,
    pub instrument: Option<String>,
    pub created_at: String,
    pub created_at_micros: i64,
    pub expires_at: String,
    pub expires_at_micros: i64,
    pub status: String,
}

impl LocalPreapprovalEntry {
    /// Strict expiry check: only `status == "active"` AND `expires_at_micros > now_micros` is active (`NC-DG3-01`).
    pub fn is_active_at(&self, now_micros: i64) -> bool {
        self.status == "active" && is_preapproval_unexpired(self.expires_at_micros, now_micros)
    }

    pub fn matches_instrument(&self, requested: Option<&str>) -> bool {
        match (&self.instrument, requested) {
            (Some(scoped), Some(req)) => scoped == req,
            _ => true,
        }
    }
}

/// On-disk deterministic preapproval policy store for `da-registry-local`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPreapprovalStore {
    pub schema: String,
    pub entries: BTreeMap<String, LocalPreapprovalEntry>,
}

impl Default for LocalPreapprovalStore {
    fn default() -> Self {
        Self {
            schema: LOCAL_PREAPPROVALS_SCHEMA.to_string(),
            entries: BTreeMap::new(),
        }
    }
}

/// Strict expiry comparison (`expires_at_micros > now_micros`): equal or past timestamps are expired (`NC-DG3-01`).
pub const fn is_preapproval_unexpired(expires_at_micros: i64, now_micros: i64) -> bool {
    expires_at_micros > now_micros
}

/// Returns the path `<state_dir>/token-preapprovals.json`.
pub fn local_preapprovals_path(state_dir: &Path) -> PathBuf {
    state_dir.join(LOCAL_PREAPPROVALS_FILE)
}

/// Loads the local DA Registry preapproval store, returning an empty default store if absent.
pub fn load_local_preapproval_store(state_dir: &Path) -> Result<LocalPreapprovalStore, String> {
    let path = local_preapprovals_path(state_dir);
    match fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw)
            .map_err(|e| format!("invalid local preapproval store '{}': {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(LocalPreapprovalStore::default()),
        Err(e) => Err(format!("cannot read '{}': {e}", path.display())),
    }
}

/// Atomically writes `store` to `<state_dir>/token-preapprovals.json` with `0o600` unix permissions.
pub fn save_local_preapproval_store(
    state_dir: &Path,
    store: &LocalPreapprovalStore,
) -> Result<(), String> {
    if is_protected_state_dir(state_dir) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "refusing to write preapproval store inside protected directory {}",
                state_dir.display()
            ),
        ));
    }
    if !state_dir.exists() {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder
            .create(state_dir)
            .map_err(|e| format!("cannot create '{}': {e}", state_dir.display()))?;
    }
    let payload = serde_json::to_vec_pretty(store).map_err(|e| e.to_string())?;
    let target = local_preapprovals_path(state_dir);
    let tmp = state_dir.join(format!(
        ".{LOCAL_PREAPPROVALS_FILE}.tmp.{}",
        std::process::id()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("cannot open '{}': {e}", tmp.display()))?;
    file.write_all(&payload)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("cannot write '{}': {e}", tmp.display()))?;
    fs::rename(&tmp, &target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!(
            "cannot rename '{}' -> '{}': {e}",
            tmp.display(),
            target.display()
        )
    })
}

/// Pure lookup against a [`LocalPreapprovalStore`] at an explicit `now_micros` timestamp.
pub fn lookup_local_preapproval_at<'a>(
    store: &'a LocalPreapprovalStore,
    receiver: &str,
    instrument: Option<&str>,
    now_micros: i64,
) -> Option<&'a LocalPreapprovalEntry> {
    let entry = store.entries.get(receiver)?;
    (entry.is_active_at(now_micros) && entry.matches_instrument(instrument)).then_some(entry)
}

/// Checks whether `receiver` has an active non-expired local DA Registry preapproval right now.
pub fn has_active_local_preapproval(
    client: &TokenClient,
    receiver: &str,
    instrument: Option<&str>,
) -> Result<Option<LocalPreapprovalEntry>, String> {
    let store = load_local_preapproval_store(&client.state_dir)?;
    let now = now_unix_micros();
    Ok(lookup_local_preapproval_at(&store, receiver, instrument, now).cloned())
}

/// Creates or refreshes a local DA Registry preapproval record in `<state_dir>/token-preapprovals.json`.
pub fn upsert_local_preapproval(
    state_dir: &Path,
    receiver: &str,
    provider: &str,
    instrument: Option<&str>,
    expires_secs: u64,
    now_micros: i64,
) -> Result<(LocalPreapprovalEntry, bool), String> {
    if expires_secs == 0 {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--expires-secs must be > 0",
        ));
    }
    let mut store = load_local_preapproval_store(state_dir)?;
    if let Some(existing) = lookup_local_preapproval_at(&store, receiver, instrument, now_micros) {
        if existing.provider == provider {
            return Ok((existing.clone(), true));
        }
    }
    let delta_micros = i64::try_from(expires_secs)
        .unwrap_or(i64::MAX / 1_000_000)
        .saturating_mul(1_000_000);
    let expires_at_micros = now_micros.saturating_add(delta_micros);
    let created_at = rfc3339_from_micros(now_micros);
    let expires_at = rfc3339_from_micros(expires_at_micros);
    let seed = format!(
        "da-registry-preapproval:{receiver}:{provider}:{}:{now_micros}",
        instrument.unwrap_or("*")
    );
    let policy_id = hex::encode(Sha256::digest(seed.as_bytes()));
    let entry = LocalPreapprovalEntry {
        policy_id,
        receiver: receiver.to_string(),
        provider: provider.to_string(),
        instrument: instrument.map(String::from),
        created_at,
        created_at_micros: now_micros,
        expires_at,
        expires_at_micros,
        status: "active".to_string(),
    };
    store.entries.insert(receiver.to_string(), entry.clone());
    save_local_preapproval_store(state_dir, &store)?;
    Ok((entry, false))
}

/// Cancels an active local DA Registry preapproval in `<state_dir>/token-preapprovals.json`.
pub fn cancel_local_preapproval(
    state_dir: &Path,
    receiver: &str,
    actor: &str,
    now_micros: i64,
) -> Result<Option<LocalPreapprovalEntry>, String> {
    let mut store = load_local_preapproval_store(state_dir)?;
    let Some(existing) = store.entries.get_mut(receiver) else {
        return Ok(None);
    };
    if !existing.is_active_at(now_micros) {
        return Ok(None);
    }
    if actor != existing.receiver && actor != existing.provider {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "actor '{actor}' is neither receiver '{}' nor provider '{}'",
                existing.receiver, existing.provider
            ),
        ));
    }
    existing.status = "cancelled".to_string();
    let updated = existing.clone();
    save_local_preapproval_store(state_dir, &store)?;
    Ok(Some(updated))
}

/// Finds an active, strictly non-expired on-ledger `Splice.AmuletRules:TransferPreapproval` for `receiver`.
pub fn find_active_amulet_preapproval(
    client: &TokenClient,
    receiver: &str,
    dso_hint: Option<&str>,
    now_micros: i64,
) -> Result<Option<ActiveContract>, String> {
    let mut readers = vec![receiver.to_string()];
    if let Some(dso) = dso_hint {
        if let Ok(resolved) = client.resolve_party(dso) {
            if !readers.contains(&resolved) {
                readers.push(resolved);
            }
        }
    }
    for p in client.readable_parties()? {
        if !readers.contains(&p) {
            readers.push(p);
        }
    }
    let rows = match client.active_template_contracts(&readers, FLT_TRANSFER_PREAPPROVAL, true) {
        Ok(r) => r,
        Err(_) => return Ok(None),
    };
    let mut matching: Vec<(i64, ActiveContract)> = Vec::new();
    for c in rows {
        if c.create_argument["receiver"].as_str() != Some(receiver) {
            continue;
        }
        let Some(exp_str) = c.create_argument["expiresAt"].as_str() else {
            continue;
        };
        let Some(exp_micros) = parse_rfc3339_micros(exp_str) else {
            continue;
        };
        if is_preapproval_unexpired(exp_micros, now_micros) {
            matching.push((exp_micros, c));
        }
    }
    matching.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.contract_id.cmp(&b.1.contract_id))
    });
    Ok(matching.into_iter().next().map(|(_, c)| c))
}

/// Executes `canton-rs token preapproval create`.
pub fn cmd_preapproval_create(
    client: &TokenClient,
    args: &PreapprovalCreateArgs,
) -> Result<Json, String> {
    if args.expires_secs == 0 {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--expires-secs must be > 0",
        ));
    }
    let receiver = client.resolve_party(&args.receiver)?;
    let prefer_local = args
        .instrument
        .as_deref()
        .is_some_and(|inst| !inst.eq_ignore_ascii_case("Amulet"));

    // 1. Optional Splice HTTP validator endpoint when `--scan-url` is explicitly supplied.
    if !prefer_local {
        if let Some(ref scan) = client.scan {
            let provider = match args.provider.as_deref() {
                Some(p) => Some(client.resolve_party(p)?),
                None => None,
            };
            let expires_in_micros = i64::try_from(args.expires_secs)
                .unwrap_or(i64::MAX / 1_000_000)
                .saturating_mul(1_000_000);
            let mut body = json!({
                "receiver_party_id": receiver,
                "expires_in_micros": expires_in_micros,
            });
            if let Some(ref prov) = provider {
                body["provider_party_id"] = Json::String(prov.clone());
            }
            if let Some(res) =
                try_splice_http_json(scan, "POST", "/v0/admin/transfer-preapprovals", Some(&body))?
            {
                let cid = res["transfer_preapproval_contract_id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                let mut out = BTreeMap::new();
                out.insert("action".to_string(), json!("preapproval create"));
                out.insert("backend".to_string(), json!("amulet-http"));
                out.insert("contract_id".to_string(), json!(cid));
                out.insert("expires_secs".to_string(), json!(args.expires_secs));
                out.insert("provider".to_string(), json!(provider));
                out.insert("receiver".to_string(), json!(receiver));
                out.insert("transfer_kind".to_string(), json!("direct"));
                return Ok(Json::Object(out.into_iter().collect()));
            }
        }
    }

    // 2. On-ledger Amulet (`AmuletRules_CreateTransferPreapproval`) when `AmuletRules` is active.
    if !prefer_local {
        if let Some(rules) = find_optional_active(client, args.dso.as_deref(), FLT_AMULET_RULES)? {
            let now = now_unix_micros();
            if let Some(existing) =
                find_active_amulet_preapproval(client, &receiver, args.dso.as_deref(), now)?
            {
                let mut out = BTreeMap::new();
                out.insert("action".to_string(), json!("preapproval create"));
                out.insert("backend".to_string(), json!("amulet"));
                out.insert("contract_id".to_string(), json!(existing.contract_id));
                out.insert(
                    "expires_at".to_string(),
                    existing.create_argument["expiresAt"].clone(),
                );
                out.insert(
                    "provider".to_string(),
                    existing.create_argument["provider"].clone(),
                );
                out.insert("receiver".to_string(), json!(receiver));
                out.insert("reused".to_string(), json!(true));
                out.insert("transfer_kind".to_string(), json!("direct"));
                return Ok(Json::Object(out.into_iter().collect()));
            }
            return create_on_ledger_amulet_preapproval(
                client,
                &rules,
                &receiver,
                args.provider.as_deref(),
                args.expires_secs,
                args.dso.as_deref(),
            );
        }
    }

    // 3. Local DA Registry preset persistent policy store (`da-registry-local`).
    let provider = resolve_default_provider(client, args.provider.as_deref(), &receiver)?;
    let now = now_unix_micros();
    let (entry, reused) = upsert_local_preapproval(
        &client.state_dir,
        &receiver,
        &provider,
        args.instrument.as_deref(),
        args.expires_secs,
        now,
    )?;
    let mut out = BTreeMap::new();
    out.insert("action".to_string(), json!("preapproval create"));
    out.insert("backend".to_string(), json!("da-registry-local"));
    out.insert("expires_at".to_string(), json!(entry.expires_at));
    out.insert("instrument".to_string(), json!(entry.instrument));
    out.insert("policy_id".to_string(), json!(entry.policy_id));
    out.insert("provider".to_string(), json!(entry.provider));
    out.insert("receiver".to_string(), json!(entry.receiver));
    out.insert("reused".to_string(), json!(reused));
    out.insert("transfer_kind".to_string(), json!("direct"));
    Ok(Json::Object(out.into_iter().collect()))
}

/// Executes `canton-rs token preapproval lookup` (returns clear 404 non-zero error when absent/expired/cancelled).
pub fn cmd_preapproval_lookup(
    client: &TokenClient,
    args: &PreapprovalLookupArgs,
) -> Result<Json, String> {
    let receiver = client.resolve_party(&args.receiver)?;
    let now = now_unix_micros();
    let prefer_local = args
        .instrument
        .as_deref()
        .is_some_and(|inst| !inst.eq_ignore_ascii_case("Amulet"));

    // 1. On-ledger Amulet `TransferPreapproval` (strictly non-expired).
    if !prefer_local {
        if let Some(c) =
            find_active_amulet_preapproval(client, &receiver, args.dso.as_deref(), now)?
        {
            let mut out = BTreeMap::new();
            out.insert("action".to_string(), json!("preapproval lookup"));
            out.insert("active".to_string(), json!(true));
            out.insert("backend".to_string(), json!("amulet"));
            out.insert("contract_id".to_string(), json!(c.contract_id));
            out.insert(
                "expires_at".to_string(),
                c.create_argument["expiresAt"].clone(),
            );
            out.insert(
                "provider".to_string(),
                c.create_argument["provider"].clone(),
            );
            out.insert("receiver".to_string(), json!(receiver));
            out.insert("transfer_kind".to_string(), json!("direct"));
            return Ok(Json::Object(out.into_iter().collect()));
        }

        // 2. Optional Splice HTTP endpoint lookup when `--scan-url` is provided.
        if let Some(ref scan) = client.scan {
            let encoded = percent_encode_segment(&receiver);
            let path = format!("/v0/admin/transfer-preapprovals/by-party/{encoded}");
            if let Some(res) = try_splice_http_json(scan, "GET", &path, None)? {
                let contract = &res["transfer_preapproval"];
                let payload = &contract["payload"];
                let exp_ok = payload["expiresAt"]
                    .as_str()
                    .and_then(parse_rfc3339_micros)
                    .is_some_and(|exp| is_preapproval_unexpired(exp, now));
                if exp_ok {
                    let mut out = BTreeMap::new();
                    out.insert("action".to_string(), json!("preapproval lookup"));
                    out.insert("active".to_string(), json!(true));
                    out.insert("backend".to_string(), json!("amulet-http"));
                    out.insert("contract_id".to_string(), contract["contract_id"].clone());
                    out.insert("expires_at".to_string(), payload["expiresAt"].clone());
                    out.insert("provider".to_string(), payload["provider"].clone());
                    out.insert("receiver".to_string(), json!(receiver));
                    out.insert("transfer_kind".to_string(), json!("direct"));
                    return Ok(Json::Object(out.into_iter().collect()));
                }
            }
        }
    }

    // 3. Local DA Registry preset policy store.
    if let Some(entry) =
        has_active_local_preapproval(client, &receiver, args.instrument.as_deref())?
    {
        let mut out = BTreeMap::new();
        out.insert("action".to_string(), json!("preapproval lookup"));
        out.insert("active".to_string(), json!(true));
        out.insert("backend".to_string(), json!("da-registry-local"));
        out.insert("expires_at".to_string(), json!(entry.expires_at));
        out.insert("instrument".to_string(), json!(entry.instrument));
        out.insert("policy_id".to_string(), json!(entry.policy_id));
        out.insert("provider".to_string(), json!(entry.provider));
        out.insert("receiver".to_string(), json!(entry.receiver));
        out.insert("transfer_kind".to_string(), json!("direct"));
        return Ok(Json::Object(out.into_iter().collect()));
    }

    Err(exit_with_message(
        EXIT_PREFLIGHT,
        format!("404 Not Found: no active transfer preapproval for receiver '{receiver}'"),
    ))
}

/// Executes `canton-rs token preapproval cancel`.
pub fn cmd_preapproval_cancel(
    client: &TokenClient,
    args: &PreapprovalCancelArgs,
) -> Result<Json, String> {
    let receiver = client.resolve_party(&args.receiver)?;
    let now = now_unix_micros();
    let prefer_local = args
        .instrument
        .as_deref()
        .is_some_and(|inst| !inst.eq_ignore_ascii_case("Amulet"));

    // 1. On-ledger Amulet `TransferPreapproval_Cancel`.
    if !prefer_local {
        if let Some(c) =
            find_active_amulet_preapproval(client, &receiver, args.dso.as_deref(), now)?
        {
            let provider = c.create_argument["provider"]
                .as_str()
                .unwrap_or(&receiver)
                .to_string();
            let actor = match args.actor.as_deref() {
                Some(a) => client.resolve_party(a)?,
                None => receiver.clone(),
            };
            if actor != receiver && actor != provider {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    format!(
                        "actor '{actor}' must be either receiver '{receiver}' or provider '{provider}'"
                    ),
                ));
            }
            let tid = if c.template_id.is_empty() {
                FLT_TRANSFER_PREAPPROVAL
            } else {
                c.template_id.as_str()
            };
            let tx = client.submit_tx(
                &unique_command_id("preapproval-cancel"),
                std::slice::from_ref(&actor),
                &[],
                vec![json!({
                    "ExerciseCommand": {
                        "templateId": tid,
                        "contractId": c.contract_id,
                        "choice": "TransferPreapproval_Cancel",
                        "choiceArgument": { "p": actor }
                    }
                })],
                &[to_disclosed(&c)],
            )?;
            let mut out = BTreeMap::new();
            out.insert("action".to_string(), json!("preapproval cancel"));
            out.insert("actor".to_string(), json!(actor));
            out.insert("backend".to_string(), json!("amulet"));
            out.insert("cancelled".to_string(), json!(true));
            out.insert("contract_id".to_string(), json!(c.contract_id));
            out.insert("offset".to_string(), tx["offset"].clone());
            out.insert("receiver".to_string(), json!(receiver));
            out.insert("transfer_kind".to_string(), json!("offer"));
            out.insert("update_id".to_string(), tx["updateId"].clone());
            return Ok(Json::Object(out.into_iter().collect()));
        }

        // 2. Optional Splice HTTP endpoint cancel.
        if let Some(ref scan) = client.scan {
            let encoded = percent_encode_segment(&receiver);
            let path = format!("/v0/admin/transfer-preapprovals/by-party/{encoded}");
            if try_splice_http_json(scan, "DELETE", &path, None)?.is_some() {
                let mut out = BTreeMap::new();
                out.insert("action".to_string(), json!("preapproval cancel"));
                out.insert("backend".to_string(), json!("amulet-http"));
                out.insert("cancelled".to_string(), json!(true));
                out.insert("receiver".to_string(), json!(receiver));
                out.insert("transfer_kind".to_string(), json!("offer"));
                return Ok(Json::Object(out.into_iter().collect()));
            }
        }
    }

    // 3. Local DA Registry policy store cancel.
    let actor = match args.actor.as_deref() {
        Some(a) => client.resolve_party(a)?,
        None => receiver.clone(),
    };
    if let Some(cancelled) = cancel_local_preapproval(&client.state_dir, &receiver, &actor, now)? {
        let mut out = BTreeMap::new();
        out.insert("action".to_string(), json!("preapproval cancel"));
        out.insert("actor".to_string(), json!(actor));
        out.insert("backend".to_string(), json!("da-registry-local"));
        out.insert("cancelled".to_string(), json!(true));
        out.insert("policy_id".to_string(), json!(cancelled.policy_id));
        out.insert("receiver".to_string(), json!(cancelled.receiver));
        out.insert("transfer_kind".to_string(), json!("offer"));
        return Ok(Json::Object(out.into_iter().collect()));
    }

    Err(exit_with_message(
        EXIT_PREFLIGHT,
        format!("404 Not Found: no active transfer preapproval for receiver '{receiver}'"),
    ))
}

fn create_on_ledger_amulet_preapproval(
    client: &TokenClient,
    rules: &ActiveContract,
    receiver: &str,
    provider_opt: Option<&str>,
    expires_secs: u64,
    dso_hint: Option<&str>,
) -> Result<Json, String> {
    let dso = rules.create_argument["dso"]
        .as_str()
        .map(String::from)
        .or_else(|| dso_hint.and_then(|h| client.resolve_party(h).ok()))
        .ok_or_else(|| "AmuletRules contract missing 'dso' field".to_string())?;
    let provider = resolve_default_provider(client, provider_opt, receiver)?;
    let round = find_active_open_round(client, Some(&dso), receiver)?;
    let featured = find_featured_app_right_for_provider(client, &provider, Some(&dso))?;

    let mut disclosed = vec![to_disclosed(rules), to_disclosed(&round)];
    let featured_cid = if let Some(ref far) = featured {
        disclosed.push(to_disclosed(far));
        Json::String(far.contract_id.clone())
    } else {
        Json::Null
    };

    let created_at = rfc3339_offset(-5);
    let expires_at = rfc3339_offset(i64::try_from(expires_secs).unwrap_or(86_400));
    let mut actors = vec![provider.clone()];
    if receiver != provider {
        actors.push(receiver.to_string());
    }
    let rules_tid = if rules.template_id.is_empty() {
        FLT_AMULET_RULES
    } else {
        rules.template_id.as_str()
    };

    let tx = client.submit_tx(
        &unique_command_id("preapproval-create"),
        &actors,
        &[],
        vec![json!({
            "ExerciseCommand": {
                "templateId": rules_tid,
                "contractId": rules.contract_id,
                "choice": "AmuletRules_CreateTransferPreapproval",
                "choiceArgument": {
                    "context": {
                        "amuletRules": rules.contract_id,
                        "context": {
                            "openMiningRound": round.contract_id,
                            "issuingMiningRounds": [],
                            "validatorRights": [],
                            "featuredAppRight": featured_cid,
                        }
                    },
                    "inputs": [],
                    "receiver": receiver,
                    "provider": provider,
                    "expiresAt": expires_at,
                    "expectedDso": dso,
                    "optCreatedAt": created_at,
                }
            }
        })],
        &disclosed,
    )?;

    let cid = extract_preapproval_cid(&tx).ok_or_else(|| {
        format!("AmuletRules_CreateTransferPreapproval returned no transferPreapprovalCid: {tx}")
    })?;

    let mut out = BTreeMap::new();
    out.insert("action".to_string(), json!("preapproval create"));
    out.insert("backend".to_string(), json!("amulet"));
    out.insert("contract_id".to_string(), json!(cid));
    out.insert("expires_at".to_string(), json!(expires_at));
    out.insert("offset".to_string(), tx["offset"].clone());
    out.insert("provider".to_string(), json!(provider));
    out.insert("receiver".to_string(), json!(receiver));
    out.insert("reused".to_string(), json!(false));
    out.insert("transfer_kind".to_string(), json!("direct"));
    out.insert("update_id".to_string(), tx["updateId"].clone());
    Ok(Json::Object(out.into_iter().collect()))
}

fn find_featured_app_right_for_provider(
    client: &TokenClient,
    provider: &str,
    dso_hint: Option<&str>,
) -> Result<Option<ActiveContract>, String> {
    let mut readers = vec![provider.to_string()];
    if let Some(dso) = dso_hint {
        if !readers.contains(&dso.to_string()) {
            readers.push(dso.to_string());
        }
    }
    let rows = match client.active_template_contracts(&readers, FLT_FEATURED_APP_RIGHT, true) {
        Ok(r) => r,
        Err(_) => return Ok(None),
    };
    Ok(rows
        .into_iter()
        .find(|c| c.create_argument["provider"].as_str() == Some(provider)))
}

fn resolve_default_provider(
    client: &TokenClient,
    provider_opt: Option<&str>,
    fallback_receiver: &str,
) -> Result<String, String> {
    if let Some(p) = provider_opt {
        return client.resolve_party(p);
    }
    let locals = client.readable_parties()?;
    for prefix in ["Validator::", "RegistryAdmin::", "validator::"] {
        if let Some(found) = locals.iter().find(|p| p.starts_with(prefix)) {
            return Ok(found.clone());
        }
    }
    Ok(fallback_receiver.to_string())
}

fn extract_preapproval_cid(tx: &Json) -> Option<String> {
    let events = tx["events"].as_array()?;
    for ev in events {
        if let Some(cid) = ev["ExercisedEvent"]["exerciseResult"]["transferPreapprovalCid"].as_str()
        {
            return Some(cid.to_string());
        }
    }
    for ev in events {
        if let Some(ce) = ev.get("CreatedEvent") {
            if ce["templateId"]
                .as_str()
                .is_some_and(|t| t.contains("TransferPreapproval"))
            {
                if let Some(cid) = ce["contractId"].as_str() {
                    return Some(cid.to_string());
                }
            }
        }
    }
    None
}

fn try_splice_http_json(
    target: &super::client::HttpTarget,
    method: &str,
    path: &str,
    payload: Option<&Json>,
) -> Result<Option<Json>, String> {
    let encoded = match payload {
        Some(v) => Some(serde_json::to_vec(v).map_err(|e| e.to_string())?),
        None => None,
    };
    let body_arg = encoded.as_deref().map(|b| (b, "application/json"));
    let (status, body) = call_with_token(&target.host, target.port, method, path, body_arg, None)?;
    if (200..300).contains(&status) {
        return Ok(Some(body));
    }
    if status == 404 {
        let prefixed = format!("/api/validator{path}");
        let (st2, body2) =
            call_with_token(&target.host, target.port, method, &prefixed, body_arg, None)?;
        if (200..300).contains(&st2) {
            return Ok(Some(body2));
        }
        if st2 == 404 {
            return Ok(None);
        }
        return Err(format!(
            "Splice HTTP {method} {prefixed} failed (HTTP {st2}): {}",
            error_cause(&body2)
        ));
    }
    Err(format!(
        "Splice HTTP {method} {path} failed (HTTP {status}): {}",
        error_cause(&body)
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        cancel_local_preapproval, is_preapproval_unexpired, load_local_preapproval_store,
        lookup_local_preapproval_at, upsert_local_preapproval,
    };

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("crs-preapproval-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir temp dir");
        dir
    }

    #[test]
    fn strict_expiry_boundary_rejects_equal_and_past_timestamps() {
        // NC-DG3-01: expires_at <= now MUST be treated as expired (fallback to "offer").
        assert!(is_preapproval_unexpired(1_000_001, 1_000_000));
        assert!(!is_preapproval_unexpired(1_000_000, 1_000_000));
        assert!(!is_preapproval_unexpired(999_999, 1_000_000));
    }

    #[test]
    fn local_preapproval_create_lookup_expiry_and_cancel_roundtrip() {
        let dir = temp_dir("roundtrip");
        let now = 1_700_000_000_000_000i64;
        let (entry, reused1) =
            upsert_local_preapproval(&dir, "bob::1220aa", "admin::122000", None, 60, now)
                .expect("create");
        assert!(!reused1);
        assert_eq!(entry.status, "active");

        // Idempotent re-create with same provider reuses existing record.
        let (entry2, reused2) =
            upsert_local_preapproval(&dir, "bob::1220aa", "admin::122000", None, 60, now + 1000)
                .expect("recreate");
        assert!(reused2);
        assert_eq!(entry.policy_id, entry2.policy_id);

        // Active before expiry, absent at exact expiry and after expiry (NC-DG3-01).
        let store = load_local_preapproval_store(&dir).expect("load store");
        assert!(
            lookup_local_preapproval_at(&store, "bob::1220aa", None, now + 59_000_000).is_some()
        );
        assert!(
            lookup_local_preapproval_at(&store, "bob::1220aa", None, entry.expires_at_micros)
                .is_none()
        );
        assert!(lookup_local_preapproval_at(
            &store,
            "bob::1220aa",
            None,
            entry.expires_at_micros + 1
        )
        .is_none());

        // Unauthorized actor cannot cancel.
        assert!(cancel_local_preapproval(&dir, "bob::1220aa", "mallory::1220ff", now).is_err());

        // Receiver cancels cleanly; subsequent lookup returns None.
        let cancelled = cancel_local_preapproval(&dir, "bob::1220aa", "bob::1220aa", now)
            .expect("cancel")
            .expect("cancelled entry");
        assert_eq!(cancelled.status, "cancelled");
        let store_after = load_local_preapproval_store(&dir).expect("reload store");
        assert!(lookup_local_preapproval_at(&store_after, "bob::1220aa", None, now).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
