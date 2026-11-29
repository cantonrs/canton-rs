//! One-command CIP-0056 / CIP-0112 local registry presets (`canton-rs token preset`, `S-DIAG-003`).
//!
//! Supported profiles:
//! - `amulet-preapproval`: Splice `0.10.1` `splice-amulet` DAR + `DSO`/`Validator`/`alice`/`bob`/`carol`
//!   + `AmuletRules`/`OpenMiningRound`/`ExternalPartyAmuletRules`/`ExternalPartyConfigState`
//!   + `bob` `TransferPreapproval` + initial `alice` faucet tap.
//! - `da-registry-local`: unmodified `splice-test-token-v2-1.0.2.dar` + `RegistryAdmin`
//!   + `USDX`/`BONDX` `TokenRules` + initial `alice` (`1000.0 USDX`) & `bob` (`500.0 BONDX`)
//!   + `bob` local preapproval policy (`direct` vs `carol` `offer`).
//! - `oz-cip112`: user-supplied `--dar-dir <path>` OpenZeppelin CIP-112 DAR bundle
//!   + standard test parties (`issuer`, `executor`, `alice`, `bob`).
//!
//! [CANTON-NOTE: INVARIANT] Repeated `preset up` is idempotent (`reused: true`, zero duplicate
//! `TokenRules`/parties — `DG3-05`), never mutates any DAR file bytes (`INV-4`), and fails closed
//! with exit `2` on invalid profile or missing `--dar-dir` for `oz-cip112`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};

use crate::commands::exit_code::{exit_with_message, EXIT_PREFLIGHT};
use crate::commands::supervisor::registry::is_protected_state_dir;

use super::amulet::{
    cmd_faucet, find_optional_active, FLT_AMULET_RULES, FLT_EXT_AMULET_RULES, FLT_EXT_CONFIG_STATE,
    FLT_OPEN_ROUND,
};
use super::client::{
    find_repo_file_by_rel, now_unix_micros, package_map_from_dar, rfc3339_from_micros,
    rfc3339_offset, sha256_file_hex, unique_command_id, TokenClient,
};
use super::decimal::DamlDecimal;
use super::preapproval::{
    cmd_preapproval_cancel, cmd_preapproval_create, find_active_amulet_preapproval,
    load_local_preapproval_store, local_preapprovals_path, upsert_local_preapproval,
    PreapprovalCancelArgs, PreapprovalCreateArgs,
};
use super::v2::{cmd_balance, cmd_create, cmd_mint, default_test_token_dar_path};

/// Persisted preset manifest filename inside the instance state directory.
pub const PRESET_STATE_FILE: &str = "token-preset.json";
/// Schema identifier for `token-preset.json`.
pub const PRESET_STATE_SCHEMA: &str = "canton-rs.token-preset/1";

const DEFAULT_AMULET_DAR_REL: &str = "references/splice/daml/dars/splice-amulet-0.1.25.dar";

/// Supported `canton-rs token preset up --profile` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresetProfile {
    AmuletPreapproval,
    DaRegistryLocal,
    OzCip112,
}

impl PresetProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AmuletPreapproval => "amulet-preapproval",
            Self::DaRegistryLocal => "da-registry-local",
            Self::OzCip112 => "oz-cip112",
        }
    }

    /// Parses a profile name, failing closed with `EXIT_PREFLIGHT` (`2`) on unknown values.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "amulet-preapproval" => Ok(Self::AmuletPreapproval),
            "da-registry-local" => Ok(Self::DaRegistryLocal),
            "oz-cip112" => Ok(Self::OzCip112),
            other => Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "invalid --profile '{other}': expected one of amulet-preapproval, da-registry-local, oz-cip112"
                ),
            )),
        }
    }
}

/// Top-level `canton-rs token preset` CLI arguments.
#[derive(Args, Debug, Clone)]
pub struct PresetArgs {
    #[command(subcommand)]
    pub command: PresetCommand,
}

/// Subcommands under `canton-rs token preset`.
#[derive(Subcommand, Debug, Clone)]
pub enum PresetCommand {
    /// Idempotently bootstrap a CIP-56/CIP-112 local preset profile on a target participant.
    Up(PresetUpArgs),
    /// Show the current preset state, allocated parties, instruments, DAR digests, and preapprovals.
    Status(PresetStatusArgs),
    /// Reset local preset and preapproval policy state cleanly without touching DARs.
    Reset(PresetResetArgs),
}

#[derive(Args, Debug, Clone)]
pub struct PresetUpArgs {
    /// Preset profile: `amulet-preapproval`, `da-registry-local`, or `oz-cip112`.
    #[arg(long)]
    pub profile: String,
    /// Comma-separated user party hints to allocate/reuse (default `alice,bob,carol`).
    #[arg(long, default_value = "alice,bob,carol")]
    pub parties: String,
    /// Directory containing DAR files (required for `oz-cip112`, optional override for other profiles).
    #[arg(long)]
    pub dar_dir: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
pub struct PresetStatusArgs {}

#[derive(Args, Debug, Clone)]
pub struct PresetResetArgs {}

/// Immutable DAR digest entry recorded in preset state (read-only verification of `INV-4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetDarRecord {
    pub path: String,
    pub sha256: String,
    pub package_ids: Vec<String>,
}

/// Persisted preset state stored at `<state_dir>/token-preset.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetState {
    pub schema: String,
    pub profile: String,
    pub ledger_url: String,
    pub scan_url: Option<String>,
    pub admin_party: Option<String>,
    pub rules_cid: Option<String>,
    pub instruments: Vec<String>,
    pub parties: BTreeMap<String, String>,
    pub preapproved_receivers: Vec<String>,
    pub dars: Vec<PresetDarRecord>,
    pub updated_at: String,
}

/// Validates `preset up` arguments before opening network connections (fail-closed exit `2`).
pub fn validate_preset_up_args(
    args: &PresetUpArgs,
) -> Result<(PresetProfile, Vec<String>), String> {
    let profile = PresetProfile::parse(&args.profile)?;
    let parties = parse_party_list(&args.parties)?;
    if profile == PresetProfile::OzCip112 {
        let Some(ref dar_dir) = args.dar_dir else {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "profile 'oz-cip112' requires --dar-dir <path> containing OpenZeppelin CIP-112 DAR files",
            ));
        };
        let dars = collect_sorted_dars(dar_dir)?;
        if dars.is_empty() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "no .dar files found in --dar-dir '{}' for profile 'oz-cip112'",
                    dar_dir.display()
                ),
            ));
        }
    }
    Ok((profile, parties))
}

/// Parses a comma-separated list of party hints, deduplicating while preserving first-seen order.
pub fn parse_party_list(raw: &str) -> Result<Vec<String>, String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    if out.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "--parties must contain at least one non-empty party hint",
        ));
    }
    Ok(out)
}

/// Returns sorted `.dar` files inside `dir`, failing with exit `2` if `dir` is missing/not a directory.
pub fn collect_sorted_dars(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.is_dir() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "--dar-dir '{}' does not exist or is not a directory",
                dir.display()
            ),
        ));
    }
    let mut dars = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("cannot read --dar-dir '{}': {e}", dir.display()),
        )
    })?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("dar") {
            dars.push(path);
        }
    }
    dars.sort();
    Ok(dars)
}

pub fn preset_state_path(state_dir: &Path) -> PathBuf {
    state_dir.join(PRESET_STATE_FILE)
}

pub fn load_preset_state(state_dir: &Path) -> Result<Option<PresetState>, String> {
    let path = preset_state_path(state_dir);
    match fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str(&raw)
            .map(Some)
            .map_err(|e| format!("invalid preset state '{}': {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read '{}': {e}", path.display())),
    }
}

pub fn save_preset_state(state_dir: &Path, state: &PresetState) -> Result<(), String> {
    if is_protected_state_dir(state_dir) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "refusing to write preset state inside protected directory {}",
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
    let payload = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    let target = preset_state_path(state_dir);
    let tmp = state_dir.join(format!(".{PRESET_STATE_FILE}.tmp.{}", std::process::id()));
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

/// Executes `canton-rs token preset up`.
pub fn cmd_preset_up(
    client: &TokenClient,
    args: &PresetUpArgs,
    profile: PresetProfile,
    user_hints: &[String],
) -> Result<Json, String> {
    match profile {
        PresetProfile::DaRegistryLocal => {
            preset_up_da_registry_local(client, user_hints, args.dar_dir.as_deref())
        }
        PresetProfile::AmuletPreapproval => {
            preset_up_amulet_preapproval(client, args, user_hints, args.dar_dir.as_deref())
        }
        PresetProfile::OzCip112 => {
            let dar_dir = args.dar_dir.as_deref().ok_or_else(|| {
                exit_with_message(
                    EXIT_PREFLIGHT,
                    "profile 'oz-cip112' requires --dar-dir <path>",
                )
            })?;
            preset_up_oz_cip112(client, user_hints, dar_dir)
        }
    }
}

/// Executes `canton-rs token preset status`.
pub fn cmd_preset_status(client: &TokenClient) -> Result<Json, String> {
    let state = load_preset_state(&client.state_dir)?;
    let local_store = load_local_preapproval_store(&client.state_dir)?;
    let now = now_unix_micros();

    let mut active_preapprovals: Vec<Json> = Vec::new();
    for entry in local_store.entries.values() {
        if entry.is_active_at(now) {
            let mut row = BTreeMap::new();
            row.insert("backend".to_string(), json!("da-registry-local"));
            row.insert("expires_at".to_string(), json!(entry.expires_at));
            row.insert("instrument".to_string(), json!(entry.instrument));
            row.insert("policy_id".to_string(), json!(entry.policy_id));
            row.insert("provider".to_string(), json!(entry.provider));
            row.insert("receiver".to_string(), json!(entry.receiver));
            active_preapprovals.push(Json::Object(row.into_iter().collect()));
        }
    }

    if let Some(ref st) = state {
        for party_id in st.parties.values() {
            if let Ok(Some(c)) = find_active_amulet_preapproval(client, party_id, None, now) {
                let mut row = BTreeMap::new();
                row.insert("backend".to_string(), json!("amulet"));
                row.insert("contract_id".to_string(), json!(c.contract_id));
                row.insert(
                    "expires_at".to_string(),
                    c.create_argument["expiresAt"].clone(),
                );
                row.insert(
                    "provider".to_string(),
                    c.create_argument["provider"].clone(),
                );
                row.insert("receiver".to_string(), json!(party_id));
                active_preapprovals.push(Json::Object(row.into_iter().collect()));
            }
        }
    }

    let mut out = BTreeMap::new();
    out.insert("action".to_string(), json!("preset status"));
    out.insert("active".to_string(), json!(state.is_some()));
    out.insert(
        "ledger_url".to_string(),
        json!(format!(
            "http://{}:{}",
            client.ledger.host, client.ledger.port
        )),
    );
    out.insert("preapprovals".to_string(), Json::Array(active_preapprovals));
    if let Some(st) = state {
        out.insert("admin_party".to_string(), json!(st.admin_party));
        out.insert(
            "dars".to_string(),
            serde_json::to_value(&st.dars).map_err(|e| e.to_string())?,
        );
        out.insert("instruments".to_string(), json!(st.instruments));
        out.insert("parties".to_string(), json!(st.parties));
        out.insert("profile".to_string(), json!(st.profile));
        out.insert("rules_cid".to_string(), json!(st.rules_cid));
        out.insert("scan_url".to_string(), json!(st.scan_url));
        out.insert("updated_at".to_string(), json!(st.updated_at));
    } else {
        out.insert("profile".to_string(), Json::Null);
    }
    Ok(Json::Object(out.into_iter().collect()))
}

/// Executes `canton-rs token preset reset`.
pub fn cmd_preset_reset(client: &TokenClient, _args: &PresetResetArgs) -> Result<Json, String> {
    let existing = load_preset_state(&client.state_dir)?;
    let previous_profile = existing.as_ref().map(|s| s.profile.clone());

    // Best-effort cancellation of active on-ledger Amulet preapprovals created by the preset.
    let mut cancelled_on_ledger = Vec::new();
    if let Some(ref st) = existing {
        if st.profile == PresetProfile::AmuletPreapproval.as_str() {
            for recv in &st.preapproved_receivers {
                let cancel_args = PreapprovalCancelArgs {
                    receiver: recv.clone(),
                    actor: None,
                    instrument: Some("Amulet".to_string()),
                    dso: st.admin_party.clone(),
                };
                if cmd_preapproval_cancel(client, &cancel_args).is_ok() {
                    cancelled_on_ledger.push(recv.clone());
                }
            }
        }
    }

    let preset_file = preset_state_path(&client.state_dir);
    let preapproval_file = local_preapprovals_path(&client.state_dir);
    let mut removed_files = Vec::new();
    for path in [&preset_file, &preapproval_file] {
        if path.exists() {
            fs::remove_file(path)
                .map_err(|e| format!("cannot remove '{}': {e}", path.display()))?;
            removed_files.push(path.display().to_string());
        }
    }

    let mut out = BTreeMap::new();
    out.insert("action".to_string(), json!("preset reset"));
    out.insert(
        "cancelled_on_ledger".to_string(),
        json!(cancelled_on_ledger),
    );
    out.insert("previous_profile".to_string(), json!(previous_profile));
    out.insert("removed_files".to_string(), json!(removed_files));
    out.insert("reset".to_string(), json!(true));
    Ok(Json::Object(out.into_iter().collect()))
}

fn preset_up_da_registry_local(
    client: &TokenClient,
    user_hints: &[String],
    dar_dir: Option<&Path>,
) -> Result<Json, String> {
    let dar_path =
        resolve_profile_dar(dar_dir, "splice-test-token-v2", default_test_token_dar_path)?;
    let dar_sha = sha256_file_hex(&dar_path)?;
    let pkg_map = package_map_from_dar(&dar_path)?;
    let mut pkg_ids: Vec<String> = pkg_map.values().cloned().collect();
    pkg_ids.sort();

    let (admin_party, admin_reused) = client.ensure_party("RegistryAdmin")?;
    let mut all_parties_reused = admin_reused;
    let mut parties = BTreeMap::new();
    parties.insert("RegistryAdmin".to_string(), admin_party.clone());
    let mut ordered_users = Vec::with_capacity(user_hints.len());
    for hint in user_hints {
        let (party_id, reused) = client.ensure_party(hint)?;
        all_parties_reused &= reused;
        parties.insert(hint.clone(), party_id.clone());
        ordered_users.push((hint.clone(), party_id));
    }

    let created_usdx = cmd_create(client, "USDX", &admin_party, Some(&dar_path))?;
    let rules_reused = created_usdx["reused_rules"].as_bool().unwrap_or(false);
    let rules_cid = created_usdx["rules_cid"]
        .as_str()
        .map(String::from)
        .ok_or_else(|| format!("missing rules_cid from token create: {created_usdx}"))?;
    let _created_bondx = cmd_create(client, "BONDX", &admin_party, Some(&dar_path))?;

    let mut initial_mints = BTreeMap::new();
    let mut any_minted = false;
    if let Some((first_hint, first_party)) = ordered_users.first() {
        if current_total_balance(client, first_party, "USDX")? == DamlDecimal::ZERO {
            cmd_mint(
                client,
                "USDX",
                first_party,
                "1000.0",
                Some(&admin_party),
                Some(&dar_path),
            )?;
            any_minted = true;
        }
        initial_mints.insert(format!("{first_hint}:USDX"), "1000.0".to_string());
    }
    if let Some((second_hint, second_party)) = ordered_users.get(1) {
        if current_total_balance(client, second_party, "BONDX")? == DamlDecimal::ZERO {
            cmd_mint(
                client,
                "BONDX",
                second_party,
                "500.0",
                Some(&admin_party),
                Some(&dar_path),
            )?;
            any_minted = true;
        }
        initial_mints.insert(format!("{second_hint}:BONDX"), "500.0".to_string());
    }

    let now = now_unix_micros();
    let mut preapproved_receivers = Vec::new();
    let mut preapproval_reused = true;
    if let Some((_, second_party)) = ordered_users.get(1) {
        let (_, reused_pre) = upsert_local_preapproval(
            &client.state_dir,
            second_party,
            &admin_party,
            None,
            86_400,
            now,
        )?;
        preapproval_reused = reused_pre;
        preapproved_receivers.push(second_party.clone());
    }

    let prev = load_preset_state(&client.state_dir)?;
    let prev_same_profile = prev
        .as_ref()
        .is_some_and(|p| p.profile == PresetProfile::DaRegistryLocal.as_str());
    let reused = prev_same_profile
        && all_parties_reused
        && rules_reused
        && !any_minted
        && preapproval_reused;

    let dar_record = PresetDarRecord {
        path: dar_path.display().to_string(),
        sha256: dar_sha,
        package_ids: pkg_ids,
    };
    let state = PresetState {
        schema: PRESET_STATE_SCHEMA.to_string(),
        profile: PresetProfile::DaRegistryLocal.as_str().to_string(),
        ledger_url: format!("http://{}:{}", client.ledger.host, client.ledger.port),
        scan_url: client
            .scan
            .as_ref()
            .map(|s| format!("http://{}:{}{}", s.host, s.port, s.prefix)),
        admin_party: Some(admin_party.clone()),
        rules_cid: Some(rules_cid.clone()),
        instruments: vec!["USDX".to_string(), "BONDX".to_string()],
        parties: parties.clone(),
        preapproved_receivers: preapproved_receivers.clone(),
        dars: vec![dar_record.clone()],
        updated_at: rfc3339_from_micros(now),
    };
    save_preset_state(&client.state_dir, &state)?;

    let mut out = BTreeMap::new();
    out.insert("action".to_string(), json!("preset up"));
    out.insert("admin_party".to_string(), json!(admin_party));
    out.insert("dars".to_string(), json!([dar_record]));
    out.insert("initial_mints".to_string(), json!(initial_mints));
    out.insert("instruments".to_string(), json!(["USDX", "BONDX"]));
    out.insert("parties".to_string(), json!(parties));
    out.insert(
        "preapproved_receivers".to_string(),
        json!(preapproved_receivers),
    );
    out.insert(
        "profile".to_string(),
        json!(PresetProfile::DaRegistryLocal.as_str()),
    );
    out.insert("reused".to_string(), json!(reused));
    out.insert("rules_cid".to_string(), json!(rules_cid));
    Ok(Json::Object(out.into_iter().collect()))
}

fn preset_up_amulet_preapproval(
    client: &TokenClient,
    _args: &PresetUpArgs,
    user_hints: &[String],
    dar_dir: Option<&Path>,
) -> Result<Json, String> {
    let dar_path = resolve_profile_dar(dar_dir, "splice-amulet", || {
        find_repo_file_by_rel(DEFAULT_AMULET_DAR_REL)
    })?;
    let dar_sha = sha256_file_hex(&dar_path)?;
    client.upload_dar(&dar_path)?;
    let pkg_map = package_map_from_dar(&dar_path)?;
    let amulet_pkg = pkg_map
        .get("splice-amulet")
        .cloned()
        .ok_or_else(|| format!("DAR '{}' lacks splice-amulet", dar_path.display()))?;
    let mut pkg_ids: Vec<String> = pkg_map.values().cloned().collect();
    pkg_ids.sort();

    let (dso_party, dso_reused) = client.ensure_party("DSO")?;
    let (validator_party, val_reused) = client.ensure_party("Validator")?;
    let mut all_parties_reused = dso_reused && val_reused;
    let mut parties = BTreeMap::new();
    parties.insert("DSO".to_string(), dso_party.clone());
    parties.insert("Validator".to_string(), validator_party.clone());
    let mut ordered_users = Vec::with_capacity(user_hints.len());
    for hint in user_hints {
        let (party_id, reused) = client.ensure_party(hint)?;
        all_parties_reused &= reused;
        parties.insert(hint.clone(), party_id.clone());
        ordered_users.push((hint.clone(), party_id));
    }

    let mut contracts_reused = true;
    let rules_cid =
        if let Some(existing) = find_optional_active(client, Some(&dso_party), FLT_AMULET_RULES)? {
            existing.contract_id
        } else {
            contracts_reused = false;
            let sync_id = client
                .connected_synchronizer_id()
                .unwrap_or_else(|| "global-domain::12200000".to_string());
            let create_arg = amulet_rules_create_arg(&dso_party, &sync_id);
            let tmpl = format!("{amulet_pkg}:Splice.AmuletRules:AmuletRules");
            let tx = client.submit_tx(
                &unique_command_id("preset-amulet-rules"),
                std::slice::from_ref(&dso_party),
                &[],
                vec![json!({
                    "CreateCommand": {
                        "templateId": tmpl,
                        "createArguments": create_arg
                    }
                })],
                &[],
            )?;
            first_created_cid_in_tx(&tx)
                .ok_or_else(|| format!("AmuletRules create returned no CreatedEvent: {tx}"))?
        };

    let has_round = find_optional_active(client, Some(&dso_party), FLT_OPEN_ROUND)?.is_some();
    if !has_round {
        contracts_reused = false;
        let tmpl = format!("{amulet_pkg}:Splice.Round:OpenMiningRound");
        let round_arg = open_mining_round_create_arg(&dso_party);
        client.submit_tx(
            &unique_command_id("preset-open-round"),
            std::slice::from_ref(&dso_party),
            &[],
            vec![json!({
                "CreateCommand": {
                    "templateId": tmpl,
                    "createArguments": round_arg
                }
            })],
            &[],
        )?;
    }

    let has_cfg = find_optional_active(client, Some(&dso_party), FLT_EXT_CONFIG_STATE)?.is_some();
    if !has_cfg {
        contracts_reused = false;
        let sync_id = client
            .connected_synchronizer_id()
            .unwrap_or_else(|| "global-domain::12200000".to_string());
        let tmpl = format!("{amulet_pkg}:Splice.ExternalPartyConfigState:ExternalPartyConfigState");
        let cfg_arg = external_party_config_state_create_arg(&dso_party, &sync_id);
        client.submit_tx(
            &unique_command_id("preset-ext-config-state"),
            std::slice::from_ref(&dso_party),
            &[],
            vec![json!({
                "CreateCommand": {
                    "templateId": tmpl,
                    "createArguments": cfg_arg
                }
            })],
            &[],
        )?;
    }

    if find_optional_active(client, Some(&dso_party), FLT_EXT_AMULET_RULES)?.is_none() {
        contracts_reused = false;
        let tmpl = format!("{amulet_pkg}:Splice.ExternalPartyAmuletRules:ExternalPartyAmuletRules");
        client.submit_tx(
            &unique_command_id("preset-ext-amulet-rules"),
            std::slice::from_ref(&dso_party),
            &[],
            vec![json!({
                "CreateCommand": {
                    "templateId": tmpl,
                    "createArguments": { "dso": dso_party }
                }
            })],
            &[],
        )?;
    }

    let now = now_unix_micros();
    let mut preapproved_receivers = Vec::new();
    let mut preapproval_reused = true;
    if let Some((_, second_party)) = ordered_users.get(1) {
        if find_active_amulet_preapproval(client, second_party, Some(&dso_party), now)?.is_none() {
            let create_pre = PreapprovalCreateArgs {
                receiver: second_party.clone(),
                provider: Some(validator_party),
                expires_secs: 86_400,
                instrument: Some("Amulet".to_string()),
                dso: Some(dso_party.clone()),
            };
            cmd_preapproval_create(client, &create_pre)?;
            preapproval_reused = false;
        }
        preapproved_receivers.push(second_party.clone());
    }

    let mut any_tapped = false;
    if let Some((_, first_party)) = ordered_users.first() {
        if current_total_balance(client, first_party, "Amulet")? == DamlDecimal::ZERO {
            cmd_faucet(
                client,
                first_party,
                "100.0",
                Some(&dso_party),
                Some(&dar_path),
            )?;
            any_tapped = true;
        }
    }

    let prev = load_preset_state(&client.state_dir)?;
    let prev_same_profile = prev
        .as_ref()
        .is_some_and(|p| p.profile == PresetProfile::AmuletPreapproval.as_str());
    let reused = prev_same_profile
        && all_parties_reused
        && contracts_reused
        && preapproval_reused
        && !any_tapped;

    let dar_record = PresetDarRecord {
        path: dar_path.display().to_string(),
        sha256: dar_sha,
        package_ids: pkg_ids,
    };
    let state = PresetState {
        schema: PRESET_STATE_SCHEMA.to_string(),
        profile: PresetProfile::AmuletPreapproval.as_str().to_string(),
        ledger_url: format!("http://{}:{}", client.ledger.host, client.ledger.port),
        scan_url: client
            .scan
            .as_ref()
            .map(|s| format!("http://{}:{}{}", s.host, s.port, s.prefix)),
        admin_party: Some(dso_party.clone()),
        rules_cid: Some(rules_cid.clone()),
        instruments: vec!["Amulet".to_string()],
        parties: parties.clone(),
        preapproved_receivers: preapproved_receivers.clone(),
        dars: vec![dar_record.clone()],
        updated_at: rfc3339_from_micros(now),
    };
    save_preset_state(&client.state_dir, &state)?;

    let mut out = BTreeMap::new();
    out.insert("action".to_string(), json!("preset up"));
    out.insert("admin_party".to_string(), json!(dso_party));
    out.insert("dars".to_string(), json!([dar_record]));
    out.insert("instruments".to_string(), json!(["Amulet"]));
    out.insert("parties".to_string(), json!(parties));
    out.insert(
        "preapproved_receivers".to_string(),
        json!(preapproved_receivers),
    );
    out.insert(
        "profile".to_string(),
        json!(PresetProfile::AmuletPreapproval.as_str()),
    );
    out.insert("reused".to_string(), json!(reused));
    out.insert("rules_cid".to_string(), json!(rules_cid));
    Ok(Json::Object(out.into_iter().collect()))
}

fn preset_up_oz_cip112(
    client: &TokenClient,
    user_hints: &[String],
    dar_dir: &Path,
) -> Result<Json, String> {
    let dar_paths = collect_sorted_dars(dar_dir)?;
    if dar_paths.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "no .dar files found in --dar-dir '{}' for profile 'oz-cip112'",
                dar_dir.display()
            ),
        ));
    }

    let mut dar_records = Vec::with_capacity(dar_paths.len());
    let mut all_uploaded_pkg_ids = BTreeSet::new();
    for dar in &dar_paths {
        let sha = sha256_file_hex(dar)?;
        let pkg_map = package_map_from_dar(dar)?;
        client.upload_dar(dar)?;
        let mut pkg_ids: Vec<String> = pkg_map.values().cloned().collect();
        pkg_ids.sort();
        for id in &pkg_ids {
            all_uploaded_pkg_ids.insert(id.clone());
        }
        dar_records.push(PresetDarRecord {
            path: dar.display().to_string(),
            sha256: sha,
            package_ids: pkg_ids,
        });
    }

    let loaded = client.list_packages()?;
    let loaded_set: BTreeSet<String> = loaded.into_iter().collect();
    for pkg_id in &all_uploaded_pkg_ids {
        if !loaded_set.contains(pkg_id) {
            return Err(format!(
                "uploaded package '{pkg_id}' missing from /v2/packages"
            ));
        }
    }
    let check_ids: Vec<String> = all_uploaded_pkg_ids.into_iter().collect();
    let vetted = client.list_vetted_packages(&check_ids).unwrap_or_default();

    let mut hints = vec!["issuer".to_string(), "executor".to_string()];
    for h in user_hints {
        if !hints.iter().any(|existing| existing == h) {
            hints.push(h.clone());
        }
    }
    let mut all_parties_reused = true;
    let mut parties = BTreeMap::new();
    for hint in &hints {
        let (party_id, reused) = client.ensure_party(hint)?;
        all_parties_reused &= reused;
        parties.insert(hint.clone(), party_id);
    }

    let prev = load_preset_state(&client.state_dir)?;
    let reused = prev.as_ref().is_some_and(|p| {
        p.profile == PresetProfile::OzCip112.as_str() && p.dars == dar_records && all_parties_reused
    });

    let now = now_unix_micros();
    let admin_party = parties.get("issuer").cloned();
    let state = PresetState {
        schema: PRESET_STATE_SCHEMA.to_string(),
        profile: PresetProfile::OzCip112.as_str().to_string(),
        ledger_url: format!("http://{}:{}", client.ledger.host, client.ledger.port),
        scan_url: client
            .scan
            .as_ref()
            .map(|s| format!("http://{}:{}{}", s.host, s.port, s.prefix)),
        admin_party: admin_party.clone(),
        rules_cid: None,
        instruments: Vec::new(),
        parties: parties.clone(),
        preapproved_receivers: Vec::new(),
        dars: dar_records.clone(),
        updated_at: rfc3339_from_micros(now),
    };
    save_preset_state(&client.state_dir, &state)?;

    let mut out = BTreeMap::new();
    out.insert("action".to_string(), json!("preset up"));
    out.insert("admin_party".to_string(), json!(admin_party));
    out.insert("dars".to_string(), json!(dar_records));
    out.insert("parties".to_string(), json!(parties));
    out.insert(
        "profile".to_string(),
        json!(PresetProfile::OzCip112.as_str()),
    );
    out.insert("reused".to_string(), json!(reused));
    out.insert("vetted_count".to_string(), json!(vetted.len()));
    Ok(Json::Object(out.into_iter().collect()))
}

fn resolve_profile_dar<F>(
    dar_dir: Option<&Path>,
    name_prefix: &str,
    default_finder: F,
) -> Result<PathBuf, String>
where
    F: FnOnce() -> Option<PathBuf>,
{
    if let Some(dir) = dar_dir {
        let dars = collect_sorted_dars(dir)?;
        if let Some(best) = select_highest_version_dar(&dars, name_prefix) {
            return Ok(best);
        }
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "no '{name_prefix}-<version>.dar' found in --dar-dir '{}'",
                dir.display()
            ),
        ));
    }
    default_finder().ok_or_else(|| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("cannot locate default '{name_prefix}' DAR (pass --dar-dir <path>)"),
        )
    })
}

/// Selects the highest semantic-version `<name_prefix>-<major>.<minor>.<patch>.dar` from `dars`.
///
/// Rejects sibling packages sharing a prefix (e.g. `splice-amulet-name-service-*` when searching
/// for `splice-amulet`) by requiring the version segment after `<name_prefix>-` to start with a digit.
fn select_highest_version_dar(dars: &[PathBuf], name_prefix: &str) -> Option<PathBuf> {
    let prefix = format!("{name_prefix}-");
    let mut candidates: Vec<(Vec<u64>, PathBuf)> = Vec::new();
    for path in dars {
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(rest) = fname.strip_prefix(&prefix) else {
            continue;
        };
        let Some(ver_str) = rest.strip_suffix(".dar") else {
            continue;
        };
        if !ver_str.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            continue;
        }
        let ver_parts: Vec<u64> = ver_str
            .split('.')
            .map(|seg| seg.parse::<u64>().unwrap_or(0))
            .collect();
        candidates.push((ver_parts, path.clone()));
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    candidates.into_iter().last().map(|(_, p)| p)
}

fn current_total_balance(
    client: &TokenClient,
    party: &str,
    instrument: &str,
) -> Result<DamlDecimal, String> {
    let bal = cmd_balance(client, party, Some(instrument))?;
    let mut sum = DamlDecimal::ZERO;
    if let Some(rows) = bal["balances"].as_array() {
        for r in rows {
            if let Some(t) = r["total"].as_str() {
                sum = sum.checked_add(DamlDecimal::parse(t)?)?;
            }
        }
    }
    Ok(sum)
}

fn first_created_cid_in_tx(tx: &Json) -> Option<String> {
    tx["events"]
        .as_array()?
        .iter()
        .find_map(|ev| ev["CreatedEvent"]["contractId"].as_str().map(String::from))
}

/// Builds a canonical DevNet `Splice.AmuletRules:AmuletRules` createArgument for local preset bootstrap.
fn amulet_rules_create_arg(dso_party: &str, sync_id: &str) -> Json {
    json!({
        "dso": dso_party,
        "configSchedule": {
            "initialValue": {
                "transferConfig": {
                    "createFee": { "fee": "0.0000000000" },
                    "holdingFee": { "rate": "0.0000190259" },
                    "transferFee": { "initialRate": "0.0000000000", "steps": [] },
                    "lockHolderFee": { "fee": "0.0000000000" },
                    "extraFeaturedAppRewardAmount": "1.0000000000",
                    "maxNumInputs": "100",
                    "maxNumOutputs": "100",
                    "maxNumLockHolders": "50",
                    "tokenStandardMaxTTL": null
                },
                "issuanceCurve": {
                    "initialValue": {
                        "amuletToIssuePerYear": "40000000000.0000000000",
                        "validatorRewardPercentage": "0.0500000000",
                        "appRewardPercentage": "0.1500000000",
                        "validatorRewardCap": "0.2000000000",
                        "featuredAppRewardCap": "100.0000000000",
                        "unfeaturedAppRewardCap": "0.6000000000",
                        "optValidatorFaucetCap": "2.8500000000",
                        "optDevelopmentFundPercentage": null
                    },
                    "futureValues": []
                },
                "decentralizedSynchronizer": {
                    "requiredSynchronizers": { "map": [[sync_id, {}]] },
                    "activeSynchronizer": sync_id,
                    "fees": {
                        "baseRateTrafficLimits": {
                            "burstAmount": "400000",
                            "burstWindow": { "microseconds": "1200000000" }
                        },
                        "extraTrafficPrice": "16.6700000000",
                        "readVsWriteScalingFactor": "4",
                        "minTopupAmount": "200000"
                    }
                },
                "tickDuration": { "microseconds": "600000000" },
                "packageConfig": {
                    "amulet": "0.1.25",
                    "amuletNameService": "0.1.26",
                    "dsoGovernance": "0.1.31",
                    "validatorLifecycle": "0.1.10",
                    "wallet": "0.1.26",
                    "walletPayments": "0.1.25"
                },
                "transferPreapprovalFee": null,
                "featuredAppActivityMarkerAmount": "1.0000000000",
                "optDevelopmentFundManager": null,
                "externalPartyConfigStateTickDuration": null,
                "rewardConfig": {
                    "mintingVersion": "RewardVersion_FeaturedAppMarkers",
                    "dryRunVersion": "RewardVersion_TrafficBasedAppRewards",
                    "batchSize": "100",
                    "rewardCouponTimeToLive": { "microseconds": "129600000000" },
                    "appRewardCouponThreshold": "0.5000000000",
                    "extraFeaturedAssetActivityWeight": null,
                    "maxExtraFeaturedAssetActivityWeightPerAsset": null,
                    "dsoAppActivityWeight": null
                },
                "transferPreapprovalBaseDuration": null,
                "developmentFundManagerBlacklist": null,
                "minDevelopmentFundMintingDelay": null,
                "amuletSwitchOverTimes": null,
                "governanceLockConfig": null
            },
            "futureValues": []
        },
        "isDevNet": true,
        "contractStateSchemaVersion": null
    })
}

/// Builds a deterministic `Splice.Round:OpenMiningRound` createArgument (round 0, open now).
fn open_mining_round_create_arg(dso_party: &str) -> Json {
    json!({
        "dso": dso_party,
        "round": { "number": "0" },
        "amuletPrice": "1.0000000000",
        "opensAt": rfc3339_offset(-60),
        "targetClosesAt": rfc3339_offset(86_400),
        "issuingFor": { "microseconds": "0" },
        "transferConfigUsd": {
            "createFee": { "fee": "0.0000000000" },
            "holdingFee": { "rate": "0.0000190259" },
            "transferFee": { "initialRate": "0.0000000000", "steps": [] },
            "lockHolderFee": { "fee": "0.0000000000" },
            "extraFeaturedAppRewardAmount": "1.0000000000",
            "maxNumInputs": "100",
            "maxNumOutputs": "100",
            "maxNumLockHolders": "50",
            "tokenStandardMaxTTL": null
        },
        "issuanceConfig": {
            "amuletToIssuePerYear": "40000000000.0000000000",
            "validatorRewardPercentage": "0.0500000000",
            "appRewardPercentage": "0.1500000000",
            "validatorRewardCap": "0.2000000000",
            "featuredAppRewardCap": "100.0000000000",
            "unfeaturedAppRewardCap": "0.6000000000",
            "optValidatorFaucetCap": "2.8500000000",
            "optDevelopmentFundPercentage": null
        },
        "tickDuration": { "microseconds": "600000000" },
        "trafficPrice": "16.6700000000",
        "rewardConfig": {
            "mintingVersion": "RewardVersion_FeaturedAppMarkers",
            "dryRunVersion": "RewardVersion_TrafficBasedAppRewards",
            "batchSize": "100",
            "rewardCouponTimeToLive": { "microseconds": "129600000000" },
            "appRewardCouponThreshold": "0.5000000000",
            "extraFeaturedAssetActivityWeight": null,
            "maxExtraFeaturedAssetActivityWeightPerAsset": null,
            "dsoAppActivityWeight": null
        }
    })
}

/// Builds a deterministic `Splice.ExternalPartyConfigState:ExternalPartyConfigState` createArgument.
fn external_party_config_state_create_arg(dso_party: &str, sync_id: &str) -> Json {
    json!({
        "dso": dso_party,
        "holdingFeesOpenRoundNumber": { "number": "0" },
        "amuletPrice": "1.0000000000",
        "transferConfig": {
            "holdingFee": { "rate": "0.0000190259" },
            "maxNumInputs": "100",
            "maxNumOutputs": "100",
            "maxNumLockHolders": "50",
            "tokenStandardMaxTTL": null
        },
        "targetArchiveAfter": rfc3339_offset(172_800),
        "rewardCalculationVersion": "RewardVersion_FeaturedAppMarkers",
        "amuletSwitchOverTimes": null,
        "governanceLockConfig": null,
        "trafficPrice": "16.6700000000",
        "supportedSynchronizerIds": [sync_id],
        "minTrafficTopupAmount": "200000"
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::commands::exit_code::decode_exit;

    use super::{
        load_preset_state, parse_party_list, save_preset_state, select_highest_version_dar,
        validate_preset_up_args, PresetDarRecord, PresetProfile, PresetState, PresetUpArgs,
        PRESET_STATE_SCHEMA,
    };

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("crs-preset-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir temp dir");
        dir
    }

    #[test]
    fn profile_validation_fails_closed_with_exit_2() {
        assert_eq!(
            PresetProfile::parse("amulet-preapproval").expect("amulet"),
            PresetProfile::AmuletPreapproval
        );
        assert_eq!(
            PresetProfile::parse("da-registry-local").expect("da"),
            PresetProfile::DaRegistryLocal
        );
        assert_eq!(
            PresetProfile::parse("oz-cip112").expect("oz"),
            PresetProfile::OzCip112
        );

        let err = PresetProfile::parse("unknown-profile").expect_err("must reject invalid profile");
        assert_eq!(decode_exit(&err).0, 2);

        let oz_missing_dir = PresetUpArgs {
            profile: "oz-cip112".to_string(),
            parties: "alice,bob".to_string(),
            dar_dir: None,
        };
        let err2 = validate_preset_up_args(&oz_missing_dir).expect_err("oz requires --dar-dir");
        assert_eq!(decode_exit(&err2).0, 2);
    }

    #[test]
    fn party_list_deduplicates_preserving_order() {
        let list = parse_party_list("alice, bob, alice, carol, ").expect("parse parties");
        assert_eq!(list, vec!["alice", "bob", "carol"]);
        let err = parse_party_list(" , , ").expect_err("empty party list rejected");
        assert_eq!(decode_exit(&err).0, 2);
    }

    #[test]
    fn preset_state_manifest_persists_deterministically() {
        let dir = temp_dir("manifest");
        let mut parties = BTreeMap::new();
        parties.insert(
            "RegistryAdmin".to_string(),
            "RegistryAdmin::122000".to_string(),
        );
        parties.insert("alice".to_string(), "alice::122001".to_string());
        let st = PresetState {
            schema: PRESET_STATE_SCHEMA.to_string(),
            profile: "da-registry-local".to_string(),
            ledger_url: "http://127.0.0.1:35000".to_string(),
            scan_url: None,
            admin_party: Some("RegistryAdmin::122000".to_string()),
            rules_cid: Some("00rules".to_string()),
            instruments: vec!["USDX".to_string(), "BONDX".to_string()],
            parties,
            preapproved_receivers: vec!["bob::122002".to_string()],
            dars: vec![PresetDarRecord {
                path: "/tmp/test.dar".to_string(),
                sha256: "deadbeef".to_string(),
                package_ids: vec!["pkg1".to_string()],
            }],
            updated_at: "2026-11-27T00:00:00Z".to_string(),
        };
        save_preset_state(&dir, &st).expect("save preset state");
        let loaded = load_preset_state(&dir)
            .expect("load preset state")
            .expect("present");
        assert_eq!(loaded, st);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn select_highest_version_dar_picks_semver_and_excludes_sibling_prefix() {
        let dars = vec![
            PathBuf::from("/dars/splice-amulet-0.1.9.dar"),
            PathBuf::from("/dars/splice-amulet-0.1.25.dar"),
            PathBuf::from("/dars/splice-amulet-name-service-0.1.26.dar"),
        ];
        let picked = select_highest_version_dar(&dars, "splice-amulet").expect("picked");
        assert_eq!(picked, PathBuf::from("/dars/splice-amulet-0.1.25.dar"));
    }
}
