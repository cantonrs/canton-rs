//! Daml Script runner (`canton-rs script`) (G10, AT-K06, S-SCRIPT-002).
//!
//! Runs a `Script a` of a compiled `.dar` the way `daml script --dar <DAR> --script-name <Module:Name>` does:
//! - `--ide-ledger`: on the in-memory IDE ledger of [`lf_eval::script::ScriptHost`] (static time from the epoch), the same ledger the official
//!   runner's `--ide-ledger --static-time` uses (checked against its recorded outputs, `tests/oracle/script-host`);
//! - `--ledger-host`/`--ledger-port`: against a participant's JSON Ledger API v2 (see [`crate::commands::script_remote`]).
//!
//! The result is written as `daml script --output-file` writes it (compact JSON); an exception the script does not catch ends the run with
//! the official runner's message and a non-zero exit.
//!
//! [CANTON-NOTE: WHY] This command used to answer a fixed list of scenario names (`createOk`, `splitOk`, ...) from a hard-coded ledger model
//! whatever the DAR contained, and to evaluate any other name as a plain value: a script that did not exist "succeeded". It now runs
//! only what the DAR defines.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use clap::Args;

use crate::commands::simulate::canonicalize_json;
use crate::commands::supervisor::creds::{resolve_explicit_token, ExplicitTokenArgs};

#[path = "script_cost_report.rs"]
pub mod cost_report;

#[derive(Args, Debug)]
pub struct ScriptArgs {
    /// Path to the compiled `.dar` archive file (`--dar`).
    #[arg(long)]
    pub dar: String,

    /// The script to run, `Module:Name` (`--script-name`).
    #[arg(long)]
    pub script_name: String,

    /// Run on the in-memory IDE ledger (`--ide-ledger`).
    #[arg(long, default_value_t = false, conflicts_with = "ledger_host")]
    pub ide_ledger: bool,

    /// Run against the JSON Ledger API v2 of a participant at this host.
    #[arg(long, requires = "ledger_port")]
    pub ledger_host: Option<String>,

    /// The port of that JSON Ledger API.
    #[arg(long, requires = "ledger_host")]
    pub ledger_port: Option<u16>,

    /// The user the commands are submitted as on a remote ledger (`userId` of the JSON API).
    #[arg(long, default_value = "participant_admin")]
    pub user_id: String,

    /// Read bearer JWT from a file path for remote ledger calls (mutually exclusive with `--token-env`).
    #[arg(long)]
    pub token_file: Option<PathBuf>,

    /// Read bearer JWT from an environment variable for remote ledger calls (mutually exclusive with `--token-file`).
    #[arg(long)]
    pub token_env: Option<String>,

    /// Accepted for compatibility with `daml script`: the IDE ledger always runs on static time from the epoch.
    #[arg(long, default_value_t = false)]
    pub static_time: bool,

    /// Write the script's result here as compact JSON (`--output-file`).
    #[arg(long)]
    pub output_file: Option<String>,

    /// Estimate per-submission traffic cost via `/v2/interactive-submission/prepare` before each submission (`S-SIM-005`).
    #[arg(long, default_value_t = false)]
    pub cost_report: bool,

    /// Output format for `--cost-report` (`text` or `json`, default: `text`).
    #[arg(long, value_enum)]
    pub cost_report_format: Option<cost_report::CostReportFormatArg>,

    /// Write the cost report to a dedicated file path (must differ from `--output-file`); prints to stderr when omitted.
    #[arg(long)]
    pub cost_report_file: Option<String>,
}

/// Runs a single `Script a` on a fresh in-memory IDE ledger (`--ide-ledger`, static time from the
/// epoch) and encodes its result as Daml-LF script JSON (`daml script --output-file` format).
///
/// [CANTON-NOTE: INVARIANT] Each invocation constructs a fresh [`lf_eval::script::ScriptHost`] and
/// per-call [`lf_eval::typed_json::Types`] (`!Sync` due to internal `Cell<bool>`), so parallel
/// workers sharing `&lf_eval::World` are strictly isolated (`S-SIM-008`, `TE-A2`).
pub fn run_ide_script_value(
    world: &lf_eval::World,
    module: &str,
    name: &str,
) -> Result<serde_json::Value, String> {
    let result = lf_eval::script::ScriptHost::new(world).run(module, name);
    encode_script_outcome(world, module, name, result)
}

/// Per-contract access and stakeholder telemetry observed during one isolated IDE-ledger script (`S-DIAG-001`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptContractDiag {
    pub actors: BTreeSet<String>,
    pub choice_observers: BTreeSet<String>,
    pub consuming_count: u64,
    pub contract_id: String,
    pub created_count: u64,
    pub fetch_count: u64,
    pub non_consuming_count: u64,
    pub observers: BTreeSet<String>,
    pub signatories: BTreeSet<String>,
    pub template_id: String,
}

/// Per-key access telemetry observed during one isolated IDE-ledger script (`S-DIAG-001`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptKeyAccessDiag {
    pub access_count: u64,
    pub key_repr: String,
    pub sample_contract_id: String,
    pub template_id: String,
}

/// Read-only IDE-ledger telemetry extracted from one isolated [`lf_eval::script::ScriptHost`] run (`S-DIAG-001`).
///
/// [CANTON-NOTE: INVARIANT] Contains zero topology or Sequencer traffic figures (`DG1-05`, `INV-2`);
/// only contract accesses, key accesses, and stakeholder/observer sets observed on the IDE ledger.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptIdeDiagnostics {
    pub contracts: BTreeMap<String, ScriptContractDiag>,
    pub key_accesses: BTreeMap<(String, String), ScriptKeyAccessDiag>,
    pub known_parties: BTreeSet<String>,
}

/// Runs a single `Script a` on a fresh isolated IDE ledger and extracts read-only contract access,
/// key access, and stakeholder/observer telemetry for `canton-rs test --diagnose` (`S-DIAG-001`).
///
/// [CANTON-NOTE: INVARIANT] Preserves 100% per-script isolation (`TE-A2`) and identical evaluation
/// semantics to [`run_ide_script_value`].
pub fn run_ide_script_value_with_diag(
    world: &lf_eval::World,
    module: &str,
    name: &str,
) -> (Result<serde_json::Value, String>, ScriptIdeDiagnostics) {
    let mut host = lf_eval::script::ScriptHost::new(world);
    let result = host.run(module, name);
    let diag = extract_script_ide_diagnostics(&host);
    let encoded = encode_script_outcome(world, module, name, result);
    (encoded, diag)
}

fn canonical_key_repr(value: &lf_eval::Value) -> String {
    let json_val = canonicalize_json(lf_eval::script::result_json(value));
    json_val.to_string()
}

fn populate_contract_metadata(entry: &mut ScriptContractDiag, contract: &lf_eval::Contract) {
    if entry.template_id.is_empty() {
        entry.template_id = contract.template_id.clone();
    }
    entry
        .signatories
        .extend(contract.signatories.iter().cloned());
    entry.observers.extend(contract.observers.iter().cloned());
}

fn extract_script_ide_diagnostics(host: &lf_eval::script::ScriptHost<'_>) -> ScriptIdeDiagnostics {
    let mut diag = ScriptIdeDiagnostics::default();
    diag.known_parties
        .extend(host.known_parties().iter().cloned());

    let engine = host.ledger();
    for event in engine.events() {
        match event {
            lf_eval::EngineEvent::Create {
                contract_id,
                template_id,
                ..
            } => {
                let entry = diag
                    .contracts
                    .entry(contract_id.clone())
                    .or_insert_with(|| ScriptContractDiag {
                        contract_id: contract_id.clone(),
                        template_id: template_id.clone(),
                        ..ScriptContractDiag::default()
                    });
                entry.created_count = entry.created_count.saturating_add(1);
                if let Some(contract) = engine.contract(contract_id) {
                    populate_contract_metadata(entry, contract);
                    if let Some(ref key_val) = contract.key {
                        let key_repr = canonical_key_repr(key_val);
                        let key_entry = diag
                            .key_accesses
                            .entry((contract.template_id.clone(), key_repr.clone()))
                            .or_insert_with(|| ScriptKeyAccessDiag {
                                key_repr,
                                sample_contract_id: contract_id.clone(),
                                template_id: contract.template_id.clone(),
                                access_count: 0,
                            });
                        key_entry.access_count = key_entry.access_count.saturating_add(1);
                        if key_entry.sample_contract_id.is_empty() {
                            key_entry.sample_contract_id = contract_id.clone();
                        }
                    }
                }
            }
            lf_eval::EngineEvent::Exercise {
                contract_id,
                consuming,
                actors,
                observers,
                ..
            } => {
                let entry = diag
                    .contracts
                    .entry(contract_id.clone())
                    .or_insert_with(|| ScriptContractDiag {
                        contract_id: contract_id.clone(),
                        ..ScriptContractDiag::default()
                    });
                if let Some(contract) = engine.contract(contract_id) {
                    populate_contract_metadata(entry, contract);
                }
                entry.actors.extend(actors.iter().cloned());
                entry.choice_observers.extend(observers.iter().cloned());
                if *consuming {
                    entry.consuming_count = entry.consuming_count.saturating_add(1);
                } else {
                    entry.non_consuming_count = entry.non_consuming_count.saturating_add(1);
                }
            }
            lf_eval::EngineEvent::Fetch {
                contract_id,
                authorizers,
                ..
            } => {
                let entry = diag
                    .contracts
                    .entry(contract_id.clone())
                    .or_insert_with(|| ScriptContractDiag {
                        contract_id: contract_id.clone(),
                        ..ScriptContractDiag::default()
                    });
                if let Some(contract) = engine.contract(contract_id) {
                    populate_contract_metadata(entry, contract);
                }
                entry.actors.extend(authorizers.iter().cloned());
                entry.fetch_count = entry.fetch_count.saturating_add(1);
            }
        }
    }

    for lookup in engine.key_lookups() {
        let key_repr = canonical_key_repr(&lookup.key);
        let sample_cid = lookup.contract_ids.first().cloned().unwrap_or_default();
        let key_entry = diag
            .key_accesses
            .entry((lookup.template_id.clone(), key_repr.clone()))
            .or_insert_with(|| ScriptKeyAccessDiag {
                key_repr,
                sample_contract_id: sample_cid.clone(),
                template_id: lookup.template_id.clone(),
                access_count: 0,
            });
        key_entry.access_count = key_entry.access_count.saturating_add(1);
        if key_entry.sample_contract_id.is_empty() && !sample_cid.is_empty() {
            key_entry.sample_contract_id = sample_cid;
        }
    }

    diag
}

fn encode_script_outcome(
    world: &lf_eval::World,
    module: &str,
    name: &str,
    result: Result<lf_eval::Value, lf_eval::script::ScriptError>,
) -> Result<serde_json::Value, String> {
    let value = match result {
        Ok(v) => v,
        // the official runner dies with the interpretation error's message
        Err(lf_eval::script::ScriptError::Eval(message)) => return Err(message),
        Err(other) => return Err(other.to_string()),
    };
    // printed by the script's declared type (`Script a`), as the official runner does: a `Time` is a date-time, an `Int` a number
    let types = lf_eval::typed_json::Types::new(world);
    types
        .value_type(world.main_package_id(), module, name)
        .and_then(|ty| types.encode_script_result(&ty, &value))
        .map_err(|e| format!("cannot print the result of {module}:{name}: {e}"))
}

pub fn execute_script(args: ScriptArgs) -> Result<(), String> {
    // [CANTON-NOTE: INVARIANT] Validate `--cost-report*` preflight (`RP-05`, path collision,
    // symlink refusal) and explicit token arguments BEFORE opening the DAR or executing any script.
    let cost_opts = cost_report::validate_cost_report_preflight(
        args.ide_ledger,
        args.cost_report,
        args.cost_report_format,
        args.cost_report_file.as_deref(),
        args.output_file.as_deref(),
    )?;
    let token = resolve_explicit_token(&ExplicitTokenArgs {
        token_env: args.token_env.as_deref(),
        token_file: args.token_file.as_deref(),
    })?;

    let dar_path = Path::new(&args.dar);
    let world = lf_eval::World::open(dar_path)
        .map_err(|e| format!("Failed to load DAR '{}': {e}", args.dar))?;
    let (module, name) = args.script_name.rsplit_once(':').ok_or_else(|| {
        format!(
            "--script-name must be Module:Name, got '{}'",
            args.script_name
        )
    })?;

    let collector = cost_opts
        .as_ref()
        .map(|_| Arc::new(Mutex::new(cost_report::ScriptCostCollector::new())));

    let json_val = if args.ide_ledger {
        run_ide_script_value(&world, module, name)?
    } else if let (Some(host), Some(port)) = (&args.ledger_host, args.ledger_port) {
        let mut ledger = match token.as_deref() {
            Some(tok) => crate::commands::script_remote::JsonApiLedger::new_with_token(
                host,
                port,
                &args.user_id,
                &world,
                Some(tok),
            ),
            None => crate::commands::script_remote::JsonApiLedger::new(
                host,
                port,
                &args.user_id,
                &world,
            ),
        }
        .map_err(|e| cost_report::scrub_and_truncate(&e, token.as_deref()))?;
        if let Some(ref c) = collector {
            ledger = ledger.with_cost_collector(Arc::clone(c));
        }
        let result =
            lf_eval::script::ScriptHost::remote(&world, Box::new(ledger)).run(module, name);
        encode_script_outcome(&world, module, name, result)
            .map_err(|e| cost_report::scrub_and_truncate(&e, token.as_deref()))?
    } else {
        return Err("either --ide-ledger or --ledger-host/--ledger-port is required".into());
    };

    let json = json_val.to_string();
    if let Some(path) = &args.output_file {
        std::fs::write(path, &json).map_err(|e| format!("cannot write {path}: {e}"))?;
    }
    println!("{json}");

    if let (Some(opts), Some(collector_arc)) = (cost_opts, collector) {
        let collected = {
            let mut guard = collector_arc.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        let report = collected.into_report(&args.script_name);
        let rendered = match opts.format {
            cost_report::CostReportFormatArg::Text => cost_report::render_cost_report_text(&report),
            cost_report::CostReportFormatArg::Json => {
                cost_report::render_cost_report_json(&report)?
            }
        };
        if let Some(ref report_path) = opts.output_path {
            cost_report::write_cost_report_file(report_path, &rendered)?;
        } else {
            // [CANTON-NOTE: INVARIANT] R-A2: emit cost report to stderr when `--cost-report-file`
            // is omitted so stdout (and `--output-file`) stays byte-identical with/without the flag.
            eprintln!("{rendered}");
        }
    }

    Ok(())
}
