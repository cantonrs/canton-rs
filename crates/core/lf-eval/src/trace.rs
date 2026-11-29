//! Opt-in zero-overhead execution trace capture for `S-SIM-006` (`POST /_simulate` `"trace": true`).
//!
//! [CANTON-NOTE: INVARIANT] Zero-overhead guarantee (`TR-A5`, `TR-04`):
//! - A single thread-local `Cell<bool>` (`TRACE_ACTIVE`) gates all trace allocations, location
//!   resolution, per-node step accounting, and the process-wide `TRACE_NODE_INSTRUMENTATION_COUNT`.
//! - When tracing is inactive (`false`), `enter_node` returns `None` immediately without heap
//!   allocation and `TRACE_NODE_INSTRUMENTATION_COUNT` is never incremented (`delta == 0`).
//!
//! [CANTON-NOTE: INVARIANT] Exact step conservation (`TR-A2`):
//! - Whenever `Machine::run_inner` credits a measured CEK step (`EVAL_STEPS`), `credit_step()`
//!   credits `1` to the innermost open trace node's `exclusive` counter (never its parent).
//! - On a valid non-effectful `try` rollback (`abort_try`), rolled-back child trace nodes are
//!   removed so `nodes` matches the committed tree (`TR-A1`), and their `exclusive` steps are
//!   folded back into the enclosing open node so zero steps are lost (`Σ exclusive == engine.steps`).
//! - At finalization, a single bottom-up pass computes `inclusive = exclusive + Σ child.inclusive`
//!   using pure `u64` integer arithmetic (`A6`, zero floats).

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

use lf_archive::proto::daml_lf_2::{self, Package};
use lf_archive::{
    resolve_interned_dotted_name, resolve_interned_string, resolve_single_module_name,
};

use crate::eval_error::{exception_parts, EvalError};

/// Maximum number of action nodes retained in a single [`ExecutionTrace`] (`RT-020`).
pub const MAX_TRACE_NODES: usize = 4096;

/// Process-wide count of traced action nodes instrumented across `capture_execution_trace` runs.
///
/// [CANTON-NOTE: INVARIANT] Incremented strictly inside `enter_node` when `TRACE_ACTIVE` is `true`
/// (`TR-A5`, `TR-04`). Non-traced simulations MUST leave this counter untouched (`delta == 0`).
static TRACE_NODE_INSTRUMENTATION_COUNT: AtomicU64 = AtomicU64::new(0);

/// Returns the total number of traced execution nodes instrumented in this process (`TR-A5`).
pub fn trace_node_instrumentation_count() -> u64 {
    TRACE_NODE_INSTRUMENTATION_COUNT.load(Ordering::SeqCst)
}

/// 1-based Daml source location decoded from Daml-LF `Expr.location` (`TR-A4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceLocation {
    pub module: String,
    pub line: u32,
    pub column: u32,
}

/// Ledger action kind of a traced execution node (`TR-A1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceNodeKind {
    Create,
    Exercise,
    Fetch,
    Lookup,
}

impl TraceNodeKind {
    /// Canonical lowercase JSON wire label (`"create" | "exercise" | "fetch" | "lookup"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Exercise => "exercise",
            Self::Fetch => "fetch",
            Self::Lookup => "lookup",
        }
    }

    /// Whether this action emits a ledger event in `LEDGER_EFFECTS` (`true` for `create`/`exercise`,
    /// `false` for `fetch`/`lookup`, `TR-A1`).
    pub const fn is_ledger_event(self) -> bool {
        matches!(self, Self::Create | Self::Exercise)
    }
}

/// Authorization outcome for a single traced node (`TR-A3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TraceAuthorization {
    Ok,
    Missing(Vec<String>),
}

/// Pure `u64` inclusive and exclusive CEK step counts for a traced node (`TR-A2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TraceSteps {
    pub inclusive: u64,
    pub exclusive: u64,
}

/// Structured failure classification for `ExecutionTrace.failure`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceFailureKind {
    Authorization,
    Assert,
    Exception,
    ContractNotFound,
    Other,
}

impl TraceFailureKind {
    /// Canonical lowercase JSON wire label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authorization => "authorization",
            Self::Assert => "assert",
            Self::Exception => "exception",
            Self::ContractNotFound => "contract_not_found",
            Self::Other => "other",
        }
    }
}

/// One node in the execution trace tree, ordered by `path` in pre-order (`TR-A1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceNode {
    pub path: Vec<usize>,
    pub kind: TraceNodeKind,
    pub ledger_event: bool,
    pub template_id: String,
    pub choice: Option<String>,
    pub actors: Vec<String>,
    pub authorizers: Vec<String>,
    pub authorization: TraceAuthorization,
    pub steps: TraceSteps,
    pub location: Option<TraceLocation>,
}

/// Exact failing node path, source location, and classification when execution fails (`TR-A3`, `TR-A4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceFailure {
    pub path: Vec<usize>,
    pub location: Option<TraceLocation>,
    pub kind: TraceFailureKind,
    pub message: String,
}

/// Complete opt-in execution trace produced by [`capture_execution_trace`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecutionTrace {
    pub nodes: Vec<TraceNode>,
    pub failure: Option<TraceFailure>,
}

/// Internal open stack frame for an active action node.
struct OpenFrame {
    node_idx: usize,
    next_child: usize,
    package_id: String,
    module_name: String,
    /// Most recent resolved `Location` inside non-stdlib user code while this node is executing.
    active_user_location: Option<TraceLocation>,
}

/// Internal per-node record while tracing is in progress.
struct RawNode {
    parent_idx: Option<usize>,
    node: TraceNode,
}

/// Snapshot taken at `UpdateHost::begin_try` so a caught non-effectful `try` rollback can cleanly
/// drop rolled-back trace nodes while preserving their CEK steps in the enclosing node (`TR-A1`, `TR-A2`).
#[derive(Clone, Debug)]
pub(crate) struct TraceTryCheckpoint {
    nodes_len: usize,
    enclosing_stack_pos: Option<usize>,
    enclosing_next_child: usize,
    root_next_child: usize,
    saved_failure: Option<TraceFailure>,
}

#[derive(Default)]
struct TraceCollector {
    nodes: Vec<RawNode>,
    stack: Vec<OpenFrame>,
    next_root: usize,
    unattributed_steps: u64,
    failure: Option<TraceFailure>,
}

impl TraceCollector {
    fn enter_node(
        &mut self,
        kind: TraceNodeKind,
        template_id: String,
        choice: Option<String>,
        authorizers: &BTreeSet<String>,
    ) -> Option<usize> {
        if self.nodes.len() >= MAX_TRACE_NODES {
            return None;
        }
        TRACE_NODE_INSTRUMENTATION_COUNT.fetch_add(1, Ordering::SeqCst);

        let (parent_idx, path, callsite_location) = if let Some(parent) = self.stack.last_mut() {
            let child_ordinal = parent.next_child;
            parent.next_child += 1;
            let parent_node_idx = parent.node_idx;
            let callsite = parent.active_user_location.clone();
            let mut child_path = self.nodes[parent_node_idx].node.path.clone();
            child_path.push(child_ordinal);
            (Some(parent_node_idx), child_path, callsite)
        } else {
            let root_ordinal = self.next_root;
            self.next_root += 1;
            (None, vec![root_ordinal], None)
        };

        let initial_exclusive = if parent_idx.is_none() {
            std::mem::take(&mut self.unattributed_steps)
        } else {
            0
        };

        let (package_id, module_name) = extract_package_and_module(&template_id);
        let auth_sorted: Vec<String> = authorizers.iter().cloned().collect();
        let node_idx = self.nodes.len();
        self.nodes.push(RawNode {
            parent_idx,
            node: TraceNode {
                path,
                kind,
                ledger_event: kind.is_ledger_event(),
                template_id,
                choice,
                actors: Vec::new(),
                authorizers: auth_sorted,
                authorization: TraceAuthorization::Ok,
                steps: TraceSteps {
                    inclusive: 0,
                    exclusive: initial_exclusive,
                },
                location: callsite_location,
            },
        });
        self.stack.push(OpenFrame {
            node_idx,
            next_child: 0,
            package_id,
            module_name,
            active_user_location: None,
        });
        Some(node_idx)
    }

    fn credit_step(&mut self) {
        if let Some(top) = self.stack.last() {
            let slot = &mut self.nodes[top.node_idx].node.steps.exclusive;
            *slot = slot.saturating_add(1);
        } else {
            self.unattributed_steps = self.unattributed_steps.saturating_add(1);
        }
    }

    fn record_location(&mut self, loc: TraceLocation, is_stdlib_pkg: bool) {
        if let Some(top) = self.stack.last_mut() {
            if !is_stdlib_pkg && !is_stdlib_error_module(&loc.module) {
                top.active_user_location = Some(loc);
            }
        }
    }

    fn current_package_and_module(&self) -> Option<(&str, &str)> {
        self.stack
            .last()
            .map(|f| (f.package_id.as_str(), f.module_name.as_str()))
    }

    fn set_current_actors(&mut self, actors: &[String]) {
        if let Some(top) = self.stack.last() {
            let sorted: BTreeSet<String> = actors.iter().cloned().collect();
            self.nodes[top.node_idx].node.actors = sorted.into_iter().collect();
        }
    }

    fn set_current_template_id(&mut self, template_id: String) {
        if let Some(top) = self.stack.last_mut() {
            let (pkg, module) = extract_package_and_module(&template_id);
            top.package_id = pkg;
            top.module_name = module;
            self.nodes[top.node_idx].node.template_id = template_id;
        }
    }

    fn record_failure_for_current(&mut self, err: &EvalError) {
        // Preserve the innermost failing node if a deeper child already recorded the root cause.
        if self.failure.is_some() {
            return;
        }
        let Some(top) = self.stack.last() else {
            return;
        };
        let node_idx = top.node_idx;
        let path = self.nodes[node_idx].node.path.clone();

        if let EvalError::Unauthorized {
            missing, detail, ..
        } = err
        {
            let sorted_missing: BTreeSet<String> = missing.iter().cloned().collect();
            self.nodes[node_idx].node.authorization =
                TraceAuthorization::Missing(sorted_missing.into_iter().collect());
            let message = detail
                .as_ref()
                .map_or_else(|| err.to_string(), |d| d.format_canton());
            self.failure = Some(TraceFailure {
                path,
                // [CANTON-NOTE: SEMANTICS] An authorization failure originates at the action
                // node itself (its callsite expression in the parent body, or `None` for a
                // root JSON API command), not inside a template's key/signatories expression.
                location: self.nodes[node_idx].node.location.clone(),
                kind: TraceFailureKind::Authorization,
                message,
            });
            return;
        }

        let location = top
            .active_user_location
            .clone()
            .or_else(|| self.nodes[node_idx].node.location.clone());
        let (kind, message) = classify_eval_error(err);
        self.failure = Some(TraceFailure {
            path,
            location,
            kind,
            message,
        });
    }

    fn exit_node(&mut self, expected_node_idx: usize) {
        while let Some(frame) = self.stack.pop() {
            if frame.node_idx == expected_node_idx {
                break;
            }
        }
    }

    fn begin_try(&self) -> TraceTryCheckpoint {
        let enclosing_stack_pos = self.stack.len().checked_sub(1);
        let enclosing_next_child = self.stack.last().map_or(0, |f| f.next_child);
        TraceTryCheckpoint {
            nodes_len: self.nodes.len(),
            enclosing_stack_pos,
            enclosing_next_child,
            root_next_child: self.next_root,
            saved_failure: self.failure.clone(),
        }
    }

    fn abort_try(&mut self, cp: TraceTryCheckpoint) {
        if cp.nodes_len <= self.nodes.len() {
            let drained_steps: u64 = self
                .nodes
                .drain(cp.nodes_len..)
                .map(|raw| raw.node.steps.exclusive)
                .fold(0u64, u64::saturating_add);
            if let Some(pos) = cp.enclosing_stack_pos {
                self.stack.truncate(pos + 1);
                if let Some(frame) = self.stack.get_mut(pos) {
                    frame.next_child = cp.enclosing_next_child;
                    if let Some(enclosing) = self.nodes.get_mut(frame.node_idx) {
                        enclosing.node.steps.exclusive =
                            enclosing.node.steps.exclusive.saturating_add(drained_steps);
                    }
                } else {
                    self.unattributed_steps = self.unattributed_steps.saturating_add(drained_steps);
                }
            } else {
                self.stack.clear();
                self.next_root = cp.root_next_child;
                self.unattributed_steps = self.unattributed_steps.saturating_add(drained_steps);
            }
        }
        self.failure = cp.saved_failure;
    }

    fn finish(mut self) -> ExecutionTrace {
        // Fold any trailing steps executed outside an open node into the last root node so
        // `Σ node.steps.exclusive == report.engine.steps` always holds (`TR-A2`).
        if self.unattributed_steps > 0 {
            if let Some(last_root) = self.nodes.iter_mut().rev().find(|r| r.parent_idx.is_none()) {
                last_root.node.steps.exclusive = last_root
                    .node
                    .steps
                    .exclusive
                    .saturating_add(self.unattributed_steps);
                self.unattributed_steps = 0;
            }
        }

        // Bottom-up pass: because every child is appended strictly after its parent (`child_idx > parent_idx`),
        // iterating in reverse guarantees every child's `inclusive` is final before its parent sums it.
        let mut inclusive = vec![0u64; self.nodes.len()];
        for idx in (0..self.nodes.len()).rev() {
            let total = self.nodes[idx]
                .node
                .steps
                .exclusive
                .saturating_add(inclusive[idx]);
            inclusive[idx] = total;
            self.nodes[idx].node.steps.inclusive = total;
            if let Some(parent_idx) = self.nodes[idx].parent_idx {
                inclusive[parent_idx] = inclusive[parent_idx].saturating_add(total);
            }
        }

        let nodes = self.nodes.into_iter().map(|r| r.node).collect();
        ExecutionTrace {
            nodes,
            failure: self.failure,
        }
    }
}

thread_local! {
    /// Fast 1-instruction check guarding all trace hooks when tracing is off (`TR-A5`).
    static TRACE_ACTIVE: Cell<bool> = const { Cell::new(false) };
    static TRACE_COLLECTOR: RefCell<Option<TraceCollector>> = const { RefCell::new(None) };
}

/// Fast check whether execution trace capture is active on the current thread (`TR-A5`).
#[inline]
pub(crate) fn is_trace_active() -> bool {
    TRACE_ACTIVE.with(Cell::get)
}

/// Executes `f` with opt-in per-node execution trace capture enabled on the current thread (`S-SIM-006`).
///
/// [CANTON-NOTE: INVARIANT] Restores any outer trace collector on return or panic unwind so worker
/// threads never leak active tracing state into subsequent non-traced requests (`TR-A5`).
pub fn capture_execution_trace<T>(f: impl FnOnce() -> T) -> (T, ExecutionTrace) {
    struct Guard {
        prev_active: bool,
        prev_collector: Option<TraceCollector>,
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            TRACE_ACTIVE.with(|flag| flag.set(self.prev_active));
            let prev = self.prev_collector.take();
            TRACE_COLLECTOR.with(|cell| {
                *cell.borrow_mut() = prev;
            });
        }
    }

    let prev_active = TRACE_ACTIVE.with(|flag| flag.replace(true));
    let prev_collector =
        TRACE_COLLECTOR.with(|cell| cell.borrow_mut().replace(TraceCollector::default()));
    let mut guard = Guard {
        prev_active,
        prev_collector,
    };

    let value = f();

    let collected = TRACE_COLLECTOR
        .with(|cell| cell.borrow_mut().take())
        .unwrap_or_default();
    // Restore previous state explicitly before returning (also runs on unwind via Drop).
    TRACE_ACTIVE.with(|flag| flag.set(guard.prev_active));
    let prev = guard.prev_collector.take();
    TRACE_COLLECTOR.with(|cell| {
        *cell.borrow_mut() = prev;
    });
    std::mem::forget(guard);

    (value, collected.finish())
}

/// Credits one measured CEK step to the currently executing trace node (`TR-A2`).
#[inline]
pub(crate) fn credit_step() {
    TRACE_COLLECTOR.with(|cell| {
        if let Some(collector) = cell.borrow_mut().as_mut() {
            collector.credit_step();
        }
    });
}

/// Decodes a Daml-LF 2 protobuf `Location` (0-based `start_line`/`start_col` -> 1-based `line`/`column`)
/// and records it on the active trace frame (`TR-A4`).
pub(crate) fn record_expr_location(
    eval_package_id: &str,
    package: &Package,
    loc: &daml_lf_2::Location,
) {
    let Some(range) = loc.range.as_ref() else {
        return;
    };
    let line = u32::try_from(range.start_line.max(0))
        .unwrap_or(u32::MAX - 1)
        .saturating_add(1);
    let column = u32::try_from(range.start_col.max(0))
        .unwrap_or(u32::MAX - 1)
        .saturating_add(1);

    // [CANTON-NOTE: SEMANTICS] In Daml-LF 2.x, `Location.module` is optional and defaults to the
    // module of the enclosing definition. When evaluating inside a dependency package (such as
    // single-module `daml-stdlib-DA-Assert` / `daml-prim-*` DALFs), resolve that package's module
    // name rather than falling back to the caller template's module.
    let explicit_module = loc
        .module
        .as_ref()
        .and_then(|m| {
            resolve_interned_dotted_name(package, m.module_name_interned_dname, "Location.module")
                .ok()
        })
        .or_else(|| {
            if package.modules.len() == 1 {
                resolve_single_module_name(package, &package.modules[0]).ok()
            } else {
                None
            }
        });
    let stdlib_pkg = is_stdlib_package(package);

    TRACE_COLLECTOR.with(|cell| {
        if let Some(collector) = cell.borrow_mut().as_mut() {
            let module = explicit_module.or_else(|| {
                let (node_pkg, node_mod) = collector.current_package_and_module()?;
                if node_pkg.is_empty() || node_pkg == eval_package_id {
                    Some(node_mod.to_string())
                } else {
                    None
                }
            });
            if let Some(module) = module.filter(|m| !m.is_empty()) {
                collector.record_location(
                    TraceLocation {
                        module,
                        line,
                        column,
                    },
                    stdlib_pkg,
                );
            }
        }
    });
}

/// RAII guard for a single traced ledger action node.
pub(crate) struct TraceNodeGuard {
    node_idx: usize,
}

impl Drop for TraceNodeGuard {
    fn drop(&mut self) {
        TRACE_COLLECTOR.with(|cell| {
            if let Some(collector) = cell.borrow_mut().as_mut() {
                collector.exit_node(self.node_idx);
            }
        });
    }
}

/// Opens a new traced ledger action node if tracing is active; returns `None` with zero allocations
/// and zero counter increments when tracing is off (`TR-A5`).
#[inline]
pub(crate) fn enter_node(
    kind: TraceNodeKind,
    template_id: impl FnOnce() -> String,
    choice: Option<&str>,
    authorizers: &BTreeSet<String>,
) -> Option<TraceNodeGuard> {
    if !is_trace_active() {
        return None;
    }
    let tpl = template_id();
    let choice_owned = choice.map(String::from);
    let node_idx = TRACE_COLLECTOR.with(|cell| {
        cell.borrow_mut()
            .as_mut()
            .and_then(|c| c.enter_node(kind, tpl, choice_owned, authorizers))
    })?;
    Some(TraceNodeGuard { node_idx })
}

/// Updates the `actors` party list on the currently executing trace node.
#[inline]
pub(crate) fn set_current_actors(actors: &[String]) {
    if !is_trace_active() {
        return;
    }
    TRACE_COLLECTOR.with(|cell| {
        if let Some(collector) = cell.borrow_mut().as_mut() {
            collector.set_current_actors(actors);
        }
    });
}

/// Updates the resolved `template_id` on the currently executing trace node (e.g., interface fetches/exercises).
#[inline]
pub(crate) fn set_current_template_id(template_id: impl FnOnce() -> String) {
    if !is_trace_active() {
        return;
    }
    let tpl = template_id();
    TRACE_COLLECTOR.with(|cell| {
        if let Some(collector) = cell.borrow_mut().as_mut() {
            collector.set_current_template_id(tpl);
        }
    });
}

/// Records an error on the currently executing trace node if `res` is `Err` and tracing is active.
#[inline]
pub(crate) fn finish_node_result<T>(res: &Result<T, EvalError>) {
    if let Err(err) = res {
        if is_trace_active() {
            TRACE_COLLECTOR.with(|cell| {
                if let Some(collector) = cell.borrow_mut().as_mut() {
                    collector.record_failure_for_current(err);
                }
            });
        }
    }
}

/// Records a failure directly on a root command that failed before entering `UpdateHost`
/// (e.g., visibility/inactive check in `execute_exercise`), preserving any steps taken during seeding.
pub(crate) fn record_pre_host_root_failure(
    kind: TraceNodeKind,
    template_id: String,
    choice: Option<&str>,
    authorizers: &BTreeSet<String>,
    err: &EvalError,
) {
    if !is_trace_active() {
        return;
    }
    let _guard = enter_node(kind, || template_id, choice, authorizers);
    let res: Result<(), EvalError> = Err(match err {
        EvalError::ContractNotFound { contract_id } => EvalError::ContractNotFound {
            contract_id: contract_id.clone(),
        },
        EvalError::ContractNotActive { contract_id } => EvalError::ContractNotActive {
            contract_id: contract_id.clone(),
        },
        _ => EvalError::Host(err.to_string()),
    });
    finish_node_result(&res);
}

#[inline]
pub(crate) fn begin_try() -> Option<TraceTryCheckpoint> {
    if !is_trace_active() {
        return None;
    }
    TRACE_COLLECTOR.with(|cell| cell.borrow().as_ref().map(TraceCollector::begin_try))
}

#[inline]
pub(crate) fn abort_try(cp: Option<TraceTryCheckpoint>) {
    if let Some(cp) = cp {
        if is_trace_active() {
            TRACE_COLLECTOR.with(|cell| {
                if let Some(collector) = cell.borrow_mut().as_mut() {
                    collector.abort_try(cp);
                }
            });
        }
    }
}

/// Extracts `("pkg", "Module")` from `"<pkg>:<Module>:<Entity>"` or `("", "Module")` from `"<Module>:<Entity>"`.
fn extract_package_and_module(template_id: &str) -> (String, String) {
    let mut parts = template_id.split(':');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(pkg), Some(module), Some(_entity)) => (pkg.to_string(), module.to_string()),
        (Some(module), Some(_entity), None) => (String::new(), module.to_string()),
        _ => (String::new(), String::new()),
    }
}

/// Returns `true` when `package`'s metadata names a Daml primitive or standard-library package
/// (`daml-prim*`, `daml-stdlib*`), so helper frames inside stdlib do not clobber user callsites.
fn is_stdlib_package(package: &Package) -> bool {
    let Some(meta) = package.metadata.as_ref() else {
        return false;
    };
    resolve_interned_string(package, meta.name_interned_str, "PackageMetadata.name")
        .is_ok_and(|name| name.starts_with("daml-prim") || name.starts_with("daml-stdlib"))
}

/// Returns `true` for standard-library assertion/error wrapper modules so `assertMsg`, `abort`,
/// `error`, and `failWithStatus` report the caller's user module/line rather than stdlib internals.
fn is_stdlib_error_module(module: &str) -> bool {
    matches!(
        module,
        "DA.Assert" | "DA.Fail" | "DA.Exception" | "GHC.Err" | "GHC.Stack" | "GHC.Stack.Types"
    ) || module.starts_with("DA.Internal.")
        || module.starts_with("GHC.")
}

fn classify_eval_error(err: &EvalError) -> (TraceFailureKind, String) {
    match err {
        EvalError::Unauthorized { detail, .. } => (
            TraceFailureKind::Authorization,
            detail
                .as_ref()
                .map_or_else(|| err.to_string(), |d| d.format_canton()),
        ),
        EvalError::Thrown(exc) => {
            let (tycon, msg) = exception_parts(exc);
            let kind = if tycon.contains("AssertionFailed") {
                TraceFailureKind::Assert
            } else {
                TraceFailureKind::Exception
            };
            let full = if msg.is_empty() {
                format!("UNHANDLED_EXCEPTION/{tycon}")
            } else {
                format!("UNHANDLED_EXCEPTION/{tycon}: {msg}")
            };
            (kind, full)
        }
        EvalError::UnhandledException { error_id, message } => {
            let kind = if error_id.contains("AssertionFailed") {
                TraceFailureKind::Assert
            } else {
                TraceFailureKind::Exception
            };
            let full = if message.is_empty() {
                error_id.clone()
            } else {
                format!("{error_id}: {message}")
            };
            (kind, full)
        }
        EvalError::Arithmetic(msg) => (TraceFailureKind::Exception, msg.clone()),
        EvalError::ContractNotFound { .. }
        | EvalError::ContractNotActive { .. }
        | EvalError::ContractKeyNotFound { .. } => {
            (TraceFailureKind::ContractNotFound, err.to_string())
        }
        other => (TraceFailureKind::Other, other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_tracing_never_increments_instrumentation_counter() {
        let before = trace_node_instrumentation_count();
        let auth: BTreeSet<String> = ["Alice".to_string()].into_iter().collect();
        let guard = enter_node(TraceNodeKind::Create, || "pkg:Main:T".into(), None, &auth);
        assert!(guard.is_none());
        assert_eq!(trace_node_instrumentation_count() - before, 0);
    }

    #[test]
    fn nested_steps_and_rollback_preserve_tr_a2_identities() {
        let auth: BTreeSet<String> = ["Alice".to_string()].into_iter().collect();
        let before = trace_node_instrumentation_count();
        let ((), trace) = capture_execution_trace(|| {
            // Simulate 2 pre-root seeding steps before root opens.
            credit_step();
            credit_step();

            let _root = enter_node(
                TraceNodeKind::Exercise,
                || "pkg:Main:Root".into(),
                Some("Run"),
                &auth,
            );
            for _ in 0..5 {
                credit_step();
            }
            {
                let _child0 =
                    enter_node(TraceNodeKind::Create, || "pkg:Main:A".into(), None, &auth);
                for _ in 0..3 {
                    credit_step();
                }
            }
            // Rolled-back try block containing a fetch with 4 steps: fetch disappears from tree,
            // but its 4 steps fold back into root exclusive so total steps stay exact!
            let cp = begin_try();
            {
                let _rb_fetch =
                    enter_node(TraceNodeKind::Fetch, || "pkg:Main:B".into(), None, &auth);
                for _ in 0..4 {
                    credit_step();
                }
            }
            abort_try(cp);
            {
                let _child1 = enter_node(
                    TraceNodeKind::Exercise,
                    || "pkg:Main:C".into(),
                    Some("Sub"),
                    &auth,
                );
                for _ in 0..6 {
                    credit_step();
                }
                {
                    let _grandchild =
                        enter_node(TraceNodeKind::Create, || "pkg:Main:D".into(), None, &auth);
                    for _ in 0..7 {
                        credit_step();
                    }
                }
            }
        });

        assert!(trace_node_instrumentation_count() - before >= 4);
        assert_eq!(trace.nodes.len(), 4);
        assert_eq!(trace.nodes[0].path, vec![0]);
        assert_eq!(trace.nodes[1].path, vec![0, 0]);
        assert_eq!(trace.nodes[2].path, vec![0, 1]);
        assert_eq!(trace.nodes[3].path, vec![0, 1, 0]);

        // Root exclusive = 2 (seeding) + 5 (direct) + 4 (rolled-back fetch) = 11.
        assert_eq!(trace.nodes[0].steps.exclusive, 11);
        assert_eq!(trace.nodes[1].steps.exclusive, 3);
        assert_eq!(trace.nodes[2].steps.exclusive, 6);
        assert_eq!(trace.nodes[3].steps.exclusive, 7);

        // Inclusive = exclusive + sum(children.inclusive).
        assert_eq!(trace.nodes[3].steps.inclusive, 7);
        assert_eq!(trace.nodes[2].steps.inclusive, 13);
        assert_eq!(trace.nodes[1].steps.inclusive, 3);
        assert_eq!(trace.nodes[0].steps.inclusive, 27);

        let sum_exclusive: u64 = trace.nodes.iter().map(|n| n.steps.exclusive).sum();
        assert_eq!(sum_exclusive, 27);
    }

    #[test]
    fn location_converts_zero_based_to_one_based_and_skips_stdlib_wrappers() {
        let pkg = Package {
            interned_strings: vec!["Keys".into(), "DA".into(), "Assert".into()],
            interned_dotted_names: vec![
                daml_lf_2::InternedDottedName {
                    segments_interned_str: vec![0],
                },
                daml_lf_2::InternedDottedName {
                    segments_interned_str: vec![1, 2],
                },
            ],
            ..Default::default()
        };
        let user_loc = daml_lf_2::Location {
            module: Some(daml_lf_2::ModuleId {
                package_id: None,
                module_name_interned_dname: 0,
            }),
            range: Some(daml_lf_2::location::Range {
                start_line: 451,
                start_col: 9,
                end_line: 451,
                end_col: 35,
            }),
        };
        let stdlib_loc = daml_lf_2::Location {
            module: Some(daml_lf_2::ModuleId {
                package_id: None,
                module_name_interned_dname: 1,
            }),
            range: Some(daml_lf_2::location::Range {
                start_line: 12,
                start_col: 4,
                end_line: 12,
                end_col: 20,
            }),
        };

        let auth: BTreeSet<String> = ["Alice".to_string()].into_iter().collect();
        let ((), trace) = capture_execution_trace(|| {
            let _root = enter_node(
                TraceNodeKind::Exercise,
                || "pkg:Keys:Prober".into(),
                Some("FailAssert"),
                &auth,
            );
            record_expr_location("pkg", &pkg, &user_loc);
            record_expr_location("pkg", &pkg, &stdlib_loc);
            let err: Result<(), EvalError> = Err(EvalError::UnhandledException {
                error_id: "UNHANDLED_EXCEPTION/DA.Exception.AssertionFailed:AssertionFailed".into(),
                message: "bad input".into(),
            });
            finish_node_result(&err);
        });

        let failure = trace.failure.expect("failure recorded");
        assert_eq!(failure.path, vec![0]);
        assert_eq!(failure.kind, TraceFailureKind::Assert);
        assert_eq!(
            failure.location,
            Some(TraceLocation {
                module: "Keys".into(),
                line: 452,
                column: 10,
            })
        );
    }

    #[test]
    fn engine_captures_exact_location_for_error_and_fail_with_status_builtins() {
        use crate::{Engine, Value, World};
        use daml_lf_2::{
            builtin_lit, expr, r#type, BuiltinLit, BuiltinType, DefTemplate, Expr,
            InternedDottedName, Location, Module, ModuleId, Package, TemplateChoice, Type,
            VarWithType,
        };
        use std::collections::BTreeMap;

        let party_ty = Type {
            sum: Some(r#type::Sum::Builtin(r#type::Builtin {
                builtin: BuiltinType::Party as i32,
                args: Vec::new(),
            })),
        };
        let unit_ty = Type {
            sum: Some(r#type::Sum::Builtin(r#type::Builtin {
                builtin: BuiltinType::Unit as i32,
                args: Vec::new(),
            })),
        };
        let owner_list = Expr {
            sum: Some(expr::Sum::Cons(Box::new(expr::Cons {
                r#type: Some(party_ty.clone()),
                front: vec![Expr {
                    sum: Some(expr::Sum::RecProj(Box::new(expr::RecProj {
                        tycon: None,
                        record: Some(Box::new(Expr {
                            sum: Some(expr::Sum::VarInternedStr(4)),
                            location: None,
                        })),
                        field_interned_str: 3,
                    }))),
                    location: None,
                }],
                tail: Some(Box::new(Expr {
                    sum: Some(expr::Sum::Nil(expr::Nil {
                        r#type: Some(party_ty),
                    })),
                    location: None,
                })),
            }))),
            location: None,
        };

        let make_loc = |line_zero_based: i32, col_zero_based: i32| {
            Some(Location {
                module: Some(ModuleId {
                    package_id: None,
                    module_name_interned_dname: 0,
                }),
                range: Some(daml_lf_2::location::Range {
                    start_line: line_zero_based,
                    start_col: col_zero_based,
                    end_line: line_zero_based,
                    end_col: col_zero_based + 10,
                }),
            })
        };

        // Choice 1: `error "boom"` at 0-based line 77, col 8 -> 1-based line 78, col 9.
        let error_expr = Expr {
            location: make_loc(77, 8),
            sum: Some(expr::Sum::App(Box::new(expr::App {
                fun: Some(Box::new(Expr {
                    location: None,
                    sum: Some(expr::Sum::Builtin(crate::ERROR)),
                })),
                args: vec![Expr {
                    location: None,
                    sum: Some(expr::Sum::BuiltinLit(BuiltinLit {
                        sum: Some(builtin_lit::Sum::TextInternedStr(8)),
                    })),
                }],
            }))),
        };

        // Choice 2: `failWithStatus "ERR_CUSTOM" 9 "status msg" emptyMap` at 0-based line 91, col 12 -> 1-based line 92, col 13.
        let fail_status_expr = Expr {
            location: make_loc(91, 12),
            sum: Some(expr::Sum::App(Box::new(expr::App {
                fun: Some(Box::new(Expr {
                    location: None,
                    sum: Some(expr::Sum::Builtin(crate::FAIL_WITH_STATUS)),
                })),
                args: vec![
                    Expr {
                        location: None,
                        sum: Some(expr::Sum::BuiltinLit(BuiltinLit {
                            sum: Some(builtin_lit::Sum::TextInternedStr(9)),
                        })),
                    },
                    Expr {
                        location: None,
                        sum: Some(expr::Sum::BuiltinLit(BuiltinLit {
                            sum: Some(builtin_lit::Sum::FailureCategory(9)),
                        })),
                    },
                    Expr {
                        location: None,
                        sum: Some(expr::Sum::BuiltinLit(BuiltinLit {
                            sum: Some(builtin_lit::Sum::TextInternedStr(10)),
                        })),
                    },
                    Expr {
                        location: None,
                        sum: Some(expr::Sum::Builtin(crate::TEXTMAP_EMPTY)),
                    },
                ],
            }))),
        };

        let pkg = Package {
            interned_strings: vec![
                "".into(),
                "LocMod".into(),
                "Probe".into(),
                "owner".into(),
                "this".into(),
                "self".into(),
                "arg".into(),
                "BoomError".into(),
                "boom".into(),
                "ERR_CUSTOM".into(),
                "status msg".into(),
                "BoomStatus".into(),
            ],
            interned_dotted_names: vec![
                InternedDottedName {
                    segments_interned_str: vec![1],
                },
                InternedDottedName {
                    segments_interned_str: vec![2],
                },
            ],
            modules: vec![Module {
                name_interned_dname: 0,
                templates: vec![DefTemplate {
                    tycon_interned_dname: 1,
                    param_interned_str: 4,
                    signatories: Some(owner_list.clone()),
                    choices: vec![
                        TemplateChoice {
                            name_interned_str: 7,
                            consuming: false,
                            controllers: Some(owner_list.clone()),
                            arg_binder: Some(VarWithType {
                                var_interned_str: 6,
                                r#type: Some(unit_ty.clone()),
                            }),
                            ret_type: Some(unit_ty.clone()),
                            update: Some(error_expr),
                            self_binder_interned_str: 5,
                            ..Default::default()
                        },
                        TemplateChoice {
                            name_interned_str: 11,
                            consuming: false,
                            controllers: Some(owner_list),
                            arg_binder: Some(VarWithType {
                                var_interned_str: 6,
                                r#type: Some(unit_ty.clone()),
                            }),
                            ret_type: Some(unit_ty),
                            update: Some(fail_status_expr),
                            self_binder_interned_str: 5,
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        let mut packages = BTreeMap::new();
        packages.insert("pkgLoc".to_string(), std::sync::Arc::new(pkg));
        let world = World {
            main_package_id: "pkgLoc".into(),
            packages,
            val_cache: crate::ValCache::default(),
            ctor_cache: crate::world::CtorCache::default(),
        };
        let mut engine = Engine::new(&world);
        let payload = Value::Record {
            tycon: Some("LocMod:Probe".into()),
            fields: vec![("owner".into(), Value::Party("Alice".into()))],
        };
        let created = engine
            .execute_create(&["Alice"], "LocMod:Probe", &payload)
            .expect("create Probe");

        // Verify `error` builtin location (line 78, col 9) and exact TR-A2 step accounting.
        let ((res_err, trace_err), steps_err) = crate::measure_eval_steps(|| {
            capture_execution_trace(|| {
                engine.execute_exercise(&["Alice"], &created.contract_id, "BoomError", &Value::Unit)
            })
        });
        assert!(res_err.is_err());
        let fail_err = trace_err.failure.expect("error failure");
        assert_eq!(fail_err.path, vec![0]);
        assert_eq!(fail_err.kind, TraceFailureKind::Exception);
        assert_eq!(
            fail_err.location,
            Some(TraceLocation {
                module: "LocMod".into(),
                line: 78,
                column: 9,
            })
        );
        assert_eq!(trace_err.nodes[0].steps.exclusive, steps_err);
        assert_eq!(trace_err.nodes[0].steps.inclusive, steps_err);

        // Verify `failWithStatus` builtin location (line 92, col 13) and exact TR-A2 step accounting.
        let ((res_st, trace_st), steps_st) = crate::measure_eval_steps(|| {
            capture_execution_trace(|| {
                engine.execute_exercise(
                    &["Alice"],
                    &created.contract_id,
                    "BoomStatus",
                    &Value::Unit,
                )
            })
        });
        assert!(res_st.is_err());
        let fail_st = trace_st.failure.expect("failWithStatus failure");
        assert_eq!(fail_st.path, vec![0]);
        assert_eq!(fail_st.kind, TraceFailureKind::Exception);
        assert_eq!(
            fail_st.location,
            Some(TraceLocation {
                module: "LocMod".into(),
                line: 92,
                column: 13,
            })
        );
        assert_eq!(trace_st.nodes[0].steps.exclusive, steps_st);
        assert_eq!(trace_st.nodes[0].steps.inclusive, steps_st);
    }
}
