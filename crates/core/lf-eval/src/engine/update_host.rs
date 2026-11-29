//! The engine as the machine's ledger host (`impl UpdateHost for Engine`) and its authorization checks.

use std::collections::BTreeSet;

use crate::{
    AuthDetail, AuthKind, AuthRule, EvalError, ExerciseRequest, FetchRequest, TryCheckpoint,
    UpdateHost, Value,
};

use super::{
    Checkpoint, Contract, Engine, EngineEvent, KeyLookup, RecordedKeyLookup, RolledBack,
    TraceAction, MAX_EXERCISE_DEPTH, PRECONDITION_FAILED,
};

/// Key maintainers must be signatories of the contract that carries the key.
fn require_subset_of_signatories(
    node_id: usize,
    package_id: &str,
    template_id: &str,
    maintainers: &[String],
    signatories: &[String],
) -> Result<(), EvalError> {
    let missing: Vec<String> = maintainers
        .iter()
        .filter(|m| !signatories.contains(m))
        .cloned()
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let authorized: BTreeSet<String> = signatories.iter().cloned().collect();
    Err(EvalError::Unauthorized {
        kind: AuthKind::Signatories,
        what: format!("key of {template_id} (maintainers must be signatories)"),
        required: maintainers.to_vec(),
        missing,
        authorized: authorized.clone(),
        detail: Some(Box::new(AuthDetail {
            node_id,
            rule: AuthRule::MaintainersNotSubsetOfSignatories,
            template_id: format!("{package_id}:{template_id}"),
            required_parties: maintainers.to_vec(),
            context_parties: authorized,
        })),
    })
}

pub(super) fn split_template(template_id: &str) -> Result<(&str, &str), EvalError> {
    template_id
        .split_once(':')
        .ok_or_else(|| EvalError::Host(format!("template id {template_id} is not Module:Type")))
}

/// `kind` records which Daml rule is being enforced; the check itself is the same set
/// inclusion (`required ⊆ authorized`). A failure is a typed `Unauthorized`, which a Daml
/// `try` does not catch.
fn require_covered(
    kind: AuthKind,
    rule: AuthRule,
    node_id: usize,
    full_template_id: &str,
    what: &str,
    required: &[String],
    authorized: &BTreeSet<String>,
) -> Result<(), EvalError> {
    let missing: Vec<&str> = required
        .iter()
        .filter(|party| !authorized.contains(*party))
        .map(String::as_str)
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(EvalError::Unauthorized {
        kind,
        what: what.to_string(),
        required: required.to_vec(),
        missing: missing.into_iter().map(str::to_string).collect(),
        authorized: authorized.clone(),
        detail: Some(Box::new(AuthDetail {
            node_id,
            rule,
            template_id: full_template_id.to_string(),
            required_parties: required.to_vec(),
            context_parties: authorized.clone(),
        })),
    })
}

impl UpdateHost for Engine<'_> {
    fn create_contract(&mut self, template_id: &str, payload: &Value) -> Result<String, EvalError> {
        let package_id = self.world.main_package_id().to_string();
        self.create_contract_in(&package_id, template_id, payload)
    }

    fn create_contract_in(
        &mut self,
        package_id: &str,
        template_id: &str,
        payload: &Value,
    ) -> Result<String, EvalError> {
        let _trace_guard = self.current_authorizers().ok().and_then(|auth| {
            crate::trace::enter_node(
                crate::trace::TraceNodeKind::Create,
                || format!("{package_id}:{template_id}"),
                None,
                auth,
            )
        });
        let res = (|| -> Result<String, EvalError> {
            // [CANTON-NOTE: SEMANTICS] A contract payload with a NUL character in a Text is refused (uncatchable); measured on
            // the JVM both for a command argument and for a create inside a choice (tests/oracle/lf-fatal).
            if crate::value_contains_nul(payload) {
                return Err(EvalError::MalformedText);
            }
            let (module, template) = split_template(template_id)?;
            // Daml checks the `ensure` precondition on creation; a violation is the built-in
            // PreconditionFailed Daml exception (so a surrounding `try` may catch it), not a
            // ledger error. That Daml lets `try` catch a failed `ensure` is documented
            // behaviour as far as we know, but it is not verified against Speedy here.
            // `into_uncaught` yields the same error_id/message strings as before this was a
            // catchable exception.
            if !self
                .world
                .eval_template_precond_in(package_id, module, template, payload)?
            {
                return Err(EvalError::Thrown(Box::new(Value::AnyException {
                    tycon: PRECONDITION_FAILED.to_string(),
                    payload: Box::new(Value::Record {
                        tycon: Some(PRECONDITION_FAILED.to_string()),
                        fields: vec![(
                            "message".to_string(),
                            Value::Text(format!("Template precondition violated: {template_id}")),
                        )],
                    }),
                })));
            }
            let node_id = self.next_node_idx;
            let full_template = format!("{package_id}:{template_id}");
            let signatories = self
                .world
                .eval_template_signatories_in(package_id, module, template, payload)?;
            crate::trace::set_current_actors(&signatories);
            let observers = self
                .world
                .eval_template_observers_in(package_id, module, template, payload)?;
            let key = self
                .world
                .eval_template_key_in(package_id, module, template, payload)?;
            if let Some((_, maintainers)) = &key {
                // [CANTON-NOTE: INVARIANT] Speedy `SBUCreate` checks empty key maintainers before `insertCreate` authorization,
                // and checks `maintainers ⊆ signatories` inside `authorizeCreate` (JVM 3.7.2: tests/oracle/key-diff).
                if maintainers.is_empty() {
                    return Err(EvalError::EmptyKeyMaintainers {
                        template_id: template_id.to_string(),
                    });
                }
            }
            // Every signatory must have authorized the create (`CreateMissingAuthorization`), then `NoSignatories` if empty,
            // then `MaintainersNotSubsetOfSignatories` (matching `AuthorizationChecker.authorizeCreate`).
            let authorizers = self.current_authorizers()?.clone();
            require_covered(
                AuthKind::Signatories,
                AuthRule::CreateMissingAuthorization,
                node_id,
                &full_template,
                &format!("create of {template_id}"),
                &signatories,
                &authorizers,
            )?;
            if signatories.is_empty() {
                return Err(EvalError::Unauthorized {
                    kind: AuthKind::Signatories,
                    what: format!("create of {template_id} (no signatories)"),
                    required: Vec::new(),
                    missing: Vec::new(),
                    authorized: authorizers.clone(),
                    detail: Some(Box::new(AuthDetail {
                        node_id,
                        rule: AuthRule::NoSignatories,
                        template_id: full_template,
                        required_parties: Vec::new(),
                        context_parties: authorizers,
                    })),
                });
            }
            if let Some((_, maintainers)) = &key {
                require_subset_of_signatories(
                    node_id,
                    package_id,
                    template_id,
                    maintainers,
                    &signatories,
                )?;
            }
            let contract_id = self.allocate_contract_id(
                package_id,
                template_id,
                payload,
                &signatories,
                &observers,
                key.as_ref().map(|(k, m)| (k, m.as_slice())),
            )?;
            let key_value = key.as_ref().map(|(k, _)| k.clone());
            if let Some((key, _maintainers)) = key {
                self.record_key(&contract_id, key);
            }
            self.next_node_idx += 1;
            self.ledger_effects += 1;
            if !self.checkpoints.is_empty() {
                self.effect_cids.push(contract_id.clone());
            }
            self.command_created.insert(contract_id.clone());
            self.contracts.insert(
                contract_id.clone(),
                Contract {
                    contract_id: contract_id.clone(),
                    package_id: package_id.to_string(),
                    template_id: template_id.to_string(),
                    payload: payload.clone(),
                    signatories,
                    observers,
                    active: true,
                    key: key_value,
                },
            );
            self.events.push(EngineEvent::Create {
                contract_id: contract_id.clone(),
                template_id: template_id.to_string(),
                depth: self.depth,
            });
            self.pending_by_key = None;
            self.action_trace.push(TraceAction::Create {
                contract_id: contract_id.clone(),
            });
            Ok(contract_id)
        })();
        crate::trace::finish_node_result(&res);
        res
    }

    fn exercise(&mut self, request: &ExerciseRequest<'_>) -> Result<Value, EvalError> {
        let _trace_guard = self.current_authorizers().ok().and_then(|auth| {
            crate::trace::enter_node(
                crate::trace::TraceNodeKind::Exercise,
                || format!("{}:{}", request.package_id, request.template_id),
                Some(request.choice),
                auth,
            )
        });
        let res = (|| -> Result<Value, EvalError> {
            if self.depth >= MAX_EXERCISE_DEPTH {
                return Err(EvalError::Host(format!(
                    "exercise nesting exceeds {MAX_EXERCISE_DEPTH}"
                )));
            }
            let (module, template) = split_template(request.template_id)?;
            let (payload, signatories) = {
                let contract = self.lookup_typed(
                    request.contract_id,
                    request.package_id,
                    request.template_id,
                )?;
                (contract.payload.clone(), contract.signatories.clone())
            };
            let controllers = self.world.eval_choice_controllers_in(
                request.package_id,
                module,
                template,
                request.choice,
                &payload,
                request.arg,
            )?;
            crate::trace::set_current_actors(&controllers);
            let observers = self.world.eval_choice_observers_in(
                request.package_id,
                module,
                template,
                request.choice,
                &payload,
                request.arg,
            )?;
            // [CANTON-NOTE: SEMANTICS] A choice whose controllers evaluate to the empty set cannot be exercised by anyone:
            // the JVM answers with an authorization failure (measured: `vote_close_without_sv_party`, a `controller sv`
            // with `sv = None`), it does not run the body.
            let node_id = self.next_node_idx;
            let full_template = format!("{}:{}", request.package_id, request.template_id);
            let authorizers = self.current_authorizers()?.clone();
            if controllers.is_empty() {
                return Err(EvalError::Unauthorized {
                    kind: AuthKind::Controllers,
                    what: format!(
                        "exercise of {}:{} (no controllers)",
                        request.template_id, request.choice
                    ),
                    required: Vec::new(),
                    missing: Vec::new(),
                    authorized: authorizers.clone(),
                    detail: Some(Box::new(AuthDetail {
                        node_id,
                        rule: AuthRule::NoControllers,
                        template_id: full_template,
                        required_parties: Vec::new(),
                        context_parties: authorizers,
                    })),
                });
            }
            // The actors of an exercise must be authorized by the *enclosing* context: the
            // top-level `act_as`, or the signatories+controllers of the parent exercise.
            require_covered(
                AuthKind::Controllers,
                AuthRule::ExerciseMissingAuthorization,
                node_id,
                &full_template,
                &format!("exercise of {}:{}", request.template_id, request.choice),
                &controllers,
                &authorizers,
            )?;
            self.next_node_idx += 1;
            let consuming = self.world.choice_is_consuming(
                request.package_id,
                module,
                template,
                request.choice,
            )?;
            // Consuming choices archive the contract *before* the body runs: the body then
            // cannot fetch or exercise `self` (it sees ContractNotActive).
            if consuming {
                if let Some(contract) = self.contracts.get_mut(request.contract_id) {
                    contract.active = false;
                    self.ledger_effects += 1;
                    if !self.checkpoints.is_empty() {
                        self.effect_cids.push(request.contract_id.to_string());
                    }
                }
            }
            let event_at = self.events.len();
            self.events.push(EngineEvent::Exercise {
                contract_id: request.contract_id.to_string(),
                choice: request.choice.to_string(),
                consuming,
                actors: controllers.clone(),
                depth: self.depth,
                argument: request.arg.clone(),
                result: None,
                interface_id: None,
                observers,
            });
            let by_key = self.pending_by_key.take().as_deref() == Some(request.contract_id);
            self.action_trace.push(TraceAction::Exercise {
                contract_id: request.contract_id.to_string(),
                consuming,
                by_key,
            });
            // Authority inside the body = contract signatories + choice controllers, nothing
            // else. Observers/other stakeholders confer no authority (cf. tx_model.rs, which
            // over-authorizes by using all stakeholders for children).
            let mut inner: BTreeSet<String> = signatories.into_iter().collect();
            inner.extend(controllers);
            self.authorizers.push(inner);
            self.depth += 1;
            let world = self.world;
            let result = world.eval_choice_update_in(
                request.package_id,
                module,
                template,
                request.choice,
                request.contract_id,
                &payload,
                request.arg,
                self,
            );
            self.depth -= 1;
            self.authorizers.pop();
            if let Ok(value) = &result {
                if let Some(EngineEvent::Exercise { result: slot, .. }) =
                    self.events.get_mut(event_at)
                {
                    *slot = Some(value.clone());
                }
            }
            result
        })();
        crate::trace::finish_node_result(&res);
        res
    }

    fn lookup_by_key(
        &mut self,
        package_id: &str,
        template_id: &str,
        key: &Value,
        n: usize,
        authorize: bool,
    ) -> Result<Vec<(String, Value)>, EvalError> {
        let _trace_guard = if authorize {
            self.current_authorizers().ok().and_then(|auth| {
                crate::trace::enter_node(
                    crate::trace::TraceNodeKind::Lookup,
                    || format!("{package_id}:{template_id}"),
                    None,
                    auth,
                )
            })
        } else {
            None
        };
        let res = (|| -> Result<Vec<(String, Value)>, EvalError> {
            let (module, template) = split_template(template_id)?;
            let maintainers = self
                .world
                .eval_key_maintainers_in(package_id, module, template, key)?;
            if authorize {
                crate::trace::set_current_actors(&maintainers);
            }
            if maintainers.is_empty() {
                return Err(EvalError::EmptyKeyMaintainers {
                    template_id: template_id.to_string(),
                });
            }
            if authorize {
                // [CANTON-NOTE: SEMANTICS] Speedy `authorizeQueryByKey`: the maintainers must be covered by the current authority.
                let full_template = format!("{package_id}:{template_id}");
                require_covered(
                    AuthKind::Controllers,
                    AuthRule::LookupByKeyMissingAuthorization,
                    self.next_node_idx,
                    &full_template,
                    &format!("query by key of {template_id}"),
                    &maintainers,
                    self.current_authorizers()?,
                )?;
            }
            // [CANTON-NOTE: SEMANTICS] A key lookup sees: (1) contracts created in this command newest-first, (2) explicitly
            // disclosed contracts in caller-supplied disclosure order, (3) participant-known global contracts visible to
            // `actAs ∪ readAs` newest-first (deduplicated). Measured on JVM 3.7.2 (`NUCKTests.daml` & `tests/oracle/key-diff`).
            // Canton 3.7.2 has no divulgence (`tests/oracle/divulgence`).
            // During view replay (`view_key_resolutions.is_some()`), `resolve_keys` reads only local creates + the view's
            // `resolved_keys`, and `active_contracts_matching_key` checks view inputs (`ReplayContractLookup.otherContracts`)
            // without misusing `exercise.actors` as submitter visibility (FO-F1).
            let hits = self.resolve_keys(package_id, template_id, key, n, |p| {
                self.authorizers.first().is_some_and(|s| s.contains(p))
            })?;
            let found: Vec<(String, Value)> = hits
                .into_iter()
                .map(|c| (c.contract_id.clone(), c.payload.clone()))
                .collect();
            let contract_ids: Vec<String> = found.iter().map(|(id, _)| id.clone()).collect();
            let missed_in_view = if self.view_key_resolutions.is_some() && contract_ids.len() < n {
                self.active_contracts_matching_key(package_id, template_id, key, &contract_ids)?
            } else {
                Vec::new()
            };
            let package_name = self.required_package_name(package_id)?;
            let lookup = KeyLookup {
                package_name,
                template_id: template_id.to_string(),
                key: key.clone(),
                contract_ids,
                limit: n,
                missed_in_view,
            };
            self.recorded_key_lookups.push(RecordedKeyLookup {
                package_id: package_id.to_string(),
                lookup: lookup.clone(),
                event_pos: self.events.len().saturating_sub(self.command_events_start),
                depth: self.depth,
                is_query: authorize,
            });
            if authorize {
                self.pending_by_key = None;
                self.action_trace.push(TraceAction::QueryByKey {
                    package_id: package_id.to_string(),
                    template_id: template_id.to_string(),
                    key: Box::new(key.clone()),
                    contract_ids: lookup.contract_ids.clone(),
                    exhaustive: lookup.is_exhaustive(),
                });
            } else {
                self.pending_by_key = lookup.contract_ids.first().cloned();
            }
            self.key_lookups.push(lookup);
            if authorize {
                self.next_node_idx += 1;
            }
            Ok(found)
        })();
        if authorize {
            crate::trace::finish_node_result(&res);
        }
        res
    }

    fn fetch(&mut self, request: &FetchRequest<'_>) -> Result<Value, EvalError> {
        let _trace_guard = self.current_authorizers().ok().and_then(|auth| {
            crate::trace::enter_node(
                crate::trace::TraceNodeKind::Fetch,
                || format!("{}:{}", request.package_id, request.template_id),
                None,
                auth,
            )
        });
        let res = (|| -> Result<Value, EvalError> {
            let contract =
                self.lookup_typed(request.contract_id, request.package_id, request.template_id)?;
            if !self.visible_to_submitters(contract) {
                return Err(EvalError::ContractNotFound {
                    contract_id: request.contract_id.to_string(),
                });
            }
            self.authorize_fetch(contract)?;
            let payload = contract.payload.clone();
            let stakeholders: BTreeSet<&String> = contract
                .signatories
                .iter()
                .chain(contract.observers.iter())
                .collect();
            let authorizers: Vec<String> = self
                .current_authorizers()?
                .iter()
                .filter(|p| stakeholders.contains(p))
                .cloned()
                .collect();
            crate::trace::set_current_actors(&authorizers);
            self.events.push(EngineEvent::Fetch {
                contract_id: request.contract_id.to_string(),
                depth: self.depth,
                authorizers,
                interface_id: None,
            });
            let by_key = self.pending_by_key.take().as_deref() == Some(request.contract_id);
            self.action_trace.push(TraceAction::Fetch {
                contract_id: request.contract_id.to_string(),
                by_key,
            });
            self.next_node_idx += 1;
            Ok(payload)
        })();
        crate::trace::finish_node_result(&res);
        res
    }

    fn exercise_interface(
        &mut self,
        request: &crate::ExerciseInterfaceRequest<'_>,
    ) -> Result<Value, EvalError> {
        let _trace_guard = self.current_authorizers().ok().and_then(|auth| {
            crate::trace::enter_node(
                crate::trace::TraceNodeKind::Exercise,
                || format!("{}:{}", request.interface_package_id, request.interface_id),
                Some(request.choice),
                auth,
            )
        });
        let res = (|| -> Result<Value, EvalError> {
            if self.depth >= MAX_EXERCISE_DEPTH {
                return Err(EvalError::Host(format!(
                    "exercise nesting exceeds {MAX_EXERCISE_DEPTH}"
                )));
            }
            let (package_id, template_id, payload, signatories) = {
                let contract = self.lookup(request.contract_id)?;
                (
                    contract.package_id.clone(),
                    contract.template_id.clone(),
                    contract.payload.clone(),
                    contract.signatories.clone(),
                )
            };
            crate::trace::set_current_template_id(|| format!("{package_id}:{template_id}"));
            if !self.world.template_implements(
                &package_id,
                &template_id,
                request.interface_package_id,
                request.interface_id,
            )? {
                return Err(EvalError::Host(format!(
                    "contract {} ({template_id}) does not implement {}",
                    request.contract_id, request.interface_id
                )));
            }
            let iface_val = Value::Iface {
                package_id: package_id.clone(),
                template: template_id.clone(),
                payload: Box::new(payload),
            };
            if let Some(guard) = request.guard {
                match self.world.apply_closed(guard, vec![iface_val.clone()])? {
                    Value::Bool(true) => {}
                    _ => return Err(EvalError::Host("Exercise guard failed".to_string())),
                }
            }
            let controllers = self.world.eval_interface_choice_controllers_in(
                request.interface_package_id,
                request.interface_id,
                request.choice,
                &iface_val,
                request.arg,
            )?;
            crate::trace::set_current_actors(&controllers);
            let observers = self.world.eval_interface_choice_observers_in(
                request.interface_package_id,
                request.interface_id,
                request.choice,
                &iface_val,
                request.arg,
            )?;
            // [CANTON-NOTE: SEMANTICS] Same rule as for template choices: an interface choice whose controllers are the
            // empty set (`controller actors` with `actors = []`) is an authorization failure on the JVM (measured:
            // `t2_actors_empty`, `ti2_accept_empty_actors`), not a body that runs.
            let node_id = self.next_node_idx;
            let full_template = format!("{package_id}:{template_id}");
            let authorizers = self.current_authorizers()?.clone();
            if controllers.is_empty() {
                return Err(EvalError::Unauthorized {
                    kind: AuthKind::Controllers,
                    what: format!(
                        "exercise of {}:{} (no controllers)",
                        request.interface_id, request.choice
                    ),
                    required: Vec::new(),
                    missing: Vec::new(),
                    authorized: authorizers.clone(),
                    detail: Some(Box::new(AuthDetail {
                        node_id,
                        rule: AuthRule::NoControllers,
                        template_id: full_template,
                        required_parties: Vec::new(),
                        context_parties: authorizers,
                    })),
                });
            }
            require_covered(
                AuthKind::Controllers,
                AuthRule::ExerciseMissingAuthorization,
                node_id,
                &full_template,
                &format!("exercise of {}:{}", request.interface_id, request.choice),
                &controllers,
                &authorizers,
            )?;
            self.next_node_idx += 1;
            let consuming = self.world.interface_choice_is_consuming(
                request.interface_package_id,
                request.interface_id,
                request.choice,
            )?;
            if consuming {
                if let Some(contract) = self.contracts.get_mut(request.contract_id) {
                    contract.active = false;
                    self.ledger_effects += 1;
                    if !self.checkpoints.is_empty() {
                        self.effect_cids.push(request.contract_id.to_string());
                    }
                }
            }
            let event_at = self.events.len();
            self.events.push(EngineEvent::Exercise {
                contract_id: request.contract_id.to_string(),
                choice: request.choice.to_string(),
                consuming,
                actors: controllers.clone(),
                depth: self.depth,
                argument: request.arg.clone(),
                result: None,
                interface_id: Some(format!(
                    "{}:{}",
                    request.interface_package_id, request.interface_id
                )),
                observers,
            });
            self.pending_by_key = None;
            self.action_trace.push(TraceAction::Exercise {
                contract_id: request.contract_id.to_string(),
                consuming,
                by_key: false,
            });
            // Authority inside the body = contract signatories + choice controllers (as for template choices).
            let mut inner: BTreeSet<String> = signatories.into_iter().collect();
            inner.extend(controllers);
            self.authorizers.push(inner);
            self.depth += 1;
            let world = self.world;
            let result = world.eval_interface_choice_update_in(
                request.interface_package_id,
                request.interface_id,
                request.choice,
                request.contract_id,
                &iface_val,
                request.arg,
                self,
            );
            self.depth -= 1;
            self.authorizers.pop();
            if let Ok(value) = &result {
                if let Some(EngineEvent::Exercise { result: slot, .. }) =
                    self.events.get_mut(event_at)
                {
                    *slot = Some(value.clone());
                }
            }
            result
        })();
        crate::trace::finish_node_result(&res);
        res
    }

    fn fetch_contract(
        &mut self,
        contract_id: &str,
        interface_id: Option<&str>,
    ) -> Result<crate::FetchedContract, EvalError> {
        let _trace_guard = self.current_authorizers().ok().and_then(|auth| {
            crate::trace::enter_node(
                crate::trace::TraceNodeKind::Fetch,
                || interface_id.unwrap_or("").to_string(),
                None,
                auth,
            )
        });
        let res = (|| -> Result<crate::FetchedContract, EvalError> {
            let contract = self.lookup(contract_id)?;
            crate::trace::set_current_template_id(|| {
                format!("{}:{}", contract.package_id, contract.template_id)
            });
            if !self.visible_to_submitters(contract) {
                return Err(EvalError::ContractNotFound {
                    contract_id: contract_id.to_string(),
                });
            }
            self.authorize_fetch(contract)?;
            let fetched = crate::FetchedContract {
                package_id: contract.package_id.clone(),
                template_id: contract.template_id.clone(),
                payload: contract.payload.clone(),
            };
            let stakeholders: BTreeSet<&String> = contract
                .signatories
                .iter()
                .chain(contract.observers.iter())
                .collect();
            let authorizers: Vec<String> = self
                .current_authorizers()?
                .iter()
                .filter(|p| stakeholders.contains(p))
                .cloned()
                .collect();
            crate::trace::set_current_actors(&authorizers);
            self.events.push(EngineEvent::Fetch {
                contract_id: contract_id.to_string(),
                depth: self.depth,
                authorizers,
                interface_id: interface_id.map(String::from),
            });
            self.pending_by_key = None;
            self.action_trace.push(TraceAction::Fetch {
                contract_id: contract_id.to_string(),
                by_key: false,
            });
            self.next_node_idx += 1;
            Ok(fetched)
        })();
        crate::trace::finish_node_result(&res);
        res
    }

    fn get_time(&mut self) -> Result<i64, EvalError> {
        Ok(self.now_micros)
    }

    fn begin_try(&mut self) -> Result<TryCheckpoint, EvalError> {
        if self.checkpoints.len() >= super::MAX_TRY_DEPTH {
            return Err(EvalError::Host(format!(
                "try nesting exceeded maximum depth of {}",
                super::MAX_TRY_DEPTH
            )));
        }
        // [CANTON-NOTE: SEMANTICS] `PartialTransaction.beginTry` reserves `NodeId(nextNodeIdx)` for the
        // `Rollback` node and never rewinds `nextNodeIdx` on `endTry` or `rollbackTry`.
        self.next_node_idx += 1;
        self.checkpoints.push(Checkpoint {
            effects: self.ledger_effects,
            effect_cids_len: self.effect_cids.len(),
            imported_in_try_len: self.imported_in_try.len(),
            events_len: self.events.len(),
            authorizers: self.authorizers.clone(),
            depth: self.depth,
            trace_checkpoint: crate::trace::begin_try(),
        });
        Ok(TryCheckpoint(self.checkpoints.len() - 1))
    }

    fn end_try(&mut self, checkpoint: TryCheckpoint) -> Result<(), EvalError> {
        // Dropping the snapshot keeps the body's effects. Newer checkpoints cannot be open
        // on a normal exit (try frames nest properly); truncating keeps the stack honest
        // even if one leaked.
        let res = self.take_checkpoint(checkpoint).map(|_| ());
        if self.checkpoints.is_empty() {
            self.effect_cids.clear();
            self.imported_in_try.clear();
        }
        res
    }

    fn abort_try(&mut self, checkpoint: TryCheckpoint) -> Result<(), EvalError> {
        let snapshot = self.take_checkpoint(checkpoint)?;
        // [CANTON-NOTE: SEMANTICS] Speedy refuses to roll back a `try` body that had a ledger effect: if any contract
        // was created or consumed (archived) since `begin_try`, the exception that reaches the `try` becomes an
        // `EffectfulRollbackError` instead of being handled (`ContractStateMachine.Journal.abortTry`:
        // `createdInThisTimeline` or `consumedBy` grew). This happens even when the `catch` would not have matched the
        // exception, because Speedy rolls back before it looks at the handler. Non-consuming exercises, fetches and key
        // lookups are not effects, and a nested `try` that rolled back cleanly leaves no trace. Measured on JVM 3.7.2
        // for LF 2.1 and 2.3 (`rb*` scenarios in tests/oracle/key-diff).
        // [CANTON-NOTE: WHY] Effects are tracked via O(delta) `effect_cids` instead of cloning the entire ACS on every
        // `begin_try` (`RT-032`).
        if self.ledger_effects != snapshot.effects {
            let mut contracts: Vec<String> = self.effect_cids[snapshot.effect_cids_len..].to_vec();
            contracts.sort();
            contracts.dedup();
            if self.checkpoints.is_empty() {
                self.effect_cids.clear();
                self.imported_in_try.clear();
            }
            return Err(EvalError::EffectfulRollback { contracts });
        }
        for cid in self.imported_in_try.drain(snapshot.imported_in_try_len..) {
            self.contracts.remove(&cid);
            self.keys.remove(&cid);
        }
        crate::trace::abort_try(snapshot.trace_checkpoint);
        if self.checkpoints.is_empty() {
            self.effect_cids.clear();
            self.imported_in_try.clear();
        }
        // [CANTON-NOTE: SEMANTICS] Caught `try` rollbacks preserve `key_lookups`,
        // `recorded_key_lookups`, and `action_trace` because Canton transaction trees retain
        // the `Rollback` node's fetches and key queries for confirming-participant view conformance
        // (verified by `caught_try_preserves_fetches_and_key_queries_in_action_trace_without_polluting_events`).
        // Whole-command failure in `atomically` truncates `key_lookups` instead.
        self.pending_by_key = None;
        // keep what the body journaled for the positions of what follows (a rollback takes no index, its nodes do)
        let mut removed: Vec<EngineEvent> = Vec::new();
        let nested: Vec<RolledBack> = {
            let (inside, outside): (Vec<_>, Vec<_>) = std::mem::take(&mut self.rolled_back)
                .into_iter()
                .partition(|g| g.at >= snapshot.events_len);
            self.rolled_back = outside;
            inside
        };
        let body: Vec<EngineEvent> = self.events.drain(snapshot.events_len..).collect();
        for offset in 0..=body.len() {
            for group in nested
                .iter()
                .filter(|g| g.at - snapshot.events_len == offset)
            {
                removed.extend(group.events.iter().cloned());
            }
            if let Some(event) = body.get(offset) {
                removed.push(event.clone());
            }
        }
        if !removed.is_empty() {
            self.rolled_back.push(RolledBack {
                at: snapshot.events_len,
                events: removed,
            });
        }
        self.authorizers = snapshot.authorizers;
        self.depth = snapshot.depth;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::World;
    use lf_archive::proto::daml_lf_2::{
        self, def_data_type, expr, r#type, BuiltinCon, BuiltinType, DefDataType, DefTemplate, Expr,
        FieldWithType, InternedDottedName, Module, Package, PackageMetadata, Type, VarWithType,
    };
    use std::collections::HashMap;

    fn synth_keyed_world(pkg_id: &str, pkg_name: Option<&str>) -> World {
        let mut strs: Vec<String> = vec![
            "".into(),
            "M".into(),
            "Item".into(),
            "owner".into(),
            "this".into(),
            "key".into(),
            "1.0.0".into(),
        ];
        let metadata = pkg_name.map(|name| {
            let name_idx = strs.len() as i32;
            strs.push(name.into());
            PackageMetadata {
                name_interned_str: name_idx,
                version_interned_str: 6,
                ..Default::default()
            }
        });
        let dns = vec![
            InternedDottedName {
                segments_interned_str: vec![1],
            },
            InternedDottedName {
                segments_interned_str: vec![2],
            },
        ];
        let ex = |sum: expr::Sum| Expr {
            sum: Some(sum),
            ..Default::default()
        };
        let party_ty = Type {
            sum: Some(r#type::Sum::Builtin(r#type::Builtin {
                builtin: BuiltinType::Party as i32,
                args: vec![],
            })),
        };
        let owner_e = ex(expr::Sum::RecProj(Box::new(expr::RecProj {
            tycon: None,
            field_interned_str: 3,
            record: Some(Box::new(ex(expr::Sum::VarInternedStr(4)))),
        })));
        let list1 = |v: Expr| {
            ex(expr::Sum::Cons(Box::new(expr::Cons {
                r#type: None,
                front: vec![v],
                tail: Some(Box::new(ex(expr::Sum::Nil(expr::Nil { r#type: None })))),
            })))
        };
        let tmpl = DefTemplate {
            tycon_interned_dname: 1,
            param_interned_str: 4,
            precond: Some(ex(expr::Sum::BuiltinCon(BuiltinCon::ConTrue as i32))),
            signatories: Some(list1(owner_e.clone())),
            observers: Some(ex(expr::Sum::Nil(expr::Nil { r#type: None }))),
            key: Some(daml_lf_2::def_template::DefKey {
                r#type: Some(party_ty.clone()),
                key_expr: Some(owner_e),
                maintainers: Some(ex(expr::Sum::Abs(Box::new(expr::Abs {
                    param: vec![VarWithType {
                        var_interned_str: 5,
                        r#type: Some(party_ty.clone()),
                    }],
                    body: Some(Box::new(list1(ex(expr::Sum::VarInternedStr(5))))),
                })))),
            }),
            ..Default::default()
        };
        let item_data = DefDataType {
            name_interned_dname: 1,
            data_cons: Some(def_data_type::DataCons::Record(def_data_type::Fields {
                fields: vec![FieldWithType {
                    field_interned_str: 3,
                    r#type: Some(party_ty),
                }],
            })),
            ..Default::default()
        };
        let loaded = lf_archive::LoadedDar {
            archive: lf_archive::DarArchive {
                main_dalf_name: "synth.dalf".into(),
                main_package_id: pkg_id.into(),
                lf_version: "2.3".into(),
                package_name: pkg_name.map(str::to_string),
                package_version: Some("1.0.0".into()),
                manifest_name: pkg_name.map(str::to_string),
                manifest_version: Some("1.0.0".into()),
                dalfs: vec![],
                modules: vec!["M".into()],
                module_surfaces: vec![],
            },
            packages: HashMap::from([(
                pkg_id.into(),
                Package {
                    modules: vec![Module {
                        name_interned_dname: 0,
                        data_types: vec![item_data],
                        templates: vec![tmpl],
                        ..Default::default()
                    }],
                    interned_strings: strs,
                    interned_dotted_names: dns,
                    metadata,
                    ..Default::default()
                },
            )]),
            package_versions: HashMap::from([(pkg_id.into(), "2.3".into())]),
            manifest_dalfs: vec!["synth.dalf".into()],
        };
        let mut world = World::empty();
        world.add_loaded_dar(&loaded);
        world
    }

    /// U-65-R1-F1: `lookup_by_key` and `resolve_keys_from_view` must fail closed on packages with
    /// missing (`None`) or empty (`""`) `package_name` metadata and must never treat `pn == ""` in
    /// `view_key_resolutions` as a wildcard match.
    #[test]
    fn lookup_by_key_and_view_resolutions_fail_closed_on_missing_or_empty_package_name_f1() {
        let alice = "alice::1220aa";
        let key_val = Value::Party(alice.into());
        let key_bytes = key_val.to_lf_value().encode_to_vec();

        // 1. Package with `metadata: None` fails closed on both normal lookup and view-guided lookup.
        let pkg_none = "aa".repeat(32);
        let world_none = synth_keyed_world(&pkg_none, None);
        let mut eng_none = Engine::new(&world_none);
        let err = eng_none
            .atomically(&[alice], |host| {
                host.lookup_by_key(&pkg_none, "M:Item", &key_val, 1, false)
            })
            .unwrap_err();
        assert!(
            matches!(err, EvalError::Host(_)),
            "expected Host err, got {err:?}"
        );

        eng_none.resolve_keys_from_view(vec![(
            "any-pkg".into(),
            "M:Item".into(),
            key_bytes.clone(),
            vec![],
        )]);
        let err_view = eng_none
            .atomically(&[alice], |host| {
                host.lookup_by_key(&pkg_none, "M:Item", &key_val, 1, true)
            })
            .unwrap_err();
        assert!(
            matches!(err_view, EvalError::Host(_)),
            "expected Host err under view_key_resolutions, got {err_view:?}"
        );

        // 2. Package with empty `package_name == ""` fails closed.
        let pkg_empty = "bb".repeat(32);
        let world_empty = synth_keyed_world(&pkg_empty, Some(""));
        let mut eng_empty = Engine::new(&world_empty);
        let err_empty = eng_empty
            .atomically(&[alice], |host| {
                host.lookup_by_key(&pkg_empty, "M:Item", &key_val, 1, false)
            })
            .unwrap_err();
        assert!(
            matches!(err_empty, EvalError::Host(ref m) if m.contains("empty package_name")),
            "expected Host err mentioning empty package_name, got {err_empty:?}"
        );

        // 3. Valid package does NOT wildcard-match an empty `pn == ""` entry in `view_key_resolutions`.
        let pkg_ok = "cc".repeat(32);
        let world_ok = synth_keyed_world(&pkg_ok, Some("valid-pkg"));
        let mut eng_ok = Engine::new(&world_ok);
        eng_ok
            .import_contract(Contract {
                contract_id: "c1".into(),
                package_id: pkg_ok.clone(),
                template_id: "M:Item".into(),
                payload: Value::Record {
                    tycon: Some("M:Item".into()),
                    fields: vec![("owner".into(), Value::Party(alice.into()))],
                },
                signatories: vec![alice.into()],
                observers: vec![],
                active: true,
                key: None,
            })
            .unwrap();
        eng_ok.resolve_keys_from_view(vec![(
            String::new(),
            "M:Item".into(),
            key_bytes,
            vec!["c1".into()],
        )]);
        let found = eng_ok
            .atomically(&[alice], |host| {
                host.lookup_by_key(&pkg_ok, "M:Item", &key_val, 1, true)
            })
            .unwrap();
        assert!(
            found.is_empty(),
            "empty package_name in view_key_resolutions must not wildcard-match valid-pkg"
        );
    }

    /// U-67-R1-F4 / Small Finding #5: `same_package_name` must fail closed on missing (`None`) or
    /// empty (`""`) `PackageMetadata.name` even when `pkg_a == pkg_b` (no unvalidated `package_id`
    /// equality short-circuit).
    #[test]
    fn same_package_name_fails_closed_on_missing_or_empty_metadata_even_when_package_ids_match() {
        let alice = "alice::1220aa";
        let key_val = Value::Party(alice.into());
        let import_item = |eng: &mut Engine<'_>, pkg_id: &str| {
            eng.import_contract(Contract {
                contract_id: "c1".into(),
                package_id: pkg_id.to_string(),
                template_id: "M:Item".into(),
                payload: Value::Record {
                    tycon: Some("M:Item".into()),
                    fields: vec![("owner".into(), Value::Party(alice.into()))],
                },
                signatories: vec![alice.into()],
                observers: vec![],
                active: true,
                key: None,
            })
            .unwrap();
        };

        // 1. Missing metadata (`None`) with `pkg_a == pkg_b`: both `contract_by_key` and
        // `active_contracts_matching_key` must fail closed with `EvalError::Host`.
        let pkg_none = "dd".repeat(32);
        let world_none = synth_keyed_world(&pkg_none, None);
        let mut eng_none = Engine::new(&world_none);
        import_item(&mut eng_none, &pkg_none);
        let err_key = eng_none
            .contract_by_key(&pkg_none, "M:Item", &key_val, &[alice])
            .unwrap_err();
        assert!(
            matches!(err_key, EvalError::Host(_)),
            "contract_by_key must fail closed when metadata is None even if pkg_a == pkg_b: {err_key:?}"
        );
        let err_active = eng_none
            .active_contracts_matching_key(&pkg_none, "M:Item", &key_val, &[])
            .unwrap_err();
        assert!(
            matches!(err_active, EvalError::Host(_)),
            "active_contracts_matching_key must fail closed when metadata is None even if pkg_a == pkg_b: {err_active:?}"
        );

        // 2. Empty `package_name` (`Some("")`) with `pkg_a == pkg_b`: both paths fail closed.
        let pkg_empty = "ee".repeat(32);
        let world_empty = synth_keyed_world(&pkg_empty, Some(""));
        let mut eng_empty = Engine::new(&world_empty);
        import_item(&mut eng_empty, &pkg_empty);
        let err_empty_key = eng_empty
            .contract_by_key(&pkg_empty, "M:Item", &key_val, &[alice])
            .unwrap_err();
        assert!(
            matches!(err_empty_key, EvalError::Host(ref m) if m.contains("empty package_name")),
            "contract_by_key must fail closed on empty package_name even if pkg_a == pkg_b: {err_empty_key:?}"
        );
        let err_empty_active = eng_empty
            .active_contracts_matching_key(&pkg_empty, "M:Item", &key_val, &[])
            .unwrap_err();
        assert!(
            matches!(err_empty_active, EvalError::Host(ref m) if m.contains("empty package_name")),
            "active_contracts_matching_key must fail closed on empty package_name even if pkg_a == pkg_b: {err_empty_active:?}"
        );
    }
}
