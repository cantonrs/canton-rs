use super::errors::{map_submit_err, refuse, sync_rejected};
use super::{command_tag, transaction, NodeCommitter, Recorded, Recording, Replay};
use crate::service::{
    ApiError, ProtocolCommitter, ProtocolParticipantVettedState, ProtocolRoutingView,
    ProtocolVettedPackage, ProtocolVettedState, TransactionCommit,
};
use canton_participant::node::{ExerciseCommand, SharedNode, Verdict};
use lf_eval::engine::NewContract;
use lf_eval::tx_model::Node as TxNode;

fn not_connected_to_synchronizer(sync_id: &str) -> ApiError {
    ApiError::SynchronizerRejected {
        code: "PACKAGE_SERVICE_NOT_CONNECTED_TO_SYNCHRONIZER".into(),
        cause: format!(
            "Cannot upload a dar because the participant is not connected to synchronizer '{sync_id}'."
        ),
        grpc_code: 9,
        http_status: 400,
        category: 9,
        details: None,
    }
}

fn cannot_autodetect_synchronizer(connected: &[String]) -> ApiError {
    let detail = if connected.is_empty() {
        "no synchronizers currently connected".to_string()
    } else {
        format!("currently connected synchronizers {}", connected.join(", "))
    };
    ApiError::SynchronizerRejected {
        code: "PACKAGE_SERVICE_CANNOT_AUTODETECT_SYNCHRONIZER".into(),
        cause: format!("Cannot autodetect synchronizer: {detail}"),
        grpc_code: 9,
        http_status: 400,
        category: 9,
        details: None,
    }
}

fn node_vetted_state(node: &SharedNode) -> Result<ProtocolVettedState, ApiError> {
    node.with(|n| {
        let synchronizer_id = canton_participant::multi_node::logical(n.physical_synchronizer_id());
        let (entries, serial) = n.topology_vetted_state().unwrap_or_default();
        ProtocolVettedState {
            synchronizer_id,
            serial: u64::from(serial),
            packages: entries
                .into_iter()
                .map(|e| ProtocolVettedPackage {
                    package_id: e.package_id,
                    valid_from_micros: e.valid_from_inclusive,
                    valid_until_micros: e.valid_until_exclusive,
                })
                .collect(),
        }
    })
    .map_err(refuse)
}

impl NodeCommitter {
    /// Resolves the target synchronizer node per Canton 3.7.2 `CantonSyncService.autoDetectSynchronizer`
    /// (`CantonSyncService.scala:843-882`): explicit unknown/disconnected IDs fail closed with
    /// `PACKAGE_SERVICE_NOT_CONNECTED_TO_SYNCHRONIZER`, and omitting the ID when 0 or 2+ synchronizers
    /// are connected fails closed with `PACKAGE_SERVICE_CANNOT_AUTODETECT_SYNCHRONIZER` (U-61-R2-F1).
    fn resolve_vetting_node(
        &self,
        synchronizer_id: Option<&str>,
    ) -> Result<(&std::sync::Arc<SharedNode>, String), ApiError> {
        let mut connected = Vec::new();
        for node in self.all_nodes() {
            let phys = node
                .with(|n| n.physical_synchronizer_id().to_string())
                .map_err(refuse)?;
            let logical = canton_participant::multi_node::logical(&phys);
            connected.push((node, phys, logical));
        }
        if let Some(target) = synchronizer_id.filter(|s| !s.is_empty()) {
            let target_logical = canton_participant::multi_node::logical(target);
            for (node, phys, logical) in connected {
                if phys == target || logical == target_logical {
                    return Ok((node, logical));
                }
            }
            return Err(not_connected_to_synchronizer(target));
        }
        match connected.as_slice() {
            [(node, _, logical)] => Ok((*node, logical.clone())),
            _ => {
                let ids: Vec<String> = connected.into_iter().map(|(_, _, l)| l).collect();
                Err(cannot_autodetect_synchronizer(&ids))
            }
        }
    }
}

impl ProtocolCommitter for NodeCommitter {
    fn vetting_transaction(
        &self,
        package_ids: &[String],
        serial: u32,
    ) -> Option<crate::service::SignedTopologyRecord> {
        let signed = self
            .node
            .with(|n| {
                n.identity
                    .vetting_transaction_at_serial(package_ids, serial)
            })
            .ok()?;
        Some(crate::service::SignedTopologyRecord {
            transaction: signed.transaction.clone(),
            signatures: signed
                .signatures
                .iter()
                .map(prost::Message::encode_to_vec)
                .collect(),
            stored: canton_participant::topology_wire::stored_form(&signed),
        })
    }

    fn hosting_transaction(&self, hint: &str) -> Option<crate::service::HostedParty> {
        // the signature is deterministic (Ed25519), so this is the transaction the synchronizer was given
        let (party, signed) = self
            .node
            .with(|n| {
                (
                    n.identity.party_id(hint),
                    n.identity.party_hosting_transaction(hint),
                )
            })
            .ok()?;
        Some(crate::service::HostedParty {
            party,
            transaction: signed.transaction.clone(),
            signatures: signed
                .signatures
                .iter()
                .map(prost::Message::encode_to_vec)
                .collect(),
            stored: canton_participant::topology_wire::stored_form(&signed),
        })
    }

    fn allocate_party(&self, hint: &str) -> Option<Result<String, ApiError>> {
        // [CANTON-NOTE: SEMANTICS] on every synchronizer: the participant's party is the same id everywhere (its namespace), and a
        // contract can only move to a synchronizer where its stakeholders are hosted
        let mut hosted = None;
        for node in self.all_nodes() {
            let one = node
                .with(|node| node.host_party(hint, self.timeout))
                .map_err(refuse)
                .and_then(|r| r.map_err(refuse));
            if hosted.is_none() || one.is_err() {
                hosted = Some(one);
            }
        }
        hosted
    }

    fn traffic_cost_inputs(
        &self,
        act_as: &[String],
        at_micros: i64,
    ) -> Option<crate::cost_estimation::TrafficCostInputs> {
        self.node
            .with(|n| {
                let params = n.runtime.traffic_control()?;
                Some(crate::cost_estimation::TrafficCostInputs {
                    read_vs_write_scaling: u64::from(params.read_vs_write_scaling_factor),
                    base_event_cost: params.base_event_cost.unwrap_or(0),
                    free_confirmation_responses: params.free_confirmation_responses,
                    response: n
                        .runtime
                        .estimated_confirmation_response(act_as, at_micros)
                        .map(|e| (e.size, e.recipients)),
                })
            })
            .ok()
            .flatten()
    }

    fn prepared_transaction(
        &self,
        commits: &[TransactionCommit],
        command_id: &str,
        max_record_time: Option<i64>,
    ) -> Option<
        Result<
            canton_proto::com::daml::ledger::api::v2::interactive::PreparedTransaction,
            ApiError,
        >,
    > {
        // [CANTON-NOTE: LIMITATION] a transaction of one root (a create or an exercise) is offered; several commands are not
        let [commit] = commits else {
            return None;
        };
        let (roots, nodes, _) = commit.lf_tree.parts();
        let [root] = roots else {
            return None;
        };
        let submission = canton_participant::submit::Submission {
            external_authorization: Some(
                canton_proto::com::digitalasset::canton::protocol::v32::ExternalAuthorization {
                    authentications: Vec::new(),
                    hashing_scheme_version: 0,
                    max_record_time,
                },
            ),
        };
        let read = |node: &mut canton_participant::node::Node,
                    built: canton_participant::submit::Built| {
            canton_participant::external_hash::prepared_transaction(
                &node.runtime.engine,
                &built.tree,
            )
        };
        match nodes.get(root)? {
            TxNode::Create { .. } => {
                let [created] = commit.created_contracts.as_slice() else {
                    return None;
                };
                // the draws the contract id was allocated with: the same request is rebuilt, under the submission's command id
                // [CANTON-NOTE: DEFENSIVE] an id the protocol did not allocate (it could not build the request yet, e.g. a host of a
                // stakeholder is not in its topology) gives no prepared transaction its confirmers would accept: refused, not replaced
                let Some(recorded) = self
                    .recorded
                    .lock()
                    .ok()
                    .and_then(|r| r.get(&created.contract_id).cloned())
                else {
                    return Some(Err(refuse(format!(
                        "the protocol did not allocate {}: the request cannot be prepared yet",
                        created.contract_id
                    ))));
                };
                let template = transaction::qualified_template(created);
                let mut replay = Replay {
                    draws: recorded.draws,
                    at: 0,
                };
                let built = self.node.with(|node| {
                    let prepared = node.prepare_create_as(
                        &self.package_name,
                        &template,
                        &created.payload_value,
                        command_id,
                        recorded.now,
                        &mut replay,
                        submission,
                    )?;
                    read(node, prepared.built)
                });
                Some(built.map_err(refuse).and_then(|r| r.map_err(refuse)))
            }
            TxNode::Exercise {
                contract_id,
                choice,
                acting_parties,
                consuming,
                ..
            } => {
                let parts = match transaction::exercise_parts(
                    commit,
                    &contract_id.0,
                    *consuming,
                    acting_parties.iter().cloned().collect(),
                ) {
                    Ok(parts) => parts,
                    Err(e) => return Some(Err(e)),
                };
                let created = &commit.created_contracts;
                // the plan of the request: the one the ids of its creates were promised under, or a new one kept for the execution
                let plan = if created.is_empty() {
                    let plan = match self.node_holding(&contract_id.0).with(|n| n.plan_roots(1)) {
                        Ok(Ok(mut plans)) => plans.pop()?,
                        Ok(Err(e)) => return Some(Err(refuse(e))),
                        Err(e) => return Some(Err(refuse(e))),
                    };
                    let mut kept = self.prepared_plans.lock().ok()?;
                    if kept.len() >= super::MAX_PROMISES {
                        kept.pop_first();
                    }
                    kept.insert(command_id.to_string(), plan.clone());
                    plan
                } else {
                    let plan = self
                        .session_of
                        .lock()
                        .ok()
                        .and_then(|s| s.get(&created[0].contract_id).copied())
                        .and_then(|key| Some(self.exercises.lock().ok()?.get(&key)?.plan.clone()));
                    match plan {
                        Some(plan) => plan,
                        None => {
                            return Some(Err(refuse(format!(
                            "the protocol did not promise {}: the request cannot be prepared yet",
                            created[0].contract_id
                        ))))
                        }
                    }
                };
                let entries = transaction::tree_entries(&parts, created);
                let root = canton_participant::node::ExerciseRoot {
                    contract_id_hex: &contract_id.0,
                    choice,
                    argument: &parts.argument,
                    actors: &parts.actors,
                    observers: &parts.observers,
                    entries: &entries,
                    root_interface_id: transaction::root_interface_id(commit),
                    root_by_key: commit.root_by_key,
                    root_package_id: commit.root_package_id.as_deref(),
                };
                let built = self.node_holding(&contract_id.0).with(|node| {
                    let built = node.prepare_exercise_as(
                        &self.package_name,
                        &root,
                        command_id,
                        Some(plan),
                        &commit.disclosed_contracts,
                        &submission,
                    )?;
                    read(node, built)
                });
                Some(built.map_err(refuse).and_then(|r| r.map_err(refuse)))
            }
            _ => None,
        }
    }

    fn priced_confirmation_request(
        &self,
        commits: &[TransactionCommit],
        command_id: &str,
        external: Option<
            &canton_proto::com::digitalasset::canton::protocol::v32::ExternalAuthorization,
        >,
    ) -> Option<Result<Vec<(usize, usize)>, ApiError>> {
        // [CANTON-NOTE: LIMITATION] a transaction of one root (a create or an exercise) is built without sending; several commands in
        // one transaction (`commit_roots`) are not priced yet
        let [commit] = commits else {
            return None;
        };
        let (roots, nodes, _) = commit.lf_tree.parts();
        let [root] = roots else {
            return None;
        };
        // [CANTON-NOTE: SEMANTICS] the official estimator builds the request with the submitter info of the prepare (its command id) and, for
        // external parties, the mock signatures `external` carries (`TrafficCostEstimator.estimateConfirmationRequestCost`)
        let submission = canton_participant::submit::Submission {
            external_authorization: external.cloned(),
        };
        let priced = match nodes.get(root)? {
            TxNode::Create { .. } => {
                let [created] = commit.created_contracts.as_slice() else {
                    return None;
                };
                let template = transaction::qualified_template(created);
                self.node
                    .with(|node| {
                        node.priced_create_request(
                            &self.package_name,
                            &template,
                            &created.payload_value,
                            command_id,
                            &submission,
                        )
                    })
                    .map_err(refuse)
                    .and_then(|r| r.map_err(map_submit_err))
            }
            TxNode::Exercise {
                contract_id,
                choice,
                acting_parties,
                consuming,
                ..
            } => {
                let parts = match transaction::exercise_parts(
                    commit,
                    &contract_id.0,
                    *consuming,
                    acting_parties.iter().cloned().collect(),
                ) {
                    Ok(parts) => parts,
                    Err(e) => return Some(Err(e)),
                };
                let entries = transaction::tree_entries(&parts, &commit.created_contracts);
                let root = canton_participant::node::ExerciseRoot {
                    contract_id_hex: &contract_id.0,
                    choice,
                    argument: &parts.argument,
                    actors: &parts.actors,
                    observers: &parts.observers,
                    entries: &entries,
                    root_interface_id: transaction::root_interface_id(commit),
                    root_by_key: commit.root_by_key,
                    root_package_id: commit.root_package_id.as_deref(),
                };
                self.node_holding(&contract_id.0)
                    .with(|node| {
                        node.priced_exercise_request(
                            &self.package_name,
                            &root,
                            command_id,
                            &commit.disclosed_contracts,
                            &submission,
                        )
                    })
                    .map_err(refuse)
                    .and_then(|r| r.map_err(map_submit_err))
            }
            _ => return None,
        };
        match priced {
            Ok(Some(envelopes)) => Some(Ok(envelopes
                .into_iter()
                .map(|e| (e.size, e.recipients))
                .collect())),
            Ok(None) => None,
            Err(e) => Some(Err(e)),
        }
    }

    fn detailed_confirmation_request(
        &self,
        commits: &[TransactionCommit],
        command_id: &str,
        external: Option<
            &canton_proto::com::digitalasset::canton::protocol::v32::ExternalAuthorization,
        >,
    ) -> Option<Result<Vec<crate::cost_estimation::DetailedPricedEnvelope>, ApiError>> {
        let [commit] = commits else {
            return None;
        };
        let (roots, nodes, _) = commit.lf_tree.parts();
        let [root] = roots else {
            return None;
        };
        let submission = canton_participant::submit::Submission {
            external_authorization: external.cloned(),
        };
        let priced = match nodes.get(root)? {
            TxNode::Create { .. } => {
                let [created] = commit.created_contracts.as_slice() else {
                    return None;
                };
                let template = transaction::qualified_template(created);
                self.node
                    .with(|node| {
                        node.priced_create_request_detailed(
                            &self.package_name,
                            &template,
                            &created.payload_value,
                            command_id,
                            &submission,
                        )
                    })
                    .map_err(refuse)
                    .and_then(|r| r.map_err(map_submit_err))
            }
            TxNode::Exercise {
                contract_id,
                choice,
                acting_parties,
                consuming,
                ..
            } => {
                let parts = match transaction::exercise_parts(
                    commit,
                    &contract_id.0,
                    *consuming,
                    acting_parties.iter().cloned().collect(),
                ) {
                    Ok(parts) => parts,
                    Err(e) => return Some(Err(e)),
                };
                let entries = transaction::tree_entries(&parts, &commit.created_contracts);
                let root = canton_participant::node::ExerciseRoot {
                    contract_id_hex: &contract_id.0,
                    choice,
                    argument: &parts.argument,
                    actors: &parts.actors,
                    observers: &parts.observers,
                    entries: &entries,
                    root_interface_id: transaction::root_interface_id(commit),
                    root_by_key: commit.root_by_key,
                    root_package_id: commit.root_package_id.as_deref(),
                };
                self.node_holding(&contract_id.0)
                    .with(|node| {
                        node.priced_exercise_request_detailed(
                            &self.package_name,
                            &root,
                            command_id,
                            &commit.disclosed_contracts,
                            &submission,
                        )
                    })
                    .map_err(refuse)
                    .and_then(|r| r.map_err(map_submit_err))
            }
            _ => return None,
        };
        match priced {
            Ok(Some(envelopes)) => Some(Ok(envelopes
                .into_iter()
                .map(|e| crate::cost_estimation::DetailedPricedEnvelope {
                    kind: e.kind,
                    size: e.size,
                    recipients: e.recipients,
                    participant_recipients: e.participant_recipients,
                })
                .collect())),
            Ok(None) => None,
            Err(e) => Some(Err(e)),
        }
    }

    fn estimate_participant_response_envelope(
        &self,
        participant_member: &str,
        confirming_parties: &[String],
        at_micros: i64,
    ) -> Option<(usize, usize)> {
        self.node
            .with(|n| {
                n.estimated_confirmation_response_for(
                    participant_member,
                    confirming_parties,
                    at_micros,
                )
                .map(|e| (e.size, e.recipients))
            })
            .ok()
            .flatten()
    }

    fn synchronizers(&self) -> Vec<(String, String)> {
        // [CANTON-NOTE: SEMANTICS] one synchronizer with a configured alias (the daemon names it from its bootstrap script) is listed under
        // that alias; one without an alias keeps the default answer of the single-synchronizer API
        if self.others.is_empty() && self.aliases.is_empty() {
            return Vec::new();
        }
        self.all_nodes()
            .iter()
            .zip(&self.aliases)
            .filter_map(|(n, alias)| {
                let physical = n.with(|n| n.physical_synchronizer_id().to_string()).ok()?;
                Some((
                    alias.clone(),
                    canton_participant::multi_node::logical(&physical),
                ))
            })
            .collect()
    }

    fn participant_id(&self) -> Option<String> {
        self.node.with(|n| n.identity.uid()).ok()
    }

    fn party_signing_keys(
        &self,
        party: &str,
    ) -> Option<(
        u32,
        Vec<canton_proto::com::digitalasset::canton::crypto::v30::SigningPublicKey>,
    )> {
        self.node
            .with(|n| n.runtime.topology()?.party_signing_keys(party))
            .ok()
            .flatten()
    }

    fn reassign(
        &self,
        command: &crate::service::ReassignCommand,
    ) -> Option<Result<crate::service::ReassignOutcome, ApiError>> {
        if self.others.is_empty() {
            return None;
        }
        Some(self.reassign_command(command))
    }

    fn allocate_contract_id(
        &self,
        new: &NewContract<'_>,
        session: &mut Option<u64>,
    ) -> Option<String> {
        if new.depth > 0 {
            return self.allocate_created_by_exercise(new, session);
        }
        let mut recording = Recording::default();
        let qualified = if new.package_id.len() == 64 {
            format!("{}:{}", new.package_id, new.template_id)
        } else {
            new.template_id.to_string()
        };
        let pinned_now = crate::service::current_command_ledger_time();
        let (now, prepared) = self
            .node
            .with(|node| {
                let now = match pinned_now {
                    Some(t) => t,
                    None => node.current_time()?,
                };
                let prepared = node.prepare_create_for_allocation(
                    &self.package_name,
                    &qualified,
                    new.payload,
                    Some(now),
                    &mut recording,
                )?;
                Ok::<_, String>((now, prepared))
            })
            .ok()?
            .ok()?;
        let id = prepared.built.contract_id_hex;
        self.recorded.lock().ok()?.insert(
            id.clone(),
            Recorded {
                draws: recording.0,
                now,
            },
        );
        Some(id)
    }

    fn commit(&self, commit: &TransactionCommit) -> Result<(), ApiError> {
        let (roots, nodes, _) = commit.lf_tree.parts();
        let [root] = roots else {
            return Err(refuse(format!(
                "a transaction with {} roots is not supported",
                roots.len()
            )));
        };
        match nodes.get(root) {
            Some(TxNode::Create { .. }) => {
                let [created] = commit.created_contracts.as_slice() else {
                    return Err(refuse("a create transaction creates one contract"));
                };
                let recorded = self
                    .recorded
                    .lock()
                    .map_err(refuse)?
                    .remove(&created.contract_id)
                    .ok_or_else(|| {
                        refuse(format!(
                            "{} was not allocated by the protocol",
                            created.contract_id
                        ))
                    })?;
                let template = if created.package_id.len() == 64 {
                    format!(
                        "{}:{}:{}",
                        created.package_id,
                        created.template_id.module_name,
                        created.template_id.entity_name
                    )
                } else {
                    format!(
                        "{}:{}",
                        created.template_id.module_name, created.template_id.entity_name
                    )
                };
                let mut replay = Replay {
                    draws: recorded.draws,
                    at: 0,
                };
                let command_id = self.recording_command_id();
                // [CANTON-NOTE: SEMANTICS] an interactive submission's request carries its external parties' authorization (U-56); the
                // replayed draws make it the request its prepared transaction was read from
                let external = crate::service::current_external_authorization();
                let (prepared, xray_envelopes) = self
                    .node
                    .with(|node| {
                        let prepared = match external {
                            Some(authorization) => node.prepare_create_as(
                                &self.package_name,
                                &template,
                                &created.payload_value,
                                &command_id,
                                recorded.now,
                                &mut replay,
                                canton_participant::submit::Submission {
                                    external_authorization: Some(authorization),
                                },
                            ),
                            None => node.prepare_create(
                                &self.package_name,
                                &template,
                                &created.payload_value,
                                &command_id,
                                Some(recorded.now),
                                &mut replay,
                            ),
                        }?;
                        // [CANTON-NOTE: INVARIANT] S-SIM-002 (X-A2, X-A3): Capture the exact
                        // plain envelope sizes of the transmitted batch only while X-Ray is enabled.
                        let xray_envelopes = crate::observability::wants_submitted_envelopes()
                            .then(|| node.runtime.priced_envelopes(&prepared.built.envelopes))
                            .flatten()
                            .map(|envs| {
                                envs.into_iter()
                                    .map(|e| (e.size, e.recipients))
                                    .collect::<Vec<_>>()
                            });
                        Ok::<_, String>((prepared, xray_envelopes))
                    })
                    .map_err(refuse)?
                    .map_err(map_submit_err)?;
                if prepared.built.contract_id_hex != created.contract_id {
                    return Err(refuse(
                        "the replayed request names another contract id than the one promised",
                    ));
                }
                if let Some(envelopes) = xray_envelopes {
                    crate::observability::set_last_submitted_envelopes(envelopes);
                }
                match self
                    .node
                    .submit_prepared_tagged(prepared, self.tracking_timeout, &command_tag())
                    .map_err(map_submit_err)?
                {
                    (Verdict::Approved, _) => {
                        if let Some(hash) =
                            canton_participant::node::SharedNode::take_last_approved_root_hash()
                        {
                            crate::service::set_protocol_update_id(hex::encode(hash));
                        }
                        let remapped =
                            canton_participant::node::SharedNode::take_last_remapped_cids();
                        self.note_salts_with_remap(commit, &remapped);
                        if !remapped.is_empty() {
                            crate::service::set_protocol_remapped_cids(remapped);
                        }
                        Ok(())
                    }
                    (Verdict::Rejected, notes) => Err(sync_rejected("create", &notes)),
                }
            }
            Some(TxNode::Exercise {
                contract_id,
                choice,
                acting_parties,
                consuming,
                ..
            }) => {
                let created = &commit.created_contracts;
                let parts = transaction::exercise_parts(
                    commit,
                    &contract_id.0,
                    *consuming,
                    acting_parties.iter().cloned().collect(),
                )?;
                // the plan the promised ids were derived from, and proof that nothing was created out of order
                let external = crate::service::current_external_authorization();
                let plan = if created.is_empty() {
                    // an interactive exercise is built with the plan its prepared transaction was read from (U-56)
                    external.as_ref().and_then(|_| {
                        self.prepared_plans
                            .lock()
                            .ok()
                            .and_then(|mut kept| kept.remove(&self.recording_command_id()))
                    })
                } else {
                    let key = *self
                        .session_of
                        .lock()
                        .map_err(refuse)?
                        .get(&created[0].contract_id)
                        .ok_or_else(|| {
                            refuse(format!(
                                "{} was not allocated by the protocol",
                                created[0].contract_id
                            ))
                        })?;
                    let record = self
                        .exercises
                        .lock()
                        .map_err(refuse)?
                        .remove(&key)
                        .ok_or_else(|| refuse("the promised ids of this exercise are gone"))?;
                    let promised: Vec<&str> =
                        record.ids.iter().map(|(_, id)| id.as_str()).collect();
                    let made: Vec<&str> = created.iter().map(|c| c.contract_id.as_str()).collect();
                    let in_order = record
                        .ids
                        .iter()
                        .enumerate()
                        .all(|(i, (index, _))| i == *index);
                    if promised != made || !in_order {
                        return Err(refuse(format!(
                            "the contracts created ({made:?}) are not the ones whose ids were promised in order ({promised:?}); \
                             a create that was rolled back or reordered is not supported"
                        )));
                    }
                    Some(record.plan)
                };
                let root_interface_id = transaction::root_interface_id(commit);
                let entries = transaction::tree_entries(&parts, created);
                let tag = command_tag();
                let scope_command_id = self.recording_command_id();
                let exercise_cmd = ExerciseCommand {
                    package_name: &self.package_name,
                    contract_id_hex: &contract_id.0,
                    choice,
                    argument: &parts.argument,
                    actors: &parts.actors,
                    observers: &parts.observers,
                    command_id: &scope_command_id,
                    plan,
                    entries: &entries,
                    root_interface_id,
                    root_by_key: commit.root_by_key,
                    root_package_id: commit.root_package_id.as_deref(),
                    disclosed_instances: &commit.disclosed_contracts,
                    timeout: self.tracking_timeout,
                    tag: &tag,
                    submission: canton_participant::submit::Submission {
                        external_authorization: external,
                    },
                };
                let submit_res = if crate::observability::wants_submitted_envelopes() {
                    canton_participant::node::SharedNode::with_submitted_envelope_capture(|| {
                        let res = self
                            .node_holding(&contract_id.0)
                            .submit_exercise_command(exercise_cmd)
                            .map_err(map_submit_err);
                        if let Some(envelopes) =
                            canton_participant::node::SharedNode::take_last_submitted_envelopes()
                        {
                            crate::observability::set_last_submitted_envelopes(envelopes);
                        }
                        res
                    })
                } else {
                    self.node_holding(&contract_id.0)
                        .submit_exercise_command(exercise_cmd)
                        .map_err(map_submit_err)
                };
                match submit_res? {
                    (Verdict::Approved, _) => {
                        if let Some(hash) =
                            canton_participant::node::SharedNode::take_last_approved_root_hash()
                        {
                            crate::service::set_protocol_update_id(hex::encode(hash));
                        }
                        let remapped =
                            canton_participant::node::SharedNode::take_last_remapped_cids();
                        self.note_salts_with_remap(commit, &remapped);
                        if !remapped.is_empty() {
                            crate::service::set_protocol_remapped_cids(remapped);
                        }
                        Ok(())
                    }
                    (Verdict::Rejected, notes) => Err(sync_rejected("exercise", &notes)),
                }
            }
            other => Err(refuse(format!(
                "a transaction whose root is {other:?} is not supported"
            ))),
        }
    }

    fn instance_bytes(&self, contract_id: &str) -> Option<Vec<u8>> {
        self.pending_instance(contract_id)
            .or_else(|| self.node_holding(contract_id).instance_bytes(contract_id))
    }

    fn command_recorded(&self) {
        self.command_recorded_for("");
    }

    fn command_recorded_for(&self, command_id: &str) {
        for node in self.all_nodes() {
            if let Err(e) = node.awaited_recorded_for(command_id) {
                crate::diag::diag_eprintln!(
                    "the fates of this thread's commands could not be marked shown: {e}"
                );
            }
        }
    }

    fn begin_transaction(&self, roots: usize) -> Option<Result<u64, ApiError>> {
        Some(self.begin(roots))
    }

    fn allocate_in_transaction(
        &self,
        transaction: u64,
        root: usize,
        new: &NewContract<'_>,
    ) -> Option<String> {
        self.allocate_in(transaction, root, new)
    }

    fn commit_transaction(
        &self,
        transaction: u64,
        commits: &[TransactionCommit],
    ) -> Result<(), ApiError> {
        self.commit_roots(transaction, commits)
    }

    fn abort_transaction(&self, transaction: u64) {
        self.abort(transaction);
    }

    fn current_ledger_time(&self) -> Option<i64> {
        self.node
            .with(|n| n.current_time())
            .ok()
            .and_then(Result::ok)
    }

    fn transaction_ledger_time(&self, transaction: u64) -> Option<i64> {
        self.ledger_time_of(transaction)
    }

    fn load_loaded_dar(&self, loaded: &lf_archive::LoadedDar) -> Result<(), ApiError> {
        // [CANTON-NOTE: SEMANTICS] Mirror Canton 3.7.2 `PackageService.scala:561-588`: load a DAR's
        // packages into every connected node's local engine during the storage phase (rolling back
        // earlier nodes ONLY if loading into a node fails, U-64-R1-F4) so subsequent vetting or
        // `/v2/package-vetting/update (Vet)` can execute immediately without restart (U-61-R4-F2).
        let mut undos = Vec::new();
        for node in self.all_nodes() {
            match node.load_loaded_dar_with_undo(loaded) {
                Ok(undo) => undos.push((std::sync::Arc::clone(node), undo)),
                Err(err) => {
                    for (n, u) in undos.into_iter().rev() {
                        n.rollback_loaded_dar(u);
                    }
                    return Err(refuse(err));
                }
            }
        }
        Ok(())
    }

    fn load_shared_dar(&self, loaded: &lf_archive::SharedLoadedDar) -> Result<(), ApiError> {
        let mut undos = Vec::new();
        for node in self.all_nodes() {
            match node.load_shared_dar_with_undo(loaded) {
                Ok(undo) => undos.push((std::sync::Arc::clone(node), undo)),
                Err(err) => {
                    for (n, u) in undos.into_iter().rev() {
                        n.rollback_loaded_dar(u);
                    }
                    return Err(refuse(err));
                }
            }
        }
        Ok(())
    }

    fn unload_packages(&self, exclusive_ids: &[String], fallback_main: Option<&str>) {
        for node in self.all_nodes() {
            let _ = node.with(|n| n.unload_packages(exclusive_ids, fallback_main));
        }
    }

    fn load_and_optionally_vet_dars(
        &self,
        dars: &[&lf_archive::LoadedDar],
        vet_target: Option<(&str, &[ProtocolVettedPackage])>,
    ) -> Result<(), ApiError> {
        if let Some((synchronizer_id, _)) = vet_target {
            let _ = self.resolve_vetting_node(Some(synchronizer_id))?;
        }
        // [CANTON-NOTE: SEMANTICS] Mirror Canton 3.7.2 `PackageService.upload`
        // (`PackageService.scala:561-588`): store each DAR sequentially across connected nodes
        // (rolling back only a failed DAR's storage), then issue ONE vetting broadcast. If vetting
        // fails, DO NOT roll back already-loaded DARs (U-66).
        for loaded in dars {
            self.load_loaded_dar(loaded)?;
        }
        if let Some((synchronizer_id, entries)) = vet_target {
            self.sync_vetted_entries(Some(synchronizer_id), entries)?;
        }
        Ok(())
    }

    fn vet_dar(&self, dar_bytes: &[u8]) -> Result<(), ApiError> {
        self.vet_dar_on(None, dar_bytes)
    }

    fn vet_dar_on(&self, synchronizer_id: Option<&str>, dar_bytes: &[u8]) -> Result<(), ApiError> {
        // [CANTON-NOTE: SEMANTICS] Fail closed on unknown or ambiguous synchronizer before
        // parsing DAR bytes or mutating any local node engine (`GrpcPackageService.scala:170-225`).
        let _ = self.resolve_vetting_node(synchronizer_id)?;
        let loaded =
            lf_archive::parse_shared_dar(std::io::Cursor::new(dar_bytes)).map_err(refuse)?;
        self.vet_shared_dar_on(synchronizer_id, &loaded)
    }

    fn vet_loaded_dar(&self, loaded: &lf_archive::LoadedDar) -> Result<(), ApiError> {
        self.vet_loaded_dar_on(None, loaded)
    }

    fn vet_loaded_dar_on(
        &self,
        synchronizer_id: Option<&str>,
        loaded: &lf_archive::LoadedDar,
    ) -> Result<(), ApiError> {
        // [CANTON-NOTE: SEMANTICS] Mirror Canton 3.7.2 `PackageService.upload`
        // (`PackageService.scala:561-588`), `GrpcPackageService.findSynchronizerId`, and
        // `CantonSyncService.autoDetectSynchronizer`: resolve a single target synchronizer
        // fail-closed, ensure the DAR is loaded across all connected nodes' local engines (rolling
        // back only on storage-stage load errors), and broadcast `VettedPackages` ONLY on
        // `target_node`. If vetting fails or times out, keep the loaded DAR in all nodes (U-66).
        let (target_node, _) = self.resolve_vetting_node(synchronizer_id)?;
        self.load_loaded_dar(loaded)?;
        target_node
            .upload_and_vet_loaded_dar(loaded, self.timeout)
            .map_err(refuse)?;
        Ok(())
    }

    fn vet_shared_dar_on(
        &self,
        synchronizer_id: Option<&str>,
        loaded: &lf_archive::SharedLoadedDar,
    ) -> Result<(), ApiError> {
        let (target_node, _) = self.resolve_vetting_node(synchronizer_id)?;
        self.load_shared_dar(loaded)?;
        target_node
            .upload_and_vet_shared_dar(loaded, self.timeout)
            .map_err(refuse)?;
        Ok(())
    }

    fn protocol_in_flight(&self) -> usize {
        self.all_nodes().iter().map(|n| n.in_flight_count()).sum()
    }

    fn sync_vetted_packages(
        &self,
        synchronizer_id: Option<&str>,
        vetted_pkg_ids: &[String],
    ) -> Result<(), ApiError> {
        let entries: Vec<ProtocolVettedPackage> = vetted_pkg_ids
            .iter()
            .map(|id| ProtocolVettedPackage {
                package_id: id.clone(),
                valid_from_micros: None,
                valid_until_micros: None,
            })
            .collect();
        self.sync_vetted_entries(synchronizer_id, &entries)?;
        Ok(())
    }

    fn sync_vetted_entries(
        &self,
        synchronizer_id: Option<&str>,
        entries: &[ProtocolVettedPackage],
    ) -> Result<Option<String>, ApiError> {
        let (node, resolved_logical) = self.resolve_vetting_node(synchronizer_id)?;
        let topo_entries: Vec<canton_participant::topology_state::VettedPackageEntry> = entries
            .iter()
            .map(|e| canton_participant::topology_state::VettedPackageEntry {
                package_id: e.package_id.clone(),
                valid_from_inclusive: e.valid_from_micros,
                valid_until_exclusive: e.valid_until_micros,
            })
            .collect();
        node.with(|n| n.sync_vetted_package_entries(&topo_entries, self.timeout))
            .map_err(refuse)?
            .map_err(refuse)?;
        Ok(Some(resolved_logical))
    }

    fn vetted_state_for(
        &self,
        synchronizer_id: Option<&str>,
    ) -> Option<Result<ProtocolVettedState, ApiError>> {
        Some(
            self.resolve_vetting_node(synchronizer_id)
                .and_then(|(node, _)| node_vetted_state(node)),
        )
    }

    fn all_vetted_states(&self) -> Vec<ProtocolVettedState> {
        self.all_nodes()
            .into_iter()
            .filter_map(|node| node_vetted_state(node).ok())
            .collect()
    }

    fn repair_add(&self, contracts: &[(String, Vec<u8>)]) -> Option<Result<Vec<String>, String>> {
        Some(
            self.node
                .with(|n| {
                    let ids = n.runtime.repair_add(contracts)?;
                    for (_, instance) in contracts {
                        n.adopt_instance(instance)?;
                    }
                    Ok(ids)
                })
                .and_then(|r| r),
        )
    }

    fn repair_purge(&self, ids: &[String], ignore_inactive: bool) -> Option<Result<(), String>> {
        Some(
            self.node
                .with(|n| n.runtime.repair_purge(ids, ignore_inactive))
                .and_then(|r| r),
        )
    }

    /// The latest commitment tick of every synchronizer's node, the earliest of them (`i64::MIN` while a node has had none).
    ///
    /// [CANTON-NOTE: SEMANTICS] `FirstUnsafeOffsetComputation` (3.7.2) refuses to prune past the latest ACS digest checkpoint ("ACS digest
    /// ingestion"); with no checkpoint the first offset is already unsafe. A checkpoint here is a reconciliation tick (the node also makes
    /// one at hosting changes and received commitments, so this bound is the stricter one).
    fn safe_to_prune_micros(&self) -> Option<i64> {
        self.all_nodes()
            .into_iter()
            .map(|n| {
                n.with(|n| n.runtime.commitment_safe_to_prune())
                    .ok()
                    .flatten()
                    .unwrap_or(i64::MIN)
            })
            .min()
    }

    fn pending_topology_changes(&self) -> usize {
        self.all_nodes()
            .into_iter()
            .map(|n| n.pending_topology_changes())
            .sum()
    }

    fn check_ready(&self) -> Result<(), String> {
        for node in self.all_nodes() {
            node.sequencer_status()?;
        }
        Ok(())
    }

    fn routing_views(&self) -> Option<Vec<ProtocolRoutingView>> {
        let mut views = Vec::new();
        for node in self.all_nodes() {
            let Ok(view) = node.with(|n| {
                let synchronizer_id = n.physical_synchronizer_id().to_string();
                if let Some(tracker) = n.runtime.topology() {
                    let hosting = tracker
                        .all_party_hosting_snapshots()
                        .into_iter()
                        .map(|(party, snap)| (party, (snap.threshold, snap.hosts)))
                        .collect();
                    let pending_serials = tracker
                        .all_pending_party_proposals()
                        .into_iter()
                        .filter_map(|(party, proposals)| {
                            proposals
                                .into_iter()
                                .map(|p| p.serial)
                                .max()
                                .map(|s| (party, s))
                        })
                        .collect();
                    ProtocolRoutingView {
                        synchronizer_id,
                        hosting,
                        pending_serials,
                    }
                } else {
                    let uid = n.identity.uid();
                    let mut hosting = std::collections::BTreeMap::new();
                    for party in &n.runtime.config.hosted_parties {
                        hosting.insert(
                            party.clone(),
                            (
                                1,
                                vec![(uid.clone(), canton_participant::routing::SUBMISSION)],
                            ),
                        );
                    }
                    ProtocolRoutingView {
                        synchronizer_id,
                        hosting,
                        pending_serials: std::collections::BTreeMap::new(),
                    }
                }
            }) else {
                continue;
            };
            views.push(view);
        }
        Some(views)
    }

    fn known_party_hosts(
        &self,
    ) -> Option<
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, Vec<(String, u8)>>>,
    > {
        let mut out: std::collections::BTreeMap<
            String,
            std::collections::BTreeMap<String, Vec<(String, u8)>>,
        > = std::collections::BTreeMap::new();
        for node in self.all_nodes() {
            let Ok((synchronizer_id, hosts_by_party)) = node.with(|n| {
                let synchronizer_id = n.physical_synchronizer_id().to_string();
                if let Some(tracker) = n.runtime.topology() {
                    let entries: Vec<(String, Vec<(String, u8)>)> = tracker
                        .all_party_hosting_snapshots()
                        .into_iter()
                        .map(|(party, snap)| {
                            let hosts = snap
                                .hosts
                                .into_iter()
                                .filter_map(|(uid, perm)| u8::try_from(perm).ok().map(|p| (uid, p)))
                                .collect();
                            (party, hosts)
                        })
                        .collect();
                    (synchronizer_id, entries)
                } else {
                    let uid = n.identity.uid();
                    let sub_perm =
                        u8::try_from(canton_participant::routing::SUBMISSION).unwrap_or(1);
                    let mut entries: Vec<(String, Vec<(String, u8)>)> = n
                        .runtime
                        .config
                        .hosted_parties
                        .iter()
                        .map(|party| (party.clone(), vec![(uid.clone(), sub_perm)]))
                        .collect();
                    if !n.runtime.config.hosted_parties.contains(&uid) {
                        entries.push((uid.clone(), vec![(uid, sub_perm)]));
                    }
                    (synchronizer_id, entries)
                }
            }) else {
                continue;
            };
            for (party, hosts) in hosts_by_party {
                out.entry(party)
                    .or_default()
                    .insert(synchronizer_id.clone(), hosts);
            }
        }
        Some(out)
    }

    fn known_vetted_packages(&self) -> Option<Vec<ProtocolParticipantVettedState>> {
        let mut out = Vec::new();
        for node in self.all_nodes() {
            let Ok(mut states) = node.with(|n| {
                let synchronizer_id =
                    canton_participant::multi_node::logical(n.physical_synchronizer_id());
                if let Some(tracker) = n.runtime.topology() {
                    tracker
                        .all_vetted_package_windows()
                        .into_iter()
                        .map(
                            |(participant_id, (serial, entries))| ProtocolParticipantVettedState {
                                synchronizer_id: synchronizer_id.clone(),
                                participant_id,
                                serial: u64::from(serial),
                                packages: entries
                                    .into_iter()
                                    .map(|e| ProtocolVettedPackage {
                                        package_id: e.package_id,
                                        valid_from_micros: e.valid_from_inclusive,
                                        valid_until_micros: e.valid_until_exclusive,
                                    })
                                    .collect(),
                            },
                        )
                        .collect::<Vec<_>>()
                } else if let Some((entries, serial)) = n.topology_vetted_state() {
                    vec![ProtocolParticipantVettedState {
                        synchronizer_id,
                        participant_id: n.identity.uid(),
                        serial: u64::from(serial),
                        packages: entries
                            .into_iter()
                            .map(|e| ProtocolVettedPackage {
                                package_id: e.package_id,
                                valid_from_micros: e.valid_from_inclusive,
                                valid_until_micros: e.valid_until_exclusive,
                            })
                            .collect(),
                    }]
                } else {
                    Vec::new()
                }
            }) else {
                continue;
            };
            out.append(&mut states);
        }
        // [CANTON-NOTE: SEMANTICS] Canton `PackageOps.scala:388` sorts results deterministically by
        // `(synchronizer_id, participant_id)`.
        out.sort_by(|a, b| {
            (&a.synchronizer_id, &a.participant_id).cmp(&(&b.synchronizer_id, &b.participant_id))
        });
        Some(out)
    }

    fn protocol_connected_synchronizers(&self) -> Option<Vec<(String, String)>> {
        let syncs: Vec<(String, String)> = self
            .all_nodes()
            .into_iter()
            .enumerate()
            .filter_map(|(idx, node)| {
                let alias = self
                    .aliases
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| "mysync".to_string());
                let physical = node
                    .with(|n| n.physical_synchronizer_id().to_string())
                    .ok()?;
                Some((alias, canton_participant::multi_node::logical(&physical)))
            })
            .collect();
        Some(syncs)
    }

    fn simulation_limit_context(
        &self,
        at_micros: i64,
    ) -> Option<crate::service::SimulationLimitContext> {
        self.node
            .with(|n| {
                let max_request_size = n
                    .runtime
                    .topology()
                    .and_then(|t| t.max_request_size())
                    .map(u64::from);
                let traffic_params = n.runtime.traffic_control().cloned();
                let (enforce_rate_limiting, traffic_balance) = match traffic_params {
                    Some(params) if params.enforce_rate_limiting => {
                        let accum_micros =
                            params
                                .max_base_traffic_accumulation_duration
                                .map_or(0i64, |d| {
                                    d.seconds
                                        .saturating_mul(1_000_000)
                                        .saturating_add(i64::from(d.nanos) / 1_000)
                                });
                        let balance = match n.member_traffic_state(at_micros) {
                            Ok((
                                extra_purchased,
                                extra_consumed,
                                base_remainder,
                                _last_consumed_cost,
                                state_at_micros,
                                _serial,
                            )) => crate::sim_limits::TrafficBalanceSnapshot::from_traffic_state_at(
                                base_remainder,
                                extra_purchased,
                                extra_consumed,
                                state_at_micros,
                                at_micros,
                                params.max_base_traffic_amount,
                                accum_micros,
                            ),
                            Err(_) => crate::sim_limits::TrafficBalanceSnapshot {
                                base_available: params.max_base_traffic_amount,
                                extra_purchased: 0,
                                extra_consumed: 0,
                            },
                        };
                        (true, balance)
                    }
                    Some(params) => (
                        false,
                        crate::sim_limits::TrafficBalanceSnapshot {
                            base_available: params.max_base_traffic_amount,
                            extra_purchased: 0,
                            extra_consumed: 0,
                        },
                    ),
                    None => (false, crate::sim_limits::TrafficBalanceSnapshot::default()),
                };
                crate::service::SimulationLimitContext {
                    max_request_size,
                    enforce_rate_limiting,
                    traffic_balance,
                }
            })
            .ok()
    }

    fn emits_runtime_topology_events(&self) -> bool {
        true
    }
}
