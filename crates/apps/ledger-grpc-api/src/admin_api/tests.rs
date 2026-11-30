use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use canton_proto::com::digitalasset::canton::admin::participant::v30 as p30;
use canton_proto::com::digitalasset::canton::connection::v30 as conn30;
use canton_proto::com::digitalasset::canton::protocol::v30 as proto30;
use canton_proto::com::digitalasset::canton::topology::admin::v30 as t30;
use canton_proto::com::digitalasset::canton::version::v1::{
    untyped_versioned_message::Wrapper as VersionedWrapper, UntypedVersionedMessage,
};
use ledger_json_api::{dispatch_request, ExecutionService, HttpRequest};
use prost::Message as _;
use prost_reflect::{DescriptorPool, DynamicMessage, MethodDescriptor};

use super::{
    ensure_ping_workflow, handle_admin_client_streaming, handle_admin_server_streaming,
    handle_admin_unary, handle_api_info_method, VaultState,
};

fn descriptor_pool() -> DescriptorPool {
    DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).expect("valid descriptor set")
}

fn find_method(pool: &DescriptorPool, service: &str, method: &str) -> MethodDescriptor {
    pool.get_service_by_name(service)
        .unwrap_or_else(|| panic!("missing service {service}"))
        .methods()
        .find(|m| m.name() == method)
        .unwrap_or_else(|| panic!("missing method {service}/{method}"))
}

fn to_dynamic<T: prost::Message>(method: &MethodDescriptor, msg: &T) -> DynamicMessage {
    DynamicMessage::decode(method.input(), msg.encode_to_vec().as_slice())
        .expect("encode request into DynamicMessage")
}

fn from_dynamic<T: prost::Message + Default>(msg: &DynamicMessage) -> T {
    T::decode(msg.encode_to_vec().as_slice()).expect("decode response from DynamicMessage")
}

fn allocate_party(ledger: &ExecutionService, hint: &str) -> String {
    let body = serde_json::json!({ "partyIdHint": hint });
    let resp = dispatch_request(
        ledger,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/v2/parties".to_string(),
            query_params: HashMap::new(),
            headers: HashMap::from([("content-type".to_string(), "application/json".to_string())]),
            body: serde_json::to_vec(&body).expect("serialize party request"),
        },
    );
    assert_eq!(
        resp.status,
        200,
        "party allocation failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&resp.body).expect("parse party response");
    parsed["partyDetails"]["party"]
        .as_str()
        .expect("allocated party string")
        .to_string()
}

#[allow(
    deprecated,
    reason = "inspects legacy/deprecated Canton protobuf mapping variants in test assertions"
)]
fn item_mapping_codes(items: &[t30::topology_transactions::Item]) -> Vec<&'static str> {
    items
        .iter()
        .map(|item| {
            let outer: UntypedVersionedMessage =
                canton_proto::depth::decode(item.transaction.as_slice())
                    .expect("outer UntypedVersionedMessage");
            assert_eq!(
                outer.version, 30,
                "outer SignedTopologyTransaction must use UntypedVersionedMessage v30"
            );
            let Some(VersionedWrapper::Data(signed_bytes)) = outer.wrapper else {
                panic!("outer UntypedVersionedMessage missing Data");
            };
            let signed: proto30::SignedTopologyTransaction =
                canton_proto::depth::decode(signed_bytes.as_slice())
                    .expect("SignedTopologyTransaction");
            assert!(
                !signed.signatures.is_empty() || !signed.multi_transaction_signatures.is_empty(),
                "SignedTopologyTransaction must carry at least one signature"
            );
            let inner: UntypedVersionedMessage =
                canton_proto::depth::decode(signed.transaction.as_slice())
                    .expect("inner UntypedVersionedMessage");
            assert_eq!(
                inner.version, 30,
                "inner TopologyTransaction must use UntypedVersionedMessage v30"
            );
            let Some(VersionedWrapper::Data(tx_bytes)) = inner.wrapper else {
                panic!("inner UntypedVersionedMessage missing Data");
            };
            let tx: proto30::TopologyTransaction =
                canton_proto::depth::decode(tx_bytes.as_slice()).expect("TopologyTransaction");
            assert!(tx.serial >= 1, "TopologyTransaction serial must be >= 1");
            match tx
                .mapping
                .and_then(|m| m.mapping)
                .expect("TopologyTransaction mapping")
            {
                proto30::topology_mapping::Mapping::PartyToParticipant(_) => "PTP",
                proto30::topology_mapping::Mapping::VettedPackages(_) => "VTP",
                proto30::topology_mapping::Mapping::NamespaceDelegation(_) => "NSD",
                proto30::topology_mapping::Mapping::OwnerToKeyMapping(_) => "OTK",
                _ => "OTHER",
            }
        })
        .collect()
}

#[test]
fn api_info_get_api_info_returns_expected_api_names() {
    let pool = descriptor_pool();
    let ledger = Arc::new(ExecutionService::new());
    let vault = VaultState::for_participant(&ledger.participant_id());
    let method = find_method(
        &pool,
        "com.digitalasset.canton.connection.v30.ApiInfoService",
        "GetApiInfo",
    );
    let req = to_dynamic(&method, &conn30::GetApiInfoRequest {});

    let admin_msgs = handle_admin_unary(&ledger, &vault, &method, &req, Instant::now(), None)
        .expect("ApiInfoService/GetApiInfo must be dispatched")
        .expect("ApiInfoService/GetApiInfo must succeed");
    assert_eq!(admin_msgs.len(), 1);
    let admin_resp: conn30::GetApiInfoResponse = from_dynamic(&admin_msgs[0]);
    assert_eq!(admin_resp.name, "admin-api");

    let ledger_msgs = handle_api_info_method(&method, &req, "ledger-api")
        .expect("handle_api_info_method must match GetApiInfo")
        .expect("handle_api_info_method must succeed");
    assert_eq!(ledger_msgs.len(), 1);
    let ledger_resp: conn30::GetApiInfoResponse = from_dynamic(&ledger_msgs[0]);
    assert_eq!(ledger_resp.name, "ledger-api");
}

#[test]
#[allow(
    deprecated,
    reason = "tests legacy Canton 3.7.2 TopologyManagerReadService/ListAll wire compatibility"
)]
fn topology_list_all_matches_v2_and_honors_exclude_mappings_and_namespace() {
    let pool = descriptor_pool();
    let ledger = Arc::new(ExecutionService::new());
    let vault = VaultState::for_participant(&ledger.participant_id());
    let _party = allocate_party(&ledger, "alice");

    let topo_svc = "com.digitalasset.canton.topology.admin.v30.TopologyManagerReadService";
    let list_all = find_method(&pool, topo_svc, "ListAll");
    let list_all_v2 = find_method(&pool, topo_svc, "ListAllV2");

    let all_v1_msgs = handle_admin_unary(
        &ledger,
        &vault,
        &list_all,
        &to_dynamic(&list_all, &t30::ListAllRequest::default()),
        Instant::now(),
        None,
    )
    .expect("ListAll must be dispatched")
    .expect("ListAll must succeed");
    let all_v1: t30::ListAllResponse = from_dynamic(&all_v1_msgs[0]);
    let v1_items = all_v1.result.expect("ListAll result").items;
    assert!(!v1_items.is_empty(), "ListAll must return items");
    for item in &v1_items {
        let seq = item
            .sequenced
            .as_ref()
            .expect("ListAll item must populate sequenced timestamp");
        let valid = item
            .valid_from
            .as_ref()
            .expect("ListAll item must populate valid_from timestamp");
        assert!(seq.seconds > 0, "sequenced timestamp must be positive");
        assert!(valid.seconds > 0, "valid_from timestamp must be positive");
    }
    let v1_codes = item_mapping_codes(&v1_items);
    assert!(v1_codes.contains(&"PTP"), "expected PTP in {v1_codes:?}");
    assert!(v1_codes.contains(&"VTP"), "expected VTP in {v1_codes:?}");

    let all_v2_msgs = handle_admin_unary(
        &ledger,
        &vault,
        &list_all_v2,
        &to_dynamic(&list_all_v2, &t30::ListAllV2Request::default()),
        Instant::now(),
        None,
    )
    .expect("ListAllV2 must be dispatched")
    .expect("ListAllV2 must succeed");
    let all_v2: t30::ListAllV2Response = from_dynamic(&all_v2_msgs[0]);
    let v2_items = all_v2.result.expect("ListAllV2 result").items;
    assert_eq!(v1_items.len(), v2_items.len());

    // Exclude PTP -> only VTP remains.
    let no_ptp_req = t30::ListAllRequest {
        exclude_mappings: vec!["PTP".to_string()],
        ..Default::default()
    };
    let no_ptp_msgs = handle_admin_unary(
        &ledger,
        &vault,
        &list_all,
        &to_dynamic(&list_all, &no_ptp_req),
        Instant::now(),
        None,
    )
    .expect("ListAll must be dispatched")
    .expect("ListAll exclude PTP must succeed");
    let no_ptp: t30::ListAllResponse = from_dynamic(&no_ptp_msgs[0]);
    let no_ptp_codes = item_mapping_codes(&no_ptp.result.expect("result").items);
    assert!(!no_ptp_codes.contains(&"PTP"), "PTP must be excluded");
    assert!(no_ptp_codes.contains(&"VTP"), "VTP must remain");

    // Exclude VTP -> only PTP remains.
    let no_vtp_req = t30::ListAllRequest {
        exclude_mappings: vec!["VTP".to_string()],
        ..Default::default()
    };
    let no_vtp_msgs = handle_admin_unary(
        &ledger,
        &vault,
        &list_all,
        &to_dynamic(&list_all, &no_vtp_req),
        Instant::now(),
        None,
    )
    .expect("ListAll must be dispatched")
    .expect("ListAll exclude VTP must succeed");
    let no_vtp: t30::ListAllResponse = from_dynamic(&no_vtp_msgs[0]);
    let no_vtp_codes = item_mapping_codes(&no_vtp.result.expect("result").items);
    assert!(no_vtp_codes.contains(&"PTP"), "PTP must remain");
    assert!(!no_vtp_codes.contains(&"VTP"), "VTP must be excluded");

    // Exclude both -> empty result.
    let exclude_all_req = t30::ListAllRequest {
        exclude_mappings: vec!["PTP".to_string(), "VTP".to_string()],
        ..Default::default()
    };
    let exclude_all_msgs = handle_admin_unary(
        &ledger,
        &vault,
        &list_all,
        &to_dynamic(&list_all, &exclude_all_req),
        Instant::now(),
        None,
    )
    .expect("ListAll must be dispatched")
    .expect("ListAll exclude both must succeed");
    let exclude_all: t30::ListAllResponse = from_dynamic(&exclude_all_msgs[0]);
    assert!(exclude_all.result.expect("result").items.is_empty());

    // Non-matching filter_namespace -> empty result.
    let wrong_ns_req = t30::ListAllRequest {
        filter_namespace: "nonexistent-namespace-fingerprint".to_string(),
        ..Default::default()
    };
    let wrong_ns_msgs = handle_admin_unary(
        &ledger,
        &vault,
        &list_all,
        &to_dynamic(&list_all, &wrong_ns_req),
        Instant::now(),
        None,
    )
    .expect("ListAll must be dispatched")
    .expect("ListAll filter_namespace must succeed");
    let wrong_ns: t30::ListAllResponse = from_dynamic(&wrong_ns_msgs[0]);
    assert!(wrong_ns.result.expect("result").items.is_empty());

    // Matching filter_namespace -> returns items.
    let fp = ledger
        .participant_id()
        .split("::")
        .nth(1)
        .unwrap_or("")
        .to_string();
    let right_ns_req = t30::ListAllRequest {
        filter_namespace: fp,
        ..Default::default()
    };
    let right_ns_msgs = handle_admin_unary(
        &ledger,
        &vault,
        &list_all,
        &to_dynamic(&list_all, &right_ns_req),
        Instant::now(),
        None,
    )
    .expect("ListAll must be dispatched")
    .expect("ListAll matching filter_namespace must succeed");
    let right_ns: t30::ListAllResponse = from_dynamic(&right_ns_msgs[0]);
    assert_eq!(right_ns.result.expect("result").items.len(), v1_items.len());
}

#[test]
#[allow(
    deprecated,
    reason = "tests legacy Canton 3.7.2 ListAll and ExportTopologySnapshot exclude_mappings behavior"
)]
fn topology_list_all_and_export_filter_imported_transactions() {
    let pool = descriptor_pool();
    let ledger = Arc::new(ExecutionService::new());
    let vault = VaultState::for_participant(&ledger.participant_id());

    let ptp = proto30::PartyToParticipant {
        party: "importedParty::1220ab".to_string(),
        threshold: 1,
        participants: vec![proto30::party_to_participant::HostingParticipant {
            participant_uid: ledger.participant_id(),
            permission: proto30::enums::ParticipantPermission::Submission as i32,
            onboarding: None,
        }],
        party_signing_keys: None,
    };
    let tx = proto30::TopologyTransaction {
        operation: proto30::enums::TopologyChangeOp::AddReplace as i32,
        serial: 1,
        mapping: Some(proto30::TopologyMapping {
            mapping: Some(proto30::topology_mapping::Mapping::PartyToParticipant(ptp)),
        }),
    };
    let signed = proto30::SignedTopologyTransaction {
        transaction: tx.encode_to_vec(),
        signatures: Vec::new(),
        proposal: false,
        multi_transaction_signatures: Vec::new(),
    };
    let snap = t30::TopologyTransactions {
        items: vec![t30::topology_transactions::Item {
            sequenced: None,
            valid_from: None,
            valid_until: None,
            transaction: signed.encode_to_vec(),
            rejection_reason: None,
        }],
    }
    .encode_to_vec();

    let import_method = find_method(
        &pool,
        "com.digitalasset.canton.topology.admin.v30.TopologyManagerWriteService",
        "ImportTopologySnapshotV2",
    );
    let import_req = t30::ImportTopologySnapshotV2Request {
        topology_snapshot: snap,
        store: Some(t30::StoreId {
            store: Some(t30::store_id::Store::Authorized(
                t30::store_id::Authorized {},
            )),
        }),
        wait_to_become_effective: None,
    };
    handle_admin_client_streaming(
        &ledger,
        &import_method,
        vec![to_dynamic(&import_method, &import_req)],
    )
    .expect("ImportTopologySnapshotV2 must be dispatched")
    .expect("ImportTopologySnapshotV2 must succeed");

    let topo_r = "com.digitalasset.canton.topology.admin.v30.TopologyManagerReadService";
    let list_all = find_method(&pool, topo_r, "ListAll");
    let no_ptp_msgs = handle_admin_unary(
        &ledger,
        &vault,
        &list_all,
        &to_dynamic(
            &list_all,
            &t30::ListAllRequest {
                exclude_mappings: vec!["PTP".to_string()],
                ..Default::default()
            },
        ),
        Instant::now(),
        None,
    )
    .expect("ListAll must be dispatched")
    .expect("ListAll must succeed");
    let no_ptp: t30::ListAllResponse = from_dynamic(&no_ptp_msgs[0]);
    let codes = item_mapping_codes(&no_ptp.result.expect("result").items);
    assert!(
        !codes.contains(&"PTP"),
        "imported PTP transaction must be excluded by exclude_mappings: {codes:?}"
    );

    let export_v1 = find_method(&pool, topo_r, "ExportTopologySnapshot");
    let export_msgs = handle_admin_server_streaming(
        &ledger,
        &export_v1,
        &to_dynamic(
            &export_v1,
            &t30::ExportTopologySnapshotRequest {
                exclude_mappings: vec!["VTP".to_string()],
                ..Default::default()
            },
        ),
        Instant::now(),
    )
    .expect("ExportTopologySnapshot must be dispatched")
    .expect("ExportTopologySnapshot must succeed");
    let mut raw_bytes = Vec::new();
    for msg in &export_msgs {
        let chunk: t30::ExportTopologySnapshotResponse = from_dynamic(msg);
        raw_bytes.extend_from_slice(&chunk.chunk);
    }
    let exported: t30::TopologyTransactions =
        canton_proto::depth::decode(raw_bytes.as_slice()).expect("decode exported snapshot");
    let exported_codes = item_mapping_codes(&exported.items);
    assert!(
        !exported_codes.contains(&"VTP"),
        "VTP must be excluded from ExportTopologySnapshot: {exported_codes:?}"
    );
    assert!(
        exported_codes.contains(&"PTP"),
        "imported PTP must be present in ExportTopologySnapshot: {exported_codes:?}"
    );
}

#[test]
fn participant_status_formats_physical_synchronizer_id() {
    let pool = descriptor_pool();
    let ledger = Arc::new(ExecutionService::new());
    let vault = VaultState::for_participant(&ledger.participant_id());
    let method = find_method(
        &pool,
        "com.digitalasset.canton.admin.participant.v30.ParticipantStatusService",
        "ParticipantStatus",
    );
    let msgs = handle_admin_unary(
        &ledger,
        &vault,
        &method,
        &to_dynamic(&method, &p30::ParticipantStatusRequest::default()),
        Instant::now(),
        None,
    )
    .expect("ParticipantStatus must be dispatched")
    .expect("ParticipantStatus must succeed");
    let resp: p30::ParticipantStatusResponse = from_dynamic(&msgs[0]);
    let Some(p30::participant_status_response::Kind::Status(status)) = resp.kind else {
        panic!("expected ParticipantStatusResponse::Status");
    };
    assert!(
        !status.connected_synchronizers.is_empty(),
        "expected at least one connected synchronizer"
    );
    for sync in &status.connected_synchronizers {
        let parts: Vec<&str> = sync.physical_synchronizer_id.split("::").collect();
        assert_eq!(
            parts.len(),
            3,
            "physical_synchronizer_id must have 3 `::` segments (alias::fp::pv-serial), got `{}`",
            sync.physical_synchronizer_id
        );
        assert!(
            parts[2].contains('-'),
            "third segment must be `<pv>-<serial>`, got `{}`",
            sync.physical_synchronizer_id
        );
    }
}

#[test]
fn package_service_list_packages_populates_uploaded_at() {
    let pool = descriptor_pool();
    let ledger = Arc::new(ExecutionService::new());
    ensure_ping_workflow(&ledger).expect("load builtin ping dar");
    let vault = VaultState::for_participant(&ledger.participant_id());
    let method = find_method(
        &pool,
        "com.digitalasset.canton.admin.participant.v30.PackageService",
        "ListPackages",
    );
    let msgs = handle_admin_unary(
        &ledger,
        &vault,
        &method,
        &to_dynamic(&method, &p30::ListPackagesRequest::default()),
        Instant::now(),
        None,
    )
    .expect("ListPackages must be dispatched")
    .expect("ListPackages must succeed");
    let resp: p30::ListPackagesResponse = from_dynamic(&msgs[0]);
    assert!(
        !resp.package_descriptions.is_empty(),
        "expected at least one package description"
    );
    for pkg in &resp.package_descriptions {
        let uploaded_at = pkg
            .uploaded_at
            .as_ref()
            .expect("PackageDescription.uploaded_at must be populated");
        assert!(
            uploaded_at.seconds > 0,
            "uploaded_at timestamp must be positive"
        );
    }

    // Repeated reads must return identical PackageDescription (deterministic uploaded_at).
    let msgs_second = handle_admin_unary(
        &ledger,
        &vault,
        &method,
        &to_dynamic(&method, &p30::ListPackagesRequest::default()),
        Instant::now(),
        None,
    )
    .expect("ListPackages must be dispatched")
    .expect("ListPackages must succeed");
    let resp_second: p30::ListPackagesResponse = from_dynamic(&msgs_second[0]);
    assert_eq!(resp, resp_second);
}
