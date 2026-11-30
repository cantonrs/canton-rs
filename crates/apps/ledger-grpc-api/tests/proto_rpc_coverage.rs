#![allow(clippy::unwrap_used, reason = "integration test")]

//! Permanent `.proto` 60/60 Ledger API v2 RPC coverage gate.
//!
//! Parses all 65 `rpc` declarations from `crates/protocol/canton-proto/proto/com/daml/ledger/api/v2/**/*.proto`,
//! excludes ONLY the 5 Alpha/Testing RPCs (`admin.PartyManagementAlphaService/*` and `testing.TimeService/*`),
//! and proves that all 60 remaining RPCs are both registered and return non-`UNIMPLEMENTED` over real gRPC.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ledger_grpc_api::dynamic::DynCodec;
use ledger_grpc_api::server::serve_listener;
use ledger_grpc_api::table;
use ledger_json_api::ExecutionService;
use prost_reflect::{DescriptorPool, DynamicMessage};
use serde_json::json;
use tonic::client::Grpc;
use tonic::{Code, Request};

const PACKAGE_PREFIX: &str = "com.daml.ledger.api.v2";

/// The exact 5 Alpha/Testing RPCs excluded from the 60/60 stable Ledger API v2 surface.
const EXCLUDED_ALPHA_AND_TESTING_RPCS: &[&str] = &[
    "admin.PartyManagementAlphaService/GeneratePartyTopologyUpdate",
    "admin.PartyManagementAlphaService/AuthorizePartyUpdate",
    "admin.PartyManagementAlphaService/GetAddPartyStatus",
    "testing.TimeService/GetTime",
    "testing.TimeService/SetTime",
];

fn collect_proto_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_proto_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("proto") {
            out.push(path);
        }
    }
}

fn parse_v2_proto_rpcs() -> BTreeSet<String> {
    let proto_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../protocol/canton-proto/proto/com/daml/ledger/api/v2");
    let mut files = Vec::new();
    collect_proto_files(&proto_root, &mut files);
    assert!(
        !files.is_empty(),
        "no .proto files found under {}",
        proto_root.display()
    );

    let mut rpcs = BTreeSet::new();
    for file in files {
        let text = fs::read_to_string(&file).unwrap();
        let mut package = String::new();
        let mut current_service: Option<String> = None;
        for raw_line in text.lines() {
            let line = raw_line.split("//").next().unwrap_or("").trim();
            if let Some(rest) = line.strip_prefix("package ") {
                package = rest.trim_end_matches(';').trim().to_string();
            } else if let Some(rest) = line.strip_prefix("service ") {
                let svc = rest
                    .split(|c: char| c.is_whitespace() || c == '{')
                    .next()
                    .unwrap_or("")
                    .trim();
                if !svc.is_empty() {
                    current_service = Some(svc.to_string());
                }
            } else if let Some(rest) = line.strip_prefix("rpc ") {
                if let Some(ref svc) = current_service {
                    let method = rest
                        .split(|c: char| c.is_whitespace() || c == '(')
                        .next()
                        .unwrap_or("")
                        .trim();
                    if !method.is_empty() {
                        let subpkg = package
                            .strip_prefix(PACKAGE_PREFIX)
                            .unwrap_or(&package)
                            .trim_start_matches('.');
                        let full_svc = if subpkg.is_empty() {
                            svc.clone()
                        } else {
                            format!("{subpkg}.{svc}")
                        };
                        rpcs.insert(format!("{full_svc}/{method}"));
                    }
                }
            }
        }
    }
    rpcs
}

#[tokio::test]
async fn all_60_of_60_ledger_api_v2_rpcs_are_registered_and_non_unimplemented() {
    let all_rpcs = parse_v2_proto_rpcs();
    assert_eq!(
        all_rpcs.len(),
        65,
        "expected exactly 65 Ledger API v2 .proto RPCs, found {}: {all_rpcs:#?}",
        all_rpcs.len()
    );

    let excluded: BTreeSet<String> = EXCLUDED_ALPHA_AND_TESTING_RPCS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for ex in &excluded {
        assert!(
            all_rpcs.contains(ex),
            "excluded RPC {ex} not found in .proto files"
        );
    }

    let required_60: Vec<String> = all_rpcs.difference(&excluded).cloned().collect();
    assert_eq!(required_60.len(), 60, "expected 65 - 5 = 60 required RPCs");

    // 1. Static routing table check (59 in table::plan + GetParties in server.rs)
    let mut missing_from_table = Vec::new();
    for rpc in &required_60 {
        let in_table = table::plan(rpc, &json!({}), &json!({})).is_some()
            || rpc == "admin.PartyManagementService/GetParties";
        if !in_table {
            missing_from_table.push(rpc.clone());
        }
    }
    assert!(
        missing_from_table.is_empty(),
        "RPCs missing from gRPC routing table ({}/60): {missing_from_table:#?}",
        missing_from_table.len()
    );

    // 2. Real gRPC call check over HTTP/2 loopback for ALL 60 required RPCs
    let service = Arc::new(ExecutionService::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(serve_listener(service, listener));

    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();

    let mut unimplemented = Vec::new();
    for rpc in &required_60 {
        let (svc, method_name) = rpc.split_once('/').unwrap();
        let full_svc = format!("{PACKAGE_PREFIX}.{svc}");
        let method = pool
            .get_service_by_name(&full_svc)
            .and_then(|s| s.methods().find(|m| m.name() == method_name))
            .unwrap_or_else(|| panic!("descriptor missing for {rpc}"));

        let mut grpc = Grpc::new(channel.clone());
        grpc.ready().await.unwrap();
        let path = http::uri::PathAndQuery::try_from(format!("/{full_svc}/{method_name}")).unwrap();
        let req = Request::new(DynamicMessage::new(method.input()));
        let codec = DynCodec::new(method.output());

        let status_code = if method.is_server_streaming() {
            match tokio::time::timeout(
                Duration::from_secs(5),
                grpc.server_streaming(req, path, codec),
            )
            .await
            {
                Ok(Ok(_stream)) => Code::Ok,
                Ok(Err(status)) => status.code(),
                Err(_) => panic!("timeout calling server-streaming RPC {rpc}"),
            }
        } else {
            match tokio::time::timeout(Duration::from_secs(5), grpc.unary(req, path, codec)).await {
                Ok(Ok(_resp)) => Code::Ok,
                Ok(Err(status)) => status.code(),
                Err(_) => panic!("timeout calling unary RPC {rpc}"),
            }
        };

        if status_code == Code::Unimplemented {
            unimplemented.push(rpc.clone());
        }
    }
    assert!(
        unimplemented.is_empty(),
        "required Ledger API v2 RPCs returned UNIMPLEMENTED ({}/60): {unimplemented:#?}",
        unimplemented.len()
    );

    // 2b. Compat RPC: `InteractiveSubmissionService/GetPreferredPackageVersion` (61st RPC,
    // retained for external Go SDKs alongside Canton 3.7.2's 60 .proto RPCs).
    let compat_rpc = "interactive.InteractiveSubmissionService/GetPreferredPackageVersion";
    assert!(
        table::plan(compat_rpc, &json!({}), &json!({})).is_some(),
        "compat RPC {compat_rpc} missing from gRPC routing table"
    );
    let compat_method = ledger_grpc_api::server::compat_preferred_package_version_method(&pool)
        .expect("compat descriptor for GetPreferredPackageVersion");
    {
        let mut grpc = Grpc::new(channel.clone());
        grpc.ready().await.unwrap();
        let path = http::uri::PathAndQuery::try_from(
            "/com.daml.ledger.api.v2.interactive.InteractiveSubmissionService/GetPreferredPackageVersion",
        )
        .unwrap();
        let req = Request::new(DynamicMessage::new(compat_method.input()));
        let codec = DynCodec::new(compat_method.output());
        let status_code = match tokio::time::timeout(
            Duration::from_secs(5),
            grpc.unary(req, path, codec),
        )
        .await
        {
            Ok(Ok(_)) => Code::Ok,
            Ok(Err(status)) => status.code(),
            Err(_) => panic!("timeout calling compat RPC {compat_rpc}"),
        };
        assert_ne!(
            status_code,
            Code::Unimplemented,
            "compat RPC {compat_rpc} returned UNIMPLEMENTED"
        );
    }

    // 3. Negative control: excluded Alpha/Testing RPCs must remain UNIMPLEMENTED
    for rpc in &excluded {
        let (svc, method_name) = rpc.split_once('/').unwrap();
        let full_svc = format!("{PACKAGE_PREFIX}.{svc}");
        let method = pool
            .get_service_by_name(&full_svc)
            .and_then(|s| s.methods().find(|m| m.name() == method_name))
            .unwrap_or_else(|| panic!("descriptor missing for excluded {rpc}"));
        let mut grpc = Grpc::new(channel.clone());
        grpc.ready().await.unwrap();
        let path = http::uri::PathAndQuery::try_from(format!("/{full_svc}/{method_name}")).unwrap();
        let err = grpc
            .unary(
                Request::new(DynamicMessage::new(method.input())),
                path,
                DynCodec::new(method.output()),
            )
            .await
            .expect_err("excluded Alpha/Testing RPC should be UNIMPLEMENTED");
        assert_eq!(
            err.code(),
            Code::Unimplemented,
            "excluded RPC {rpc} should return UNIMPLEMENTED, got {:?}",
            err.code()
        );
    }

    server_task.abort();
}
