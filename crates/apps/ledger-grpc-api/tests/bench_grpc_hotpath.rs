#![allow(clippy::unwrap_used, reason = "benchmark integration test")]

use std::collections::HashMap;
use std::hint::black_box;
use std::time::Instant;

use ledger_grpc_api::convert::{canton_to_proto, proto_to_canton};
use ledger_grpc_api::table;
use prost_reflect::DescriptorPool;
use serde_json::{json, Value as Json};

fn bench(name: &str, warmup: usize, iters: usize, mut f: impl FnMut()) {
    for _ in 0..warmup {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = start.elapsed();
    let ns_per_op = elapsed.as_nanos() as f64 / iters as f64;
    println!(
        "BENCH {name:<42} iters={iters:<7} total={:>8.3}ms  ns/op={:>10.1}",
        elapsed.as_secs_f64() * 1000.0,
        ns_per_op
    );
}

#[test]
fn bench_grpc_hotpath_suite() {
    let pool = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET).unwrap();

    // 1. table::plan — CommandService/SubmitAndWait (js_commands + Record/Value + duration)
    let submit_proto = json!({
        "commands": {
            "commandId": "cmd-bench-001",
            "workflowId": "wf-bench-001",
            "userId": "ledger-api-user",
            "submissionId": "sub-bench-001",
            "actAs": ["Alice::1220abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"],
            "readAs": ["Bob::1220fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"],
            "synchronizerId": "global-domain::1220aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000",
            "deduplicationDuration": "1.500000000s",
            "minLedgerTimeRel": "10.25s",
            "disclosedContracts": [
                {
                    "templateId": {
                        "packageId": "pkg1234567890abcdef",
                        "moduleName": "Main",
                        "entityName": "Iou"
                    },
                    "contractId": "00112233445566778899aabbccddeeff",
                    "createdEventBlob": "AQIDBA=="
                }
            ],
            "commands": [
                {
                    "create": {
                        "templateId": {
                            "packageId": "pkg1234567890abcdef",
                            "moduleName": "Main",
                            "entityName": "Iou"
                        },
                        "createArguments": {
                            "fields": [
                                {"label": "issuer", "value": {"party": "Alice::1220abcdef"}},
                                {"label": "owner", "value": {"party": "Bob::1220fedcba"}},
                                {"label": "currency", "value": {"text": "USD"}},
                                {"label": "amount", "value": {"numeric": "100.0000000000"}},
                                {"label": "observers", "value": {"list": {"elements": [
                                    {"party": "Charlie::12201111"},
                                    {"party": "Dave::12202222"}
                                ]}}}
                            ]
                        }
                    }
                },
                {
                    "exercise": {
                        "templateId": {
                            "packageId": "pkg1234567890abcdef",
                            "moduleName": "Main",
                            "entityName": "Iou"
                        },
                        "contractId": "00112233445566778899aabbccddeeff",
                        "choice": "Iou_Transfer",
                        "choiceArgument": {
                            "record": {
                                "fields": [
                                    {"label": "newOwner", "value": {"party": "Charlie::12201111"}}
                                ]
                            }
                        }
                    }
                }
            ]
        }
    });
    let empty_json = json!({});

    bench("table_plan_submit_and_wait", 500, 10_000, || {
        let p = table::plan(
            black_box("CommandService/SubmitAndWait"),
            black_box(&empty_json),
            black_box(&submit_proto),
        )
        .unwrap();
        black_box(p);
    });

    // 2. table::plan — Query/Path dispatch mix
    let party_req = json!({
        "pageSize": 100,
        "pageToken": "token-abc-123",
        "identityProviderId": "idp-main"
    });
    let pkg_req = json!({
        "packageId": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    });
    let user_req = json!({
        "userId": "alice@example.com",
        "identityProviderId": "idp-main"
    });
    let rto_req = json!({
        "recordTime": "2026-11-30T00:00:00Z",
        "synchronizerId": "sync::1220abcdef"
    });

    bench("table_plan_dispatch_4rpcs", 500, 20_000, || {
        let p1 = table::plan(
            black_box("admin.PartyManagementService/ListKnownParties"),
            black_box(&party_req),
            black_box(&empty_json),
        )
        .unwrap();
        let p2 = table::plan(
            black_box("PackageService/GetPackage"),
            black_box(&pkg_req),
            black_box(&empty_json),
        )
        .unwrap();
        let p3 = table::plan(
            black_box("admin.UserManagementService/GetUser"),
            black_box(&user_req),
            black_box(&empty_json),
        )
        .unwrap();
        let p4 = table::plan(
            black_box("StateService/ConvertRecordTimeToOffset"),
            black_box(&rto_req),
            black_box(&empty_json),
        )
        .unwrap();
        black_box((p1, p2, p3, p4));
    });

    // 3. table::encode — URL percent-encoding of party IDs
    let party_id = "Alice::1220abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    bench("table_encode_party_id", 1_000, 50_000, || {
        let encoded = table::encode(black_box(party_id));
        black_box(encoded);
    });

    // 4. Base64 decode (UploadDarFile) + encode (GetPackage) on 16 KiB payload
    let raw_dar: Vec<u8> = (0..16_384u32).map(|i| (i % 251) as u8).collect();
    let mut pkg_headers = HashMap::new();
    pkg_headers.insert(
        "Canton-Package-Hash".to_string(),
        "0123456789abcdef".to_string(),
    );
    let encoded_items = table::response_items("PackageService/GetPackage", &raw_dar, &pkg_headers);
    let dar_b64 = encoded_items[0]["archivePayload"]
        .as_str()
        .unwrap()
        .to_string();
    let upload_req = json!({ "darFile": dar_b64 });

    bench("table_b64_upload_and_get_package_16k", 100, 1_000, || {
        let p = table::plan(
            black_box("admin.PackageManagementService/UploadDarFile"),
            black_box(&upload_req),
            black_box(&empty_json),
        )
        .unwrap();
        let items = table::response_items(
            black_box("PackageService/GetPackage"),
            black_box(&raw_dar),
            black_box(&pkg_headers),
        );
        black_box((p, items));
    });

    // 5. convert::proto_to_canton on GetUpdatesRequest + UpdateUserRequest (oneofs + FieldMask)
    let get_updates_req_desc = pool
        .get_message_by_name("com.daml.ledger.api.v2.GetUpdatesRequest")
        .unwrap();
    let get_updates_proto = json!({
        "beginExclusive": 0,
        "endInclusive": 100,
        "updateFormat": {
            "includeTransactions": {
                "eventFormat": {
                    "filtersByParty": {
                        "Alice::1220abcdef": {
                            "cumulative": [
                                {
                                    "templateFilter": {
                                        "templateId": {
                                            "packageId": "pkg1",
                                            "moduleName": "Main",
                                            "entityName": "Iou"
                                        },
                                        "includeCreatedEventBlob": true
                                    }
                                },
                                {
                                    "wildcardFilter": {
                                        "includeCreatedEventBlob": false
                                    }
                                }
                            ]
                        }
                    },
                    "verbose": true
                },
                "transactionShape": "TRANSACTION_SHAPE_ACS_DELTA"
            }
        }
    });
    let update_user_req_desc = pool
        .get_message_by_name("com.daml.ledger.api.v2.admin.UpdateUserRequest")
        .unwrap();
    let update_user_proto = json!({
        "user": {
            "id": "alice",
            "primaryParty": "Alice::1220abcdef",
            "isDeactivated": false
        },
        "updateMask": "primaryParty,isDeactivated,metadata.annotations"
    });

    bench("convert_proto_to_canton_req", 500, 10_000, || {
        let c1 = proto_to_canton(
            black_box(&get_updates_req_desc),
            black_box(&get_updates_proto),
        );
        let c2 = proto_to_canton(
            black_box(&update_user_req_desc),
            black_box(&update_user_proto),
        );
        black_box((c1, c2));
    });

    // 6. convert::canton_to_proto on GetUpdatesResponse (nested Transaction + Events + oneofs)
    let get_updates_resp_desc = pool
        .get_message_by_name("com.daml.ledger.api.v2.GetUpdatesResponse")
        .unwrap();
    let get_updates_canton: Json = json!({
        "update": {
            "Transaction": {
                "value": {
                    "updateId": "upd-0001",
                    "commandId": "cmd-0001",
                    "workflowId": "wf-0001",
                    "effectiveAt": "2026-11-30T00:00:00Z",
                    "offset": 42,
                    "synchronizerId": "sync::1220abcdef",
                    "recordTime": "2026-11-30T00:00:01Z",
                    "events": [
                        {
                            "CreatedEvent": {
                                "offset": 42,
                                "nodeId": 0,
                                "contractId": "00112233445566778899aabbccddeeff",
                                "templateId": {
                                    "packageId": "pkg1",
                                    "moduleName": "Main",
                                    "entityName": "Iou"
                                },
                                "witnessParties": ["Alice::1220abcdef", "Bob::1220fedcba"],
                                "signatories": ["Alice::1220abcdef"],
                                "observers": ["Bob::1220fedcba"],
                                "createdAt": "2026-11-30T00:00:00Z",
                                "packageName": "iou-pkg",
                                "representativePackageId": "pkg1"
                            }
                        },
                        {
                            "ExercisedEvent": {
                                "offset": 42,
                                "nodeId": 1,
                                "contractId": "00112233445566778899aabbccddeeff",
                                "templateId": {
                                    "packageId": "pkg1",
                                    "moduleName": "Main",
                                    "entityName": "Iou"
                                },
                                "choice": "Iou_Transfer",
                                "actingParties": ["Alice::1220abcdef"],
                                "consuming": true,
                                "witnessParties": ["Alice::1220abcdef", "Bob::1220fedcba"],
                                "lastDescendantNodeId": 1,
                                "packageName": "iou-pkg"
                            }
                        }
                    ]
                }
            }
        }
    });

    bench("convert_canton_to_proto_updates_resp", 500, 10_000, || {
        let p = canton_to_proto(
            black_box(&get_updates_resp_desc),
            black_box(&get_updates_canton),
        );
        black_box(p);
    });
}
