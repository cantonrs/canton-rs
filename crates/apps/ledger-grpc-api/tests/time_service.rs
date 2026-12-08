//! `testing.TimeService` against what the Canton 3.7.2 sandbox answers with and without `--static-time`.
//!
//! The static clock is process-wide, so this binary holds one test and walks through the states in order.
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::sync::Arc;

use ledger_grpc_api::{dynamic::DynCodec, server::serve_listener};
use ledger_json_api::{auth::sign_token, clock, AuthConfig, ExecutionService};
use prost_reflect::{DescriptorPool, DynamicMessage};
use serde_json::{json, Value};
use tonic::{client::Grpc, transport::Channel, Code, Request, Status};

const SECRET: &str = "time-service-test-secret-of-32-bytes!";
const DAY1: &str = "1970-01-02T00:00:00Z";
const EPOCH: &str = "1970-01-01T00:00:00Z";

fn token(subject: &str, expires_in: i64) -> String {
    let now = clock::real_micros() / 1_000_000;
    sign_token(
        SECRET,
        &json!({"sub": subject, "scope": "daml_ledger_api", "exp": now + expires_in}),
    )
}

async fn call(
    channel: &Channel,
    rpc: &str,
    body: Value,
    token: Option<&str>,
) -> Result<Value, Status> {
    let method = DescriptorPool::decode(canton_proto::FILE_DESCRIPTOR_SET)
        .unwrap()
        .get_service_by_name("com.daml.ledger.api.v2.testing.TimeService")
        .and_then(|s| s.methods().find(|m| m.name() == rpc))
        .unwrap();
    let message = DynamicMessage::deserialize(method.input(), body).unwrap();
    let mut request = Request::new(message);
    if let Some(token) = token {
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
    }
    let path = format!("/com.daml.ledger.api.v2.testing.TimeService/{rpc}")
        .parse()
        .unwrap();
    let mut grpc = Grpc::new(channel.clone());
    grpc.ready().await.unwrap();
    let response = grpc
        .unary(request, path, DynCodec::new(method.output()))
        .await?;
    Ok(serde_json::to_value(response.into_inner()).unwrap())
}

async fn serve(ledger: ExecutionService) -> Channel {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(Arc::new(ledger), listener));
    tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap()
}

#[test]
fn the_time_service_exists_only_on_a_static_clock_and_keeps_canton_rules() {
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let open = serve(ExecutionService::new()).await;
        let wall = call(&open, "GetTime", json!({}), None).await.unwrap_err();
        assert_eq!(wall.code(), Code::Unimplemented, "{wall}");

        clock::use_static_time();
        let start = call(&open, "GetTime", json!({}), None).await.unwrap();
        assert_eq!(start["currentTime"], EPOCH, "{start}");
        let forward = json!({"currentTime": EPOCH, "newTime": DAY1});
        call(&open, "SetTime", forward.clone(), None).await.unwrap();
        assert_eq!(clock::now_micros(), 86_400_000_000);

        let stale = call(&open, "SetTime", forward, None).await.unwrap_err();
        assert_eq!(stale.code(), Code::InvalidArgument);
        assert!(stale.message().contains("current_time mismatch"), "{stale}");
        let back = json!({"currentTime": DAY1, "newTime": EPOCH});
        let back = call(&open, "SetTime", back, None).await.unwrap_err();
        assert!(
            back.message().contains("backwards is not allowed"),
            "{back}"
        );
        let partial = call(&open, "SetTime", json!({"currentTime": DAY1}), None)
            .await
            .unwrap_err();
        assert!(partial.message().starts_with("MISSING_FIELD"), "{partial}");
        assert_eq!(
            clock::now_micros(),
            86_400_000_000,
            "a refusal moved the clock"
        );

        // negative controls: with an auth service, setting the time takes an administrator, and a token still expires by the
        // wall clock although the ledger's time stands in 1970
        let ledger = ExecutionService::new();
        ledger.set_auth(AuthConfig::hmac(SECRET));
        let guarded = serve(ledger).await;
        let set = json!({"currentTime": DAY1, "newTime": DAY1});
        let anonymous = call(&guarded, "SetTime", set.clone(), None)
            .await
            .unwrap_err();
        assert_eq!(anonymous.code(), Code::Unauthenticated, "{anonymous}");
        let nobody = token("nobody", 120);
        let denied = call(&guarded, "SetTime", set.clone(), Some(&nobody))
            .await
            .unwrap_err();
        assert_eq!(denied.code(), Code::PermissionDenied, "{denied}");
        let admin = token("participant_admin", 120);
        call(&guarded, "SetTime", set.clone(), Some(&admin))
            .await
            .unwrap();
        let expired = token("participant_admin", -3_600);
        let late = call(&guarded, "SetTime", set, Some(&expired))
            .await
            .unwrap_err();
        assert_eq!(late.code(), Code::Unauthenticated, "{late}");
    });
}
