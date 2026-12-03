//! Recursive contract payload redaction for `.simrun/1` bundles (`S-SIM-011`, `RR-06`, `RR-A6`, `RT-024`).
//!
//! [CANTON-NOTE: INVARIANT] By default (`--include-payload` not set), every contract argument and
//! exercise result field (`createArguments`, `createArgument`, `choiceArgument`, `exerciseResult`,
//! plus snake_case variants) at ANY JSON nesting depth in `input.json`, `report.json`, `trace.json`,
//! and `visibility.json` is replaced with `{"redacted": "<64-lower-hex-hmac-sha256>"}` keyed by an
//! ephemeral per-bundle 256-bit `OsRng` salt that exists only in memory for one recording pass
//! (`RT-024`). This prevents offline dictionary recovery of low-entropy payloads and cross-bundle
//! correlation while preserving intra-bundle equality and 64-hex format compatibility.

use std::collections::BTreeMap;

use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Map, Value as Json};
use sha2::{Digest, Sha256};

use crate::commands::simulate::canonicalize_json;

type HmacSha256 = Hmac<Sha256>;

/// JSON object keys whose values carry contract payloads and must be redacted by default (`RR-06`).
///
/// [CANTON-NOTE: INVARIANT] Covers create/choice arguments, exercise results, contract keys,
/// base64-encoded `createdEventBlob` payloads in `disclosedContracts`/events, and interface
/// `viewValue` projections (both camelCase and snake_case).
const REDACTED_PAYLOAD_KEYS: [&str; 14] = [
    "createArguments",
    "createArgument",
    "create_arguments",
    "create_argument",
    "choiceArgument",
    "choice_argument",
    "exerciseResult",
    "exercise_result",
    "contractKey",
    "contract_key",
    "createdEventBlob",
    "created_event_blob",
    "viewValue",
    "view_value",
];

/// Returns `true` if `key` names a Daml contract payload field redacted by default.
pub fn is_redacted_payload_key(key: &str) -> bool {
    REDACTED_PAYLOAD_KEYS.contains(&key)
}

/// Computes lowercase 64-hex SHA-256 over the canonical `BTreeMap`-ordered compact JSON of `value`.
///
/// Used for bundle content addressing (`input_hash_hex`), NOT for unsalted payload redaction.
pub fn canonical_json_sha256(value: &Json) -> String {
    let canonical = canonicalize_json(value.clone());
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    hex::encode(hasher.finalize())
}

/// Ephemeral per-bundle 256-bit salted HMAC-SHA256 redactor (`RT-024`).
///
/// [CANTON-NOTE: DEFENSIVE] The 256-bit key is drawn from `OsRng` per bundle recording pass, held
/// strictly in memory, never serialized into the bundle, and never reused across bundles.
pub struct RedactionContext {
    key: [u8; 32],
}

impl RedactionContext {
    /// Creates a fresh per-bundle redaction context with a 256-bit `OsRng` salt.
    pub fn new_random() -> Self {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        Self { key }
    }

    /// Computes a 64-lower-hex keyed HMAC-SHA256 digest over the canonical JSON bytes of `value`.
    pub fn keyed_json_hmac(&self, value: &Json) -> String {
        let canonical = canonicalize_json(value.clone());
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        // [CANTON-NOTE: INVARIANT] HMAC-SHA256 accepts any key length; 32-byte key never fails.
        let mut mac = match HmacSha256::new_from_slice(&self.key) {
            Ok(m) => m,
            Err(_) => {
                // Unreachable for 32-byte key; fallback hashes key || bytes so we never panic.
                let mut h = Sha256::new();
                h.update(self.key);
                h.update(&bytes);
                return hex::encode(h.finalize());
            }
        };
        mac.update(&bytes);
        hex::encode(mac.finalize().into_bytes())
    }

    /// Recursively redacts all contract payload fields in `value` using this bundle's ephemeral
    /// 256-bit salt while preserving deterministic `BTreeMap` key ordering (`RR-06`, `RT-024`).
    pub fn redact_json_value(&self, value: &Json) -> Json {
        match value {
            Json::Object(map) => {
                let sorted: BTreeMap<&String, &Json> = map.iter().collect();
                let mut out = Map::new();
                for (k, v) in sorted {
                    if is_redacted_payload_key(k) {
                        let digest = self.keyed_json_hmac(v);
                        out.insert(k.clone(), json!({ "redacted": digest }));
                    } else {
                        out.insert(k.clone(), self.redact_json_value(v));
                    }
                }
                Json::Object(out)
            }
            Json::Array(items) => {
                Json::Array(items.iter().map(|v| self.redact_json_value(v)).collect())
            }
            other => other.clone(),
        }
    }
}

/// Recursively redacts all contract payload fields in `value` using a fresh one-shot 256-bit
/// `OsRng` salt (`RR-06`, `RR-A1`, `RR-A6`, `RT-024`).
#[cfg(test)]
pub fn redact_json_value(value: &Json) -> Json {
    RedactionContext::new_random().redact_json_value(value)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{canonical_json_sha256, redact_json_value, RedactionContext};

    #[test]
    fn redacts_nested_command_and_report_payloads_with_per_bundle_salt() {
        let secret = "SIMRUN-SECRET-918273645";
        let input = json!({
            "actAs": ["alice::1220"],
            "commands": {
                "commands": [
                    {
                        "CreateCommand": {
                            "templateId": "pkg:Main:Asset",
                            "createArguments": { "note": secret, "amount": "100" }
                        }
                    },
                    {
                        "CreateAndExerciseCommand": {
                            "templateId": "pkg:Main:Asset",
                            "create_arguments": { "secret": secret },
                            "choice": "Transfer",
                            "choiceArgument": { "memo": secret }
                        }
                    },
                    {
                        "ExerciseByKeyCommand": {
                            "templateId": "pkg:Main:Asset",
                            "contractKey": { "keySecret": secret },
                            "contract_key": { "keySecretSnake": secret },
                            "choice": "Archive",
                            "choice_argument": { "reason": secret }
                        }
                    }
                ],
                "disclosedContracts": [
                    {
                        "templateId": "pkg:Main:Asset",
                        "contractId": "00abc",
                        "createdEventBlob": secret,
                        "created_event_blob": secret
                    }
                ]
            },
            "transaction": {
                "events": [
                    {
                        "CreatedEvent": {
                            "contractId": "#sim-0",
                            "createArgument": { "note": secret },
                            "contractKey": { "k": secret },
                            "interfaceViews": [
                                { "viewValue": { "v": secret }, "view_value": { "vs": secret } }
                            ]
                        }
                    },
                    {
                        "ExercisedEvent": {
                            "contractId": "#sim-0",
                            "choiceArgument": { "memo": secret },
                            "exerciseResult": { "receipt": secret },
                            "exercise_result": { "alt": secret }
                        }
                    }
                ]
            }
        });

        let redacted_a = redact_json_value(&input);
        let redacted_b = redact_json_value(&input);
        let serialized = serde_json::to_string_pretty(&redacted_a).expect("serialize redacted");
        assert!(
            !serialized.contains(secret),
            "secret must not appear anywhere in redacted output:\n{serialized}"
        );

        let unsalted_hash = canonical_json_sha256(&json!({ "amount": "100", "note": secret }));
        let hash_a = redacted_a["commands"]["commands"][0]["CreateCommand"]["createArguments"]
            ["redacted"]
            .as_str()
            .expect("64-hex redacted digest a");
        let hash_b = redacted_b["commands"]["commands"][0]["CreateCommand"]["createArguments"]
            ["redacted"]
            .as_str()
            .expect("64-hex redacted digest b");

        assert_eq!(hash_a.len(), 64);
        assert!(hash_a
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        // RT-024: salted digest must NEVER match unsalted SHA-256 and must differ across bundles.
        assert_ne!(hash_a, unsalted_hash);
        assert_ne!(hash_b, unsalted_hash);
        assert_ne!(hash_a, hash_b);

        // Within a single RedactionContext, identical payloads remain consistent.
        let ctx = RedactionContext::new_random();
        let low_entropy = json!({ "amount": "100", "approved": true });
        assert_eq!(
            ctx.keyed_json_hmac(&low_entropy),
            ctx.keyed_json_hmac(&json!({ "approved": true, "amount": "100" }))
        );
        assert_ne!(
            ctx.keyed_json_hmac(&low_entropy),
            canonical_json_sha256(&low_entropy)
        );

        // Non-payload fields remain intact.
        assert_eq!(
            redacted_a["commands"]["commands"][0]["CreateCommand"]["templateId"],
            json!("pkg:Main:Asset")
        );
        assert_eq!(redacted_a["actAs"], json!(["alice::1220"]));
    }
}
