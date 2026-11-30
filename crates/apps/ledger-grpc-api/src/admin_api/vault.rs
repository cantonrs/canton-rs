//! `com.digitalasset.canton.crypto.admin.v30.VaultService` gRPC handlers.
//!
//! [CANTON-NOTE: SEMANTICS] Mirrors Canton 3.7.2 `GrpcVaultService.scala`:
//! - Maintains a `BTreeMap`-backed local key vault initialized with CSPRNG (`OsRng`) ephemeral
//!   participant signing (`namespace`, `protocol`/`sequencer-auth`) and encryption (`P-256`) keys,
//!   or injected persisted participant public keys. Active seeded keys are marked `protected` and
//!   cannot be deleted via `DeleteKeyPair`.
//! - Computes Canton `1220...` SHA-256 multihash fingerprints (`HashPurpose.PublicKeyFingerprint = 12`)
//!   via `canton_algo::crypto_matrix::compute_public_key_fingerprint`.
//! - Supports `ListMyKeys`, `ListPublicKeys`, `GenerateSigningKey`, `GenerateEncryptionKey`,
//!   `ImportPublicKey`, and `DeleteKeyPair` with strict proto/spec, depth, and capacity validation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use canton_algo::crypto_matrix::{compute_public_key_fingerprint, CryptoAlgorithm};
use canton_proto::com::digitalasset::canton::crypto::admin::v30 as va30;
use canton_proto::com::digitalasset::canton::crypto::v30 as c30;
use ed25519_dalek::pkcs8::EncodePublicKey as _;
use p256::pkcs8::EncodePublicKey as _;
use prost_reflect::{DynamicMessage, MethodDescriptor};
use rand::RngCore as _;
use tonic::Status;

use super::{decode_typed, encode_typed};

/// Maximum allowed length (in bytes) of a vault key name (matches Canton `KeyName` limit).
pub const MAX_KEY_NAME_BYTES: usize = 256;

/// Maximum number of local key pairs (`my_keys`) or imported public keys (`public_keys`)
/// permitted in a single [`VaultState`] instance.
pub const MAX_VAULT_KEYS_PER_STORE: usize = 4_096;

/// A stored public key entry with its Canton `1220...` fingerprint and optional descriptive name.
#[derive(Debug, Clone)]
struct VaultKeyEntry {
    fingerprint: String,
    name: String,
    purpose: c30::KeyPurpose,
    usages: BTreeSet<i32>,
    public_key: c30::PublicKey,
    /// [CANTON-NOTE: INVARIANT] Active participant namespace/protocol/encryption keys are protected
    /// against accidental or malicious deletion via `DeleteKeyPair`.
    protected: bool,
}

impl VaultKeyEntry {
    fn to_public_key_with_name(&self) -> c30::PublicKeyWithName {
        c30::PublicKeyWithName {
            public_key: Some(self.public_key.clone()),
            name: self.name.clone(),
        }
    }

    fn to_private_key_metadata(&self) -> va30::PrivateKeyMetadata {
        va30::PrivateKeyMetadata {
            public_key_with_name: Some(va30::private_key_metadata::PublicKeyWithName::V30(
                self.to_public_key_with_name(),
            )),
            wrapper_key_id: None,
            kms_key_id: None,
        }
    }
}

#[derive(Debug)]
struct VaultStore {
    /// Local key pairs for which this participant holds the private key, ordered by fingerprint.
    my_keys: BTreeMap<String, VaultKeyEntry>,
    /// Additional imported foreign public keys, ordered by fingerprint.
    public_keys: BTreeMap<String, VaultKeyEntry>,
    /// Upper bound on entries in each map (`my_keys` and `public_keys` independently).
    max_keys: usize,
}

impl Default for VaultStore {
    fn default() -> Self {
        Self {
            my_keys: BTreeMap::new(),
            public_keys: BTreeMap::new(),
            max_keys: MAX_VAULT_KEYS_PER_STORE,
        }
    }
}

/// Per-server key vault backing `VaultService`.
#[derive(Debug)]
pub struct VaultState {
    store: Mutex<VaultStore>,
}

impl VaultState {
    /// Creates a new vault initialized with CSPRNG (`OsRng`) ephemeral keys for the participant's
    /// active namespace signing, protocol/sequencer-auth signing, and P-256 encryption roles.
    ///
    /// [CANTON-NOTE: DEFENSIVE] Ephemeral keys are generated strictly from `OsRng` — never derived
    /// from the public `participant_id` — and marked `protected` so `DeleteKeyPair` cannot remove
    /// active participant keys.
    pub fn for_participant(participant_id: &str) -> Self {
        Self::for_participant_with_capacity(participant_id, MAX_VAULT_KEYS_PER_STORE)
    }

    /// Creates a new vault initialized with CSPRNG (`OsRng`) ephemeral participant keys and an
    /// explicit per-store entry capacity cap.
    pub fn for_participant_with_capacity(participant_id: &str, max_keys: usize) -> Self {
        let mut store = VaultStore {
            my_keys: BTreeMap::new(),
            public_keys: BTreeMap::new(),
            max_keys,
        };
        let prefix = participant_id
            .split("::")
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("participant");
        let name_prefix: String = prefix.chars().take(128).collect();

        if let Ok((algo, spki)) = generate_random_signing_spki(c30::SigningKeySpec::EcCurve25519) {
            if let Ok(entry) = build_signing_entry(
                c30::SigningKeySpec::EcCurve25519,
                algo,
                spki,
                &format!("{name_prefix}-namespace"),
                &[
                    c30::SigningKeyUsage::Namespace as i32,
                    c30::SigningKeyUsage::ProofOfOwnership as i32,
                ],
                true,
            ) {
                store.my_keys.insert(entry.fingerprint.clone(), entry);
            }
        }

        if let Ok((algo, spki)) = generate_random_signing_spki(c30::SigningKeySpec::EcCurve25519) {
            if let Ok(entry) = build_signing_entry(
                c30::SigningKeySpec::EcCurve25519,
                algo,
                spki,
                &format!("{name_prefix}-signing"),
                &[
                    c30::SigningKeyUsage::Protocol as i32,
                    c30::SigningKeyUsage::SequencerAuthentication as i32,
                    c30::SigningKeyUsage::ProofOfOwnership as i32,
                ],
                true,
            ) {
                store.my_keys.insert(entry.fingerprint.clone(), entry);
            }
        }

        if let Ok(spki) = generate_random_p256_spki() {
            if let Ok(entry) = build_encryption_entry(
                c30::EncryptionKeySpec::EcP256,
                spki,
                &format!("{name_prefix}-encryption"),
                true,
            ) {
                store.my_keys.insert(entry.fingerprint.clone(), entry);
            }
        }

        Self {
            store: Mutex::new(store),
        }
    }

    /// Creates a new vault pre-populated with real persisted participant public keys, all marked
    /// `protected` so `DeleteKeyPair` rejects deleting active participant keys.
    pub fn with_participant_keys(keys: &[c30::PublicKeyWithName]) -> Result<Self, Status> {
        if keys.len() > MAX_VAULT_KEYS_PER_STORE {
            return Err(Status::resource_exhausted(format!(
                "initial participant key count {} exceeds vault capacity ({MAX_VAULT_KEYS_PER_STORE})",
                keys.len()
            )));
        }
        let mut store = VaultStore::default();
        for pk_with_name in keys {
            validate_key_name(&pk_with_name.name)?;
            let pk = pk_with_name.public_key.as_ref().ok_or_else(|| {
                Status::invalid_argument("PROTO_DESERIALIZATION_ERROR: missing public_key")
            })?;
            let mut entry = validate_and_build_public_key_entry(pk.clone(), &pk_with_name.name)?;
            entry.protected = true;
            store.my_keys.insert(entry.fingerprint.clone(), entry);
        }
        Ok(Self {
            store: Mutex::new(store),
        })
    }
}

fn validate_key_name(name: &str) -> Result<(), Status> {
    if name.len() > MAX_KEY_NAME_BYTES {
        return Err(Status::invalid_argument(format!(
            "PROTO_DESERIALIZATION_ERROR: key name length {} exceeds maximum of {MAX_KEY_NAME_BYTES} bytes",
            name.len()
        )));
    }
    Ok(())
}

#[allow(
    deprecated,
    reason = "populates legacy/deprecated Canton protobuf scheme field for wire compatibility"
)]
fn build_signing_entry(
    spec: c30::SigningKeySpec,
    algo: CryptoAlgorithm,
    spki_der: Vec<u8>,
    name: &str,
    usages: &[i32],
    protected: bool,
) -> Result<VaultKeyEntry, Status> {
    let fingerprint = compute_public_key_fingerprint(algo, &spki_der)
        .map_err(|e| Status::internal(format!("failed to compute signing key fingerprint: {e}")))?;
    let mut usage_set: BTreeSet<i32> = usages.iter().copied().collect();
    // [CANTON-NOTE: SEMANTICS] Canton automatically attaches ProofOfOwnership to signing keys
    // (`Signing.scala` / `canton_algo::signing::add_proof_of_ownership`).
    usage_set.insert(c30::SigningKeyUsage::ProofOfOwnership as i32);
    let legacy_scheme = match spec {
        c30::SigningKeySpec::EcCurve25519 => c30::SigningKeyScheme::Ed25519 as i32,
        c30::SigningKeySpec::EcP256 => c30::SigningKeyScheme::EcDsaP256 as i32,
        c30::SigningKeySpec::EcP384 => c30::SigningKeyScheme::EcDsaP384 as i32,
        _ => c30::SigningKeyScheme::Unspecified as i32,
    };
    let signing_pk = c30::SigningPublicKey {
        format: c30::CryptoKeyFormat::DerX509SubjectPublicKeyInfo as i32,
        public_key: spki_der,
        scheme: legacy_scheme,
        usage: usage_set.iter().copied().collect(),
        key_spec: spec as i32,
    };
    Ok(VaultKeyEntry {
        fingerprint,
        name: name.to_string(),
        purpose: c30::KeyPurpose::Signing,
        usages: usage_set,
        public_key: c30::PublicKey {
            key: Some(c30::public_key::Key::SigningPublicKey(signing_pk)),
        },
        protected,
    })
}

#[allow(
    deprecated,
    reason = "populates legacy/deprecated Canton protobuf scheme field for wire compatibility"
)]
fn build_encryption_entry(
    spec: c30::EncryptionKeySpec,
    spki_der: Vec<u8>,
    name: &str,
    protected: bool,
) -> Result<VaultKeyEntry, Status> {
    let fingerprint = compute_public_key_fingerprint(CryptoAlgorithm::EcDsaSecp256r1, &spki_der)
        .map_err(|e| {
            Status::internal(format!("failed to compute encryption key fingerprint: {e}"))
        })?;
    let legacy_scheme = match spec {
        c30::EncryptionKeySpec::EcP256 => {
            c30::EncryptionKeyScheme::EciesP256HmacSha256aEs128cbc as i32
        }
        _ => c30::EncryptionKeyScheme::Unspecified as i32,
    };
    let enc_pk = c30::EncryptionPublicKey {
        format: c30::CryptoKeyFormat::DerX509SubjectPublicKeyInfo as i32,
        public_key: spki_der,
        scheme: legacy_scheme,
        key_spec: spec as i32,
    };
    Ok(VaultKeyEntry {
        fingerprint,
        name: name.to_string(),
        purpose: c30::KeyPurpose::Encryption,
        usages: BTreeSet::new(),
        public_key: c30::PublicKey {
            key: Some(c30::public_key::Key::EncryptionPublicKey(enc_pk)),
        },
        protected,
    })
}

struct ParsedKeyFilter {
    fingerprint: String,
    name: String,
    purposes: BTreeSet<i32>,
    usages: BTreeSet<i32>,
}

fn parse_filters(filters: Option<va30::ListKeysFilters>) -> Result<ParsedKeyFilter, Status> {
    let Some(f) = filters else {
        return Ok(ParsedKeyFilter {
            fingerprint: String::new(),
            name: String::new(),
            purposes: BTreeSet::new(),
            usages: BTreeSet::new(),
        });
    };
    validate_key_name(&f.name)?;
    if f.fingerprint.len() > MAX_KEY_NAME_BYTES {
        return Err(Status::invalid_argument(format!(
            "PROTO_DESERIALIZATION_ERROR: fingerprint filter length {} exceeds maximum of {MAX_KEY_NAME_BYTES} bytes",
            f.fingerprint.len()
        )));
    }

    let mut purposes = BTreeSet::new();
    for raw_purpose in f.purpose {
        match c30::KeyPurpose::try_from(raw_purpose) {
            Ok(c30::KeyPurpose::Signing) | Ok(c30::KeyPurpose::Encryption) => {
                purposes.insert(raw_purpose);
            }
            _ => {
                return Err(Status::invalid_argument(format!(
                    "PROTO_DESERIALIZATION_ERROR: invalid key purpose value {raw_purpose}"
                )));
            }
        }
    }

    let mut usages = BTreeSet::new();
    for raw_usage in f.usage_v30 {
        match c30::SigningKeyUsage::try_from(raw_usage) {
            Ok(c30::SigningKeyUsage::Namespace)
            | Ok(c30::SigningKeyUsage::SequencerAuthentication)
            | Ok(c30::SigningKeyUsage::Protocol)
            | Ok(c30::SigningKeyUsage::ProofOfOwnership) => {
                usages.insert(raw_usage);
            }
            _ => {
                return Err(Status::invalid_argument(format!(
                    "PROTO_DESERIALIZATION_ERROR: invalid signing key usage value {raw_usage}"
                )));
            }
        }
    }

    // [CANTON-NOTE: SEMANTICS] Matches `GrpcVaultService.scala:149`: cannot specify usage filter
    // when listing encryption keys.
    if purposes.contains(&(c30::KeyPurpose::Encryption as i32)) && !usages.is_empty() {
        return Err(Status::invalid_argument(
            "PROTO_DESERIALIZATION_ERROR: Cannot specify a usage when listing encryption keys",
        ));
    }

    Ok(ParsedKeyFilter {
        fingerprint: f.fingerprint,
        name: f.name,
        purposes,
        usages,
    })
}

fn matches_filter(entry: &VaultKeyEntry, filter: &ParsedKeyFilter) -> bool {
    if !filter.fingerprint.is_empty() && !entry.fingerprint.contains(&filter.fingerprint) {
        return false;
    }
    if !filter.name.is_empty() && !entry.name.contains(&filter.name) {
        return false;
    }
    if !filter.purposes.is_empty() && !filter.purposes.contains(&(entry.purpose as i32)) {
        return false;
    }
    if !filter.usages.is_empty() && entry.purpose == c30::KeyPurpose::Signing {
        let has_match = filter.usages.iter().any(|u| entry.usages.contains(u));
        if !has_match {
            return false;
        }
    }
    true
}

fn generate_random_signing_spki(
    spec: c30::SigningKeySpec,
) -> Result<(CryptoAlgorithm, Vec<u8>), Status> {
    let mut rng = rand::rngs::OsRng;
    match spec {
        c30::SigningKeySpec::EcCurve25519 => {
            let mut bytes = [0u8; 32];
            rng.fill_bytes(&mut bytes);
            let sk = ed25519_dalek::SigningKey::from_bytes(&bytes);
            let spki = sk
                .verifying_key()
                .to_public_key_der()
                .map_err(|e| Status::internal(format!("Ed25519 SPKI encoding failed: {e}")))?
                .into_vec();
            Ok((CryptoAlgorithm::Ed25519, spki))
        }
        c30::SigningKeySpec::EcP256 => {
            for _ in 0..16 {
                let mut bytes = [0u8; 32];
                rng.fill_bytes(&mut bytes);
                if let Ok(sk) = p256::SecretKey::from_slice(&bytes) {
                    let spki = sk
                        .public_key()
                        .to_public_key_der()
                        .map_err(|e| Status::internal(format!("P-256 SPKI encoding failed: {e}")))?
                        .into_vec();
                    return Ok((CryptoAlgorithm::EcDsaSecp256r1, spki));
                }
            }
            Err(Status::internal("failed to generate P-256 signing key"))
        }
        c30::SigningKeySpec::EcP384 => {
            for _ in 0..16 {
                let mut bytes = [0u8; 48];
                rng.fill_bytes(&mut bytes);
                if let Ok(sk) = p384::SecretKey::from_slice(&bytes) {
                    let spki = sk
                        .public_key()
                        .to_public_key_der()
                        .map_err(|e| Status::internal(format!("P-384 SPKI encoding failed: {e}")))?
                        .into_vec();
                    return Ok((CryptoAlgorithm::EcDsaSecp384r1, spki));
                }
            }
            Err(Status::internal("failed to generate P-384 signing key"))
        }
        c30::SigningKeySpec::EcSecp256k1 => {
            for _ in 0..16 {
                let mut bytes = [0u8; 32];
                rng.fill_bytes(&mut bytes);
                if let Ok(sk) = k256::SecretKey::from_slice(&bytes) {
                    let spki = sk
                        .public_key()
                        .to_public_key_der()
                        .map_err(|e| {
                            Status::internal(format!("Secp256k1 SPKI encoding failed: {e}"))
                        })?
                        .into_vec();
                    return Ok((CryptoAlgorithm::EcDsaSecp256k1, spki));
                }
            }
            Err(Status::internal("failed to generate Secp256k1 signing key"))
        }
        other => Err(Status::invalid_argument(format!(
            "PROTO_DESERIALIZATION_ERROR: unsupported signing key spec {other:?}"
        ))),
    }
}

fn generate_random_p256_spki() -> Result<Vec<u8>, Status> {
    let mut rng = rand::rngs::OsRng;
    for _ in 0..16 {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        if let Ok(sk) = p256::SecretKey::from_slice(&bytes) {
            return sk
                .public_key()
                .to_public_key_der()
                .map(|doc| doc.into_vec())
                .map_err(|e| Status::internal(format!("P-256 SPKI encoding failed: {e}")));
        }
    }
    Err(Status::internal("failed to generate P-256 encryption key"))
}

fn parse_signing_usages(raw_usages: &[i32]) -> Result<Vec<i32>, Status> {
    if raw_usages.is_empty() {
        return Err(Status::invalid_argument(
            "PROTO_DESERIALIZATION_ERROR: FieldNotSet(usage): signing key usage is required",
        ));
    }
    let mut out = Vec::with_capacity(raw_usages.len());
    for &u in raw_usages {
        match c30::SigningKeyUsage::try_from(u) {
            Ok(c30::SigningKeyUsage::Namespace)
            | Ok(c30::SigningKeyUsage::SequencerAuthentication)
            | Ok(c30::SigningKeyUsage::Protocol)
            | Ok(c30::SigningKeyUsage::ProofOfOwnership) => out.push(u),
            _ => {
                return Err(Status::invalid_argument(format!(
                    "PROTO_DESERIALIZATION_ERROR: invalid signing key usage {u}"
                )));
            }
        }
    }
    Ok(out)
}

fn import_public_key_entry(raw_bytes: &[u8], name: &str) -> Result<VaultKeyEntry, Status> {
    validate_key_name(name)?;
    if raw_bytes.is_empty() {
        return Err(Status::invalid_argument(
            "PROTO_DESERIALIZATION_ERROR: public_key bytes must not be empty",
        ));
    }
    // [CANTON-NOTE: DEFENSIVE] `ImportPublicKeyRequest.public_key` is a `bytes` field, which
    // bypasses `DynDecoder`'s top-level depth check; decode with `canton_proto::depth::decode`
    // so nested unknown protobuf groups cannot trigger unbounded recursion under `no-recursion-limit`.
    let pk: c30::PublicKey = canton_proto::depth::decode(raw_bytes).map_err(|e| {
        Status::invalid_argument(format!(
            "PROTO_DESERIALIZATION_ERROR: invalid PublicKey proto: {e}"
        ))
    })?;
    validate_and_build_public_key_entry(pk, name)
}

fn validate_and_build_public_key_entry(
    pk: c30::PublicKey,
    name: &str,
) -> Result<VaultKeyEntry, Status> {
    match pk.key {
        Some(c30::public_key::Key::SigningPublicKey(spk)) => {
            if spk.format != c30::CryptoKeyFormat::DerX509SubjectPublicKeyInfo as i32 {
                return Err(Status::invalid_argument(format!(
                    "PROTO_DESERIALIZATION_ERROR: unsupported signing public key format {}",
                    spk.format
                )));
            }
            let spec = c30::SigningKeySpec::try_from(spk.key_spec).map_err(|_| {
                Status::invalid_argument(format!(
                    "PROTO_DESERIALIZATION_ERROR: invalid signing key_spec {}",
                    spk.key_spec
                ))
            })?;
            let algo = match spec {
                c30::SigningKeySpec::EcCurve25519 => CryptoAlgorithm::Ed25519,
                c30::SigningKeySpec::EcP256 => CryptoAlgorithm::EcDsaSecp256r1,
                c30::SigningKeySpec::EcP384 => CryptoAlgorithm::EcDsaSecp384r1,
                c30::SigningKeySpec::EcSecp256k1 => CryptoAlgorithm::EcDsaSecp256k1,
                _ => {
                    return Err(Status::invalid_argument(format!(
                        "PROTO_DESERIALIZATION_ERROR: unsupported signing key_spec {spec:?}"
                    )));
                }
            };
            let validated_usages = parse_signing_usages(&spk.usage)?;
            let fingerprint =
                compute_public_key_fingerprint(algo, &spk.public_key).map_err(|e| {
                    Status::invalid_argument(format!("invalid signing public key: {e}"))
                })?;
            let usages: BTreeSet<i32> = validated_usages.into_iter().collect();
            Ok(VaultKeyEntry {
                fingerprint,
                name: name.to_string(),
                purpose: c30::KeyPurpose::Signing,
                usages,
                public_key: c30::PublicKey {
                    key: Some(c30::public_key::Key::SigningPublicKey(spk)),
                },
                protected: false,
            })
        }
        Some(c30::public_key::Key::EncryptionPublicKey(epk)) => {
            if epk.format != c30::CryptoKeyFormat::DerX509SubjectPublicKeyInfo as i32 {
                return Err(Status::invalid_argument(format!(
                    "PROTO_DESERIALIZATION_ERROR: unsupported encryption public key format {}",
                    epk.format
                )));
            }
            let spec = c30::EncryptionKeySpec::try_from(epk.key_spec).map_err(|_| {
                Status::invalid_argument(format!(
                    "PROTO_DESERIALIZATION_ERROR: invalid encryption key_spec {}",
                    epk.key_spec
                ))
            })?;
            if spec != c30::EncryptionKeySpec::EcP256 {
                return Err(Status::invalid_argument(format!(
                    "PROTO_DESERIALIZATION_ERROR: unsupported encryption key_spec {spec:?}"
                )));
            }
            let fingerprint =
                compute_public_key_fingerprint(CryptoAlgorithm::EcDsaSecp256r1, &epk.public_key)
                    .map_err(|e| {
                        Status::invalid_argument(format!("invalid encryption public key: {e}"))
                    })?;
            Ok(VaultKeyEntry {
                fingerprint,
                name: name.to_string(),
                purpose: c30::KeyPurpose::Encryption,
                usages: BTreeSet::new(),
                public_key: c30::PublicKey {
                    key: Some(c30::public_key::Key::EncryptionPublicKey(epk)),
                },
                protected: false,
            })
        }
        None => Err(Status::invalid_argument(
            "PROTO_DESERIALIZATION_ERROR: PublicKey oneof key is not set",
        )),
    }
}

/// Dispatches all unary methods of `com.digitalasset.canton.crypto.admin.v30.VaultService`.
pub fn handle_vault_method(
    vault: &VaultState,
    method: &MethodDescriptor,
    request: &DynamicMessage,
) -> Option<Result<Vec<DynamicMessage>, Status>> {
    match method.name() {
        "ListMyKeys" => Some((|| {
            let req: va30::ListMyKeysRequest = decode_typed(request)?;
            let filter = parse_filters(req.filters)?;
            let guard = vault
                .store
                .lock()
                .map_err(|_| Status::internal("vault state lock poisoned"))?;
            let private_keys_metadata = guard
                .my_keys
                .values()
                .filter(|entry| matches_filter(entry, &filter))
                .map(VaultKeyEntry::to_private_key_metadata)
                .collect();
            Ok(vec![encode_typed(
                method,
                &va30::ListMyKeysResponse {
                    private_keys_metadata,
                },
            )?])
        })()),
        "ListPublicKeys" => Some((|| {
            let req: va30::ListPublicKeysRequest = decode_typed(request)?;
            let filter = parse_filters(req.filters)?;
            let guard = vault
                .store
                .lock()
                .map_err(|_| Status::internal("vault state lock poisoned"))?;
            let mut combined: BTreeMap<&str, &VaultKeyEntry> = BTreeMap::new();
            for (fp, entry) in &guard.my_keys {
                combined.insert(fp.as_str(), entry);
            }
            for (fp, entry) in &guard.public_keys {
                combined.entry(fp.as_str()).or_insert(entry);
            }
            let public_keys_v30 = combined
                .into_values()
                .filter(|entry| matches_filter(entry, &filter))
                .map(VaultKeyEntry::to_public_key_with_name)
                .collect();
            Ok(vec![encode_typed(
                method,
                &va30::ListPublicKeysResponse { public_keys_v30 },
            )?])
        })()),
        "GenerateSigningKey" => Some((|| {
            let req: va30::GenerateSigningKeyRequest = decode_typed(request)?;
            validate_key_name(&req.name)?;
            let spec = match c30::SigningKeySpec::try_from(req.key_spec) {
                Ok(c30::SigningKeySpec::Unspecified) => c30::SigningKeySpec::EcCurve25519,
                Ok(valid) => valid,
                Err(_) => {
                    return Err(Status::invalid_argument(format!(
                        "PROTO_DESERIALIZATION_ERROR: unknown signing key_spec {}",
                        req.key_spec
                    )));
                }
            };
            let usages = parse_signing_usages(&req.usage_v30)?;
            let (algo, spki) = generate_random_signing_spki(spec)?;
            let entry = build_signing_entry(spec, algo, spki, &req.name, &usages, false)?;
            let pub_key = match &entry.public_key.key {
                Some(c30::public_key::Key::SigningPublicKey(spk)) => spk.clone(),
                _ => return Err(Status::internal("generated key missing signing public key")),
            };
            let mut guard = vault
                .store
                .lock()
                .map_err(|_| Status::internal("vault state lock poisoned"))?;
            if !guard.my_keys.contains_key(&entry.fingerprint)
                && guard.my_keys.len() >= guard.max_keys
            {
                return Err(Status::resource_exhausted(format!(
                    "vault local key capacity reached ({} keys)",
                    guard.max_keys
                )));
            }
            guard.my_keys.insert(entry.fingerprint.clone(), entry);
            Ok(vec![encode_typed(
                method,
                &va30::GenerateSigningKeyResponse {
                    public_key: Some(va30::generate_signing_key_response::PublicKey::V30(pub_key)),
                },
            )?])
        })()),
        "GenerateEncryptionKey" => Some((|| {
            let req: va30::GenerateEncryptionKeyRequest = decode_typed(request)?;
            validate_key_name(&req.name)?;
            let spec = match c30::EncryptionKeySpec::try_from(req.key_spec) {
                Ok(c30::EncryptionKeySpec::Unspecified) | Ok(c30::EncryptionKeySpec::EcP256) => {
                    c30::EncryptionKeySpec::EcP256
                }
                Ok(other) => {
                    return Err(Status::invalid_argument(format!(
                        "PROTO_DESERIALIZATION_ERROR: unsupported encryption key_spec {other:?}"
                    )));
                }
                Err(_) => {
                    return Err(Status::invalid_argument(format!(
                        "PROTO_DESERIALIZATION_ERROR: unknown encryption key_spec {}",
                        req.key_spec
                    )));
                }
            };
            let spki = generate_random_p256_spki()?;
            let entry = build_encryption_entry(spec, spki, &req.name, false)?;
            let pub_key = match &entry.public_key.key {
                Some(c30::public_key::Key::EncryptionPublicKey(epk)) => epk.clone(),
                _ => {
                    return Err(Status::internal(
                        "generated key missing encryption public key",
                    ))
                }
            };
            let mut guard = vault
                .store
                .lock()
                .map_err(|_| Status::internal("vault state lock poisoned"))?;
            if !guard.my_keys.contains_key(&entry.fingerprint)
                && guard.my_keys.len() >= guard.max_keys
            {
                return Err(Status::resource_exhausted(format!(
                    "vault local key capacity reached ({} keys)",
                    guard.max_keys
                )));
            }
            guard.my_keys.insert(entry.fingerprint.clone(), entry);
            Ok(vec![encode_typed(
                method,
                &va30::GenerateEncryptionKeyResponse {
                    public_key: Some(pub_key),
                },
            )?])
        })()),
        "ImportPublicKey" => Some((|| {
            let req: va30::ImportPublicKeyRequest = decode_typed(request)?;
            let entry = import_public_key_entry(&req.public_key, &req.name)?;
            let fingerprint = entry.fingerprint.clone();
            let mut guard = vault
                .store
                .lock()
                .map_err(|_| Status::internal("vault state lock poisoned"))?;
            if !guard.public_keys.contains_key(&fingerprint)
                && guard.public_keys.len() >= guard.max_keys
            {
                return Err(Status::resource_exhausted(format!(
                    "vault public key capacity reached ({} keys)",
                    guard.max_keys
                )));
            }
            guard.public_keys.insert(fingerprint.clone(), entry);
            Ok(vec![encode_typed(
                method,
                &va30::ImportPublicKeyResponse { fingerprint },
            )?])
        })()),
        "DeleteKeyPair" => Some((|| {
            let req: va30::DeleteKeyPairRequest = decode_typed(request)?;
            if req.fingerprint.trim().is_empty() {
                return Err(Status::invalid_argument(
                    "PROTO_DESERIALIZATION_ERROR: fingerprint must not be empty",
                ));
            }
            let mut guard = vault
                .store
                .lock()
                .map_err(|_| Status::internal("vault state lock poisoned"))?;
            match guard.my_keys.get(&req.fingerprint) {
                None => {
                    return Err(Status::not_found(format!(
                        "key pair not found for fingerprint: {}",
                        req.fingerprint
                    )));
                }
                Some(entry) if entry.protected => {
                    return Err(Status::failed_precondition(format!(
                        "cannot delete protected active participant key: {}",
                        req.fingerprint
                    )));
                }
                Some(_) => {
                    guard.my_keys.remove(&req.fingerprint);
                }
            }
            Ok(vec![encode_typed(method, &va30::DeleteKeyPairResponse {})?])
        })()),
        "RegisterKmsSigningKey" | "RegisterKmsEncryptionKey" => Some(Err(
            Status::failed_precondition("The private crypto API in use is not backed by a KMS"),
        )),
        "RotateWrapperKey" | "GetWrapperKeyId" => Some(Err(Status::failed_precondition(
            "The private key store is not an encrypted private key store",
        ))),
        "ExportKeyPair" | "ImportKeyPair" => Some(Err(Status::unimplemented(
            "Key pair export/import is disabled on this participant vault",
        ))),
        _ => None,
    }
}
