//! Canton contract ids of version V1 (suffix `ca12`): the contract salt, the LF contract hash and the Unicum (G5 5.6d-2, S-NET-009).
//!
//! [CANTON-NOTE: SEMANTICS] Read from `ContractSalt.createV1`, `UnicumGenerator`, `CantonContractIdVersion` and the LF
//! `SValueHash` of the Canton 3.7.2 sources; every function here is compared byte for byte with the node's own classes in
//! `tests/contract_ids.rs`:
//! - A contract id is `00` + the 32-byte discriminator + the suffix; the suffix is the version prefix `ca12` followed by the
//!   multihash (`1220` + SHA-256) of the **Unicum**. Version `ca12` means the contract is hashed in the *typed normal form*.
//! - The contract salt is `HMAC-SHA256(key = salt of the view participant data, message = createIndex ++ viewPosition ++
//!   uuid ++ synchronizerId ++ mediator)` with Canton's `DeterministicEncoding` (ints big endian, strings and byte strings
//!   prefixed by their length as an int).
//! - The Unicum is the Canton hash of purpose 29 over: the contract salt (no prefix), the creation time as an instant
//!   (`i64` seconds + `i32` nanos, no prefix), the signatories, the non-signatory stakeholders, the key hash (absent: one
//!   zero byte) and the maintainers (absent: a byte string holding one zero byte), then the 32-byte contract hash.
//! - The contract hash is the LF `SValueHash.hashContractInstance`: SHA-256 over `03 05`, the package *name*, the qualified
//!   name of the template and the value in its typed normal form (record fields carry their labels, trailing `None` fields
//!   are dropped, a record ends with `ff`).
//!
//! [CANTON-NOTE: LIMITATION] No contract key, no numeric, text map, generic map, variant, enum or contract-id values (their
//! hash rules are read but not exercised against the node); the labels and the template's qualified name come from the
//! caller, not from the package.
use canton_algo::hash::PurposeHash;
use sha2::{Digest, Sha256};

/// `HashPurpose.Unicum`.
const PURPOSE_UNICUM: i32 = 29;
/// The version prefix of `AuthenticatedContractIdVersionV12`.
pub const VERSION_PREFIX_V12: [u8; 2] = [0xca, 0x12];

/// Streaming RFC 2104 HMAC-SHA256 for keys up to one block (64 bytes), avoiding intermediate message buffers.
struct HmacSha256 {
    block: [u8; 64],
    inner: Sha256,
}

impl HmacSha256 {
    fn new(key: &[u8]) -> Self {
        assert!(key.len() <= 64, "an HMAC secret is at most one block");
        let mut block = [0u8; 64];
        block[..key.len()].copy_from_slice(key);
        let mut inner = Sha256::new();
        inner.update(block.map(|b| b ^ 0x36));
        Self { block, inner }
    }

    #[inline]
    fn update(&mut self, bytes: &[u8]) {
        self.inner.update(bytes);
    }

    #[inline]
    fn int(&mut self, value: i32) {
        self.inner.update(value.to_be_bytes());
    }

    #[inline]
    fn long(&mut self, value: i64) {
        self.inner.update(value.to_be_bytes());
    }

    #[inline]
    fn string(&mut self, value: &str) {
        self.int(value.len() as i32);
        self.inner.update(value.as_bytes());
    }

    fn finish(self) -> [u8; 32] {
        let inner = self.inner.finalize();
        let mut outer = Sha256::new();
        outer.update(self.block.map(|b| b ^ 0x5c));
        outer.update(inner);
        outer.finalize().into()
    }
}

#[inline]
fn cmp_utf16(a: &str, b: &str) -> std::cmp::Ordering {
    if a.is_ascii() && b.is_ascii() {
        return a.cmp(b);
    }
    a.encode_utf16().cmp(b.encode_utf16())
}

/// HMAC-SHA256 (RFC 2104); `key` is at most one block (64 bytes), as the node insists.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new(key);
    mac.update(message);
    mac.finish()
}

/// A path element of a view position: the directions from the leaf to the root of the Merkle sequence (`true` = right).
pub type MerkleSeqIndex = Vec<bool>;

/// `ViewPosition.encodeDeterministically`: the elements as a sequence, each a sequence of one byte per direction.
pub fn encode_view_position(position: &[MerkleSeqIndex]) -> Vec<u8> {
    let cap = 4 + position.iter().map(|i| 4 + i.len()).sum::<usize>();
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(&(position.len() as i32).to_be_bytes());
    for index in position {
        out.extend_from_slice(&(index.len() as i32).to_be_bytes());
        out.extend(index.iter().map(|right| u8::from(*right)));
    }
    out
}

/// What makes a contract id unique (the arguments of `ContractSalt.createV1`).
pub struct SaltInputs<'a> {
    /// The salt of the view participant data of the view whose core creates the contract.
    pub view_participant_data_salt: &'a [u8],
    pub create_index: i32,
    pub view_position: &'a [MerkleSeqIndex],
    pub transaction_uuid: &'a str,
    pub synchronizer_id: &'a str,
    /// `MediatorGroupRecipient.toProtoPrimitive`, e.g. `MGR::0`.
    pub mediator: &'a str,
}

/// `ContractSalt.createV1`.
pub fn contract_salt(inputs: &SaltInputs) -> [u8; 32] {
    let mut mac = HmacSha256::new(inputs.view_participant_data_salt);
    mac.int(inputs.create_index);
    mac.int(inputs.view_position.len() as i32);
    for index in inputs.view_position {
        mac.int(index.len() as i32);
        for &right in index {
            mac.update(&[u8::from(right)]);
        }
    }
    mac.string(inputs.transaction_uuid);
    mac.string(inputs.synchronizer_id);
    mac.string(inputs.mediator);
    mac.finish()
}

/// LF `Hash.deriveTransactionSeed`: `HMAC(key = submission seed, participant id ++ preparation time)`.
///
/// [CANTON-NOTE: SEMANTICS] The LF `hMacBuilder` is HMAC-SHA256 keyed with the 32 bytes of the seed hash; its data is added
/// with the LF primitives (strings with an int length prefix, longs and ints big endian).
pub fn derive_transaction_seed(
    submission_seed: &[u8; 32],
    participant_id: &str,
    preparation_time_micros: i64,
) -> [u8; 32] {
    let mut mac = HmacSha256::new(submission_seed);
    mac.string(participant_id);
    mac.long(preparation_time_micros);
    mac.finish()
}

/// LF `Hash.deriveNodeSeed`: `HMAC(key = parent seed, child index)`. A root node's parent is the transaction seed.
pub fn derive_node_seed(parent_seed: &[u8; 32], child_index: i32) -> [u8; 32] {
    hmac_sha256(parent_seed, &child_index.to_be_bytes())
}

/// LF `Hash.deriveContractDiscriminator`: `HMAC(key = node seed, submission time ++ the set of parties)`; the parties are
/// the stakeholders of the contract (sorted as `addStringSet` does, by UTF-16 code units).
pub fn derive_contract_discriminator(
    node_seed: &[u8; 32],
    submission_time_micros: i64,
    parties: &[String],
) -> [u8; 32] {
    let mut mac = HmacSha256::new(node_seed);
    mac.long(submission_time_micros);
    match parties {
        [] => mac.int(0),
        [only] => {
            mac.int(1);
            mac.string(only);
        }
        [a, b] => match cmp_utf16(a, b) {
            std::cmp::Ordering::Equal => {
                mac.int(1);
                mac.string(a);
            }
            std::cmp::Ordering::Less => {
                mac.int(2);
                mac.string(a);
                mac.string(b);
            }
            std::cmp::Ordering::Greater => {
                mac.int(2);
                mac.string(b);
                mac.string(a);
            }
        },
        _ => {
            let mut sorted: Vec<&str> = parties.iter().map(String::as_str).collect();
            sorted.sort_by(|a, b| cmp_utf16(a, b));
            sorted.dedup();
            mac.int(sorted.len() as i32);
            for party in sorted {
                mac.string(party);
            }
        }
    }
    mac.finish()
}

/// A Daml-LF value in the form the typed normal form hashes (`SValue`).
#[derive(Debug, Clone, PartialEq)]
pub enum HashValue {
    Unit,
    Bool(bool),
    Int64(i64),
    Text(String),
    Party(String),
    /// A numeric by its unscaled integer value (the number times 10^scale), e.g. `100.5` of scale 10 is `1005000000000`.
    Numeric(i128),
    /// Days since the epoch.
    Date(i32),
    /// Microseconds since the epoch.
    Timestamp(i64),
    Optional(Option<Box<HashValue>>),
    List(Vec<HashValue>),
    /// A contract id by its bytes (`ContractId.toBytes`: the hex of a V1 id decoded).
    ContractId(Vec<u8>),
    /// A variant constructor with its **rank** (its index among the type's constructors).
    Variant {
        module: Vec<String>,
        name: Vec<String>,
        constructor: String,
        rank: i32,
        value: Box<HashValue>,
    },
    Enum {
        module: Vec<String>,
        name: Vec<String>,
        constructor: String,
        rank: i32,
    },
    /// Entries in the map's order (sorted by key).
    TextMap(Vec<(String, HashValue)>),
    GenMap(Vec<(HashValue, HashValue)>),
    /// The qualified name (module segments, name segments) and the labelled fields in declaration order.
    Record {
        module: Vec<String>,
        name: Vec<String>,
        fields: Vec<(String, HashValue)>,
    },
}

/// `BigInteger.toByteArray`: the minimal big-endian two's-complement bytes of `v`, returning the start offset into `all`.
#[inline]
fn big_integer_start(all: &[u8; 16]) -> usize {
    let mut start = 0;
    // drop leading bytes that only repeat the sign of the next byte
    while start < all.len() - 1 {
        let (b, next) = (all[start], all[start + 1]);
        if (b == 0x00 && next & 0x80 == 0) || (b == 0xff && next & 0x80 != 0) {
            start += 1;
        } else {
            break;
        }
    }
    start
}

#[cfg(test)]
fn big_integer_bytes(v: i128) -> Vec<u8> {
    let all = v.to_be_bytes();
    all[big_integer_start(&all)..].to_vec()
}

/// A hash builder with the LF `Builder` primitives (`addInt`/`addLong`/`addString` and the like; ints big endian).
struct LfBuilder(Sha256);

impl LfBuilder {
    fn byte(&mut self, b: u8) -> &mut Self {
        self.0.update([b]);
        self
    }
    fn int(&mut self, v: i32) -> &mut Self {
        self.0.update(v.to_be_bytes());
        self
    }
    fn long(&mut self, v: i64) -> &mut Self {
        self.0.update(v.to_be_bytes());
        self
    }
    fn string(&mut self, s: &str) -> &mut Self {
        self.int(s.len() as i32);
        self.0.update(s.as_bytes());
        self
    }
    fn segments(&mut self, segments: &[String]) -> &mut Self {
        self.int(segments.len() as i32);
        for s in segments {
            self.string(s);
        }
        self
    }
    fn qualified_name(&mut self, module: &[String], name: &[String]) -> &mut Self {
        self.segments(module).segments(name)
    }

    fn value(&mut self, value: &HashValue) -> &mut Self {
        match value {
            HashValue::Int64(v) => self.byte(0).long(*v),
            HashValue::Text(s) => self.byte(2).string(s),
            HashValue::Timestamp(v) => self.byte(3).long(*v),
            // `addNumeric`: the bytes of the unscaled `BigInteger` (minimal two's complement), with a length prefix
            HashValue::Numeric(v) => {
                self.byte(1);
                let all = v.to_be_bytes();
                let bytes = &all[big_integer_start(&all)..];
                self.int(bytes.len() as i32);
                self.0.update(bytes);
                self
            }
            HashValue::Party(s) => self.byte(4).string(s),
            HashValue::Bool(b) => self.byte(5).byte(u8::from(*b)),
            HashValue::Unit => self.byte(6),
            HashValue::Date(days) => self.byte(7).int(*days),
            HashValue::Record {
                module,
                name,
                fields,
            } => {
                self.byte(8).qualified_name(module, name);
                // [CANTON-NOTE: SEMANTICS] Trailing `None` fields are not part of the hash, so that a template that
                // gained an optional field at its end (an upgrade) keeps the hashes of its old contracts.
                let trailing_nones = fields
                    .iter()
                    .rev()
                    .take_while(|(_, v)| matches!(v, HashValue::Optional(None)))
                    .count();
                for (label, v) in &fields[..fields.len() - trailing_nones] {
                    self.string(label).value(v);
                }
                self.byte(0xff)
            }
            HashValue::List(items) => {
                self.byte(11).int(items.len() as i32);
                for item in items {
                    self.value(item);
                }
                self
            }
            // `addCid`: the tag 15 and the id's bytes, length-prefixed
            HashValue::ContractId(bytes) => {
                self.byte(15).int(bytes.len() as i32);
                self.0.update(bytes);
                self
            }
            HashValue::Variant {
                module,
                name,
                constructor,
                rank,
                value,
            } => self
                .byte(9)
                .qualified_name(module, name)
                .string(constructor)
                .int(*rank)
                .value(value),
            HashValue::Enum {
                module,
                name,
                constructor,
                rank,
            } => self
                .byte(10)
                .qualified_name(module, name)
                .string(constructor)
                .int(*rank),
            HashValue::TextMap(entries) => {
                self.byte(13).int(entries.len() as i32);
                for (k, v) in entries {
                    self.string(k).value(v);
                }
                self
            }
            HashValue::GenMap(entries) => {
                self.byte(14).int(entries.len() as i32);
                for (k, v) in entries {
                    self.value(k).value(v);
                }
                self
            }
            HashValue::Optional(None) => self.byte(12).byte(0),
            HashValue::Optional(Some(v)) => self.byte(12).byte(1).value(v),
        }
    }
}

/// `SValueHash.hashContractInstance`: the hash of a contract (its package name, the qualified name of its template and its
/// argument, which must be a record).
pub fn lf_contract_hash(
    package_name: &str,
    template_module: &[String],
    template_name: &[String],
    argument: &HashValue,
) -> [u8; 32] {
    let mut b = LfBuilder(Sha256::new());
    // version `TypedNormalForm` = 3, purpose `ThinContractInstance` = 5
    b.byte(3)
        .byte(5)
        .string(package_name)
        .qualified_name(template_module, template_name)
        .value(argument);
    b.0.finalize().into()
}

/// `SValueHash.hashContractKey`: the hash of a contract key (the package name, the qualified name of its template and the key value).
///
/// [CANTON-NOTE: SEMANTICS] The purpose is `NextGenContractKey` (9), the same builder version (`TypedNormalForm` = 3) as the contract hash,
/// then the byte 1 (the key hash version), the package name, the template's qualified name and the key as a typed value. The Unicum of a
/// keyed contract commits to this hash, and a view's resolved key states it (`GlobalKey.hash`).
pub fn lf_contract_key_hash(
    package_name: &str,
    template_module: &[String],
    template_name: &[String],
    key: &HashValue,
) -> [u8; 32] {
    let mut b = LfBuilder(Sha256::new());
    b.byte(3)
        .byte(9)
        .byte(1)
        .string(package_name)
        .qualified_name(template_module, template_name)
        .value(key);
    b.0.finalize().into()
}

/// The key of a contract the Unicum commits to: the hash of the key and its maintainers.
pub struct KeyInputs<'a> {
    pub hash: &'a [u8; 32],
    pub maintainers: &'a [String],
}

/// What the Unicum commits to besides the salt.
pub struct UnicumInputs<'a> {
    pub created_at_micros: i64,
    pub signatories: &'a [String],
    pub stakeholders: &'a [String],
    /// `None` for a contract of a template without a key.
    pub key: Option<KeyInputs<'a>>,
    pub contract_hash: &'a [u8; 32],
}

/// Streams `DeterministicEncoding.encodeSeqWith(sorted parties)(encodeParty)` as a length-prefixed
/// byte string directly into `PurposeHash` (optionally preceded by a 1-byte `Some` tag `0x01`).
fn hash_encoded_parties(h: &mut PurposeHash, parties: &[&str], some_prefix: bool) {
    let infallible = "an open hash builder takes data";
    let prefix_len = usize::from(some_prefix);
    match parties {
        [] => {
            h.add_int((prefix_len + 4) as i32).expect(infallible);
            if some_prefix {
                h.add_byte(1).expect(infallible);
            }
            h.add_int(0).expect(infallible);
        }
        [only] => {
            let total = prefix_len + 4 + 4 + only.len();
            h.add_int(total as i32).expect(infallible);
            if some_prefix {
                h.add_byte(1).expect(infallible);
            }
            h.add_int(1).expect(infallible);
            h.add_string(only).expect(infallible);
        }
        [a, b] => {
            let (first, second) = if cmp_utf16(a, b) != std::cmp::Ordering::Greater {
                (*a, *b)
            } else {
                (*b, *a)
            };
            let total = prefix_len + 4 + 4 + first.len() + 4 + second.len();
            h.add_int(total as i32).expect(infallible);
            if some_prefix {
                h.add_byte(1).expect(infallible);
            }
            h.add_int(2).expect(infallible);
            h.add_string(first).expect(infallible);
            h.add_string(second).expect(infallible);
        }
        _ => {
            let mut sorted: Vec<&str> = parties.to_vec();
            sorted.sort_by(|a, b| cmp_utf16(a, b));
            let total: usize = prefix_len + 4 + sorted.iter().map(|p| 4 + p.len()).sum::<usize>();
            h.add_int(total as i32).expect(infallible);
            if some_prefix {
                h.add_byte(1).expect(infallible);
            }
            h.add_int(sorted.len() as i32).expect(infallible);
            for party in sorted {
                h.add_string(party).expect(infallible);
            }
        }
    }
}

/// `UnicumGenerator.computeUnicumHash`.
///
/// [CANTON-NOTE: SEMANTICS] The key part is `encodeOptionWith(key hash)` added without a length prefix, then `encodeOptionWith(maintainers)`
/// added as a byte string; `Some` is the byte 1 followed by the payload, `None` the byte 0 alone.
pub fn unicum(salt: &[u8; 32], inputs: &UnicumInputs) -> [u8; 32] {
    let micros = inputs.created_at_micros;
    let mut h = PurposeHash::new(PURPOSE_UNICUM);
    let infallible = "an open hash builder takes data";
    h.add_without_length_prefix(salt).expect(infallible);
    // `Instant`: seconds as a long, nanoseconds as an int
    h.add_without_length_prefix(&micros.div_euclid(1_000_000).to_be_bytes())
        .expect(infallible);
    h.add_without_length_prefix(&(micros.rem_euclid(1_000_000) as i32 * 1000).to_be_bytes())
        .expect(infallible);
    match inputs.signatories {
        [] => hash_encoded_parties(&mut h, &[], false),
        [a] => hash_encoded_parties(&mut h, &[a.as_str()], false),
        [a, b] => hash_encoded_parties(&mut h, &[a.as_str(), b.as_str()], false),
        more => {
            let sigs: Vec<&str> = more.iter().map(String::as_str).collect();
            hash_encoded_parties(&mut h, &sigs, false);
        }
    }
    let mut non_sig_stack = [""; 4];
    let mut non_sig_count = 0usize;
    let mut non_sig_heap: Option<Vec<&str>> = None;
    for s in inputs.stakeholders {
        if !inputs.signatories.contains(s) {
            if let Some(ref mut v) = non_sig_heap {
                v.push(s.as_str());
            } else if non_sig_count < non_sig_stack.len() {
                non_sig_stack[non_sig_count] = s.as_str();
                non_sig_count += 1;
            } else {
                let mut v = Vec::with_capacity(inputs.stakeholders.len());
                v.extend_from_slice(&non_sig_stack);
                v.push(s.as_str());
                non_sig_heap = Some(v);
            }
        }
    }
    if let Some(v) = non_sig_heap {
        hash_encoded_parties(&mut h, &v, false);
    } else {
        hash_encoded_parties(&mut h, &non_sig_stack[..non_sig_count], false);
    }
    match &inputs.key {
        None => {
            h.add_without_length_prefix(&[0]).expect(infallible);
            h.add_byte_string(&[0]).expect(infallible);
        }
        Some(key) => {
            h.add_byte(1).expect(infallible);
            h.add_without_length_prefix(key.hash).expect(infallible);
            let maintainers: Vec<&str> = key.maintainers.iter().map(String::as_str).collect();
            hash_encoded_parties(&mut h, &maintainers, true);
        }
    }
    h.add_without_length_prefix(inputs.contract_hash)
        .expect(infallible);
    h.finish().expect(infallible)
}

/// The suffix of a V1 contract id: the version prefix and the multihash of the Unicum.
pub fn contract_id_suffix(unicum: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&VERSION_PREFIX_V12);
    out.extend_from_slice(&[0x12, 0x20]);
    out.extend_from_slice(unicum);
    out
}

/// A V1 contract id as the string of the ledger: `00`, the discriminator and the suffix, in hex.
pub fn contract_id(discriminator: &[u8; 32], unicum: &[u8; 32]) -> String {
    let mut raw = [0u8; 69];
    raw[0] = 0x00;
    raw[1..33].copy_from_slice(discriminator);
    raw[33..35].copy_from_slice(&VERSION_PREFIX_V12);
    raw[35..37].copy_from_slice(&[0x12, 0x20]);
    raw[37..69].copy_from_slice(unicum);
    hex::encode(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn big_integer_bytes_are_minimal_twos_complement() {
        assert_eq!(big_integer_bytes(0), vec![0x00]);
        assert_eq!(big_integer_bytes(127), vec![0x7f]);
        assert_eq!(big_integer_bytes(128), vec![0x00, 0x80]);
        assert_eq!(big_integer_bytes(-1), vec![0xff]);
        assert_eq!(big_integer_bytes(-128), vec![0x80]);
        assert_eq!(big_integer_bytes(-129), vec![0xff, 0x7f]);
        assert_eq!(
            big_integer_bytes(1_000_000_000_000),
            // the top bit of 0xe8 is set, so the sign needs a leading zero byte
            vec![0x00, 0xe8, 0xd4, 0xa5, 0x10, 0x00]
        );
    }

    #[test]
    fn hmac_matches_rfc4231_case_2() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn suffix_has_version_prefix_and_multihash() {
        let suffix = contract_id_suffix(&[7; 32]);
        assert_eq!(&suffix[..4], &[0xca, 0x12, 0x12, 0x20]);
        assert_eq!(suffix.len(), 36);
    }

    #[test]
    fn trailing_nones_do_not_change_the_hash() {
        let record = |fields: Vec<(String, HashValue)>| HashValue::Record {
            module: vec!["Main".into()],
            name: vec!["Holding".into()],
            fields,
        };
        let base = vec![("owner".to_string(), HashValue::Party("alice".into()))];
        let mut longer = base.clone();
        longer.push(("note".to_string(), HashValue::Optional(None)));
        let m = vec!["Main".to_string()];
        let n = vec!["Holding".to_string()];
        assert_eq!(
            lf_contract_hash("pkg", &m, &n, &record(base)),
            lf_contract_hash("pkg", &m, &n, &record(longer))
        );
    }
}

#[cfg(test)]
mod key_hash_tests {
    use super::*;

    /// The key `(erin, "entry")` of `Keyed:Registry` (package name `keyed-vault`), and the hash p1 stated for it in a view's `resolved_keys`
    /// (U-21, measured on Canton 3.7.2): the Rust hash has to be those 32 bytes.
    #[test]
    fn the_contract_key_hash_equals_the_one_a_participant_stated() {
        let key = HashValue::Record {
            module: vec!["DA".into(), "Types".into()],
            name: vec!["Tuple2".into()],
            fields: vec![
                (
                    "_1".into(),
                    HashValue::Party(
                        "erin::12200d26de5fc316a0dc543c8ce7392e9a18ce22b04cdb64844193df8cb8538a2e23".into(),
                    ),
                ),
                ("_2".into(), HashValue::Text("entry".into())),
            ],
        };
        let hash =
            lf_contract_key_hash("keyed-vault", &["Keyed".into()], &["Registry".into()], &key);
        let stated: [u8; 32] = [
            215, 23, 204, 137, 37, 125, 207, 117, 137, 103, 235, 214, 96, 42, 216, 239, 55, 95, 28,
            168, 140, 39, 245, 93, 255, 140, 134, 69, 145, 163, 174, 44,
        ];
        assert_eq!(hex::encode(hash), hex::encode(stated));
    }
}
