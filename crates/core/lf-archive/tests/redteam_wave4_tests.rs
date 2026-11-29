//! Wave 4 Red-Team negative-control tests for `lf-archive` (`RT-031`).
#![allow(clippy::unwrap_used, reason = "integration test")]

use lf_archive::error::DecodeError;
use lf_archive::{decode_dalf_envelope, load_dalf_payload};

/// Builds a protobuf payload containing `depth` nested `WireType::StartGroup` tags (field 1,
/// tag byte `0x0b` = `(1 << 3) | 3`, closing tag `0x0c` = `(1 << 3) | 4`: 2 bytes/level).
fn start_group_bomb(depth: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(depth * 2);
    out.resize(depth, 0x0b);
    out.resize(depth * 2, 0x0c);
    out
}

/// `NC-RT031-1`: 10,000-level `StartGroup` protobuf bombs MUST be rejected cleanly with
/// `DecodeError::NestingTooDeep` in both `decode_dalf_envelope` (`Archive`) and
/// `load_dalf_payload` (`ArchivePayload`) without overflowing the native stack.
#[test]
fn nc_rt031_1_start_group_bomb_rejected_in_archive_and_payload() {
    let bomb = start_group_bomb(10_000);

    let env_err = decode_dalf_envelope(&bomb).expect_err("Archive StartGroup bomb must fail");
    assert!(
        matches!(env_err, DecodeError::NestingTooDeep(_)),
        "expected NestingTooDeep for Archive envelope, got: {env_err:?}"
    );

    let payload_err = load_dalf_payload("0".repeat(64).as_str(), &bomb)
        .err()
        .expect("ArchivePayload bomb must fail");
    assert!(
        matches!(payload_err, DecodeError::NestingTooDeep(_)),
        "expected NestingTooDeep for ArchivePayload, got: {payload_err:?}"
    );
}
