//! Read-only remote participant inspection and remote upgrade validation for `canton-rs deploy` (`S-ECO-002`).
//!
//! [CANTON-NOTE: INVARIANT] Every HTTP request emitted by this module is strictly read-only
//! (`GET /v2/packages`, `GET /v2/packages/{id}`, `POST /v2/package-vetting/list`, `GET /v2/parties`,
//! `GET /v2/users/{id}`, `GET /v2/users/{id}/rights`). Neither `--dry-run` nor `deploy status` can
//! ever invoke any Ledger API write/command path (`NC-E2-5`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use lf_archive::{PackageMeta, PackageSignature, PackageVersion};
use serde_json::{json, Value as Json};

use crate::commands::exit_code::{exit_with_message, EXIT_PREFLIGHT};
use crate::commands::json_http;

use super::builder::ValidatedDar;
use super::manifest::{resolve_entity_participant, DeployProfile, ResolvedParticipant};
use super::planner::CanonicalRight;

const MAX_BINARY_HTTP_BYTES: u64 = 64 * 1024 * 1024;

/// Metadata for a package currently vetted on a remote participant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VettedPackageInfo {
    pub package_id: String,
    pub package_name: String,
    pub package_version: String,
}

/// Read-only snapshot of a participant's current packages, parties, and inspected users.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParticipantRemoteState {
    pub uploaded_packages: BTreeSet<String>,
    pub vetted_packages: BTreeMap<String, VettedPackageInfo>,
    pub parties: BTreeSet<String>,
    /// `user_id -> Some(existing_rights)` when the user exists, `None` when 404.
    pub users: BTreeMap<String, Option<BTreeSet<CanonicalRight>>>,
}

impl ParticipantRemoteState {
    /// Returns `true` iff `package_id` is both uploaded and vetted on the participant.
    pub fn has_vetted_package(&self, package_id: &str) -> bool {
        self.uploaded_packages.contains(package_id) && self.vetted_packages.contains_key(package_id)
    }
}

/// Percent-encodes one URI path segment (`userId`, `packageId`, etc.).
pub(crate) fn percent_encode_segment(raw: &str) -> String {
    raw.bytes()
        .flat_map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                vec![b as char]
            } else {
                format!("%{b:02X}").chars().collect()
            }
        })
        .collect()
}

/// Checks via read-only calls whether `pkg_id` is uploaded and vetted on `participant`.
pub(crate) fn participant_has_vetted_package_with_token(
    participant: &ResolvedParticipant,
    pkg_id: &str,
) -> Result<bool, String> {
    let ep = &participant.endpoint;
    let tok = participant.token.as_deref();
    let (status, resp) =
        json_http::call_with_token(&ep.host, ep.port, "GET", "/v2/packages", None, tok)?;
    if status != 200 {
        return Err(format!(
            "GET {}/v2/packages returned HTTP {status}: {}",
            ep.base_url,
            json_http::error_cause(&resp)
        ));
    }
    let has_pkg = resp
        .get("packageIds")
        .and_then(Json::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(pkg_id)));
    if !has_pkg {
        return Ok(false);
    }

    let req = json!({ "packageMetadataFilter": { "packageIds": [pkg_id] } });
    let (v_status, v_resp) = json_http::call_json_with_token(
        &ep.host,
        ep.port,
        "POST",
        "/v2/package-vetting/list",
        Some(&req),
        tok,
    )?;
    if v_status != 200 {
        return Err(format!(
            "POST {}/v2/package-vetting/list returned HTTP {v_status}: {}",
            ep.base_url,
            json_http::error_cause(&v_resp)
        ));
    }
    Ok(parse_vetted_packages(&v_resp).contains_key(pkg_id))
}

/// Inspects live remote state for all participants (read-only) and runs remote upgrade checks when enabled.
pub fn fetch_all_participant_states(
    profile: &DeployProfile,
    participants: &BTreeMap<String, ResolvedParticipant>,
    dars: &[ValidatedDar],
    upgrade_check: bool,
) -> Result<BTreeMap<String, ParticipantRemoteState>, String> {
    let mut users_by_participant: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for user in &profile.users {
        let p_name = resolve_entity_participant(
            user.participant.as_deref(),
            participants,
            &format!("user '{}'", user.id),
        )?;
        users_by_participant
            .entry(p_name)
            .or_default()
            .insert(user.id.clone());
    }

    let mut states = BTreeMap::new();
    for (p_name, participant) in participants {
        let empty = BTreeSet::new();
        let wanted_users = users_by_participant.get(p_name).unwrap_or(&empty);
        let state = fetch_single_participant_state(participant, wanted_users)?;
        if upgrade_check {
            check_remote_upgrade_compatibility(participant, &state, dars)?;
        }
        states.insert(p_name.clone(), state);
    }
    Ok(states)
}

fn fetch_single_participant_state(
    participant: &ResolvedParticipant,
    wanted_users: &BTreeSet<String>,
) -> Result<ParticipantRemoteState, String> {
    let ep = &participant.endpoint;
    let tok = participant.token.as_deref();

    let (pkg_status, pkg_body) =
        json_http::call_with_token(&ep.host, ep.port, "GET", "/v2/packages", None, tok)?;
    if pkg_status != 200 {
        return Err(format!(
            "participant '{}' GET /v2/packages returned HTTP {pkg_status}: {}",
            participant.name,
            json_http::error_cause(&pkg_body)
        ));
    }
    let uploaded_packages: BTreeSet<String> = pkg_body
        .get("packageIds")
        .and_then(Json::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let vet_req = json!({});
    let (vet_status, vet_body) = json_http::call_json_with_token(
        &ep.host,
        ep.port,
        "POST",
        "/v2/package-vetting/list",
        Some(&vet_req),
        tok,
    )?;
    if vet_status != 200 {
        return Err(format!(
            "participant '{}' POST /v2/package-vetting/list returned HTTP {vet_status}: {}",
            participant.name,
            json_http::error_cause(&vet_body)
        ));
    }
    let vetted_packages = parse_vetted_packages(&vet_body);
    let parties = fetch_all_parties(participant)?;

    let mut users = BTreeMap::new();
    for user_id in wanted_users {
        let encoded = percent_encode_segment(user_id);
        let user_path = format!("/v2/users/{encoded}");
        let (u_status, u_body) =
            json_http::call_with_token(&ep.host, ep.port, "GET", &user_path, None, tok)?;
        if u_status == 404 {
            users.insert(user_id.clone(), None);
            continue;
        }
        if u_status != 200 {
            return Err(format!(
                "participant '{}' GET {user_path} returned HTTP {u_status}: {}",
                participant.name,
                json_http::error_cause(&u_body)
            ));
        }
        let rights_path = format!("/v2/users/{encoded}/rights");
        let (r_status, r_body) =
            json_http::call_with_token(&ep.host, ep.port, "GET", &rights_path, None, tok)?;
        if r_status != 200 {
            return Err(format!(
                "participant '{}' GET {rights_path} returned HTTP {r_status}: {}",
                participant.name,
                json_http::error_cause(&r_body)
            ));
        }
        let existing_rights: BTreeSet<CanonicalRight> = r_body
            .get("rights")
            .and_then(Json::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(CanonicalRight::from_wire_json)
                    .collect()
            })
            .unwrap_or_default();
        users.insert(user_id.clone(), Some(existing_rights));
    }

    Ok(ParticipantRemoteState {
        uploaded_packages,
        vetted_packages,
        parties,
        users,
    })
}

fn fetch_all_parties(participant: &ResolvedParticipant) -> Result<BTreeSet<String>, String> {
    let ep = &participant.endpoint;
    let tok = participant.token.as_deref();
    let mut all = BTreeSet::new();
    let mut page_token: Option<String> = None;
    for _ in 0..1000 {
        let path = match &page_token {
            Some(pt) => format!("/v2/parties?pageToken={}", percent_encode_segment(pt)),
            None => "/v2/parties".to_string(),
        };
        let (status, body) =
            json_http::call_with_token(&ep.host, ep.port, "GET", &path, None, tok)?;
        if status != 200 {
            return Err(format!(
                "participant '{}' GET {path} returned HTTP {status}: {}",
                participant.name,
                json_http::error_cause(&body)
            ));
        }
        if let Some(arr) = body.get("partyDetails").and_then(Json::as_array) {
            for item in arr {
                if let Some(p) = item.get("party").and_then(Json::as_str) {
                    if !p.is_empty() {
                        all.insert(p.to_string());
                    }
                }
            }
        }
        let next = body
            .get("nextPageToken")
            .and_then(Json::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if next.is_none() || next == page_token {
            break;
        }
        page_token = next;
    }
    Ok(all)
}

fn parse_vetted_packages(resp: &Json) -> BTreeMap<String, VettedPackageInfo> {
    let mut out = BTreeMap::new();
    let Some(groups) = resp.get("vettedPackages").and_then(Json::as_array) else {
        return out;
    };
    for group in groups {
        let Some(pkgs) = group.get("packages").and_then(Json::as_array) else {
            continue;
        };
        for pkg in pkgs {
            let Some(package_id) = pkg.get("packageId").and_then(Json::as_str) else {
                continue;
            };
            let package_name = pkg
                .get("packageName")
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_string();
            let package_version = pkg
                .get("packageVersion")
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_string();
            out.insert(
                package_id.to_string(),
                VettedPackageInfo {
                    package_id: package_id.to_string(),
                    package_name,
                    package_version,
                },
            );
        }
    }
    out
}

/// Validates every unvetted candidate DAR against already-vetted packages on `participant`
/// using read-only `GET /v2/packages/{id}` + `lf_archive::validate_upgrade` (`NC-E2-3`).
fn check_remote_upgrade_compatibility(
    participant: &ResolvedParticipant,
    remote: &ParticipantRemoteState,
    dars: &[ValidatedDar],
) -> Result<(), String> {
    if remote.vetted_packages.is_empty() {
        return Ok(());
    }

    let mut known: BTreeMap<String, PackageMeta> = BTreeMap::new();
    for info in remote.vetted_packages.values() {
        if let Some(version) = PackageVersion::parse(&info.package_version) {
            known.insert(
                info.package_id.clone(),
                PackageMeta {
                    name: info.package_name.clone(),
                    version,
                },
            );
        }
    }

    let mut downloaded_sigs: BTreeMap<String, PackageSignature> = BTreeMap::new();

    for dar in dars {
        if remote.has_vetted_package(dar.main_package_id()) {
            continue;
        }
        let mut vetted_sigs = PackageSignature::of_dar(&dar.loaded).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "failed to extract package signatures from '{}': {e}",
                    dar.path.display()
                ),
            )
        })?;
        let new_ids: BTreeSet<String> = vetted_sigs.keys().cloned().collect();
        let names: BTreeSet<String> = vetted_sigs.values().map(|s| s.name.clone()).collect();

        for info in remote.vetted_packages.values() {
            if info.package_name.is_empty()
                || !names.contains(&info.package_name)
                || new_ids.contains(&info.package_id)
            {
                continue;
            }
            if !downloaded_sigs.contains_key(&info.package_id) {
                let path = format!("/v2/packages/{}", percent_encode_segment(&info.package_id));
                let (status, payload) = http_get_bytes_with_token(
                    &participant.endpoint.host,
                    participant.endpoint.port,
                    &path,
                    participant.token.as_deref(),
                )?;
                if status != 200 {
                    return Err(exit_with_message(
                        EXIT_PREFLIGHT,
                        format!(
                            "participant '{}' GET {path} returned HTTP {status} during upgrade check",
                            participant.name
                        ),
                    ));
                }
                let loaded_dalf = lf_archive::load_dalf_payload(&info.package_id, &payload)
                    .map_err(|e| {
                        exit_with_message(
                            EXIT_PREFLIGHT,
                            format!(
                                "failed to decode vetted package '{}' from participant '{}': {e}",
                                info.package_id, participant.name
                            ),
                        )
                    })?;
                let sig = PackageSignature::from_package(
                    &info.package_id,
                    &loaded_dalf.package,
                    &loaded_dalf.lf_version,
                )
                .map_err(|e| {
                    exit_with_message(
                        EXIT_PREFLIGHT,
                        format!(
                            "failed to inspect vetted package '{}' signature: {e}",
                            info.package_id
                        ),
                    )
                })?;
                downloaded_sigs.insert(info.package_id.clone(), sig);
            }
            if let Some(sig) = downloaded_sigs.get(&info.package_id) {
                vetted_sigs.insert(info.package_id.clone(), sig.clone());
            }
        }

        lf_archive::validate_upgrade(&new_ids, &vetted_sigs, &known).map_err(|e| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "upgrade check failed on participant '{}' for '{}': {}: {e}",
                    participant.name,
                    dar.path.display(),
                    e.code()
                ),
            )
        })?;
    }

    Ok(())
}

/// Plain HTTP/1.1 GET returning raw response bytes (used for binary DALF download `GET /v2/packages/{id}`).
fn http_get_bytes_with_token(
    host: &str,
    port: u16,
    path: &str,
    token: Option<&str>,
) -> Result<(u16, Vec<u8>), String> {
    if let Some(t) = token {
        if t.as_bytes().iter().any(|&b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err("bearer token contains forbidden CR/LF/NUL control characters".to_string());
        }
    }
    let mut stream = TcpStream::connect((host, port))
        .map_err(|e| format!("cannot reach the JSON Ledger API at {host}:{port}: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .map_err(|e| e.to_string())?;
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: application/octet-stream\r\n{auth}Connection: close\r\n\r\n"
    );
    stream
        .write_all(head.as_bytes())
        .map_err(|e| format!("GET {path}: {e}"))?;
    let mut raw = Vec::new();
    stream
        .take(MAX_BINARY_HTTP_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("GET {path}: {e}"))?;
    if raw.len() as u64 > MAX_BINARY_HTTP_BYTES {
        return Err(format!(
            "GET {path}: HTTP response exceeded {MAX_BINARY_HTTP_BYTES} byte limit"
        ));
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| format!("GET {path}: no HTTP header in response"))?;
    let head_str = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut body = raw[split + 4..].to_vec();
    let status: u16 = head_str
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("GET {path}: bad HTTP status line"))?;
    if head_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        body = dechunk_bytes(&body);
    }
    Ok((status, body))
}

/// Decodes an HTTP/1.1 chunked body without unchecked arithmetic on untrusted hex chunk sizes (`S-QUAL-002`).
pub(super) fn dechunk_bytes(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < body.len() {
        let Some(eol) = body[at..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_text = String::from_utf8_lossy(&body[at..at + eol]).to_string();
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("0").trim(), 16)
            .unwrap_or(0);
        let Some(chunk_start) = at.checked_add(eol).and_then(|v| v.checked_add(2)) else {
            break;
        };
        if size == 0 {
            break;
        }
        let Some(chunk_end) = chunk_start.checked_add(size) else {
            break;
        };
        if chunk_end > body.len() {
            break;
        }
        out.extend_from_slice(&body[chunk_start..chunk_end]);
        at = chunk_end.saturating_add(2);
    }
    out
}
