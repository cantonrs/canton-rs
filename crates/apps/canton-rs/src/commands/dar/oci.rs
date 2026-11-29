//! OCI Distribution Spec v1.1 DAR resolver (`S-DAR-002`, Daml 3 `dpm` compatible).
//!
//! [CANTON-NOTE: INVARIANT] Implements the `oci://<registry>/<repo>:<tag>[@sha256:<hex>]` pull flow
//! over pure-Rust [`crate::commands::dar::http`] with zero new crates and strict `R1`/`R2`/`R5`/`R6`:
//! 1. `GET /v2/<repo>/manifests/<ref>` with OCI Image Manifest v1 / Docker Manifest v2 `Accept`.
//! 2. On `HTTP 401` with `WWW-Authenticate: Bearer realm="...",service="...",scope="..."`:
//!    exchanges a short-lived Bearer token once (enforcing `R5` no HTTPS -> HTTP downgrade and `R6`
//!    never leaking `GITHUB_TOKEN`/`GH_TOKEN`/`CANTON_RS_OCI_TOKEN` to unauthorized origins) and
//!    retries manifest retrieval once.
//! 3. Verifies manifest SHA-256 against `@sha256:<hex>` (and `Docker-Content-Digest` if present)
//!    with `EXIT_MISMATCH (3)` on tampering (`NC-DAR2-1`).
//! 4. Selects the unique supported DAR layer (rejecting unknown media types or ambiguous multi-layer
//!    manifests with `EXIT_PREFLIGHT (2)` per `NC-DAR2-2`).
//! 5. Streams `GET /v2/<repo>/blobs/<layer_digest>` to staging under the `64 MiB` cap (`R5`),
//!    stripping `Authorization` on any cross-origin CDN/S3 redirect (`R6`), and verifies
//!    `SHA256(blob) == layer_digest` (`EXIT_MISMATCH (3)` on mismatch, 0 cached files).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

use serde::Deserialize;

use crate::commands::dar::http::{
    download_to_staging_file, download_to_staging_file_with_challenge, fetch_bounded_bytes,
    read_env_token, read_github_token, redact_secrets, BlobDownloadOutcome, HttpRequestOptions,
    ACCEPT_DAR_BINARY, HTTP_TIMEOUT, MAX_DAR_BYTES, MAX_JSON_BYTES,
};
use crate::commands::dar::source::{
    is_loopback_host, oci_registry_url, validate_sha256_hex, OciRef, ParsedUrl, UrlOrigin,
    UrlScheme,
};
use crate::commands::exit_code::{exit_with_message, EXIT_MISMATCH, EXIT_PREFLIGHT};

/// Optional bearer token for private OCI registries (sent ONLY to origins explicitly allowed by
/// [`ENV_OCI_REGISTRY`], `RT-010`).
pub const ENV_OCI_TOKEN: &str = "CANTON_RS_OCI_TOKEN";

/// Comma-separated list of OCI registry authorities (`host` or `host:port`) authorized to receive
/// [`ENV_OCI_TOKEN`] (`RT-010`, fail-closed when unset).
pub const ENV_OCI_REGISTRY: &str = "CANTON_RS_OCI_REGISTRY";

/// Maximum OCI manifest layers accepted before rejecting as a manifest DoS (`RT-009`).
pub(crate) const MAX_OCI_LAYERS: usize = 64;

const ACCEPT_OCI_MANIFEST: &str =
    "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

const ACCEPT_JSON: &str = "application/json";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciManifest {
    #[serde(default)]
    manifests: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    layers: Vec<OciDescriptor>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciDescriptor {
    media_type: String,
    digest: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct OciTokenResponse {
    token: Option<String>,
    access_token: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BearerChallenge {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
}

struct OciPullTarget<'a> {
    registry: &'a str,
    repository: &'a str,
    reference: &'a OciRef,
    dest_path: &'a Path,
    allow_loopback: bool,
}

struct OciAuthTokens<'a> {
    oci_token: Option<&'a str>,
    authorized_oci_origins: &'a [UrlOrigin],
    github_token: Option<&'a str>,
}

/// Pulls an OCI DAR artifact into `dest_path`, returning the verified blob SHA-256 hex digest.
///
/// The caller (`cache.rs`) remains responsible for optional `#sha256=` pin checking, remote ZIP
/// bounds validation, full `lf_archive::parse_loaded_dar_allow_dev` verification, and atomic commit
/// to `blobs/sha256/`.
pub(crate) fn download_oci_dar_to_staging(
    registry: &str,
    repository: &str,
    reference: &OciRef,
    dest_path: &Path,
    allow_loopback: bool,
) -> Result<String, String> {
    let oci_token = read_env_token(ENV_OCI_TOKEN)?;
    let authorized_oci_origins = read_authorized_oci_origins(allow_loopback)?;
    let github_token = read_github_token()?;
    let mut secrets_to_redact: Vec<String> = Vec::new();
    if let Some(ref t) = oci_token {
        secrets_to_redact.push(t.clone());
    }
    if let Some(ref t) = github_token {
        secrets_to_redact.push(t.clone());
    }

    let target = OciPullTarget {
        registry,
        repository,
        reference,
        dest_path,
        allow_loopback,
    };
    let tokens = OciAuthTokens {
        oci_token: oci_token.as_deref(),
        authorized_oci_origins: &authorized_oci_origins,
        github_token: github_token.as_deref(),
    };
    let result = download_oci_dar_inner(&target, &tokens, &mut secrets_to_redact);

    result.map_err(|err| {
        let refs: Vec<&str> = secrets_to_redact.iter().map(String::as_str).collect();
        redact_secrets(&err, &refs)
    })
}

fn read_authorized_oci_origins(allow_loopback: bool) -> Result<Vec<UrlOrigin>, String> {
    let Ok(raw) = std::env::var(ENV_OCI_REGISTRY) else {
        return Ok(Vec::new());
    };
    parse_authorized_oci_origins(&raw, allow_loopback)
}

pub(crate) fn parse_authorized_oci_origins(
    raw: &str,
    allow_loopback: bool,
) -> Result<Vec<UrlOrigin>, String> {
    let mut origins = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let authority = trimmed
            .strip_prefix("oci://")
            .or_else(|| trimmed.strip_prefix("https://"))
            .unwrap_or(trimmed)
            .trim_end_matches('/');
        let parsed = oci_registry_url(authority, "/v2/", allow_loopback)?;
        origins.push(parsed.origin());
    }
    Ok(origins)
}

fn download_oci_dar_inner(
    target: &OciPullTarget<'_>,
    tokens: &OciAuthTokens<'_>,
    secrets_to_redact: &mut Vec<String>,
) -> Result<String, String> {
    let registry = target.registry;
    let repository = target.repository;
    let reference = target.reference;
    let dest_path = target.dest_path;
    let allow_loopback = target.allow_loopback;
    let oci_token = tokens.oci_token;
    let authorized_oci_origins = tokens.authorized_oci_origins;
    let github_token = tokens.github_token;
    let deadline = Instant::now() + HTTP_TIMEOUT;
    let manifest_path = format!("/v2/{repository}/manifests/{}", reference.manifest_ref());
    let manifest_url = oci_registry_url(registry, &manifest_path, allow_loopback)?;
    let registry_origin = manifest_url.origin();
    let authorized_origins = [registry_origin.clone()];

    // [CANTON-NOTE: INVARIANT] Axiom R6 + RT-010: attach `CANTON_RS_OCI_TOKEN` ONLY when
    // `registry_origin` explicitly matches `CANTON_RS_OCI_REGISTRY`, and `GITHUB_TOKEN`/`GH_TOKEN`
    // ONLY to official GitHub/GHCR origins. Unmatched origins receive anonymous requests.
    let initial_token = initial_registry_token(
        &registry_origin,
        oci_token,
        authorized_oci_origins,
        github_token,
    );
    let mut active_bearer: Option<String> = initial_token.map(str::to_string);

    let first_resp = fetch_bounded_bytes(
        &manifest_url,
        MAX_JSON_BYTES,
        &HttpRequestOptions {
            allow_loopback,
            accept: ACCEPT_OCI_MANIFEST,
            auth_token: active_bearer.as_deref(),
            authorized_origins: &authorized_origins,
            deadline,
        },
    )?;

    let manifest_resp = if first_resp.status == 401 {
        let exchanged = exchange_bearer_token(
            first_resp.www_authenticate.as_deref(),
            &manifest_url,
            allow_loopback,
            tokens,
            deadline,
        )?;
        secrets_to_redact.push(exchanged.clone());
        active_bearer = Some(exchanged);

        let retry_resp = fetch_bounded_bytes(
            &manifest_url,
            MAX_JSON_BYTES,
            &HttpRequestOptions {
                allow_loopback,
                accept: ACCEPT_OCI_MANIFEST,
                auth_token: active_bearer.as_deref(),
                authorized_origins: &authorized_origins,
                deadline,
            },
        )?;
        if retry_resp.status != 200 {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "OCI registry {} rejected manifest fetch with HTTP {} after Bearer token exchange",
                    manifest_url.display_origin(),
                    retry_resp.status
                ),
            ));
        }
        retry_resp
    } else {
        first_resp
    };

    // [CANTON-NOTE: INVARIANT] NC-DAR2-1: when pinned by `@sha256:<hex>`, verify the raw manifest
    // bytes hash identically before parsing or pulling any layer blob.
    if let Some(expected_hex) = reference.expected_manifest_sha256() {
        if manifest_resp.sha256 != expected_hex {
            return Err(exit_with_message(
                EXIT_MISMATCH,
                format!(
                    "OCI manifest digest mismatch for '{registry}/{repository}': expected sha256:{expected_hex}, got sha256:{}",
                    manifest_resp.sha256
                ),
            ));
        }
    }
    if let Some(ref hdr_digest) = manifest_resp.docker_content_digest {
        if let Some(hdr_hex_raw) = hdr_digest.trim().strip_prefix("sha256:") {
            let hdr_hex = validate_sha256_hex(hdr_hex_raw)?;
            if hdr_hex != manifest_resp.sha256 {
                return Err(exit_with_message(
                    EXIT_MISMATCH,
                    format!(
                        "OCI Docker-Content-Digest mismatch for '{registry}/{repository}': header sha256:{hdr_hex}, body sha256:{}",
                        manifest_resp.sha256
                    ),
                ));
            }
        }
    }

    let manifest: OciManifest = serde_json::from_slice(&manifest_resp.body).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("invalid OCI manifest JSON from '{registry}/{repository}': {e}"),
        )
    })?;

    let selected_layer = select_dar_layer(&manifest, registry, repository)?;
    let layer_hex = parse_sha256_digest(&selected_layer.digest, "OCI layer digest")?;
    if let Some(declared_size) = selected_layer.size {
        if declared_size > MAX_DAR_BYTES {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "OCI DAR layer declared size ({declared_size} bytes) exceeds maximum limit of {MAX_DAR_BYTES} bytes"
                ),
            ));
        }
    }

    let blob_path = format!("/v2/{repository}/blobs/sha256:{layer_hex}");
    let blob_url = oci_registry_url(registry, &blob_path, allow_loopback)?;

    let blob_outcome = download_to_staging_file_with_challenge(
        &blob_url,
        dest_path,
        &HttpRequestOptions {
            allow_loopback,
            accept: ACCEPT_DAR_BINARY,
            auth_token: active_bearer.as_deref(),
            authorized_origins: &authorized_origins,
            deadline,
        },
    )?;

    let downloaded_sha = match blob_outcome {
        BlobDownloadOutcome::Downloaded { sha256 } => sha256,
        BlobDownloadOutcome::Unauthorized { www_authenticate } => {
            let exchanged = exchange_bearer_token(
                www_authenticate.as_deref(),
                &blob_url,
                allow_loopback,
                tokens,
                deadline,
            )?;
            secrets_to_redact.push(exchanged.clone());
            active_bearer = Some(exchanged);

            download_to_staging_file(
                &blob_url,
                dest_path,
                &HttpRequestOptions {
                    allow_loopback,
                    accept: ACCEPT_DAR_BINARY,
                    auth_token: active_bearer.as_deref(),
                    authorized_origins: &authorized_origins,
                    deadline,
                },
            )?
        }
    };

    // [CANTON-NOTE: INVARIANT] NC-DAR2-1: verify downloaded blob digest equals manifest layer digest
    // BEFORE cache commit (`EXIT_MISMATCH = 3`, zero files left in `blobs/sha256/`).
    if downloaded_sha != layer_hex {
        return Err(exit_with_message(
            EXIT_MISMATCH,
            format!(
                "OCI blob digest mismatch for '{registry}/{repository}': expected sha256:{layer_hex}, got sha256:{downloaded_sha}"
            ),
        ));
    }

    Ok(downloaded_sha)
}

fn initial_registry_token<'a>(
    registry_origin: &UrlOrigin,
    oci_token: Option<&'a str>,
    authorized_oci_origins: &[UrlOrigin],
    github_token: Option<&'a str>,
) -> Option<&'a str> {
    if let Some(tok) = oci_token {
        if authorized_oci_origins.contains(registry_origin) {
            return Some(tok);
        }
    }
    if is_github_oci_origin(registry_origin) {
        return github_token;
    }
    None
}

/// Returns `true` ONLY for official GitHub / GHCR HTTPS origins authorized for `GITHUB_TOKEN` (`R6`).
fn is_github_oci_origin(origin: &UrlOrigin) -> bool {
    origin.scheme == UrlScheme::Https
        && origin.port == 443
        && matches!(
            origin.host.as_str(),
            "ghcr.io" | "github.com" | "api.github.com" | "pkg.github.com"
        )
}

fn exchange_bearer_token(
    www_authenticate: Option<&str>,
    registry_url: &ParsedUrl,
    allow_loopback: bool,
    tokens: &OciAuthTokens<'_>,
    deadline: Instant,
) -> Result<String, String> {
    let header = www_authenticate.ok_or_else(|| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "OCI registry {} returned HTTP 401 without a WWW-Authenticate header",
                registry_url.display_origin()
            ),
        )
    })?;
    let challenge = parse_bearer_challenge(header)?;
    // [CANTON-NOTE: INVARIANT] RT-007: a non-loopback OCI registry must never pivot a
    // `WWW-Authenticate` Bearer realm into a loopback target even if loopback testing is enabled.
    let allow_loopback_realm = allow_loopback && is_loopback_host(&registry_url.host);
    let realm_url = ParsedUrl::parse(&challenge.realm, allow_loopback_realm)?;

    // [CANTON-NOTE: INVARIANT] Axiom R5 forbids HTTPS -> HTTP downgrade when following an OCI
    // `WWW-Authenticate` Bearer realm, even if loopback HTTP testing is enabled.
    if registry_url.scheme == UrlScheme::Https && realm_url.scheme != UrlScheme::Https {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "OCI WWW-Authenticate realm '{}' violates R5 (HTTPS to HTTP downgrade forbidden)",
                realm_url.display_origin()
            ),
        ));
    }

    let token_url = build_token_exchange_url(&realm_url, &challenge, allow_loopback_realm)?;
    let token_origin = token_url.origin();
    let authorized_origins = [token_origin.clone()];

    // [CANTON-NOTE: INVARIANT] Axiom R6 + RT-010: never send `GITHUB_TOKEN`/`GH_TOKEN` outside
    // authorized GitHub/GHCR origins, and send `CANTON_RS_OCI_TOKEN` ONLY when `token_origin`
    // matches both the target registry AND `CANTON_RS_OCI_REGISTRY`.
    let realm_auth = if let Some(tok) = tokens.oci_token {
        (token_origin == registry_url.origin()
            && tokens.authorized_oci_origins.contains(&token_origin))
        .then_some(tok)
    } else if is_github_oci_origin(&token_origin) {
        tokens.github_token
    } else {
        None
    };

    let resp = fetch_bounded_bytes(
        &token_url,
        MAX_JSON_BYTES,
        &HttpRequestOptions {
            allow_loopback: allow_loopback_realm,
            accept: ACCEPT_JSON,
            auth_token: realm_auth,
            authorized_origins: &authorized_origins,
            deadline,
        },
    )?;

    if resp.status != 200 {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "OCI Bearer token exchange against {} failed with HTTP {}",
                token_url.display_origin(),
                resp.status
            ),
        ));
    }

    let parsed: OciTokenResponse = serde_json::from_slice(&resp.body).map_err(|e| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "invalid OCI Bearer token JSON from {}: {e}",
                token_url.display_origin()
            ),
        )
    })?;
    let token = parsed
        .token
        .filter(|t| !t.is_empty())
        .or_else(|| parsed.access_token.filter(|t| !t.is_empty()))
        .ok_or_else(|| {
            exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "OCI Bearer token response from {} contained neither 'token' nor 'access_token'",
                    token_url.display_origin()
                ),
            )
        })?;
    if token
        .as_bytes()
        .iter()
        .any(|&b| matches!(b, b'\r' | b'\n' | 0))
    {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "OCI Bearer token contains forbidden CR/LF/NUL control characters",
        ));
    }
    Ok(token)
}

fn build_token_exchange_url(
    realm_url: &ParsedUrl,
    challenge: &BearerChallenge,
    allow_loopback: bool,
) -> Result<ParsedUrl, String> {
    let mut url_str = realm_url.to_url_string();
    let mut sep = if realm_url.path_and_query.contains('?') {
        '&'
    } else {
        '?'
    };
    if let Some(ref service) = challenge.service {
        url_str.push(sep);
        url_str.push_str("service=");
        url_str.push_str(&percent_encode_query_value(service));
        sep = '&';
    }
    if let Some(ref scope) = challenge.scope {
        url_str.push(sep);
        url_str.push_str("scope=");
        url_str.push_str(&percent_encode_query_value(scope));
    }
    ParsedUrl::parse(&url_str, allow_loopback)
}

fn percent_encode_query_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn parse_bearer_challenge(raw: &str) -> Result<BearerChallenge, String> {
    let trimmed = raw.trim();
    let head = trimmed.get(..7).ok_or_else(|| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("unsupported WWW-Authenticate header '{trimmed}': expected Bearer challenge"),
        )
    })?;
    if !head.eq_ignore_ascii_case("bearer ") {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("unsupported WWW-Authenticate scheme in '{trimmed}': only Bearer is supported"),
        ));
    }

    let mut params = BTreeMap::new();
    let bytes = &trimmed.as_bytes()[7..];
    let mut idx = 0usize;

    while idx < bytes.len() {
        while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t' | b',') {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }
        let key_start = idx;
        while idx < bytes.len() && bytes[idx] != b'=' && bytes[idx] != b',' {
            idx += 1;
        }
        if idx >= bytes.len() || bytes[idx] != b'=' {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "malformed WWW-Authenticate Bearer parameter (missing '=')",
            ));
        }
        let key = std::str::from_utf8(&bytes[key_start..idx])
            .map_err(|_| {
                exit_with_message(EXIT_PREFLIGHT, "non-UTF-8 key in WWW-Authenticate header")
            })?
            .trim()
            .to_ascii_lowercase();
        idx += 1; // skip '='

        let value = if idx < bytes.len() && bytes[idx] == b'"' {
            idx += 1; // skip opening '"'
            let mut val = String::new();
            let mut closed = false;
            while idx < bytes.len() {
                if bytes[idx] == b'\\' && idx + 1 < bytes.len() {
                    idx += 1;
                    val.push(char::from(bytes[idx]));
                    idx += 1;
                } else if bytes[idx] == b'"' {
                    idx += 1;
                    closed = true;
                    break;
                } else {
                    val.push(char::from(bytes[idx]));
                    idx += 1;
                }
            }
            if !closed {
                return Err(exit_with_message(
                    EXIT_PREFLIGHT,
                    "unterminated quoted string in WWW-Authenticate Bearer header",
                ));
            }
            val
        } else {
            let val_start = idx;
            while idx < bytes.len() && bytes[idx] != b',' {
                idx += 1;
            }
            std::str::from_utf8(&bytes[val_start..idx])
                .map_err(|_| {
                    exit_with_message(EXIT_PREFLIGHT, "non-UTF-8 value in WWW-Authenticate header")
                })?
                .trim()
                .to_string()
        };

        if !key.is_empty() {
            params.insert(key, value);
        }
    }

    let realm = params
        .remove("realm")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            exit_with_message(
                EXIT_PREFLIGHT,
                "WWW-Authenticate Bearer header is missing required 'realm' parameter",
            )
        })?;
    let service = params.remove("service").filter(|s| !s.is_empty());
    let scope = params.remove("scope").filter(|s| !s.is_empty());

    Ok(BearerChallenge {
        realm,
        service,
        scope,
    })
}

fn select_dar_layer<'a>(
    manifest: &'a OciManifest,
    registry: &str,
    repository: &str,
) -> Result<&'a OciDescriptor, String> {
    if manifest
        .manifests
        .as_ref()
        .is_some_and(|list| !list.is_empty())
    {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "OCI image index / manifest list for '{registry}/{repository}' is not directly supported; specify a concrete DAR manifest digest"
            ),
        ));
    }

    if manifest.layers.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("OCI manifest for '{registry}/{repository}' contains zero layers"),
        ));
    }

    if manifest.layers.len() > MAX_OCI_LAYERS {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "OCI manifest for '{registry}/{repository}' declares {} layers, exceeding maximum limit of {MAX_OCI_LAYERS}",
                manifest.layers.len()
            ),
        ));
    }

    let mut dar_candidates: Vec<&OciDescriptor> = Vec::new();
    let mut non_dar_unknown: Vec<&str> = Vec::new();

    for layer in &manifest.layers {
        if is_supported_dar_layer(layer) {
            dar_candidates.push(layer);
        } else if !is_benign_empty_layer(layer) {
            non_dar_unknown.push(layer.media_type.as_str());
        }
    }

    if dar_candidates.is_empty() {
        let found: Vec<&str> = manifest
            .layers
            .iter()
            .map(|l| l.media_type.as_str())
            .collect();
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "OCI manifest for '{registry}/{repository}' has no supported DAR layer (found mediaType(s): {})",
                found.join(", ")
            ),
        ));
    }

    if dar_candidates.len() > 1 {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "ambiguous OCI manifest for '{registry}/{repository}': found {} candidate DAR layers (expected exactly 1)",
                dar_candidates.len()
            ),
        ));
    }

    if !non_dar_unknown.is_empty() {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "ambiguous multi-layer OCI manifest for '{registry}/{repository}': unexpected additional non-DAR layer(s): {}",
                non_dar_unknown.join(", ")
            ),
        ));
    }

    Ok(dar_candidates[0])
}

fn is_supported_dar_layer(layer: &OciDescriptor) -> bool {
    let mt = layer
        .media_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if matches!(
        mt.as_str(),
        "application/vnd.daml.dar"
            | "application/vnd.digitalasset.dar"
            | "application/vnd.dpm.dar"
            | "application/zip"
            | "application/octet-stream"
    ) || mt.starts_with("application/vnd.daml.dar+")
        || mt.starts_with("application/vnd.digitalasset.dar+")
        || mt.starts_with("application/vnd.dpm.dar+")
    {
        return true;
    }
    layer
        .annotations
        .get("org.opencontainers.image.title")
        .is_some_and(|title| title.trim().to_ascii_lowercase().ends_with(".dar"))
}

fn is_benign_empty_layer(layer: &OciDescriptor) -> bool {
    let mt = layer
        .media_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    mt == "application/vnd.oci.empty.v1+json"
}

fn parse_sha256_digest(raw: &str, context: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let Some(hex_raw) = trimmed.strip_prefix("sha256:") else {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("invalid {context} '{trimmed}': expected 'sha256:<64-hex>'"),
        ));
    };
    validate_sha256_hex(hex_raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::exit_code::decode_exit;

    #[test]
    fn parses_bearer_challenge_with_quoted_params() {
        let parsed = parse_bearer_challenge(
            r#"Bearer realm="https://ghcr.io/token", service="ghcr.io", scope="repository:org/sample:pull""#,
        )
        .expect("parse bearer");
        assert_eq!(parsed.realm, "https://ghcr.io/token");
        assert_eq!(parsed.service.as_deref(), Some("ghcr.io"));
        assert_eq!(parsed.scope.as_deref(), Some("repository:org/sample:pull"));
    }

    #[test]
    fn rejects_non_bearer_or_missing_realm_challenge() {
        for bad in [
            "Basic realm=\"example\"",
            "Bearer service=\"ghcr.io\"",
            "Bearer realm=\"unterminated",
            "",
        ] {
            let err = parse_bearer_challenge(bad).expect_err("must reject");
            assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT, "bad={bad}, err={err}");
        }
    }

    #[test]
    fn r5_rejects_https_registry_downgrading_to_http_bearer_realm() {
        let https_registry =
            ParsedUrl::parse("https://ghcr.io/v2/org/sample/manifests/v1.0.0", true)
                .expect("https registry");
        let empty_tokens = OciAuthTokens {
            oci_token: None,
            authorized_oci_origins: &[],
            github_token: None,
        };
        let err = exchange_bearer_token(
            Some(r#"Bearer realm="http://127.0.0.1:9999/token",service="ghcr.io""#),
            &https_registry,
            true,
            &empty_tokens,
            Instant::now() + HTTP_TIMEOUT,
        )
        .expect_err("HTTPS -> HTTP realm downgrade must fail");
        assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);
    }

    #[test]
    fn layer_selection_accepts_dar_and_rejects_unknown_or_ambiguous() {
        let good_hex = "a".repeat(64);
        let single_dar = OciManifest {
            manifests: None,
            layers: vec![OciDescriptor {
                media_type: "application/vnd.daml.dar".to_string(),
                digest: format!("sha256:{good_hex}"),
                size: Some(1024),
                annotations: BTreeMap::new(),
            }],
        };
        let picked = select_dar_layer(&single_dar, "ghcr.io", "org/sample").expect("single dar");
        assert_eq!(picked.media_type, "application/vnd.daml.dar");

        let unknown = OciManifest {
            manifests: None,
            layers: vec![OciDescriptor {
                media_type: "application/vnd.unknown.blob".to_string(),
                digest: format!("sha256:{good_hex}"),
                size: Some(1024),
                annotations: BTreeMap::new(),
            }],
        };
        let err_unknown = select_dar_layer(&unknown, "ghcr.io", "org/sample")
            .expect_err("unknown mediaType must fail");
        assert_eq!(decode_exit(&err_unknown).0, EXIT_PREFLIGHT);

        let ambiguous = OciManifest {
            manifests: None,
            layers: vec![
                OciDescriptor {
                    media_type: "application/vnd.daml.dar".to_string(),
                    digest: format!("sha256:{good_hex}"),
                    size: Some(1024),
                    annotations: BTreeMap::new(),
                },
                OciDescriptor {
                    media_type: "application/octet-stream".to_string(),
                    digest: format!("sha256:{}", "b".repeat(64)),
                    size: Some(1024),
                    annotations: BTreeMap::new(),
                },
            ],
        };
        let err_ambig = select_dar_layer(&ambiguous, "ghcr.io", "org/sample")
            .expect_err("multi-layer ambiguous manifest must fail");
        assert_eq!(decode_exit(&err_ambig).0, EXIT_PREFLIGHT);

        // RT-009: manifest exceeding MAX_OCI_LAYERS (e.g. 100 empty layers + 1 DAR) must fail.
        let mut flood_layers: Vec<OciDescriptor> = (0..100)
            .map(|_| OciDescriptor {
                media_type: "application/vnd.oci.empty.v1+json".to_string(),
                digest: format!("sha256:{}", "c".repeat(64)),
                size: Some(2),
                annotations: BTreeMap::new(),
            })
            .collect();
        flood_layers.push(OciDescriptor {
            media_type: "application/vnd.daml.dar".to_string(),
            digest: format!("sha256:{good_hex}"),
            size: Some(1024),
            annotations: BTreeMap::new(),
        });
        let flooded = OciManifest {
            manifests: None,
            layers: flood_layers,
        };
        let err_flood = select_dar_layer(&flooded, "ghcr.io", "org/sample")
            .expect_err("excessive OCI layers must fail");
        assert_eq!(decode_exit(&err_flood).0, EXIT_PREFLIGHT);
    }

    #[test]
    fn rt010_oci_token_sent_only_to_explicitly_authorized_registry_origin() {
        let allowed = parse_authorized_oci_origins("registry.corp.example:5443", false)
            .expect("parse allowed registry");
        let matching_origin = UrlOrigin {
            scheme: UrlScheme::Https,
            host: "registry.corp.example".to_string(),
            port: 5443,
        };
        let untrusted_origin = UrlOrigin {
            scheme: UrlScheme::Https,
            host: "untrusted.example".to_string(),
            port: 443,
        };
        let wrong_port = UrlOrigin {
            scheme: UrlScheme::Https,
            host: "registry.corp.example".to_string(),
            port: 443,
        };

        assert_eq!(
            initial_registry_token(&matching_origin, Some("secret-oci"), &allowed, None),
            Some("secret-oci")
        );
        assert_eq!(
            initial_registry_token(&untrusted_origin, Some("secret-oci"), &allowed, None),
            None
        );
        assert_eq!(
            initial_registry_token(&wrong_port, Some("secret-oci"), &allowed, None),
            None
        );
        // Fail closed when CANTON_RS_OCI_REGISTRY is unset (empty allowlist).
        assert_eq!(
            initial_registry_token(&matching_origin, Some("secret-oci"), &[], None),
            None
        );
    }

    #[test]
    fn r6_github_token_authorized_only_for_github_https_origins() {
        assert!(is_github_oci_origin(&UrlOrigin {
            scheme: UrlScheme::Https,
            host: "ghcr.io".to_string(),
            port: 443,
        }));
        assert!(!is_github_oci_origin(&UrlOrigin {
            scheme: UrlScheme::Http,
            host: "127.0.0.1".to_string(),
            port: 5000,
        }));
        assert!(!is_github_oci_origin(&UrlOrigin {
            scheme: UrlScheme::Https,
            host: "registry.evil.example".to_string(),
            port: 443,
        }));
    }
}
