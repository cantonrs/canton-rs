//! Deterministic DAR source parser, `#sha256=` integrity pin validator, `gh:` URL expander,
//! and OCI registry `oci://` reference parser (`S-DAR-001`, `S-DAR-002`).
//!
//! [CANTON-NOTE: INVARIANT] Implements Axiom `R1`:
//! - Parsing is pure and deterministic.
//! - `gh:<owner>/<repo>@<tag>/<asset>` and `oci://<registry>/<repo>:<tag>[@sha256:<hex>]` reject
//!   path traversal (`..`, `\`, control chars, empty segments, userinfo `@`) with `EXIT_PREFLIGHT (2)`
//!   before any network socket is created.
//! - Remote URLs allow `https://` only, except literal loopback `http://127.0.0.1` / `http://[::1]`
//!   when `CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP=1` is explicitly set for offline loopback tests.
//! - `oci://` registries always use HTTPS, except literal `127.0.0.1:<port>` / `[::1]:<port>` when
//!   `CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP=1` is set.
//! - `CANTON_RS_GH_BASE_URL` overrides the `gh:` origin ONLY when `CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP=1`
//!   is set AND the base URL is itself a literal loopback address.

use std::path::PathBuf;

use crate::commands::exit_code::{exit_with_message, EXIT_PREFLIGHT};

/// Opt-in environment flag allowing literal loopback HTTP (`127.0.0.1` / `[::1]`) for offline tests.
pub const ENV_ALLOW_LOOPBACK_HTTP: &str = "CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP";

/// Test-only base URL override for `gh:` expansion (honored ONLY with `ENV_ALLOW_LOOPBACK_HTTP=1`
/// and a literal loopback host).
pub const ENV_GH_BASE_URL: &str = "CANTON_RS_GH_BASE_URL";

/// Supported URL transport schemes for remote DAR fetching.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UrlScheme {
    Https,
    Http,
}

impl UrlScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Https => 443,
            Self::Http => 80,
        }
    }
}

/// Canonical `(scheme, lowercase_host, port)` origin tuple used for cross-origin auth isolation (`R6`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UrlOrigin {
    pub scheme: UrlScheme,
    pub host: String,
    pub port: u16,
}

/// Strictly validated HTTP(S) URL for bounded remote DAR downloads (`R1`, `R5`, `R6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: UrlScheme,
    /// Lowercase host (IPv6 stored without brackets, e.g. `::1`).
    pub host: String,
    pub port: u16,
    /// Request target starting with `/` (may include `?query`, never `#fragment`).
    pub path_and_query: String,
}

impl ParsedUrl {
    /// Parses and validates a remote URL under `R1` (rejecting non-HTTPS unless `allow_loopback`
    /// is enabled AND the host is literal `127.0.0.1` or `::1`).
    pub fn parse(raw: &str, allow_loopback: bool) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(exit_with_message(EXIT_PREFLIGHT, "remote DAR URL is empty"));
        }
        reject_forbidden_url_chars(trimmed, "remote DAR URL")?;
        if trimmed.contains('#') {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "unexpected '#' fragment inside remote DAR URL",
            ));
        }

        let (scheme, rest) = split_scheme(trimmed)?;
        let (authority, path_and_query) = split_authority_and_target(rest);
        if authority.is_empty() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("remote DAR URL '{trimmed}' is missing host"),
            ));
        }
        // [CANTON-NOTE: DEFENSIVE] Reject embedded userinfo (`user:pass@host`) to prevent
        // credential smuggling and ambiguous authority parsing.
        if authority.contains('@') {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "remote DAR URL must not contain userinfo ('@')",
            ));
        }

        let (host, port) = parse_authority(authority, scheme.default_port())?;
        if scheme == UrlScheme::Http && (!allow_loopback || !is_loopback_host(&host)) {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "non-HTTPS remote DAR URL is forbidden by R1 (host '{host}' requires https://)"
                ),
            ));
        }

        validate_url_path(&path_and_query)?;

        Ok(Self {
            scheme,
            host,
            port,
            path_and_query,
        })
    }

    /// Returns the exact `(scheme, host, port)` origin tuple for `R6` cross-origin checks.
    pub fn origin(&self) -> UrlOrigin {
        UrlOrigin {
            scheme: self.scheme,
            host: self.host.clone(),
            port: self.port,
        }
    }

    /// Formats the HTTP/1.1 `Host` header value.
    pub fn host_header(&self) -> String {
        let is_ipv6 = self.host.contains(':');
        let is_default = self.port == self.scheme.default_port();
        match (is_ipv6, is_default) {
            (true, true) => format!("[{}]", self.host),
            (true, false) => format!("[{}]:{}", self.host, self.port),
            (false, true) => self.host.clone(),
            (false, false) => format!("{}:{}", self.host, self.port),
        }
    }

    /// Formats the full canonical URL string (without fragment).
    pub fn to_url_string(&self) -> String {
        format!(
            "{}://{}{}",
            self.scheme.as_str(),
            self.host_header(),
            self.path_and_query
        )
    }

    /// Formats `scheme://host[:port]` without path or query for safe logging/error context.
    pub fn display_origin(&self) -> String {
        format!("{}://{}", self.scheme.as_str(), self.host_header())
    }

    /// Resolves an HTTP `3xx` `Location` header relative to `self`, enforcing `R5` (no HTTPS -> HTTP
    /// downgrade) and `R1` (no non-loopback HTTP, no traversal).
    pub fn resolve_redirect(
        &self,
        raw_location: &str,
        allow_loopback: bool,
    ) -> Result<Self, String> {
        let trimmed = raw_location.trim();
        if trimmed.is_empty() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "redirect response contained an empty Location header",
            ));
        }
        reject_forbidden_url_chars(trimmed, "redirect Location header")?;
        let without_frag = trimmed.split('#').next().unwrap_or(trimmed);

        let next = if has_scheme_prefix(without_frag) {
            Self::parse(without_frag, allow_loopback)?
        } else if let Some(after_slashes) = without_frag.strip_prefix("//") {
            let full = format!("{}://{after_slashes}", self.scheme.as_str());
            Self::parse(&full, allow_loopback)?
        } else if without_frag.starts_with('/') {
            validate_url_path(without_frag)?;
            Self {
                scheme: self.scheme,
                host: self.host.clone(),
                port: self.port,
                path_and_query: without_frag.to_string(),
            }
        } else {
            let current_path = self
                .path_and_query
                .split('?')
                .next()
                .unwrap_or(&self.path_and_query);
            let dir = match current_path.rfind('/') {
                Some(idx) => &current_path[..=idx],
                None => "/",
            };
            let joined = format!("{dir}{without_frag}");
            validate_url_path(&joined)?;
            Self {
                scheme: self.scheme,
                host: self.host.clone(),
                port: self.port,
                path_and_query: joined,
            }
        };

        // [CANTON-NOTE: INVARIANT] Axiom R5 forbids HTTPS -> HTTP downgrade on any redirect hop,
        // even when loopback HTTP testing is enabled.
        if self.scheme == UrlScheme::Https && next.scheme != UrlScheme::Https {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "redirect from {} to {} violates R5 (HTTPS to HTTP downgrade forbidden)",
                    self.display_origin(),
                    next.display_origin()
                ),
            ));
        }

        Ok(next)
    }
}

/// Reference selector for an OCI registry DAR artifact (`:<tag>` or `@sha256:<64-hex>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OciRef {
    Tag(String),
    Digest(String),
}

impl OciRef {
    /// Returns the OCI Distribution API manifest reference (`<tag>` or `sha256:<64-hex>`).
    pub fn manifest_ref(&self) -> String {
        match self {
            Self::Tag(tag) => tag.clone(),
            Self::Digest(hex) => format!("sha256:{hex}"),
        }
    }

    /// Returns the expected lowercase 64-hex manifest digest when referenced by `@sha256:<hex>`.
    pub fn expected_manifest_sha256(&self) -> Option<&str> {
        match self {
            Self::Tag(_) => None,
            Self::Digest(hex) => Some(hex.as_str()),
        }
    }
}

/// Parsed DAR source accepted uniformly across `dar`, `ui`, and `deploy` (`S-DAR-001`, `S-DAR-002`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DarSource {
    Local(PathBuf),
    Https {
        url: String,
        sha256: Option<String>,
    },
    GhRelease {
        owner: String,
        repo: String,
        tag: String,
        asset: String,
        sha256: Option<String>,
    },
    Oci {
        registry: String,
        repository: String,
        reference: OciRef,
        sha256: Option<String>,
    },
}

impl DarSource {
    /// Parses a raw DAR specifier using current process environment hooks (`CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        Self::parse_with_options(raw, allow_loopback_http())
    }

    /// Pure deterministic parser parameterized by `allow_loopback` for unit testing (`R1`).
    pub fn parse_with_options(raw: &str, allow_loopback: bool) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "DAR source cannot be empty",
            ));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                "DAR source must not contain control characters",
            ));
        }

        if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "gh:") {
            return parse_gh_release(rest);
        }

        if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "oci://") {
            return parse_oci_source(rest);
        }

        if has_scheme_prefix(trimmed) {
            let (base_url, sha256) = split_optional_sha256_fragment(trimmed)?;
            let parsed = ParsedUrl::parse(base_url, allow_loopback)?;
            return Ok(Self::Https {
                url: parsed.to_url_string(),
                sha256,
            });
        }

        Ok(Self::Local(PathBuf::from(trimmed)))
    }

    /// Returns the optional lowercase 64-hex `#sha256=` integrity pin (`R2`).
    pub fn pinned_sha256(&self) -> Option<&str> {
        match self {
            Self::Local(_) => None,
            Self::Https { sha256, .. }
            | Self::GhRelease { sha256, .. }
            | Self::Oci { sha256, .. } => sha256.as_deref(),
        }
    }

    /// Returns the deterministic canonical index key (excluding `#sha256=` pin and any secrets).
    pub fn canonical_key(&self) -> String {
        match self {
            Self::Local(path) => path.display().to_string(),
            Self::Https { url, .. } => url.clone(),
            Self::GhRelease {
                owner,
                repo,
                tag,
                asset,
                ..
            } => format!("gh:{owner}/{repo}@{tag}/{asset}"),
            Self::Oci {
                registry,
                repository,
                reference,
                ..
            } => match reference {
                OciRef::Tag(tag) => format!("oci://{registry}/{repository}:{tag}"),
                OciRef::Digest(hex) => format!("oci://{registry}/{repository}@sha256:{hex}"),
            },
        }
    }

    /// Expands a remote `DarSource` into its fetchable [`ParsedUrl`], applying `CANTON_RS_GH_BASE_URL`
    /// ONLY when `allow_loopback` is true and the override URL is a literal loopback address (`R1`).
    pub fn expand_fetch_url(&self) -> Result<Option<ParsedUrl>, String> {
        let allow_loopback = allow_loopback_http();
        let gh_base = std::env::var(ENV_GH_BASE_URL)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.expand_fetch_url_with_options(allow_loopback, gh_base.as_deref())
    }

    /// Pure deterministic URL expansion helper for L0 unit testing.
    pub fn expand_fetch_url_with_options(
        &self,
        allow_loopback: bool,
        gh_base_override: Option<&str>,
    ) -> Result<Option<ParsedUrl>, String> {
        match self {
            Self::Local(_) => Ok(None),
            Self::Https { url, .. } => Ok(Some(ParsedUrl::parse(url, allow_loopback)?)),
            Self::GhRelease {
                owner,
                repo,
                tag,
                asset,
                ..
            } => {
                if let Some(base_raw) = gh_base_override {
                    if !allow_loopback {
                        return Err(exit_with_message(
                            EXIT_PREFLIGHT,
                            format!(
                                "{ENV_GH_BASE_URL} requires {ENV_ALLOW_LOOPBACK_HTTP}=1 and a loopback host"
                            ),
                        ));
                    }
                    let parsed_base = ParsedUrl::parse(base_raw, true)?;
                    if !is_loopback_host(&parsed_base.host) {
                        return Err(exit_with_message(
                            EXIT_PREFLIGHT,
                            format!(
                                "{ENV_GH_BASE_URL} must point to a literal loopback host (127.0.0.1 or [::1]), got '{}'",
                                parsed_base.host
                            ),
                        ));
                    }
                    let base_str = parsed_base.to_url_string();
                    let trimmed_base = base_str.trim_end_matches('/');
                    let full =
                        format!("{trimmed_base}/{owner}/{repo}/releases/download/{tag}/{asset}");
                    return Ok(Some(ParsedUrl::parse(&full, true)?));
                }

                let full =
                    format!("https://github.com/{owner}/{repo}/releases/download/{tag}/{asset}");
                Ok(Some(ParsedUrl::parse(&full, allow_loopback)?))
            }
            Self::Oci {
                registry,
                repository,
                reference,
                ..
            } => {
                let path = format!("/v2/{repository}/manifests/{}", reference.manifest_ref());
                Ok(Some(oci_registry_url(registry, &path, allow_loopback)?))
            }
        }
    }
}

/// Builds a validated HTTP(S) [`ParsedUrl`] for an OCI Distribution API endpoint under `R1`.
///
/// [CANTON-NOTE: INVARIANT] `oci://` always uses HTTPS, except for literal `127.0.0.1:<port>` or
/// `[::1]:<port>` registries when `allow_loopback` (`CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP=1`) is true.
pub(crate) fn oci_registry_url(
    registry: &str,
    path: &str,
    allow_loopback: bool,
) -> Result<ParsedUrl, String> {
    if registry.is_empty() || registry.contains('@') {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("invalid OCI registry authority '{registry}'"),
        ));
    }
    let has_explicit_port = authority_has_explicit_port(registry);
    let (host, _) = parse_authority(registry, UrlScheme::Https.default_port())?;
    let scheme = if allow_loopback && is_loopback_host(&host) && has_explicit_port {
        UrlScheme::Http
    } else {
        UrlScheme::Https
    };
    let full = format!("{}://{registry}{path}", scheme.as_str());
    ParsedUrl::parse(&full, allow_loopback)
}

/// Returns `true` if `raw` starts with a remote DAR scheme (`https://`, `http://`, `gh:`, `oci://`,
/// or any `<scheme>://` prefix) so callers like `deploy/manifest.rs` avoid joining it with `base_dir`.
pub fn looks_like_remote_source(raw: &str) -> bool {
    let trimmed = raw.trim();
    strip_prefix_ignore_ascii_case(trimmed, "gh:").is_some() || has_scheme_prefix(trimmed)
}

/// Returns `true` when the offline loopback test hook `CANTON_RS_DAR_ALLOW_LOOPBACK_HTTP=1` is set.
pub fn allow_loopback_http() -> bool {
    std::env::var(ENV_ALLOW_LOOPBACK_HTTP)
        .ok()
        .is_some_and(|v| v.trim() == "1")
}

/// Returns `true` ONLY for literal IPv4/IPv6 loopback addresses (`127.0.0.1` or `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host == "::1"
}

/// Validates a 64-character hexadecimal SHA-256 digest and returns its canonical lowercase form.
pub fn validate_sha256_hex(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "invalid sha256 digest '{trimmed}': expected exactly 64 hexadecimal characters"
            ),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn parse_oci_source(rest: &str) -> Result<DarSource, String> {
    let (body, sha256) = split_optional_sha256_fragment(rest)?;
    if body.is_empty()
        || body.contains('\\')
        || body.contains('?')
        || body.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "invalid oci:// DAR specifier 'oci://{rest}': forbidden characters or empty body"
            ),
        ));
    }

    let Some((registry_raw, repo_and_ref)) = body.split_once('/') else {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "invalid oci:// DAR specifier 'oci://{rest}': expected 'oci://<registry>/<repo>:<tag>'"
            ),
        ));
    };
    if registry_raw.is_empty() || registry_raw.contains('@') {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "invalid oci:// registry '{registry_raw}': missing host or forbidden userinfo ('@')"
            ),
        ));
    }
    let registry = parse_oci_registry(registry_raw)?;

    let (repository, reference) = if let Some((left, digest_raw)) = repo_and_ref.split_once('@') {
        if digest_raw.contains('@') {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("invalid oci:// reference in 'oci://{rest}': multiple '@' delimiters"),
            ));
        }
        let Some(hex_raw) = digest_raw.strip_prefix("sha256:") else {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("unsupported oci:// digest '{digest_raw}': expected '@sha256:<64-hex>'"),
            ));
        };
        let hex = validate_sha256_hex(hex_raw)?;
        let repo = if let Some((repo_part, tag_part)) = left.split_once(':') {
            validate_oci_repository(repo_part)?;
            validate_oci_tag(tag_part)?;
            repo_part
        } else {
            validate_oci_repository(left)?;
            left
        };
        (repo.to_string(), OciRef::Digest(hex))
    } else {
        let Some((repo_part, tag_part)) = repo_and_ref.split_once(':') else {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "invalid oci:// DAR specifier 'oci://{rest}': must specify ':<tag>' or '@sha256:<64-hex>'"
                ),
            ));
        };
        validate_oci_repository(repo_part)?;
        validate_oci_tag(tag_part)?;
        (repo_part.to_string(), OciRef::Tag(tag_part.to_string()))
    };

    Ok(DarSource::Oci {
        registry,
        repository,
        reference,
        sha256,
    })
}

fn parse_oci_registry(raw: &str) -> Result<String, String> {
    let has_explicit_port = authority_has_explicit_port(raw);
    let (host, port) = parse_authority(raw, UrlScheme::Https.default_port())?;
    let is_ipv6 = host.contains(':');
    Ok(match (is_ipv6, has_explicit_port) {
        (true, true) => format!("[{host}]:{port}"),
        (true, false) => format!("[{host}]"),
        (false, true) => format!("{host}:{port}"),
        (false, false) => host,
    })
}

fn authority_has_explicit_port(authority: &str) -> bool {
    if let Some(rest) = authority.strip_prefix('[') {
        rest.find(']')
            .is_some_and(|end| rest[end + 1..].starts_with(':'))
    } else {
        authority.contains(':')
    }
}

fn validate_oci_repository(repo: &str) -> Result<(), String> {
    if repo.is_empty()
        || repo.contains(':')
        || repo.contains('@')
        || repo.contains('\\')
        || repo.contains('%')
        || repo.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("invalid oci:// repository '{repo}': empty or forbidden characters"),
        ));
    }
    for seg in repo.split('/') {
        let bytes = seg.as_bytes();
        let valid_edges = bytes
            .first()
            .is_some_and(|&b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && bytes
                .last()
                .is_some_and(|&b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let valid_chars = bytes.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.contains("..")
            || !valid_edges
            || !valid_chars
        {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!(
                    "invalid oci:// repository segment '{seg}' (empty, traversal, or non-OCI characters)"
                ),
            ));
        }
    }
    Ok(())
}

fn validate_oci_tag(tag: &str) -> Result<(), String> {
    let bytes = tag.as_bytes();
    let valid_first = bytes
        .first()
        .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_');
    let valid_chars = bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if tag.is_empty() || tag.len() > 128 || tag.contains("..") || !valid_first || !valid_chars {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("invalid oci:// tag '{tag}' (empty, traversal, or forbidden characters)"),
        ));
    }
    Ok(())
}

fn parse_gh_release(rest: &str) -> Result<DarSource, String> {
    let (body, sha256) = split_optional_sha256_fragment(rest)?;
    if body.is_empty()
        || body.contains('\\')
        || body.contains('?')
        || body.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("invalid gh: DAR specifier 'gh:{rest}': forbidden characters or empty body"),
        ));
    }

    let Some((owner_repo, tag_asset)) = body.split_once('@') else {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "invalid gh: DAR specifier 'gh:{rest}': expected 'gh:<owner>/<repo>@<tag>/<asset>'"
            ),
        ));
    };

    let owner_parts: Vec<&str> = owner_repo.split('/').collect();
    if owner_parts.len() != 2 {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("invalid gh: DAR specifier 'gh:{rest}': expected '<owner>/<repo>' before '@'"),
        ));
    }
    let owner = owner_parts[0];
    let repo = owner_parts[1];
    validate_gh_segment(owner, "owner")?;
    validate_gh_segment(repo, "repo")?;

    let Some((tag, asset)) = tag_asset.split_once('/') else {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("invalid gh: DAR specifier 'gh:{rest}': expected '<tag>/<asset>' after '@'"),
        ));
    };
    validate_gh_segment(tag, "tag")?;
    // [CANTON-NOTE: INVARIANT] GitHub Release asset names are flat filenames (never nested paths)
    // and must reject traversal tokens (`..`, `/`, `\`).
    if asset.contains('/') {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("invalid gh: asset '{asset}': must be a single filename without '/'"),
        ));
    }
    validate_gh_segment(asset, "asset")?;

    Ok(DarSource::GhRelease {
        owner: owner.to_string(),
        repo: repo.to_string(),
        tag: tag.to_string(),
        asset: asset.to_string(),
        sha256,
    })
}

fn validate_gh_segment(seg: &str, field: &str) -> Result<(), String> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains("..")
        || seg.contains('\\')
        || seg.contains('/')
        || seg.contains('@')
        || seg.contains('%')
        || seg.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!(
                "invalid gh: {field} segment '{seg}' (empty, traversal, or forbidden characters)"
            ),
        ));
    }
    Ok(())
}

fn split_optional_sha256_fragment(raw: &str) -> Result<(&str, Option<String>), String> {
    let Some((base, frag)) = raw.split_once('#') else {
        return Ok((raw, None));
    };
    let Some(hex_val) = frag.strip_prefix("sha256=") else {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("unsupported DAR fragment '#{frag}': only '#sha256=<64-hex>' is supported"),
        ));
    };
    let normalized = validate_sha256_hex(hex_val)?;
    Ok((base, Some(normalized)))
}

fn reject_forbidden_url_chars(raw: &str, context: &str) -> Result<(), String> {
    if raw.contains('\\') || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("{context} contains forbidden whitespace, backslash, or control characters"),
        ));
    }
    Ok(())
}

fn has_scheme_prefix(raw: &str) -> bool {
    let Some(idx) = raw.find("://") else {
        return false;
    };
    let scheme = &raw[..idx];
    !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

fn split_scheme(raw: &str) -> Result<(UrlScheme, &str), String> {
    if let Some(rest) = strip_prefix_ignore_ascii_case(raw, "https://") {
        return Ok((UrlScheme::Https, rest));
    }
    if let Some(rest) = strip_prefix_ignore_ascii_case(raw, "http://") {
        return Ok((UrlScheme::Http, rest));
    }
    let scheme = raw.split("://").next().unwrap_or(raw);
    Err(exit_with_message(
        EXIT_PREFLIGHT,
        format!("unsupported URL scheme '{scheme}://': only 'https://' is permitted"),
    ))
}

fn split_authority_and_target(rest: &str) -> (&str, String) {
    let split_idx = rest.find(['/', '?']);
    match split_idx {
        Some(idx) => {
            let auth = &rest[..idx];
            let tail = &rest[idx..];
            let target = if tail.starts_with('/') {
                tail.to_string()
            } else {
                format!("/{tail}")
            };
            (auth, target)
        }
        None => (rest, "/".to_string()),
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("malformed IPv6 host in '{authority}'"),
            ));
        };
        let host = rest[..end].to_ascii_lowercase();
        if host.is_empty() || !host.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("invalid IPv6 literal '{host}'"),
            ));
        }
        let tail = &rest[end + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p_str) = tail.strip_prefix(':') {
            parse_nonzero_port(p_str, authority)?
        } else {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("unexpected trailing characters in authority '{authority}'"),
            ));
        };
        return Ok((host, port));
    }

    let (host_raw, port) = match authority.rsplit_once(':') {
        Some((h, p_str)) => (h, parse_nonzero_port(p_str, authority)?),
        None => (authority, default_port),
    };
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("invalid host '{host_raw}' in remote DAR URL"),
        ));
    }
    Ok((host, port))
}

fn parse_nonzero_port(raw: &str, authority: &str) -> Result<u16, String> {
    let port = raw.parse::<u16>().map_err(|_| {
        exit_with_message(
            EXIT_PREFLIGHT,
            format!("invalid port '{raw}' in authority '{authority}'"),
        )
    })?;
    if port == 0 {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            format!("port 0 is not allowed in authority '{authority}'"),
        ));
    }
    Ok(port)
}

fn validate_url_path(path_and_query: &str) -> Result<(), String> {
    let path = path_and_query.split('?').next().unwrap_or(path_and_query);
    if path.contains('\\') {
        return Err(exit_with_message(
            EXIT_PREFLIGHT,
            "remote DAR URL path must not contain backslashes",
        ));
    }
    for seg in path.split('/') {
        let lower = seg.to_ascii_lowercase();
        if seg == ".." || lower == "%2e%2e" || lower == ".%2e" || lower == "%2e." {
            return Err(exit_with_message(
                EXIT_PREFLIGHT,
                format!("remote DAR URL path contains forbidden traversal segment '{seg}'"),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::exit_code::decode_exit;

    #[test]
    fn r1_parses_local_https_and_gh_sources_deterministically() {
        let local = DarSource::parse_with_options("./contracts/target/sample.dar", false)
            .expect("local source");
        assert_eq!(
            local,
            DarSource::Local(PathBuf::from("./contracts/target/sample.dar"))
        );
        assert!(!looks_like_remote_source("./contracts/target/sample.dar"));

        let hex_pin = "a".repeat(64);
        let gh_raw = format!("gh:org/repo@v1.0.0/sample-contract.dar#sha256={hex_pin}");
        let gh = DarSource::parse_with_options(&gh_raw, false).expect("gh source");
        assert_eq!(
            gh,
            DarSource::GhRelease {
                owner: "org".to_string(),
                repo: "repo".to_string(),
                tag: "v1.0.0".to_string(),
                asset: "sample-contract.dar".to_string(),
                sha256: Some(hex_pin),
            }
        );
        assert_eq!(gh.canonical_key(), "gh:org/repo@v1.0.0/sample-contract.dar");
        let expanded = gh
            .expand_fetch_url_with_options(false, None)
            .expect("expand")
            .expect("remote url");
        assert_eq!(
            expanded.to_url_string(),
            "https://github.com/org/repo/releases/download/v1.0.0/sample-contract.dar"
        );

        let upper_pin = "ABCDEF0123456789".repeat(4);
        let https_raw = format!("https://example.com/releases/app.dar#sha256={upper_pin}");
        let https = DarSource::parse_with_options(&https_raw, false).expect("https source");
        assert_eq!(
            https.pinned_sha256(),
            Some(upper_pin.to_ascii_lowercase().as_str())
        );
        assert_eq!(
            https.canonical_key(),
            "https://example.com/releases/app.dar"
        );
    }

    #[test]
    fn r1_rejects_non_https_traversal_and_malformed_specs_with_exit_preflight() {
        let bad_cases = [
            "http://example.com/a.dar",
            "ftp://example.com/a.dar",
            "gh:../evil@v1/a.dar",
            "gh:owner/../repo@v1/a.dar",
            "gh:owner/repo@v1/../../a.dar",
            "gh:owner/repo@../a.dar",
            "gh:owner/repo@v1/sub/a.dar",
            "gh:owner/repo@v1/a\\b.dar",
            "gh:owner/repo/a.dar",
            "gh:owner@v1/a.dar",
            "https://example.com/a.dar#sha256=not-hex",
            "https://example.com/a.dar#md5=1234",
            "https://example.com/../../etc/passwd",
            "https://user:pass@example.com/a.dar",
            "https://example.com/a.dar\r\nX-Injected: 1",
        ];

        for raw in bad_cases {
            // Even with allow_loopback = true, ALL of these MUST fail with EXIT_PREFLIGHT (2).
            let err = DarSource::parse_with_options(raw, true)
                .expect_err(&format!("expected rejection for '{raw}'"));
            assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT, "raw={raw}, err={err}");
        }
    }

    #[test]
    fn r1_loopback_http_and_gh_base_url_require_explicit_opt_in_and_loopback_host() {
        // Loopback HTTP rejected when opt-in is false
        let err = DarSource::parse_with_options("http://127.0.0.1:8080/a.dar", false)
            .expect_err("loopback http requires opt-in");
        assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);

        // Loopback HTTP allowed when opt-in is true
        let ok_v4 = DarSource::parse_with_options("http://127.0.0.1:8080/a.dar", true)
            .expect("loopback v4 allowed");
        assert_eq!(ok_v4.canonical_key(), "http://127.0.0.1:8080/a.dar");

        let ok_v6 = DarSource::parse_with_options("http://[::1]:8080/a.dar", true)
            .expect("loopback v6 allowed");
        assert_eq!(ok_v6.canonical_key(), "http://[::1]:8080/a.dar");

        // gh: override rejected if opt-in is false or host is non-loopback
        let gh = DarSource::parse_with_options("gh:org/repo@v1/a.dar", true).expect("gh");
        let err_no_opt = gh
            .expand_fetch_url_with_options(false, Some("http://127.0.0.1:9999"))
            .expect_err("must require allow_loopback");
        assert_eq!(decode_exit(&err_no_opt).0, EXIT_PREFLIGHT);

        let err_non_loop = gh
            .expand_fetch_url_with_options(true, Some("https://evil.example.com"))
            .expect_err("must require loopback host");
        assert_eq!(decode_exit(&err_non_loop).0, EXIT_PREFLIGHT);

        let expanded = gh
            .expand_fetch_url_with_options(true, Some("http://127.0.0.1:9999"))
            .expect("loopback gh base")
            .expect("url");
        assert_eq!(
            expanded.to_url_string(),
            "http://127.0.0.1:9999/org/repo/releases/download/v1/a.dar"
        );
    }

    #[test]
    fn r5_redirect_forbids_https_to_http_downgrade_even_with_loopback_opt_in() {
        let start = ParsedUrl::parse(
            "https://github.com/org/repo/releases/download/v1/a.dar",
            true,
        )
        .expect("https url");
        let err = start
            .resolve_redirect("http://127.0.0.1:8080/a.dar", true)
            .expect_err("HTTPS -> HTTP downgrade must fail");
        assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT);
    }

    #[test]
    fn r1_parses_oci_tag_digest_tag_digest_and_pin_deterministically() {
        let digest_hex = "b".repeat(64);
        let pin_hex = "c".repeat(64);

        let tag_src = DarSource::parse_with_options("oci://GHCR.IO/org/sample:v1.0.0", false)
            .expect("oci tag");
        assert!(looks_like_remote_source("oci://ghcr.io/org/sample:v1.0.0"));
        assert_eq!(
            tag_src,
            DarSource::Oci {
                registry: "ghcr.io".to_string(),
                repository: "org/sample".to_string(),
                reference: OciRef::Tag("v1.0.0".to_string()),
                sha256: None,
            }
        );
        assert_eq!(tag_src.canonical_key(), "oci://ghcr.io/org/sample:v1.0.0");
        assert_eq!(
            tag_src
                .expand_fetch_url_with_options(true, None)
                .expect("expand")
                .expect("url")
                .to_url_string(),
            "https://ghcr.io/v2/org/sample/manifests/v1.0.0"
        );

        let digest_raw =
            format!("oci://127.0.0.1:5000/org/sample@sha256:{digest_hex}#sha256={pin_hex}");
        let digest_src = DarSource::parse_with_options(&digest_raw, true).expect("oci digest");
        assert_eq!(
            digest_src,
            DarSource::Oci {
                registry: "127.0.0.1:5000".to_string(),
                repository: "org/sample".to_string(),
                reference: OciRef::Digest(digest_hex.clone()),
                sha256: Some(pin_hex.clone()),
            }
        );
        assert_eq!(digest_src.pinned_sha256(), Some(pin_hex.as_str()));
        assert_eq!(
            digest_src
                .expand_fetch_url_with_options(true, None)
                .expect("loopback http")
                .expect("url")
                .to_url_string(),
            format!("http://127.0.0.1:5000/v2/org/sample/manifests/sha256:{digest_hex}")
        );
        assert_eq!(
            digest_src
                .expand_fetch_url_with_options(false, None)
                .expect("without opt-in stays https")
                .expect("url")
                .to_url_string(),
            format!("https://127.0.0.1:5000/v2/org/sample/manifests/sha256:{digest_hex}")
        );

        let combo_raw = format!("oci://[::1]:5000/org/sample:v1.0.0@sha256:{digest_hex}");
        let combo_src = DarSource::parse_with_options(&combo_raw, true).expect("oci tag+digest");
        assert_eq!(
            combo_src,
            DarSource::Oci {
                registry: "[::1]:5000".to_string(),
                repository: "org/sample".to_string(),
                reference: OciRef::Digest(digest_hex.clone()),
                sha256: None,
            }
        );
        assert_eq!(
            combo_src
                .expand_fetch_url_with_options(true, None)
                .expect("ipv6 loopback http")
                .expect("url")
                .to_url_string(),
            format!("http://[::1]:5000/v2/org/sample/manifests/sha256:{digest_hex}")
        );

        // Non-loopback host with port MUST stay HTTPS even when allow_loopback=true.
        let non_loop =
            DarSource::parse_with_options("oci://localhost:5000/org/sample:v1.0.0", true)
                .expect("localhost");
        assert_eq!(
            non_loop
                .expand_fetch_url_with_options(true, None)
                .expect("localhost stays https")
                .expect("url")
                .scheme,
            UrlScheme::Https
        );
    }

    #[test]
    fn r1_rejects_malformed_and_traversal_oci_specs() {
        let bad_oci = [
            "oci://",
            "oci://ghcr.io",
            "oci://ghcr.io/org/sample",
            "oci://ghcr.io/org/sample:",
            "oci://ghcr.io/org/sample:@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "oci://user:pass@ghcr.io/org/sample:v1.0.0",
            "oci://ghcr.io/../evil:v1.0.0",
            "oci://ghcr.io/org/../evil:v1.0.0",
            "oci://ghcr.io/org//sample:v1.0.0",
            "oci://ghcr.io/org/sample:../v1",
            "oci://ghcr.io/org\\evil/sample:v1.0.0",
            "oci://ghcr.io/org/sample@sha256:not-64-hex",
            "oci://ghcr.io/org/sample@md5:1234",
            "oci://ghcr.io/org/sample:v1.0.0#sha256=bad",
            "oci://ghcr.io/org/sample:v1.0.0\r\nX-Injected: 1",
        ];

        for raw in bad_oci {
            let err = DarSource::parse_with_options(raw, true)
                .expect_err(&format!("expected OCI rejection for '{raw}'"));
            assert_eq!(decode_exit(&err).0, EXIT_PREFLIGHT, "raw={raw}, err={err}");
        }
    }
}
