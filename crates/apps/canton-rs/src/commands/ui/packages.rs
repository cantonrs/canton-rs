//! Read-Only package list and DAR / single-DALF package inspection handlers for `canton-rs ui` (`S-ECO-004`).
//!
//! [CANTON-NOTE: INVARIANT] Prefers pre-verified local `--dar` archives (`load_dar_verified`) when
//! matched by `package_id`, otherwise fetches raw bytes via whitelisted `GET /v2/packages/{id}` on
//! a blocking worker thread, decodes single-DALF payloads via `lf_archive`, and falls back safely
//! to vetted package metadata without crashing if an unsupported LF payload is encountered.

use std::collections::{BTreeMap, HashMap};

use lf_archive::{
    load_dalf_allow_dev, load_dalf_payload, resolve_metadata, resolve_modules, DalfInfo,
    DarArchive, LoadedDar,
};
use serde_json::{json, Value as Json};

use crate::commands::dar::inspect::{inspect_loaded_dar, PackageInspection};
use crate::commands::mcp::readonly_guard::{
    ReadOnlyLedgerClient, ReadOnlyRoute, DEFAULT_BLOCKING_TIMEOUT,
};

use super::api_proxy::{
    query_limit, redact_json_value, validate_path_param, wrap_envelope, ApiResponse,
};
use super::snippets::redact_snippets;
use super::{UiServer, MAX_UI_PAGE_LIMIT};

type VettedMetaMap = BTreeMap<String, (String, String, Option<String>, Option<String>)>;

async fn fetch_vetted_metadata(client: &ReadOnlyLedgerClient) -> VettedMetaMap {
    let vetting_resp = client
        .request_async(
            ReadOnlyRoute::ListPackageVetting,
            Some(json!({})),
            DEFAULT_BLOCKING_TIMEOUT,
        )
        .await
        .ok()
        .and_then(|(st, val)| (200..300).contains(&st).then_some(val));

    let mut vetted_meta: VettedMetaMap = BTreeMap::new();
    for pkg in vetting_resp
        .as_ref()
        .and_then(|v| v.get("vettedPackages"))
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .filter_map(|vp| vp.get("packages").and_then(Json::as_array))
        .flatten()
    {
        if let Some(pid) = pkg.get("packageId").and_then(Json::as_str) {
            let name = pkg
                .get("packageName")
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_string();
            let ver = pkg
                .get("packageVersion")
                .and_then(Json::as_str)
                .unwrap_or_default()
                .to_string();
            let vf = pkg
                .get("validFromInclusive")
                .and_then(Json::as_str)
                .map(String::from);
            let vu = pkg
                .get("validUntilExclusive")
                .and_then(Json::as_str)
                .map(String::from);
            vetted_meta.insert(pid.to_string(), (name, ver, vf, vu));
        }
    }
    vetted_meta
}

/// `GET /api/v1/packages`
pub(crate) async fn handle_packages(
    server: &UiServer,
    params: &BTreeMap<String, String>,
) -> ApiResponse {
    let secret = server.active_secret_token();
    let limit = match query_limit(params, MAX_UI_PAGE_LIMIT) {
        Ok(n) => n,
        Err(e) => return ApiResponse::bad_request(e),
    };

    let (client, _) = match server.resolve_ledger_target().await {
        Ok(resolved) => resolved,
        Err(e) => return ApiResponse::bad_gateway(e, secret.as_deref()),
    };

    let ids_resp = match client
        .request_ok_async(ReadOnlyRoute::ListPackages, None, DEFAULT_BLOCKING_TIMEOUT)
        .await
    {
        Ok(v) => v,
        Err(e) => return ApiResponse::bad_gateway(e, secret.as_deref()),
    };
    let vetted_meta = fetch_vetted_metadata(&client).await;

    let mut ids: Vec<String> = ids_resp
        .get("packageIds")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    ids.sort();
    ids.dedup();

    let total = ids.len();
    let mut rows: Vec<(String, String, String, Json)> = Vec::with_capacity(ids.len());
    for pid in ids {
        let local = server.local_package(&pid);
        let (mut name, mut ver, vf, vu, vetted) = match vetted_meta.get(&pid) {
            Some((n, v, vf, vu)) => (n.clone(), v.clone(), vf.clone(), vu.clone(), true),
            None => (String::new(), String::new(), None, None, false),
        };
        if let Some(loc) = local {
            if name.is_empty() {
                name = loc.inspection.name.clone();
            }
            if ver.is_empty() {
                ver = loc.inspection.version.clone();
            }
        }
        let mut entry = BTreeMap::new();
        entry.insert("hasLocalDar", json!(local.is_some()));
        if let Some(loc) = local {
            let tmpl_count: usize = loc
                .inspection
                .modules
                .iter()
                .map(|m| m.templates.len())
                .sum();
            entry.insert("lfVersion", json!(loc.inspection.lf_version));
            entry.insert("moduleCount", json!(loc.inspection.modules.len()));
            entry.insert("templateCount", json!(tmpl_count));
        }
        entry.insert("packageId", json!(pid));
        entry.insert("packageName", json!(name));
        entry.insert("packageVersion", json!(ver));
        entry.insert("validFromInclusive", json!(vf));
        entry.insert("validUntilExclusive", json!(vu));
        entry.insert("vetted", json!(vetted));
        let val = serde_json::to_value(entry).unwrap_or_else(|_| json!({}));
        rows.push((name, ver, pid, val));
    }

    rows.sort_by(|a, b| {
        let a_named = !a.0.is_empty();
        let b_named = !b.0.is_empty();
        b_named
            .cmp(&a_named)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let truncated = rows.len() > limit;
    let packages: Vec<Json> = rows.into_iter().take(limit).map(|(_, _, _, v)| v).collect();

    let mut data = BTreeMap::new();
    data.insert("count", json!(packages.len()));
    data.insert("limit", json!(limit));
    data.insert(
        "localDars",
        serde_json::to_value(server.local_dars()).unwrap_or_else(|_| json!([])),
    );
    data.insert("packages", Json::Array(packages));
    data.insert("totalPackages", json!(total));
    data.insert("truncated", json!(truncated));

    let snippets = redact_snippets(
        server.snippets_for(Some(&client)).for_packages(),
        secret.as_deref(),
    );
    let payload = wrap_envelope(
        "/api/v1/packages",
        serde_json::to_value(data).unwrap_or_else(|_| json!({})),
        snippets,
    );
    ApiResponse::ok(redact_json_value(payload, secret.as_deref()))
}

/// Decodes raw bytes from `GET /v2/packages/{id}` (either raw `ArchivePayload` or full `Archive`
/// `.dalf` envelope) into a deterministic [`PackageInspection`] using `lf_archive` + `dar::inspect`.
pub(crate) fn decode_single_dalf_inspection(
    package_id: &str,
    raw_bytes: &[u8],
) -> Result<PackageInspection, String> {
    let loaded = load_dalf_payload(package_id, raw_bytes)
        .or_else(|_| load_dalf_allow_dev(raw_bytes))
        .map_err(|e| format!("failed to decode single DALF package '{package_id}': {e}"))?;
    let (pkg_name, pkg_ver) = resolve_metadata(&loaded.package).unwrap_or((None, None));
    let modules = resolve_modules(&loaded.package).unwrap_or_default();
    let effective_id = loaded.package_id.clone();

    let dalf_info = DalfInfo {
        name: format!("{effective_id}.dalf"),
        package_id: effective_id.clone(),
        is_main: true,
        package_name: pkg_name.clone(),
        package_version: pkg_ver.clone(),
        modules: modules.clone(),
    };
    let mut packages = HashMap::new();
    packages.insert(effective_id.clone(), loaded.package);
    let mut package_versions = HashMap::new();
    package_versions.insert(effective_id.clone(), loaded.lf_version.clone());

    let synthetic_dar = LoadedDar {
        archive: DarArchive {
            main_dalf_name: dalf_info.name.clone(),
            main_package_id: effective_id.clone(),
            lf_version: loaded.lf_version,
            package_name: pkg_name,
            package_version: pkg_ver,
            manifest_name: None,
            manifest_version: None,
            dalfs: vec![dalf_info],
            modules,
            module_surfaces: Vec::new(),
        },
        packages,
        package_versions,
        manifest_dalfs: vec![format!("{effective_id}.dalf")],
    };

    let inspected = inspect_loaded_dar(&synthetic_dar)?;
    inspected
        .packages
        .into_iter()
        .next()
        .ok_or_else(|| format!("decoded package '{package_id}' produced empty inspection"))
}

/// `GET /api/v1/packages/{pkg_id}/inspect`
pub(crate) async fn handle_package_inspect(server: &UiServer, raw_pkg_id: &str) -> ApiResponse {
    let secret = server.active_secret_token();
    let pkg_id = match validate_path_param(raw_pkg_id, "pkg_id") {
        Ok(id) => id,
        Err(e) => return ApiResponse::bad_request(e),
    };

    let resolved_client = server.resolve_ledger_target().await.ok().map(|(c, _)| c);

    // 1. Prefer pre-verified local `--dar` inspection when the package matches.
    if let Some(local) = server.local_package(&pkg_id) {
        let mut data = BTreeMap::new();
        data.insert("darPath", json!(local.dar_path_display));
        data.insert(
            "dependencies",
            serde_json::to_value(&local.dependencies).unwrap_or_else(|_| json!([])),
        );
        data.insert(
            "package",
            serde_json::to_value(&local.inspection).unwrap_or_else(|_| json!({})),
        );
        data.insert("source", json!("local-dar"));

        let snippets = redact_snippets(
            server
                .snippets_for(resolved_client.as_ref())
                .for_package_inspect(&pkg_id, Some(&local.dar_path_display)),
            secret.as_deref(),
        );
        let payload = wrap_envelope(
            "/api/v1/packages/{pkg_id}/inspect",
            serde_json::to_value(data).unwrap_or_else(|_| json!({})),
            snippets,
        );
        return ApiResponse::ok(redact_json_value(payload, secret.as_deref()));
    }

    // 2. Fall back to fetching single-DALF bytes from Participant `GET /v2/packages/{id}`.
    let client = match resolved_client {
        Some(c) => c,
        None => {
            return match server.resolve_ledger_target().await {
                Ok((c, _)) => inspect_remote_package(server, c, &pkg_id, secret.as_deref()).await,
                Err(e) => ApiResponse::bad_gateway(e, secret.as_deref()),
            };
        }
    };
    inspect_remote_package(server, client, &pkg_id, secret.as_deref()).await
}

async fn inspect_remote_package(
    server: &UiServer,
    client: ReadOnlyLedgerClient,
    pkg_id: &str,
    secret: Option<&str>,
) -> ApiResponse {
    let fetch_client = client.clone();
    let route = ReadOnlyRoute::GetPackage {
        package_id: pkg_id.to_string(),
    };
    let raw_res = tokio::time::timeout(
        DEFAULT_BLOCKING_TIMEOUT,
        tokio::task::spawn_blocking(move || fetch_client.request_raw_bytes(&route)),
    )
    .await;

    let (status, raw_bytes) = match raw_res {
        Ok(Ok(Ok(pair))) => pair,
        Ok(Ok(Err(e))) => return ApiResponse::bad_gateway(e, secret),
        Ok(Err(join_err)) => {
            return ApiResponse::bad_gateway(
                format!("package fetch worker failed: {join_err}"),
                secret,
            );
        }
        Err(_) => {
            return ApiResponse::bad_gateway(
                format!(
                    "GET /v2/packages/{pkg_id} timed out after {}s",
                    DEFAULT_BLOCKING_TIMEOUT.as_secs()
                ),
                secret,
            );
        }
    };

    if status == 404 {
        return ApiResponse::not_found(format!("package '{pkg_id}' not found on participant"));
    }
    if !(200..300).contains(&status) {
        return ApiResponse::bad_gateway(
            format!("GET /v2/packages/{pkg_id} returned HTTP {status}"),
            secret,
        );
    }

    let pkg_id_owned = pkg_id.to_string();
    let decode_res = tokio::time::timeout(
        DEFAULT_BLOCKING_TIMEOUT,
        tokio::task::spawn_blocking(move || {
            decode_single_dalf_inspection(&pkg_id_owned, &raw_bytes)
        }),
    )
    .await;

    let mut data = BTreeMap::new();
    match decode_res {
        Ok(Ok(Ok(inspected))) => {
            data.insert(
                "package",
                serde_json::to_value(&inspected).unwrap_or_else(|_| json!({})),
            );
            data.insert("source", json!("participant-dalf"));
        }
        Ok(Ok(Err(decode_err))) => {
            let vetted_meta = fetch_vetted_metadata(&client).await;
            let status_json = client
                .request_async(
                    ReadOnlyRoute::GetPackageStatus {
                        package_id: pkg_id.to_string(),
                    },
                    None,
                    DEFAULT_BLOCKING_TIMEOUT,
                )
                .await
                .ok()
                .and_then(|(st, v)| (200..300).contains(&st).then_some(v));
            let (name, version) = vetted_meta
                .get(pkg_id)
                .map(|(n, v, _, _)| (n.clone(), v.clone()))
                .unwrap_or_default();
            let fallback = PackageInspection {
                package_id: pkg_id.to_string(),
                name,
                version,
                lf_version: "unknown".to_string(),
                is_main: false,
                dependencies: Vec::new(),
                modules: Vec::new(),
            };
            data.insert("decodeWarning", json!(decode_err));
            data.insert(
                "package",
                serde_json::to_value(&fallback).unwrap_or_else(|_| json!({})),
            );
            if let Some(st) = status_json {
                data.insert("packageStatus", st);
            }
            data.insert("source", json!("metadata-fallback"));
        }
        Ok(Err(join_err)) => {
            return ApiResponse::bad_gateway(
                format!("package decode worker failed: {join_err}"),
                secret,
            );
        }
        Err(_) => {
            return ApiResponse::bad_gateway(
                format!(
                    "DALF decoding for '{pkg_id}' timed out after {}s",
                    DEFAULT_BLOCKING_TIMEOUT.as_secs()
                ),
                secret,
            );
        }
    }

    let snippets = redact_snippets(
        server
            .snippets_for(Some(&client))
            .for_package_inspect(pkg_id, None),
        secret,
    );
    let payload = wrap_envelope(
        "/api/v1/packages/{pkg_id}/inspect",
        serde_json::to_value(data).unwrap_or_else(|_| json!({})),
        snippets,
    );
    ApiResponse::ok(redact_json_value(payload, secret))
}
