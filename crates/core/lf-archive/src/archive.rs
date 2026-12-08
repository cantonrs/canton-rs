//! ZIP archive extraction, security limit enforcement, and DAR package resolution.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read, Seek};
use std::path::Path;
use std::sync::Arc;
use zip::ZipArchive;

use crate::decode::{
    decode_dalf_with, extract_module_surfaces, load_dalf_shared_with,
    load_dalf_shared_with_payload, load_dalf_with, resolve_metadata, resolve_modules,
};
use crate::error::{DarError, ManifestError};
use crate::manifest::Manifest;
use crate::proto::daml_lf_2::Package;

/// Maximum allowable uncompressed bytes for any single entry (256 MiB).
pub const MAX_ENTRY_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum allowable cumulative uncompressed bytes for the entire archive (2 GiB).
pub const MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Maximum allowable number of ZIP entries in a DAR archive (RT-003).
pub const MAX_ZIP_ENTRIES: usize = 4096;

/// Tighter per-entry decompression ceiling for untrusted network DAR uploads (64 MiB, RT-003).
pub const UPLOAD_MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;

/// Tighter cumulative decompression ceiling for untrusted network DAR uploads (256 MiB, RT-003).
pub const UPLOAD_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

/// Configurable ZIP extraction security limits for DAR parsing (AT-A01, RT-003).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DarLimits {
    pub max_entry_bytes: u64,
    pub max_total_bytes: u64,
    pub max_entries: usize,
}

impl Default for DarLimits {
    fn default() -> Self {
        Self {
            max_entry_bytes: MAX_ENTRY_BYTES,
            max_total_bytes: MAX_TOTAL_BYTES,
            max_entries: MAX_ZIP_ENTRIES,
        }
    }
}

impl DarLimits {
    /// Tighter decompression budget for untrusted HTTP/Admin DAR upload & validation paths (RT-003).
    pub const fn upload() -> Self {
        Self {
            max_entry_bytes: UPLOAD_MAX_ENTRY_BYTES,
            max_total_bytes: UPLOAD_MAX_TOTAL_BYTES,
            max_entries: MAX_ZIP_ENTRIES,
        }
    }
}

/// Manifest relative path inside JAR/DAR archive.
pub const MANIFEST_PATH: &str = "META-INF/MANIFEST.MF";

/// Information about an individual DALF package inside the DAR archive.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DalfInfo {
    /// Relative path/name of the DALF entry in the archive.
    pub name: String,

    /// Lowercase 64-character SHA-256 Package ID.
    pub package_id: String,

    /// True if this is the primary entry-point contract package.
    pub is_main: bool,

    /// Package metadata name. Empty when the DALF has no metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,

    /// Package metadata version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_version: Option<String>,

    /// Module names defined by this DALF.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modules: Vec<String>,
}

/// Fully parsed DAR archive metadata and packages.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DarArchive {
    /// Relative path of the primary contract DALF.
    pub main_dalf_name: String,

    /// Lowercase 64-character SHA-256 Package ID of the main package.
    pub main_package_id: String,

    /// Daml-LF version (e.g. "2.1").
    pub lf_version: String,

    /// Resolved package name from interned metadata.
    pub package_name: Option<String>,

    /// Resolved package version from interned metadata.
    pub package_version: Option<String>,

    /// Package name declared in manifest header.
    pub manifest_name: Option<String>,

    /// Package version declared in manifest header.
    pub manifest_version: Option<String>,

    /// All DALF packages (main package and dependencies).
    pub dalfs: Vec<DalfInfo>,

    /// Module names defined in the main package.
    pub modules: Vec<String>,

    /// Decoded module surfaces for all templates in the main package.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub module_surfaces: Vec<crate::surface::ModuleSurface>,
}

/// Validates entry path against traversal attacks (AT-A02).
pub fn validate_entry_path(name: &str) -> Result<(), DarError> {
    if name.starts_with('/') || name.starts_with('\\') {
        return Err(DarError::PathTraversal(name.to_string()));
    }

    if name.len() >= 2 && name.as_bytes()[1] == b':' && name.as_bytes()[0].is_ascii_alphabetic() {
        return Err(DarError::PathTraversal(name.to_string()));
    }

    for part in name.split(['/', '\\']) {
        if part == ".." {
            return Err(DarError::PathTraversal(name.to_string()));
        }
    }

    Ok(())
}

/// Reads an entry's decompressed bytes with strict per-entry and cumulative budget limits (AT-A01).
pub fn read_entry_bounded<R: Read>(
    entry_name: &str,
    reader: R,
    total_decompressed: &mut u64,
) -> Result<Vec<u8>, DarError> {
    read_entry_bounded_with(entry_name, reader, total_decompressed, DarLimits::default())
}

/// Reads an entry's decompressed bytes enforcing explicit [`DarLimits`] (AT-A01, RT-003).
pub fn read_entry_bounded_with<R: Read>(
    entry_name: &str,
    mut reader: R,
    total_decompressed: &mut u64,
    limits: DarLimits,
) -> Result<Vec<u8>, DarError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 64 * 1024];

    loop {
        let remaining_entry = limits.max_entry_bytes.saturating_sub(buf.len() as u64);
        let bytes_to_read = chunk
            .len()
            .min(usize::try_from(remaining_entry.saturating_add(1)).unwrap_or(chunk.len()));
        if bytes_to_read == 0 {
            return Err(DarError::EntryTooLarge {
                entry: entry_name.to_string(),
                size: buf.len() as u64 + 1,
                limit: limits.max_entry_bytes,
            });
        }

        let n = reader.read(&mut chunk[..bytes_to_read])?;
        if n == 0 {
            break;
        }

        if (buf.len() as u64) + (n as u64) > limits.max_entry_bytes {
            return Err(DarError::EntryTooLarge {
                entry: entry_name.to_string(),
                size: (buf.len() as u64) + (n as u64),
                limit: limits.max_entry_bytes,
            });
        }

        if *total_decompressed + (n as u64) > limits.max_total_bytes {
            return Err(DarError::ArchiveTooLarge {
                total: *total_decompressed + (n as u64),
                limit: limits.max_total_bytes,
            });
        }

        buf.extend_from_slice(&chunk[..n]);
        *total_decompressed += n as u64;
    }

    Ok(buf)
}

fn identity_from_dalf(
    name: &str,
    bytes: &[u8],
    is_main: bool,
    allow_dev: bool,
) -> Result<(DalfInfo, Package, String), DarError> {
    let loaded = load_dalf_with(bytes, allow_dev)?;
    // AT-A08: the whole package must have valid interned references, as the JVM requires.
    crate::interned::validate_interned_references(&loaded.package)?;
    let (package_name, package_version) = resolve_metadata(&loaded.package)?;
    let modules = resolve_modules(&loaded.package)?;
    let info = DalfInfo {
        name: name.to_string(),
        package_id: loaded.package_id,
        is_main,
        package_name,
        package_version,
        modules,
    };
    Ok((info, loaded.package, loaded.lf_version))
}

/// Parsed archive plus the LF package of every DALF, keyed by package id.
pub struct LoadedDar {
    pub archive: DarArchive,
    pub packages: HashMap<String, Package>,
    /// Daml-LF language version string (e.g. `"2.1"`, `"2.3"`, `"2.dev"`) per package id.
    pub package_versions: HashMap<String, String>,
    /// The manifest `Dalfs` list as written, kept so the upload check can see an empty header.
    pub manifest_dalfs: Vec<String>,
}

/// Parsed archive whose decoded Daml-LF2 packages are shared via [`Arc<Package>`] backed by the
/// SHA-256-verified package cache (`M-008`, `RT-003`).
///
/// [CANTON-NOTE: INVARIANT] Every entry in `packages` is keyed by its verified SHA-256 package ID
/// from `decode_dalf_envelope`. Common dependencies (`daml-prim`, `daml-stdlib`, shared interfaces)
/// share a single decoded `Arc<Package>` across DARs, `ExecutionService`, `Node`, and `ViewConformance`.
#[derive(Clone)]
pub struct SharedLoadedDar {
    pub archive: DarArchive,
    pub packages: BTreeMap<String, Arc<Package>>,
    /// Daml-LF language version string (e.g. `"2.1"`, `"2.3"`, `"2.dev"`) per package id.
    pub package_versions: BTreeMap<String, String>,
    /// The manifest `Dalfs` list as written, kept so the upload check can see an empty header.
    pub manifest_dalfs: Vec<String>,
}

impl SharedLoadedDar {
    /// Materializes a legacy owned [`LoadedDar`] for compatibility callers and test doubles.
    pub fn to_loaded_dar(&self) -> LoadedDar {
        LoadedDar {
            archive: self.archive.clone(),
            packages: self
                .packages
                .iter()
                .map(|(k, v)| (k.clone(), (**v).clone()))
                .collect(),
            package_versions: self
                .package_versions
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            manifest_dalfs: self.manifest_dalfs.clone(),
        }
    }
}

/// Upload-level checks for [`SharedLoadedDar`] without cloning package ASTs (`S-GUARD-004`, `M-008`).
pub fn check_shared_dar_for_upload(
    dar: &SharedLoadedDar,
    known: &HashSet<String>,
) -> Result<(), DarError> {
    if dar.manifest_dalfs.is_empty() {
        return Err(DarError::EmptyDalfsList);
    }
    let missing = missing_dependencies_shared(dar, known);
    if let Some(first) = missing.first() {
        return Err(DarError::MissingDependency(first.clone()));
    }
    crate::typecheck::check_shared_packages_with_versions(&dar.packages, &dar.package_versions)
        .map_err(|e| DarError::Validation(e.to_string()))?;
    Ok(())
}

/// Package ids that a [`SharedLoadedDar`]'s packages refer to but neither the DAR nor `known` provides.
pub fn missing_dependencies_shared(dar: &SharedLoadedDar, known: &HashSet<String>) -> Vec<String> {
    let mut missing: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (id, package) in &dar.packages {
        for dep in referenced_package_ids(id, package) {
            if !dar.packages.contains_key(&dep) && !known.contains(&dep) {
                missing.insert(dep);
            }
        }
    }
    missing.into_iter().collect()
}

/// Upload-level checks the JVM applies on top of a loadable archive (S-GUARD-004). `known` is the set of package
/// ids that satisfy dependencies without being in the DAR (empty in the measured JVM behavior, see
/// [`missing_dependencies`]).
///
/// [CANTON-NOTE: ORACLE] Parsing stays lenient about an empty `Dalfs` header because hand-built test DARs omit it;
/// the JVM upload endpoint rejects it (`INVALID_ZIP_ENTRY`), so an upload path must call this.
pub fn check_dar_for_upload(dar: &LoadedDar, known: &HashSet<String>) -> Result<(), DarError> {
    if dar.manifest_dalfs.is_empty() {
        return Err(DarError::EmptyDalfsList);
    }
    let missing = missing_dependencies(dar, known);
    if let Some(first) = missing.first() {
        return Err(DarError::MissingDependency(first.clone()));
    }
    // [CANTON-NOTE: ORACLE] Run full Canton-equivalent LF validation (Collision, Recursion, DependencyVersion,
    // Typing, Serializability) using per-package LF versions (U-11, AT-L01).
    crate::typecheck::check_packages_with_versions(&dar.packages, &dar.package_versions)
        .map_err(|e| DarError::Validation(e.to_string()))?;
    Ok(())
}

/// Package ids a decoded package refers to, other than itself, derived from its AST package
/// references and explicit LF 2.2+ `PackageImports`.
///
/// [CANTON-NOTE: SEMANTICS] Mirrors Canton 3.7.2 `DecodeV2.scala:81-91,887` (`directDeps`
/// collected from `SelfOrImportedPackageId`, never `interned_strings` text literals and never
/// `metadata.upgraded_package_id`) and `Engine.scala:1095-1096` (`DeclaredImports` when present).
pub fn referenced_package_ids(package_id: &str, package: &Package) -> BTreeSet<String> {
    crate::typecheck::external_package_refs(package_id, package).unwrap_or_default()
}

/// Package ids that the DAR's packages refer to but neither the DAR itself nor `known` provides (AT-A07).
///
/// [CANTON-NOTE: ORACLE] The JVM answers `DAR_DEPENDENCIES_NOT_VALID` when a package depends on one that is
/// neither in the archive nor already on the participant; `known` stands for the participant's package store.
pub fn missing_dependencies(dar: &LoadedDar, known: &HashSet<String>) -> Vec<String> {
    let mut missing: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (id, package) in &dar.packages {
        for dep in referenced_package_ids(id, package) {
            if !dar.packages.contains_key(&dep) && !known.contains(&dep) {
                missing.insert(dep);
            }
        }
    }
    missing.into_iter().collect()
}

/// Opens and parses a DAR archive from a seekable stream.
pub fn parse_dar_reader<R: Read + Seek>(reader: R) -> Result<DarArchive, DarError> {
    Ok(parse_loaded_dar(reader)?.archive)
}

/// Opens a DAR and keeps each decoded LF package for evaluation.
pub fn parse_loaded_dar<R: Read + Seek>(reader: R) -> Result<LoadedDar, DarError> {
    parse_loaded_dar_with(reader, false)
}

/// Like `parse_loaded_dar`, but also permits Daml-LF `2.dev`.
pub fn parse_loaded_dar_allow_dev<R: Read + Seek>(reader: R) -> Result<LoadedDar, DarError> {
    parse_loaded_dar_with(reader, true)
}

fn parse_loaded_dar_with<R: Read + Seek>(
    reader: R,
    allow_dev: bool,
) -> Result<LoadedDar, DarError> {
    let mut zip = ZipArchive::new(reader)?;
    if zip.len() > MAX_ZIP_ENTRIES {
        return Err(DarError::TooManyEntries {
            count: zip.len(),
            limit: MAX_ZIP_ENTRIES,
        });
    }
    let mut total_decompressed: u64 = 0;

    // Pass 1: Path traversal validation across all entry names, declared size ceilings, and locate entries
    let mut manifest_idx: Option<usize> = None;
    let mut dalf_indices: HashMap<String, usize> = HashMap::new();
    let mut total_declared_size: u64 = 0;

    for i in 0..zip.len() {
        let entry = zip.by_index_raw(i)?;
        let name = entry.name().to_string();

        validate_entry_path(&name)?;

        let entry_size = entry.size();
        if entry_size > MAX_ENTRY_BYTES {
            return Err(DarError::EntryTooLarge {
                entry: name,
                size: entry_size,
                limit: MAX_ENTRY_BYTES,
            });
        }

        total_declared_size = total_declared_size.saturating_add(entry_size);
        if total_declared_size > MAX_TOTAL_BYTES {
            return Err(DarError::ArchiveTooLarge {
                total: total_declared_size,
                limit: MAX_TOTAL_BYTES,
            });
        }

        if name == MANIFEST_PATH {
            manifest_idx = Some(i);
        } else if name.ends_with(".dalf") {
            dalf_indices.insert(name, i);
        }
    }

    // Pass 2: Extract and parse manifest
    let manifest_idx = manifest_idx.ok_or(DarError::Manifest(ManifestError::MissingManifest))?;
    let manifest_bytes = {
        let entry = zip.by_index(manifest_idx)?;
        read_entry_bounded(MANIFEST_PATH, entry, &mut total_decompressed)?
    };
    let manifest = Manifest::parse(&manifest_bytes)?;

    // Pass 3: Locate main DALF entry
    let main_dalf_name = manifest.main_dalf.clone();
    let main_dalf_idx = dalf_indices
        .get(&main_dalf_name)
        .copied()
        .ok_or_else(|| DarError::MainDalfNotFound(main_dalf_name.clone()))?;

    // Pass 4: Extract and decode main DALF package
    let main_dalf_bytes = {
        let entry = zip.by_index(main_dalf_idx)?;
        read_entry_bounded(&main_dalf_name, entry, &mut total_decompressed)?
    };

    let decoded_main = decode_dalf_with(&main_dalf_bytes, allow_dev)?;
    let mut packages = HashMap::new();
    let mut package_versions = HashMap::new();

    // Pass 5: Resolve dependency DALFs
    let mut dalfs = Vec::new();
    let mut processed = HashSet::new();

    let (main_info, main_package, main_lf_ver) =
        identity_from_dalf(&main_dalf_name, &main_dalf_bytes, true, allow_dev)?;
    package_versions.insert(main_info.package_id.clone(), main_lf_ver);
    packages.insert(main_info.package_id.clone(), main_package);
    dalfs.push(main_info);
    processed.insert(main_dalf_name.clone());

    // Extract dependencies declared in manifest
    for dep_name in &manifest.dalfs {
        if processed.contains(dep_name) {
            continue;
        }

        // [CANTON-NOTE: ORACLE] A listed but absent entry is an error, not a skip: the JVM rejects it
        // (INVALID_ZIP_ENTRY), so accepting it would let a DAR load that Canton refuses.
        let dep_idx = *dalf_indices
            .get(dep_name)
            .ok_or_else(|| DarError::ManifestDalfNotFound(dep_name.clone()))?;
        let dep_bytes = {
            let entry = zip.by_index(dep_idx)?;
            read_entry_bounded(dep_name, entry, &mut total_decompressed)?
        };

        let (info, package, lf_ver) = identity_from_dalf(dep_name, &dep_bytes, false, allow_dev)?;
        package_versions.insert(info.package_id.clone(), lf_ver);
        packages.insert(info.package_id.clone(), package);
        dalfs.push(info);
        processed.insert(dep_name.clone());
    }

    // Also include any other unreferenced .dalf packages in the archive
    let mut sorted_dalfs: Vec<_> = dalf_indices.keys().cloned().collect();
    sorted_dalfs.sort();

    for dalf_name in sorted_dalfs {
        if processed.contains(&dalf_name) {
            continue;
        }

        let idx = dalf_indices[&dalf_name];
        let dep_bytes = {
            let entry = zip.by_index(idx)?;
            read_entry_bounded(&dalf_name, entry, &mut total_decompressed)?
        };

        let (info, package, lf_ver) = identity_from_dalf(&dalf_name, &dep_bytes, false, allow_dev)?;
        package_versions.insert(info.package_id.clone(), lf_ver);
        packages.insert(info.package_id.clone(), package);
        dalfs.push(info);
        processed.insert(dalf_name);
    }

    if dalfs.is_empty() {
        return Err(DarError::EmptyArchive);
    }

    Ok(LoadedDar {
        archive: DarArchive {
            main_dalf_name,
            main_package_id: decoded_main.package_id,
            lf_version: decoded_main.lf_version,
            package_name: decoded_main.package_name,
            package_version: decoded_main.package_version,
            manifest_name: manifest.name,
            manifest_version: manifest.version,
            dalfs,
            modules: decoded_main.modules,
            module_surfaces: decoded_main.module_surfaces,
        },
        packages,
        package_versions,
        manifest_dalfs: manifest.dalfs,
    })
}

struct SharedDalfIdentity {
    info: DalfInfo,
    package: Arc<Package>,
    lf_version: String,
    payload: Option<Vec<u8>>,
}

fn identity_from_shared_dalf(
    name: &str,
    bytes: &[u8],
    is_main: bool,
    allow_dev: bool,
    collect_payload: bool,
) -> Result<SharedDalfIdentity, DarError> {
    let (loaded, payload) = if collect_payload {
        let (loaded, payload) = load_dalf_shared_with_payload(bytes, allow_dev)?;
        (loaded, Some(payload))
    } else {
        (load_dalf_shared_with(bytes, allow_dev)?, None)
    };
    let (package_name, package_version) = resolve_metadata(&loaded.package)?;
    let modules = resolve_modules(&loaded.package)?;
    let info = DalfInfo {
        name: name.to_string(),
        package_id: loaded.package_id,
        is_main,
        package_name,
        package_version,
        modules,
    };
    Ok(SharedDalfIdentity {
        info,
        package: loaded.package,
        lf_version: loaded.lf_version,
        payload,
    })
}

/// Opens a DAR and shares every verified decoded LF package AST via [`Arc<Package>`] (M-008).
pub fn parse_shared_dar<R: Read + Seek>(reader: R) -> Result<SharedLoadedDar, DarError> {
    parse_shared_dar_with_limits(reader, DarLimits::default(), false)
}

/// Like [`parse_shared_dar`], permitting Daml-LF `2.dev`.
pub fn parse_shared_dar_allow_dev<R: Read + Seek>(reader: R) -> Result<SharedLoadedDar, DarError> {
    parse_shared_dar_with_limits(reader, DarLimits::default(), true)
}

/// Opens a DAR enforcing explicit [`DarLimits`] and sharing verified [`Arc<Package>`] ASTs.
pub fn parse_shared_dar_with_limits<R: Read + Seek>(
    reader: R,
    limits: DarLimits,
    allow_dev: bool,
) -> Result<SharedLoadedDar, DarError> {
    let (dar, _) = parse_shared_dar_inner(reader, limits, allow_dev, false)?;
    Ok(dar)
}

/// Opens a DAR under [`DarLimits::upload()`] and returns both the [`SharedLoadedDar`] and all
/// verified `(package_id, ArchivePayload bytes)` pairs in a single ZIP extraction pass (RT-003, M-008).
#[allow(
    clippy::type_complexity,
    reason = "single-pass upload parser returns both SharedLoadedDar and raw payload list"
)]
pub fn parse_shared_dar_for_upload_with_payloads<R: Read + Seek>(
    reader: R,
) -> Result<(SharedLoadedDar, Vec<(String, Vec<u8>)>), DarError> {
    parse_shared_dar_inner(reader, DarLimits::upload(), false, true)
}

/// Opens a DAR under explicit [`DarLimits`] and returns both the [`SharedLoadedDar`] and all
/// verified `(package_id, ArchivePayload bytes)` pairs in a single ZIP extraction pass.
#[allow(
    clippy::type_complexity,
    reason = "single-pass DAR parser returns both SharedLoadedDar and raw payload list"
)]
pub fn parse_shared_dar_with_payloads<R: Read + Seek>(
    reader: R,
    limits: DarLimits,
    allow_dev: bool,
) -> Result<(SharedLoadedDar, Vec<(String, Vec<u8>)>), DarError> {
    parse_shared_dar_inner(reader, limits, allow_dev, true)
}

#[allow(
    clippy::type_complexity,
    reason = "internal single-pass DAR extraction returns SharedLoadedDar plus optional payloads"
)]
fn parse_shared_dar_inner<R: Read + Seek>(
    reader: R,
    limits: DarLimits,
    allow_dev: bool,
    collect_payloads: bool,
) -> Result<(SharedLoadedDar, Vec<(String, Vec<u8>)>), DarError> {
    let mut zip = ZipArchive::new(reader)?;
    if zip.len() > limits.max_entries {
        return Err(DarError::TooManyEntries {
            count: zip.len(),
            limit: limits.max_entries,
        });
    }
    let mut total_decompressed: u64 = 0;

    // Pass 1: Path traversal validation, declared size ceilings, and locate manifest/DALFs.
    let mut manifest_idx: Option<usize> = None;
    let mut dalf_indices: HashMap<String, usize> = HashMap::new();
    let mut total_declared_size: u64 = 0;

    for i in 0..zip.len() {
        let entry = zip.by_index_raw(i)?;
        let name = entry.name().to_string();

        validate_entry_path(&name)?;

        let entry_size = entry.size();
        if entry_size > limits.max_entry_bytes {
            return Err(DarError::EntryTooLarge {
                entry: name,
                size: entry_size,
                limit: limits.max_entry_bytes,
            });
        }

        total_declared_size = total_declared_size.saturating_add(entry_size);
        if total_declared_size > limits.max_total_bytes {
            return Err(DarError::ArchiveTooLarge {
                total: total_declared_size,
                limit: limits.max_total_bytes,
            });
        }

        if name == MANIFEST_PATH {
            manifest_idx = Some(i);
        } else if name.ends_with(".dalf") {
            dalf_indices.insert(name, i);
        }
    }

    // Pass 2: Extract and parse manifest.
    let manifest_idx = manifest_idx.ok_or(DarError::Manifest(ManifestError::MissingManifest))?;
    let manifest_bytes = {
        let entry = zip.by_index(manifest_idx)?;
        read_entry_bounded_with(MANIFEST_PATH, entry, &mut total_decompressed, limits)?
    };
    let manifest = Manifest::parse(&manifest_bytes)?;

    // Pass 3: Locate and decode main DALF once (reusing verified Arc<Package> cache).
    let main_dalf_name = manifest.main_dalf.clone();
    let main_dalf_idx = dalf_indices
        .get(&main_dalf_name)
        .copied()
        .ok_or_else(|| DarError::MainDalfNotFound(main_dalf_name.clone()))?;
    let main_dalf_bytes = {
        let entry = zip.by_index(main_dalf_idx)?;
        read_entry_bounded_with(&main_dalf_name, entry, &mut total_decompressed, limits)?
    };

    let mut packages: BTreeMap<String, Arc<Package>> = BTreeMap::new();
    let mut package_versions: BTreeMap<String, String> = BTreeMap::new();
    let mut payloads: Vec<(String, Vec<u8>)> = Vec::new();
    let mut dalfs = Vec::new();
    let mut processed = HashSet::new();

    let SharedDalfIdentity {
        info: main_info,
        package: main_package,
        lf_version: main_lf_ver,
        payload: main_payload,
    } = identity_from_shared_dalf(
        &main_dalf_name,
        &main_dalf_bytes,
        true,
        allow_dev,
        collect_payloads,
    )?;
    let main_module_surfaces = extract_module_surfaces(&main_package)?;
    let main_package_id = main_info.package_id.clone();
    let main_package_name = main_info.package_name.clone();
    let main_package_version = main_info.package_version.clone();
    let main_modules = main_info.modules.clone();
    if let Some(p) = main_payload {
        payloads.push((main_package_id.clone(), p));
    }
    package_versions.insert(main_package_id.clone(), main_lf_ver.clone());
    packages.insert(main_package_id.clone(), main_package);
    dalfs.push(main_info);
    processed.insert(main_dalf_name.clone());

    // Pass 4: Extract dependencies declared in manifest.
    for dep_name in &manifest.dalfs {
        if processed.contains(dep_name) {
            continue;
        }
        let dep_idx = *dalf_indices
            .get(dep_name)
            .ok_or_else(|| DarError::ManifestDalfNotFound(dep_name.clone()))?;
        let dep_bytes = {
            let entry = zip.by_index(dep_idx)?;
            read_entry_bounded_with(dep_name, entry, &mut total_decompressed, limits)?
        };
        let SharedDalfIdentity {
            info,
            package,
            lf_version: lf_ver,
            payload: dep_payload,
        } = identity_from_shared_dalf(dep_name, &dep_bytes, false, allow_dev, collect_payloads)?;
        if let Some(p) = dep_payload {
            payloads.push((info.package_id.clone(), p));
        }
        package_versions.insert(info.package_id.clone(), lf_ver);
        packages.insert(info.package_id.clone(), package);
        dalfs.push(info);
        processed.insert(dep_name.clone());
    }

    // Pass 5: Include any remaining unreferenced .dalf packages in deterministic order.
    let mut sorted_dalfs: Vec<_> = dalf_indices.keys().cloned().collect();
    sorted_dalfs.sort();
    for dalf_name in sorted_dalfs {
        if processed.contains(&dalf_name) {
            continue;
        }
        let idx = dalf_indices[&dalf_name];
        let dep_bytes = {
            let entry = zip.by_index(idx)?;
            read_entry_bounded_with(&dalf_name, entry, &mut total_decompressed, limits)?
        };
        let SharedDalfIdentity {
            info,
            package,
            lf_version: lf_ver,
            payload: dep_payload,
        } = identity_from_shared_dalf(&dalf_name, &dep_bytes, false, allow_dev, collect_payloads)?;
        if let Some(p) = dep_payload {
            payloads.push((info.package_id.clone(), p));
        }
        package_versions.insert(info.package_id.clone(), lf_ver);
        packages.insert(info.package_id.clone(), package);
        dalfs.push(info);
        processed.insert(dalf_name);
    }

    if dalfs.is_empty() {
        return Err(DarError::EmptyArchive);
    }

    Ok((
        SharedLoadedDar {
            archive: DarArchive {
                main_dalf_name,
                main_package_id,
                lf_version: main_lf_ver,
                package_name: main_package_name,
                package_version: main_package_version,
                manifest_name: manifest.name,
                manifest_version: manifest.version,
                dalfs,
                modules: main_modules,
                module_surfaces: main_module_surfaces,
            },
            packages,
            package_versions,
            manifest_dalfs: manifest.dalfs,
        },
        payloads,
    ))
}

/// Parses a DAR archive from an open file path using the verified shared [`Arc<Package>`] cache (M-008).
pub fn load_shared_dar_file<P: AsRef<Path>>(path: P) -> Result<SharedLoadedDar, DarError> {
    let file = std::fs::File::open(path)?;
    parse_shared_dar(file)
}

/// Like [`load_shared_dar_file`], permitting Daml-LF `2.dev`.
pub fn load_shared_dar_file_allow_dev<P: AsRef<Path>>(
    path: P,
) -> Result<SharedLoadedDar, DarError> {
    let file = std::fs::File::open(path)?;
    parse_shared_dar_allow_dev(file)
}

/// Parses a DAR archive and its LF packages from an open file path.
pub fn load_dar_file<P: AsRef<Path>>(path: P) -> Result<LoadedDar, DarError> {
    let file = std::fs::File::open(path)?;
    parse_loaded_dar(file)
}

/// Like `load_dar_file`, but also permits Daml-LF `2.dev`.
pub fn load_dar_file_allow_dev<P: AsRef<Path>>(path: P) -> Result<LoadedDar, DarError> {
    let file = std::fs::File::open(path)?;
    parse_loaded_dar_allow_dev(file)
}

/// Parses a DAR archive from an open file path.
pub fn parse_dar_file<P: AsRef<Path>>(path: P) -> Result<DarArchive, DarError> {
    let file = std::fs::File::open(path)?;
    parse_dar_reader(file)
}

/// Parses a DAR archive from in-memory byte slice.
pub fn parse_dar_bytes(bytes: &[u8]) -> Result<DarArchive, DarError> {
    let cursor = std::io::Cursor::new(bytes);
    parse_dar_reader(cursor)
}

/// The package payloads of every `.dalf` entry of a DAR: `(package id, payload bytes)`, in entry order. The payload is the
/// `ArchivePayload` message inside the DALF's `Archive` envelope, i.e. the bytes whose SHA-256 is the package id (what a
/// ledger serves for a package).
pub fn dalf_payloads(dar: &[u8]) -> Result<Vec<(String, Vec<u8>)>, DarError> {
    Ok(dalf_entries(dar)?
        .into_iter()
        .map(|(id, _, payload)| (id, payload))
        .collect())
}

/// Every `.dalf` entry of a DAR: `(package id, the entry's bytes (the `Archive` message), the payload inside it)`, in entry order. A participant's
/// database keeps the entry's bytes as the package (`par_daml_packages.data`) and the payload's length as its size (`package_size`).
#[allow(
    clippy::type_complexity,
    reason = "protocol or ledger hook signature uses an inline composite type"
)]
pub fn dalf_entries(dar: &[u8]) -> Result<Vec<(String, Vec<u8>, Vec<u8>)>, DarError> {
    dalf_entries_with_limits(dar, DarLimits::default())
}

/// Like [`dalf_entries`], enforcing explicit [`DarLimits`] (including `max_entries`, RT-003).
#[allow(
    clippy::type_complexity,
    reason = "protocol or ledger hook signature uses an inline composite type"
)]
pub fn dalf_entries_with_limits(
    dar: &[u8],
    limits: DarLimits,
) -> Result<Vec<(String, Vec<u8>, Vec<u8>)>, DarError> {
    let mut zip = ZipArchive::new(std::io::Cursor::new(dar))?;
    if zip.len() > limits.max_entries {
        return Err(DarError::TooManyEntries {
            count: zip.len(),
            limit: limits.max_entries,
        });
    }
    let mut total_decompressed: u64 = 0;
    let mut out = Vec::new();
    for i in 0..zip.len() {
        let name = zip.by_index_raw(i)?.name().to_string();
        validate_entry_path(&name)?;
        if !name.ends_with(".dalf") {
            continue;
        }
        let entry = zip.by_index(i)?;
        let bytes = read_entry_bounded_with(&name, entry, &mut total_decompressed, limits)?;
        let (archive, package_id) = crate::decode::decode_dalf_envelope(&bytes)?;
        out.push((package_id, bytes, archive.payload));
    }
    Ok(out)
}

#[cfg(test)]
mod rt003_tests {
    use std::io::{Cursor, Write};

    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    use super::*;

    #[test]
    fn rt003_rejects_zip_exceeding_max_entries() {
        let mut buf = Vec::new();
        {
            let mut zip = ZipWriter::new(Cursor::new(&mut buf));
            let opts =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            for i in 0..=MAX_ZIP_ENTRIES {
                zip.start_file(format!("e{i}.txt"), opts).unwrap();
            }
            zip.finish().unwrap();
        }
        assert!(matches!(
            parse_loaded_dar(Cursor::new(&buf)),
            Err(DarError::TooManyEntries {
                count,
                limit
            }) if count == MAX_ZIP_ENTRIES + 1 && limit == MAX_ZIP_ENTRIES
        ));
        assert!(matches!(
            parse_shared_dar_for_upload_with_payloads(Cursor::new(&buf)),
            Err(DarError::TooManyEntries { .. })
        ));
        assert!(matches!(
            dalf_entries(&buf),
            Err(DarError::TooManyEntries { .. })
        ));
    }

    #[test]
    fn rt003_upload_ceiling_rejects_high_ratio_deflated_bomb_under_http_body_limit() {
        let mut buf = Vec::new();
        {
            let mut zip = ZipWriter::new(Cursor::new(&mut buf));
            let opts =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            zip.start_file("META-INF/MANIFEST.MF", opts).unwrap();
            zip.write_all(b"Manifest-Version: 1.0\r\nMain-Dalf: bomb.dalf\r\nDalfs: bomb.dalf\r\n")
                .unwrap();
            zip.start_file("bomb.dalf", opts).unwrap();
            let zeroes = [0u8; 1024 * 1024];
            for _ in 0..65 {
                zip.write_all(&zeroes).unwrap();
            }
            zip.finish().unwrap();
        }
        assert!(
            buf.len() < 1024 * 1024,
            "compressed bomb should be < 1 MiB, got {}",
            buf.len()
        );
        let err = parse_shared_dar_for_upload_with_payloads(Cursor::new(&buf))
            .err()
            .expect("upload parser must reject 65 MiB deflated bomb");
        assert!(
            matches!(
                err,
                DarError::EntryTooLarge { limit, .. } if limit == UPLOAD_MAX_ENTRY_BYTES
            ),
            "expected EntryTooLarge at UPLOAD_MAX_ENTRY_BYTES, got {err:?}"
        );
    }
}

#[cfg(test)]
mod dependency_tests {
    use super::*;
    use crate::proto::daml_lf_2::{
        builtin_lit, def_data_type, def_value, expr, package, r#type, self_or_imported_package_id,
        Binding, Block, BuiltinLit, BuiltinType, DefDataType, DefValue, Expr, FieldWithType,
        InternedDottedName, Module, ModuleId, PackageImports, SelfOrImportedPackageId, Type,
        TypeConId, ValueId, VarWithType,
    };

    fn make_pkg(strings: Vec<&str>, dnames: Vec<Vec<i32>>) -> Package {
        Package {
            interned_strings: strings.into_iter().map(String::from).collect(),
            interned_dotted_names: dnames
                .into_iter()
                .map(|segments_interned_str| InternedDottedName {
                    segments_interned_str,
                })
                .collect(),
            ..Default::default()
        }
    }

    fn loaded_dar_for(main_id: &str, pkg: Package, lf_version: &str) -> LoadedDar {
        let mut packages = HashMap::new();
        packages.insert(main_id.to_string(), pkg);
        let mut package_versions = HashMap::new();
        package_versions.insert(main_id.to_string(), lf_version.to_string());
        LoadedDar {
            archive: DarArchive {
                main_dalf_name: "main.dalf".to_string(),
                main_package_id: main_id.to_string(),
                lf_version: lf_version.to_string(),
                package_name: Some("min-test".to_string()),
                package_version: Some("1.0.0".to_string()),
                manifest_name: None,
                manifest_version: None,
                dalfs: vec![],
                modules: vec![],
                module_surfaces: vec![],
            },
            packages,
            package_versions,
            manifest_dalfs: vec!["main.dalf".to_string()],
        }
    }

    #[test]
    fn hex_literal_in_interned_strings_is_not_treated_as_dependency() {
        let main_id = "1".repeat(64);
        let hex_const = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut pkg = make_pkg(vec!["Min", "hash", hex_const], vec![vec![0], vec![1]]);
        pkg.interned_types = vec![Type {
            sum: Some(r#type::Sum::Builtin(r#type::Builtin {
                builtin: BuiltinType::Text as i32,
                args: vec![],
            })),
        }];
        pkg.modules = vec![Module {
            name_interned_dname: 0,
            values: vec![DefValue {
                name_with_type: Some(def_value::NameWithType {
                    name_interned_dname: 1,
                    r#type: Some(Type {
                        sum: Some(r#type::Sum::InternedType(0)),
                    }),
                }),
                expr: Some(Expr {
                    location: None,
                    sum: Some(expr::Sum::BuiltinLit(BuiltinLit {
                        sum: Some(builtin_lit::Sum::TextInternedStr(2)),
                    })),
                }),
                ..Default::default()
            }],
            ..Default::default()
        }];

        assert!(referenced_package_ids(&main_id, &pkg).is_empty());
        let dar = loaded_dar_for(&main_id, pkg, "2.1");
        assert!(missing_dependencies(&dar, &HashSet::new()).is_empty());
        assert!(check_dar_for_upload(&dar, &HashSet::new()).is_ok());
    }

    #[test]
    fn hex_literal_alongside_real_missing_dep_reports_only_real_dep() {
        let main_id = "1".repeat(64);
        let missing_id = "a".repeat(64);
        let hex_const = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut pkg = make_pkg(
            vec![
                "Min",
                "Box",
                "f",
                "DepMod",
                "DepType",
                &missing_id,
                hex_const,
            ],
            vec![vec![0], vec![1], vec![3], vec![4]],
        );
        pkg.interned_types = vec![Type {
            sum: Some(r#type::Sum::Con(r#type::Con {
                tycon: Some(TypeConId {
                    module: Some(ModuleId {
                        package_id: Some(SelfOrImportedPackageId {
                            sum: Some(
                                self_or_imported_package_id::Sum::ImportedPackageIdInternedStr(5),
                            ),
                        }),
                        module_name_interned_dname: 2,
                    }),
                    name_interned_dname: 3,
                }),
                args: vec![],
            })),
        }];
        pkg.modules = vec![Module {
            name_interned_dname: 0,
            data_types: vec![DefDataType {
                name_interned_dname: 1,
                serializable: true,
                data_cons: Some(def_data_type::DataCons::Record(def_data_type::Fields {
                    fields: vec![FieldWithType {
                        field_interned_str: 2,
                        r#type: Some(Type {
                            sum: Some(r#type::Sum::InternedType(0)),
                        }),
                    }],
                })),
                ..Default::default()
            }],
            ..Default::default()
        }];

        let refs = referenced_package_ids(&main_id, &pkg);
        assert_eq!(refs.len(), 1);
        assert!(refs.contains(&missing_id));
        assert!(!refs.contains(hex_const));

        let dar = loaded_dar_for(&main_id, pkg, "2.1");
        assert_eq!(
            missing_dependencies(&dar, &HashSet::new()),
            vec![missing_id.clone()]
        );
        assert!(matches!(
            check_dar_for_upload(&dar, &HashSet::new()),
            Err(DarError::MissingDependency(dep)) if dep == missing_id
        ));
    }

    #[test]
    fn lf22_package_imports_are_counted_as_dependencies() {
        let main_id = "2".repeat(64);
        let missing_id = "b".repeat(64);
        let mut pkg = make_pkg(vec!["Min"], vec![vec![0]]);
        pkg.imports_sum = Some(package::ImportsSum::PackageImports(PackageImports {
            imported_packages: vec![missing_id.clone()],
        }));

        let refs = referenced_package_ids(&main_id, &pkg);
        assert_eq!(refs.len(), 1);
        assert!(refs.contains(&missing_id));

        let dar = loaded_dar_for(&main_id, pkg, "2.2");
        assert!(matches!(
            check_dar_for_upload(&dar, &HashSet::new()),
            Err(DarError::MissingDependency(dep)) if dep == missing_id
        ));
    }

    #[test]
    fn deep_nested_expression_exceeding_resolve_depth_is_collected_and_typechecked() {
        let dep_id = "d".repeat(64);
        let main_id = "e".repeat(64);
        let t_text = Type {
            sum: Some(r#type::Sum::Builtin(r#type::Builtin {
                builtin: BuiltinType::Text as i32,
                args: vec![],
            })),
        };

        // Dependency package exporting `DepMod:v : Text`
        let dep_pkg = Package {
            modules: vec![Module {
                name_interned_dname: 0,
                values: vec![DefValue {
                    name_with_type: Some(def_value::NameWithType {
                        name_interned_dname: 1,
                        r#type: Some(t_text.clone()),
                    }),
                    expr: Some(Expr {
                        location: None,
                        sum: Some(expr::Sum::BuiltinLit(BuiltinLit {
                            sum: Some(builtin_lit::Sum::TextInternedStr(2)),
                        })),
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..make_pkg(vec!["DepMod", "v", "ok"], vec![vec![0], vec![1]])
        };

        // Main package with 400-level nested `Let` referencing `dep_id:DepMod:v` at the leaf
        let mut main_pkg = make_pkg(
            vec!["Min", "deep", "x", "DepMod", "v", &dep_id, "step"],
            vec![vec![0], vec![1], vec![3], vec![4]],
        );
        let mut body = Expr {
            location: None,
            sum: Some(expr::Sum::Val(ValueId {
                module: Some(ModuleId {
                    package_id: Some(SelfOrImportedPackageId {
                        sum: Some(
                            self_or_imported_package_id::Sum::ImportedPackageIdInternedStr(5),
                        ),
                    }),
                    module_name_interned_dname: 2,
                }),
                name_interned_dname: 3,
            })),
        };
        let step_lit = Expr {
            location: None,
            sum: Some(expr::Sum::BuiltinLit(BuiltinLit {
                sum: Some(builtin_lit::Sum::TextInternedStr(6)),
            })),
        };
        for _ in 0..400 {
            body = Expr {
                location: None,
                sum: Some(expr::Sum::Let(Box::new(Block {
                    bindings: vec![Binding {
                        binder: Some(VarWithType {
                            var_interned_str: 2,
                            r#type: Some(t_text.clone()),
                        }),
                        bound: Some(step_lit.clone()),
                    }],
                    body: Some(Box::new(body)),
                }))),
            };
        }
        main_pkg.modules = vec![Module {
            name_interned_dname: 0,
            values: vec![DefValue {
                name_with_type: Some(def_value::NameWithType {
                    name_interned_dname: 1,
                    r#type: Some(t_text),
                }),
                expr: Some(body),
                ..Default::default()
            }],
            ..Default::default()
        }];

        let refs = referenced_package_ids(&main_id, &main_pkg);
        assert_eq!(refs.len(), 1);
        assert!(refs.contains(&dep_id));

        let mut packages = HashMap::new();
        packages.insert(dep_id, dep_pkg);
        packages.insert(main_id, main_pkg);
        let check_res = crate::typecheck::check_packages(&packages);
        assert!(
            check_res.is_ok(),
            "deep expression exceeding MAX_RESOLVE_DEPTH must typecheck: {check_res:?}"
        );
    }

    #[test]
    fn deep_app_abs_chain_exceeding_resolve_depth_is_typechecked() {
        let dep_id = "c".repeat(64);
        let main_id = "e".repeat(64);
        let t_text = Type {
            sum: Some(r#type::Sum::Builtin(r#type::Builtin {
                builtin: BuiltinType::Text as i32,
                args: vec![],
            })),
        };

        let dep_pkg = Package {
            modules: vec![Module {
                name_interned_dname: 0,
                values: vec![DefValue {
                    name_with_type: Some(def_value::NameWithType {
                        name_interned_dname: 1,
                        r#type: Some(t_text.clone()),
                    }),
                    expr: Some(Expr {
                        location: None,
                        sum: Some(expr::Sum::BuiltinLit(BuiltinLit {
                            sum: Some(builtin_lit::Sum::TextInternedStr(2)),
                        })),
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..make_pkg(vec!["DepMod", "v", "ok"], vec![vec![0], vec![1]])
        };

        let mut main_pkg = make_pkg(
            vec!["Min", "deepAppAbs", "x", "DepMod", "v", &dep_id, "step"],
            vec![vec![0], vec![1], vec![3], vec![4]],
        );
        let mut body = Expr {
            location: None,
            sum: Some(expr::Sum::Val(ValueId {
                module: Some(ModuleId {
                    package_id: Some(SelfOrImportedPackageId {
                        sum: Some(
                            self_or_imported_package_id::Sum::ImportedPackageIdInternedStr(5),
                        ),
                    }),
                    module_name_interned_dname: 2,
                }),
                name_interned_dname: 3,
            })),
        };
        let step_lit = Expr {
            location: None,
            sum: Some(expr::Sum::BuiltinLit(BuiltinLit {
                sum: Some(builtin_lit::Sum::TextInternedStr(6)),
            })),
        };
        for _ in 0..400 {
            let abs = Expr {
                location: None,
                sum: Some(expr::Sum::Abs(Box::new(expr::Abs {
                    param: vec![VarWithType {
                        var_interned_str: 2,
                        r#type: Some(t_text.clone()),
                    }],
                    body: Some(Box::new(body)),
                }))),
            };
            body = Expr {
                location: None,
                sum: Some(expr::Sum::App(Box::new(expr::App {
                    fun: Some(Box::new(abs)),
                    args: vec![step_lit.clone()],
                }))),
            };
        }
        main_pkg.modules = vec![Module {
            name_interned_dname: 0,
            values: vec![DefValue {
                name_with_type: Some(def_value::NameWithType {
                    name_interned_dname: 1,
                    r#type: Some(t_text),
                }),
                expr: Some(body),
                ..Default::default()
            }],
            ..Default::default()
        }];

        let refs = referenced_package_ids(&main_id, &main_pkg);
        assert_eq!(refs.len(), 1);
        assert!(refs.contains(&dep_id));

        let mut packages = HashMap::new();
        packages.insert(dep_id, dep_pkg);
        packages.insert(main_id, main_pkg);
        let check_res = crate::typecheck::check_packages(&packages);
        assert!(
            check_res.is_ok(),
            "deep App(Abs) chain must typecheck without stack overflow: {check_res:?}"
        );
    }

    #[test]
    fn cyclic_interned_expr_is_bounded_without_hang_or_stack_overflow() {
        let main_id = "f".repeat(64);
        let t_text = Type {
            sum: Some(r#type::Sum::Builtin(r#type::Builtin {
                builtin: BuiltinType::Text as i32,
                args: vec![],
            })),
        };
        let mut pkg = make_pkg(vec!["Min", "cycle"], vec![vec![0], vec![1]]);
        pkg.interned_exprs = vec![Expr {
            location: None,
            sum: Some(expr::Sum::InternedExpr(0)),
        }];
        pkg.modules = vec![Module {
            name_interned_dname: 0,
            values: vec![DefValue {
                name_with_type: Some(def_value::NameWithType {
                    name_interned_dname: 1,
                    r#type: Some(t_text),
                }),
                expr: Some(Expr {
                    location: None,
                    sum: Some(expr::Sum::InternedExpr(0)),
                }),
                ..Default::default()
            }],
            ..Default::default()
        }];

        assert!(referenced_package_ids(&main_id, &pkg).is_empty());

        let mut packages = HashMap::new();
        packages.insert(main_id, pkg);
        let err = crate::typecheck::check_packages(&packages)
            .expect_err("cyclic interned_expr must fail validation cleanly");
        assert_eq!(err.kind, "ETypeMismatch");
        assert!(
            err.detail.contains("interned expression cycle"),
            "unexpected cyclic interned_expr detail: {err}"
        );
    }
}
