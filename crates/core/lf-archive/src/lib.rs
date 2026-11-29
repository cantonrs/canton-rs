//! # `lf-archive`
//!
//! Pure-Rust parser and validator for Daml 3.x / Canton 3.x DAR archives and Daml-LF2 packages.
//!
//! Features:
//! - Safe ZIP extraction with per-entry (256 MiB) and total budget (2 GiB) decompression ceilings (AT-A01).
//! - Path traversal defenses rejecting `..`, absolute paths, and volume drive prefixes (AT-A02).
//! - RFC 822 line continuation unfolding for `META-INF/MANIFEST.MF`.
//! - Cryptographic Package ID SHA-256 calculation and tamper verification (AT-A04).
//! - Fail-closed Daml-LF2 major and minor version gating (AT-A06).
//! - Zero-dependency prost protobuf decoding with interned string and dotted-name table resolution (AT-A08).

pub mod archive;
pub mod crypto;
pub mod decode;
pub mod downgrade_risk;
pub mod error;
mod expr_features;
pub mod features;
pub mod interned;
pub mod manifest;
pub mod package_graph;
pub mod proto;
pub mod surface;
pub mod typecheck;
pub mod upgrade;
pub mod value;

pub use archive::{
    check_dar_for_upload, check_shared_dar_for_upload, dalf_entries, dalf_entries_with_limits,
    dalf_payloads, load_dar_file, load_dar_file_allow_dev, load_shared_dar_file,
    load_shared_dar_file_allow_dev, missing_dependencies, missing_dependencies_shared,
    parse_dar_bytes, parse_dar_file, parse_dar_reader, parse_loaded_dar,
    parse_loaded_dar_allow_dev, parse_shared_dar, parse_shared_dar_allow_dev,
    parse_shared_dar_for_upload_with_payloads, parse_shared_dar_with_limits,
    parse_shared_dar_with_payloads, referenced_package_ids, DalfInfo, DarArchive, DarLimits,
    LoadedDar, SharedLoadedDar, MAX_ENTRY_BYTES, MAX_TOTAL_BYTES, MAX_ZIP_ENTRIES,
    UPLOAD_MAX_ENTRY_BYTES, UPLOAD_MAX_TOTAL_BYTES,
};
pub use crypto::{compute_sha256, verify_package_id};
pub use decode::{
    decode_dalf, decode_dalf_allow_dev, decode_dalf_envelope, get_cached_verified_package,
    load_dalf, load_dalf_allow_dev, load_dalf_payload, load_dalf_shared_with,
    load_verified_dalf_payload_shared, resolve_interned_dotted_name, resolve_interned_string,
    resolve_metadata, resolve_modules, resolve_single_module_name, DecodedDalf, LoadedDalf,
    SharedLoadedDalf, SUPPORTED_LF2_MINORS,
};
pub use downgrade_risk::{
    analyze_dar_downgrade_risk, analyze_downgrade_risk, analyze_surface_downgrade_risk,
    DowngradeRiskItem, DowngradeRiskKind, DowngradeRiskReport, DowngradeRiskSeverity,
    DowngradeRiskSummary, PackageDescriptor, SurfaceChoice, SurfaceDataKind, SurfaceDataType,
    SurfaceModule, SurfacePackage, SurfaceTemplate, MAX_DOWNGRADE_NESTING_DEPTH,
    PREDICTED_UPGRADE_TRANSLATION_ERROR,
};
pub use error::{DarError, DecodeError, ManifestError};
pub use manifest::Manifest;
pub use package_graph::{GraphError, PackageDependencyGraph};
pub use surface::{
    BytePresence, ChoiceDef, ChoiceParam, FieldDef, ModuleSurface, SurfaceType, TemplateSurface,
};
pub use upgrade::{
    typecheck_upgrades, validate_upgrade, PackageMeta, PackageRef, PackageSignature,
    PackageVersion, RecordOrigin, UpgradeCheckError, UpgradeError,
};
pub use value::{ProtoValue, Value, ValueError, MAX_VALUE_RECURSION_DEPTH};
