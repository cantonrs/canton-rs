//! Static SCU downgrade-risk analysis (`S-DIAG-002`).
//!
//! Compares an older Daml-LF 2 package (`v1`) against an upgrading package (`v2`) independently of
//! [`crate::validate_upgrade`]: valid upgrades still pass upgrade checks, while this analyzer
//! statically enumerates schema changes that can trigger
//! `INTERPRETATION_UPGRADE_ERROR_TRANSLATION_FAILED` when a `v2` contract or choice value is
//! downgraded to a `v1` client, plus keyed-template restart advisories (`#9420`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::proto::daml_lf_2::{BuiltinType, Package};
use crate::surface::SurfaceType;
use crate::typecheck::{
    decode_data_type, decode_type, decode_type_params, dotted_string, err, interned_str,
    DecodedDataCons, LType, TypeError,
};
use crate::upgrade::PackageVersion;
use crate::{LoadedDar, MAX_VALUE_RECURSION_DEPTH};

/// Maximum recursion depth for nested type traversal, matching Canton `Value.MAXIMUM_NESTING = 100`.
pub const MAX_DOWNGRADE_NESTING_DEPTH: usize = MAX_VALUE_RECURSION_DEPTH;

/// Official Canton `3.7.2` error code raised when `ValueTranslator` cannot downgrade a `v2` value
/// into a `v1` target type (e.g., dropping a non-`None` added `Optional` field or an unknown
/// variant/enum constructor).
pub const PREDICTED_UPGRADE_TRANSLATION_ERROR: &str =
    "INTERPRETATION_UPGRADE_ERROR_TRANSLATION_FAILED";

/// Category of static downgrade risk (`S-DIAG-002` §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DowngradeRiskKind {
    /// `v2` appended an `Optional T` field to a template record (top-level or nested).
    AddedOptionalTemplateField,
    /// `v2` appended an `Optional T` field to a choice argument record (top-level or nested).
    AddedOptionalChoiceArgField,
    /// `v2` appended a constructor to a Variant or Enum used by templates or choices.
    AddedVariantOrEnumConstructor,
    /// An upgraded template declares a contract key (`#9420` restart `PrepareSubmission` advisory).
    KeyedTemplateUpgraded,
}

impl DowngradeRiskKind {
    /// Returns the canonical `SCREAMING_SNAKE_CASE` risk code string.
    pub fn as_code(self) -> &'static str {
        match self {
            Self::AddedOptionalTemplateField => "ADDED_OPTIONAL_TEMPLATE_FIELD",
            Self::AddedOptionalChoiceArgField => "ADDED_OPTIONAL_CHOICE_ARG_FIELD",
            Self::AddedVariantOrEnumConstructor => "ADDED_VARIANT_OR_ENUM_CONSTRUCTOR",
            Self::KeyedTemplateUpgraded => "KEYED_TEMPLATE_UPGRADED",
        }
    }
}

/// Risk severity level for downgrade advisories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DowngradeRiskSeverity {
    High,
    Medium,
}

impl DowngradeRiskSeverity {
    /// Returns the canonical severity label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
        }
    }
}

/// Compact identity of a Daml package in downgrade-risk reports.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageDescriptor {
    pub package_id: String,
    pub name: String,
    pub version: String,
}

/// A single statically detected downgrade risk item.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DowngradeRiskItem {
    pub code: DowngradeRiskKind,
    pub severity: DowngradeRiskSeverity,
    pub package_name: String,
    pub old_version: String,
    pub new_version: String,
    pub template: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choice: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constructor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defined_in_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicted_error_code: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checklist: Vec<String>,
}

/// Aggregate summary of downgrade risks across one or more upgraded package pairs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DowngradeRiskSummary {
    pub total_risks: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub by_code: BTreeMap<String, usize>,
    pub nesting_limit_reached: bool,
}

impl DowngradeRiskSummary {
    /// Computes deterministic summary counts from a slice of risk items.
    pub fn from_items(items: &[DowngradeRiskItem], nesting_limit_reached: bool) -> Self {
        let mut high_count = 0usize;
        let mut medium_count = 0usize;
        let mut by_code = BTreeMap::new();
        for item in items {
            match item.severity {
                DowngradeRiskSeverity::High => high_count += 1,
                DowngradeRiskSeverity::Medium => medium_count += 1,
            }
            *by_code.entry(item.code.as_code().to_string()).or_insert(0) += 1;
        }
        Self {
            total_risks: items.len(),
            high_count,
            medium_count,
            by_code,
            nesting_limit_reached,
        }
    }
}

/// Static downgrade-risk report comparing one older package (`old_package`) against a newer one (`new_package`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DowngradeRiskReport {
    pub old_package: PackageDescriptor,
    pub new_package: PackageDescriptor,
    pub downgrade_risks: Vec<DowngradeRiskItem>,
    pub summary: DowngradeRiskSummary,
}

/// Kind of surface data type definition inside a [`SurfaceModule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SurfaceDataKind {
    Record(Vec<(String, SurfaceType)>),
    Variant(Vec<(String, SurfaceType)>),
    Enum(Vec<String>),
    Interface,
}

/// Surface definition of a data type (Record, Variant, Enum, or Interface).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceDataType {
    pub serializable: bool,
    pub type_params: Vec<String>,
    pub kind: SurfaceDataKind,
}

/// Surface definition of a template choice signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceChoice {
    pub arg_type: SurfaceType,
    pub ret_type: SurfaceType,
}

/// Surface definition of a Daml template for upgrade/downgrade analysis.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SurfaceTemplate {
    pub choices: BTreeMap<String, SurfaceChoice>,
    pub key_type: Option<SurfaceType>,
}

/// Surface definition of a module within a [`SurfacePackage`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SurfaceModule {
    pub templates: BTreeMap<String, SurfaceTemplate>,
    pub data_types: BTreeMap<String, SurfaceDataType>,
    pub interfaces: BTreeSet<String>,
    pub exceptions: BTreeSet<String>,
}

/// Deterministic surface representation of a Daml-LF package for static downgrade-risk analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfacePackage {
    pub package_id: String,
    pub name: String,
    pub version: String,
    pub modules: BTreeMap<String, SurfaceModule>,
}

impl SurfacePackage {
    /// Returns compact package identity metadata.
    pub fn descriptor(&self) -> PackageDescriptor {
        PackageDescriptor {
            package_id: self.package_id.clone(),
            name: self.name.clone(),
            version: self.version.clone(),
        }
    }

    /// Mirrors `PackageSignature::is_utility` (`upgrade.rs`): packages without templates,
    /// interfaces, or serializable data types are exempt from upgrade lineages.
    pub fn is_utility(&self) -> bool {
        self.modules.values().all(|m| {
            m.templates.is_empty()
                && m.interfaces.is_empty()
                && m.data_types.values().all(|d| !d.serializable)
        })
    }

    /// Mirrors `PackageSignature::supports_upgrades` (`upgrade.rs`).
    pub fn supports_upgrades(&self) -> bool {
        !self.is_utility() && self.name != "daml-prim" && self.name != "daml-stdlib"
    }

    /// Decodes a Daml-LF 2 protobuf [`Package`] into a deterministic [`SurfacePackage`].
    pub fn from_package(package_id: &str, package: &Package) -> Result<Self, TypeError> {
        let meta = package
            .metadata
            .as_ref()
            .ok_or_else(|| err(package_id, "EDowngradeRisk", "package has no metadata"))?;
        let name =
            interned_str(package_id, package, meta.name_interned_str, "metadata.name")?.to_string();
        let version = interned_str(
            package_id,
            package,
            meta.version_interned_str,
            "metadata.version",
        )?
        .to_string();

        // Collect intra-package type synonyms first so aliased `Optional` or nested `Record`
        // references expand accurately during surface conversion.
        let mut synonyms: BTreeMap<(String, String), (Vec<String>, LType)> = BTreeMap::new();
        for module in &package.modules {
            let mod_name = dotted_string(
                package_id,
                package,
                module.name_interned_dname,
                "Module.name",
            )?;
            for syn in &module.synonyms {
                let syn_name = dotted_string(
                    package_id,
                    package,
                    syn.name_interned_dname,
                    "DefTypeSyn.name",
                )?;
                let params = decode_type_params(package_id, package, &syn.params)?
                    .into_iter()
                    .map(|(p, _)| p)
                    .collect();
                let replacement = decode_type(package_id, package, syn.r#type.as_ref(), 0)?;
                synonyms.insert((mod_name.clone(), syn_name), (params, replacement));
            }
        }

        let mut modules = BTreeMap::new();
        for module in &package.modules {
            let mod_name = dotted_string(
                package_id,
                package,
                module.name_interned_dname,
                "Module.name",
            )?;
            let mut surf_mod = SurfaceModule::default();

            for def in &module.data_types {
                let (dt_name, dt) = decode_data_type(package_id, package, &mod_name, def)?;
                let type_params = dt.params.into_iter().map(|(p, _)| p).collect();
                let kind = match dt.cons {
                    DecodedDataCons::Record(fields) => SurfaceDataKind::Record(
                        fields
                            .into_iter()
                            .map(|(fn_s, ty)| {
                                (fn_s, ltype_to_surface(package_id, &synonyms, &ty, 0))
                            })
                            .collect(),
                    ),
                    DecodedDataCons::Variant(cons) => SurfaceDataKind::Variant(
                        cons.into_iter()
                            .map(|(vn_s, ty)| {
                                (vn_s, ltype_to_surface(package_id, &synonyms, &ty, 0))
                            })
                            .collect(),
                    ),
                    DecodedDataCons::Enum(cons) => SurfaceDataKind::Enum(cons),
                    DecodedDataCons::Interface => SurfaceDataKind::Interface,
                };
                surf_mod.data_types.insert(
                    dt_name,
                    SurfaceDataType {
                        serializable: dt.serializable,
                        type_params,
                        kind,
                    },
                );
            }

            for tmpl in &module.templates {
                let tmpl_name =
                    dotted_string(package_id, package, tmpl.tycon_interned_dname, "template")?;
                let mut choices = BTreeMap::new();
                for ch in &tmpl.choices {
                    let ch_name = interned_str(
                        package_id,
                        package,
                        ch.name_interned_str,
                        "TemplateChoice.name",
                    )?
                    .to_string();
                    let binder = ch.arg_binder.as_ref().ok_or_else(|| {
                        err(
                            package_id,
                            "EDowngradeRisk",
                            format!("choice {ch_name} missing arg_binder"),
                        )
                    })?;
                    let arg_lty = decode_type(package_id, package, binder.r#type.as_ref(), 0)?;
                    let ret_lty = decode_type(package_id, package, ch.ret_type.as_ref(), 0)?;
                    choices.insert(
                        ch_name,
                        SurfaceChoice {
                            arg_type: ltype_to_surface(package_id, &synonyms, &arg_lty, 0),
                            ret_type: ltype_to_surface(package_id, &synonyms, &ret_lty, 0),
                        },
                    );
                }
                let key_type = match &tmpl.key {
                    Some(k) => {
                        let key_lty = decode_type(package_id, package, k.r#type.as_ref(), 0)?;
                        Some(ltype_to_surface(package_id, &synonyms, &key_lty, 0))
                    }
                    None => None,
                };
                surf_mod
                    .templates
                    .insert(tmpl_name, SurfaceTemplate { choices, key_type });
            }

            for iface in &module.interfaces {
                surf_mod.interfaces.insert(dotted_string(
                    package_id,
                    package,
                    iface.tycon_interned_dname,
                    "interface",
                )?);
            }

            for exc in &module.exceptions {
                surf_mod.exceptions.insert(dotted_string(
                    package_id,
                    package,
                    exc.name_interned_dname,
                    "exception",
                )?);
            }

            modules.insert(mod_name, surf_mod);
        }

        Ok(Self {
            package_id: package_id.to_string(),
            name,
            version,
            modules,
        })
    }
}

fn format_ltype_fallback(ty: &LType) -> String {
    match ty {
        LType::Var(v) => v.clone(),
        LType::Nat(n) => n.to_string(),
        LType::Con(id) => format!("{}:{}", id.module, id.name),
        LType::Builtin(b) => format!("{b:?}"),
        LType::App(f, a) => format!(
            "({} {})",
            format_ltype_fallback(f),
            format_ltype_fallback(a)
        ),
        LType::Forall { param, .. } => format!("forall {param}"),
        LType::Struct(fields) => {
            let names: Vec<&str> = fields.keys().map(String::as_str).collect();
            format!("<{}>", names.join(", "))
        }
        LType::SynApp { syn, .. } => format!("{}:{}", syn.module, syn.name),
    }
}

fn ltype_to_surface(
    self_pkg_id: &str,
    synonyms: &BTreeMap<(String, String), (Vec<String>, LType)>,
    ty: &LType,
    depth: usize,
) -> SurfaceType {
    if depth > MAX_DOWNGRADE_NESTING_DEPTH {
        return SurfaceType::Other(format_ltype_fallback(ty));
    }

    // Peel curried `LType::App` applications into `(head, [arg0, arg1, ...])`.
    let mut head = ty;
    let mut args = Vec::new();
    while let LType::App(f, a) = head {
        args.push(a.as_ref());
        head = f.as_ref();
    }
    args.reverse();

    match head {
        LType::SynApp {
            syn,
            args: syn_args,
        } if syn.pkg == self_pkg_id => {
            if let Some((params, replacement)) =
                synonyms.get(&(syn.module.clone(), syn.name.clone()))
            {
                let mut subst_map = BTreeMap::new();
                for (param, arg) in params.iter().zip(syn_args.iter()) {
                    subst_map.insert(
                        param.as_str(),
                        ltype_to_surface(self_pkg_id, synonyms, arg, depth + 1),
                    );
                }
                let base = ltype_to_surface(self_pkg_id, synonyms, replacement, depth + 1);
                return substitute_surface_vars(&base, &subst_map, 0);
            }
            SurfaceType::Other(format_ltype_fallback(ty))
        }
        LType::Builtin(b) => {
            match (b, args.as_slice()) {
                (BuiltinType::Party, []) => SurfaceType::Party,
                (BuiltinType::Text, []) => SurfaceType::Text,
                (BuiltinType::Int64, []) => SurfaceType::Int64,
                (BuiltinType::Bool, []) => SurfaceType::Bool,
                (BuiltinType::Date, []) => SurfaceType::Date,
                (BuiltinType::Timestamp, []) => SurfaceType::Timestamp,
                (BuiltinType::Unit, []) => SurfaceType::Unit,
                (BuiltinType::Numeric, [LType::Nat(scale)]) => {
                    SurfaceType::Numeric(u8::try_from(*scale).ok())
                }
                (BuiltinType::Numeric, []) => SurfaceType::Numeric(None),
                (BuiltinType::Optional, [inner]) => SurfaceType::Optional(Box::new(
                    ltype_to_surface(self_pkg_id, synonyms, inner, depth + 1),
                )),
                (BuiltinType::List, [inner]) => SurfaceType::List(Box::new(ltype_to_surface(
                    self_pkg_id,
                    synonyms,
                    inner,
                    depth + 1,
                ))),
                (BuiltinType::ContractId, [inner]) => SurfaceType::ContractId(Box::new(
                    ltype_to_surface(self_pkg_id, synonyms, inner, depth + 1),
                )),
                (BuiltinType::Textmap, [val]) => SurfaceType::GenMap {
                    key: Box::new(SurfaceType::Text),
                    value: Box::new(ltype_to_surface(self_pkg_id, synonyms, val, depth + 1)),
                },
                (BuiltinType::Genmap, [k, v]) => SurfaceType::GenMap {
                    key: Box::new(ltype_to_surface(self_pkg_id, synonyms, k, depth + 1)),
                    value: Box::new(ltype_to_surface(self_pkg_id, synonyms, v, depth + 1)),
                },
                (BuiltinType::Arrow, [a, b]) => SurfaceType::Arrow(
                    Box::new(ltype_to_surface(self_pkg_id, synonyms, a, depth + 1)),
                    Box::new(ltype_to_surface(self_pkg_id, synonyms, b, depth + 1)),
                ),
                _ => SurfaceType::Other(format_ltype_fallback(ty)),
            }
        }
        LType::Con(ident) => SurfaceType::TypeCon {
            package_id: Some(ident.pkg.clone()),
            module_name: Some(ident.module.clone()),
            name: ident.name.clone(),
            args: args
                .into_iter()
                .map(|a| ltype_to_surface(self_pkg_id, synonyms, a, depth + 1))
                .collect(),
        },
        LType::Var(v) if args.is_empty() => SurfaceType::TypeVar(v.clone()),
        _ => SurfaceType::Other(format_ltype_fallback(ty)),
    }
}

fn substitute_surface_vars(
    ty: &SurfaceType,
    subst: &BTreeMap<&str, SurfaceType>,
    depth: usize,
) -> SurfaceType {
    if subst.is_empty() || depth > MAX_DOWNGRADE_NESTING_DEPTH {
        return ty.clone();
    }
    match ty {
        SurfaceType::TypeVar(v) => subst.get(v.as_str()).cloned().unwrap_or_else(|| ty.clone()),
        SurfaceType::ContractId(inner) => {
            SurfaceType::ContractId(Box::new(substitute_surface_vars(inner, subst, depth + 1)))
        }
        SurfaceType::List(inner) => {
            SurfaceType::List(Box::new(substitute_surface_vars(inner, subst, depth + 1)))
        }
        SurfaceType::Optional(inner) => {
            SurfaceType::Optional(Box::new(substitute_surface_vars(inner, subst, depth + 1)))
        }
        SurfaceType::GenMap { key, value } => SurfaceType::GenMap {
            key: Box::new(substitute_surface_vars(key, subst, depth + 1)),
            value: Box::new(substitute_surface_vars(value, subst, depth + 1)),
        },
        SurfaceType::Tuple(elems) => SurfaceType::Tuple(
            elems
                .iter()
                .map(|e| substitute_surface_vars(e, subst, depth + 1))
                .collect(),
        ),
        SurfaceType::TypeCon {
            package_id,
            module_name,
            name,
            args,
        } => SurfaceType::TypeCon {
            package_id: package_id.clone(),
            module_name: module_name.clone(),
            name: name.clone(),
            args: args
                .iter()
                .map(|a| substitute_surface_vars(a, subst, depth + 1))
                .collect(),
        },
        SurfaceType::Arrow(a, b) => SurfaceType::Arrow(
            Box::new(substitute_surface_vars(a, subst, depth + 1)),
            Box::new(substitute_surface_vars(b, subst, depth + 1)),
        ),
        SurfaceType::Party
        | SurfaceType::Text
        | SurfaceType::Numeric(_)
        | SurfaceType::Int64
        | SurfaceType::Bool
        | SurfaceType::Date
        | SurfaceType::Timestamp
        | SurfaceType::Unit
        | SurfaceType::Other(_) => ty.clone(),
    }
}

/// Analyzes static downgrade risks between an older protobuf `Package` (`v1`) and a newer `Package` (`v2`).
///
/// This check is completely independent of [`crate::validate_upgrade`]; valid upgrades pass
/// `validate_upgrade` while still reporting downgrade advisories here.
pub fn analyze_downgrade_risk(
    old_pkg_id: &str,
    old_pkg: &Package,
    new_pkg_id: &str,
    new_pkg: &Package,
) -> Result<DowngradeRiskReport, TypeError> {
    let old_surface = SurfacePackage::from_package(old_pkg_id, old_pkg)?;
    let new_surface = SurfacePackage::from_package(new_pkg_id, new_pkg)?;
    Ok(analyze_surface_downgrade_risk(&old_surface, &new_surface))
}

/// Analyzes static downgrade risks across two loaded DAR archives by pairing every upgraded
/// non-utility package lineage (same package name, ordered by `PackageVersion` regardless of CLI
/// argument order).
pub fn analyze_dar_downgrade_risk(
    dar_a: &LoadedDar,
    dar_b: &LoadedDar,
) -> Result<Vec<DowngradeRiskReport>, TypeError> {
    let mut surfaces: BTreeMap<String, SurfacePackage> = BTreeMap::new();
    for dar in [dar_a, dar_b] {
        for (pkg_id, pkg) in &dar.packages {
            if !surfaces.contains_key(pkg_id) {
                surfaces.insert(pkg_id.clone(), SurfacePackage::from_package(pkg_id, pkg)?);
            }
        }
    }

    let mut by_name: BTreeMap<String, Vec<&SurfacePackage>> = BTreeMap::new();
    for surf in surfaces.values() {
        if surf.supports_upgrades() {
            by_name.entry(surf.name.clone()).or_default().push(surf);
        }
    }

    let mut reports = Vec::new();
    for lineage in by_name.values_mut() {
        lineage.sort_by(|a, b| {
            let va = PackageVersion::parse(&a.version);
            let vb = PackageVersion::parse(&b.version);
            (va, &a.version, &a.package_id).cmp(&(vb, &b.version, &b.package_id))
        });
        for pair in lineage.windows(2) {
            if let [past, present] = pair {
                reports.push(analyze_surface_downgrade_risk(past, present));
            }
        }
    }
    Ok(reports)
}

/// Analyzes static downgrade risks on in-memory [`SurfacePackage`] representations.
pub fn analyze_surface_downgrade_risk(
    old_pkg: &SurfacePackage,
    new_pkg: &SurfacePackage,
) -> DowngradeRiskReport {
    let mut analyzer = Analyzer {
        old_pkg,
        new_pkg,
        items: BTreeSet::new(),
        nesting_limit_reached: false,
    };
    analyzer.run();

    let downgrade_risks: Vec<DowngradeRiskItem> = analyzer.items.into_iter().collect();
    let summary =
        DowngradeRiskSummary::from_items(&downgrade_risks, analyzer.nesting_limit_reached);

    DowngradeRiskReport {
        old_package: old_pkg.descriptor(),
        new_package: new_pkg.descriptor(),
        downgrade_risks,
        summary,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TraversalMode {
    /// Inside a template payload record: added `Optional` fields report `ADDED_OPTIONAL_TEMPLATE_FIELD`.
    TemplateField,
    /// Inside a choice argument payload: added `Optional` fields report `ADDED_OPTIONAL_CHOICE_ARG_FIELD`.
    ChoiceArg,
    /// Inside a choice return value: report added Variant/Enum constructors used by choices.
    ChoiceReturnVariantOnly,
}

struct TraversalContext<'a> {
    mode: TraversalMode,
    current_module: &'a str,
    template: &'a str,
    choice: Option<&'a str>,
}

struct DatatypeTarget<'a> {
    mod_name: &'a str,
    dt_name: &'a str,
    type_args: &'a [SurfaceType],
}

struct Analyzer<'a> {
    old_pkg: &'a SurfacePackage,
    new_pkg: &'a SurfacePackage,
    items: BTreeSet<DowngradeRiskItem>,
    nesting_limit_reached: bool,
}

impl<'a> Analyzer<'a> {
    fn run(&mut self) {
        // Iterate deterministically over modules present in both old and new packages.
        for (mod_name, new_mod) in &self.new_pkg.modules {
            let Some(old_mod) = self.old_pkg.modules.get(mod_name) else {
                continue;
            };

            for (tmpl_name, new_tmpl) in &new_mod.templates {
                let Some(old_tmpl) = old_mod.templates.get(tmpl_name) else {
                    continue;
                };
                let fq_template = format!("{mod_name}:{tmpl_name}");

                // 1. Keyed template upgrade advisory (#9420).
                if old_tmpl.key_type.is_some() || new_tmpl.key_type.is_some() {
                    let key_desc = new_tmpl
                        .key_type
                        .as_ref()
                        .or(old_tmpl.key_type.as_ref())
                        .map(SurfaceType::display_daml);
                    self.items.insert(DowngradeRiskItem {
                        code: DowngradeRiskKind::KeyedTemplateUpgraded,
                        severity: DowngradeRiskSeverity::Medium,
                        package_name: self.new_pkg.name.clone(),
                        old_version: self.old_pkg.version.clone(),
                        new_version: self.new_pkg.version.clone(),
                        template: fq_template.clone(),
                        choice: None,
                        field_path: None,
                        field_type: key_desc,
                        constructor: None,
                        defined_in_type: Some(fq_template.clone()),
                        predicted_error_code: None,
                        message: format!(
                            "Keyed template {fq_template} is upgraded ({} -> {}); verify cold-restart PrepareSubmission key/package recovery without v1 dummy warming (#9420).",
                            self.old_pkg.version, self.new_pkg.version
                        ),
                        checklist: vec![
                            "Verify cold-restart restoration of lf_packages, package_names, and contract_key_hash indices without v1 dummy warming.".to_string(),
                            format!("Call POST /v2/interactive-submission/prepare on a v1-created {fq_template} contract immediately after vetting v{} and restarting.", self.new_pkg.version),
                            "Pin packageIdSelectionPreference or explicit package IDs if v1 and v2 keyed clients coexist.".to_string(),
                        ],
                    });
                }

                // 2. Template record fields (top-level + recursive nested records/containers/variants).
                let tmpl_ctx = TraversalContext {
                    mode: TraversalMode::TemplateField,
                    current_module: mod_name,
                    template: &fq_template,
                    choice: None,
                };
                let mut visiting = BTreeSet::new();
                self.visit_named_datatype(
                    &tmpl_ctx,
                    DatatypeTarget {
                        mod_name,
                        dt_name: tmpl_name,
                        type_args: &[],
                    },
                    "",
                    0,
                    &mut visiting,
                );

                // 3. Choice arguments and return types for choices present in both v1 and v2.
                for (choice_name, new_choice) in &new_tmpl.choices {
                    if !old_tmpl.choices.contains_key(choice_name) {
                        continue;
                    }
                    let arg_ctx = TraversalContext {
                        mode: TraversalMode::ChoiceArg,
                        current_module: mod_name,
                        template: &fq_template,
                        choice: Some(choice_name.as_str()),
                    };
                    let mut arg_visiting = BTreeSet::new();
                    self.visit_type(&arg_ctx, &new_choice.arg_type, "", 0, &mut arg_visiting);

                    let ret_ctx = TraversalContext {
                        mode: TraversalMode::ChoiceReturnVariantOnly,
                        current_module: mod_name,
                        template: &fq_template,
                        choice: Some(choice_name.as_str()),
                    };
                    let mut ret_visiting = BTreeSet::new();
                    self.visit_type(&ret_ctx, &new_choice.ret_type, "", 0, &mut ret_visiting);
                }
            }
        }
    }

    fn visit_type(
        &mut self,
        ctx: &TraversalContext<'_>,
        ty: &SurfaceType,
        path: &str,
        depth: usize,
        visiting: &mut BTreeSet<(String, String)>,
    ) {
        if depth >= MAX_DOWNGRADE_NESTING_DEPTH {
            self.nesting_limit_reached = true;
            return;
        }

        match ty {
            // [CANTON-NOTE: SEMANTICS] `ContractId T` is opaque at Daml-LF value translation time
            // (`ValueTranslator.scala`): translating a `ContractId` never inspects `T`'s payload
            // record, so recursing through `ContractId` would produce false positives and
            // self-referential template cycles.
            SurfaceType::ContractId(_)
            | SurfaceType::Party
            | SurfaceType::Text
            | SurfaceType::Numeric(_)
            | SurfaceType::Int64
            | SurfaceType::Bool
            | SurfaceType::Date
            | SurfaceType::Timestamp
            | SurfaceType::Unit
            | SurfaceType::TypeVar(_)
            | SurfaceType::Arrow(_, _)
            | SurfaceType::Other(_) => {}

            SurfaceType::Optional(inner) => {
                self.visit_type(ctx, inner, path, depth + 1, visiting);
            }
            SurfaceType::List(inner) => {
                let elem_path = append_suffix(path, "[]");
                self.visit_type(ctx, inner, &elem_path, depth + 1, visiting);
            }
            SurfaceType::GenMap { key, value } => {
                let key_path = append_suffix(path, "[key]");
                self.visit_type(ctx, key, &key_path, depth + 1, visiting);
                let val_path = append_suffix(path, "[value]");
                self.visit_type(ctx, value, &val_path, depth + 1, visiting);
            }
            SurfaceType::Tuple(elems) => {
                for (idx, elem) in elems.iter().enumerate() {
                    let elem_path = join_field(path, &format!("_{}", idx + 1));
                    self.visit_type(ctx, elem, &elem_path, depth + 1, visiting);
                }
            }
            SurfaceType::TypeCon {
                package_id,
                module_name,
                name,
                args,
            } => {
                let points_to_new_pkg = package_id.is_none()
                    || package_id.as_deref() == Some(self.new_pkg.package_id.as_str());
                let target_mod = module_name.as_deref().unwrap_or(ctx.current_module);

                if points_to_new_pkg
                    && self
                        .new_pkg
                        .modules
                        .get(target_mod)
                        .is_some_and(|m| m.data_types.contains_key(name))
                {
                    self.visit_named_datatype(
                        ctx,
                        DatatypeTarget {
                            mod_name: target_mod,
                            dt_name: name,
                            type_args: args,
                        },
                        path,
                        depth,
                        visiting,
                    );
                } else {
                    // External generic type constructor (e.g. `DA.Types:Tuple2`, `Either`):
                    // recurse into type arguments so nested user records inside tuples/eithers
                    // are still inspected.
                    let is_tuple = target_mod == "DA.Types" && name.starts_with("Tuple");
                    for (idx, arg) in args.iter().enumerate() {
                        let arg_path = if is_tuple {
                            join_field(path, &format!("_{}", idx + 1))
                        } else {
                            append_suffix(path, &format!("[{idx}]"))
                        };
                        self.visit_type(ctx, arg, &arg_path, depth + 1, visiting);
                    }
                }
            }
        }
    }

    fn visit_named_datatype(
        &mut self,
        ctx: &TraversalContext<'_>,
        target: DatatypeTarget<'_>,
        path: &str,
        depth: usize,
        visiting: &mut BTreeSet<(String, String)>,
    ) {
        let DatatypeTarget {
            mod_name,
            dt_name,
            type_args,
        } = target;
        if depth >= MAX_DOWNGRADE_NESTING_DEPTH {
            self.nesting_limit_reached = true;
            return;
        }

        // [CANTON-NOTE: INVARIANT] Track active DFS ancestors (not a global visited set) so two
        // sibling fields referencing the same upgraded nested record both report their distinct
        // paths (`left.extra`, `right.extra`), while self/mutual recursion terminates cleanly.
        let key = (mod_name.to_string(), dt_name.to_string());
        if !visiting.insert(key.clone()) {
            return;
        }

        let Some(new_dt) = self
            .new_pkg
            .modules
            .get(mod_name)
            .and_then(|m| m.data_types.get(dt_name))
        else {
            visiting.remove(&key);
            return;
        };

        let old_dt = self
            .old_pkg
            .modules
            .get(mod_name)
            .and_then(|m| m.data_types.get(dt_name));

        let mut subst = BTreeMap::new();
        for (param, arg) in new_dt.type_params.iter().zip(type_args.iter()) {
            subst.insert(param.as_str(), arg.clone());
        }

        let fq_type = format!("{mod_name}:{dt_name}");

        match (old_dt.map(|d| &d.kind), &new_dt.kind) {
            (Some(SurfaceDataKind::Record(old_fields)), SurfaceDataKind::Record(new_fields)) => {
                let old_names: BTreeSet<&str> =
                    old_fields.iter().map(|(n, _)| n.as_str()).collect();
                for (fname, ftype) in new_fields {
                    let resolved_ty = substitute_surface_vars(ftype, &subst, 0);
                    let child_path = join_field(path, fname);
                    if !old_names.contains(fname.as_str()) {
                        if matches!(resolved_ty, SurfaceType::Optional(_)) {
                            self.emit_added_optional(ctx, &fq_type, &child_path, &resolved_ty);
                        }
                    } else {
                        let child_ctx = TraversalContext {
                            current_module: mod_name,
                            ..*ctx
                        };
                        self.visit_type(&child_ctx, &resolved_ty, &child_path, depth + 1, visiting);
                    }
                }
            }
            (Some(SurfaceDataKind::Variant(old_cons)), SurfaceDataKind::Variant(new_cons)) => {
                let old_names: BTreeSet<&str> = old_cons.iter().map(|(n, _)| n.as_str()).collect();
                for (con_name, con_ty) in new_cons {
                    if !old_names.contains(con_name.as_str()) {
                        self.emit_added_constructor(ctx, &fq_type, path, con_name, "Variant");
                    } else {
                        let resolved_ty = substitute_surface_vars(con_ty, &subst, 0);
                        let variant_path = join_variant(path, con_name);
                        let child_ctx = TraversalContext {
                            current_module: mod_name,
                            ..*ctx
                        };
                        self.visit_type(
                            &child_ctx,
                            &resolved_ty,
                            &variant_path,
                            depth + 1,
                            visiting,
                        );
                    }
                }
            }
            (Some(SurfaceDataKind::Enum(old_cons)), SurfaceDataKind::Enum(new_cons)) => {
                let old_names: BTreeSet<&str> = old_cons.iter().map(String::as_str).collect();
                for con_name in new_cons {
                    if !old_names.contains(con_name.as_str()) {
                        self.emit_added_constructor(ctx, &fq_type, path, con_name, "Enum");
                    }
                }
            }
            // If the datatype is brand-new in v2 (or unchanged variety mismatch), still traverse
            // into its fields/constructors so nested upgraded types are not missed.
            (None, SurfaceDataKind::Record(new_fields)) => {
                for (fname, ftype) in new_fields {
                    let resolved_ty = substitute_surface_vars(ftype, &subst, 0);
                    let child_path = join_field(path, fname);
                    let child_ctx = TraversalContext {
                        current_module: mod_name,
                        ..*ctx
                    };
                    self.visit_type(&child_ctx, &resolved_ty, &child_path, depth + 1, visiting);
                }
            }
            (None, SurfaceDataKind::Variant(new_cons)) => {
                for (con_name, con_ty) in new_cons {
                    let resolved_ty = substitute_surface_vars(con_ty, &subst, 0);
                    let variant_path = join_variant(path, con_name);
                    let child_ctx = TraversalContext {
                        current_module: mod_name,
                        ..*ctx
                    };
                    self.visit_type(&child_ctx, &resolved_ty, &variant_path, depth + 1, visiting);
                }
            }
            _ => {}
        }

        visiting.remove(&key);
    }

    fn emit_added_optional(
        &mut self,
        ctx: &TraversalContext<'_>,
        defined_in_type: &str,
        field_path: &str,
        field_ty: &SurfaceType,
    ) {
        let code = match ctx.mode {
            TraversalMode::TemplateField => DowngradeRiskKind::AddedOptionalTemplateField,
            TraversalMode::ChoiceArg => DowngradeRiskKind::AddedOptionalChoiceArgField,
            TraversalMode::ChoiceReturnVariantOnly => return,
        };
        let type_str = field_ty.display_daml();
        let target_desc = match ctx.choice {
            Some(ch) => format!("choice {}:{ch} argument field '{field_path}'", ctx.template),
            None => format!("template {} field '{field_path}'", ctx.template),
        };
        self.items.insert(DowngradeRiskItem {
            code,
            severity: DowngradeRiskSeverity::High,
            package_name: self.new_pkg.name.clone(),
            old_version: self.old_pkg.version.clone(),
            new_version: self.new_pkg.version.clone(),
            template: ctx.template.to_string(),
            choice: ctx.choice.map(str::to_string),
            field_path: Some(field_path.to_string()),
            field_type: Some(type_str.clone()),
            constructor: None,
            defined_in_type: Some(defined_in_type.to_string()),
            predicted_error_code: Some(PREDICTED_UPGRADE_TRANSLATION_ERROR.to_string()),
            message: format!(
                "Added Optional field on {target_desc} ({type_str}, defined in {defined_in_type}): populating Some(_) in v{} will fail downgrade to v{} with {PREDICTED_UPGRADE_TRANSLATION_ERROR}.",
                self.new_pkg.version, self.old_pkg.version
            ),
            checklist: Vec::new(),
        });
    }

    fn emit_added_constructor(
        &mut self,
        ctx: &TraversalContext<'_>,
        defined_in_type: &str,
        path: &str,
        constructor: &str,
        variety: &str,
    ) {
        let location = match (ctx.choice, path.is_empty()) {
            (Some(ch), false) => format!("choice {}:{ch} path '{path}'", ctx.template),
            (Some(ch), true) => format!("choice {}:{ch}", ctx.template),
            (None, false) => format!("template {} path '{path}'", ctx.template),
            (None, true) => format!("template {}", ctx.template),
        };
        self.items.insert(DowngradeRiskItem {
            code: DowngradeRiskKind::AddedVariantOrEnumConstructor,
            severity: DowngradeRiskSeverity::High,
            package_name: self.new_pkg.name.clone(),
            old_version: self.old_pkg.version.clone(),
            new_version: self.new_pkg.version.clone(),
            template: ctx.template.to_string(),
            choice: ctx.choice.map(str::to_string),
            field_path: (!path.is_empty()).then(|| path.to_string()),
            field_type: Some(variety.to_string()),
            constructor: Some(constructor.to_string()),
            defined_in_type: Some(defined_in_type.to_string()),
            predicted_error_code: Some(PREDICTED_UPGRADE_TRANSLATION_ERROR.to_string()),
            message: format!(
                "Added {variety} constructor '{constructor}' on {defined_in_type} reachable from {location}: values using '{constructor}' in v{} will fail downgrade to v{} with {PREDICTED_UPGRADE_TRANSLATION_ERROR}.",
                self.new_pkg.version, self.old_pkg.version
            ),
            checklist: Vec::new(),
        });
    }
}

fn join_field(base: &str, field: &str) -> String {
    if base.is_empty() {
        field.to_string()
    } else {
        format!("{base}.{field}")
    }
}

fn join_variant(base: &str, con: &str) -> String {
    if base.is_empty() {
        con.to_string()
    } else {
        format!("{base}::{con}")
    }
}

fn append_suffix(base: &str, suffix: &str) -> String {
    if base.is_empty() {
        suffix.to_string()
    } else {
        format!("{base}{suffix}")
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn load_upgrade_fixture(name: &str) -> LoadedDar {
        crate::load_dar_file(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../tests/oracle/upgrade")
                .join(name),
        )
        .expect("upgrade fixture dar")
    }

    fn load_sdx006_fixture(dir: &str) -> LoadedDar {
        crate::load_dar_file(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../contracts/fixtures")
                .join(dir)
                .join("target/sdx006-pkg.dar"),
        )
        .expect("sdx006 fixture dar")
    }

    fn record_dt(fields: Vec<(&str, SurfaceType)>) -> SurfaceDataType {
        SurfaceDataType {
            serializable: true,
            type_params: Vec::new(),
            kind: SurfaceDataKind::Record(
                fields
                    .into_iter()
                    .map(|(n, ty)| (n.to_string(), ty))
                    .collect(),
            ),
        }
    }

    fn local_con(name: &str) -> SurfaceType {
        SurfaceType::TypeCon {
            package_id: None,
            module_name: Some("Main".to_string()),
            name: name.to_string(),
            args: Vec::new(),
        }
    }

    #[test]
    fn real_upgrade_fixture_detects_added_optional_template_field() {
        let v1_dar = load_upgrade_fixture("upg-1.0.0.dar");
        let v2_dar = load_upgrade_fixture("upg-2.0.0.dar");

        let v1_id = &v1_dar.archive.main_package_id;
        let v2_id = &v2_dar.archive.main_package_id;
        let report = analyze_downgrade_risk(
            v1_id,
            &v1_dar.packages[v1_id],
            v2_id,
            &v2_dar.packages[v2_id],
        )
        .expect("analyze");

        assert_eq!(report.old_package.name, "upg");
        assert_eq!(report.old_package.version, "1.0.0");
        assert_eq!(report.new_package.name, "upg");
        assert_eq!(report.new_package.version, "2.0.0");
        assert_eq!(report.summary.total_risks, 1);
        assert_eq!(report.summary.high_count, 1);
        assert_eq!(report.summary.medium_count, 0);
        assert!(!report.summary.nesting_limit_reached);

        let risk = &report.downgrade_risks[0];
        assert_eq!(risk.code, DowngradeRiskKind::AddedOptionalTemplateField);
        assert_eq!(risk.template, "Main:Account");
        assert_eq!(risk.field_path.as_deref(), Some("note"));
        assert_eq!(risk.field_type.as_deref(), Some("Optional Text"));
        assert_eq!(
            risk.predicted_error_code.as_deref(),
            Some(PREDICTED_UPGRADE_TRANSLATION_ERROR)
        );

        // DAR-level pairing should work regardless of argument order.
        let forward = analyze_dar_downgrade_risk(&v1_dar, &v2_dar).expect("forward");
        let reverse = analyze_dar_downgrade_risk(&v2_dar, &v1_dar).expect("reverse");
        assert_eq!(forward, reverse);
        assert_eq!(forward.len(), 1);
        assert_eq!(forward[0], report);
    }

    #[test]
    fn real_keyed_fixture_detects_keyed_template_and_added_optional() {
        let v1_dar = load_sdx006_fixture("sdx006-v1");
        let v2_dar = load_sdx006_fixture("sdx006-v2");

        let reports = analyze_dar_downgrade_risk(&v1_dar, &v2_dar).expect("analyze keyed dar");
        assert_eq!(reports.len(), 1);
        let report = &reports[0];

        assert!(report.downgrade_risks.iter().any(|r| {
            r.code == DowngradeRiskKind::AddedOptionalTemplateField
                && r.template == "Main:Vault"
                && r.field_path.as_deref() == Some("note")
        }));
        let keyed = report
            .downgrade_risks
            .iter()
            .find(|r| r.code == DowngradeRiskKind::KeyedTemplateUpgraded)
            .expect("keyed template risk");
        assert_eq!(keyed.template, "Main:Vault");
        assert_eq!(keyed.severity, DowngradeRiskSeverity::Medium);
        assert!(!keyed.checklist.is_empty());
    }

    #[test]
    fn synthetic_nested_record_optional_in_containers_and_siblings() {
        // Covers DG2-06 and NC-DG2-03: nested records directly, in List, GenMap, Optional, and
        // two sibling fields referencing the same upgraded nested record.
        let mut old_mod = SurfaceModule::default();
        old_mod.data_types.insert(
            "Meta".to_string(),
            record_dt(vec![("tag", SurfaceType::Text)]),
        );
        old_mod.data_types.insert(
            "Order".to_string(),
            record_dt(vec![
                ("owner", SurfaceType::Party),
                ("primary", local_con("Meta")),
                ("backup", local_con("Meta")),
                ("items", SurfaceType::List(Box::new(local_con("Meta")))),
                (
                    "byKey",
                    SurfaceType::GenMap {
                        key: Box::new(SurfaceType::Text),
                        value: Box::new(local_con("Meta")),
                    },
                ),
                (
                    "maybeMeta",
                    SurfaceType::Optional(Box::new(local_con("Meta"))),
                ),
            ]),
        );
        old_mod
            .templates
            .insert("Order".to_string(), SurfaceTemplate::default());

        let mut new_mod = old_mod.clone();
        new_mod.data_types.insert(
            "Meta".to_string(),
            record_dt(vec![
                ("tag", SurfaceType::Text),
                (
                    "extraNote",
                    SurfaceType::Optional(Box::new(SurfaceType::Text)),
                ),
            ]),
        );

        let old_pkg = SurfacePackage {
            package_id: "pkg-v1".to_string(),
            name: "orders".to_string(),
            version: "1.0.0".to_string(),
            modules: BTreeMap::from([("Main".to_string(), old_mod)]),
        };
        let new_pkg = SurfacePackage {
            package_id: "pkg-v2".to_string(),
            name: "orders".to_string(),
            version: "2.0.0".to_string(),
            modules: BTreeMap::from([("Main".to_string(), new_mod)]),
        };

        let report = analyze_surface_downgrade_risk(&old_pkg, &new_pkg);
        let paths: BTreeSet<&str> = report
            .downgrade_risks
            .iter()
            .filter(|r| r.code == DowngradeRiskKind::AddedOptionalTemplateField)
            .filter_map(|r| r.field_path.as_deref())
            .collect();

        assert_eq!(
            paths,
            BTreeSet::from([
                "primary.extraNote",
                "backup.extraNote",
                "items[].extraNote",
                "byKey[value].extraNote",
                "maybeMeta.extraNote",
            ])
        );
        assert!(report
            .downgrade_risks
            .iter()
            .all(|r| r.defined_in_type.as_deref() == Some("Main:Meta")));
    }

    #[test]
    fn synthetic_choice_arg_optional_and_nested_choice_arg() {
        let mut old_mod = SurfaceModule::default();
        old_mod.data_types.insert(
            "Account".to_string(),
            record_dt(vec![("owner", SurfaceType::Party)]),
        );
        old_mod.data_types.insert(
            "AuditInfo".to_string(),
            record_dt(vec![("actor", SurfaceType::Party)]),
        );
        old_mod.data_types.insert(
            "Transfer".to_string(),
            record_dt(vec![
                ("recipient", SurfaceType::Party),
                ("audit", local_con("AuditInfo")),
            ]),
        );
        old_mod.templates.insert(
            "Account".to_string(),
            SurfaceTemplate {
                choices: BTreeMap::from([(
                    "Transfer".to_string(),
                    SurfaceChoice {
                        arg_type: local_con("Transfer"),
                        ret_type: SurfaceType::Unit,
                    },
                )]),
                key_type: None,
            },
        );

        let mut new_mod = old_mod.clone();
        new_mod.data_types.insert(
            "AuditInfo".to_string(),
            record_dt(vec![
                ("actor", SurfaceType::Party),
                ("reason", SurfaceType::Optional(Box::new(SurfaceType::Text))),
            ]),
        );
        new_mod.data_types.insert(
            "Transfer".to_string(),
            record_dt(vec![
                ("recipient", SurfaceType::Party),
                ("audit", local_con("AuditInfo")),
                ("memo", SurfaceType::Optional(Box::new(SurfaceType::Text))),
            ]),
        );

        let old_pkg = SurfacePackage {
            package_id: "v1".to_string(),
            name: "bank".to_string(),
            version: "1.0.0".to_string(),
            modules: BTreeMap::from([("Main".to_string(), old_mod)]),
        };
        let new_pkg = SurfacePackage {
            package_id: "v2".to_string(),
            name: "bank".to_string(),
            version: "2.0.0".to_string(),
            modules: BTreeMap::from([("Main".to_string(), new_mod)]),
        };

        let report = analyze_surface_downgrade_risk(&old_pkg, &new_pkg);
        let choice_fields: BTreeSet<(&str, &str)> = report
            .downgrade_risks
            .iter()
            .filter(|r| r.code == DowngradeRiskKind::AddedOptionalChoiceArgField)
            .map(|r| {
                (
                    r.choice.as_deref().expect("choice"),
                    r.field_path.as_deref().expect("field_path"),
                )
            })
            .collect();

        assert_eq!(
            choice_fields,
            BTreeSet::from([("Transfer", "memo"), ("Transfer", "audit.reason")])
        );
    }

    #[test]
    fn synthetic_variant_and_enum_added_constructors_and_variant_payload_nesting() {
        let mut old_mod = SurfaceModule::default();
        old_mod.data_types.insert(
            "Color".to_string(),
            SurfaceDataType {
                serializable: true,
                type_params: Vec::new(),
                kind: SurfaceDataKind::Enum(vec!["Red".to_string(), "Blue".to_string()]),
            },
        );
        old_mod.data_types.insert(
            "Detail".to_string(),
            record_dt(vec![("code", SurfaceType::Int64)]),
        );
        old_mod.data_types.insert(
            "Status".to_string(),
            SurfaceDataType {
                serializable: true,
                type_params: Vec::new(),
                kind: SurfaceDataKind::Variant(vec![
                    ("Open".to_string(), SurfaceType::Unit),
                    ("Detailed".to_string(), local_con("Detail")),
                ]),
            },
        );
        old_mod.data_types.insert(
            "Ticket".to_string(),
            record_dt(vec![
                ("owner", SurfaceType::Party),
                ("status", local_con("Status")),
            ]),
        );
        old_mod.data_types.insert(
            "Repaint".to_string(),
            record_dt(vec![("color", local_con("Color"))]),
        );
        old_mod.templates.insert(
            "Ticket".to_string(),
            SurfaceTemplate {
                choices: BTreeMap::from([(
                    "Repaint".to_string(),
                    SurfaceChoice {
                        arg_type: local_con("Repaint"),
                        ret_type: SurfaceType::Unit,
                    },
                )]),
                key_type: Some(SurfaceType::Party),
            },
        );

        let mut new_mod = old_mod.clone();
        new_mod.data_types.insert(
            "Color".to_string(),
            SurfaceDataType {
                serializable: true,
                type_params: Vec::new(),
                kind: SurfaceDataKind::Enum(vec![
                    "Red".to_string(),
                    "Blue".to_string(),
                    "Green".to_string(),
                ]),
            },
        );
        new_mod.data_types.insert(
            "Detail".to_string(),
            record_dt(vec![
                ("code", SurfaceType::Int64),
                ("hint", SurfaceType::Optional(Box::new(SurfaceType::Text))),
            ]),
        );
        new_mod.data_types.insert(
            "Status".to_string(),
            SurfaceDataType {
                serializable: true,
                type_params: Vec::new(),
                kind: SurfaceDataKind::Variant(vec![
                    ("Open".to_string(), SurfaceType::Unit),
                    ("Detailed".to_string(), local_con("Detail")),
                    ("Cancelled".to_string(), SurfaceType::Text),
                ]),
            },
        );

        let old_pkg = SurfacePackage {
            package_id: "v1".to_string(),
            name: "tickets".to_string(),
            version: "1.0.0".to_string(),
            modules: BTreeMap::from([("Main".to_string(), old_mod)]),
        };
        let new_pkg = SurfacePackage {
            package_id: "v2".to_string(),
            name: "tickets".to_string(),
            version: "2.0.0".to_string(),
            modules: BTreeMap::from([("Main".to_string(), new_mod)]),
        };

        let report = analyze_surface_downgrade_risk(&old_pkg, &new_pkg);

        // Added Variant constructor on template field
        assert!(report.downgrade_risks.iter().any(|r| {
            r.code == DowngradeRiskKind::AddedVariantOrEnumConstructor
                && r.choice.is_none()
                && r.field_path.as_deref() == Some("status")
                && r.constructor.as_deref() == Some("Cancelled")
        }));
        // Added Optional field inside existing Variant payload record
        assert!(report.downgrade_risks.iter().any(|r| {
            r.code == DowngradeRiskKind::AddedOptionalTemplateField
                && r.field_path.as_deref() == Some("status::Detailed.hint")
        }));
        // Added Enum constructor on choice argument
        assert!(report.downgrade_risks.iter().any(|r| {
            r.code == DowngradeRiskKind::AddedVariantOrEnumConstructor
                && r.choice.as_deref() == Some("Repaint")
                && r.field_path.as_deref() == Some("color")
                && r.constructor.as_deref() == Some("Green")
        }));
        // Keyed template advisory
        assert!(report.downgrade_risks.iter().any(|r| {
            r.code == DowngradeRiskKind::KeyedTemplateUpgraded && r.template == "Main:Ticket"
        }));
    }

    #[test]
    fn cycle_guard_and_max_nesting_depth_terminate_cleanly() {
        // 1. Direct recursive cycle `Node -> Optional Node` terminates via cycle guard (not depth).
        let mut old_cycle = SurfaceModule::default();
        old_cycle.data_types.insert(
            "Node".to_string(),
            record_dt(vec![
                ("val", SurfaceType::Int64),
                ("next", SurfaceType::Optional(Box::new(local_con("Node")))),
            ]),
        );
        old_cycle.data_types.insert(
            "Tree".to_string(),
            record_dt(vec![("root", local_con("Node"))]),
        );
        old_cycle
            .templates
            .insert("Tree".to_string(), SurfaceTemplate::default());

        let mut new_cycle = old_cycle.clone();
        new_cycle.data_types.insert(
            "Node".to_string(),
            record_dt(vec![
                ("val", SurfaceType::Int64),
                ("next", SurfaceType::Optional(Box::new(local_con("Node")))),
                ("label", SurfaceType::Optional(Box::new(SurfaceType::Text))),
            ]),
        );

        let cycle_report = analyze_surface_downgrade_risk(
            &SurfacePackage {
                package_id: "c1".to_string(),
                name: "cycle".to_string(),
                version: "1.0.0".to_string(),
                modules: BTreeMap::from([("Main".to_string(), old_cycle)]),
            },
            &SurfacePackage {
                package_id: "c2".to_string(),
                name: "cycle".to_string(),
                version: "2.0.0".to_string(),
                modules: BTreeMap::from([("Main".to_string(), new_cycle)]),
            },
        );
        assert!(!cycle_report.summary.nesting_limit_reached);
        assert_eq!(cycle_report.downgrade_risks.len(), 1);
        assert_eq!(
            cycle_report.downgrade_risks[0].field_path.as_deref(),
            Some("root.label")
        );

        // 2. Non-cyclic chain of 105 distinct records hits `MAX_DOWNGRADE_NESTING_DEPTH = 100`.
        let mut old_deep = SurfaceModule::default();
        let chain_len = MAX_DOWNGRADE_NESTING_DEPTH + 5;
        for i in 0..chain_len {
            let next_ty = if i + 1 < chain_len {
                local_con(&format!("R{}", i + 1))
            } else {
                SurfaceType::Text
            };
            old_deep
                .data_types
                .insert(format!("R{i}"), record_dt(vec![("child", next_ty)]));
        }
        old_deep
            .templates
            .insert("R0".to_string(), SurfaceTemplate::default());

        let mut new_deep = old_deep.clone();
        new_deep.data_types.insert(
            format!("R{}", chain_len - 1),
            record_dt(vec![
                ("child", SurfaceType::Text),
                (
                    "tooDeep",
                    SurfaceType::Optional(Box::new(SurfaceType::Text)),
                ),
            ]),
        );

        let deep_report = analyze_surface_downgrade_risk(
            &SurfacePackage {
                package_id: "d1".to_string(),
                name: "deep".to_string(),
                version: "1.0.0".to_string(),
                modules: BTreeMap::from([("Main".to_string(), old_deep)]),
            },
            &SurfacePackage {
                package_id: "d2".to_string(),
                name: "deep".to_string(),
                version: "2.0.0".to_string(),
                modules: BTreeMap::from([("Main".to_string(), new_deep)]),
            },
        );
        assert!(deep_report.summary.nesting_limit_reached);
        assert!(deep_report.downgrade_risks.is_empty());
    }

    #[test]
    fn polymorphic_wrapper_tuple2_and_opaque_contract_id_semantics() {
        let mut old_mod = SurfaceModule::default();
        old_mod.data_types.insert(
            "Meta".to_string(),
            record_dt(vec![("code", SurfaceType::Text)]),
        );
        old_mod.data_types.insert(
            "Wrapper".to_string(),
            SurfaceDataType {
                serializable: true,
                type_params: vec!["a".to_string()],
                kind: SurfaceDataKind::Record(vec![(
                    "inner".to_string(),
                    SurfaceType::TypeVar("a".to_string()),
                )]),
            },
        );
        old_mod.data_types.insert(
            "Child".to_string(),
            record_dt(vec![("owner", SurfaceType::Party)]),
        );
        old_mod
            .templates
            .insert("Child".to_string(), SurfaceTemplate::default());
        old_mod.data_types.insert(
            "Parent".to_string(),
            record_dt(vec![
                ("owner", SurfaceType::Party),
                (
                    "wrapped",
                    SurfaceType::TypeCon {
                        package_id: None,
                        module_name: Some("Main".to_string()),
                        name: "Wrapper".to_string(),
                        args: vec![local_con("Meta")],
                    },
                ),
                (
                    "pair",
                    SurfaceType::TypeCon {
                        package_id: Some("daml-stdlib".to_string()),
                        module_name: Some("DA.Types".to_string()),
                        name: "Tuple2".to_string(),
                        args: vec![SurfaceType::Text, local_con("Meta")],
                    },
                ),
                (
                    "childCid",
                    SurfaceType::ContractId(Box::new(local_con("Child"))),
                ),
            ]),
        );
        old_mod
            .templates
            .insert("Parent".to_string(), SurfaceTemplate::default());

        let mut new_mod = old_mod.clone();
        new_mod.data_types.insert(
            "Meta".to_string(),
            record_dt(vec![
                ("code", SurfaceType::Text),
                ("extra", SurfaceType::Optional(Box::new(SurfaceType::Text))),
            ]),
        );
        new_mod.data_types.insert(
            "Wrapper".to_string(),
            SurfaceDataType {
                serializable: true,
                type_params: vec!["a".to_string()],
                kind: SurfaceDataKind::Record(vec![
                    ("inner".to_string(), SurfaceType::TypeVar("a".to_string())),
                    (
                        "tag".to_string(),
                        SurfaceType::Optional(Box::new(SurfaceType::Text)),
                    ),
                ]),
            },
        );
        new_mod.data_types.insert(
            "Child".to_string(),
            record_dt(vec![
                ("owner", SurfaceType::Party),
                (
                    "childMemo",
                    SurfaceType::Optional(Box::new(SurfaceType::Text)),
                ),
            ]),
        );

        let report = analyze_surface_downgrade_risk(
            &SurfacePackage {
                package_id: "p1".to_string(),
                name: "poly".to_string(),
                version: "1.0.0".to_string(),
                modules: BTreeMap::from([("Main".to_string(), old_mod)]),
            },
            &SurfacePackage {
                package_id: "p2".to_string(),
                name: "poly".to_string(),
                version: "2.0.0".to_string(),
                modules: BTreeMap::from([("Main".to_string(), new_mod)]),
            },
        );

        let parent_paths: BTreeSet<&str> = report
            .downgrade_risks
            .iter()
            .filter(|r| r.template == "Main:Parent")
            .filter_map(|r| r.field_path.as_deref())
            .collect();
        // `ContractId Child` is opaque and must NOT leak `childCid.childMemo` into `Main:Parent`.
        assert_eq!(
            parent_paths,
            BTreeSet::from(["wrapped.tag", "wrapped.inner.extra", "pair._2.extra"])
        );

        let child_paths: BTreeSet<&str> = report
            .downgrade_risks
            .iter()
            .filter(|r| r.template == "Main:Child")
            .filter_map(|r| r.field_path.as_deref())
            .collect();
        assert_eq!(child_paths, BTreeSet::from(["childMemo"]));
    }
}
