//! Complete Daml-LF 2 `Script a` discovery and linear-time glob filtering (`S-SIM-008`, `TE-A3`).

use std::collections::{BTreeSet, HashMap};

use lf_archive::proto::daml_lf_2::{
    self, package::ImportsSum, r#type::Sum as TypeSum,
    self_or_imported_package_id::Sum as PkgRefSum, Package, Type,
};
use lf_archive::{resolve_interned_dotted_name, resolve_interned_string, LoadedDar};
use thiserror::Error;

/// Maximum recursion depth when resolving interned types, curried applications, and type synonyms.
const MAX_TYPE_DEPTH: usize = 128;

/// Errors returned while discovering `Script a` definitions in a DAR package.
#[derive(Debug, Error)]
pub enum DiscoverError {
    #[error("main package '{0}' missing from loaded DAR")]
    MissingMainPackage(String),
    #[error("failed to decode Daml-LF metadata in package '{package_id}': {detail}")]
    Decode { package_id: String, detail: String },
}

/// Errors returned when compiling an invalid `--match` glob pattern.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum GlobError {
    #[error("glob pattern must not be empty")]
    Empty,
    #[error("invalid glob pattern '{pattern}': {detail}")]
    Syntax { pattern: String, detail: String },
}

/// Discovers every top-level value of type `Script a` in the DAR's main package (`TE-A3`).
///
/// [CANTON-NOTE: SEMANTICS] Inspects ONLY `dar.archive.main_package_id` (never dependency packages
/// such as `daml-script`), traversing every module including nested dotted submodules (`Sub.Mod`).
/// Matches concrete `Script a` (applied to exactly 1 type argument) from `Daml.Script` or
/// `Daml.Script.*` (including `Daml.Script.Internal.LowLevel:Script`) and expands type synonyms;
/// strictly excludes non-`Script` values, functions (`a -> Script b`), unapplied `Script`,
/// polymorphic `forall a. Script a`, and compiler-generated `$`-prefixed symbols.
pub fn discover_scripts(dar: &LoadedDar) -> Result<BTreeSet<String>, DiscoverError> {
    let main_id = &dar.archive.main_package_id;
    let main_pkg = dar
        .packages
        .get(main_id)
        .ok_or_else(|| DiscoverError::MissingMainPackage(main_id.clone()))?;
    discover_scripts_in_package(main_id, main_pkg, &dar.packages)
}

/// Discovers all top-level `Script a` definitions inside `pkg`, resolving cross-package type
/// synonyms via `all_packages`.
pub fn discover_scripts_in_package(
    pkg_id: &str,
    pkg: &Package,
    all_packages: &HashMap<String, Package>,
) -> Result<BTreeSet<String>, DiscoverError> {
    let mut discovered = BTreeSet::new();
    for module in &pkg.modules {
        let mod_name = resolve_interned_dotted_name(pkg, module.name_interned_dname, "Module.name")
            .map_err(|e| DiscoverError::Decode {
                package_id: pkg_id.to_string(),
                detail: e.to_string(),
            })?;
        for def_val in &module.values {
            let Some(named) = &def_val.name_with_type else {
                continue;
            };
            let val_name =
                resolve_interned_dotted_name(pkg, named.name_interned_dname, "DefValue.name")
                    .map_err(|e| DiscoverError::Decode {
                        package_id: pkg_id.to_string(),
                        detail: e.to_string(),
                    })?;
            // Compiler-generated Daml-LF helper/dictionary symbols start with '$'.
            if val_name.starts_with('$') {
                continue;
            }
            let Some(ty) = named.r#type.as_ref() else {
                continue;
            };
            if is_script_type(pkg_id, pkg, all_packages, ty, 0, 0)? {
                discovered.insert(format!("{mod_name}:{val_name}"));
            }
        }
    }
    Ok(discovered)
}

fn is_script_module(mod_name: &str) -> bool {
    mod_name == "Daml.Script" || mod_name.starts_with("Daml.Script.")
}

fn is_script_type(
    pkg_id: &str,
    pkg: &Package,
    all_packages: &HashMap<String, Package>,
    ty: &Type,
    extra_args: usize,
    depth: usize,
) -> Result<bool, DiscoverError> {
    if depth > MAX_TYPE_DEPTH {
        return Ok(false);
    }
    match ty.sum.as_ref() {
        Some(TypeSum::InternedType(idx)) => {
            let target = usize::try_from(*idx)
                .ok()
                .and_then(|i| pkg.interned_types.get(i))
                .ok_or_else(|| DiscoverError::Decode {
                    package_id: pkg_id.to_string(),
                    detail: format!("invalid interned type index {idx}"),
                })?;
            is_script_type(pkg_id, pkg, all_packages, target, extra_args, depth + 1)
        }
        Some(TypeSum::Tapp(tapp)) => {
            let Some(lhs) = tapp.lhs.as_deref() else {
                return Ok(false);
            };
            is_script_type(
                pkg_id,
                pkg,
                all_packages,
                lhs,
                extra_args.saturating_add(1),
                depth + 1,
            )
        }
        Some(TypeSum::Con(con)) => {
            let total_args = con.args.len().saturating_add(extra_args);
            if total_args != 1 {
                return Ok(false);
            }
            let Some(tc) = con.tycon.as_ref() else {
                return Ok(false);
            };
            let Some(m) = tc.module.as_ref() else {
                return Ok(false);
            };
            let mod_name =
                resolve_interned_dotted_name(pkg, m.module_name_interned_dname, "ModuleId.name")
                    .map_err(|e| DiscoverError::Decode {
                        package_id: pkg_id.to_string(),
                        detail: e.to_string(),
                    })?;
            let tycon_name =
                resolve_interned_dotted_name(pkg, tc.name_interned_dname, "TypeConId.name")
                    .map_err(|e| DiscoverError::Decode {
                        package_id: pkg_id.to_string(),
                        detail: e.to_string(),
                    })?;
            Ok(tycon_name == "Script" && is_script_module(&mod_name))
        }
        Some(TypeSum::Syn(syn)) => {
            expand_syn_is_script(pkg_id, pkg, all_packages, syn, extra_args, depth)
        }
        // Explicitly reject `Builtin` (including `Arrow`), `Forall`, `Var`, `Nat`, `Struct`, and empty types.
        Some(
            TypeSum::Builtin(_)
            | TypeSum::Forall(_)
            | TypeSum::Var(_)
            | TypeSum::Nat(_)
            | TypeSum::Struct(_),
        )
        | None => Ok(false),
    }
}

fn expand_syn_is_script(
    pkg_id: &str,
    pkg: &Package,
    all_packages: &HashMap<String, Package>,
    syn: &daml_lf_2::r#type::Syn,
    extra_args: usize,
    depth: usize,
) -> Result<bool, DiscoverError> {
    let Some(ts) = syn.tysyn.as_ref() else {
        return Ok(false);
    };
    let Some(m) = ts.module.as_ref() else {
        return Ok(false);
    };
    let target_pkg_id = resolve_pkg_ref(pkg_id, pkg, m.package_id.as_ref())?;
    let target_mod =
        resolve_interned_dotted_name(pkg, m.module_name_interned_dname, "TypeSynId.mod").map_err(
            |e| DiscoverError::Decode {
                package_id: pkg_id.to_string(),
                detail: e.to_string(),
            },
        )?;
    let target_name = resolve_interned_dotted_name(pkg, ts.name_interned_dname, "TypeSynId.name")
        .map_err(|e| DiscoverError::Decode {
        package_id: pkg_id.to_string(),
        detail: e.to_string(),
    })?;

    let target_pkg = if target_pkg_id == pkg_id {
        pkg
    } else if let Some(found) = all_packages.get(&target_pkg_id) {
        found
    } else {
        return Ok(false);
    };

    for module in &target_pkg.modules {
        let mname =
            resolve_interned_dotted_name(target_pkg, module.name_interned_dname, "Module.name")
                .map_err(|e| DiscoverError::Decode {
                    package_id: target_pkg_id.clone(),
                    detail: e.to_string(),
                })?;
        if mname != target_mod {
            continue;
        }
        for def_syn in &module.synonyms {
            let sname = resolve_interned_dotted_name(
                target_pkg,
                def_syn.name_interned_dname,
                "DefTypeSyn.name",
            )
            .map_err(|e| DiscoverError::Decode {
                package_id: target_pkg_id.clone(),
                detail: e.to_string(),
            })?;
            if sname != target_name {
                continue;
            }
            let Some(body) = def_syn.r#type.as_ref() else {
                return Ok(false);
            };
            // Handle direct identity / variable synonyms (`type Id a = a`) by substituting `syn.args[i]`.
            if let Some(deref) = deref_interned_type(target_pkg, body, depth) {
                if let Some(TypeSum::Var(var)) = deref.sum.as_ref() {
                    let var_name =
                        resolve_interned_string(target_pkg, var.var_interned_str, "Type.Var")
                            .map_err(|e| DiscoverError::Decode {
                                package_id: target_pkg_id.clone(),
                                detail: e.to_string(),
                            })?;
                    for (idx, param) in def_syn.params.iter().enumerate() {
                        let pname = resolve_interned_string(
                            target_pkg,
                            param.var_interned_str,
                            "DefTypeSyn.param",
                        )
                        .map_err(|e| DiscoverError::Decode {
                            package_id: target_pkg_id.clone(),
                            detail: e.to_string(),
                        })?;
                        if pname == var_name {
                            if let Some(arg_ty) = syn.args.get(idx) {
                                return is_script_type(
                                    pkg_id,
                                    pkg,
                                    all_packages,
                                    arg_ty,
                                    extra_args.saturating_add(var.args.len()),
                                    depth + 1,
                                );
                            }
                        }
                    }
                }
            }
            return is_script_type(
                &target_pkg_id,
                target_pkg,
                all_packages,
                body,
                extra_args,
                depth + 1,
            );
        }
    }
    Ok(false)
}

fn deref_interned_type<'a>(
    pkg: &'a Package,
    mut ty: &'a Type,
    start_depth: usize,
) -> Option<&'a Type> {
    let mut depth = start_depth;
    while let Some(TypeSum::InternedType(idx)) = ty.sum.as_ref() {
        if depth > MAX_TYPE_DEPTH {
            return None;
        }
        let next = usize::try_from(*idx)
            .ok()
            .and_then(|i| pkg.interned_types.get(i))?;
        ty = next;
        depth += 1;
    }
    Some(ty)
}

fn resolve_pkg_ref(
    pkg_id: &str,
    pkg: &Package,
    r: Option<&daml_lf_2::SelfOrImportedPackageId>,
) -> Result<String, DiscoverError> {
    match r.and_then(|p| p.sum.as_ref()) {
        Some(PkgRefSum::SelfPackageId(_)) => Ok(pkg_id.to_string()),
        Some(PkgRefSum::ImportedPackageIdInternedStr(idx)) => {
            resolve_interned_string(pkg, *idx, "ImportedPackageId").map_err(|e| {
                DiscoverError::Decode {
                    package_id: pkg_id.to_string(),
                    detail: e.to_string(),
                }
            })
        }
        Some(PkgRefSum::PackageImportId(idx)) => match &pkg.imports_sum {
            Some(ImportsSum::PackageImports(imports)) => usize::try_from(*idx)
                .ok()
                .and_then(|i| imports.imported_packages.get(i))
                .cloned()
                .ok_or_else(|| DiscoverError::Decode {
                    package_id: pkg_id.to_string(),
                    detail: format!("package_import_id {idx} out of bounds"),
                }),
            _ => Err(DiscoverError::Decode {
                package_id: pkg_id.to_string(),
                detail: format!("package_import_id {idx} used without imports table"),
            }),
        },
        None => Err(DiscoverError::Decode {
            package_id: pkg_id.to_string(),
            detail: "missing package ref".to_string(),
        }),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum GlobToken {
    Star,
    AnyChar,
    Literal(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

/// Compiled glob pattern supporting `*`, `?`, `[...]` character classes, and `\` escapes.
///
/// [CANTON-NOTE: DEFENSIVE] Uses iterative DP (`O(|pattern| * |text|)`) instead of recursive
/// backtracking so adversarial patterns like `*a*a*a*a*b` cannot cause exponential runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobPattern {
    tokens: Vec<GlobToken>,
}

impl GlobPattern {
    /// Compiles and validates a glob pattern, returning [`GlobError`] on syntax errors.
    pub fn compile(pattern: &str) -> Result<Self, GlobError> {
        if pattern.is_empty() {
            return Err(GlobError::Empty);
        }
        let chars: Vec<char> = pattern.chars().collect();
        let mut tokens = Vec::with_capacity(chars.len());
        let mut i = 0usize;
        while i < chars.len() {
            match chars[i] {
                '*' => {
                    if !matches!(tokens.last(), Some(GlobToken::Star)) {
                        tokens.push(GlobToken::Star);
                    }
                    i += 1;
                }
                '?' => {
                    tokens.push(GlobToken::AnyChar);
                    i += 1;
                }
                '\\' => {
                    i += 1;
                    let Some(&escaped) = chars.get(i) else {
                        return Err(GlobError::Syntax {
                            pattern: pattern.to_string(),
                            detail: "trailing escape '\\'".to_string(),
                        });
                    };
                    tokens.push(GlobToken::Literal(escaped));
                    i += 1;
                }
                '[' => {
                    i += 1;
                    let negated = matches!(chars.get(i), Some('!' | '^'));
                    if negated {
                        i += 1;
                    }
                    let mut ranges = Vec::new();
                    let mut closed = false;
                    while i < chars.len() {
                        if chars[i] == ']' && !ranges.is_empty() {
                            closed = true;
                            i += 1;
                            break;
                        }
                        if chars[i] == ']' && ranges.is_empty() {
                            return Err(GlobError::Syntax {
                                pattern: pattern.to_string(),
                                detail: "empty character class '[]'".to_string(),
                            });
                        }
                        let start = if chars[i] == '\\' {
                            i += 1;
                            let Some(&c) = chars.get(i) else {
                                return Err(GlobError::Syntax {
                                    pattern: pattern.to_string(),
                                    detail: "unclosed character class '['".to_string(),
                                });
                            };
                            i += 1;
                            c
                        } else {
                            let c = chars[i];
                            i += 1;
                            c
                        };
                        if chars.get(i) == Some(&'-')
                            && !matches!(chars.get(i + 1), Some(']') | None)
                        {
                            i += 1; // consume '-'
                            let end = if chars[i] == '\\' {
                                i += 1;
                                let Some(&c) = chars.get(i) else {
                                    return Err(GlobError::Syntax {
                                        pattern: pattern.to_string(),
                                        detail: "unclosed character class '['".to_string(),
                                    });
                                };
                                i += 1;
                                c
                            } else {
                                let c = chars[i];
                                i += 1;
                                c
                            };
                            if start > end {
                                return Err(GlobError::Syntax {
                                    pattern: pattern.to_string(),
                                    detail: format!("reversed character range '{start}-{end}'"),
                                });
                            }
                            ranges.push((start, end));
                        } else {
                            ranges.push((start, start));
                        }
                    }
                    if !closed {
                        return Err(GlobError::Syntax {
                            pattern: pattern.to_string(),
                            detail: "unclosed character class '['".to_string(),
                        });
                    }
                    tokens.push(GlobToken::Class { negated, ranges });
                }
                ']' => {
                    return Err(GlobError::Syntax {
                        pattern: pattern.to_string(),
                        detail: "unmatched closing ']'".to_string(),
                    });
                }
                c => {
                    tokens.push(GlobToken::Literal(c));
                    i += 1;
                }
            }
        }
        Ok(Self { tokens })
    }

    /// Returns `true` if `text` matches this compiled glob pattern.
    pub fn matches(&self, text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        let n = chars.len();
        let mut prev = vec![false; n + 1];
        let mut curr = vec![false; n + 1];
        prev[0] = true;

        for token in &self.tokens {
            curr.fill(false);
            match token {
                GlobToken::Star => {
                    let mut matched = false;
                    for j in 0..=n {
                        matched |= prev[j];
                        curr[j] = matched;
                    }
                }
                GlobToken::AnyChar => {
                    curr[1..=n].copy_from_slice(&prev[..n]);
                }
                GlobToken::Literal(expected) => {
                    for j in 1..=n {
                        curr[j] = prev[j - 1] && chars[j - 1] == *expected;
                    }
                }
                GlobToken::Class { negated, ranges } => {
                    for j in 1..=n {
                        let ch = chars[j - 1];
                        let in_range = ranges.iter().any(|&(lo, hi)| ch >= lo && ch <= hi);
                        let ok = if *negated { !in_range } else { in_range };
                        curr[j] = prev[j - 1] && ok;
                    }
                }
            }
            std::mem::swap(&mut prev, &mut curr);
        }
        prev[n]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lf_archive::proto::daml_lf_2::{
        def_value::NameWithType, r#type, BuiltinType, DefTypeSyn, DefValue, InternedDottedName,
        Module, ModuleId, SelfOrImportedPackageId, TypeConId, TypeSynId, TypeVarWithKind, Unit,
    };

    struct PkgBuilder {
        strings: Vec<String>,
        dnames: Vec<InternedDottedName>,
        types: Vec<Type>,
    }

    impl PkgBuilder {
        fn new() -> Self {
            Self {
                strings: Vec::new(),
                dnames: Vec::new(),
                types: Vec::new(),
            }
        }

        fn str_id(&mut self, s: &str) -> i32 {
            if let Some(pos) = self.strings.iter().position(|x| x == s) {
                return pos as i32;
            }
            let idx = self.strings.len() as i32;
            self.strings.push(s.to_string());
            idx
        }

        fn dname_id(&mut self, dotted: &str) -> i32 {
            let segs: Vec<i32> = dotted.split('.').map(|part| self.str_id(part)).collect();
            let idx = self.dnames.len() as i32;
            self.dnames.push(InternedDottedName {
                segments_interned_str: segs,
            });
            idx
        }

        fn intern_type(&mut self, ty: Type) -> Type {
            let idx = self.types.len() as i32;
            self.types.push(ty);
            Type {
                sum: Some(TypeSum::InternedType(idx)),
            }
        }

        fn builtin(&self, bt: BuiltinType, args: Vec<Type>) -> Type {
            Type {
                sum: Some(TypeSum::Builtin(r#type::Builtin {
                    builtin: bt as i32,
                    args,
                })),
            }
        }

        fn con(&mut self, mod_name: &str, name: &str, args: Vec<Type>) -> Type {
            let m_id = self.dname_id(mod_name);
            let n_id = self.dname_id(name);
            Type {
                sum: Some(TypeSum::Con(r#type::Con {
                    tycon: Some(TypeConId {
                        module: Some(ModuleId {
                            package_id: Some(SelfOrImportedPackageId {
                                sum: Some(PkgRefSum::SelfPackageId(Unit {})),
                            }),
                            module_name_interned_dname: m_id,
                        }),
                        name_interned_dname: n_id,
                    }),
                    args,
                })),
            }
        }

        fn tapp(&self, lhs: Type, rhs: Type) -> Type {
            Type {
                sum: Some(TypeSum::Tapp(Box::new(r#type::TApp {
                    lhs: Some(Box::new(lhs)),
                    rhs: Some(Box::new(rhs)),
                }))),
            }
        }

        fn def_val(&mut self, name: &str, ty: Type) -> DefValue {
            let n_id = self.dname_id(name);
            DefValue {
                name_with_type: Some(NameWithType {
                    name_interned_dname: n_id,
                    r#type: Some(ty),
                }),
                expr: None,
                location: None,
            }
        }

        fn build_package(self, modules: Vec<Module>) -> Package {
            Package {
                modules,
                interned_strings: self.strings,
                interned_dotted_names: self.dnames,
                interned_types: self.types,
                ..Package::default()
            }
        }
    }

    #[test]
    fn te_04_discovers_script_types_submodules_and_synonyms_while_excluding_non_scripts() {
        let mut b = PkgBuilder::new();
        let unit_ty = b.builtin(BuiltinType::Unit, vec![]);
        let int_ty = b.builtin(BuiltinType::Int64, vec![]);
        let text_ty = b.builtin(BuiltinType::Text, vec![]);

        // Direct `Con(Daml.Script.Internal.LowLevel:Script, [Unit])`
        let script_unit = b.con(
            "Daml.Script.Internal.LowLevel",
            "Script",
            vec![unit_ty.clone()],
        );
        // Curried `Tapp(Con(Daml.Script:Script, []), Int64)` wrapped in InternedType
        let script_con_bare = b.con("Daml.Script", "Script", vec![]);
        let script_int_curried = b.tapp(script_con_bare.clone(), int_ty.clone());
        let script_int_interned = b.intern_type(script_int_curried);

        // Type synonym: `type UnitScript = Script ()`
        let syn_mod_id = b.dname_id("Main");
        let syn_name_id = b.dname_id("UnitScript");
        let syn_def = DefTypeSyn {
            name_interned_dname: syn_name_id,
            params: vec![],
            r#type: Some(script_unit.clone()),
            location: None,
        };
        let syn_ref_ty = Type {
            sum: Some(TypeSum::Syn(r#type::Syn {
                tysyn: Some(TypeSynId {
                    module: Some(ModuleId {
                        package_id: Some(SelfOrImportedPackageId {
                            sum: Some(PkgRefSum::SelfPackageId(Unit {})),
                        }),
                        module_name_interned_dname: syn_mod_id,
                    }),
                    name_interned_dname: syn_name_id,
                }),
                args: vec![],
            })),
        };

        // Excluded: parameterized function `Text -> Script ()`
        let arrow_fn = b.tapp(
            b.tapp(b.builtin(BuiltinType::Arrow, vec![]), text_ty.clone()),
            script_unit.clone(),
        );
        // Excluded: polymorphic `forall a. Script a`
        let var_a_id = b.str_id("a");
        let var_a = Type {
            sum: Some(TypeSum::Var(r#type::Var {
                var_interned_str: var_a_id,
                args: vec![],
            })),
        };
        let poly_script = Type {
            sum: Some(TypeSum::Forall(Box::new(r#type::Forall {
                vars: vec![TypeVarWithKind {
                    var_interned_str: var_a_id,
                    kind: None,
                }],
                body: Some(Box::new(b.con(
                    "Daml.Script.Internal.LowLevel",
                    "Script",
                    vec![var_a],
                ))),
            }))),
        };
        // Excluded: unrelated user type named `Script` outside `Daml.Script*`
        let fake_script = b.con("Custom.Fake", "Script", vec![unit_ty]);
        // Excluded: plain Int value, unapplied Script, compiler-generated `$dScript`
        let main_mod = Module {
            name_interned_dname: syn_mod_id,
            synonyms: vec![syn_def],
            values: vec![
                b.def_val("unitTest", script_unit.clone()),
                b.def_val("intTest", script_int_interned),
                b.def_val("synTest", syn_ref_ty),
                b.def_val("helperFn", arrow_fn),
                b.def_val("polyScript", poly_script),
                b.def_val("fakeScript", fake_script),
                b.def_val("unappliedScript", script_con_bare),
                b.def_val("plainInt", int_ty),
                b.def_val("$dInternal", script_unit.clone()),
            ],
            ..Module::default()
        };

        // Nested submodule `Sub.Mod:nestedTest` (falsifies missing-submodule negative control!)
        let sub_mod_id = b.dname_id("Sub.Mod");
        let sub_mod = Module {
            name_interned_dname: sub_mod_id,
            values: vec![
                b.def_val("nestedTest", script_unit),
                b.def_val("constantText", text_ty),
            ],
            ..Module::default()
        };

        let pkg = b.build_package(vec![main_mod, sub_mod]);
        let all_pkgs = HashMap::new();
        let found = discover_scripts_in_package("main-pkg", &pkg, &all_pkgs).unwrap();
        let expected: BTreeSet<String> = [
            "Main:intTest",
            "Main:synTest",
            "Main:unitTest",
            "Sub.Mod:nestedTest",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(found, expected);
    }

    #[test]
    fn glob_matcher_handles_wildcards_classes_and_rejects_invalid_syntax() {
        let g1 = GlobPattern::compile("Sub.*:*Test").unwrap();
        assert!(g1.matches("Sub.Mod:myTest"));
        assert!(g1.matches("Sub.Deep.Mod:Test"));
        assert!(!g1.matches("Main:myTest"));

        let g2 = GlobPattern::compile("Scripts:try?k").unwrap();
        assert!(g2.matches("Scripts:tryOk"));
        assert!(!g2.matches("Scripts:tryFails"));

        let g3 = GlobPattern::compile("Scripts:[ab]*").unwrap();
        assert!(g3.matches("Scripts:aborts"));
        assert!(g3.matches("Scripts:asserts"));
        assert!(!g3.matches("Scripts:pureScript"));

        let g4 = GlobPattern::compile("Scripts:[!a]*").unwrap();
        assert!(!g4.matches("Scripts:aborts"));
        assert!(g4.matches("Scripts:pureScript"));

        assert!(GlobPattern::compile("").is_err());
        assert!(GlobPattern::compile("Scripts:[unclosed").is_err());
        assert!(GlobPattern::compile("Scripts:[]").is_err());
        assert!(GlobPattern::compile("Scripts:[z-a]").is_err());
        assert!(GlobPattern::compile("Scripts:unmatched]").is_err());
        assert!(GlobPattern::compile("Scripts:trailing\\").is_err());
    }
}
