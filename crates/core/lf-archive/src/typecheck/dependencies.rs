//! Dependency collection, recursion and name-collision checks of the validator.

use std::collections::{BTreeSet, HashMap};

use crate::proto::daml_lf_2;
use crate::proto::daml_lf_2::def_data_type::DataCons;
use crate::proto::daml_lf_2::expr::Sum as ExprSum;
use crate::proto::daml_lf_2::package::ImportsSum;
use crate::proto::daml_lf_2::update::Sum as UpdateSum;
use crate::proto::daml_lf_2::{Package, TemplateChoice, Type};

use super::builtins::minor_rank;
use super::decode::{
    decode_type, dotted_segments, dotted_string, err, interned_str, resolve_type_con_id,
    resolve_value_id, DecodedDataCons,
};
use super::types::{Ident, LType};
use super::{topo_check, NamedEntity, NamedEntityKind, TypeError, Validator};

#[inline]
fn record_ident(
    pkg_id: &str,
    id: &Ident,
    out_pkgs: &mut BTreeSet<String>,
    self_mods: &mut BTreeSet<String>,
) {
    if id.pkg == pkg_id {
        self_mods.insert(id.module.clone());
    } else {
        out_pkgs.insert(id.pkg.clone());
    }
}

fn collect_type_deps(
    pkg_id: &str,
    pkg: &Package,
    ty: Option<&Type>,
    out_pkgs: &mut BTreeSet<String>,
    self_mods: &mut BTreeSet<String>,
) -> Result<(), TypeError> {
    if let Some(t) = ty {
        let lt = decode_type(pkg_id, pkg, Some(t), 0)?;
        collect_ltype_deps(pkg_id, &lt, out_pkgs, self_mods);
    }
    Ok(())
}

fn collect_expr_deps(
    pkg_id: &str,
    pkg: &Package,
    root: &daml_lf_2::Expr,
    visited_interned: &mut [bool],
    out_pkgs: &mut BTreeSet<String>,
    self_mods: &mut BTreeSet<String>,
) -> Result<(), TypeError> {
    let mut stack = vec![root];
    while let Some(expr) = stack.pop() {
        match &expr.sum {
            None
            | Some(ExprSum::VarInternedStr(_))
            | Some(ExprSum::Builtin(_))
            | Some(ExprSum::BuiltinCon(_))
            | Some(ExprSum::BuiltinLit(_)) => {}
            Some(ExprSum::InternedExpr(idx)) => {
                if let Some(inner_idx) = usize::try_from(*idx)
                    .ok()
                    .filter(|&i| i < pkg.interned_exprs.len())
                {
                    if let Some(seen) = visited_interned.get_mut(inner_idx) {
                        if !*seen {
                            *seen = true;
                            stack.push(&pkg.interned_exprs[inner_idx]);
                        }
                    }
                }
            }
            Some(ExprSum::Val(v)) => {
                record_ident(
                    pkg_id,
                    &resolve_value_id(pkg_id, pkg, Some(v))?,
                    out_pkgs,
                    self_mods,
                );
            }
            Some(ExprSum::RecCon(rc)) => {
                if let Some(c) = &rc.tycon {
                    record_ident(
                        pkg_id,
                        &resolve_type_con_id(pkg_id, pkg, c.tycon.as_ref())?,
                        out_pkgs,
                        self_mods,
                    );
                    for a in &c.args {
                        collect_type_deps(pkg_id, pkg, Some(a), out_pkgs, self_mods)?;
                    }
                }
                for f in &rc.fields {
                    if let Some(e) = &f.expr {
                        stack.push(e);
                    }
                }
            }
            Some(ExprSum::RecProj(rp)) => {
                if let Some(c) = &rp.tycon {
                    record_ident(
                        pkg_id,
                        &resolve_type_con_id(pkg_id, pkg, c.tycon.as_ref())?,
                        out_pkgs,
                        self_mods,
                    );
                    for a in &c.args {
                        collect_type_deps(pkg_id, pkg, Some(a), out_pkgs, self_mods)?;
                    }
                }
                if let Some(e) = &rp.record {
                    stack.push(e);
                }
            }
            Some(ExprSum::RecUpd(ru)) => {
                if let Some(c) = &ru.tycon {
                    record_ident(
                        pkg_id,
                        &resolve_type_con_id(pkg_id, pkg, c.tycon.as_ref())?,
                        out_pkgs,
                        self_mods,
                    );
                    for a in &c.args {
                        collect_type_deps(pkg_id, pkg, Some(a), out_pkgs, self_mods)?;
                    }
                }
                if let Some(e) = &ru.record {
                    stack.push(e);
                }
                if let Some(e) = &ru.update {
                    stack.push(e);
                }
            }
            Some(ExprSum::VariantCon(vc)) => {
                if let Some(c) = &vc.tycon {
                    record_ident(
                        pkg_id,
                        &resolve_type_con_id(pkg_id, pkg, c.tycon.as_ref())?,
                        out_pkgs,
                        self_mods,
                    );
                    for a in &c.args {
                        collect_type_deps(pkg_id, pkg, Some(a), out_pkgs, self_mods)?;
                    }
                }
                if let Some(e) = &vc.variant_arg {
                    stack.push(e);
                }
            }
            Some(ExprSum::EnumCon(ec)) => record_ident(
                pkg_id,
                &resolve_type_con_id(pkg_id, pkg, ec.tycon.as_ref())?,
                out_pkgs,
                self_mods,
            ),
            Some(ExprSum::StructCon(sc)) => {
                for f in &sc.fields {
                    if let Some(e) = &f.expr {
                        stack.push(e);
                    }
                }
            }
            Some(ExprSum::StructProj(sp)) => {
                if let Some(e) = &sp.r#struct {
                    stack.push(e);
                }
            }
            Some(ExprSum::StructUpd(su)) => {
                if let Some(e) = &su.r#struct {
                    stack.push(e);
                }
                if let Some(e) = &su.update {
                    stack.push(e);
                }
            }
            Some(ExprSum::App(app)) => {
                if let Some(f) = &app.fun {
                    stack.push(f);
                }
                for a in &app.args {
                    stack.push(a);
                }
            }
            Some(ExprSum::TyApp(ta)) => {
                if let Some(e) = &ta.expr {
                    stack.push(e);
                }
                for t in &ta.types {
                    collect_type_deps(pkg_id, pkg, Some(t), out_pkgs, self_mods)?;
                }
            }
            Some(ExprSum::Abs(abs)) => {
                for p in &abs.param {
                    collect_type_deps(pkg_id, pkg, p.r#type.as_ref(), out_pkgs, self_mods)?;
                }
                if let Some(b) = &abs.body {
                    stack.push(b);
                }
            }
            Some(ExprSum::TyAbs(ta)) => {
                if let Some(b) = &ta.body {
                    stack.push(b);
                }
            }
            Some(ExprSum::Case(c)) => {
                if let Some(s) = &c.scrut {
                    stack.push(s);
                }
                for alt in &c.alts {
                    match &alt.sum {
                        Some(daml_lf_2::case_alt::Sum::Variant(v)) => {
                            record_ident(
                                pkg_id,
                                &resolve_type_con_id(pkg_id, pkg, v.con.as_ref())?,
                                out_pkgs,
                                self_mods,
                            );
                        }
                        Some(daml_lf_2::case_alt::Sum::Enum(e)) => {
                            record_ident(
                                pkg_id,
                                &resolve_type_con_id(pkg_id, pkg, e.con.as_ref())?,
                                out_pkgs,
                                self_mods,
                            );
                        }
                        _ => {}
                    }
                    if let Some(b) = &alt.body {
                        stack.push(b);
                    }
                }
            }
            Some(ExprSum::Let(blk)) => {
                for b in &blk.bindings {
                    if let Some(binder) = &b.binder {
                        collect_type_deps(
                            pkg_id,
                            pkg,
                            binder.r#type.as_ref(),
                            out_pkgs,
                            self_mods,
                        )?;
                    }
                    if let Some(bound) = &b.bound {
                        stack.push(bound);
                    }
                }
                if let Some(body) = &blk.body {
                    stack.push(body);
                }
            }
            Some(ExprSum::Nil(n)) => {
                collect_type_deps(pkg_id, pkg, n.r#type.as_ref(), out_pkgs, self_mods)?
            }
            Some(ExprSum::Cons(c)) => {
                collect_type_deps(pkg_id, pkg, c.r#type.as_ref(), out_pkgs, self_mods)?;
                for e in &c.front {
                    stack.push(e);
                }
                if let Some(t) = &c.tail {
                    stack.push(t);
                }
            }
            Some(ExprSum::OptionalNone(n)) => {
                collect_type_deps(pkg_id, pkg, n.r#type.as_ref(), out_pkgs, self_mods)?
            }
            Some(ExprSum::OptionalSome(s)) => {
                collect_type_deps(pkg_id, pkg, s.r#type.as_ref(), out_pkgs, self_mods)?;
                if let Some(v) = &s.value {
                    stack.push(v);
                }
            }
            Some(ExprSum::ToAny(ta)) => {
                collect_type_deps(pkg_id, pkg, ta.r#type.as_ref(), out_pkgs, self_mods)?;
                if let Some(e) = &ta.expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::FromAny(fa)) => {
                collect_type_deps(pkg_id, pkg, fa.r#type.as_ref(), out_pkgs, self_mods)?;
                if let Some(e) = &fa.expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::TypeRep(tr)) => {
                collect_type_deps(pkg_id, pkg, Some(tr), out_pkgs, self_mods)?
            }
            Some(ExprSum::ToAnyException(te)) => {
                collect_type_deps(pkg_id, pkg, te.r#type.as_ref(), out_pkgs, self_mods)?;
                if let Some(e) = &te.expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::FromAnyException(fe)) => {
                collect_type_deps(pkg_id, pkg, fe.r#type.as_ref(), out_pkgs, self_mods)?;
                if let Some(e) = &fe.expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::Throw(th)) => {
                collect_type_deps(pkg_id, pkg, th.return_type.as_ref(), out_pkgs, self_mods)?;
                collect_type_deps(pkg_id, pkg, th.exception_type.as_ref(), out_pkgs, self_mods)?;
                if let Some(e) = &th.exception_expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::ToInterface(x)) => {
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.interface_type.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.template_type.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                if let Some(e) = &x.template_expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::FromInterface(x)) => {
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.interface_type.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.template_type.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                if let Some(e) = &x.interface_expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::UnsafeFromInterface(x)) => {
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.interface_type.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.template_type.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                if let Some(e) = &x.contract_id_expr {
                    stack.push(e);
                }
                if let Some(e) = &x.interface_expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::CallInterface(x)) => {
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.interface_type.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                if let Some(e) = &x.interface_expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::SignatoryInterface(x)) => {
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.interface.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                if let Some(e) = &x.expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::ObserverInterface(x)) => {
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.interface.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                if let Some(e) = &x.expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::ViewInterface(x)) => {
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.interface.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                if let Some(e) = &x.expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::InterfaceTemplateTypeRep(x)) => {
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.interface.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                if let Some(e) = &x.expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::ToRequiredInterface(x)) => {
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.required_interface.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.requiring_interface.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                if let Some(e) = &x.expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::FromRequiredInterface(x)) => {
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.required_interface.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.requiring_interface.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                if let Some(e) = &x.expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::UnsafeFromRequiredInterface(x)) => {
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.required_interface.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.requiring_interface.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                if let Some(e) = &x.contract_id_expr {
                    stack.push(e);
                }
                if let Some(e) = &x.interface_expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::ChoiceController(x)) => {
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.template.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                if let Some(e) = &x.contract_expr {
                    stack.push(e);
                }
                if let Some(e) = &x.choice_arg_expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::ChoiceObserver(x)) => {
                record_ident(
                    pkg_id,
                    &resolve_type_con_id(pkg_id, pkg, x.template.as_ref())?,
                    out_pkgs,
                    self_mods,
                );
                if let Some(e) = &x.contract_expr {
                    stack.push(e);
                }
                if let Some(e) = &x.choice_arg_expr {
                    stack.push(e);
                }
            }
            Some(ExprSum::Experimental(x)) => {
                collect_type_deps(pkg_id, pkg, x.r#type.as_ref(), out_pkgs, self_mods)?
            }
            Some(ExprSum::Update(u)) => match &u.sum {
                None | Some(UpdateSum::GetTime(_)) => {}
                Some(UpdateSum::Pure(p)) => {
                    collect_type_deps(pkg_id, pkg, p.r#type.as_ref(), out_pkgs, self_mods)?;
                    if let Some(e) = &p.expr {
                        stack.push(e);
                    }
                }
                Some(UpdateSum::Block(blk)) => {
                    for b in &blk.bindings {
                        if let Some(binder) = &b.binder {
                            collect_type_deps(
                                pkg_id,
                                pkg,
                                binder.r#type.as_ref(),
                                out_pkgs,
                                self_mods,
                            )?;
                        }
                        if let Some(bound) = &b.bound {
                            stack.push(bound);
                        }
                    }
                    if let Some(body) = &blk.body {
                        stack.push(body);
                    }
                }
                Some(UpdateSum::Create(x)) => {
                    record_ident(
                        pkg_id,
                        &resolve_type_con_id(pkg_id, pkg, x.template.as_ref())?,
                        out_pkgs,
                        self_mods,
                    );
                    if let Some(e) = &x.expr {
                        stack.push(e);
                    }
                }
                Some(UpdateSum::CreateInterface(x)) => {
                    record_ident(
                        pkg_id,
                        &resolve_type_con_id(pkg_id, pkg, x.interface.as_ref())?,
                        out_pkgs,
                        self_mods,
                    );
                    if let Some(e) = &x.expr {
                        stack.push(e);
                    }
                }
                Some(UpdateSum::Exercise(x)) => {
                    record_ident(
                        pkg_id,
                        &resolve_type_con_id(pkg_id, pkg, x.template.as_ref())?,
                        out_pkgs,
                        self_mods,
                    );
                    if let Some(e) = &x.cid {
                        stack.push(e);
                    }
                    if let Some(e) = &x.arg {
                        stack.push(e);
                    }
                }
                Some(UpdateSum::ExerciseInterface(x)) => {
                    record_ident(
                        pkg_id,
                        &resolve_type_con_id(pkg_id, pkg, x.interface.as_ref())?,
                        out_pkgs,
                        self_mods,
                    );
                    if let Some(e) = &x.cid {
                        stack.push(e);
                    }
                    if let Some(e) = &x.arg {
                        stack.push(e);
                    }
                    if let Some(g) = &x.guard {
                        stack.push(g);
                    }
                }
                Some(UpdateSum::ExerciseByKey(x)) => {
                    record_ident(
                        pkg_id,
                        &resolve_type_con_id(pkg_id, pkg, x.template.as_ref())?,
                        out_pkgs,
                        self_mods,
                    );
                    if let Some(e) = &x.key {
                        stack.push(e);
                    }
                    if let Some(e) = &x.arg {
                        stack.push(e);
                    }
                }
                Some(UpdateSum::Fetch(x)) => {
                    record_ident(
                        pkg_id,
                        &resolve_type_con_id(pkg_id, pkg, x.template.as_ref())?,
                        out_pkgs,
                        self_mods,
                    );
                    if let Some(e) = &x.cid {
                        stack.push(e);
                    }
                }
                Some(UpdateSum::FetchInterface(x)) => {
                    record_ident(
                        pkg_id,
                        &resolve_type_con_id(pkg_id, pkg, x.interface.as_ref())?,
                        out_pkgs,
                        self_mods,
                    );
                    if let Some(e) = &x.cid {
                        stack.push(e);
                    }
                }
                Some(UpdateSum::UnpackTemplate(x)) => {
                    record_ident(
                        pkg_id,
                        &resolve_type_con_id(pkg_id, pkg, x.template.as_ref())?,
                        out_pkgs,
                        self_mods,
                    );
                    if let Some(e) = &x.cid {
                        stack.push(e);
                    }
                }
                Some(UpdateSum::UnpackInterface(x)) => {
                    record_ident(
                        pkg_id,
                        &resolve_type_con_id(pkg_id, pkg, x.interface.as_ref())?,
                        out_pkgs,
                        self_mods,
                    );
                    if let Some(e) = &x.cid {
                        stack.push(e);
                    }
                }
                Some(UpdateSum::EmbedExpr(x)) => {
                    collect_type_deps(pkg_id, pkg, x.r#type.as_ref(), out_pkgs, self_mods)?;
                    if let Some(e) = &x.body {
                        stack.push(e);
                    }
                }
                Some(UpdateSum::FetchByKey(x)) => {
                    record_ident(
                        pkg_id,
                        &resolve_type_con_id(pkg_id, pkg, x.template.as_ref())?,
                        out_pkgs,
                        self_mods,
                    );
                }
                Some(UpdateSum::QueryNByKey(x)) => {
                    record_ident(
                        pkg_id,
                        &resolve_type_con_id(pkg_id, pkg, x.template.as_ref())?,
                        out_pkgs,
                        self_mods,
                    );
                }
                Some(UpdateSum::LedgerTimeLt(e)) => {
                    stack.push(e);
                }
                Some(UpdateSum::TryCatch(tc)) => {
                    collect_type_deps(pkg_id, pkg, tc.return_type.as_ref(), out_pkgs, self_mods)?;
                    if let Some(e) = &tc.try_expr {
                        stack.push(e);
                    }
                    if let Some(e) = &tc.catch_expr {
                        stack.push(e);
                    }
                }
            },
        }
    }
    Ok(())
}

fn collect_ltype_deps(
    pkg_id: &str,
    ty: &LType,
    out_pkgs: &mut BTreeSet<String>,
    self_mods: &mut BTreeSet<String>,
) {
    match ty {
        LType::Var(_) | LType::Nat(_) | LType::Builtin(_) => {}
        LType::Con(id) => record_ident(pkg_id, id, out_pkgs, self_mods),
        LType::App(f, a) => {
            collect_ltype_deps(pkg_id, f, out_pkgs, self_mods);
            collect_ltype_deps(pkg_id, a, out_pkgs, self_mods);
        }
        LType::Forall { body, .. } => {
            collect_ltype_deps(pkg_id, body, out_pkgs, self_mods);
        }
        LType::Struct(fields) => {
            for t in fields.values() {
                collect_ltype_deps(pkg_id, t, out_pkgs, self_mods);
            }
        }
        LType::SynApp { syn, args } => {
            record_ident(pkg_id, syn, out_pkgs, self_mods);
            for a in args {
                collect_ltype_deps(pkg_id, a, out_pkgs, self_mods);
            }
        }
    }
}

fn collect_choice_deps(
    pkg_id: &str,
    pkg: &Package,
    ch: &TemplateChoice,
    visited_interned: &mut [bool],
    out_pkgs: &mut BTreeSet<String>,
    self_mods: &mut BTreeSet<String>,
) -> Result<(), TypeError> {
    if let Some(t) = ch.arg_binder.as_ref().and_then(|b| b.r#type.as_ref()) {
        collect_type_deps(pkg_id, pkg, Some(t), out_pkgs, self_mods)?;
    }
    collect_type_deps(pkg_id, pkg, ch.ret_type.as_ref(), out_pkgs, self_mods)?;
    for expr in [&ch.controllers, &ch.observers, &ch.authorizers, &ch.update]
        .into_iter()
        .flatten()
    {
        collect_expr_deps(pkg_id, pkg, expr, visited_interned, out_pkgs, self_mods)?;
    }
    Ok(())
}

/// Collects every external package ID referenced in AST identifiers or explicit LF 2.2+
/// `PackageImports` of `pkg` (`dep != pkg_id`).
///
/// [CANTON-NOTE: SEMANTICS] Mirrors Canton 3.7.2 `DecodeV2.scala:81-91,887` (`directDeps` recorded
/// via `decodeModuleRef`, excluding `metadata.upgraded_package_id` and text literals) and
/// `Engine.scala:1095-1096` (`DeclaredImports` when `PackageImports` is present).
pub(crate) fn collect_package_external_refs(
    pkg_id: &str,
    pkg: &Package,
) -> Result<BTreeSet<String>, TypeError> {
    let mut out_pkgs = BTreeSet::new();
    let mut self_mods = BTreeSet::new();
    let mut visited_interned = vec![false; pkg.interned_exprs.len()];

    if let Some(ImportsSum::PackageImports(imports)) = &pkg.imports_sum {
        for dep in &imports.imported_packages {
            if dep != pkg_id {
                out_pkgs.insert(dep.clone());
            }
        }
    }

    for t in &pkg.interned_types {
        collect_type_deps(pkg_id, pkg, Some(t), &mut out_pkgs, &mut self_mods)?;
    }

    for module in &pkg.modules {
        for def in &module.data_types {
            match &def.data_cons {
                Some(DataCons::Record(r)) | Some(DataCons::Variant(r)) => {
                    for f in &r.fields {
                        collect_type_deps(
                            pkg_id,
                            pkg,
                            f.r#type.as_ref(),
                            &mut out_pkgs,
                            &mut self_mods,
                        )?;
                    }
                }
                Some(DataCons::Enum(_)) | Some(DataCons::Interface(_)) | None => {}
            }
        }

        for syn in &module.synonyms {
            collect_type_deps(
                pkg_id,
                pkg,
                syn.r#type.as_ref(),
                &mut out_pkgs,
                &mut self_mods,
            )?;
        }

        for val in &module.values {
            if let Some(nwt) = &val.name_with_type {
                collect_type_deps(
                    pkg_id,
                    pkg,
                    nwt.r#type.as_ref(),
                    &mut out_pkgs,
                    &mut self_mods,
                )?;
            }
            if let Some(expr) = &val.expr {
                collect_expr_deps(
                    pkg_id,
                    pkg,
                    expr,
                    &mut visited_interned,
                    &mut out_pkgs,
                    &mut self_mods,
                )?;
            }
        }

        for tmpl in &module.templates {
            for expr in [&tmpl.precond, &tmpl.signatories, &tmpl.observers]
                .into_iter()
                .flatten()
            {
                collect_expr_deps(
                    pkg_id,
                    pkg,
                    expr,
                    &mut visited_interned,
                    &mut out_pkgs,
                    &mut self_mods,
                )?;
            }
            for ch in &tmpl.choices {
                collect_choice_deps(
                    pkg_id,
                    pkg,
                    ch,
                    &mut visited_interned,
                    &mut out_pkgs,
                    &mut self_mods,
                )?;
            }
            if let Some(k) = &tmpl.key {
                collect_type_deps(
                    pkg_id,
                    pkg,
                    k.r#type.as_ref(),
                    &mut out_pkgs,
                    &mut self_mods,
                )?;
                for expr in [&k.key_expr, &k.maintainers].into_iter().flatten() {
                    collect_expr_deps(
                        pkg_id,
                        pkg,
                        expr,
                        &mut visited_interned,
                        &mut out_pkgs,
                        &mut self_mods,
                    )?;
                }
            }
            for imp in &tmpl.implements {
                let iface = resolve_type_con_id(pkg_id, pkg, imp.interface.as_ref())?;
                record_ident(pkg_id, &iface, &mut out_pkgs, &mut self_mods);
                if let Some(body) = &imp.body {
                    if let Some(v) = &body.view {
                        collect_expr_deps(
                            pkg_id,
                            pkg,
                            v,
                            &mut visited_interned,
                            &mut out_pkgs,
                            &mut self_mods,
                        )?;
                    }
                    for m in &body.methods {
                        if let Some(expr) = &m.value {
                            collect_expr_deps(
                                pkg_id,
                                pkg,
                                expr,
                                &mut visited_interned,
                                &mut out_pkgs,
                                &mut self_mods,
                            )?;
                        }
                    }
                }
            }
        }

        for iface in &module.interfaces {
            for req in &iface.requires {
                let id = resolve_type_con_id(pkg_id, pkg, Some(req))?;
                record_ident(pkg_id, &id, &mut out_pkgs, &mut self_mods);
            }
            collect_type_deps(
                pkg_id,
                pkg,
                iface.view.as_ref(),
                &mut out_pkgs,
                &mut self_mods,
            )?;
            for m in &iface.methods {
                collect_type_deps(
                    pkg_id,
                    pkg,
                    m.r#type.as_ref(),
                    &mut out_pkgs,
                    &mut self_mods,
                )?;
            }
            for ch in &iface.choices {
                collect_choice_deps(
                    pkg_id,
                    pkg,
                    ch,
                    &mut visited_interned,
                    &mut out_pkgs,
                    &mut self_mods,
                )?;
            }
        }

        for exc in &module.exceptions {
            if let Some(msg) = &exc.message {
                collect_expr_deps(
                    pkg_id,
                    pkg,
                    msg,
                    &mut visited_interned,
                    &mut out_pkgs,
                    &mut self_mods,
                )?;
            }
        }
    }

    Ok(out_pkgs)
}

impl<'a> Validator<'a> {
    fn collect_syn_refs(ty: &LType, out: &mut BTreeSet<String>, pkg_id: &str, mod_name: &str) {
        match ty {
            LType::SynApp { syn, args } => {
                if syn.pkg == pkg_id && syn.module == mod_name {
                    out.insert(syn.name.clone());
                }
                for a in args {
                    Self::collect_syn_refs(a, out, pkg_id, mod_name);
                }
            }
            LType::App(f, a) => {
                Self::collect_syn_refs(f, out, pkg_id, mod_name);
                Self::collect_syn_refs(a, out, pkg_id, mod_name);
            }
            LType::Forall { body, .. } => Self::collect_syn_refs(body, out, pkg_id, mod_name),
            LType::Struct(fields) => {
                for t in fields.values() {
                    Self::collect_syn_refs(t, out, pkg_id, mod_name);
                }
            }
            LType::Var(_) | LType::Nat(_) | LType::Con(_) | LType::Builtin(_) => {}
        }
    }

    /// Pass 1 (`DependencyVersion`) + Pass 3 (`Recursion`).
    pub(super) fn check_dependencies_and_recursion(
        &self,
        pkg_id: &str,
        pkg: &Package,
    ) -> Result<(), TypeError> {
        let mut ext_pkgs = BTreeSet::new();
        let mut mod_graph: HashMap<String, BTreeSet<String>> = HashMap::new();
        let mut mod_order = Vec::with_capacity(pkg.modules.len());

        for module in &pkg.modules {
            let mod_name = dotted_string(pkg_id, pkg, module.name_interned_dname, "Module.name")?;
            mod_order.push(mod_name.clone());
            let mut deps = BTreeSet::new();
            let mut visited_interned = vec![false; pkg.interned_exprs.len()];

            for def in &module.data_types {
                let name = dotted_string(pkg_id, pkg, def.name_interned_dname, "DefDataType")?;
                if let Some(d) = self.data_types.get(&Ident {
                    pkg: pkg_id.to_string(),
                    module: mod_name.clone(),
                    name,
                }) {
                    match &d.cons {
                        DecodedDataCons::Record(fs) | DecodedDataCons::Variant(fs) => {
                            for (_, t) in fs {
                                collect_ltype_deps(pkg_id, t, &mut ext_pkgs, &mut deps);
                            }
                        }
                        DecodedDataCons::Enum(_) | DecodedDataCons::Interface => {}
                    }
                }
            }

            let mut syn_graph: HashMap<String, BTreeSet<String>> = HashMap::new();
            let mut syn_names = Vec::new();
            for syn in &module.synonyms {
                let name = dotted_string(pkg_id, pkg, syn.name_interned_dname, "DefTypeSyn")?;
                syn_names.push(name.clone());
                if let Some(s) = self.type_syns.get(&Ident {
                    pkg: pkg_id.to_string(),
                    module: mod_name.clone(),
                    name: name.clone(),
                }) {
                    collect_ltype_deps(pkg_id, &s.replacement, &mut ext_pkgs, &mut deps);
                    let mut syn_deps = BTreeSet::new();
                    Self::collect_syn_refs(&s.replacement, &mut syn_deps, pkg_id, &mod_name);
                    syn_graph.insert(name, syn_deps);
                }
            }
            topo_check(
                pkg_id,
                "ETypeSynCycle",
                syn_names.iter().map(String::as_str),
                &syn_graph,
            )?;

            for val in &module.values {
                if let Some(nwt) = &val.name_with_type {
                    let vname = dotted_string(pkg_id, pkg, nwt.name_interned_dname, "DefValue")?;
                    if let Some(v) = self.values.get(&Ident {
                        pkg: pkg_id.to_string(),
                        module: mod_name.clone(),
                        name: vname,
                    }) {
                        collect_ltype_deps(pkg_id, &v.typ, &mut ext_pkgs, &mut deps);
                    }
                }
                if let Some(expr) = &val.expr {
                    collect_expr_deps(
                        pkg_id,
                        pkg,
                        expr,
                        &mut visited_interned,
                        &mut ext_pkgs,
                        &mut deps,
                    )?;
                }
            }

            for tmpl in &module.templates {
                let tname = dotted_string(pkg_id, pkg, tmpl.tycon_interned_dname, "DefTemplate")?;
                if let Some(t) = self.templates.get(&Ident {
                    pkg: pkg_id.to_string(),
                    module: mod_name.clone(),
                    name: tname,
                }) {
                    for expr in [t.precond, t.signatories, t.observers]
                        .into_iter()
                        .flatten()
                    {
                        collect_expr_deps(
                            pkg_id,
                            pkg,
                            expr,
                            &mut visited_interned,
                            &mut ext_pkgs,
                            &mut deps,
                        )?;
                    }
                    for ch in &t.choices {
                        collect_ltype_deps(pkg_id, &ch.arg_type, &mut ext_pkgs, &mut deps);
                        collect_ltype_deps(pkg_id, &ch.ret_type, &mut ext_pkgs, &mut deps);
                        for expr in [ch.controllers, ch.observers, ch.authorizers, ch.update]
                            .into_iter()
                            .flatten()
                        {
                            collect_expr_deps(
                                pkg_id,
                                pkg,
                                expr,
                                &mut visited_interned,
                                &mut ext_pkgs,
                                &mut deps,
                            )?;
                        }
                    }
                    if let Some(k) = &t.key {
                        collect_ltype_deps(pkg_id, &k.typ, &mut ext_pkgs, &mut deps);
                        for expr in [k.body, k.maintainers].into_iter().flatten() {
                            collect_expr_deps(
                                pkg_id,
                                pkg,
                                expr,
                                &mut visited_interned,
                                &mut ext_pkgs,
                                &mut deps,
                            )?;
                        }
                    }
                    for imp in &t.implements {
                        if imp.iface.pkg == pkg_id {
                            deps.insert(imp.iface.module.clone());
                        } else {
                            ext_pkgs.insert(imp.iface.pkg.clone());
                        }
                        if let Some(v) = imp.view {
                            collect_expr_deps(
                                pkg_id,
                                pkg,
                                v,
                                &mut visited_interned,
                                &mut ext_pkgs,
                                &mut deps,
                            )?;
                        }
                        for (_, e) in &imp.methods {
                            if let Some(expr) = e {
                                collect_expr_deps(
                                    pkg_id,
                                    pkg,
                                    expr,
                                    &mut visited_interned,
                                    &mut ext_pkgs,
                                    &mut deps,
                                )?;
                            }
                        }
                    }
                }
            }

            for iface in &module.interfaces {
                let iname = dotted_string(pkg_id, pkg, iface.tycon_interned_dname, "DefInterface")?;
                if let Some(i) = self.interfaces.get(&Ident {
                    pkg: pkg_id.to_string(),
                    module: mod_name.clone(),
                    name: iname,
                }) {
                    for req in &i.requires {
                        if req.pkg == pkg_id {
                            deps.insert(req.module.clone());
                        } else {
                            ext_pkgs.insert(req.pkg.clone());
                        }
                    }
                    collect_ltype_deps(pkg_id, &i.view, &mut ext_pkgs, &mut deps);
                    for (_, mt) in &i.methods {
                        collect_ltype_deps(pkg_id, mt, &mut ext_pkgs, &mut deps);
                    }
                    for ch in &i.choices {
                        collect_ltype_deps(pkg_id, &ch.arg_type, &mut ext_pkgs, &mut deps);
                        collect_ltype_deps(pkg_id, &ch.ret_type, &mut ext_pkgs, &mut deps);
                        for expr in [ch.controllers, ch.observers, ch.authorizers, ch.update]
                            .into_iter()
                            .flatten()
                        {
                            collect_expr_deps(
                                pkg_id,
                                pkg,
                                expr,
                                &mut visited_interned,
                                &mut ext_pkgs,
                                &mut deps,
                            )?;
                        }
                    }
                }
            }

            for exc in &module.exceptions {
                if let Some(msg) = &exc.message {
                    collect_expr_deps(
                        pkg_id,
                        pkg,
                        msg,
                        &mut visited_interned,
                        &mut ext_pkgs,
                        &mut deps,
                    )?;
                }
            }

            deps.remove(&mod_name);
            mod_graph.insert(mod_name, deps);
        }

        topo_check(
            pkg_id,
            "EImportCycle",
            mod_order.iter().map(String::as_str),
            &mod_graph,
        )?;

        if let Some(pkg_ver) = self.versions.get(pkg_id).and_then(|v| minor_rank(v)) {
            for dep_pkg_id in &ext_pkgs {
                if let Some(&dep_ver_str) = self.versions.get(dep_pkg_id.as_str()) {
                    if let Some(dep_ver) = minor_rank(dep_ver_str) {
                        if pkg_ver < dep_ver {
                            return Err(err(
                                pkg_id,
                                "EModuleVersionDependencies",
                                format!(
                                    "package {pkg_id} (version {:?}) depends on {dep_pkg_id} with newer version {dep_ver_str}",
                                    self.versions.get(pkg_id)
                                ),
                            ));
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Pass 2 (`Collision.scala`).
    pub(super) fn check_collisions(&self, pkg_id: &str, pkg: &Package) -> Result<(), TypeError> {
        let mut entities = Vec::new();
        for module in &pkg.modules {
            let mod_segs: Vec<String> =
                dotted_segments(pkg_id, pkg, module.name_interned_dname, "Module.name")?
                    .into_iter()
                    .map(str::to_string)
                    .collect();
            let mod_name = mod_segs.join(".");
            let mod_upper: Vec<String> = mod_segs.iter().map(|s| s.to_ascii_uppercase()).collect();
            entities.push(NamedEntity {
                kind: NamedEntityKind::ModDef,
                pretty: format!("module {mod_name}"),
                upper_segments: mod_upper.clone(),
            });

            for syn in &module.synonyms {
                let segs =
                    dotted_segments(pkg_id, pkg, syn.name_interned_dname, "DefTypeSyn.name")?;
                let sname = segs.join(".");
                let mut upper = mod_upper.clone();
                upper.extend(segs.iter().map(|s| s.to_ascii_uppercase()));
                entities.push(NamedEntity {
                    kind: NamedEntityKind::SynDef,
                    pretty: format!("type synonym {mod_name}:{sname}"),
                    upper_segments: upper,
                });
            }

            for def in &module.data_types {
                let segs =
                    dotted_segments(pkg_id, pkg, def.name_interned_dname, "DefDataType.name")?;
                let dname = segs.join(".");
                let mut def_upper = mod_upper.clone();
                def_upper.extend(segs.iter().map(|s| s.to_ascii_uppercase()));
                match &def.data_cons {
                    Some(DataCons::Record(r)) => {
                        entities.push(NamedEntity {
                            kind: NamedEntityKind::RecDef,
                            pretty: format!("record {mod_name}:{dname}"),
                            upper_segments: def_upper.clone(),
                        });
                        for f in &r.fields {
                            let fn_s =
                                interned_str(pkg_id, pkg, f.field_interned_str, "Record.field")?;
                            let mut f_upper = def_upper.clone();
                            f_upper.push(fn_s.to_ascii_uppercase());
                            entities.push(NamedEntity {
                                kind: NamedEntityKind::Field,
                                pretty: format!("record field {mod_name}:{dname}:{fn_s}"),
                                upper_segments: f_upper,
                            });
                        }
                    }
                    Some(DataCons::Variant(v)) => {
                        entities.push(NamedEntity {
                            kind: NamedEntityKind::VarDef,
                            pretty: format!("variant {mod_name}:{dname}"),
                            upper_segments: def_upper.clone(),
                        });
                        for f in &v.fields {
                            let vn =
                                interned_str(pkg_id, pkg, f.field_interned_str, "Variant.con")?;
                            let mut v_upper = def_upper.clone();
                            v_upper.push(vn.to_ascii_uppercase());
                            entities.push(NamedEntity {
                                kind: NamedEntityKind::VarCon,
                                pretty: format!("variant constructor {mod_name}:{dname}:{vn}"),
                                upper_segments: v_upper,
                            });
                        }
                    }
                    Some(DataCons::Enum(e)) => {
                        entities.push(NamedEntity {
                            kind: NamedEntityKind::EnumDef,
                            pretty: format!("enum {mod_name}:{dname}"),
                            upper_segments: def_upper.clone(),
                        });
                        for &c_idx in &e.constructors_interned_str {
                            let cname = interned_str(pkg_id, pkg, c_idx, "Enum.con")?;
                            let mut e_upper = def_upper.clone();
                            e_upper.push(cname.to_ascii_uppercase());
                            entities.push(NamedEntity {
                                kind: NamedEntityKind::EnumCon,
                                pretty: format!("enum constructor {mod_name}:{dname}:{cname}"),
                                upper_segments: e_upper,
                            });
                        }
                    }
                    Some(DataCons::Interface(_)) | None => {}
                }
            }

            for tmpl in &module.templates {
                let segs = dotted_segments(pkg_id, pkg, tmpl.tycon_interned_dname, "DefTemplate")?;
                let tname = segs.join(".");
                let mut tpl_upper = mod_upper.clone();
                tpl_upper.extend(segs.iter().map(|s| s.to_ascii_uppercase()));
                for ch in &tmpl.choices {
                    let cname = interned_str(pkg_id, pkg, ch.name_interned_str, "TemplateChoice")?;
                    let mut c_upper = tpl_upper.clone();
                    c_upper.push(cname.to_ascii_uppercase());
                    entities.push(NamedEntity {
                        kind: NamedEntityKind::Choice,
                        pretty: format!("template choice {mod_name}:{tname}:{cname}"),
                        upper_segments: c_upper,
                    });
                }
            }

            for iface in &module.interfaces {
                let segs =
                    dotted_segments(pkg_id, pkg, iface.tycon_interned_dname, "DefInterface")?;
                let iname = segs.join(".");
                let mut if_upper = mod_upper.clone();
                if_upper.extend(segs.iter().map(|s| s.to_ascii_uppercase()));
                entities.push(NamedEntity {
                    kind: NamedEntityKind::Interface,
                    pretty: format!("interface {mod_name}:{iname}"),
                    upper_segments: if_upper.clone(),
                });
                for ch in &iface.choices {
                    let cname = interned_str(pkg_id, pkg, ch.name_interned_str, "InterfaceChoice")?;
                    let mut c_upper = if_upper.clone();
                    c_upper.push(cname.to_ascii_uppercase());
                    entities.push(NamedEntity {
                        kind: NamedEntityKind::InterfaceChoice,
                        pretty: format!("interface choice {mod_name}:{iname}:{cname}"),
                        upper_segments: c_upper,
                    });
                }
            }
        }

        let mut seen: HashMap<Vec<String>, Vec<NamedEntity>> = HashMap::new();
        for ent in entities {
            let group = seen.entry(ent.upper_segments.clone()).or_default();
            for prev in group.iter() {
                let allowed = matches!(
                    (&prev.kind, &ent.kind),
                    (NamedEntityKind::VarCon, NamedEntityKind::RecDef)
                        | (NamedEntityKind::RecDef, NamedEntityKind::VarCon)
                );
                if !allowed {
                    return Err(err(
                        pkg_id,
                        "ECollision",
                        format!("collision between {} and {}", prev.pretty, ent.pretty),
                    ));
                }
            }
            group.push(ent);
        }

        Ok(())
    }
}
