//! Why a local or parameter has no row in the regs table: from GrgIdentifyCandidates' leaves (not a candidate, and the
//! test that refused it), the globreg events (made, then spilled, folded or left without a register before its pop) and
//! the IL before GlobalOptimize (every reference optimised away).

use crate::events::Addr;
use crate::regs::{Decision, Func, Leaf, MarkSite, SymKind, What};
use crate::regs_hooks::Layout;
use indexmap::IndexMap;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

/// A variable without a row. kind: `local`, `param`, `?` (no leaf seen), empty for a list of unnamed ones.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Missing {
    pub name: String,
    pub kind: String,
    pub reason: String,
}

/// The `_name:key` operands of a stretch of IL, without the underscore, in order.
fn symbols(text: &str) -> Vec<&str> {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let mut out = vec![];
    let mut at = 0;
    while let Some(k) = text[at..].find('_').map(|k| k + at) {
        let rest = &text[k + 1..];
        let n = rest.find(|c| !word(c)).unwrap_or(rest.len());
        let start = text[..k].chars().next_back().is_none_or(|c| !word(c) && !matches!(c, '?' | '@' | '$'));
        let named = rest.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic());
        if start && named && rest[n..].strip_prefix(':').is_some_and(|r| r.starts_with(|c: char| c.is_ascii_hexdigit())) {
            out.push(&rest[..n]);
        }
        at = k + 1 + n;
    }
    out
}

struct Var<'a> {
    kind: SymKind,
    address_taken: bool,
    leaves: Vec<&'a Leaf>,
    converted: bool,
    /// the name its row has when Color no longer has its name record
    alias: Option<String>,
}

/// The variables the optimiser's early IL mentions (not a call's target).
fn mentioned(il: &[String]) -> Vec<&str> {
    let mut out = vec![];
    for ln in il {
        let (head, ops) = ln.split_once('|').unwrap_or((ln, ""));
        let call = head.split_whitespace().nth(2).is_some_and(|op| op.to_lowercase().contains("call"));
        let target = ops.split_once("<-").and_then(|x| x.1.split_whitespace().next()).filter(|_| call).and_then(|t| t.split_once(':')).map(|t| t.0);
        for s in symbols(ops) {
            if !s.starts_with('_') && target.and_then(|t| t.strip_prefix('_')) != Some(s) && !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// None: the log has no candidate events.
pub fn missing(f: &Func, l: &Layout) -> Option<Vec<Missing>> {
    let c = f.candidates.as_ref()?;
    let rows: HashSet<&str> = f.rows.iter().map(|r| r.name.as_str()).collect();
    let mut vars: IndexMap<&str, Var> = IndexMap::new();
    for lf in c.leaves.iter().filter(|lf| matches!(lf.kind, SymKind::Local | SymKind::Param)) {
        let e = vars.entry(&lf.name).or_insert_with(|| Var { kind: lf.kind, address_taken: lf.address_taken, leaves: vec![], converted: false,
                                                             alias: lf.key.map(|k| format!("{}{}", lf.kind, k)) });
        e.leaves.push(lf);
        e.converted |= lf.sym.is_some_and(|s| c.converted.contains(&s));
    }
    let mut at_color: HashMap<&str, usize> = HashMap::new();
    for s in f.blocks.values().flat_map(|b| &b.il).flat_map(|t| symbols(t)) {
        *at_color.entry(s).or_default() += 1;
    }
    let mut out = vec![];
    let mut say = |name: &str, kind: String, reason: String| out.push(Missing { name: name.into(), kind, reason });
    for nm in vars.keys().copied().chain(mentioned(&c.il).into_iter().filter(|n| !vars.contains_key(n))) {
        if rows.contains(nm) {
            continue;
        }
        let refs = at_color.get(nm).copied().unwrap_or(0);
        let Some(v) = vars.get(nm) else {
            say(nm, "?".into(), if refs > 0 {
                format!("only its address is used (&{nm}, or an aggregate whose fields are separate locals): it lives in memory")
            } else {
                "every reference was removed before GrgIdentifyCandidates, by GlobalOptimize (copy or constant propagation, CSE, dead \
                 stores): its value lives in the values it was copied into".into()
            });
            continue;
        };
        let kind = v.kind.to_string();
        if let Some(a) = v.alias.as_deref().filter(|a| *a != nm && rows.contains(a)) {
            say(nm, kind, format!("= {a} in the table (its symbol has no name record by Color)"));
            continue;
        }
        let taken = if v.address_taken { " (address-taken)" } else { "" };
        if !v.converted {
            say(nm, kind, not_a_candidate(&v.leaves, l) + taken);
            continue;
        }
        let grs = globregs(f, nm);
        let reason = if !grs.is_empty() {
            before_its_pop(f, nm, &grs) + taken
        } else if v.address_taken {
            "address-taken: a candidate in the aliased set (_GrgBvAliasedCands) that no globreg was made for, so it lives in memory".into()
        } else if refs > 0 {
            format!("a register candidate left in memory before Color: no globreg was made ({refs} reference{} left at Color; a cheap \
                     symbol, GrgSpillCheapSyms [I])", if refs == 1 { "" } else { "s" })
        } else {
            "a register candidate whose references were all gone by Color (folded into other instructions or removed as dead after \
             GrgIdentifyCandidates)".into()
        };
        say(nm, kind, reason);
    }
    // unnamed ones last, together by reason
    let unnamed = |n: &str| ["local", "param"].iter().any(|k| n.strip_prefix(k).is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())));
    let (anon, mut named): (Vec<Missing>, Vec<Missing>) = out.into_iter().partition(|m| unnamed(&m.name));
    let mut by: IndexMap<String, Vec<String>> = IndexMap::new();
    for m in anon {
        by.entry(m.reason).or_default().push(m.name);
    }
    named.extend(by.into_iter().map(|(why, names)| Missing { name: names.join(" "), kind: String::new(),
                                                             reason: format!("unnamed locals (aggregate fields or compiler-made), {why}") }));
    Some(named)
}

fn not_a_candidate(leaves: &[&Leaf], l: &Layout) -> String {
    if leaves.iter().any(|l| l.volatile) {
        return "volatile (leaf flag 0x40): GrgIdentifyCandidates leaves it in memory".into();
    }
    match leaves.first() {
        Some(lf) if !lf.ssr => "no SSR (not a user variable): not a candidate".into(),
        Some(Leaf { ty: Some(ty), .. }) if ty & 0xf000 == l.cand_xclass =>
            format!("its type (word {ty:04x}, class {:04x}) is excluded by GrgIdentifyCandidates' type-class test", l.cand_xclass),
        lf => format!("not a register candidate: its type (word {}) is not enregisterable (a struct, array or a size the type table rejects), \
                       or global optimisation is off", lf.and_then(|l| l.ty).map_or("?".into(), |t| format!("{t:04x}"))),
    }
}

/// The globregs made for a variable.
fn globregs(f: &Func, name: &str) -> Vec<Addr> {
    let mut grs: Vec<Addr> = f.inserts.iter().filter_map(|i| i.web.as_ref()).filter(|w| w.rec.as_ref().is_some_and(|r| r.name == name)).map(|w| w.gr).collect();
    for d in f.decisions.iter().flatten() {
        if let What::Looked { gr, name: n, .. } = &d.what {
            if n == name && !grs.contains(gr) {
                grs.push(*gr);
            }
        }
    }
    grs
}

/// What happened to a variable's globregs before they were popped.
fn before_its_pop(f: &Func, name: &str, grs: &[Addr]) -> String {
    let dec: &[Decision] = f.decisions.as_deref().unwrap_or(&[]);
    for g in grs {
        let mut ev: Vec<&Decision> = vec![];
        for d in dec.iter().filter(|d| d.what.gr() == *g) {
            if matches!(&d.what, What::Looked { name: n, .. } if n != name) && !ev.is_empty() {
                break;                          // the record was recycled for another value
            }
            ev.push(d);
            if matches!(d.what, What::Removed { .. }) {
                break;
            }
        }
        let first = |p: fn(&What) -> bool| ev.iter().position(|d| p(&d.what));
        let spill = first(|w| matches!(w, What::Spilled { .. }));
        let looked = ev.iter().enumerate().find_map(|(k, d)| match &d.what {
            What::Looked { nrefs, ben, .. } => Some((k, nrefs, ben)),
            _ => None,
        });
        if first(|w| matches!(w, What::Subst { ok: Some(true), .. })).is_some() {
            return format!("a globreg with {} references; SpillObvious folded its def into its use (CmdSubstDef)", looked.map_or("?".into(), |l| l.1.to_string()));
        }
        if let (Some(s), Some((k, nrefs, ben))) = (spill, looked) {
            if s <= k + 2 {
                return format!("a globreg; SpillObvious spilled it before colouring (nrefs {nrefs}, benefit {ben}: no gain from a register)");
            }
        }
        let Some(rm) = first(|w| matches!(w, What::Removed { .. })).map(|k| ev[k]) else { continue };
        let marked = |s: MarkSite| ev.iter().any(|d| matches!(d.what, What::Mark { site, .. } if site == s));
        let by = f.rows.get(rm.after_pop.wrapping_sub(1));
        return match by {
            Some(by) if marked(MarkSite::Nbr) || marked(MarkSite::Nbr8) =>
                format!("a globreg; left without a register when pop {} gave {} {} (UpdateAffectedGlobregs, {}neighbour): taken off the list \
                         before its turn, so it lives in memory", by.pop, by.name, by.out.as_ref().map_or("?".into(), |o| o.to_string()),
                        if marked(MarkSite::Nbr8) { "byte-register " } else { "" }),
            _ if spill.is_some() => format!("a globreg; spilled after pop {} (it stays in memory)", rm.after_pop),
            _ => format!("a globreg; its record was retired after pop {} ({})", rm.after_pop, ev.iter().map(|d| d.what.tag()).collect::<Vec<_>>().join(" ")),
        };
    }
    format!("a globreg that was never popped (events: {})", dec.iter().filter(|d| grs.contains(&d.what.gr())).map(|d| d.what.tag()).collect::<Vec<_>>().join(" "))
}

#[cfg(test)]
mod tests {
    #[test]
    fn symbols_of_a_line() {
        assert_eq!(super::symbols(" _x:12 <- _x:12, a_b:3 ?_y:4 [_p:7f+4] _9:1 __z:2"), ["x", "x", "p", "_z"]);
    }
}
