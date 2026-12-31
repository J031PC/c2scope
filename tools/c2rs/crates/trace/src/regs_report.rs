//! `c2trace.py regs` as tables: the globregs in pop order, why one got its priority and its register, and the blocks the
//! terms come from.

use crate::events::{Addr, Num};
use crate::regs::*;
use crate::regs_fp::{EndSite, FpEvent, FpTerm, FpTermKind, FpTest};
use crate::regs_hooks::Layout;
use crate::regs_missing::missing;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write;

/// ` = 1000 (const, 4 bytes) k1000` for an immediate candidate.
fn imm_note(i: Option<&Imm>) -> String {
    i.map_or(String::new(), |i| format!(" = {} ({}, {} bytes){}", i.text, i.kind(), i.size, i.kname().map_or(String::new(), |k| format!(" {k}"))))
}

fn copies(k: i64) -> String {
    format!("{k} cop{}", if k == 1 { "y" } else { "ies" })
}

/// The registers tried for a row. The VC6 back ends log every register of the class before the test that skips the
/// ones not in the web's avail set: those are left out when the set was traced.
fn candidates(r: &Row, l: &Layout) -> String {
    let open: Option<HashSet<&str>> = r.choice.as_ref().and_then(|c| c.avail.as_ref()).filter(|_| l.cands_all)
        .map(|a| a.iter().filter_map(|q| l.reg_name(*q)).collect());
    r.cands.iter().filter(|c| open.as_ref().is_none_or(|o| o.contains(c.0.as_str()))).map(|c| format!("{}:{}", c.0, c.1)).collect::<Vec<_>>().join(" ")
}

fn reg(l: &Layout, q: i64) -> String {
    l.reg_name(q).map_or_else(|| format!("reg{q}"), str::to_string)
}

fn src_lines(f: &Func, bb: Option<Addr>) -> String {
    let ls = bb.and_then(|b| f.blocks.get(&b)).map(|b| &b.lines);
    match (ls.and_then(BTreeSet::first), ls.and_then(BTreeSet::last)) {
        (Some(a), Some(b)) if a != b => format!("src +{a}..+{b}"),
        (Some(a), _) => format!("src +{a}"),
        _ => String::new(),
    }
}

/// Why ChoosePhysReg gave a row its register (regalloc.md 4): w[R] = the PREF counts for R of the uncoloured neighbours
/// with benefit > 0 (if R is still theirs) + 100 x benefit where R is a neighbour's last register - the row's own PREF
/// count for R; the lowest w among the registers still allowed wins, ties go to the earlier one in the order.
fn why_register(f: &Func, r: &Row, l: &Layout) -> Vec<String> {
    let Some((c, avail)) = r.choice.as_ref().and_then(|c| Some((c, c.avail.as_ref()?))) else { return vec![] };
    let order = l.int_order();
    let mut w: BTreeMap<i64, i64> = BTreeMap::new();
    let mut why: indexmap::IndexMap<i64, Vec<String>> = Default::default();
    for n in &c.nbrs {
        let ben = n.ben.get().unwrap_or(0);
        if ben <= 0 {
            continue;
        }
        for (q, k) in n.prefs.iter().filter(|p| n.avail.contains(&p.0)) {
            *w.entry(*q).or_default() += k;
            why.entry(*q).or_default().push(format!("+{k} neighbour {} prefers it ({})", n.name, copies(*k)));
        }
        if let [q] = n.avail[..] {
            *w.entry(q).or_default() += 100 * ben;
            why.entry(q).or_default().push(format!("+{} it is neighbour {}'s last register (100 x benefit {ben})", 100 * ben, n.name));
        }
    }
    let mut own: indexmap::IndexMap<i64, i64> = Default::default();
    for (q, k) in &c.prefs {
        *own.entry(*q).or_default() += k;
    }
    // where the row's own preferences came from: Spillcosts' copies, coloured partners
    let mut from: HashMap<i64, Vec<String>> = HashMap::new();
    for e in f.pref_events.iter().filter(|e| e.gr == r.gr && e.after_pop < r.pop && e.npass <= r.npass) {
        from.entry(e.reg).or_default().push(e.site.replace('G', &r.name));
    }
    for o in f.rows.iter().filter(|o| o.pop < r.pop) {
        let partner = o.choice.as_ref().is_some_and(|c| c.partners.iter().any(|t| t.gr == r.gr && t.coloured != Some(true)));
        if let Some((q, n)) = o.register().filter(|_| partner).and_then(|n| l.reg_names().into_iter().find(|x| x.1 == n)) {
            from.entry(q).or_default().push(format!("copy partner {} coloured {n}", o.name));
        }
    }
    for (q, k) in &own {
        *w.entry(*q).or_default() -= k;
        let mut hs: indexmap::IndexMap<&str, usize> = Default::default();
        for h in from.get(q).into_iter().flatten() {
            *hs.entry(h).or_default() += 1;
        }
        let hs = hs.iter().map(|(h, n)| if *n > 1 { format!("{h} x{n}") } else { h.to_string() }).collect::<Vec<_>>().join(", ");
        why.entry(*q).or_default().push(format!("-{k} its own preference ({} with {}{}{hs})", copies(*k), reg(l, *q), if hs.is_empty() { "" } else { ": " }));
    }
    let weight = |q: i64| w.get(&q).copied().unwrap_or(0);
    let allowed: Vec<i64> = order.iter().copied().filter(|q| avail.contains(q)).collect();
    let Some(best) = allowed.iter().copied().min_by_key(|q| weight(*q)) else { return vec![] };
    let got = r.out.as_ref().map_or(String::new(), |o| o.to_string());
    let at = |q: i64| order.iter().position(|x| *x == q).unwrap_or(99);
    let distinct = avail.iter().collect::<HashSet<_>>().len();
    let mut head = format!("      register {}: weight {}, the lowest of {distinct} registers still allowed{}", reg(l, best), weight(best),
                           if got.is_empty() || got == reg(l, best) { String::new() } else { format!("  (MISMATCH: c2 gave {got})") });
    let ties: Vec<String> = allowed.iter().filter(|q| at(**q) > at(best) && weight(**q) == weight(best) && why.contains_key(*q)).map(|q| reg(l, *q)).collect();
    if !ties.is_empty() {
        let _ = write!(head, "; ties with {} go to the earlier register in the order", ties.join(" "));
    }
    let mut out = vec![head];
    let first3 = order.iter().take(3).map(|q| reg(l, *q)).collect::<Vec<_>>().join(" ");
    let lost: Vec<String> = allowed.iter().take_while(|q| **q != best).map(|q| format!("{} {:+}", reg(l, *q), weight(*q))).collect();
    out.push(if lost.is_empty() {
        format!("        the first allowed register in the order ({first3} ..)")
    } else {
        format!("        earlier in the order ({first3} ..) and allowed: {}{}", lost[..lost.len().min(8)].join(" "), if lost.len() > 8 { " .." } else { "" })
    });
    let gone: Vec<String> = order.iter().filter(|q| !avail.contains(q)).map(|q| reg(l, *q)).collect();
    if !gone.is_empty() {
        out.push(format!("        not allowed: {}", gone.join(" ")));
    }
    why.sort_by_key(|q, _| at(*q));
    out.extend(why.iter().filter(|(q, _)| avail.contains(q) || own.contains_key(*q)).map(|(q, s)| format!("        {:<5} {:+5} = {}", reg(l, *q), weight(*q), s.join("; "))));
    out
}

/// The number of a block in pass 1 when it is another one in `pass` (`-`: not walked there).
fn first_number(f: &Func, pass: usize, block: usize, bb: Option<Addr>) -> Option<String> {
    let bb = bb.filter(|_| pass > 1)?;
    match f.first_number.get(&bb) {
        Some(k) if *k == block => None,
        k => Some(k.map_or("-".into(), usize::to_string)),
    }
}

/// The breakdown of an FPColor web (13.10): per block, its FPSpillcosts terms (cost * w, no pressure factor).
fn why_fp(f: &Func, r: &Row, terms: &[FpTerm]) -> Vec<String> {
    let mut by: BTreeMap<(usize, bool, Option<usize>), Vec<&FpTerm>> = BTreeMap::new();
    for t in terms {
        let edge = t.kind == FpTermKind::Edge;
        by.entry((t.b, edge, t.succ.filter(|_| edge))).or_default().push(t);
    }
    let mut out = vec![];
    for ((b, edge, succ), ts) in by {
        let what = if edge {
            format!("live out, not into block {}: popped on the edge", succ.map_or("None".into(), |s| s.to_string()))
        } else {
            [(FpTermKind::Enter, "enterload"), (FpTermKind::Def, "def"), (FpTermKind::Use, "use"), (FpTermKind::Store, "store")].iter().filter_map(|(k, name)| {
                let c: Vec<String> = ts.iter().filter(|t| t.kind == *k).filter_map(|t| t.cost).map(|c| c.to_string()).collect();
                (!c.is_empty()).then(|| format!("{name} {}", c.join("+")))
            }).collect::<Vec<_>>().join(", ")
        };
        let d: i64 = ts.iter().map(|t| t.delta).sum();
        out.push(format!("      block {b:3}  w={:<2}  {:<49} {}", ts[0].w, format!("{what} -> {d:+}"), if edge { String::new() } else { src_lines(f, Some(ts[0].bb)) }));
    }
    if let Some(FpEvent::Check { ok: Some(Num::Is(0)), why, .. }) = f.fp.as_ref().zip(r.fpcheck).and_then(|(fp, k)| fp.events.get(k)) {
        let mut said = HashSet::new();
        for w in why.iter().filter(|w| !matches!(w.ret(), None | Some(Num::Is(0)))) {
            let line = |s: &EndSite| s.line.map_or("None".into(), |n| n.to_string());
            let t = match w {
                FpTest::End { site: Some(s @ EndSite { cname: Some(c), .. }), .. } => format!(
                    "coloured web {c} ends at src +{} while {} is on the x87 stack above it (InsertColoredLifetimeEndSplit: split there)", line(s), r.name),
                FpTest::End { site, .. } => format!(
                    "a coloured web defined at src +{}, while {} is live, outlives {} (InsertColoredLifetimeEndSplit at that def: split there)",
                    site.as_ref().map_or("None".into(), line), r.name, r.name),
                FpTest::Join { ret } => format!("SplitAtMismatchedFlowJoinPoints (defs at different stack depths) returned {}", ret.unwrap_or(Num::Unread)),
                FpTest::Post { ret } => format!("SplitAtPostDefEndPoints returned {}", ret.unwrap_or(Num::Unread)),
                FpTest::Ext { ret } => format!("CanExtendLifetime returned {}", ret.unwrap_or(Num::Unread)),
            };
            if said.insert(t.clone()) {
                out.push(format!("      not colourable: {t}"));
            }
        }
    }
    out
}

/// The table of every function, and the breakdown of the variables `why` names (`*`: all; `imm=1000`, `imm=&ga`: an
/// immediate candidate by its value).
pub fn report(funcs: &[Func], l: &Layout, all_classes: bool, why: &BTreeSet<String>) -> String {
    let mut out: Vec<String> = vec![];
    for f in funcs {
        let rows: Vec<&Row> = f.rows.iter().filter(|r| all_classes || r.cls.is_none_or(|c| c == Class::INT)).collect();
        out.push(format!("{}  ({} globregs{})", f.name, rows.len(), if all_classes { "" } else { ", int class" }));
        if rows.is_empty() {
            continue;
        }
        let w = rows.iter().map(|r| r.name.chars().count()).max().unwrap_or(0).max(4);
        out.push(format!("  pop  {:<w$} {:<5} {:>6} {:>7} {:>4} {:>4}  {:<12}  cands (weight)", "var", "kind", "prio", "benefit", "refs", "def", "-> reg"));
        for r in &rows {
            let cls = if all_classes { format!("  [{}]", r.cls.map_or("class None".into(), |c| c.to_string())) } else { String::new() };
            let note = imm_note(r.imm.as_ref());
            out.push(format!("  {:3}  {:<w$} {:<5} {:>6} {:>7} {:>4} {:>4}  {:<12}  {}{cls}{}{note}", r.pop, r.name, r.kind, r.prio, r.ben, r.refs, r.def_ord,
                             r.out.as_ref().map_or("-".into(), |o| o.to_string()), candidates(r, l), if note.is_empty() { "" } else { "  " }));
        }
        let ms = missing(f, l).unwrap_or_default();
        if !ms.is_empty() {
            out.push("  not in the table (locals and parameters with no globreg row; `regs --why` cannot break these down):".into());
            let w = ms.iter().filter(|m| !m.kind.is_empty()).map(|m| m.name.chars().count()).max().unwrap_or(4);
            out.extend(ms.iter().map(|m| if m.kind.is_empty() { format!("    {}: {}", m.reason, m.name) } else { format!("    {:<w$} {:<5} {}", m.name, m.kind, m.reason) }));
        }
        for r in rows {
            if why.contains(&r.name) || why.contains("*") || r.imm.as_ref().is_some_and(|i| why.contains(&format!("imm={}", i.text))) {
                why_row(f, r, l, &mut out);
            }
        }
        for var in why {
            for (n, p) in &f.passes {
                let mut tot: indexmap::IndexMap<Addr, i64> = Default::default();
                for t in p.terms.iter().filter(|t| t.name == *var) {
                    *tot.entry(t.gr).or_default() += t.delta;
                }
                if !tot.is_empty() {
                    out.push(format!("  {var}: Spillcosts pass {n} prio {}", tot.iter().map(|(g, t)| format!("{t} (gr {g})")).collect::<Vec<_>>().join(", ")));
                }
            }
        }
        out.push(String::new());
    }
    out.join("\n")
}

/// `--why` of one row.
fn why_row(f: &Func, r: &Row, l: &Layout, out: &mut Vec<String>) {
    let tot: i64 = match &r.terms {
        Terms::Color(t) => t.iter().map(|t| t.delta).sum(),
        Terms::Fp(t) => t.iter().map(|t| t.delta).sum(),
    };
    out.push(format!("  why {}{} (pop {}): prio {} = {tot}{}", r.name, imm_note(r.imm.as_ref()), r.pop, r.prio, if r.prio == Num::Is(tot) {
        ""
    } else if r.npass == 0 {
        "  (FPColor: no costing terms were traced for this web)"
    } else {
        "  (MISMATCH: terms do not add up; split or recomputed range)"
    }));
    let terms = match &r.terms {
        Terms::Fp(t) => return out.extend(why_fp(f, r, t)),
        Terms::Color(t) => t,
    };
    out.extend(why_register(f, r, l));
    if r.npass > 1 && !terms.is_empty() {
        out.push(format!("      (block numbers of Spillcosts pass {}, as rasim and --block use them; [p1 block K] = the number --blocks lists)", r.npass));
    }
    for t in terms {
        let what = match t.cost {
            Some(c) => format!("refs cost {c} -> {:+}", t.delta),
            None => format!("live through, unreferenced -> {:+}", t.delta),
        };
        let row = format!("      block {:3}  w={:<2} P={:<2}  {what:<44} {}", t.block, t.w, t.p, src_lines(f, t.bb));
        out.push(row.trim_end().to_string() + &first_number(f, r.npass, t.block, t.bb).map_or(String::new(), |k| format!(" [p1 block {k}]")));
    }
}

/// `--blocks LO-HI`: the IL at Color's entry of these blocks, numbered as in Spillcosts pass `npass`.
pub fn blocks(f: &Func, lo: usize, hi: usize, npass: usize) -> String {
    let mut out: Vec<String> = vec![];
    for (b, c) in f.passes.get(&npass).iter().flat_map(|p| p.blocks.iter()).filter(|x| lo <= *x.0 && *x.0 <= hi) {
        let bb = c.bb.map_or("None".into(), |b| b.to_string());
        let note = if npass == 1 {
            let other: Vec<String> = f.passes.iter().filter(|p| *p.0 > 1)
                .flat_map(|(n, p)| p.blocks.iter().filter(|x| x.1.bb == c.bb).map(move |(b, _)| format!("pass {n}: block {b}"))).collect();
            if other.is_empty() { String::new() } else { format!("; {}", other.join(", ")) }
        } else {
            format!("; pass 1: block {}", c.bb.and_then(|b| f.first_number.get(&b)).map_or("- (not walked)".into(), usize::to_string))
        };
        out.push(format!("  block {b}{}  w={} P={}  (BB {bb}{note})", if npass == 1 { String::new() } else { format!(" of pass {npass}") }, c.w, c.p));
        out.extend(c.bb.and_then(|b| f.blocks.get(&b)).iter().flat_map(|b| &b.il).map(|x| format!("      {x}")));
    }
    if out.is_empty() && npass != 1 {
        return format!("  (Spillcosts pass {npass} walked no block numbered {lo}..{hi})");
    }
    out.join("\n")
}

/// `--block N`: every globreg with a term in block N, per Spillcosts pass: the values competing there.
pub fn block_view(f: &Func, want: usize, npass: Option<usize>) -> String {
    let mut out: Vec<String> = vec![];
    for (n, p) in f.passes.iter().filter(|p| npass.is_none_or(|n| n == *p.0)) {
        let mut ts: Vec<&PassTerm> = p.terms.iter().filter(|t| t.block == want).collect();
        let Some(c) = p.blocks.get(&want).filter(|_| !ts.is_empty()) else { continue };
        let refd = ts.iter().filter(|t| t.cost.is_some()).count();
        let bb = c.bb.map_or(String::new(), |bb| format!(" (BB {bb}{})", first_number(f, *n, want, c.bb).map_or(String::new(), |k| format!("; pass 1: block {k}"))));
        out.push(format!("  block {want}, Spillcosts pass {n}{bb}: w={} P={} (P counts every referenced globreg, coloured ones too; listed: the {refd} \
                          uncoloured referenced + {} live-through ones whose prio changes)", c.w, c.p, ts.len() - refd));
        ts.sort_by_key(|t| (t.cost.is_none(), -t.delta));
        out.extend(ts.iter().map(|t| {
            let note = imm_note(p.imm.get(&t.gr));
            format!("      {:<28} gr {:<8} {}{}{note}", t.name, format!("{}", t.gr), match t.cost {
                Some(c) => format!("cost {c} -> {:+}", t.delta),
                None => format!("live through -> {:+}", t.delta),
            }, if note.is_empty() { "" } else { "  " })
        }));
    }
    if out.is_empty() { format!("  (no terms recorded for block {want})") } else { out.join("\n") }
}
