//! The JSON a regs trace is exported as: `Snapshot` is what rasim reads (crates/rasim, lib.rs), `View` what the Python
//! tools that import c2regs read.

use crate::events::{Addr, Num};
use crate::regs::*;
use crate::regs_fp::{Fp, FpEvent, FpTerm};
use crate::regs_hooks::{AltOrder, Layout};
use crate::regs_missing::{missing, Missing};
use indexmap::IndexMap;
use serde::Serialize;

#[derive(Serialize)]
struct BlockOut {
    b: usize,
    w: i64,
    #[serde(rename = "P")]
    p: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    bb: Option<Addr>,
    /// its number in pass 1 (what `regs --blocks` lists)
    #[serde(skip_serializing_if = "Option::is_none")]
    b1: Option<usize>,
}

#[derive(Serialize)]
struct TermOut {
    b: usize,
    cost: Option<i64>,
    delta: i64,
}

#[derive(Serialize)]
struct WebOut<'a> {
    name: &'a str,
    terms: Vec<TermOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    imm: Option<&'a Imm>,
}

#[derive(Serialize)]
struct PassOut<'a> {
    n: usize,
    cls: Option<Class>,
    blocks: Vec<BlockOut>,
    grs: IndexMap<Addr, WebOut<'a>>,
    split_removed: &'a [Addr],
}

#[derive(Serialize)]
struct PopOut<'a> {
    pop: usize,
    name: &'a str,
    gr: Addr,
    prio: Num,
    #[serde(rename = "defOrd")]
    def_ord: Num,
    reg: Option<&'a Outcome>,
    npass: usize,
    cls: Option<Class>,
    ben: Num,
    kind: SymKind,
    num: Num,
    #[serde(skip_serializing_if = "Option::is_none")]
    imm: Option<&'a Imm>,
    /// what ChoosePhysReg saw when it coloured this globreg
    #[serde(skip_serializing_if = "Option::is_none")]
    choice: Option<&'a Choice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x: Option<&'a PopRecord>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum InsertOut<'a> {
    Web {
        npass: usize,
        after_pop: usize,
        #[serde(flatten)]
        web: &'a InsertedWeb,
    },
    Again { npass: usize, after_pop: usize, deferred: bool },
}

#[derive(Serialize)]
struct SplitRound<'a> {
    npass: usize,
    removed: &'a [Addr],
}

#[derive(Serialize)]
struct BuildOps<'a> {
    build: &'a str,
    ops: &'a IndexMap<String, i64>,
}

#[derive(Serialize)]
struct Il<'a> {
    order: Vec<Addr>,
    /// "I <tuple> <opcode> <line offset> <len> | dsts <- srcs"
    blocks: IndexMap<Addr, &'a [String]>,
}

#[derive(Serialize)]
struct FpBlock {
    b: usize,
    w: i64,
    bb: Addr,
}

#[derive(Serialize)]
struct FpWeb<'a> {
    name: Option<&'a str>,
    num: Option<Num>,
    terms: &'a [FpTerm],
}

#[derive(Serialize)]
struct FpPassOut<'a> {
    n: usize,
    blocks: Vec<FpBlock>,
    grs: IndexMap<Addr, FpWeb<'a>>,
}

#[derive(Serialize)]
struct FpPop<'a> {
    pop: usize,
    name: &'a str,
    gr: Addr,
    prio: Num,
    ben: Num,
    #[serde(rename = "defOrd")]
    def_ord: Num,
    num: Num,
    kind: SymKind,
    out: Option<&'a Outcome>,
    fpass: Option<usize>,
}

/// 13.10's FPColor (crates/rasim, fpcolor.rs). `num`: GLOBREG +0x1c, as in the events' sets.
#[derive(Serialize)]
struct FpOut<'a> {
    passes: Vec<FpPassOut<'a>>,
    events: &'a [FpEvent],
    pops: Vec<FpPop<'a>>,
    /// the x87 views: each a list of indices into `ilpool`
    #[serde(skip_serializing_if = "Option::is_none")]
    ils: Option<Vec<Vec<usize>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ilpool: Option<Vec<&'a str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    il0: Option<usize>,
}

/// One function's allocation for rasim: every Spillcosts pass, the pops, and what the choices were made from. Pops are
/// numbered from 1 without the ones FPColor made before the first pass.
#[derive(Serialize)]
pub struct Snapshot<'a> {
    func: &'a str,
    passes: Vec<PassOut<'a>>,
    pops: Vec<PopOut<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fp: Option<FpOut<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inserts: Option<Vec<InsertOut<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pref_events: Option<Vec<PrefEvent>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    regnames: Option<IndexMap<String, &'a str>>,
    /// another target's colouring order per class (absent: x86's)
    #[serde(skip_serializing_if = "Option::is_none")]
    regorder: Option<&'a IndexMap<String, Vec<i64>>>,
    /// the registers a call overwrites
    #[serde(skip_serializing_if = "Option::is_none")]
    regclobber: Option<&'a [i64]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    regorder_alt: Option<&'a IndexMap<String, AltOrder>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decisions: Option<Vec<Decision>>,
    /// every RemoveSplitGlobregs call, also of a pass that walks no block (it has no entry in `passes`)
    #[serde(skip_serializing_if = "Option::is_none")]
    split_rounds: Option<Vec<SplitRound<'a>>>,
    /// Spillcosts calls, also those that cost nothing
    #[serde(skip_serializing_if = "Option::is_none")]
    npasses: Option<usize>,
    /// the opcode numbers the decision rules test (absent: 14.00's)
    #[serde(skip_serializing_if = "Option::is_none")]
    c2: Option<BuildOps<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gdumps: Option<Vec<GlobregDump>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sdumps: Option<Vec<GlobregDump>>,
    /// (pass, tuple, globreg number, cost, s|d) for every reference Spillcosts costs
    #[serde(skip_serializing_if = "Option::is_none")]
    refcosts: Option<&'a [RefCost]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    missing: Option<Vec<Missing>>,
    /// the IL at Color's entry
    #[serde(skip_serializing_if = "Option::is_none")]
    il: Option<Il<'a>>,
}

fn pass_out<'a>(f: &'a Func, n: usize, p: &'a Pass) -> PassOut<'a> {
    let blocks = p.blocks.iter().map(|(b, c)| BlockOut { b: *b, w: c.w, p: c.p, bb: c.bb, b1: c.bb.and_then(|bb| f.first_number.get(&bb).copied()) }).collect();
    let mut grs: IndexMap<Addr, WebOut> = IndexMap::new();
    for t in &p.terms {
        grs.entry(t.gr).or_insert_with(|| WebOut { name: &t.name, terms: vec![], imm: p.imm.get(&t.gr) }).terms.push(TermOut { b: t.block, cost: t.cost, delta: t.delta });
    }
    PassOut { n, cls: p.cls, blocks, grs, split_removed: f.split_removed.get(&n).map_or(&[], Vec::as_slice) }
}

fn fp_out<'a>(f: &'a Func, fp: &'a Fp) -> FpOut<'a> {
    let passes = fp.passes.iter().map(|p| {
        let name = |gr: Addr| fp.events.iter().rev().find_map(|e| match e {
            FpEvent::Ins { npass, gr: g, name, .. } if *npass == p.n && *g == gr => Some(name.as_str()),
            _ => None,
        });
        FpPassOut {
            n: p.n,
            blocks: p.blocks.iter().map(|(b, (w, bb))| FpBlock { b: *b, w: *w, bb: *bb }).collect(),
            grs: p.terms.iter().map(|(g, ts)| (*g, FpWeb { name: name(*g), num: ts.last().map(|t| t.num), terms: ts })).collect(),
        }
    }).collect();
    let pops = fp.pops.iter().filter_map(|k| f.rows.get(*k)).enumerate().map(|(k, r)| FpPop {
        pop: k + 1, name: &r.name, gr: r.gr, prio: r.prio, ben: r.ben, def_ord: r.def_ord, num: r.num, kind: r.kind, out: r.out.as_ref(), fpass: r.fpass }).collect();
    let mut out = FpOut { passes, events: &fp.events, pops, ils: None, ilpool: None, il0: None };
    if !fp.views.is_empty() {
        let mut pool: IndexMap<&str, ()> = IndexMap::new();
        out.ils = Some(fp.views.iter().map(|v| v.iter().map(|x| pool.insert_full(x, ()).0).collect()).collect());
        out.ilpool = Some(pool.into_keys().collect());
        out.il0 = fp.first_view;
    }
    out
}

/// The snapshot of one function.
pub fn snapshot<'a>(f: &'a Func, l: &'a Layout) -> Snapshot<'a> {
    let nfp = f.rows.iter().filter(|r| r.npass == 0).count();        // popped by FPColor, before any Spillcosts pass
    let rows = || f.rows.iter().filter(|r| r.npass != 0);
    let after = |n: usize| n.saturating_sub(nfp);
    let dumps = |d: &[GlobregDump]| (!d.is_empty()).then(|| d.iter().map(|d| GlobregDump { after_pop: after(d.after_pop), ..d.clone() }).collect());
    let mut s = Snapshot {
        func: &f.name,
        passes: f.passes.iter().filter(|p| !p.1.blocks.is_empty()).map(|(n, p)| pass_out(f, *n, p)).collect(),
        pops: rows().map(|r| PopOut { pop: r.pop - nfp, name: &r.name, gr: r.gr, prio: r.prio, def_ord: r.def_ord, reg: r.out.as_ref(), npass: r.npass, cls: r.cls,
                                      ben: r.ben, kind: r.kind, num: r.num, imm: r.imm.as_ref(), choice: r.choice.as_ref(), x: r.rec.as_ref() }).collect(),
        fp: f.fp.as_ref().map(|fp| fp_out(f, fp)),
        inserts: None, pref_events: None, regnames: None, regorder: None, regclobber: None, regorder_alt: None,
        decisions: None, split_rounds: None, npasses: None, c2: None,
        gdumps: dumps(&f.split_dumps),
        sdumps: dumps(&f.pass_dumps),
        refcosts: (!f.ref_costs.is_empty()).then_some(&f.ref_costs),
        missing: missing(f, l),
        il: (!f.blocks.is_empty()).then(|| Il { order: f.order.iter().filter(|b| f.blocks.contains_key(*b)).copied().collect(),
                                                blocks: f.blocks.iter().map(|(b, x)| (*b, x.il.as_slice())).collect() }),
    };
    if rows().any(|r| r.choice.is_some()) || !f.inserts.is_empty() {
        s.inserts = Some(f.inserts.iter().map(|i| match &i.web {
            Some(web) => InsertOut::Web { npass: i.npass, after_pop: after(i.after_pop), web },
            None => InsertOut::Again { npass: i.npass, after_pop: after(i.after_pop), deferred: true },
        }).collect());
        s.pref_events = Some(f.pref_events.iter().map(|e| PrefEvent { after_pop: after(e.after_pop), ..e.clone() }).collect());
        s.regnames = Some(l.reg_names().into_iter().map(|(k, n)| (k.to_string(), n)).collect());
        if let Some(m) = &l.model {
            s.regorder = Some(&m.order);
            s.regclobber = Some(&m.clobber);
            s.regorder_alt = (!m.order_alt.is_empty()).then_some(&m.order_alt);
        }
    }
    if f.decisions.is_some() || rows().any(|r| r.rec.is_some()) {
        s.decisions = Some(f.decisions.iter().flatten().map(|d| Decision { after_pop: after(d.after_pop), ..d.clone() }).collect());
        s.split_rounds = Some(f.split_removed.iter().map(|(n, g)| SplitRound { npass: *n, removed: g }).collect());
        s.npasses = Some(f.passes.keys().next_back().copied().unwrap_or(0));
        s.c2 = (!l.ops.is_empty()).then(|| BuildOps { build: &l.build, ops: &l.ops });
    }
    s
}

impl Snapshot<'_> {
    /// The text of an exported file: one value per line, not indented.
    pub fn to_json(&self) -> Result<String, String> {
        to_json(self, b"")
    }
}

/// JSON with one value per line, each level indented by `indent`.
pub fn to_json<T: Serialize>(x: &T, indent: &[u8]) -> Result<String, String> {
    let mut out = vec![];
    x.serialize(&mut serde_json::Serializer::with_formatter(&mut out, serde_json::ser::PrettyFormatter::with_indent(indent))).map_err(|e| e.to_string())?;
    String::from_utf8(out).map_err(|e| e.to_string())
}

#[derive(Serialize)]
struct RowView<'a> {
    gr: Addr,
    cls: Option<Class>,
    name: &'a str,
    kind: SymKind,
    prio: Num,
    ben: Num,
    refs: Num,
    dord: Num,
    id: Num,
    /// `eax:-2`: a register tried and its weight
    cands: Vec<String>,
    out: Option<&'a Outcome>,
    pop: usize,
    npass: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    fpass: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    imm: Option<&'a Imm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    choice: Option<&'a Choice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x: Option<&'a PopRecord>,
}

#[derive(Serialize)]
struct PassView<'a> {
    n: usize,
    cls: Option<Class>,
    /// (block, w, P, BB)
    blocks: Vec<(usize, i64, i64, Option<Addr>)>,
    /// (block, variable, globreg, cost, term)
    terms: Vec<(usize, &'a str, Addr, Option<i64>, i64)>,
    imm: IndexMap<Addr, &'a Imm>,
}

#[derive(Serialize)]
struct FpEventView<'a> {
    t: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    gr: Option<Addr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
}

/// One function's records as c2regs.parse hands them to the Python tools.
#[derive(Serialize)]
pub struct View<'a> {
    name: &'a str,
    base: i64,
    rows: Vec<RowView<'a>>,
    passes: Vec<PassView<'a>>,
    bborder: &'a [Addr],
    lines: IndexMap<Addr, &'a std::collections::BTreeSet<i64>>,
    ilb: IndexMap<Addr, &'a [String]>,
    splitrm: &'a std::collections::BTreeMap<usize, Vec<Addr>>,
    dec: Option<&'a [Decision]>,
    fp: Option<Vec<FpEventView<'a>>>,
    fields: &'a IndexMap<String, String>,
    missing: Option<Vec<Missing>>,
}

pub fn view<'a>(f: &'a Func, l: &Layout) -> View<'a> {
    View {
        name: &f.name,
        base: f.base_line,
        rows: f.rows.iter().map(|r| RowView {
            gr: r.gr, cls: r.cls, name: &r.name, kind: r.kind, prio: r.prio, ben: r.ben, refs: r.refs, dord: r.def_ord, id: r.num,
            cands: r.cands.iter().map(|(n, w)| format!("{n}:{w}")).collect(), out: r.out.as_ref(), pop: r.pop, npass: r.npass, fpass: r.fpass,
            imm: r.imm.as_ref(), choice: r.choice.as_ref(), note: r.repopped.then_some("re-popped"), x: r.rec.as_ref() }).collect(),
        passes: f.passes.iter().map(|(n, p)| PassView {
            n: *n, cls: p.cls,
            blocks: p.blocks.iter().map(|(b, c)| (*b, c.w, c.p, c.bb)).collect(),
            terms: p.terms.iter().map(|t| (t.block, t.name.as_str(), t.gr, t.cost, t.delta)).collect(),
            imm: p.imm.iter().map(|(g, i)| (*g, i)).collect() }).collect(),
        bborder: &f.order,
        lines: f.blocks.iter().map(|(b, x)| (*b, &x.lines)).collect(),
        ilb: f.blocks.iter().map(|(b, x)| (*b, x.il.as_slice())).collect(),
        splitrm: &f.split_removed,
        dec: f.decisions.as_deref(),
        fp: f.fp.as_ref().map(|fp| fp.events.iter().map(|e| FpEventView { t: e.tag(), gr: e.web().map(|w| w.0), name: e.web().and_then(|w| w.1) }).collect()),
        fields: &f.fields,
        missing: missing(f, l),
    }
}
