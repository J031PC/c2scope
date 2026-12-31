//! 13.00 / 13.10's x87 allocator, FPColor (docs/c2/port-1310.md 12, x87.md 11): its costing passes, its priority list and
//! its colourability tests, from the events of a build table's hooks.regs_fp.

use crate::events::{Addr, Dump, LogError, Num, Values, Word};
use crate::regs::{name_at, Class, FpSplit, Func, Outcome, Row, SymKind, Terms};
use crate::regs_hooks::{FpHook, Layout};
use indexmap::IndexMap;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FpTermKind {
    /// an enterload: a negative cost
    Enter,
    Def,
    Use,
    /// the leave-store of a split piece: a negative cost
    Store,
    /// live out of the block but not into `succ`: popped on that edge
    Edge,
}

/// One FPSpillcosts term of a web; delta = cost * w, of an edge -w(succ).
#[derive(Clone, Debug, Serialize)]
pub struct FpTerm {
    pub b: usize,
    pub kind: FpTermKind,
    pub cost: Option<i64>,
    pub w: i64,
    pub delta: i64,
    pub succ: Option<usize>,
    pub op: Option<i64>,
    /// a use that ends the web
    pub dies: Option<bool>,
    #[serde(skip)]
    pub bb: Addr,
    #[serde(skip)]
    pub num: Num,
}

#[derive(Clone, Debug)]
pub struct FpPass {
    pub n: usize,
    /// number -> (w, BB)
    pub blocks: BTreeMap<usize, (i64, Addr)>,
    pub terms: IndexMap<Addr, Vec<FpTerm>>,
}

/// InsertColoredLifetimeEndSplit's arguments: the instruction, the web and the coloured web that ends there.
#[derive(Clone, Debug, Serialize)]
pub struct EndSite {
    pub at: Option<Addr>,
    pub line: Option<i64>,
    pub web: Num,
    pub c: Option<Addr>,
    pub cnum: Option<Num>,
    pub cname: Option<String>,
}

/// A sub-test of FPCheckColorability and what it returned.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "test", rename_all = "lowercase")]
pub enum FpTest {
    /// InsertColoredLifetimeEndSplit
    End {
        #[serde(flatten)]
        site: Option<EndSite>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ret: Option<Num>,
    },
    /// SplitAtMismatchedFlowJoinPoints
    Join {
        #[serde(skip_serializing_if = "Option::is_none")]
        ret: Option<Num>,
    },
    /// SplitAtPostDefEndPoints
    Post {
        #[serde(skip_serializing_if = "Option::is_none")]
        ret: Option<Num>,
    },
    /// CanExtendLifetime
    Ext {
        #[serde(skip_serializing_if = "Option::is_none")]
        ret: Option<Num>,
    },
}

impl FpTest {
    fn of(h: FpHook) -> Option<FpTest> {
        match h {
            FpHook::TestEnd => Some(FpTest::End { site: None, ret: None }),
            FpHook::TestJoin => Some(FpTest::Join { ret: None }),
            FpHook::TestPost => Some(FpTest::Post { ret: None }),
            FpHook::TestExtend => Some(FpTest::Ext { ret: None }),
            _ => None,
        }
    }
    pub fn ret(&self) -> Option<Num> {
        match self {
            FpTest::End { ret, .. } | FpTest::Join { ret } | FpTest::Post { ret } | FpTest::Ext { ret } => *ret,
        }
    }
    fn returned(&mut self, r: Num) {
        match self {
            FpTest::End { ret, .. } | FpTest::Join { ret } | FpTest::Post { ret } | FpTest::Ext { ret } => *ret = Some(r),
        }
    }
}

/// What FPColor did, in order.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "t", rename_all = "lowercase")]
pub enum FpEvent {
    /// an FPSpillcosts call
    Pass { n: usize, after_pop: usize },
    /// FPAddToPriorityList; head: the list it is inserted into
    Ins {
        npass: usize,
        gr: Addr,
        num: Num,
        prio: Num,
        ben: Num,
        #[serde(rename = "defOrd")]
        def_ord: Num,
        nrefs: Num,
        head: Option<Addr>,
        name: String,
        kind: Option<SymKind>,
        after_pop: usize,
    },
    /// FPSpillWorthless
    Drop { gr: Addr, num: Num, after_pop: usize },
    Pop { gr: Addr, num: Num, after_pop: usize },
    /// FPCheckColorability; il: the dump of the x87 view made at its entry
    Check {
        gr: Option<Addr>,
        num: Num,
        why: Vec<FpTest>,
        after_pop: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        il: Option<usize>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ok: Option<Num>,
    },
    Kept { gr: Addr, after_pop: usize },
    Nocolor { gr: Addr, after_pop: usize },
    /// FPUpdateRegisterPressure's split set after a colouring
    Press { set: Vec<i64>, after_pop: usize },
    /// FPInitialRegPressure's split set
    Init { set: Vec<i64>, after_pop: usize },
    /// FPRemoveSplitGlobregs: the split set (its first 4 chunks)
    Split { set: Vec<i64>, after_pop: usize },
    /// a member of the split set leaves the list
    Rm { gr: Addr, num: Num, name: String, after_pop: usize },
    /// a worthless web stays: it is in the initial split set
    Keep { gr: Addr, num: Num, name: String, after_pop: usize },
    /// ColMakeSplitPoint inside FPColor
    Csp { tup: Option<Addr>, op: Option<i64>, line: Option<i64>, set: Vec<i64>, after_pop: usize },
    /// FPMakeSplitPoint
    Fsp { tup: Option<Addr>, op: Option<i64>, line: Option<i64>, set: Vec<i64>, after_pop: usize },
}

impl FpEvent {
    /// The web of an event that takes it off the list: (it, whether it was popped or dropped)
    fn taken(&self) -> Option<Addr> {
        match self {
            FpEvent::Pop { gr, .. } | FpEvent::Drop { gr, .. } => Some(*gr),
            _ => None,
        }
    }
    /// (gr, name) of a web that enters the list, or a pop's gr: what c2force reads.
    pub fn web(&self) -> Option<(Addr, Option<&str>)> {
        match self {
            FpEvent::Ins { gr, name, .. } | FpEvent::Rm { gr, name, .. } | FpEvent::Keep { gr, name, .. } => Some((*gr, Some(name))),
            FpEvent::Drop { gr, .. } | FpEvent::Pop { gr, .. } | FpEvent::Kept { gr, .. } | FpEvent::Nocolor { gr, .. } => Some((*gr, None)),
            FpEvent::Check { gr, .. } => gr.map(|g| (g, None)),
            _ => None,
        }
    }
    pub fn tag(&self) -> &'static str {
        match self {
            FpEvent::Pass { .. } => "pass",
            FpEvent::Ins { .. } => "ins",
            FpEvent::Drop { .. } => "drop",
            FpEvent::Pop { .. } => "pop",
            FpEvent::Check { .. } => "check",
            FpEvent::Kept { .. } => "kept",
            FpEvent::Nocolor { .. } => "nocolor",
            FpEvent::Press { .. } => "press",
            FpEvent::Init { .. } => "init",
            FpEvent::Split { .. } => "split",
            FpEvent::Rm { .. } => "rm",
            FpEvent::Keep { .. } => "keep",
            FpEvent::Csp { .. } => "csp",
            FpEvent::Fsp { .. } => "fsp",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Fp {
    pub passes: Vec<FpPass>,
    pub events: Vec<FpEvent>,
    /// the popped webs: the function's row numbers
    pub pops: Vec<usize>,
    /// the x87 view of the function (`T X` lines) at each entry that logs it
    pub views: Vec<Vec<String>>,
    /// the view at FPInitialRegPressure's entry
    pub first_view: Option<usize>,
    /// the block being costed: number, w, BB
    blk: Option<(usize, i64, Addr)>,
}

impl Fp {
    pub fn view_line(&mut self, s: &str) {
        if let Some(v) = self.views.last_mut() {
            v.push(s.to_string());
        }
    }

    fn open_view(&mut self) -> usize {
        self.views.push(vec![]);
        self.views.len() - 1
    }

    /// The terms of a web in the last pass that costed it.
    pub fn terms_of(&self, gr: Addr) -> Vec<FpTerm> {
        self.passes.iter().rev().find_map(|p| p.terms.get(&gr)).cloned().unwrap_or_default()
    }

    /// FPColor popped the web of row `row`, or dropped it.
    pub fn popped(&mut self, gr: Addr, num: Num, row: usize, dropped: bool) {
        let after_pop = self.pops.len();
        self.events.push(if dropped { FpEvent::Drop { gr, num, after_pop } } else { FpEvent::Pop { gr, num, after_pop } });
        self.pops.push(row);
    }

    pub fn outcome(&mut self, gr: Addr, kept: bool) {
        let after_pop = self.pops.len();
        self.events.push(if kept { FpEvent::Kept { gr, after_pop } } else { FpEvent::Nocolor { gr, after_pop } });
    }

    /// The tests of the check that is running.
    fn running_check(&mut self) -> Option<&mut Vec<FpTest>> {
        self.events.iter_mut().rev().find_map(|e| match e {
            FpEvent::Check { why, ok, .. } => Some((why, ok.is_none())),
            _ => None,
        }).filter(|c| c.1).map(|c| c.0)
    }

    fn term(&mut self, gr: Addr, t: FpTerm) {
        if let Some(p) = self.passes.last_mut() {
            p.terms.entry(gr).or_default().push(t);
        }
    }

    /// Why a web was split before its pop.
    fn split_cause(&self) -> FpSplit {
        let mut popped = false;
        let mut depth = false;
        for e in &self.events {
            match e {
                FpEvent::Pop { .. } => (popped, depth) = (true, false),
                FpEvent::Press { .. } | FpEvent::Kept { .. } => depth = true,
                FpEvent::Init { .. } | FpEvent::Nocolor { .. } => depth = false,
                _ => {}
            }
        }
        match (popped, depth) {
            (false, _) => FpSplit::Call,
            (_, true) => FpSplit::Depth,
            _ => FpSplit::Unknown,
        }
    }
}

/// Web numbers of an SBV logged as (base, bits) pairs of 32-bit chunks, up to the first that could not be read.
fn set(v: &Values, from: usize) -> Vec<i64> {
    (from..v.len()).step_by(2).map_while(|i| Some((v.opt(i)?.int()?, v.opt(i + 1)?.int()?)))
        .flat_map(|(base, w)| (0..32).filter(move |k| w >> k & 1 != 0).map(move |k| base + k)).collect()
}

/// `VAR+OFF` for an aggregate field's web: a member SYM of an equivalence class (il_sym.md 5.3) has no name record of its
/// own, so its row's name is local<key>; values i..: the class base's name, the member's offset and the base's.
fn field_name(own: &Word, v: &Values, i: usize) -> Result<Option<String>, LogError> {
    let (None, Some(base), Some(off)) = (own.text(), v.at(i)?.text(), v.snum(i + 1)?.get()) else { return Ok(None) };
    Ok(Some(format!("{}+{}", base.strip_prefix('_').unwrap_or(base), off - v.snum(i + 2)?.get().unwrap_or(0))))
}

/// An event of `h` was reached; npass: Spillcosts passes so far (0 inside FPColor).
pub fn enter(f: &mut Func, h: FpHook, v: &Values, npass: usize, l: &Layout) -> Result<(), LogError> {
    let Func { fp, order, rows, fields, .. } = f;
    let fp = fp.get_or_insert_with(Fp::default);
    let number = |bb: Option<Addr>| bb.and_then(|bb| order.iter().rposition(|x| *x == bb)).map(|k| k + 1);
    let after_pop = fp.pops.len();
    match h {
        FpHook::Pass => {
            let n = fp.passes.len() + 1;
            fp.passes.push(FpPass { n, blocks: BTreeMap::new(), terms: IndexMap::new() });
            fp.blk = None;
            fp.events.push(FpEvent::Pass { n, after_pop });
        }
        FpHook::Block => {
            let (bb, w) = (v.addr(0)?, v.int(1)?);
            if let Some(p) = fp.passes.last_mut() {
                // a block that Color's entry did not list was made by an FPColor split
                let b = number(Some(bb)).unwrap_or(1000 + order.len() + p.blocks.len());
                p.blocks.insert(b, (w, bb));
                fp.blk = Some((b, w, bb));
            }
        }
        FpHook::Edge | FpHook::Use | FpHook::Enter | FpHook::Def => {
            let (Some(gr), Some((b, _, bb))) = (v.maybe_addr(0)?, fp.blk) else { return Ok(()) };
            let num = v.num(1)?;
            let t = FpTerm { b, kind: FpTermKind::Edge, cost: None, w: 0, delta: 0, succ: None, op: None, dies: None, bb, num };
            let t = match h {
                FpHook::Edge => FpTerm { w: v.int(2)?, delta: -v.int(2)?, succ: number(v.maybe_addr(4)?), ..t },
                FpHook::Use => {
                    let (delta, w, op) = (v.s32(3)? - v.s32(2)?, v.int(4)?, v.maybe(6)?);
                    let store = op.is_some() && op == l.ops.get("enterload").map(|e| e + 1);
                    FpTerm { kind: if store { FpTermKind::Store } else { FpTermKind::Use }, cost: Some(if w != 0 { delta.div_euclid(w) } else { delta }),
                             w, delta, op, dies: v.maybe(7)?.map(|x| x >> 12 & 1 != 0), ..t }
                }
                h => {
                    let enter = h == FpHook::Enter;
                    let (cost, w) = (if enter { -v.s32(2)? } else { v.s32(2)? }, v.int(3)?);
                    FpTerm { kind: if enter { FpTermKind::Enter } else { FpTermKind::Def }, cost: Some(cost), w, delta: cost * w, op: v.maybe(5)?, ..t }
                }
            };
            fp.term(gr, t);
        }
        FpHook::Insert => {
            let name = name_at(v, 7)?;
            if v.len() >= 13 {
                if let Some(x) = field_name(v.at(7)?, v, 10)? {
                    fields.insert(name.clone(), x);
                }
            }
            let npass = fp.passes.len();
            fp.events.push(FpEvent::Ins { npass, gr: v.addr(0)?, num: v.num(1)?, prio: v.snum(2)?, ben: v.snum(3)?, def_ord: v.num(4)?,
                                          nrefs: v.num(5)?, head: v.maybe_addr(6)?.filter(|a| a.0 != 0), name,
                                          kind: v.maybe(9)?.map(|k| SymKind::of(Some(k))), after_pop });
        }
        FpHook::Split => fp.events.push(FpEvent::Split { set: set(v, 0), after_pop }),
        FpHook::Kept => {
            // a build that hooks the membership test itself (13.00) logs the test's value last: 0 = not in the set
            if v.opt(5).and_then(Word::int) != Some(0) {
                fp.events.push(FpEvent::Keep { gr: v.addr(0)?, num: v.num(1)?, name: name_at(v, 2)?, after_pop });
            }
        }
        FpHook::Removed => {
            let gr = v.addr(0)?;
            let inserted = fp.events.iter().rposition(|e| matches!(e, FpEvent::Ins { gr: g, .. } if *g == gr));
            let row = inserted.filter(|k| !fp.events[*k..].iter().any(|e| e.taken() == Some(gr))).map(|k| fp.events[k].clone());
            // split before its pop (at a call, or for stack depth after another web's colouring): a row of its own
            if let Some(FpEvent::Ins { npass, prio, ben, def_ord, nrefs, name, kind, .. }) = row {
                let mut r = Row::new(gr, name, kind.unwrap_or(SymKind::Unread), rows.len() + 1);
                r.cls = Some(Class(1));
                (r.prio, r.ben, r.refs, r.def_ord, r.num) = (prio, ben, nrefs, def_ord, v.num(1)?);
                (r.fpass, r.terms) = (Some(npass), Terms::Fp(fp.terms_of(gr)));
                r.out = Some(Outcome::FpSplit(fp.split_cause()));
                rows.push(r);
            }
            fp.events.push(FpEvent::Rm { gr, num: v.num(1)?, name: name_at(v, 2)?, after_pop });
        }
        FpHook::ColSplitPoint | FpHook::FpSplitPoint => {
            if npass == 0 && (!fp.events.is_empty() || fp.first_view.is_some()) {
                let (tup, op, line) = (v.maybe_addr(0)?, v.maybe(1)?, v.maybe(2)?.map(|x| x & 0xffff));
                fp.events.push(if h == FpHook::ColSplitPoint { FpEvent::Csp { tup, op, line, set: set(v, 4), after_pop } }
                               else { FpEvent::Fsp { tup, op, line, set: set(v, 3), after_pop } });
            }
        }
        FpHook::InitialPressure => if v.has_dump(Dump::X87) {
            fp.first_view = Some(fp.open_view());
        },
        FpHook::Pressure => {}
        FpHook::Check => {
            let gr = v.maybe_addr(0)?;
            let il = v.has_dump(Dump::X87).then(|| fp.open_view());
            if let Some(r) = fp.pops.last().and_then(|k| rows.get_mut(*k)).filter(|r| Some(r.gr) == gr) {
                r.fpcheck = Some(fp.events.len());
            }
            fp.events.push(FpEvent::Check { gr, num: v.num(1)?, why: vec![], after_pop, il, ok: None });
        }
        FpHook::TestEnd | FpHook::TestJoin | FpHook::TestPost | FpHook::TestExtend => {
            let site = if h == FpHook::TestEnd && v.len() >= 8 {
                let c = v.maybe_addr(3)?.filter(|c| c.0 != 0);
                Some(EndSite { at: v.maybe_addr(0)?, line: v.maybe(1)?.map(|x| x & 0xffff), web: v.num(2)?, c, cnum: c.map(|_| v.num(4)).transpose()?,
                               cname: c.map(|_| name_at(v, 5)).transpose()? })
            } else {
                None
            };
            if let Some(why) = fp.running_check() {
                why.extend(if site.is_some() { Some(FpTest::End { site, ret: None }) } else { FpTest::of(h) });
            }
        }
    }
    Ok(())
}

/// The function of `h` returned.
pub fn exit(f: &mut Func, h: FpHook, v: &Values) -> Result<(), LogError> {
    let fp = f.fp.get_or_insert_with(Fp::default);
    let after_pop = fp.pops.len();
    match h {
        FpHook::Pressure | FpHook::InitialPressure => {
            let set = if matches!(v.opt(0), None | Some(Word::Int(0))) { vec![] } else { set(v, 1) };
            fp.events.push(if h == FpHook::Pressure { FpEvent::Press { set, after_pop } } else { FpEvent::Init { set, after_pop } });
        }
        FpHook::Check => if let Some(FpEvent::Check { ok, .. }) = fp.events.iter_mut().rev().find(|e| matches!(e, FpEvent::Check { .. })) {
            *ok = Some(v.num(0)?);
        },
        FpHook::TestEnd | FpHook::TestJoin | FpHook::TestPost | FpHook::TestExtend => {
            let (ret, kind) = (v.num(0)?, FpTest::of(h).map(|t| std::mem::discriminant(&t)));
            if let Some(why) = fp.running_check() {
                if let Some(t) = why.iter_mut().rev().find(|t| Some(std::mem::discriminant(*t)) == kind && t.ret().is_none()) {
                    t.returned(ret);
                }
            }
        }
        _ => {}
    }
    Ok(())
}
