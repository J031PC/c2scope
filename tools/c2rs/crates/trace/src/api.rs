//! What Python asks of this crate in its own process (crates/pyext: `c2scope_py.trace(call, log)`): one JSON call in,
//! one JSON answer out. The tools that print start the binary instead (cmd.rs).

use crate::events::Addr;
use crate::final_il::{places, regs_name, Place};
use crate::regmap::{self, Asm, Ballot, Sides};
use crate::x86reg::{Reg, RegClass};
use crate::{regs, regs_hooks, regs_snapshot, scratch, scratch_origin, scratch_phase, scratch_report};
use c2core::Build;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

#[derive(Deserialize)]
struct Request {
    /// the build's name and the repository its table is in
    build: String,
    root: String,
    #[serde(flatten)]
    call: Call,
}

#[derive(Deserialize)]
#[serde(tag = "call", rename_all = "snake_case")]
enum Call {
    /// the hook lists of the register reports
    Hooks,
    /// c2regs.parse: the functions of a regs log
    Regs {
        func: String,
        pieces: bool,
    },
    /// c2regs.export: the snapshot of the k-th of them
    RegsExport {
        func: String,
        pieces: bool,
        k: usize,
    },
    /// a kept log's hook numbers made those of `hooks`
    Renumber {
        cfg: String,
        hooks: Vec<Option<regs_hooks::Resolved>>,
    },
    /// c2scratch.RNAME: the registers by c2's number
    RegNames,
    /// c2scratch.parse_segments
    Scratch {
        func: String,
        #[serde(flatten)]
        extra: scratch::Extra,
    },
    /// c2scratch.export: the snapshot of these runs; `others`: with the registers that are no picks
    ScratchExport {
        func: String,
        #[serde(flatten)]
        extra: scratch::Extra,
        runs: Vec<usize>,
        others: bool,
    },
    /// c2scratch.offsets
    Offsets {
        #[serde(rename = "final")]
        final_il: Vec<String>,
    },
    /// c2scratch.riscify_calls
    Riscify {
        origin: scratch::Origin,
        #[serde(rename = "final")]
        final_il: Vec<String>,
    },
    /// c2scratch.origins
    Unmodelled {
        origin: scratch::Origin,
        #[serde(rename = "final")]
        final_il: Vec<String>,
        known: HashSet<String>,
    },
    /// c2scratch.orig_regs
    OrigRegs {
        picks: Vec<scratch_phase::Pick>,
        offsets: HashMap<Addr, Place>,
        #[serde(flatten)]
        sides: Sides,
        #[serde(rename = "final")]
        final_il: Option<Vec<String>>,
    },
    /// c2scratch.phase
    Phase {
        #[serde(flatten)]
        request: scratch_phase::Request,
        picks: Vec<scratch_phase::Pick>,
        offsets: HashMap<Addr, Place>,
        #[serde(flatten)]
        sides: Sides,
        #[serde(rename = "final")]
        final_il: Vec<String>,
    },
    /// regmap.norm
    Norm { ins: Asm },
    /// regmap.align
    Align { ours: Vec<Asm>, orig: Vec<Asm> },
    /// regmap.reorder
    Reorder { pairs: Vec<(usize, usize)>, ours: Vec<Asm>, orig: Vec<Asm>, window: usize },
    /// regmap.addr_order
    AddrOrder { ours: String, orig: String, regs: Vec<Reg> },
    /// regmap.regs_name
    RegsName { name: String },
    /// regmap.name_constants
    NameConstants {
        #[serde(rename = "final")]
        final_il: Vec<String>,
        segments: bool,
    },
    /// regmap.final_ops
    FinalOps {
        #[serde(rename = "final")]
        final_il: Vec<String>,
    },
    /// regmap.sources
    Sources {
        func: String,
        #[serde(flatten)]
        extra: scratch::Extra,
    },
    /// regmap.analyse
    Votes {
        #[serde(rename = "final")]
        final_il: Vec<String>,
        #[serde(flatten)]
        sides: Sides,
        segments: bool,
    },
}

/// A pick, with its instruction taken apart.
#[derive(Serialize)]
struct PickView<'a> {
    #[serde(flatten)]
    pick: &'a scratch::Pick,
    /// opcode, line, operands
    parts: (&'a str, Option<&'a str>, &'a str),
}

#[derive(Serialize)]
struct RunView<'a> {
    #[serde(flatten)]
    run: &'a scratch::Run,
    picks: Vec<PickView<'a>>,
}

#[derive(Serialize)]
struct TraceView<'a> {
    runs: Vec<RunView<'a>>,
    #[serde(rename = "final")]
    final_il: &'a [String],
}

#[derive(Serialize)]
struct ReadingsView<'a> {
    by: BTreeMap<usize, (Option<Reg>, &'a str)>,
    aligned: usize,
    ours: usize,
    orig: usize,
}

#[derive(Serialize)]
struct VoteView<'a> {
    var: &'a str,
    cls: RegClass,
    #[serde(flatten)]
    ballot: &'a Ballot,
}

#[derive(Serialize)]
struct VotesView<'a> {
    by: Vec<VoteView<'a>>,
    addr: &'a regmap::Counts<String>,
    swapped: &'a [usize],
}

/// The build `name`, its table read from `root`.
pub fn build_at(root: &str, name: &str) -> Result<Build, String> {
    let name = c2core::build_name(name);
    if name == c2core::DEFAULT_BUILD {
        return Ok(Build { name, table: None });
    }
    let p = Path::new(root).join("tools/c2builds").join(format!("{name}.json"));
    let text = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    let table = serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(Build { name, table: Some(table) })
}

fn json<T: serde::Serialize>(x: &T) -> Result<String, String> {
    serde_json::to_string(x).map_err(|e| e.to_string())
}

pub fn call(request: &str, log: &str) -> Result<String, String> {
    let r: Request = serde_json::from_str(request).map_err(|e| format!("trace call: {e}"))?;
    let build = || build_at(&r.root, &r.build);
    let hooks = || regs_hooks::of(&build()?);
    let regs_of = |func: &str, pieces, l: &_| regs::parse(log, func, l, pieces).map_err(|e| e.to_string());
    let scratch_of = |func: &str, extra: &_| scratch::parse(log, func, extra, scratch::Target::of(&build()?)?).map_err(|e| e.to_string());
    match r.call {
        Call::Hooks => json(&hooks()?.0),
        Call::Regs { func, pieces } => {
            let l = hooks()?.1;
            json(&regs_of(&func, pieces, &l)?.iter().map(|f| regs_snapshot::view(f, &l)).collect::<Vec<_>>())
        }
        Call::RegsExport { func, pieces, k } => {
            let l = hooks()?.1;
            let fs = regs_of(&func, pieces, &l)?;
            json(&regs_snapshot::snapshot(fs.get(k).ok_or("no such function in the log")?, &l))
        }
        Call::Renumber { cfg, hooks } => json(&regs_hooks::renumber(log, &cfg, &hooks)?),
        Call::RegNames => json(&[(0, Reg::NoReg)].into_iter().chain(Reg::numbered()).collect::<Vec<_>>()),
        Call::Scratch { func, extra } => {
            let t = scratch_of(&func, &extra)?;
            let view = |run| RunView { run, picks: run.picks.iter().map(|p| PickView { pick: p, parts: p.instr_parts() }).collect() };
            json(&TraceView { runs: t.runs.iter().map(view).collect(), final_il: &t.final_il })
        }
        Call::ScratchExport { func, extra, runs, others } => {
            let mut t = scratch_of(&func, &extra)?;
            let mut k = 0..;
            t.runs.retain(|_| k.next().is_some_and(|k| runs.contains(&k)));
            let version = scratch_report::version(&build()?);
            let mut r = scratch_report::Report::of(t).ok_or("the runs to export have no picks")?;
            if !others {
                (r.calls, r.temps) = (vec![], vec![]);
            }
            json(&r.snapshot(&func, &version)?)
        }
        Call::Offsets { final_il } => json(&places(&final_il)),
        Call::Riscify { origin, final_il } => json(&scratch_origin::riscify_calls(&origin, &places(&final_il), &final_il)),
        Call::Unmodelled { origin, final_il, known } => json(&scratch_origin::unmodelled(&origin, &final_il, &known)),
        Call::OrigRegs { picks, offsets, sides, final_il } => {
            let r = scratch_phase::orig_regs(&picks, &offsets, &sides, final_il.as_deref());
            json(&ReadingsView { by: r.by.iter().map(|(n, x)| (*n, (x.reg(), x.why()))).collect(), aligned: r.aligned, ours: r.ours, orig: r.orig })
        }
        Call::Phase { request, picks, offsets, sides, final_il } => json(&scratch_phase::report(&request, &picks, &offsets, &sides, &final_il)),
        Call::Norm { ins } => json(&ins.norm()),
        Call::Align { ours, orig } => json(&regmap::align(&ours, &orig)),
        Call::Reorder { pairs, ours, orig, window } => {
            if pairs.iter().any(|(i, j)| *i >= ours.len() || *j >= orig.len()) {
                return Err("reorder: a pair names an instruction that is not there".into());
            }
            json(&regmap::reorder(pairs, &ours, &orig, window))
        }
        Call::AddrOrder { ours, orig, regs } => json(&regmap::addr_order(&ours, &orig, &regs)),
        Call::RegsName { name } => json(&regs_name(&name)),
        Call::NameConstants { final_il, segments } => json(&regmap::name_constants(&final_il, segments)),
        Call::FinalOps { final_il } => json(&regmap::final_ops(&final_il)),
        Call::Sources { func, extra } => {
            let (s, final_il) = regmap::sources(scratch_of(&func, &extra)?);
            json(&(s.into_iter().map(|(v, s)| (v, s.text("%s"))).collect::<indexmap::IndexMap<_, _>>(), final_il))
        }
        Call::Votes { final_il, sides, segments } => {
            let v = regmap::analyse(&final_il, &sides, segments);
            json(&VotesView { by: v.by.iter().map(|((var, cls), ballot)| VoteView { var, cls: *cls, ballot }).collect(), addr: &v.addr, swapped: &v.swapped })
        }
    }
}
