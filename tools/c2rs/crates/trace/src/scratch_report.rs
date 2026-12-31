//! The scratch report (`c2trace.py scratch`) and the snapshot `rasim scratch` reads.

use crate::final_il::{places, Places};
use crate::scratch::{first_temp, Fix, GfPick, Holder, How, Pick, Run, TempClass, Trace};
use crate::scratch_origin::{colour_rows, riscify_calls, unmodelled, RiscifyCall, Split, Unmodelled};
use crate::x86reg::{Reg, INT_ORDER, SCRATCH};
use indexmap::IndexMap;
use serde::Serialize;
use std::collections::HashSet;
use std::fmt::Write;

#[derive(Serialize)]
struct RiscifyOut<'a> {
    n: usize,
    block: Option<usize>,
    busy: &'a [Reg],
    byte: bool,
    /// the cursor's index in `order`
    cur: Option<i64>,
    /// "" ends the list
    order: Vec<String>,
    count: i64,
    used: &'a [Reg],
    reg: Option<Reg>,
    made: &'a [String],
    off: Option<i64>,
    op: &'a str,
    instr: &'a str,
    why: &'a Split,
}

#[derive(Serialize)]
struct PickOut<'a> {
    n: usize,
    tmp: String,
    cls: TempClass,
    byte: bool,
    block: usize,
    cur: String,
    cur_after: Option<Reg>,
    pref: Option<Reg>,
    pref_pre: Option<Reg>,
    pref_src: Option<&'a str>,
    how: How,
    reg: String,
    busy: &'a IndexMap<Reg, Holder>,
    avail: &'a [Reg],
    /// null: no conflict sets
    conf: Option<&'a [Reg]>,
    cand: &'a [Reg],
    why: &'a str,
    spill: bool,
    /// null: the instruction was folded or deleted after the pick
    off: Option<i64>,
    op: &'a str,
    instr: &'a str,
    #[serde(flatten)]
    gf: Option<&'a GfPick>,
}

#[derive(Serialize)]
struct RunOut<'a> {
    run: usize,
    body: bool,
    speed: Option<i64>,
    global_conflicts: bool,
    blocks: usize,
    spills: usize,
    fixes: &'a [Fix],
    picks: Vec<PickOut<'a>>,
}

/// What `rasim scratch` replays the picks from.
#[derive(Serialize)]
pub struct Snapshot<'a> {
    kind: &'static str,
    func: &'a str,
    c2: &'a str,
    order: [Reg; 7],
    scratch: [Reg; 3],
    runs: Vec<RunOut<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    riscify: Vec<RiscifyOut<'a>>,
    /// temps whose register no modelled phase gave
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    unmodelled: &'a [Unmodelled],
}

fn or_unread(r: Option<Reg>) -> String {
    r.map_or("?".into(), |r| r.to_string())
}

/// The snapshot of some runs of a scratch_x trace. An error: a pick without what it was decided from.
pub fn snapshot<'a>(func: &'a str, c2: &'a str, runs: &[&'a Run], pos: &Places, calls: &'a [RiscifyCall], temps: &'a [Unmodelled]) -> Result<Snapshot<'a>, String> {
    let body = (0..runs.len()).rev().max_by_key(|k| runs[*k].picks.len());
    let runs = runs.iter().enumerate().map(|(k, r)| {
        let picks = r.picks.iter().map(|p| {
            let d = p.detail.as_ref().ok_or("the trace has no RegAssign inputs (the hooks of scratch --why)")?;
            let (op, _, text) = p.instr_parts();
            Ok(PickOut {
                n: p.n, tmp: p.temp_name().unwrap_or_else(|| "tNone".into()), cls: d.cls, byte: d.byte, block: d.block, cur: or_unread(p.cur), cur_after: d.cur_after,
                pref: p.pref, pref_pre: d.pref_pre, pref_src: d.pref_src.as_deref(), how: p.how, reg: or_unread(p.reg), busy: &d.busy, avail: &d.avail,
                conf: d.conf.as_deref(), cand: &d.cand, why: &d.why, spill: d.spill, off: p.instr.and_then(|i| pos.get(&i)).map(|x| x.off), op, instr: text.trim(), gf: d.gf.as_ref(),
            })
        }).collect::<Result<Vec<_>, String>>()?;
        Ok(RunOut { run: k, body: Some(k) == body, speed: r.speed, global_conflicts: r.conflicts, blocks: r.blocks, spills: r.spills, fixes: &r.fixes, picks })
    }).collect::<Result<Vec<_>, String>>()?;
    let riscify = calls.iter().map(|c| RiscifyOut { n: c.n, block: c.block, busy: &c.busy, byte: c.byte, cur: c.cur_idx, order: c.order.iter().map(|r| r.map_or(String::new(), |r| r.to_string())).collect(),
                                                    count: c.count, used: &c.used, reg: c.reg, made: &c.made, off: c.off, op: &c.op, instr: &c.instr, why: &c.why }).collect();
    Ok(Snapshot { kind: "scratch", func, c2, order: INT_ORDER, scratch: SCRATCH, runs, riscify, unmodelled: temps })
}

/// A function's trace with what the report and the snapshot say about its body.
pub struct Report {
    pub trace: Trace,
    pub body: usize,
    pub pos: Places,
    /// the temps that have a pick (as the final code names them)
    picked: HashSet<String>,
    pub calls: Vec<RiscifyCall>,
    pub temps: Vec<Unmodelled>,
}

/// The compiler version a snapshot names.
pub fn version(b: &c2core::Build) -> String {
    b.get("version").and_then(|v| v.as_str()).unwrap_or("14.00.50727.762").to_string()
}

/// What `scratch` prints besides the picks.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    pub why: bool,
    /// every run, not only the body
    pub all: bool,
    /// every Color variable
    pub color: bool,
}

impl Report {
    /// None: the function has no picks.
    pub fn of(t: Trace) -> Option<Report> {
        let (trace, body) = t.with_picks();
        let body = body.filter(|k| !trace.runs[*k].picks.is_empty())?;
        let pos = places(&trace.final_il);
        let picks = || trace.runs.iter().flat_map(|r| &r.picks);
        let picked: HashSet<String> = picks().filter_map(Pick::temp_name).collect();
        let run = &trace.runs[body];
        let calls = riscify_calls(&run.origin, &pos, &trace.final_il);
        let mut known: HashSet<String> = picked.iter().cloned().chain(picks().filter_map(|p| p.il_temp().map(str::to_string))).collect();
        known.extend(run.color.keys().cloned());
        known.extend(calls.iter().flat_map(|c| c.made.iter().cloned()));
        let temps = unmodelled(&run.origin, &trace.final_il, &known);
        Some(Report { body, pos, picked, calls, temps, trace })
    }

    pub fn snapshot<'a>(&'a self, func: &'a str, c2: &'a str) -> Result<Snapshot<'a>, String> {
        snapshot(func, c2, &self.trace.runs.iter().collect::<Vec<_>>(), &self.pos, &self.calls, &self.temps)
    }

    /// The report's text.
    pub fn text(&self, o: Options) -> String {
        let mut w = String::new();
        self.write(&mut w, o).expect("writing to a string");
        w
    }

    fn write(&self, w: &mut String, o: Options) -> std::fmt::Result {
        let runs = &self.trace.runs;
        for (k, r) in runs.iter().enumerate().filter(|(k, _)| *k == self.body || o.all) {
            let detailed = r.picks.iter().any(|p| p.detail.is_some());
            if o.all {
                writeln!(w, "# run {} of {}{}: {} picks, {} blocks", k + 1, runs.len(), if k == self.body { " (body)" } else { " (EH funclet)" }, r.picks.len(), r.blocks)?;
            }
            if o.why {
                writeln!(w, "{:>4}  {:<8} {:<4} {:<4} {:<4} {:<11} {:>6}  why / instr at pick time", "n", "cur>next", "pref", "how", "reg", "candidates", "off")?;
            } else {
                writeln!(w, "{:>4}  {:<4} {:<4} {:<4} {:<4} {:>6}  instr at pick time", "n", "cur", "pref", "how", "reg", "off")?;
            }
            for p in &r.picks {
                self.pick(w, p, o.why)?;
            }
            if r.picks.iter().any(|p| p.tmp.is_some() && p.il_temp().map(str::to_string) != p.temp_name()) {
                writeln!(w, "# [temp tN in the final code]: a `scratch FUNC tN REG` line (c2force) names that temp, not the IL name before it (c2force maps an IL name to it)")?;
            }
            if k == self.body {
                self.others(w, r, o.color)?;
            }
            if detailed && (r.spills > 0 || !r.fixes.is_empty()) {
                writeln!(w, "# this run: {} RegSpill, {} RegFixConflict (not modelled by rasim scratch)", r.spills, r.fixes.len())?;
            }
            if detailed && !r.conflicts {
                writeln!(w, "# this run did not use RegBuildGlobalConflict (not /O2): no conflict sets, candidates show _RegMap only")?;
            }
        }
        writeln!(w, "# off: listing offset of the instruction in the final code; '~' = its opcode changed later (e.g. mov -> xor); 'gone' = folded/deleted after the pick (it still moved the cursor if ROT)")
    }

    fn pick(&self, w: &mut String, p: &Pick, why: bool) -> std::fmt::Result {
        let (op, line, text) = p.instr_parts();
        let off = match p.instr.and_then(|i| self.pos.get(&i)) {
            Some(at) => format!("{:05x}{}", at.off, if at.op == op { "" } else { "~" }),
            None => "gone".into(),
        };
        let mut ins = format!("{op} {}|{text}", line.map_or(String::new(), |l| format!(" line {l} ")));
        if let Some(t) = p.temp_name().filter(|t| first_temp(text) != Some(t)) {
            write!(ins, "   [temp {t} in the final code]")?;
        }
        let pref = p.pref.map_or("-".into(), |r| r.to_string());
        let (cur, after) = p.cursors();
        match p.detail.as_ref().filter(|_| why) {
            Some(d) => {
                let cand = if d.cand.is_empty() { "none".into() } else { join(&d.cand, ",") };
                let because = if d.why.is_empty() { String::new() } else { format!("[{}]  ", d.why) };
                writeln!(w, "{:>4}  {:<8} {:<4} {:<4} {:<4} {:<11} {:>6}  {because}{ins}", p.n, format!("{}>{}", or_unread(cur), or_unread(after)), pref, p.how, or_unread(p.reg), cand, off)
            }
            None => writeln!(w, "{:>4}  {:<4} {:<4} {:<4} {:<4} {:>6}  {ins}", p.n, or_unread(cur), pref, p.how, or_unread(p.reg), off),
        }
    }

    /// The registers of the body that are no picks.
    fn others(&self, w: &mut String, r: &Run, all: bool) -> std::fmt::Result {
        let (rows, hidden) = colour_rows(&r.color, &self.trace.final_il, &self.picked, all);
        writeln!(w, "# C: not a scratch pick. Color gave the value its register (`regs --why` says why); the numbered rows")?;
        writeln!(w, "#    are RegAssign's scratch picks. Where the code writes it: {}", if all { "every Color variable".into() } else {
            format!("temporaries only, --color adds the named variables ({hidden} rows)") })?;
        for c in rows {
            writeln!(w, "{:>4}  {:<14} {:<4} {:>6}  {}", "C", format!("Color {}", c.name), c.reg, format!("{:05x}", c.off), c.instr)?;
        }
        if let Some(c) = self.calls.first() {
            writeln!(w, "# R: Riscify's GetReg calls (cl 13.10, after RegSimpleAssign; regalloc.md 6.6): it splits a memory operand off into a load to a new\n\
                         #    temp; GetReg rotates over {}, restarting at the top of each block, which Riscify walks from its last\n\
                         #    instruction up; every call moves the cursor, also when the instruction stays as it was. `rasim scratch` replays it (rdrop:N, rins:N)",
                     join(&c.order.iter().flatten().copied().collect::<Vec<_>>(), " "))?;
        }
        for c in &self.calls {
            let none = |r: Option<Reg>, no: &str| r.map_or(no.to_string(), |r| r.to_string());
            let made = if c.made.is_empty() { "(not split)".into() } else { format!("made {}", c.made.join(" ")) };
            writeln!(w, "{:>4}  {:>3} blk {:<3} {:<9} {:<4} {:>6}  busy {:<23} {made}{} | {} {}", "R", c.n, c.block.map_or("?".into(), |b| b.to_string()),
                     format!("{}>{}", none(c.cur, "start"), none(c.reg, "none")), none(c.reg, "none"), c.off.map_or("gone".into(), |o| format!("{o:05x}")),
                     if c.busy.is_empty() { "-".into() } else { join(&c.busy, ",") }, if c.byte { " byte" } else { "" }, c.op, c.instr.chars().take(90).collect::<String>())?;
            writeln!(w, "{:>4}  {:>3} {}", "", "", c.why)?;
        }
        if !self.temps.is_empty() {
            writeln!(w, "# ?: temps of the final code with no RegAssign pick, no Color pop and no Riscify call: where they got their register\n\
                         #    (from the IL at RewriteAsReal{}); `rasim` does not model these phases", if r.origin.rp.is_some() { " and at Riscify's entry" } else { "" })?;
        }
        for t in &self.temps {
            writeln!(w, "{:>4}  {:<14} {:<4} {:>6}  {}  [{}]", "?", t.tmp, t.reg, format!("{:05x}", t.off), t.instr.chars().take(80).collect::<String>(), t.phase)?;
        }
        Ok(())
    }
}

fn join(regs: &[Reg], by: &str) -> String {
    regs.iter().map(Reg::to_string).collect::<Vec<_>>().join(by)
}
