//! c2trace.dll's configuration (%C2TRACE_CFG%). Its text is part of a compile's cache key.
use crate::builds::Build;
use crate::error::{refused, Error, Result};
use crate::hook::{displaced, FrameHook, Hook, MovedKind, Payload};
use crate::image::Image;
use crate::names::func_filter;
use crate::points::*;
use crate::workspace::{Env, Workspace};
use std::fmt::Write;

/// Which function's compile is logged.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum FuncFilter {
    /// C2TRACE_FUNC (set and empty: all), else the tool's own --func
    #[default]
    Default,
    All,
    Named(String),
}

/// A trace that needs a function's events from before _CurFunc names it.
#[derive(Clone, Debug, PartialEq)]
pub struct ByFunc {
    pub func: String,
    /// the hook of SymInit (a function starts)
    pub start: usize,
    /// the hook of the IL reader
    pub reader: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    /// stop logging after this many events
    pub max: Option<i64>,
    /// log the return of every hooked function
    pub exit_all: bool,
    pub func: FuncFilter,
    /// a directive file is read
    pub forced: bool,
    pub by_func: Option<ByFunc>,
}

/// The function text a trace is limited to (None: all).
pub fn func(ws: &Workspace, f: &FuncFilter) -> Option<String> {
    match f {
        FuncFilter::Default => ws.env.get("C2TRACE_FUNC").map(String::from).or_else(|| ws.func.clone()),
        FuncFilter::All => None,
        FuncFilter::Named(s) => Some(s.clone()),
    }
    .filter(|s| !s.is_empty())
}

pub fn text(ws: &Workspace, b: &Build, img: &Image, hooks: &[Hook], o: &Options) -> Result<String> {
    let mut s = String::new();
    write(&mut s, ws, b, img, hooks, o)?;
    Ok(s)
}

fn write(s: &mut String, ws: &Workspace, b: &Build, img: &Image, hooks: &[Hook], o: &Options) -> Result<()> {
    let mut line = |t: String| {
        s.push_str(&t);
        s.push('\n');
    };
    if let Some(n) = o.max {
        line(format!("max {}", n));
    }
    let who = if o.by_func.is_some() { None } else { func(ws, &o.func) };
    let names = who.map_or(vec![], |w| func_filter(&w));
    if !names.is_empty() {
        if let Some(t) = &b.table {
            let there = t.globals.get("_CurFunc").is_some_and(|v| v.as_deref().is_some_and(|v| !v.is_empty()));
            if b.dll("curfunctls").is_none_or(str::is_empty) && !there {
                return refused(format!("c2trace: --func filter on {} requires dll.curfunctls or globals._CurFunc in tools/c2builds/{}.json", b.id, b.id));
            }
        }
        line(format!("set curfunc {}", b.curfunc()));
        names.iter().for_each(|n| line(format!("func {}", n)));
    } else if (o.forced || ws.env.some("C2FEED").is_some()) && !b.is_gen17() {
        line(format!("set curfunc {}", b.curfunc())); // c2force and c2feed read _CurFunc
    }
    let reader = b.table.as_ref().map_or(Some("s1>4"), |t| t.reader_name.as_deref()).filter(|r| !r.is_empty());
    if let (Some(f), Some(r)) = (&o.by_func, reader) {
        let names = func_filter(&f.func);
        if !names.is_empty() {
            line(format!("begin {}\nnamed {} {}", f.start, f.reader, r));
            names.iter().for_each(|n| line(format!("bfunc {}", n)));
        }
    }
    settings(&ws.env, b, &mut line)?;
    if let Some(t) = &b.table {
        line(format!("set base {}", t.image_base));
        t.dll.iter().for_each(|(k, v)| line(format!("set {} {}", k, v)));
        t.opnames.iter().for_each(|(k, v)| line(format!("op {} {}", k, v)));
        t.kinds.iter().for_each(|(k, v)| line(format!("kind {} {}", k, v)));
        if o.forced {
            for p in t.force.onethread.iter().flat_map(|v| v.chunks_exact(2)) {
                line(format!("poke32 {} {}", p[0], p[1]));
            }
        }
    }
    let mut taken: Vec<(u32, u32, &str)> = vec![];
    let mut counts_said = false;
    for (k, h) in hooks.iter().enumerate() {
        let moved = displaced(img, h.va)?;
        let n = moved.iter().map(|m| m.len as u32).sum::<u32>();
        // two hooks on the same bytes: the second would displace the first one's jump, and c2 crashes (C1001)
        if let Some((va, _, name)) = taken.iter().find(|(va, z, _)| *va < h.va + n && h.va < va + z) {
            let text = format!("hooks {} ({:08x}) and {} ({:08x}) displace the same bytes: move one of them (build table)", name, va, h.name, h.va);
            return Err(Error::Refused(text));
        }
        taken.push((h.va, n, &h.name));
        let exit = h.entry && (o.exit_all || !h.on_exit.is_empty());
        line(format!("# {}\nhook {} {:x} {} {}", h.name, k, h.va.wrapping_sub(img.pe.base), n, exit as u8));
        if moved.iter().any(|m| m.kind != MovedKind::Plain) {
            moved.iter().for_each(|m| line(format!("i {}", m.line())));
        }
        h.on_entry.iter().for_each(|e| line(format!("e {}", e)));
        h.on_exit.iter().for_each(|e| line(format!("x {}", e)));
        for p in &h.payloads {
            payload(k, p, &mut counts_said, &mut line);
        }
    }
    Ok(())
}

/// The environment variables that ask the DLL for more (docs/c2/tracer.md).
fn settings(env: &Env, b: &Build, line: &mut dyn FnMut(String)) -> Result<()> {
    let num = |k: &str| -> Result<Option<i64>> {
        env.some(k).map(|v| v.trim().parse().map_err(|_| Error::Refused(format!("{}={}: not a number", k, v)))).transpose()
    };
    // set to 1: the build's own offset
    let off = |k: &str, key: &str, usual: &str| env.some(k).map(|v| if v == "1" { b.dll(key).unwrap_or(usual).to_string() } else { v.to_string() });
    let on = |k: &str| env.some(k).is_some();
    if let Some(n) = num("C2TRACE_ILMAX")? {
        line(format!("ilmax {}", n));
    }
    if let Some(v) = off("C2TRACE_ILPAS", "ilpas_off", "1c") {
        line(format!("set ilpas {}", v)); // memory leaves print their PAS index
    }
    if on("C2TRACE_ILVIEW") {
        line("set ilview 1".into()); // register leaves read as a view of another symbol: "a~b"
    }
    if let Some(n) = num("C2TRACE_ILRAW")? {
        line(format!("set ilraw {:x}", n)); // "T R" raw words after each tuple and leaf
    }
    if on("C2TRACE_CASEDBG") {
        line("set casedbg 1".into()); // raw switch case node words
    }
    if on("C2TRACE_PASDUMP") {
        line("set pasdump 1".into()); // alias data after each IL dump
    }
    if let Some(n) = num("C2TRACE_ILSYMW")? {
        line(format!("set ilsymw {:x}", n)); // with ilraw: "T S" the words of each leaf's symbol
    }
    if let Some(v) = off("C2TRACE_ILNUM", "ilnum_off", "28") {
        line(format!("set ilnum {}", v)); // tuple numbers after each instruction
    }
    Ok(())
}

fn payload(k: usize, p: &Payload, counts_said: &mut bool, line: &mut dyn FnMut(String)) {
    match p {
        Payload::Batch => line(format!("batch {}", k)),
        Payload::Slot(p) => match &p.model {
            SlotModel::StackPack(m) => {
                line(format!("fslot64 {} {}", k, m));
                if let Some(x) = &m.x86 {
                    line(format!("fslot86 {}", x.join(" ")));
                }
            }
            SlotModel::Tables(m) => {
                line(format!("fslot {} {}", k, m));
                if let Some(z) = m.csize {
                    line(format!("fcol {} {}", z, m.cgs.map_or(0x18, |g| g.0)));
                }
            }
        },
        Payload::Slot2 => line(format!("fslot2 {}", k)),
        Payload::Colour(p) => match &p.model {
            SlotModel::StackPack(m) => {
                let (this, step) = (opt(&m.cthis), opt(&m.step));
                line(if m.x86.is_some() { format!("fcolour86 {} {} {}", k, this, step) } else { format!("fcolour64 {} {}", k, this) });
            }
            SlotModel::Tables(m) => line(format!("fcolour {} {} {}", k, opt(&m.nparams), opt(&m.step))),
        },
        Payload::Elem(e) => {
            let this = e.this.as_ref().map_or(String::new(), |t| format!(" {} 40", t));
            line(format!("fcelem {} {} {} {}{}", k, e.sym, e.ret, e.npar, this));
        }
        Payload::Fpreg(p) => {
            let cls = p.cls.as_ref().map_or(String::new(), |c| format!(" {} {}", c, p.clsbase.unwrap_or_default()));
            line(format!("ffp {} {}{}", k, p.web, cls));
        }
        Payload::Conv(n, reads) => line(format!("fconv {}", spaced(k, *n, reads))),
        Payload::Flow(n, (_, ret, a, b, c)) => line(format!("fflow {} {} {} {} {} {}", k, n, ret, a, b, c)),
        Payload::Frame(f) => frame(k, f, line),
        Payload::Counts(p, all) => {
            line(format!("fcounts {} {} {} {}", k, p.point, p.func, p.ret));
            if !std::mem::replace(counts_said, true) {
                let machine = [all.machine.unwrap_or(crate::builds::Hex(0x14c))];
                line(format!("fcountscfg {}", words(&[&all.functions[..], &all.glob, &all.tls, &machine, &all.zero].concat())));
                if let Some(r) = all.rec {
                    line(format!("fcountsx {}", words(&[&[r][..], &all.inl].concat())));
                }
            }
        }
        Payload::Shrink(n, p) => {
            let lists: Vec<String> = p.lists.iter().map(|x| (x.0 as i32).to_string()).collect();
            line(format!("fshrink {} {} {} {} {}", k, n, words(&p.tls), words(&p.glob), lists.join(" ")));
        }
        Payload::Speed(flag, loc) => line(format!("fspeed {} {} {}", k, flag, loc)),
        Payload::SpeedNcolor(flag, n) => line(format!("fspeednc {} {} {}", k, flag, n)),
        Payload::Layout(p, exclude) => {
            line(format!("flayout {} {} {}", k, p.func, words(&p.rest)));
            if let Some(x) = exclude {
                line(format!("flaypair {}", x));
            }
        }
        Payload::Inline(p) => {
            let more: String = p.layout.iter().map(|x| format!(" {}", x)).collect();
            line(format!("finl {} {} {} {} {}{}", k, p.point, p.loc, p.node, p.flags, more));
        }
        Payload::Order(p) => line(format!("fporder {} {} {}", k, p.array, p.nfp)),
        Payload::Spill(p) => line(format!("fsp {} {}", k, p.web)),
        Payload::Recalc7(v) => line(format!("fprc7 {} {}", k, words(v))),
        Payload::RecalcLoad(p) => line(format!("frl {} {}", k, p)),
        Payload::Riscify(p) => line(format!("fgr {} {} {} {}", k, p.cursor, p.list, p.count)),
        Payload::Swap(p) => {
            let pre = if p.pre.is_some() { k as i64 + 1 } else { -1 }; // the next hook
            line(format!("fswap {} {} {} {}", k, p.tup, pre, p.fpcls.unwrap_or(crate::builds::Hex(0x4000))));
        }
        Payload::Dest(p) => line(format!("fdest {} {} {} {}", k, p.tup, p.act, p.dope)),
        Payload::Scratch(p) => line(format!("fscratch {} {}", k, p)),
        Payload::Sched(p) => {
            line(format!("fsched {} {} {}", k, k + 1, p));
            if let Some(x) = &p.x87 {
                line(format!("fsched2 {}", x));
            }
        }
        Payload::Feed(f) => line(format!("ipoint {}\n# feed {}", k, f)),
        Payload::Reg(RegPoint::Ncol(p)) => {
            let best = p.best.zip(p.nranges.as_ref()).map_or(String::new(), |(b, n)| format!(" {} {}", b, n));
            line(format!("fpoint64 {} {} {}{}", k, words(&p.locs), words(&[p.ffo, p.covered, p.regattrib, p.phys, p.init]), best));
            if let Some(b) = p.benefit {
                line(std::iter::once(format!("fpben {}", b)).chain(p.bendef.iter().cloned()).collect::<Vec<_>>().join(" "));
            }
        }
        Payload::Reg(RegPoint::Color(p)) => {
            line(format!("fpoint {} {} {}", k, p.gr, words(&p.best)));
            if let Some(r) = p.regavail {
                line(format!("set regavail {}", r));
            }
        }
    }
}

fn frame(k: usize, f: &FrameHook, line: &mut dyn FnMut(String)) {
    match f {
        FrameHook::Pad { point, fix, layout } => {
            if let Some(p) = layout {
                let regs: Vec<&Loc> = p.points.iter().map(|x| &x.1).collect();
                line(format!("fframel {} {} {} {} {} {}", p.data, p.conv, words(&p.layout), words(&regs), p.func7, p.dda));
                if let Some(o) = &p.onoff {
                    let head = words(&[o.aflags, o.abit, o.lalign, o.oy]);
                    line(format!("fframeo {} {} {} {} {}", head, words(&o.gates), o.join.1, o.undo.1, o.undo.2));
                }
            }
            line(format!("fframe {} {} 0 0 0 0 0 0 {} 0", k, point, fix));
        }
        FrameHook::V17 { point, reads, weights } => {
            if let Some(w) = weights {
                line(format!("fframew {}", words(w)));
            }
            line(format!("fframe {}", spaced(k, *point, reads)));
        }
    }
}

fn spaced<T: std::fmt::Display>(k: usize, n: u32, rest: &[T]) -> String {
    let mut s = format!("{} {}", k, n);
    for x in rest {
        let _ = write!(s, " {}", x);
    }
    s
}

fn opt<T: std::fmt::Display>(x: &Option<T>) -> String {
    x.as_ref().map_or("-".into(), |x| x.to_string())
}
