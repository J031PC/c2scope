//! c2force's hooks: where c2trace.dll makes the choices a directive file asks for (docs/c2/c2force.md).
use crate::builds::{Build, Hex};
use crate::error::{io, refused, Error, Notes, Result};
use crate::hook::{FrameHook, Hook, InlineHook, Payload};
use crate::image::Image;
use crate::paths;
use crate::points::*;
use crate::workspace::Env;
use regex::Regex;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// Which directive file a compile takes.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum ForceSource {
    /// C2FORCE names it
    #[default]
    Env,
    None,
    /// this one: for a caller that compiles from several threads
    File(String),
}

/// The directive file c2trace.dll reads, or None. With C2FORCE_MORE (a second file: c2force's cross-block placement
/// lines) the two are joined, the first one's lines first, in a file named by its content.
pub fn file(env: &Env, src: &ForceSource) -> Result<Option<String>> {
    let p = match src {
        ForceSource::Env => env.some("C2FORCE").map(String::from),
        ForceSource::None => None,
        ForceSource::File(f) => Some(f.clone()),
    };
    let Some(more) = env.some("C2FORCE_MORE").filter(|m| paths::is_file(m)) else { return Ok(p.map(|p| paths::abspath(&p))) };
    let read = |p: &str| io(p, paths::read_text(p));
    let first = p.as_deref().map(read).transpose()?.unwrap_or_default();
    let text = format!("{}\n{}", first.trim_end_matches('\n'), read(more)?);
    let name = format!("c2force_more_{}.txt", &crate::hash::sha256(&text)[..16]);
    let path = paths::join(&std::env::temp_dir().to_string_lossy(), &name);
    if !paths::exists(&path) {
        let tmp = format!("{}.{}", path, crate::paths::basename(&paths::temp_name("")));
        io(&tmp, std::fs::write(&tmp, text))?;
        io(&path, std::fs::rename(&tmp, &path))?;
    }
    Ok(Some(path))
}

/// The kinds of line a directive file has, as far as they decide which points are hooked.
struct Lines(String);

impl Lines {
    fn has(&self, rx: &'static str) -> bool {
        static RX: OnceLock<Mutex<HashMap<&'static str, Regex>>> = OnceLock::new();
        let mut all = RX.get_or_init(Default::default).lock().unwrap();
        all.entry(rx).or_insert_with(|| Regex::new(&format!(r"(?m)^\s*{}", rx)).expect("a pattern of this file")).is_match(&self.0)
    }
}

/// c2force's hooks for the directives `text`. `traced` are the hooks that log; a point that would lie on the same bytes
/// as one of them is left out (with a note) or, at the same address, shares its hook.
pub fn hooks(img: &Image, b: &Build, traced: &mut [Hook], text: String, notes: &Notes) -> Result<Vec<Hook>> {
    let (f, lines) = (b.force(), Lines(text));
    let Some(reg) = &f.reg else {
        return refused(format!("c2force: no register decision point for c2 {} (build table key \"force\"; docs/c2/c2force.md)", b.id));
    };
    let taken: Vec<u32> = traced.iter().map(|h| h.va).collect();
    let clash = |at: Hex, room: u32| taken.iter().any(|v| v.abs_diff(at.0) < room);
    let off = |what: &str, at: &str, then: &str| notes.err(format!("c2force: the {} {} overlaps a traced hook; {}", what, at, then));
    let new = |at: Hex, p: Payload| -> Result<Hook> { Ok(Hook::at(img, at.0, vec![], vec![])?.with(p)) };
    let mut out = vec![new(reg.at(), Payload::Reg(reg.clone()))?];

    if let Some(p) = &f.slot {
        out.push(new(p.at, Payload::Slot(p.clone()))?);
        if let Some(at) = p.at2 {
            out.push(new(at, Payload::Slot2)?);
        }
        if let Some(at) = p.colour {
            out.push(new(at, Payload::Colour(p.clone()))?);
        }
        if let Some(e) = &p.elem {
            if clash(e.at, 5) {
                off("colour-membership point", &e.at.to_string(), "csplit / cjoin are off in this compile");
            } else {
                out.push(new(e.at, Payload::Elem(e.clone()))?);
            }
        }
    }
    if let Some(p) = &f.scratch {
        out.push(new(p.at, Payload::Scratch(p.clone()))?);
    }
    // fpreg: a point of its own (13.10), or the spill point's look at a web of class 1
    let shared = f.fpreg.as_ref().filter(|x| x.cls.is_some());
    if let Some(p) = f.fpreg.as_ref().filter(|x| x.cls.is_none() && !clash(x.at, 7)) {
        out.push(new(p.at, Payload::Fpreg(p.clone()))?);
    }
    if let Some(p) = &f.spill {
        let mut load: Vec<Payload> = shared.filter(|x| x.at == p.at).map(|x| Payload::Fpreg(x.clone())).into_iter().collect();
        load.push(Payload::Spill(p.clone()));
        if let Some(h) = traced.iter_mut().find(|h| h.va == p.at.0) {
            h.payloads.extend(load); // (the DLL forces first, then logs the event)
        } else if clash(p.at, 7) {
            off("spill point", &p.at.to_string(), "spill directives are off in this compile");
        } else {
            let mut h = Hook::at(img, p.at.0, vec![], vec![])?;
            h.payloads = load;
            out.push(h);
        }
    }
    if let Some(p) = f.recalc7.as_ref().filter(|_| lines.has(r"(?:recalc|ncollog)\s")) {
        if clash(p.at, 8) {
            off("recalc point", &p.at.to_string(), "recalc lines act at step 6 only in this compile");
        } else {
            out.push(new(p.at, Payload::Recalc7(p.locs.clone()))?);
        }
    }
    if let Some(p) = f.recalcload.as_ref().filter(|_| lines.has(r"recalcload\s")) {
        if clash(p.at, 7) {
            off("recalcload point", &p.at.to_string(), "recalcload lines are off in this compile");
        } else {
            out.push(new(p.at, Payload::RecalcLoad(p.clone()))?);
        }
    }
    if let Some(p) = f.riscify.as_ref().filter(|_| lines.has(r"riscify\s")) {
        match traced.iter_mut().find(|h| h.va == p.getreg.0) {
            Some(h) => h.payloads.push(Payload::Riscify(p.clone())),
            None => out.push(new(p.getreg, Payload::Riscify(p.clone()))?),
        }
    }
    if let Some(p) = &f.swap {
        if clash(p.at, 5) || p.pre.is_some_and(|x| clash(x, 5)) {
            off("swap point", &p.at.to_string(), "operand swaps are off in this compile");
        } else {
            out.push(new(p.at, Payload::Swap(p.clone()))?);
            if let Some(x) = p.pre {
                out.push(Hook::at(img, x.0, vec![], vec![])?);
            }
        }
    }
    if let Some(p) = f.dest.as_ref().filter(|_| lines.has(r"dest\s")) {
        if clash(p.at, 5) {
            off("dest point", &p.at.to_string(), "dest directives are off in this compile");
        } else {
            out.push(new(p.at, Payload::Dest(p.clone()))?);
        }
    }
    for (n, name, p) in f.flow.iter().flat_map(|p| p.all()) {
        if clash(p.0, 7) {
            off("flow point", &format!("{} ({})", name, p.0), "it is off in this compile");
        } else {
            out.push(new(p.0, Payload::Flow(n, p.clone()))?);
        }
    }
    if let Some((at, flag, loc)) = f.speed.as_ref().filter(|_| lines.has(r"speed\s")) {
        out.push(new(*at, Payload::Speed(*flag, loc.clone()))?);
    }
    if lines.has(r"speed\s[^#\n]*\sncolor=") {
        match &f.speed_ncolor {
            None => notes.err("c2force: speed .. ncolor= is ported to cl 17.00.61030 x86 only; it is not forced in this compile"),
            Some(p) if p.points.iter().any(|x| clash(*x, 7)) => off("speed .. ncolor= point(s)", &words(&p.points), "it is not forced in this compile"),
            Some(p) => {
                for (k, at) in p.points.iter().enumerate() {
                    out.push(new(*at, Payload::SpeedNcolor(p.flag, (k as u32 + 1).min(2)))?);
                }
            }
        }
    }
    if let Some(p) = f.shrinkwrap.as_ref().filter(|_| lines.has(r"shrinkwrap\s")) {
        let at = [p.prolog, p.gate, p.locs];
        if at.iter().any(|x| clash(*x, 7)) {
            off("shrinkwrap point(s)", &words(&at), "shrinkwrap lines are off in this compile");
        } else {
            for (x, k) in at.into_iter().zip(1..) {
                out.push(new(x, Payload::Shrink(k, p.clone()))?);
            }
        }
    }
    if let Some(p) = f.counts.as_ref().filter(|_| lines.has(r"counts(?:log|map)?\s")) {
        match p.points.iter().find(|x| clash(x.at, 7)) {
            Some(x) => off("counts point", &x.at.to_string(), "counts lines are off in this compile"),
            None => {
                for x in &p.points {
                    out.push(new(x.at, Payload::Counts(x.clone(), Box::new(p.clone())))?);
                }
            }
        }
    }
    if lines.has(r"frame\s") {
        frame(f, &mut out, &new, &clash, &off)?;
    }
    if let Some(p) = f.layout.as_ref().filter(|_| lines.has(r"(?:layout|blocks)\s")) {
        out.push(new(p.at, Payload::Layout(p.clone(), f.layout_ccexclude))?);
    }
    if let Some(p) = f.inline.as_ref().filter(|_| lines.has(r"inline(?:log)?\s")) {
        let none = Loc::nowhere();
        let points = [
            (1, p.top, None, vec![]),
            (2, p.sict, p.cand.as_ref(), p.layout.clone().unwrap_or_default()),
            (3, p.icgd, None, vec![]),
            (4, p.cc, None, vec![]),
            (5, p.nodeat, p.nodeloc.as_ref(), vec![]),
        ];
        let at: Vec<Hex> = points.iter().filter_map(|x| x.1).collect();
        if at.iter().any(|x| clash(*x, 7)) {
            // (c2inline's own hooks sit on these entries: all of them or none)
            off("inline point(s)", &words(&at), "inline lines are off in this compile");
        } else {
            for (point, at, loc, layout) in points {
                let Some(at) = at else { continue };
                let loc = loc.unwrap_or(&none).clone();
                let h = InlineHook { point, loc, node: p.node.unwrap_or_default(), flags: p.nfl.unwrap_or_default(), layout };
                out.push(new(at, Payload::Inline(h))?);
            }
        }
    }
    if let Some(p) = f.order.as_ref().filter(|_| lines.has(r"(?:prio|fpreg)\s")) {
        if let Some(h) = traced.iter_mut().find(|h| h.va == p.at.0) {
            h.payloads.push(Payload::Order(p.clone()));
        } else if clash(p.at, 6) {
            off("order point", &p.at.to_string(), "prio lines are off in this compile");
        } else {
            out.push(new(p.at, Payload::Order(p.clone()))?);
        }
    }
    if lines.has(r"conv\s") {
        match &f.conv {
            None => {}
            Some(ConvPoints::Records { entry, end }) => {
                out.push(new(*entry, Payload::Conv(1, vec![]))?);
                out.push(new(*end, Payload::Conv(2, vec![]))?);
            }
            Some(ConvPoints::V17(v)) => {
                let short = || Error::Refused(format!("tools/c2builds/{}.json: force: too few conv numbers", b.id));
                let [entry, a, b1, c, d, ends @ ..] = &v[..] else { return Err(short()) };
                out.push(new(*entry, Payload::Conv(3, vec![*a, *b1, *c, *d]))?);
                for x in ends {
                    out.push(new(*x, Payload::Conv(4, vec![]))?);
                }
                if let Some(v) = f.conv_align.as_ref().filter(|_| lines.has(r"conv\s+\S+\s.*\balign\b")) {
                    let [at, rest @ ..] = &v[..] else { return Err(short()) };
                    out.push(new(*at, Payload::Conv(5, rest.to_vec()))?);
                }
                if let Some(v) = f.conv_params.as_ref().filter(|_| lines.has(r"conv\s+\S+\s.*\bparams\b")) {
                    let [entry, function, rest @ ..] = &v[..] else { return Err(short()) };
                    out.push(new(*entry, Payload::Conv(6, rest.to_vec()))?);
                    out.push(new(*function, Payload::Conv(7, vec![]))?);
                }
            }
        }
    }
    if let Some(p) = &f.sched {
        out.push(new(p.pick, Payload::Sched(p.clone()))?);
        out.push(Hook::at(img, p.region.0, vec![], vec![])?);
    }
    Ok(out)
}

fn frame(
    f: &Force, out: &mut Vec<Hook>, new: &dyn Fn(Hex, Payload) -> Result<Hook>, clash: &dyn Fn(Hex, u32) -> bool,
    off: &dyn Fn(&str, &str, &str),
) -> Result<()> {
    match &f.frame {
        None => {}
        Some(FramePoints::Pad(p)) => {
            let mut at: Vec<(u32, Hex)> = (3..).zip(p.points.iter().map(|x| x.0)).collect();
            if let Some(o) = &p.onoff {
                at.extend([(8, o.entry), (9, o.join.0), (10, o.undo.0)]);
            }
            if at.iter().any(|x| clash(x.1, 7)) {
                off("frame point(s)", &words(&at.iter().map(|x| x.1).collect::<Vec<_>>()), "frame lines are off in this compile");
                return Ok(());
            }
            for (point, x) in at {
                let layout = (point == 3).then(|| Box::new(p.clone()));
                out.push(new(x, Payload::Frame(FrameHook::Pad { point, fix: p.fix, layout }))?);
            }
        }
        Some(FramePoints::V17(v)) => {
            let part = |a: usize, b: usize| v.get(a.min(v.len())..b.min(v.len())).unwrap_or(&[]);
            let reads = [part(2, 8), part(11, 12), part(13, 14)].concat();
            let pad = if v.len() >= 14 { [part(8, 11), part(12, 13)].concat() } else { vec![] };
            for (point, x) in (1..).zip(part(0, 2).iter().chain(&pad)) {
                let weights = f.frame_weights.clone().filter(|_| point == 1);
                out.push(new(*x, Payload::Frame(FrameHook::V17 { point, reads: reads.clone(), weights }))?);
            }
        }
    }
    Ok(())
}
