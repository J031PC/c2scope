//! The `# c2force` lines of a trace log, read once: what tools/c2force.py's force_log, slot_log, colour_log, order_log,
//! dest_log, swap_log, spill_log, fpreg_log, prio_log, riscify_log and scratch_log each scan the log for (a forced
//! compile's log is tens of MB, and the derive asks every table of every trial).
//!
//!   c2scope c2force log LOG|-   ->  {"force": T, "echo": [[index, word]], "slot": T, "colour": T, "order": T,
//!                                    "picks": [[func, region, [lex]]], "dest": T, "destcand": [[func, [cand]]],
//!                                    "swap": T, "spill": T, "fpreg": T, "prio": T, "riscify": T, "scratch": T,
//!                                    "force64": T (x64), "flowsites": [[func, kind, site, info]], "inlinesites": [site]}
//! T = [[directive index, [event]]] in first-seen order; an event's fields are the Python dict's.

use indexmap::IndexMap;
use regex::{Captures, Regex};
use serde_json::{json, Value};
use std::sync::OnceLock;

macro_rules! rx {
    ($p:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| Regex::new($p).unwrap())
    }};
}

type T = IndexMap<i64, Vec<Value>>;

fn g<'a>(m: &'a Captures, i: usize) -> Option<&'a str> {
    m.get(i).map(|x| x.as_str())
}
fn int(m: &Captures, i: usize) -> Value {
    g(m, i).and_then(|s| s.parse::<i64>().ok()).map_or(Value::Null, |v| json!(v))
}
fn hex(m: &Captures, i: usize) -> Value {
    g(m, i).and_then(|s| u64::from_str_radix(s, 16).ok()).map_or(Value::Null, |v| json!(v))
}
fn idx(m: &Captures) -> i64 {
    m[1].parse().unwrap_or(-1)
}
/// slot_log's num: `pI` stays text, anything else is an integer.
fn pnum(m: &Captures, i: usize) -> Value {
    match g(m, i) {
        None => Value::Null,
        Some(s) if s.starts_with('p') => json!(s),
        Some(s) => s.parse::<i64>().map_or(Value::Null, |v| json!(v)),
    }
}
fn table(t: T) -> Value {
    json!(t.into_iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>())
}

pub fn parse(log: &str) -> Value {
    let line = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) (\S+) web ([0-9a-f]+) gr ([0-9a-f]+) #(\d+) (\S+) (?:-> (\S+) |want (\S+) )?avail (\S+)(?: fl5 [0-9a-f]+: (.*))?$");
    let sline = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) (\S+) elem (-?\d+)(?: size (-?\d+) (p?-?\d+))?(?: -> (p?-?\d+) slot (p?-?\d+) (-?\d+)| want (p?-?\d+))?(?:: (.*))?$");
    let kline = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) (corder|cwidth|pad|csplit|cjoin) ?(.*)$");
    let oline = rx!(r"^# c2force (\d+) (applied|refused) (\S+) r (\d+) lex (\d+) < (\d+)(?:: (.*))?$");
    let pline = rx!(r"^# c2force pick (\S+) (\d+) (\d+)$");
    let hline = rx!(r"^# c2force (\d+) (held|hold) (\S+) r (\d+) lex (\d+) for (\d+): (?:issued lex (\d+)|(.*))$");
    let wline = rx!(r"^# c2force (\d+) (applied|refused) (\S+) swap (\d+) op ([0-9a-f]+) n (\d+)(?: w ([0-9a-f]+) ([0-9a-f]+)( x87)?)?(?:: (.*))?$");
    let dsline = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) dest (\d+) (\d)(?: act \S+ -> \S+( copy)?)?(?:: (.*))?$");
    let dcline = rx!(r"^# c2force destcand (\S+) (\d+) op ([0-9a-f]+) line (\d+) act [0-9a-f]+ src (.*) temp ([01])([01]) dest (\d)$");
    let bline = rx!(r"^# c2force (\d+) (spill|unspill) (\S+) (\S+) gr ([0-9a-f]+) web ([0-9a-f]+) nrefs (-?\d+) benefit (-?\d+) (?:-> (-?\d+)|kept)$");
    let fline = rx!(r"^# c2force (\d+) applied (\S+) fpreg (\S+) gr ([0-9a-f]+) web ([0-9a-f]+) prio (-?\d+) benefit (-?\d+) -> (st|mem)(?: #(\d+))?( color)?$");
    let prline = rx!(r"^# c2force (\d+) prio (\S+) (\S+) gr ([0-9a-f]+) web ([0-9a-f]+) nrefs (-?\d+) benefit (-?\d+) prio (-?\d+) -> (-?\d+) #(\d+)$");
    let rgline = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) riscify call (\d+) busy ([0-9a-f]+) byte (\d) cursor (-?\d+) got (\S+)(?: -> (\S+)| want (\S+): (.*))?$");
    let cline = rx!(r"^# c2force (\d+) (applied|refused) (\S+) t(\d+) #(\d+) cur (\S+) pref (\S+) (?:-> (\S+)( keep)?|want (\S+): (.*))$");
    let tail = rx!(r":[0-9a-f]+$");
    // x64 (force_log64), the flow sites (flow_sites) and the inliner's sites (inline_sites)
    let line64 = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) (\S+) web ([0-9a-f]+) gr ([0-9a-f]+) #(\d+) (\S+) (?:-> (\S+) |want (\S+) )?avail (\S+) tup ([0-9a-f]+) ([0-9a-f]+)(?:: (.*))?$");
    let flsite = rx!(r"^# c2force flow (\S+) (tailmerge|codemotion|blockmove|headmerge|ftail|crossjump|copyprop|cse) (\S+) (walk (\d+)|size (-?\d+) limit (\d+)|call ([0-9a-f]+))$");
    let insite = rx!(r"^# c2force inline-site (\S+) (\d+) (\S+) depth (\d+) limit (-?\d+) line (\d+) cost (\S+) sict (\d+) -> (inline|call)$");
    let flline = rx!(r"^# c2force (\d+) (applied|same) (\S+) (tailmerge|codemotion|blockmove|headmerge|ftail|crossjump|copyprop|cse) (\S+) (on|off): (.*)$");
    let fldir = rx!(r"^# c2force (\d+) directive ((?:tailmerge|codemotion|blockmove|headmerge|ftail|crossjump|copyprop|cse|flowlog|frame) .*)$");
    let frline = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) frame align (\S+) \((.*)\)$");
    let inev = rx!(r"^# c2force (\d+) (applied|same|refused) (\S+) inline (\S+) (yes|no): (.*)$");
    let indire = rx!(r"^# c2force (\d+) directive (inline(?:log)? .*)$");
    let badline = rx!(r"^# c2force \d+ bad$");
    let (mut flowdirs, mut flowev, mut frameev, mut inlinedirs, mut inlineev): (Vec<Value>, Vec<Value>, Vec<Value>, Vec<Value>, Vec<Value>) = (vec![], vec![], vec![], vec![], vec![]);
    let mut nbad = 0;
    let mut force64 = T::new();
    let (mut flowsites, mut inlinesites): (Vec<Value>, Vec<Value>) = (vec![], vec![]);

    let (mut force, mut slot, mut colour, mut order, mut dest, mut swap, mut spill, mut fpreg, mut prio, mut riscify, mut scratch) =
        (T::new(), T::new(), T::new(), T::new(), T::new(), T::new(), T::new(), T::new(), T::new(), T::new(), T::new());
    let mut echo: IndexMap<i64, String> = IndexMap::new();
    let mut picks: IndexMap<(String, i64), Vec<i64>> = IndexMap::new();
    let mut cand: IndexMap<String, Vec<Value>> = IndexMap::new();

    for ln in log.split('\n') {
        if !ln.starts_with("# c2force ") {
            continue;
        }
        let ln = ln.strip_suffix('\r').unwrap_or(ln);
        // force_log: its own line, else the echo of the directive list
        if let Some(m) = line.captures(ln) {
            let had = g(&m, 8);
            force.entry(idx(&m)).or_default().push(json!({
                "what": &m[2], "func": &m[3], "var": &m[4], "web": hex(&m, 5), "gr": hex(&m, 6), "nth": int(&m, 7), "had": had,
                "want": g(&m, 9).filter(|s| !s.is_empty()).or(g(&m, 10).filter(|s| !s.is_empty())).or(had),
                "avail": m[11].split(',').collect::<Vec<_>>(), "why": g(&m, 12)}));
        } else {
            let f: Vec<&str> = ln.split_whitespace().collect();
            if f.len() > 3 && matches!(f[3], "directive" | "unsupported" | "bad") {
                if let Ok(k) = f[2].parse::<i64>() {
                    echo.insert(k, f[3].to_string());
                }
            }
        }
        let words = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
        if let Some(m) = fldir.captures(ln) {
            flowdirs.push(json!([idx(&m), words(&m[2])]));
        } else if let Some(m) = indire.captures(ln) {
            inlinedirs.push(json!([idx(&m), words(&m[2])]));
        } else if let Some(m) = flline.captures(ln) {
            flowev.push(json!([idx(&m), &m[2], &m[5], &m[7]]));
        } else if let Some(m) = frline.captures(ln) {
            frameev.push(json!([idx(&m), &m[2], &m[5]]));
        } else if let Some(m) = inev.captures(ln) {
            inlineev.push(json!([idx(&m), &m[2], &m[4], &m[6]]));
        } else if badline.is_match(ln) {
            nbad += 1;
        }
        if let Some(m) = line64.captures(ln) {
            let had = g(&m, 8);
            force64.entry(idx(&m)).or_default().push(json!({
                "what": &m[2], "func": &m[3], "var": &m[4], "web": hex(&m, 5), "nth": int(&m, 7), "had": had,
                "want": g(&m, 9).filter(|s| !s.is_empty()).or(g(&m, 10).filter(|s| !s.is_empty())).or(had),
                "avail": m[11].split(',').collect::<Vec<_>>(), "first": hex(&m, 12), "last": hex(&m, 13), "why": g(&m, 14)}));
        } else if let Some(m) = flsite.captures(ln) {
            let info = if g(&m, 5).map_or(false, |x| !x.is_empty()) {
                json!({"walk": int(&m, 5)})
            } else if g(&m, 6).map_or(false, |x| !x.is_empty()) {
                json!({"size": int(&m, 6), "limit": int(&m, 7)})
            } else {
                json!({"ret": hex(&m, 8)})
            };
            flowsites.push(json!([&m[1], &m[2], &m[3], info]));
        } else if let Some(m) = insite.captures(ln) {
            let path = &m[3];
            let callee = path.rsplit('/').next().unwrap_or("").split('#').next().unwrap_or("");
            inlinesites.push(json!({
                "func": &m[1], "seq": int(&m, 2), "path": path, "callee": callee, "depth": int(&m, 4), "limit": int(&m, 5),
                "line": int(&m, 6), "cost": if &m[7] == "-" { Value::Null } else { json!(&m[7] == "yes") }, "sict": &m[8] == "1",
                "inlined": &m[9] == "inline"}));
        }
        if let Some(m) = sline.captures(ln) {
            let sl = if g(&m, 9).map_or(false, |b| !b.is_empty()) { json!([pnum(&m, 9), int(&m, 10)]) } else { Value::Null };
            slot.entry(idx(&m)).or_default().push(json!({
                "what": &m[2], "func": &m[3], "name": &m[4], "elem": int(&m, 5),
                "size": if g(&m, 6).map_or(false, |s| !s.is_empty()) { int(&m, 6) } else { Value::Null },
                "off": pnum(&m, 7), "to": pnum(&m, 8), "slot": sl, "want": pnum(&m, 11), "why": g(&m, 12)}));
        }
        if let Some(m) = kline.captures(ln) {
            let t = &m[5];
            colour.entry(idx(&m)).or_default().push(json!({"what": &m[2], "func": &m[3], "kind": &m[4], "text": t.strip_prefix(": ").unwrap_or(t)}));
        }
        // order_log: a pick line, else an order line, else a hold line
        if let Some(m) = pline.captures(ln) {
            picks.entry((m[1].to_string(), m[2].parse().unwrap_or(-1))).or_default().push(m[3].parse().unwrap_or(-1));
        } else if let Some(m) = oline.captures(ln) {
            order.entry(idx(&m)).or_default().push(json!({"what": &m[2], "func": &m[3], "region": int(&m, 4), "a": int(&m, 5), "b": int(&m, 6), "why": g(&m, 7)}));
        } else if let Some(m) = hline.captures(ln) {
            order.entry(idx(&m)).or_default().push(json!({
                "what": &m[2], "func": &m[3], "region": int(&m, 4), "a": int(&m, 6), "b": int(&m, 5),
                "c": if g(&m, 7).map_or(false, |s| !s.is_empty()) { int(&m, 7) } else { Value::Null }, "why": g(&m, 8)}));
        }
        if let Some(m) = dsline.captures(ln) {
            dest.entry(idx(&m)).or_default().push(json!({"what": &m[2], "func": &m[3], "copy": g(&m, 6).map_or(false, |s| !s.is_empty()), "why": g(&m, 7)}));
        } else if let Some(m) = dcline.captures(ln) {
            cand.entry(m[1].to_string()).or_default().push(json!({
                "k": int(&m, 2), "op": hex(&m, 3), "line": int(&m, 4), "dest": int(&m, 8), "temp": [&m[6] == "1", &m[7] == "1"],
                "src": m[5].split_whitespace().map(|x| tail.replace(x, "").into_owned()).collect::<Vec<_>>()}));
        }
        if let Some(m) = wline.captures(ln) {
            swap.entry(idx(&m)).or_default().push(json!({
                "what": &m[2], "func": &m[3], "k": int(&m, 4), "op": hex(&m, 5), "n": int(&m, 6),
                "x87": g(&m, 9).map_or(false, |s| !s.is_empty()), "why": g(&m, 10)}));
        }
        if let Some(m) = bline.captures(ln) {
            spill.entry(idx(&m)).or_default().push(json!({
                "kind": &m[2], "web": hex(&m, 6), "gr": hex(&m, 5), "nrefs": int(&m, 7), "ben": int(&m, 8), "kept": g(&m, 9).is_none()}));
        }
        if let Some(m) = fline.captures(ln) {
            fpreg.entry(idx(&m)).or_default().push(json!({
                "web": hex(&m, 5), "gr": hex(&m, 4), "prio": int(&m, 6), "ben": int(&m, 7), "color": g(&m, 10).map_or(false, |s| !s.is_empty())}));
        }
        if let Some(m) = prline.captures(ln) {
            prio.entry(idx(&m)).or_default().push(json!({
                "web": hex(&m, 5), "gr": hex(&m, 4), "nrefs": int(&m, 6), "ben": int(&m, 7), "was": int(&m, 8), "prio": int(&m, 9), "nth": int(&m, 10)}));
        }
        if let Some(m) = rgline.captures(ln) {
            riscify.entry(idx(&m)).or_default().push(json!({
                "what": &m[2], "call": int(&m, 4), "busy": hex(&m, 5), "byte": &m[6] == "1", "cur": int(&m, 7), "got": &m[8],
                "to": g(&m, 9), "want": g(&m, 10), "why": g(&m, 11)}));
        }
        if let Some(m) = cline.captures(ln) {
            scratch.entry(idx(&m)).or_default().push(json!({
                "what": &m[2], "func": &m[3], "tmp": int(&m, 4), "nth": int(&m, 5), "cur": &m[6], "pref": &m[7],
                "to": g(&m, 8).filter(|s| !s.is_empty()).or(g(&m, 10)), "keep": g(&m, 9).map_or(false, |s| !s.is_empty()), "why": g(&m, 11)}));
        }
    }
    json!({
        "force": table(force), "echo": echo.into_iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
        "slot": table(slot), "colour": table(colour), "order": table(order),
        "picks": picks.into_iter().map(|((f, r), v)| json!([f, r, v])).collect::<Vec<_>>(),
        "dest": table(dest), "destcand": cand.into_iter().map(|(f, v)| json!([f, v])).collect::<Vec<_>>(),
        "swap": table(swap), "spill": table(spill), "fpreg": table(fpreg), "prio": table(prio), "riscify": table(riscify),
        "scratch": table(scratch), "force64": table(force64), "flowsites": flowsites, "inlinesites": inlinesites,
        "flowdirs": flowdirs, "flowev": flowev, "frameev": frameev, "inlinedirs": inlinedirs, "inlineev": inlineev, "nbad": nbad})
}
