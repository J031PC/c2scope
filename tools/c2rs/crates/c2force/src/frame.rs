//! The frame derives of tools/c2force.py that need no compile: from the packer's snapshot of our compile (c2slots)
//! and the original's offset per element (c2slots.orig_map's votes), which `slot`, `corder`, `cwidth`, `csplit` and
//! `cjoin` lines to propose (docs/c2/c2force.md "Slots", "Colours", "Frame elements").
//!
//! IN = {"op": "slots"|"colours"|"members", "s": the snapshot's fn, elems {index: element}, listing {index: row},
//!       obs.cols, params; "om": [[index, the original's offset, votes, total]] in the map's order, ..}
//!   slots    {offs: {index: model offset}|null, frame: the original's frame size|null}
//!            -> {"out": [[name, offset, note]], "agree": N, "conflicts": [[a, b, offset, [slotwant wants]]]}
//!   colours  {fname, widths, up, names: {index: directive name}|null}  -> [[fname, kind, rest, note]]
//!   members  {fname}                                                    -> [[kind, rest, note]]

use indexmap::IndexMap;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};

struct Snap<'a> {
    s: &'a Value,
    ids: Vec<i64>, // the elements, in the snapshot's order
}

impl<'a> Snap<'a> {
    fn new(s: &'a Value) -> Self {
        let ids = s["elems"].as_object().map(|m| m.keys().filter_map(|k| k.parse().ok()).collect()).unwrap_or_default();
        Snap { s, ids }
    }
    fn elem(&self, i: i64) -> &Value {
        &self.s["elems"][i.to_string()]
    }
    fn listing(&self, i: i64) -> &Value {
        &self.s["listing"][i.to_string()]
    }
    /// c2slots.ename: the listing's name, else the element's, else tv<key>.
    fn ename(&self, i: i64) -> String {
        let l = self.listing(i);
        if l.as_object().map_or(false, |o| !o.is_empty()) {
            return l["lname"].as_str().unwrap_or("").to_string();
        }
        let e = self.elem(i);
        match e["name"].as_str().filter(|n| !n.is_empty()) {
            Some(n) => n.to_string(),
            None => format!("tv{}", pystr(&e["key"])),
        }
    }
    /// c2slots_ename: `@IDX` when the name would match another element as well.
    fn uname(&self, i: i64) -> String {
        let nm = self.ename(i);
        if self.ids.iter().filter(|&&j| fsmatch(&nm, &self.ename(j))).count() > 1 {
            format!("@{}", i)
        } else {
            nm
        }
    }
    fn size4(&self, i: i64) -> i64 {
        self.elem(i)["size"].as_i64().filter(|&x| x != 0).unwrap_or(4)
    }
    fn npar(&self) -> i64 {
        self.s["fn"]["nparams"].as_i64().filter(|&x| x != 0).unwrap_or_else(|| self.s["params"].as_array().map_or(0, |a| a.len() as i64))
    }
    /// our local colours that have a base: (colour, base, [(member, its offset)])
    fn cols(&self) -> Vec<(i64, i64, Vec<(i64, Option<i64>)>)> {
        let npar = self.npar();
        self.s["obs"]["cols"].as_array().map(|a| a.iter().filter_map(|c| {
            let (cc, base) = (c["c"].as_i64()?, c["base"].as_i64()?);
            if cc < npar {
                return None;
            }
            let mem = c["members"].as_array().map(|m| m.iter().map(|x| (x[0].as_i64().or_else(|| x[0].as_str().and_then(|t| t.parse().ok())).unwrap_or(-1), x[1].as_i64())).collect()).unwrap_or_default();
            Some((cc, base, mem))
        }).collect()).unwrap_or_default()
    }
}

fn pystr(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "True".into() } else { "False".into() },
        v => v.to_string(),
    }
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map_or(true, |x| x != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// The DLL's element-name test (c2force.py fsmatch).
pub fn fsmatch(want: &str, nm: &str) -> bool {
    if want == nm {
        return true;
    }
    if want.contains('$') && !(want.ends_with('$') && want.find('$') == Some(want.len() - 1) && !want.starts_with('$')) {
        return false;
    }
    let a = want.strip_prefix('_').unwrap_or(want).split('$').next().unwrap_or("");
    let b = nm.strip_prefix('_').unwrap_or(nm);
    b.split('$').next().unwrap_or("") == a && b[a.len().min(b.len())..].starts_with('$')
}

type Om = IndexMap<i64, (i64, i64, i64)>;

fn load_om(v: &Value) -> Om {
    v.as_array().map(|a| a.iter().map(|x| (x[0].as_i64().unwrap_or(-1), (x[1].as_i64().unwrap_or(0), x[2].as_i64().unwrap_or(0), x[3].as_i64().unwrap_or(0)))).collect()).unwrap_or_default()
}

/// Counter.most_common(1): the first key (in insertion order) with the highest count.
fn most_common(v: &IndexMap<i64, i64>) -> (i64, i64) {
    let mut best = (0, i64::MIN);
    for (&k, &n) in v {
        if n > best.1 {
            best = (k, n);
        }
    }
    best
}

pub fn derive_slots(inp: &Value) -> Value {
    let s = Snap::new(&inp["s"]);
    let om = load_om(&inp["om"]);
    let offs = inp["offs"].as_object();
    let frame = inp["frame"].as_i64().filter(|&x| x != 0);
    let mut order: Vec<(i64, (i64, i64, i64))> = om.iter().map(|(&i, &v)| (i, v)).collect();
    order.sort_by_key(|x| x.1 .0);
    let mut out: Vec<(String, i64, String)> = vec![];
    let mut agree = 0;
    let mut moves: Vec<(usize, i64, i64, i64)> = vec![];
    for (i, (o, n, t)) in order {
        let nm = s.uname(i);
        if offs.and_then(|m| m.get(&i.to_string())).and_then(|x| x.as_i64()) == Some(o) || s.listing(i)["loff"].as_i64() == Some(o) {
            agree += 1;
            continue;
        }
        if truthy(&s.elem(i)["param"]) {
            out.push((nm, o, "a parameter: its home is fixed, not derived".into()));
            continue;
        }
        out.push((nm, o, format!("{} of {} votes{}", n, t, if 2 * n > t { "" } else { ": split, not derived" })));
        if 2 * n > t {
            moves.push((out.len() - 1, i, o, n));
        }
    }
    let lod = |x: i64, y: i64| s.elem(x)["lod"].as_array().map_or(false, |a| a.iter().any(|v| v.as_i64() == Some(y)));
    let conf = |x: i64, y: i64| truthy(&s.elem(x)["never"]) || truthy(&s.elem(y)["never"]) || lod(x, y) || lod(y, x);
    moves.sort_by_key(|m| (-m.3, m.0));
    let mut kept: Vec<(usize, i64, i64, i64)> = vec![];
    let mut conflicts: Vec<Value> = vec![];
    for (k, i, o, n) in moves {
        let sz = s.size4(i);
        let hit = kept.iter().find(|&&(_, j, oj, _)| o < oj + s.size4(j) && oj < o + sz && conf(i, j)).map(|&(_, j, oj, _)| (j, oj));
        let Some((hj, ho)) = hit else {
            kept.push((k, i, o, n));
            continue;
        };
        let nm = out[k].0.clone();
        let (hn, hs) = (s.uname(hj), s.size4(hj));
        let why = if ho == o {
            conflicts.push(json!([nm, hn, o, []]));
            format!("the original has it at {} with {} ({} bytes at {}), which ours keeps live at the same time (the original shares that slot: \
                     one variable or a scope there, a source lever; `cjoin` is refused conflict; slotwant --want with:{},{})", o, hn, hs, ho, nm, hn)
        } else {
            let (lo, lo_o, lo_s) = if o < ho { (nm.clone(), o, sz) } else { (hn.clone(), ho, hs) };
            let gap = (ho - o).abs();
            let mates: Vec<String> = om.iter().filter(|(_, v)| v.0 == lo_o).map(|(&j, _)| s.uname(j)).filter(|m| *m != lo).collect();
            let mut w = vec![];
            if let Some(f) = frame {
                w.push(format!("--want frame={}", f));
            }
            if let Some(m) = mates.first() {
                w.push(format!("--want with:{},{}", lo, m));
                conflicts.push(json!([lo, m, lo_o, frame.map(|f| vec![format!("frame={}", f)]).unwrap_or_default()]));
            }
            let wants = if w.is_empty() { "--diag".to_string() } else { w.join(" ") };
            format!("the original has it at {} and {} ({} bytes) at {}: their bytes overlap at different offsets, which no colouring makes (a \
                     colour's members share its base; not a `cjoin`, and ours keeps them live at the same time); the original's {} is at most \
                     {} bytes (ours {}): its type or size differs, a source question: slotwant {} (its model's size:{} edits)",
                    o, hn, hs, ho, lo, gap, lo_s, wants, lo)
        };
        out[k].2 = format!("{}; not derived: {}", out[k].2, why);
    }
    json!({"out": out.into_iter().map(|(a, b, c)| json!([a, b, c])).collect::<Vec<_>>(), "agree": agree, "conflicts": conflicts})
}

pub fn derive_colours(inp: &Value) -> Value {
    let s = Snap::new(&inp["s"]);
    let om = load_om(&inp["om"]);
    let fname = inp["fname"].as_str().unwrap_or("");
    let up = inp["up"].as_bool().unwrap_or(false);
    let widths: Vec<i64> = inp["widths"].as_array().map(|a| a.iter().filter_map(|x| x.as_i64()).collect()).unwrap_or_else(|| vec![2, 4, 8]);
    let names = inp["names"].as_object();
    let name = |i: i64| names.and_then(|m| m.get(&i.to_string())).and_then(|x| x.as_str()).map(|x| x.to_string()).unwrap_or_else(|| s.uname(i));
    let cols = s.cols();
    let mut est: IndexMap<i64, i64> = IndexMap::new();
    let mut rep: HashMap<i64, i64> = HashMap::new();
    for (c, cbase, mem) in &cols {
        let mut votes: IndexMap<i64, i64> = IndexMap::new();
        let mut best: Option<(i64, i64)> = None;
        for &(i, off) in mem {
            let (Some(v), Some(off)) = (om.get(&i), off) else { continue };
            if !(2 * v.1 > v.2) {
                continue;
            }
            *votes.entry(v.0 - (off - cbase)).or_insert(0) += v.1;
            if best.map_or(true, |b| v.1 > b.1) {
                best = Some((i, v.1));
            }
        }
        if !votes.is_empty() {
            let (b, n) = most_common(&votes);
            if 2 * n > votes.values().sum::<i64>() {
                est.insert(*c, b);
                rep.insert(*c, best.unwrap().0);
            }
        }
    }
    let mut out: Vec<Value> = vec![];
    let size: HashMap<i64, i64> = cols.iter().map(|(c, _, m)| (*c, m.iter().map(|&(i, _)| s.elem(i)["size"].as_i64().unwrap_or(0)).max().unwrap_or(0))).collect();
    let base: HashMap<i64, i64> = cols.iter().map(|(c, b, _)| (*c, *b)).collect();
    let mut shift = 0i64;
    let cap = s.s["fn"]["cap"].as_i64().filter(|&x| x != 0).or(s.s["fn"]["capdef"].as_i64().filter(|&x| x != 0)).unwrap_or(4);
    let mut skipped: Vec<String> = vec![];
    let mut order: Vec<(i64, i64)> = est.iter().map(|(&c, &b)| (c, b)).collect();
    order.sort_by_key(|&(c, _)| if up { base[&c] } else { c });
    for (c, b) in order {
        let mut ob = base[&c];
        if up {
            let mem = &cols.iter().find(|x| x.0 == c).unwrap().2;
            let al = mem.iter().map(|&(i, _)| 1i64 << (s.elem(i)["align"].as_i64().filter(|&x| x != 0).unwrap_or(1) - 1)).max().unwrap_or(1);
            ob = -((-(base[&c] + shift)).div_euclid(al)) * al;
        }
        for &n in &widths {
            if size[&c] < n && b.rem_euclid(n) == 0 && ob.rem_euclid(n) != 0 && (if up { b - n < ob && ob < b } else { b < ob && ob < b + n }) {
                let nm = name(rep[&c]);
                if n > cap {
                    skipped.push(format!("{} {}: not derived, {} is above the function's alignment cap {} (colour {} at {}, the original's at {})",
                                         nm, n, n, cap, c, base[&c], b));
                    est.insert(c, base[&c]);
                    break;
                }
                out.push(json!([fname, "cwidth", format!("{} {}", nm, n), format!("colour {} ({} bytes) at {}, the original's at {}", c, size[&c], base[&c], b)]));
                if up {
                    shift = b - base[&c];
                }
                est.insert(c, if up { b } else { base[&c] });
                break;
            }
        }
    }
    let mut dup: HashMap<i64, i64> = HashMap::new();
    for v in est.values() {
        *dup.entry(*v).or_insert(0) += 1;
    }
    let ok: Vec<i64> = est.keys().copied().filter(|c| dup[&est[c]] == 1).collect();
    let mut ours = ok.clone();
    ours.sort_by_key(|c| base[c]);
    let mut want = ok.clone();
    want.sort_by_key(|c| est[c]);
    if ours != want {
        let mut i = 0;
        while i < want.len() && want[i] == ours[i] {
            i += 1;
        }
        let mut j = 0;
        while j < want.len() - i && want[want.len() - 1 - j] == ours[ours.len() - 1 - j] {
            j += 1;
        }
        let ch = &want[i..want.len() - j];
        if ch.len() >= 2 {
            let sp = |f: &dyn Fn(i64) -> String| ch.iter().map(|&c| f(c)).collect::<Vec<_>>();
            out.push(json!([fname, "corder", sp(&|c| name(rep[&c])).join(" < "),
                            format!("colours {} by the original's offsets {} (ours {})", sp(&|c| c.to_string()).join(" "),
                                    sp(&|c| est[&c].to_string()).join(" "), sp(&|c| base[&c].to_string()).join(" "))]));
        }
    }
    out.extend(skipped.into_iter().map(|x| json!([fname, "skip", format!("cwidth {}", x), ""])));
    json!(out)
}

pub fn derive_members(inp: &Value) -> Value {
    let s = Snap::new(&inp["s"]);
    let om = load_om(&inp["om"]);
    let mut out: Vec<Value> = vec![];
    let mut est: IndexMap<i64, (i64, i64)> = IndexMap::new();
    for (c, cbase, mem) in s.cols() {
        let good: Vec<(i64, i64)> = mem.iter().filter_map(|&(i, off)| {
            let (off, v) = (off?, om.get(&i)?);
            if 2 * v.1 > v.2 { Some((i, v.0 - (off - cbase))) } else { None }
        }).collect();
        if good.is_empty() {
            continue;
        }
        let mut votes: IndexMap<i64, i64> = IndexMap::new();
        for &(_, b) in &good {
            *votes.entry(b).or_insert(0) += 1;
        }
        let (b, n) = most_common(&votes);
        if votes.len() == 1 {
            est.insert(c, (b, good[0].0));
        } else if 2 * n > good.len() as i64 {
            est.insert(c, (b, good.iter().find(|x| x.1 == b).unwrap().0));
        }
        if votes.len() > 1 {
            let first = mem.iter().map(|x| x.0).min().unwrap();
            let stay = good.iter().find(|x| x.0 == first).map_or(b, |x| x.1);
            let others: BTreeSet<i64> = votes.keys().copied().filter(|&x| x != stay).collect();
            for x in others {
                let i = good.iter().filter(|g| g.1 == x).map(|g| g.0).min().unwrap();
                let nm = s.uname(i);
                out.push(json!(["csplit", nm, format!("{} is at {} in the original, colour {}'s first member at {}", nm, om[&i].0, c, stay)]));
            }
        }
    }
    let mut by: IndexMap<i64, Vec<(i64, i64)>> = IndexMap::new();
    for (&c, &(b, i)) in &est {
        by.entry(b).or_default().push((c, i));
    }
    by.sort_keys();
    for (b, cs) in by {
        for w in cs.windows(2) {
            out.push(json!(["cjoin", format!("{} {}", s.uname(w[0].1), s.uname(w[1].1)), format!("colours {} and {} both at {} in the original", w[0].0, w[1].0, b)]));
        }
    }
    json!(out)
}

pub fn answer(inp: &Value) -> Result<Value, String> {
    Ok(match inp["op"].as_str().unwrap_or("") {
        "slots" => derive_slots(inp),
        "colours" => derive_colours(inp),
        "members" => derive_members(inp),
        op => return Err(format!("frame: unknown op {}", op)),
    })
}
