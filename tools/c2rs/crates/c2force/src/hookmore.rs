//! The per-point shape checks of the installer's offline check (c2force.py --hookchk), on the pristine c2.dll
//! decoded with iced-x86. Python builds the points (the table and the function index).
use crate::{decode32, pe_image, Fmt};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};

#[derive(Clone)]
struct I {
    addr: u64,
    size: u64,
    mn: String,
    ops: String,
}

struct D {
    base: u64,
    img: Vec<u8>,
    lo: usize,
    hi: usize,
    fmt: Fmt,
}

impl D {
    fn dis(&mut self, lo: u64, hi: u64) -> Vec<I> {
        let ins = decode32(&self.img, self.base, lo, hi);
        ins.iter().map(|i| {
            let t = self.fmt.text(i);
            let (mn, ops) = match t.split_once(' ') {
                Some((a, b)) if a == "rep" || a == "repe" || a == "repne" || a == "lock" => match b.split_once(' ') {
                    Some((c, d)) => (format!("{} {}", a, c), d.to_string()),
                    None => (t.clone(), String::new()),
                },
                Some((a, b)) => (a.to_string(), b.to_string()),
                None => (t.clone(), String::new()),
            };
            I { addr: i.ip(), size: i.len() as u64, mn, ops }
        }).collect()
    }
    fn one(&mut self, va: u64) -> Option<I> {
        self.dis(va, va + 16).into_iter().next()
    }
    /// _reach: the instructions reachable from `at` (jumps followed, calls not entered), by address.
    fn reach(&mut self, at: u64) -> HashMap<u64, I> {
        let (mut seen, mut todo): (HashMap<u64, I>, Vec<u64>) = (HashMap::new(), vec![at]);
        while seen.len() < 3000 {
            let Some(mut va) = todo.pop() else { break };
            while !seen.contains_key(&va) {
                let Some(i) = self.one(va) else { break };
                seen.insert(va, i.clone());
                if i.mn == "ret" || i.mn == "int3" {
                    break;
                }
                if i.mn.starts_with('j') {
                    match hex(&i.ops) {
                        Some(t) => todo.push(t),
                        None => break,
                    }
                    if i.mn == "jmp" {
                        break;
                    }
                }
                va += i.size;
            }
        }
        seen
    }
}

/// Python's int(text, 16) for the texts met here: an optional 0x, hex digits.
fn hex(t: &str) -> Option<u64> {
    let t = t.trim();
    let t = t.strip_prefix("0x").unwrap_or(t);
    if t.is_empty() || !t.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(t, 16).ok()
}

fn hx(v: &Value, what: &str) -> Result<u64, String> {
    v.as_str().and_then(hex).ok_or(format!("no {}", what))
}

fn full(re: &str) -> regex::Regex {
    regex::Regex::new(&format!("^(?:{})$", re)).unwrap()
}

fn st(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

/// Python's "%s" of a table value that may be missing.
fn pys(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(b) => if *b { "True".to_string() } else { "False".to_string() },
        Value::String(t) => t.clone(),
        x => x.to_string(),
    }
}

fn disp_branch(probs: &mut Vec<String>, kind: &str, ins: &[I]) {
    let (mut k, mut n) = (0, 0);
    while n < 5 && k < ins.len() {
        if ["ret", "jmp", "call"].contains(&ins[k].mn.as_str()) || ins[k].mn.starts_with('j') {
            probs.push(format!("{}: a branch / return within the displaced bytes at {:x}", kind, ins[k].addr));
        }
        n += ins[k].size;
        k += 1;
    }
}

fn fpreg_color(d: &mut D, fp: &Value, sp: &Value, at: u64) -> Result<Vec<String>, String> {
    let mut probs = vec![];
    if !sp.is_object() || sp["at"].as_str().and_then(hex) != Some(at) || sp.get("web") != fp.get("web") {
        return Ok(vec![format!("fpreg: {:x} is not the spill point (14.00 / 15.00: fpreg shares SpillObvious' look at one web)", at)]);
    }
    let fnn = &fp["fn"];
    if !fnn.is_array() || !fnn[1].as_str().unwrap_or("").contains("SpillObvious") {
        return Ok(vec![format!("fpreg: {:x} is not in SpillObvious (the index names {})", at, if fnn.is_array() { pys(&fnn[1]) } else { pys(fnn) })]);
    }
    let entry = fnn[0].as_u64().ok_or("no entry")?;
    let (mut esp, mut ebp, mut saved): (i64, Option<i64>, HashMap<i64, String>) = (0, None, HashMap::new());
    for i in d.dis(entry, at) {
        if i.addr >= at {
            break;
        }
        if i.mn == "push" {
            esp -= 4;
            saved.insert(esp, i.ops.clone());
        } else if i.mn == "pop" {
            saved.remove(&esp);
            esp += 4;
        } else if i.mn == "mov" && i.ops == "ebp, esp" {
            ebp = Some(esp);
        } else if i.mn == "sub" && i.ops.starts_with("esp, ") {
            let t = &i.ops[5..];
            let v = match t.strip_prefix("0x") {
                Some(h) => i64::from_str_radix(h, 16).map_err(|e| e.to_string())?,
                None => t.parse::<i64>().map_err(|e| e.to_string())?,
            };
            esp -= v;
        }
    }
    let cls = st(&fp["cls"]);
    let wher = if let Some(m) = full(r"s(\d+)").captures(&cls) {
        esp + 4 * m[1].parse::<i64>().map_err(|e| e.to_string())?
    } else if let (Some(m), Some(b)) = (full(r"ebp([+-]\d+)").captures(&cls), ebp) {
        let t = &m[1];
        let v = i64::from_str_radix(&t[1..], 16).map_err(|e| e.to_string())?;
        b + if t.starts_with('-') { -v } else { v }
    } else {
        return Ok(vec![format!("fpreg: cls {}: not an s<N> or ebp<off> location in {}'s frame", cls, pys(&fnn[1]))]);
    };
    if saved.get(&wher).map(|x| x.as_str()) != Some("ebx") {
        probs.push(format!("fpreg: cls {} at {:x} holds {}, not the ebx SpillObvious saved (Color's class)", cls, at, saved.get(&wher).map_or("nothing pushed", |x| x.as_str())));
    }
    let mut calls: Vec<u64> = vec![];
    for o in d.lo..d.hi.saturating_sub(5).min(d.img.len().saturating_sub(5)) {
        if d.img[o] == 0xe8 {
            let rel = i32::from_le_bytes([d.img[o + 1], d.img[o + 2], d.img[o + 3], d.img[o + 4]]) as i64;
            if d.base as i64 + o as i64 + 5 + rel == entry as i64 {
                calls.push(d.base + o as u64);
            }
        }
    }
    if calls.is_empty() {
        probs.push(format!("fpreg: no call of SpillObvious ({:x}) found", entry));
    }
    let cb = match fp.get("clsbase") {
        Some(v) => hx(v, "clsbase")?,
        None => 0,
    };
    for c in &calls {
        let mut back: Vec<I> = vec![];
        for s0 in c - 40..c - 8 {
            let x = d.dis(s0, *c);
            if x.last().map_or(false, |l| l.addr + l.size == *c) {
                back = x;
                break;
            }
        }
        let back = &back[back.len().saturating_sub(8)..];
        if cb == 0 && !back.iter().any(|x| x.ops.contains("ebx*4 + ")) {
            probs.push(format!("fpreg: the call of SpillObvious at {:x}: no `[ebx*4 + ...]` in the 8 instructions before (ebx is not Color's class there?)", c));
        }
        if cb != 0 && !back.iter().any(|x| x.mn == "mov" && x.ops.ends_with("dword ptr [ebx]")) {
            probs.push(format!("fpreg: the call of SpillObvious at {:x}: no read of `[ebx]` (&_NewGlobregs[class]) in the 8 instructions before", c));
        }
    }
    if cb != 0 && !calls.is_empty() {
        let c = *calls.last().unwrap();
        let re = full(&format!(r"ebx, \[e\w\w\*4 \+ 0x{:x}\]", cb));
        if !d.dis(c - 0x800, c).iter().any(|x| x.mn == "lea" && re.is_match(&x.ops)) {
            probs.push(format!("fpreg: no `lea ebx, [r*4 + {:x}]` (&_NewGlobregs[class]) in the 0x800 bytes before the call at {:x}", cb, c));
        }
    }
    Ok(probs)
}

fn flow_shape(d: &mut D, kind: &str, v: &Value, at: u64, ins: &[I], entries: &Value) -> Result<Vec<String>, String> {
    let nm = &kind[5..];
    let mut probs = vec![];
    let mem = |loc: &str| -> Result<Option<String>, String> {
        if let Some(m) = full(r"s(\d+)").captures(loc) {
            let n = m[1].parse::<u64>().map_err(|e| e.to_string())?;
            return Ok(Some(if n != 0 { format!("[esp + 0x{:x}]", 4 * n) } else { "[esp]".to_string() }));
        }
        match full(r"(e\w\w)([+-])(\w+)").captures(loc) {
            Some(m) => Ok(Some(format!("[{} {} 0x{:x}]", &m[1], &m[2], hex(&m[3]).ok_or("not hex")?))),
            None => Ok(None),
        }
    };
    let at0 = |k: usize| ins.get(k).ok_or("too few instructions".to_string());
    if entries.get(nm).is_some() {
        let (sym, want) = (&v[5], st(&v[6]));
        let ret = v[1].as_i64().ok_or("no ret")?;
        if !sym.as_str().map_or(false, |s| !s.is_empty() && s.contains(&want)) {
            probs.push(format!("{}: {:x} is not the entry of {} (index: {})", kind, at, want, pys(sym)));
        } else if ret >= 0 {
            let (mut seen, mut todo, mut rets): (std::collections::HashSet<u64>, Vec<u64>, BTreeSet<i64>) = (Default::default(), vec![at], BTreeSet::new());
            while seen.len() < 3000 {
                let Some(mut va) = todo.pop() else { break };
                while !seen.contains(&va) {
                    seen.insert(va);
                    let Some(i) = d.one(va) else { break };
                    if i.mn == "ret" {
                        rets.insert(if i.ops.is_empty() { 0 } else {
                            match i.ops.strip_prefix("0x") {
                                Some(h) => i64::from_str_radix(h, 16).map_err(|e| e.to_string())?,
                                None => i.ops.parse::<i64>().map_err(|e| e.to_string())?,
                            }
                        });
                        break;
                    }
                    if i.mn.starts_with('j') {
                        match hex(&i.ops) {
                            Some(t) => todo.push(t),
                            None => break,
                        }
                        if i.mn == "jmp" {
                            break;
                        }
                    }
                    va += i.size;
                }
            }
            if !(rets.len() == 1 && rets.contains(&ret)) {
                probs.push(format!("{}: {} returns with ret [{}], the table says {}", kind, want, rets.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", "), ret));
            }
        }
    } else if nm == "walk" {
        let m = mem(v[2].as_str().ok_or("no loc")?)?;
        if !ins.iter().take(4).any(|i| m.as_ref().map_or(false, |m| i.ops.contains(m))) {
            probs.push(format!("{}: the match count {} is not read within 4 instructions of {:x}", kind, st(&v[2]), at));
        }
    } else if nm == "size" {
        let (a, b) = (st(&v[2]), st(&v[3]));
        let c = ins.iter().take(7).position(|i| i.mn == "cmp" && i.ops == format!("{}, {}", a, b));
        let i0 = at0(0)?;
        let ok = i0.mn == "neg" && i0.ops == b && match c { Some(k) => at0(k + 1)?.mn == "jg", None => false };
        if !ok {
            probs.push(format!("{}: {:x} is not `neg {} ... cmp {}, {}; jg` (the size rule)", kind, at, b, a, b));
        }
    } else if nm == "copy" {
        let (a, b) = (st(&v[2]), st(&v[3]));
        let i0 = at0(0)?;
        if !(i0.mn == "cmp" && i0.ops == format!("{}, {}", a, b) && at0(1)?.mn == "jg") {
            probs.push(format!("{}: {:x} is not `cmp {}, {}; jg` (FgCodeMotion's copy test)", kind, at, a, b));
        }
    }
    Ok(probs)
}

fn inline_shape(d: &mut D, kind: &str, fp: &Value, at: u64) -> Result<Vec<String>, String> {
    let nm = &kind[7..];
    let ip = &fp["inline"];
    let mut probs = vec![];
    let want = st(&fp["want"]);
    if !fp["sym"].as_str().map_or(false, |s| !s.is_empty() && s.contains(&want)) {
        return Ok(vec![format!("{}: {:x} is not {} of {} (index: {})", kind, at, if nm == "nodeat" { "inside" } else { "the entry" }, want, pys(&fp["sym"]))]);
    }
    let callto = |i: &I, t: u64| i.mn == "call" && i.ops == format!("0x{:x}", t);
    if nm == "nodeat" {
        let code = d.reach(hx(&ip["sict"], "sict")?);
        let i = code.get(&at);
        let r = ip["nodeloc"].as_str().unwrap_or("").to_string();
        let nx = i.and_then(|i| code.get(&(at + i.size)));
        let icgd = hx(&ip["icgd"], "icgd")?;
        if !(i.map_or(false, |i| i.mn == "test" && i.ops == format!("{}, {}", r, r)) && nx.map_or(false, |n| n.mn == "je")) {
            probs.push(format!("nodeat: {:x} is not `test {}, {}; je` reached from SICT's entry", at, r, r));
        } else if !code.values().any(|x| callto(x, icgd) && x.addr > at) {
            probs.push(format!("nodeat: no `call {}` (InlCallGraphDecision) after {:x}", st(&ip["icgd"]), at));
        }
        return Ok(probs);
    }
    let code = d.reach(at);
    let (leaf, kd) = match ip["layout"].as_array() {
        Some(l) if !l.is_empty() => (hx(&l[0], "layout")?, hx(&l[1], "layout")?),
        _ => (0x28, 0x8),
    };
    if nm == "sict" {
        let first: Vec<I> = d.dis(at, at + 96).into_iter().take(16).collect();
        let mut regs: Vec<String> = vec![ip["cand"].as_str().ok_or("no cand")?.to_string()];
        let mut ok = [false, false, false];
        let rr = full(r"(e\w\w), (e\w\w)");
        let kre = full(&format!(r"byte ptr \[e\w\w \+ {}\], 4", if kd > 9 { format!("0x{:x}", kd) } else { kd.to_string() }));
        for i in &first {
            if i.mn == "mov" {
                if let Some(m) = rr.captures(&i.ops) {
                    if regs.iter().any(|r| *r == m[2]) && !regs.iter().any(|r| *r == m[1]) {
                        regs.push(m[1].to_string());
                    }
                }
            }
            if i.mn == "mov" && regs.iter().any(|r| i.ops.ends_with(&format!("dword ptr [{} + 4]", r))) {
                ok[0] = true;
            }
            if ok[0] && i.mn == "mov" && i.ops.ends_with(&format!("+ 0x{:x}]", leaf)) {
                ok[1] = true;
            }
            if ok[1] && i.mn == "cmp" && kre.is_match(&i.ops) {
                ok[2] = true;
            }
        }
        if !ok.iter().all(|x| *x) {
            probs.push(format!("sict: {:x} does not read [{}+4], then +0x{:x} and `cmp byte [..+0x{:x}], 4` within 16 instructions (the call tuple, the callee leaf and its kind)", at, st(&ip["cand"]), leaf, kd));
        }
        for off in ["node", "nfl"] {
            if let Some(v) = ip.get(off) {
                let t = format!("+ 0x{:x}]", hx(v, off)?);
                if !code.values().any(|i| i.ops.contains(&t)) {
                    probs.push(format!("sict: the callee's {} offset 0x{} is never read", off, st(v)));
                }
            }
        }
        let icgd = hx(&ip["icgd"], "icgd")?;
        if !code.values().any(|i| callto(i, icgd)) {
            probs.push(format!("sict: no `call {}` (InlCallGraphDecision)", st(&ip["icgd"])));
        }
    }
    if nm == "cc" {
        let sict = hx(&ip["sict"], "sict")?;
        if !code.values().any(|i| callto(i, sict)) {
            probs.push(format!("cc: ConsiderCandidate {:x} does not call {} (ShouldInlineCallTuple)", at, st(&ip["sict"])));
        }
    }
    Ok(probs)
}

/// IN {path, pts: [[kind, point]], q: the sched point | null, flow_entry: FLOW_ENTRY}
/// -> {probs: [text], spans: [[kind, at, n]]}
pub fn answer(inp: &Value) -> Result<Value, String> {
    let (base, img, lo, hi) = pe_image(inp["path"].as_str().unwrap_or(""))?;
    let mut d = D { base, img, lo, hi, fmt: Fmt::new() };
    let q = &inp["q"];
    let pts: Vec<(String, &Value)> = inp["pts"].as_array().into_iter().flatten().map(|p| (st(&p[0]), &p[1])).collect();
    let spill = pts.iter().find(|p| p.0 == "spill").map(|p| p.1.clone()).unwrap_or(Value::Null);
    let (mut probs, mut spans): (Vec<String>, Vec<Value>) = (vec![], vec![]);
    for (kind, fp) in &pts {
        let truthy = match fp { Value::Null => false, Value::Bool(b) => *b, Value::Object(o) => !o.is_empty(), Value::String(s) => !s.is_empty(), _ => true };
        if !truthy {
            continue;
        }
        let kind = kind.as_str();
        let at = hx(&fp["at"], "at")?;
        let ins = d.dis(at, at + 64);
        let (mut n, mut k) = (0u64, 0usize);
        while n < 5 && k < ins.len() {
            n += ins[k].size;
            k += 1;
        }
        if n < 5 {
            probs.push(format!("{}: fewer than 5 bytes decode at {:x}", kind, at));
        }
        let i0 = |k: usize| ins.get(k).ok_or("too few instructions".to_string());
        let gets = |k: &str, dflt: &str| fp[k].as_str().unwrap_or(dflt).to_string();
        if kind == "slot64" {
            let csel = hx(&fp["csel"], "csel")?;
            let b = d.dis(at - 5, at);
            if !b.first().map_or(false, |i| i.mn == "call" && i.ops == format!("0x{:x}", csel)) {
                probs.push(format!("slot64: {:x} does not follow `call {}` (ColorStackElements)", at, st(&fp["csel"])));
            }
            disp_branch(&mut probs, "slot64", &ins);
        }
        if kind == "colour64" {
            let rs = format!("dword ptr [ebx + 0x{:x}], esi", hx(&fp["tovl"], "tovl")?);
            let mut ok = false;
            for b in 6..17u64 {
                let back = d.dis(at - b, at);
                if back.last().map_or(false, |l| l.addr + l.size == at) && back[back.len().saturating_sub(3)..].iter().any(|i| i.mn == "mov" && i.ops == rs) {
                    ok = true;
                }
            }
            if !ok {
                probs.push(format!("colour64: {:x} does not follow the overlay list's reset (`mov [ebx+{}], esi`)", at, st(&fp["tovl"])));
            }
            disp_branch(&mut probs, "colour64", &ins);
        }
        if (kind == "slot" || kind == "slot2") && !ins.iter().take(8).any(|i| i.mn == "ret" && i.ops == gets("ret", "8")) {
            probs.push(format!("{}: no `ret {}` within 8 instructions of {:x} (not ColorStackElements' exit?)", kind, gets("ret", "8"), at));
        }
        if kind == "sched_pick" {
            let pl = gets("pickloc", "edi");
            if !ins.iter().take(4).any(|i| (i.mn == "cmp" && i.ops.ends_with(&format!(", {}", pl))) || (pl != "edi" && i.mn == "test" && i.ops == format!("{}, {}", pl, pl))) {
                probs.push(format!("sched_pick: no `cmp <ready head>, {}` / `test {}, {}` within 4 instructions of {:x}", pl, pl, pl, at));
            }
        }
        if kind == "scratch" {
            let pref = gets("pref", "30");
            let i = i0(0)?;
            if !(i.mn == "mov" && full(&format!(r"eax, dword ptr \[e\w\w \+ 0x{:x}\]", hex(&pref).ok_or("pref")?)).is_match(&i.ops)) {
                probs.push(format!("scratch: {:x} is not RegAssign's `mov eax, [tmp+0x{}]` (the preference test)", at, pref));
            }
        }
        if kind == "colour" {
            let t = format!("dword ptr [0x{:x}], ", hx(&fp["overlays"], "overlays")?);
            if !ins.iter().take(4).any(|i| i.mn == "mov" && i.ops.starts_with(&t)) {
                probs.push(format!("colour: {:x} is not the offset loop's start (`mov [overlays], 0 / reg` within 4 instructions)", at));
            }
        }
        let has = |k: &str| match fp.get(k) { None | Some(Value::Null) => false, Some(Value::Bool(b)) => *b, Some(Value::String(s)) => !s.is_empty(), _ => true };
        if kind == "fpreg" && has("cls") {
            probs.extend(fpreg_color(&mut d, fp, &spill, at)?);
            continue;
        }
        if kind == "fpreg" && !(ins.len() > 2 && ins[2].mn == "mov" && ins[2].ops == format!("edx, dword ptr [{} + 0xc]", fp["web"].as_str().ok_or("no web")?)) {
            probs.push(format!("fpreg: {:x} is not FPAddToPriorityList's insertion (`mov edx, [web+0xc]`, the prio compare, within 3 instructions)", at));
        }
        if kind == "riscify" {
            let size = fp["size"].as_u64().unwrap_or(0).max(0x120);
            let body = d.dis(at, at + size);
            let (cursor, count, list) = (hx(&fp["cursor"], "cursor")?, hx(&fp["count"], "count")?, hx(&fp["list"], "list")?);
            let want = [("mov", format!("dword ptr [0x{:x}], esi", cursor)), ("mov", format!("ebx, dword ptr [0x{:x}]", count)), ("ret", "8".to_string())];
            if fp["sym"].as_str() != Some("@GetReg@8") {
                probs.push(format!("riscify: {:x} is not @GetReg@8's entry (the index names {})", at, pys(&fp["sym"])));
            }
            for w in &want {
                if !body.iter().any(|i| i.mn == w.0 && i.ops == w.1) {
                    probs.push(format!("riscify: no `{} {}` in GetReg ({:x})", w.0, w.1, at));
                }
            }
            let t = format!("dword ptr [0x{:x}]", cursor);
            if !body.iter().any(|i| i.mn == "mov" && i.ops.ends_with(&t) && i.ops.starts_with('e')) {
                probs.push(format!("riscify: GetReg ({:x}) does not read the cursor {}", at, st(&fp["cursor"])));
            }
            let t = format!("*4 + 0x{:x}]", list);
            if !body.iter().any(|i| i.ops.contains(&t)) {
                probs.push(format!("riscify: GetReg ({:x}) does not index the register list {}", at, st(&fp["list"])));
            }
        }
        if kind == "dest" {
            // LoLegalizeTuple: LoLegalTuple's call, then the action word's read and its test
            let act = fp["act"].as_str().and_then(|a| a.get(1..)).and_then(|a| a.parse::<u64>().ok()).ok_or("dest: act")?;
            let slot = act * 4;
            let called = d.dis(at - 5, at).iter().any(|i| i.mn == "call");
            let read = ins.len() > 1 && ins[0].mn == "mov" && ins[0].ops == format!("ebx, dword ptr [esp + 0x{:x}]", slot) && ins[1].mn == "cmp" && ins[1].ops == "ebx, ebp";
            if !(called && read) {
                probs.push(format!("dest: {:x} is not LoLegalizeTuple's read of the action word (`call LoLegalTuple; mov ebx, [esp+0x{:x}]; cmp ebx, ebp`)", at, slot));
            }
        }
        if kind == "spill" && has("pre_insert") {
            let re = full(r"byte ptr \[e\w\w \+ 5\], 0x80");
            if !ins.iter().take(4).any(|i| i.mn == "test" && re.is_match(&i.ops)) {
                probs.push(format!("spill: {:x} is not the VC6 pre-InsertInList hook (`test byte ptr [gr+5], 0x80`)", at));
            }
        } else if kind == "spill" && !(ins.len() > 1 && ins[0].mn == "mov" && ins[0].ops == format!("edx, dword ptr [{} + 0x24]", fp["web"].as_str().ok_or("no web")?) && ins[1].mn == "cmp" && ins[1].ops == "edx, 2") {
            probs.push(format!("spill: {:x} is not SpillObvious' nrefs test (`mov edx, [web+0x24]; cmp edx, 2`)", at));
        }
        if kind == "swap" {
            let loff = hex(&gets("list", "28")).ok_or("list")?;
            let tup = fp["tup"].as_str().ok_or("no tup")?;
            let mut before: Option<Vec<I>> = None;
            for s0 in at - 16..at - 7 {
                let x = d.dis(s0, at);
                if !x.is_empty() && x.iter().map(|i| i.size).sum::<u64>() == at - s0 {
                    before = Some(x);
                    break;
                }
            }
            let tail: Vec<I> = before.map(|b| b[b.len().saturating_sub(3)..].to_vec()).unwrap_or_default();
            let store = format!("dword ptr [{} + 0x{:x}], eax", tup, loff);
            let mut stx: Vec<usize> = tail.iter().enumerate().filter(|(_, x)| x.mn == "mov" && x.ops == store).map(|(k, _)| k).collect();
            let pre = if has("pre") { Some(hx(&fp["pre"], "pre")?) } else { None };
            let pi = match pre { Some(p) => d.dis(p, p + 24), None => vec![] };
            if pre.is_some() {
                let vc6_pre = pi.len() >= 4 && pi[0].mn == "mov" && pi[1].mn == "mov" && pi[2].mn == "call" && pi[3].mn == "mov" && pi[3].ops == store;
                let vc7_pre = pi.len() >= 3 && pi[2].mn == "mov" && pi[2].ops == store;
                if ins.iter().take(2).any(|x| x.mn == "call") && (vc7_pre || vc6_pre) {
                    stx = vec![1];
                }
            }
            let ok = match stx.first() {
                Some(&f) if f > 0 => pre.is_some() || tail.get(f - 1).ok_or("short tail")?.mn == "call",
                _ => false,
            };
            if !ok {
                probs.push(format!("swap: {:x} does not follow `call MscMergeSort; mov [{}+0x{:x}], eax` (OptLeftWeightTree's sort)", at, tup, loff));
            }
            if let Some(pre) = pre {
                let vc7_ok = match pi.first() {
                    Some(p0) => p0.mn == "push" && pi.get(1).ok_or("short pre")?.mn == "call" && p0.size == 5,
                    None => false,
                };
                let vc6_ok = pi.len() >= 3 && pi[0].mn == "mov" && pi[1].mn == "mov" && pi[2].mn == "call" && pi[0].size + pi[1].size >= 5;
                if !(vc7_ok || vc6_ok) {
                    probs.push(format!("swap: pre {:x} is not `push comparator; call MscMergeSort` (or VC6 `mov ecx; mov edx; call`)", pre));
                }
                spans.push(json!(["swap-pre", pre, if vc6_ok { pi[0].size + pi[1].size } else { 5 }]));
            }
        }
        if kind == "sched_pick" && q["bad"].as_str().map_or(false, |s| !s.is_empty()) {
            let (bad, busy) = (hx(&q["bad"], "bad")?, hx(&q["busy"], "busy")?);
            let call = format!("0x{:x}", bad);
            let mut back: Vec<I> = vec![];
            for s0 in at - 0x48..at - 0x30 {
                let x = d.dis(s0, at);
                if !x.is_empty() && x.iter().map(|i| i.size).sum::<u64>() == at - s0 && x.iter().any(|i| i.mn == "call" && i.ops == call) {
                    back = x;
                    break;
                }
            }
            if !back.iter().any(|i| i.mn == "call" && i.ops == call) {
                probs.push(format!("sched_pick: no `call {}` (SchmdBadForFPSch) in the 0x40 bytes before {:x}", st(&q["bad"]), at));
            }
            let t = format!("+ 0x{:x}]", busy);
            if !back.iter().any(|i| i.ops.contains(&t)) {
                probs.push(format!("sched_pick: the busy table {} is not read in the 0x40 bytes before {:x}", st(&q["busy"]), at));
            }
        }
        if kind == "elem" {
            let fnn = d.dis(at, at + 0x30);
            let back = d.dis(at - 5, at);
            let t = format!("[0x{:x}]", hx(&fp["ncolours"], "ncolours")?);
            if !back.iter().chain(fnn.iter().take(8)).any(|i| i.ops.contains(&t)) {
                probs.push(format!("elem: {:x}: the colour count {} is not read within 8 instructions (not colorElemental?)", at, st(&fp["ncolours"])));
            }
            disp_branch(&mut probs, "elem", &ins);
        }
        if kind.starts_with("flow_") {
            probs.extend(flow_shape(&mut d, kind, &fp["flow"], at, &ins, &inp["flow_entry"])?);
        }
        if kind.starts_with("inline_") {
            probs.extend(inline_shape(&mut d, kind, fp, at)?);
        }
        if kind == "sched_region" {
            let i = i0(0)?;
            if !(i.mn == "mov" && i.ops.starts_with("dword ptr [0x")) {
                probs.push(format!("sched_region: {:x} is not a store of the region's entry node", at));
            }
        }
        spans.push(json!([kind, at, n]));
    }
    Ok(json!({"probs": probs, "spans": spans}))
}
