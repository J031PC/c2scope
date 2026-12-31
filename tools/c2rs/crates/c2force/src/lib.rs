//! c2force: the parts of tools/c2force.py that run in Rust (docs/c2/c2force.md "What runs in Rust"). Python drives
//! the compiles and hands each analysis its inputs; the Python code stays as `*_py` (the fallback without the binary
//! and the reference tests/c2force_rs_diff.py holds this against).
//!
//!   c2scope c2force review IN.json|-     the return-value and register-argument reviews (review.rs)
//!   c2scope c2force log LOG|-            every `# c2force` line of a trace log, as the *_log tables (log.rs)
//!   c2scope c2force frame IN.json|-      the slot, colour and colour-membership derives from a slots snapshot (frame.rs)
//!   c2scope c2force regs IN.json|-       what the derive reads off a regs report: rows of a name, the DLL's ordinals,
//!                                        a prio line's number, the holder of a register, fpreg candidates (regs.rs)
//!   c2scope c2force sched IN.json|-      the order derive's chains: what a chain waits on, the order closed over our
//!                                        DAG, the hold lines worth a trial (sched.rs)
//!   c2scope c2force flow IN.json|-       the flow derive's candidate flips from the sites c2 met (flow.rs)
//!   c2scope c2force text IN.json|-       directive lines as the DLLs read them, a --target's limits, the call
//!                                        census of two listings, a schedwant lever in words (text.rs)
//!
//! The same through `call` in process: the extension module's `c2force(cmd, text)` (crates/pyext), which
//! tools/c2force.py prefers (no process per question).

pub mod flow;
pub mod frame;
pub mod log;
pub mod regs;
pub mod report;
pub mod review;
pub mod sched;
pub mod score;
pub mod search;
pub mod text;

/// One question: `cmd` and its input text (JSON; for `log` the log itself) -> the answer as JSON text.
pub fn call(cmd: &str, text: &str) -> Result<String, String> {
    if cmd == "log" {
        return Ok(log::parse(text).to_string());
    }
    let inp: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("bad JSON: {}", e))?;
    match cmd {
        "review" => Ok(review::answer(&inp).to_string()),
        "frame" => frame::answer(&inp).map(|v| v.to_string()),
        "regs" => regs::answer(&inp).map(|v| v.to_string()),
        "sched" => sched::answer(&inp).map(|v| v.to_string()),
        "flow" => flow::answer(&inp).map(|v| v.to_string()),
        "text" => text::answer(&inp).map(|v| v.to_string()),
        "report" => report::answer(&inp).map(|v| v.to_string()),
        "score" => score::answer(&inp).map(|v| v.to_string()),
        "noops" => Ok(noops(&inp).to_string()),
        "namemap" => Ok(name_map(&inp).to_string()),
        "shrinkshape" => shrink_shape(&inp).map(|v| v.to_string()),
        "cstext" => cs_text_cmd(&inp).map(|v| v.to_string()),
        "hookchk64" => hookchk64(&inp).map(|v| v.to_string()),
        "hookchk" => hookchk(inp["path"].as_str().unwrap_or(""), inp["at"].as_u64().unwrap_or(0)).map(|v| v.to_string()),
        "origrows64" => orig_rows64(inp["text"].as_str().unwrap_or("")).map(|v| v.to_string()),
        "resolvepad" => Ok(resolve_pad(&inp).to_string()),
        "inlinecands" => Ok(inline_cands(&inp).to_string()),
        _ => Err(format!("unknown command {}", cmd)),
    }
}

pub fn run(argv: Vec<String>) -> i32 {
    let (Some(cmd), Some(path)) = (argv.first(), argv.get(1)) else {
        eprintln!("usage: c2scope c2force review|frame|regs|sched|flow|text|report IN.json|-\n       c2scope c2force log LOG|-");
        return 2;
    };
    let bytes = if path == "-" {
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut b).unwrap_or(0);
        b
    } else {
        std::fs::read(path).unwrap_or_else(|e| c2core::die(&format!("c2scope c2force {}: {}: {}", cmd, path, e)))
    };
    match call(cmd, &String::from_utf8_lossy(&bytes)) {
        Ok(s) => {
            println!("{}", s);
            0
        }
        Err(e) => {
            eprintln!("c2scope c2force {}: {}", cmd, e);
            2
        }
    }
}

/// Python's truth of a JSON value.
pub(crate) fn flow_truthy(v: &serde_json::Value) -> bool {
    use serde_json::Value::*;
    match v {
        Null => false,
        Bool(b) => *b,
        Number(n) => n.as_f64().map_or(true, |x| x != 0.0),
        String(s) => !s.is_empty(),
        Array(a) => !a.is_empty(),
        Object(o) => !o.is_empty(),
    }
}

/// noops (c2force.py): [[kind, directive index]] of the directives that did nothing in the compile that wrote `log`:
/// a reg or slot line only `same` or `refused` (or without an event), a scratch line only refused, an order / hold
/// chain that forced no pick and held nothing. Directives are numbered in the kinds' order.
/// IN {log, kinds: [[kind, count]]}
fn noops(inp: &serde_json::Value) -> serde_json::Value {
    let t = log::parse(inp["log"].as_str().unwrap_or(""));
    let evs = |name: &str, i: u64| -> Vec<String> {
        t[name].as_array().into_iter().flatten().filter(|r| r[0].as_u64() == Some(i))
            .flat_map(|r| r[1].as_array().cloned().unwrap_or_default()).map(|e| e["what"].as_str().unwrap_or("").to_string()).collect()
    };
    let mut out = vec![];
    let mut base = 0u64;
    for kc in inp["kinds"].as_array().into_iter().flatten() {
        let (kind, n) = (kc[0].as_str().unwrap_or(""), kc[1].as_u64().unwrap_or(0));
        for i in base..base + n {
            let nop = match kind {
                "reg" => evs("force", i).iter().all(|w| w == "same" || w == "refused"),
                "slot" => evs("slot", i).iter().all(|w| w == "same" || w == "refused"),
                "scratch" => evs("scratch", i).iter().all(|w| w == "refused"),
                "order" => !evs("order", i).iter().any(|w| w == "applied" || w == "held"),
                _ => false,
            };
            if nop {
                out.push(serde_json::json!([kind, i]));
            }
        }
        base += n;
    }
    serde_json::json!(out)
}

/// inline_cands' candidates (c2force.py), best first: [[site index, plain, "yes" | "no"]]; plain: the line names the
/// callee alone (every site of it) and not the site's path.
/// IN {sites: [{inlined, costfalse, callee, depth, seq, fit: [a, b] | null}], size: {callee: n | null}, near: bool,
///     names: [callee], more: bool, less: bool, net}
fn inline_cands(inp: &serde_json::Value) -> serde_json::Value {
    use serde_json::json;
    let sites: Vec<&serde_json::Value> = inp["sites"].as_array().into_iter().flatten().collect();
    let b = |v: &serde_json::Value| v.as_bool().unwrap_or(false);
    let i = |v: &serde_json::Value| v.as_i64().unwrap_or(0);
    let callee = |k: usize| sites[k]["callee"].as_str().unwrap_or("");
    let size = |k: usize| inp["size"][callee(k)].as_i64().unwrap_or(0);
    let (net, more, less) = (i(&inp["net"]), b(&inp["more"]), b(&inp["less"]));
    let names: Vec<&str> = inp["names"].as_array().into_iter().flatten().filter_map(|x| x.as_str()).collect();
    let inl: Vec<usize> = (0..sites.len()).filter(|&k| b(&sites[k]["inlined"])).collect();
    let kept: Vec<usize> = (0..sites.len()).filter(|&k| !b(&sites[k]["inlined"]) && b(&sites[k]["costfalse"])).collect();
    let mut out = vec![];
    if b(&inp["near"]) {
        let mut v = inl.clone();
        v.sort_by_key(|&k| (i(&sites[k]["fit"][0]), i(&sites[k]["fit"][1]), i(&sites[k]["depth"]), i(&sites[k]["seq"])));
        out.extend(v.into_iter().map(|k| json!([k, false, "no"])));
    }
    if !names.is_empty() {
        out.extend(kept.iter().filter(|&&k| names.contains(&callee(k))).map(|&k| json!([k, false, "yes"])));
    }
    let no = net > 0 || more;
    let from: &[usize] = if no { &inl } else if net < 0 || less { &kept } else { &[] };
    let mut plain: Vec<usize> = vec![];
    for &k in from {
        if size(k) >= 3 && !plain.iter().any(|&p| callee(p) == callee(k)) {
            plain.push(k);
        }
    }
    plain.sort_by_key(|&k| ((size(k) - net.abs()).abs(), -size(k), i(&sites[k]["seq"])));
    out.extend(plain.into_iter().take(4).map(|k| json!([k, true, if no { "no" } else { "yes" }])));
    if no {
        let mut top: Vec<usize> = inl.iter().cloned().filter(|&k| i(&sites[k]["depth"]) == 1 && size(k) >= 3).collect();
        top.sort_by_key(|&k| (-size(k), i(&sites[k]["seq"])));
        out.extend(top.into_iter().take(4).map(|k| json!([k, false, "no"])));
    }
    json!(out)
}

/// resolve_pad's choice (c2force.py): the colour whose growth puts a hole right below frame offset `off`. An ESP
/// frame: the colour wholly below `off` with the highest top; an EBP frame: the colour at or above `off` with the
/// lowest base (the first of equals, in the packer's order).
/// IN {cols: [{c, members: [[member index, offset, size]]}], ebp: bool, off} -> {col: index into cols, b, t} | {none: true}
fn resolve_pad(inp: &serde_json::Value) -> serde_json::Value {
    use serde_json::json;
    let i = |v: &serde_json::Value| v.as_i64().unwrap_or(0);
    let off = i(&inp["off"]);
    let ext: Vec<(usize, i64, i64)> = inp["cols"].as_array().into_iter().flatten().enumerate().map(|(k, c)| {
        let m: Vec<&serde_json::Value> = c["members"].as_array().into_iter().flatten().collect();
        (k, m.iter().map(|x| i(&x[1])).min().unwrap_or(0), m.iter().map(|x| i(&x[1]) + i(&x[2])).max().unwrap_or(0))
    }).collect();
    let mut pick: Option<(usize, i64, i64)> = None;
    for &(k, b, t) in &ext {
        if inp["ebp"].as_bool().unwrap_or(false) {
            if b >= off && pick.map_or(true, |p| b < p.1) {
                pick = Some((k, b, t));
            }
        } else if t <= off && pick.map_or(true, |p| t > p.2) {
            pick = Some((k, b, t));
        }
    }
    match pick {
        Some((k, b, t)) => json!({"col": k, "b": b, "t": t}),
        None => json!({"none": true}),
    }
}

/// _stem (c2force.py): `_it$62639`, `_it$`, `_it`, `it` -> `it`; None for `$T123`, `tv45`, `@7`.
fn stem(name: &str) -> Option<&str> {
    if name.is_empty() || name.starts_with('$') || name.starts_with('@') {
        return None;
    }
    if name.len() > 2 && name.starts_with("tv") && name[2..].chars().all(|c| c.is_numeric()) {
        return None;
    }
    let b = name.strip_prefix('_').unwrap_or(name);
    let (st, rest) = match b.find('$') {
        Some(i) => (&b[..i], &b[i + 1..]),
        None => (b, ""),
    };
    if st.is_empty() || st.contains('#') || !rest.chars().all(|c| c.is_numeric()) {
        return None;
    }
    Some(st)
}

/// name_map (c2force.py): the frame element names of one function's directive lines as the function has them now.
/// IN {groups: {stem: [name ..]}, names: [name ..]} -> {map: [[written, current]], say: [line], exit: message | null}
fn name_map(inp: &serde_json::Value) -> serde_json::Value {
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet, HashSet};
    let group = |st: &str| -> Vec<&str> { inp["groups"][st].as_array().into_iter().flatten().filter_map(|x| x.as_str()).collect() };
    let cands = |st: &str, g: &[&str]| -> String {
        let a: Vec<String> = g.iter().enumerate().map(|(k, nm)| format!("{} (#{})", nm, k + 1)).collect();
        let b: Vec<String> = (0..g.len()).map(|k| format!("_{}#{}", st, k + 1)).collect();
        format!("the function's _{} elements: {}: write {}", st, if a.is_empty() { "none".to_string() } else { a.join(", ") },
            if b.is_empty() { "another name".to_string() } else { b.join(" / ") })
    };
    let have: HashSet<&str> = inp["groups"].as_object().into_iter().flat_map(|o| o.values()).flat_map(|g| g.as_array().into_iter().flatten()).filter_map(|x| x.as_str()).collect();
    let (mut map, mut say): (Vec<(String, String)>, Vec<String>) = (vec![], vec![]);
    let mut old: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let done = |map: &Vec<(String, String)>, say: &Vec<String>, exit: Option<String>| json!({"map": map, "say": say, "exit": exit});
    for v in inp["names"].as_array().into_iter().flatten().filter_map(|x| x.as_str()) {
        let sharp = match v.rfind('#') {
            Some(i) if i > 0 && v.matches('#').count() == 1 && i + 1 < v.len() && v[i + 1..].chars().all(|c| c.is_numeric()) && !v.starts_with('@') => Some((&v[..i], &v[i + 1..])),
            _ => None,
        };
        if let Some((base, num)) = sharp {
            let st = stem(base);
            let g = st.map(group).unwrap_or_default();
            let k = num.parse::<usize>().unwrap_or(usize::MAX);
            if st.is_none() || k < 1 || k > g.len() {
                return done(&map, &say, Some(format!("c2force: no frame element {}; {}", v, cands(st.unwrap_or(base), &g))));
            }
            if !map.iter().any(|x| x.0 == v) {
                let suf = match if k < 20 { k } else { k % 10 } { 1 => "st", 2 => "nd", 3 => "rd", _ => "th" };
                say.push(format!("# {} -> {} (the {}{} of the {} _{} element(s) by scope number)", v, g[k - 1], k, suf, g.len(), st.unwrap()));
                map.push((v.to_string(), g[k - 1].to_string()));
            } else {
                map.iter_mut().filter(|x| x.0 == v).for_each(|x| x.1 = g[k - 1].to_string());
            }
        } else if let (Some(i), Some(st)) = (v.rfind('$'), stem(v)) {
            if i + 1 < v.len() && v[i + 1..].chars().all(|c| c.is_numeric()) {
                old.entry(st).or_default().insert(v);
            }
        }
    }
    for (st, vs) in &old {
        let g = group(st);
        let mut miss: Vec<&str> = vs.iter().filter(|v| !have.contains(**v)).cloned().collect();
        miss.sort_by_key(|v| v.rsplit('$').next().and_then(|n| n.parse::<u128>().ok()).unwrap_or(0));
        if miss.is_empty() || g.len() < 2 {
            continue;
        }
        if miss.len() == vs.len() && vs.len() == g.len() {
            for (v, nm) in miss.iter().zip(g.iter()) {
                match map.iter_mut().find(|x| x.0 == *v) {
                    Some(x) => x.1 = nm.to_string(),
                    None => map.push((v.to_string(), nm.to_string())),
                }
                say.push(format!("# renumbered {} -> {} (by order among the {} _{} elements; an edit before the function shifted the \
scope numbers: update the file, or write _{}#{})", v, nm, g.len(), st, st, g.iter().position(|x| x == nm).unwrap() + 1));
            }
        } else {
            for v in &miss {
                say.push(format!("# no frame element {}; {}", v, cands(st, &g)));
            }
        }
    }
    done(&map, &say, None)
}

/// orig_rows64 (c2force.py): rows [offset, key] of an original x64 listing's text (`+0x0000  mov ...` lines, or the
/// orig.s form `VA mnemonic operands`), in x64check.listing's spelling.
fn orig_rows64(text: &str) -> Result<serde_json::Value, String> {
    use regex::Regex;
    use serde_json::json;
    let re1 = Regex::new(r"^\s*(\+0x[0-9a-f]+)\s+(\S+)\s*(.*?)\s*$").unwrap();
    let re2 = Regex::new(r"^\s*(?:0x)?([0-9a-fA-F]{6,}):?\s+([a-z][\w.]*)\s*(.*?)\s*$").unwrap();
    let ws = Regex::new(r"\s+").unwrap();
    let rip = Regex::new(r"\[rip[^\]]*\]").unwrap();
    let reg = Regex::new(r"\[|^r\w+$").unwrap();
    let hex = Regex::new(r"^0x[0-9a-f]+$").unwrap();
    let (mut rows, mut absl): (Vec<(String, String)>, Vec<(i64, String, String)>) = (vec![], vec![]);
    for ln in text.split('\n') {
        let Some(m) = re1.captures(ln) else {
            if let Some(m2) = re2.captures(ln) {
                let va = i64::from_str_radix(&m2[1], 16).map_err(|e| e.to_string())?;
                absl.push((va, m2[2].to_string(), ws.replace_all(&m2[3], " ").to_string()));
            }
            continue;
        };
        let mn = &m[2];
        let mut ops = rip.replace_all(&ws.replace_all(&m[3], " "), "[rip]").to_string();
        if mn == "call" && !reg.is_match(&ops) {
            ops = "<target>".to_string();
        }
        rows.push((m[1].to_string(), format!("{} {}", mn, ops).trim().to_string()));
    }
    if rows.is_empty() && !absl.is_empty() {
        let base = absl[0].0;
        let end = absl[absl.len() - 1].0 + 16;
        for (va, mn, ops) in &absl {
            let mut ops = rip.replace_all(ops, "[rip]").to_string();
            if (mn == "call" || mn.starts_with('j')) && hex.is_match(&ops) {
                let t = i64::from_str_radix(&ops[2..], 16).map_err(|e| e.to_string())?;
                ops = if base <= t && t < end { format!("+0x{:x}", t - base) } else { "<target>".to_string() };
            } else if mn == "call" && !reg.is_match(&ops) {
                ops = "<target>".to_string();
            }
            let d = va - base;
            let off = if d < 0 { format!("+0x-{:03x}", -d) } else { format!("+0x{:04x}", d) };
            rows.push((off, format!("{} {}", mn, ops).trim().to_string()));
        }
    }
    Ok(json!(rows))
}

/// A PE file as pefile's get_memory_mapped_image gives it: (image base, the mapped bytes, .text's rva range).
fn pe_image(path: &str) -> Result<(u64, Vec<u8>, usize, usize), String> {
    let d = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
    let u16at = |o: usize| d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize).ok_or("short PE file".to_string());
    let u32at = |o: usize| d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize).ok_or("short PE file".to_string());
    let pe = u32at(0x3c)?;
    if d.get(pe..pe + 4) != Some(b"PE\0\0") || u16at(pe + 24)? != 0x10b {
        return Err("not a 32-bit PE file".to_string());
    }
    let (nsec, optsz) = (u16at(pe + 6)?, u16at(pe + 20)?);
    let base = u32at(pe + 24 + 28)? as u64;
    let hdr = u32at(pe + 24 + 60)?;
    let mut img: Vec<u8> = d[..hdr.min(d.len())].to_vec();
    let (mut lo, mut hi) = (0, 0);
    for k in 0..nsec {
        let h = pe + 24 + optsz + 40 * k;
        let (vsize, va, rsize, raw) = (u32at(h + 8)?, u32at(h + 12)?, u32at(h + 16)?, u32at(h + 20)?);
        if img.len() < va + vsize.max(rsize) {
            img.resize(va + vsize.max(rsize), 0);
        }
        let n = rsize.min(d.len().saturating_sub(raw));
        img[va..va + n].copy_from_slice(&d[raw..raw + n]);
        if d.get(h..h + 8).map_or(false, |nm| nm.iter().take_while(|c| **c != 0).eq(b".text".iter())) && hi == 0 {
            (lo, hi) = (va, va + vsize);
        }
    }
    if hi == 0 {
        return Err("no .text section".to_string());
    }
    Ok((base, img, lo, hi))
}

/// hookchk (c2force.py), the x86 register point at `at` in the pristine c2.dll `path`: the hooked instructions decode
/// and are >= 5 bytes, a `mov [reg+0x10], reg` follows within 12 instructions, and no rel8 / rel32 jmp, jcc or call
/// byte pattern in .text lands inside the displaced bytes. -> [problem]
fn hookchk(path: &str, at: u64) -> Result<serde_json::Value, String> {
    use iced_x86::{Code, Decoder, DecoderOptions, Instruction, OpKind, Register};
    let (base, img, lo, hi) = pe_image(path)?;
    let off = at.checked_sub(base).ok_or("the point is below the image base")? as usize;
    let code = img.get(off..(off + 64).min(img.len())).ok_or("the point is outside the image")?;
    let mut dec = Decoder::with_ip(32, code, at, DecoderOptions::NONE);
    let mut ins: Vec<Instruction> = vec![];
    while dec.can_decode() {
        let i = dec.decode();
        if i.is_invalid() {
            break;
        }
        ins.push(i);
    }
    let (mut n, mut k, mut probs): (u64, usize, Vec<String>) = (0, 0, vec![]);
    while n < 5 && k < ins.len() {
        n += ins[k].len() as u64;
        k += 1;
    }
    if n < 5 {
        probs.push(format!("fewer than 5 bytes decode at {:x}", at));
    }
    let gp32 = |r: Register| r.is_gpr32();
    if !ins.iter().take(12).any(|i| i.code() == Code::Mov_rm32_r32 && i.op0_kind() == OpKind::Memory && gp32(i.memory_base()) &&
        i.memory_index() == Register::None && i.memory_displacement64() == 0x10 && i.segment_prefix() == Register::None && gp32(i.op1_register())) {
        probs.push(format!("no `mov [gr+0x10], reg` (gr.color) within 12 instructions of {:x}", at));
    }
    let i32at = |o: usize| i32::from_le_bytes([img[o], img[o + 1], img[o + 2], img[o + 3]]) as i64;
    for o in lo..hi.saturating_sub(1).min(img.len().saturating_sub(6)) {
        let b = img[o];
        let tg = if (b == 0xe8 || b == 0xe9) && o + 5 <= hi {
            Some(base as i64 + o as i64 + 5 + i32at(o + 1))
        } else if b == 0x0f && (0x80..=0x8f).contains(&img[o + 1]) && o + 6 <= hi {
            Some(base as i64 + o as i64 + 6 + i32at(o + 2))
        } else if (0x70..=0x7f).contains(&b) || b == 0xeb {
            Some(base as i64 + o as i64 + 2 + (img[o + 1] as i8) as i64)
        } else {
            None
        };
        if let Some(t) = tg {
            if (at as i64) < t && t < (at + n) as i64 {
                probs.push(format!("{:x} may branch into the displaced bytes {:x}..{:x}", base as usize + o, at, at + n));
            }
        }
    }
    Ok(serde_json::json!(probs))
}

fn decode32(img: &[u8], base: u64, lo: u64, hi: u64) -> Vec<iced_x86::Instruction> {
    use iced_x86::{Decoder, DecoderOptions};
    let (a, b) = (lo.saturating_sub(base) as usize, (hi.saturating_sub(base) as usize).min(img.len()));
    let mut out = vec![];
    if lo < base || a >= b {
        return out;
    }
    let mut dec = Decoder::with_ip(32, &img[a..b], lo, DecoderOptions::NONE);
    while dec.can_decode() {
        let i = dec.decode();
        if i.is_invalid() {
            break;
        }
        out.push(i);
    }
    out
}

/// hookchk64 (c2force.py): the NColor decision point of cl 17.00's c2.dll (a 32-bit image).
/// IN {path, at, dpa, ffo, covered, best | null, nranges, func: [first, end], names: {ffo, covered, best, dpa: text}}
fn hookchk64(inp: &serde_json::Value) -> Result<serde_json::Value, String> {
    use iced_x86::{Code, Mnemonic, OpKind, Register};
    let num = |k: &str| inp[k].as_u64();
    let txt = |k: &str| inp["names"][k].as_str().unwrap_or("").to_string();
    let (base, img, lo, hi) = pe_image(inp["path"].as_str().unwrap_or(""))?;
    let at = num("at").ok_or("no at")?;
    let dpa = num("dpa").ok_or("no dpa")?;
    let mut probs: Vec<String> = vec![];
    let callto = |i: &iced_x86::Instruction, t: u64| i.mnemonic() == Mnemonic::Call && matches!(i.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch16) && i.near_branch_target() == t;
    if !decode32(&img, base, at - 24, at).iter().any(|i| callto(i, dpa) && i.ip() + i.len() as u64 + 16 > at) {
        probs.push(format!("no `call {}` (NColDeterminePhysregAvail) just before {:x}", txt("dpa"), at));
    }
    let ins = decode32(&img, base, at, at + 32);
    let (mut n, mut k) = (0u64, 0usize);
    while n < 5 && k < ins.len() {
        n += ins[k].len() as u64;
        k += 1;
    }
    if n < 5 {
        probs.push(format!("fewer than 5 bytes decode at {:x}", at));
    }
    let best = num("best");
    for f in ["ffo", "covered", "best"] {
        let Some(v) = num(f) else { if f == "best" { continue } else { return Err(format!("no {}", f)) } };
        let a = v.checked_sub(base).ok_or("an address below the image")? as usize;
        if img.get(a..a + 3) != Some(&[0x55, 0x8b, 0xec][..]) {
            probs.push(format!("{} {} does not begin `push ebp; mov ebp, esp`", f, txt(f)));
        }
    }
    if let Some(best) = best {
        let body = decode32(&img, base, dpa, dpa + 0x600);
        let ok = body.iter().enumerate().any(|(k, i)| callto(i, best) && body[k.saturating_sub(8)..k].iter().find(|x| x.mnemonic() == Mnemonic::Push)
            .map_or(false, |x| x.code() == Code::Push_rm32 && x.op0_kind() == OpKind::Memory && x.memory_base() == Register::EBP && x.memory_index() == Register::None &&
                x.memory_displacement64() == 0x1c && x.segment_prefix() == Register::None));
        if !ok {
            probs.push(format!("best: DPA ({}) does not call {} with its &benefit ([ebp+0x1c]) as &nRanges", txt("dpa"), txt("best")));
        }
        let pcr = decode32(&img, base, at - 0x30, at);
        let lea = pcr.iter().any(|i| i.code() == Code::Lea_r32_m && i.op0_register() == Register::EAX && i.memory_base() == Register::ESP && i.memory_index() == Register::None &&
            i.memory_displacement64() == 0x20 && i.segment_prefix() == Register::None);
        if inp["nranges"].as_str() != Some("s8") || !lea {
            probs.push(format!("best: PCR does not pass [esp+0x20] as DPA's &benefit before {:x} (nranges {})", at, inp["nranges"].as_str().unwrap_or("None")));
        }
    }
    let (f0, f1) = (inp["func"][0].as_u64().ok_or("no func")?, inp["func"][1].as_u64().ok_or("no func")?);
    let starts: std::collections::HashSet<u64> = decode32(&img, base, f0, f1).iter().map(|i| i.ip()).collect();
    let i32at = |o: usize| i32::from_le_bytes([img[o], img[o + 1], img[o + 2], img[o + 3]]) as i64;
    for o in lo..hi.saturating_sub(1).min(img.len().saturating_sub(6)) {
        let b = img[o];
        let tg = if (b == 0xe8 || b == 0xe9) && o + 5 <= hi {
            Some(base as i64 + o as i64 + 5 + i32at(o + 1))
        } else if b == 0x0f && (0x80..=0x8f).contains(&img[o + 1]) && o + 6 <= hi {
            Some(base as i64 + o as i64 + 6 + i32at(o + 2))
        } else if (0x70..=0x7f).contains(&b) || b == 0xeb {
            Some(base as i64 + o as i64 + 2 + (img[o + 1] as i8) as i64)
        } else {
            None
        };
        let va = base + o as u64;
        if let Some(t) = tg {
            if (at as i64) < t && t < (at + n) as i64 && !(f0 <= va && va < f1 && !starts.contains(&va)) {
                probs.push(format!("{:x} may branch into the displaced bytes {:x}..{:x}", va, at, at + n));
            }
        }
    }
    Ok(serde_json::json!(probs))
}

/// One instruction as capstone's x86 Intel syntax prints it: "mnemonic operands".
pub(crate) struct CsFmt(iced_x86::IntelFormatter);

impl CsFmt {
    pub(crate) fn new() -> CsFmt {
        use iced_x86::Formatter;
        let mut f = iced_x86::IntelFormatter::new();
        let o = f.options_mut();
        o.set_hex_prefix("0x");
        o.set_hex_suffix("");
        o.set_uppercase_hex(false);
        o.set_space_after_operand_separator(true);
        o.set_space_between_memory_add_operators(true);
        o.set_memory_size_options(iced_x86::MemorySizeOptions::Always);
        o.set_show_branch_size(false);
        o.set_branch_leading_zeros(false);
        o.set_rip_relative_addresses(true);
        o.set_small_hex_numbers_in_decimal(true);
        o.set_signed_immediate_operands(false);
        o.set_signed_memory_displacements(true);
        o.set_displacement_leading_zeros(false);
        o.set_leading_zeros(false);
        CsFmt(f)
    }
    pub(crate) fn text(&mut self, i: &iced_x86::Instruction) -> String {
        use iced_x86::Formatter;
        use iced_x86::{Mnemonic as M, OpKind};
        let mut s = String::new();
        self.0.format(i, &mut s);
        let m = i.mnemonic();
        // a sign-extended 8-bit immediate: capstone prints it signed, except for and / or / xor / test
        let k = i.op_count().saturating_sub(1);
        if i.op_count() > 0 && !matches!(m, M::And | M::Or | M::Xor | M::Test | M::Enter) {
            let neg = match i.op_kind(k) {
                OpKind::Immediate8to32 => { let v = i.immediate8to32(); (v < 0).then(|| (format!("0x{:x}", v as u32), -(v as i64))) }
                OpKind::Immediate8to16 => { let v = i.immediate8to16(); (v < 0).then(|| (format!("0x{:x}", v as u16), -(v as i64))) }
                _ => None,
            };
            if let Some((un, v)) = neg {
                if s.ends_with(&un) {
                    s.truncate(s.len() - un.len());
                    s.push_str(&if v <= 9 { format!("-{}", v) } else { format!("-0x{:x}", v) });
                }
            }
        }
        if m == M::Imul && i.op_count() == 3 && i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Register && i.op0_register() == i.op1_register() {
            if let Some((a, b)) = s.split_once(", ") {
                if !b.contains(", ") {
                    let r = a.rsplit(' ').next().unwrap_or("");
                    s = format!("{}, {}, {}", a, r, b);
                }
            }
        }
        // x87: capstone leaves the implied st out, names st(0) in fcmov, and always names st(1)
        if s.starts_with('f') {
            if let Some((mn, ops)) = s.split_once(' ') {
                let ops = if mn.starts_with("fcmov") {
                    ops.replacen("st, ", "st(0), ", 1)
                } else {
                    let o = ops.strip_prefix("st, ").unwrap_or(ops);
                    match o.strip_suffix(", st") {
                        Some(x) if matches!(mn, "fadd" | "fmul" | "fsub" | "fsubr" | "fdiv" | "fdivr") => format!("{}, st(0)", x),
                        Some(x) => x.to_string(),
                        None => o.to_string(),
                    }
                };
                s = format!("{} {}", mn, ops);
            } else if i.op_count() == 2 && (i.op0_register() == iced_x86::Register::ST1 || i.op1_register() == iced_x86::Register::ST1) {
                s.push_str(" st(1)");
            }
        }
        let size = |c: iced_x86::Code| -> &'static str { let n = format!("{:?}", c); if n.contains("m8") || n.ends_with("b") || n.contains("_AL") { "byte" } else if n.contains("m16") || n.contains("_AX") { "word" } else { "dword" } };
        let pre = if i.has_rep_prefix() { if matches!(m, M::Cmpsb | M::Cmpsw | M::Cmpsd | M::Scasb | M::Scasw | M::Scasd) { "repe " } else { "rep " } } else if i.has_repne_prefix() { "repne " } else { "" };
        let plain = i.segment_prefix() == iced_x86::Register::None && i.memory_base() != iced_x86::Register::SI && i.memory_base() != iced_x86::Register::DI;
        if plain {
            let z = size(i.code());
            let acc = match z { "byte" => "al", "word" => "ax", _ => "eax" };
            let t = match m {
                M::Movsb | M::Movsw | M::Movsd if i.op0_kind() != OpKind::Register => Some(format!("{} ptr es:[edi], {} ptr [esi]", z, z)),
                M::Cmpsb | M::Cmpsw | M::Cmpsd if i.op0_kind() != OpKind::Register => Some(format!("{} ptr [esi], {} ptr es:[edi]", z, z)),
                M::Stosb | M::Stosw | M::Stosd => Some(format!("{} ptr es:[edi], {}", z, acc)),
                M::Scasb | M::Scasw | M::Scasd => Some(format!("{}, {} ptr es:[edi]", acc, z)),
                M::Lodsb | M::Lodsw | M::Lodsd => Some(format!("{}, {} ptr [esi]", acc, z)),
                M::Insb | M::Insw | M::Insd => Some(format!("{} ptr es:[edi], dx", z)),
                M::Outsb | M::Outsw | M::Outsd => Some(format!("dx, {} ptr [esi]", z)),
                _ => None,
            };
            if let Some(t) = t {
                let mn = format!("{:?}", m).to_lowercase();
                s = format!("{}{} {}", pre, mn, t);
            }
        }
        if s.contains("tbyte ptr") {
            s = s.replace("tbyte ptr", "xword ptr");
        }
        if s.contains("*1 ") {
            s = s.replace("*1 ", " ");
        }
        match s.as_str() {
            "ret far" => "retf".to_string(),
            "pushad" => "pushal".to_string(),
            "popad" => "popal".to_string(),
            "fwait" => "wait".to_string(),
            _ => s,
        }
    }
}

/// IN {path, lo, hi}: the linear decode of [lo, hi) of a 32-bit PE image -> [[address, size, text]]
fn cs_text_cmd(inp: &serde_json::Value) -> Result<serde_json::Value, String> {
    let (base, img, _lo, _hi) = pe_image(inp["path"].as_str().unwrap_or(""))?;
    let mut f = CsFmt::new();
    let rows: Vec<serde_json::Value> = decode32(&img, base, inp["lo"].as_u64().unwrap_or(0), inp["hi"].as_u64().unwrap_or(0)).iter()
        .map(|i| serde_json::json!([i.ip(), i.len(), f.text(i)])).collect();
    Ok(serde_json::json!(rows))
}

/// A 32-bit PE image with capstone-style listings of byte ranges (the installer's shape checks).
struct Dll {
    base: u64,
    img: Vec<u8>,
    fmt: CsFmt,
}

impl Dll {
    fn open(path: &str) -> Result<Dll, String> {
        let (base, img, _, _) = pe_image(path)?;
        Ok(Dll { base, img, fmt: CsFmt::new() })
    }
    /// The texts of the instructions decoded from n bytes at lo (to the first one that does not decode).
    fn code(&mut self, lo: u64, n: u64) -> Vec<String> {
        let ins = decode32(&self.img, self.base, lo, lo + n);
        ins.iter().map(|i| self.fmt.text(i)).collect()
    }
}

/// `where` of the shape checks: the function an address lies in (Python's c2trace.containing, handed over).
fn shape_where(probs: &mut Vec<String>, r: &serde_json::Value, nm: &str, va: u64, name: &str) {
    if r.is_object() && (r["flags"].is_null() || r["flags"] == "function" || r["flags"] == "") && !r["symbol"].as_str().unwrap_or("").contains(name) {
        probs.push(format!("{}: {:x} is in {}, not {}", nm, va, r["symbol"].as_str().unwrap_or(""), name));
    }
}

/// shrink_shape (c2force.py): the shrinkwrap points of cl 17.00 x86's c2.dll.
/// IN {path, prolog, gate, locs, can, wrap, tls: [opt, mod, gsw, used], glob: [wvm, gsg, gsb], lists: [save, restore],
///     at: {prolog, gate, can, locs: {va, symbol, flags} | null}}
fn shrink_shape(inp: &serde_json::Value) -> Result<serde_json::Value, String> {
    let mut d = Dll::open(inp["path"].as_str().unwrap_or(""))?;
    let n = |k: &str| inp[k].as_u64().ok_or(format!("no {}", k));
    let (pro, gate, locs, can, wrap) = (n("prolog")?, n("gate")?, n("locs")?, n("can")?, n("wrap")?);
    let t = |k: &str, i: usize| inp[k][i].as_i64().ok_or(format!("no {}", k));
    let (opt, modu, gsw, used) = (t("tls", 0)?, t("tls", 1)?, t("tls", 2)?, t("tls", 3)?);
    let (wvm, gsg, gsb) = (t("glob", 0)?, t("glob", 1)?, t("glob", 2)?);
    let (save, rest) = (t("lists", 0)?, t("lists", 1)?);
    let disp = |v: i64| if v < 0 { format!("- 0x{:x}", -v) } else { format!("+ 0x{:x}", v) };
    let mut probs: Vec<String> = vec![];
    let need = |probs: &mut Vec<String>, nm: &str, va: u64, cond: bool, what: String| {
        if !cond {
            probs.push(format!("{}: {:x} is not {}", nm, va, what));
        }
    };
    let at_start = |r: &serde_json::Value, va: u64| !r.is_object() || r["va"].as_u64() == Some(va);
    let r = &inp["at"]["prolog"];
    shape_where(&mut probs, r, "shrinkwrap_prolog", pro, "MdmGenProlog");
    let head = d.code(pro, 16);
    need(&mut probs, "shrinkwrap_prolog", pro, at_start(r, pro) && head.len() >= 3 && head[..3] == ["push ebp", "mov ebp, esp", "and esp, 0xfffffff8"],
        "MdmGenProlog's entry (`push ebp; mov ebp, esp; and esp, -8`)".to_string());
    let body = d.code(pro, gate.saturating_sub(pro));
    need(&mut probs, "shrinkwrap_prolog", pro, body.iter().take(12).any(|x| x == "mov ebx, ecx"), "a function that keeps FUNC (ecx) in ebx".to_string());
    shape_where(&mut probs, &inp["at"]["gate"], "shrinkwrap_gate", gate, "MdmGenProlog");
    let tail_ok = body.len() >= 2 && body[body.len() - 2] == "mov ecx, ebx" && body[body.len() - 1] == format!("call 0x{:x}", can);
    let g16 = d.code(gate, 16);
    let g300 = d.code(gate, 0x300);
    need(&mut probs, "shrinkwrap_gate", gate, tail_ok && g16.first().map_or(false, |x| x == "cmp dword ptr [esp + 0x1c], 0") && g300.iter().any(|x| *x == format!("call 0x{:x}", wrap)),
        format!("the instruction after MdmGenProlog's `mov ecx, ebx; call MdmCanShrinkWrap` (0x{:x}; then MscShrinkWrap 0x{:x} is called)", can, wrap));
    let r = &inp["at"]["can"];
    shape_where(&mut probs, r, "shrinkwrap can", can, "MdmCanShrinkWrap");
    let cb = d.code(can, 0xb6);
    let want = [format!("cmp dword ptr [edi + 0x{:x}], 0", opt), format!("cmp dword ptr [0x{:x}], 0", wvm), "cmp dword ptr [ecx + 0x4c], 0".to_string(),
        "mov esi, dword ptr [ecx + 0xbc]".to_string(), "test esi, 0x4000000".to_string(), "mov edx, dword ptr [ecx + 0xc0]".to_string(),
        "test edx, 0xc00000".to_string(), "test esi, 0x801800".to_string(), "test dword ptr [eax + 0x20], 0x400".to_string(),
        format!("cmp dword ptr [0x{:x}], 0", gsg), format!("mov eax, dword ptr [edi + 0x{:x}]", modu),
        "test byte ptr [eax + 0x392], 1".to_string(), format!("cmp dword ptr [edi + 0x{:x}], 0", gsw), "test esi, 0x200000".to_string(),
        "test dl, 8".to_string(), "test byte ptr [ecx + 0x56], 1".to_string(), "test edx, 0x100".to_string(), format!("test byte ptr [0x{:x}], 1", gsb)];
    let (mut pos, mut ok, mut last) = (0usize, true, &want[0]);
    for w in &want {
        last = w;
        match cb[pos.min(cb.len())..].iter().position(|x| x == w) {
            Some(i) => pos += i + 1,
            None => { ok = false; break; }
        }
    }
    need(&mut probs, "shrinkwrap can", can, at_start(r, can) && ok,
        format!("MdmCanShrinkWrap with the tests the DLL names, in its order (first missing: `{}`)", last));
    shape_where(&mut probs, &inp["at"]["locs"], "shrinkwrap_locs", locs, "MscShrinkWrap");
    let pre = d.code(locs.saturating_sub(0x20), 0x20);
    let fl = d.code(locs, 16);
    let lea = |r: &str, v: i64| format!("lea {}, [ebp {}]", r, disp(v));
    need(&mut probs, "shrinkwrap_locs", locs, pre.last().map_or(false, |x| x.starts_with("call 0x")) && pre.iter().rev().take(3).any(|x| x == "mov ecx, esi") &&
        pre.contains(&lea("edx", save)) && pre.contains(&lea("eax", rest)) &&
        fl.len() >= 4 && fl[..4] == ["xor ecx, ecx", "xor edi, edi", "mov dword ptr [ebp - 0x30], ecx", "inc edi"] && wrap < locs && locs < wrap + 0x578,
        format!("the instruction after MscShrinkWrap's call of MscSWSaveRestoreLoc (FUNC in esi, the save lists at ebp{} and the restore lists at ebp{} passed to it; then the register loop `xor edi, edi; ...; inc edi`)",
            disp(save).replace(' ', ""), disp(rest).replace(' ', "")));
    let w = d.code(wrap, 0xc0);
    need(&mut probs, "shrinkwrap_locs", locs, w.contains(&format!("or dword ptr [ebx + 0x{:x}], eax", used)),
        format!("in a MscShrinkWrap that gathers the registers it places at TLS+0x{:x}", used));
    Ok(serde_json::json!(probs))
}
