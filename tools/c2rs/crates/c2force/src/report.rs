//! The flow and inline report lines of tools/c2force.py (report_flow, report_inline) from the log's lines as log.rs
//! reads them.
//!
//! IN = {"op": "flow", "dirs": [line], "flowdirs": [[n, text]], "flowev": [[n, what, site, text]],
//!       "frameev": [[n, kind, text]], "nbad": N}
//!    | {"op": "inline", "dirs": [line], "inlinedirs": [[n, text]], "inlineev": [[n, what, site, text]],
//!       "sites": [site], "calls": {func: [callee]}}
//! -> {"lines": [text], "counts": [[key, n]], "dead": [index into dirs]}

use indexmap::IndexMap;
use std::collections::BTreeMap;
use serde_json::{json, Value};

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn arr<'a>(v: &'a Value) -> &'a [Value] {
    v.as_array().map(|a| a.as_slice()).unwrap_or(&[])
}

struct Out {
    lines: Vec<String>,
    counts: IndexMap<&'static str, i64>,
    dead: Vec<usize>,
}

impl Out {
    fn put(&mut self, line: String, count: &'static str, dead: Option<usize>) {
        self.lines.push(line);
        *self.counts.entry(count).or_insert(0) += 1;
        self.dead.extend(dead);
    }
    fn json(self) -> Value {
        json!({"lines": self.lines, "counts": self.counts.into_iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(), "dead": self.dead})
    }
}

fn key(k: &str) -> &'static str {
    match k {
        "applied" => "applied",
        "same" => "same",
        _ => "refused",
    }
}

fn flow(inp: &Value) -> Value {
    let mut o = Out { lines: vec![], counts: IndexMap::new(), dead: vec![] };
    // num: DLL index -> text (a later echo of an index replaces the earlier), looked up by text in first-seen order
    let mut num: IndexMap<i64, &str> = IndexMap::new();
    for d in arr(&inp["flowdirs"]) {
        num.insert(d[0].as_i64().unwrap_or(-1), s(&d[1]));
    }
    let bad = inp["nbad"].as_i64().unwrap_or(0);
    for (k, line) in arr(&inp["dirs"]).iter().enumerate() {
        let f: Vec<&str> = s(line).split_whitespace().collect();
        if f.is_empty() || f[0] == "flowlog" {
            continue;
        }
        let w = |i: usize| f.get(i).copied().unwrap_or("");
        let head = format!("  {:<10} {:<14} {:<3}", f[0], w(2), w(3));
        let text = f.join(" ");
        let Some(n) = num.iter().find(|(_, t)| **t == text).map(|(q, _)| *q) else {
            o.put(format!("{} BAD directive (the DLL could not read it{})", head, if bad != 0 { format!(": {} bad line(s)", bad) } else { String::new() }), "bad", Some(k));
            continue;
        };
        if f[0] == "frame" {
            match arr(&inp["frameev"]).iter().filter(|e| e[0].as_i64() == Some(n)).last() {
                Some(e) => {
                    let kind = s(&e[1]);
                    o.put(format!("  {:<10} {:<14} {:<3} {:<8} ({})", "frame", "align", w(3), kind, s(&e[2])), key(kind), if kind != "applied" { Some(k) } else { None });
                }
                None => o.put(format!("  {:<10} {:<14} {:<3} not reached (c2 never laid out {}'s frame: no such function compiled)", "frame", "align", w(3), w(1)), "not reached", Some(k)),
            }
            continue;
        }
        let es: Vec<&Value> = arr(&inp["flowev"]).iter().filter(|e| e[0].as_i64() == Some(n)).collect();
        let ap: Vec<&&Value> = es.iter().filter(|e| e[1] == "applied").collect();
        let pair = |e: &Value| format!("{} {}", s(&e[2]), s(&e[3]));
        if !ap.is_empty() {
            o.put(format!("{} applied  {} site(s): {}", head, ap.len(), ap.iter().take(6).map(|e| pair(e)).collect::<Vec<_>>().join("; ")), "applied", None);
        } else if !es.is_empty() {
            o.put(format!("{} same     (the compiler's own choice: {})", head, es.iter().take(4).map(|e| pair(e)).collect::<Vec<_>>().join("; ")), "same", Some(k));
        } else {
            o.put(format!("{} not reached: no such site in {} (the sites c2 met: `--force flowlog:` or `--derive flow`)", head, w(1)), "not reached", Some(k));
        }
    }
    o.json()
}

fn inline(inp: &Value) -> Value {
    let mut o = Out { lines: vec![], counts: IndexMap::new(), dead: vec![] };
    let mut num: IndexMap<&str, i64> = IndexMap::new();
    for d in arr(&inp["inlinedirs"]) {
        num.entry(s(&d[1])).or_insert(d[0].as_i64().unwrap_or(-1));
    }
    for (k, line) in arr(&inp["dirs"]).iter().enumerate() {
        let f: Vec<&str> = s(line).split_whitespace().collect();
        if f.is_empty() || f[0] == "inlinelog" {
            continue;
        }
        let w = |i: usize| f.get(i).copied().unwrap_or("");
        let head = format!("  inline {:<36} {:<3}", w(2), w(3));
        let Some(&n) = num.get(f.join(" ").as_str()) else {
            o.put(head + " BAD directive (the DLL could not read it)", "bad", Some(k));
            continue;
        };
        let es: Vec<&Value> = arr(&inp["inlineev"]).iter().filter(|e| e[0].as_i64() == Some(n)).collect();
        let of_kind = |what: &str| es.iter().filter(|e| e[1] == what).copied().collect::<Vec<&Value>>();
        let (ap, rf) = (of_kind("applied"), of_kind("refused"));
        if !ap.is_empty() {
            o.put(format!("{} applied  {} site(s): {}", head, ap.len(), ap.iter().take(4).map(|e| format!("{} ({})", s(&e[2]), s(&e[3]))).collect::<Vec<_>>().join("; ")), "applied", None);
            for e in &es {
                if e[1] != "applied" {
                    o.lines.push(format!("      also {} at {}: {}", s(&e[1]), s(&e[2]), s(&e[3])));
                }
            }
        } else if !rf.is_empty() {
            o.put(format!("{} REFUSED  {}", head, rf.iter().take(3).map(|e| format!("{}: {}", s(&e[2]), s(&e[3]))).collect::<Vec<_>>().join("; ")), "refused", Some(k));
        } else if !es.is_empty() {
            o.put(format!("{} same     (the compiler's own choice: {})", head, es.iter().take(3).map(|e| format!("{}: {}", s(&e[2]), s(&e[3]))).collect::<Vec<_>>().join("; ")), "same", Some(k));
        } else {
            let callee = w(2).rsplit('/').next().unwrap_or("").split('#').next().unwrap_or("");
            let (func, ufunc, ucallee) = (w(1), format!("_{}", w(1)), format!("_{}", callee));
            let of: Vec<&str> = arr(&inp["sites"]).iter().filter(|x| s(&x["func"]) == func || s(&x["func"]) == ufunc)
                .filter(|x| s(&x["callee"]) == callee || s(&x["callee"]) == ucallee).map(|x| s(&x["path"])).collect();
            let why = if !of.is_empty() {
                format!("no site {} in {}; the sites of {}: {}", w(2), func, callee, of.iter().take(8).copied().collect::<Vec<_>>().join(", "))
            } else {
                format!("c2 never weighed a call to {} in {}: not an inline candidate (InlCallTupleIsCandidate: a callee with try / __try, varargs, __declspec(noinline), its address taken, self-recursive, returning a class with a destructor by value, unwind state into a caller without EH state; or an indirect / virtual call); `--force inlinelog:` lists the sites it weighs", callee, func)
            };
            let called = arr(&inp["calls"][func]).iter().any(|c| s(c) == callee || s(c) == ucallee);
            if w(3) == "yes" && called && of.is_empty() {
                o.put(head + " REFUSED  not a candidate: " + &why, "refused", Some(k));
            } else {
                o.put(head + " not reached: " + &why, "not reached", Some(k));
            }
        }
    }
    o.json()
}

fn py(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::String(t) => t.clone(),
        Value::Bool(b) => if *b { "True".into() } else { "False".into() },
        v => v.to_string(),
    }
}

fn int(v: &Value) -> i64 {
    v.as_i64().unwrap_or(0)
}

/// The rows of report_scratch, report_colours, report_pads, report_slots and report_orders (c2force.py): one per
/// directive, from its events. IN: dirs (the directives as Python holds them), echo [word | null] and evs [[event]]
/// per directive, fname, and per kind: slots: s0 ("x64" | "none" | "snap"); orders: picks [[func, region, [lex]]],
/// hold [bool]. -> [{"lines", "count", "dead", + orders: "bad" [[a, b]] | null, "got", "n", "why" [text]}]
fn rows(inp: &Value, op: &str) -> Value {
    let fname = s(&inp["fname"]);
    let mut out = vec![];
    for (k, d) in arr(&inp["dirs"]).iter().enumerate() {
        let es = arr(&inp["evs"][k]);
        let bad = matches!(s(&inp["echo"][k]), "unsupported" | "bad");
        let f = s(&d[0]);
        let row = |lines: Vec<String>, count: &str, dead: bool| json!({"lines": lines, "count": count, "dead": dead});
        let badrow = |head: &str| row(vec![format!("{} BAD directive (the DLL could not read it)", head)], "bad", true);
        out.push(match op {
            "scratch" => {
                let (t, r) = (s(&d[1]), s(&d[2]));
                let head = format!("  scratch {:<9} {:<9}", t, r);
                if bad {
                    badrow(&head)
                } else if let Some(e) = es.last() {
                    if e["what"] == "applied" {
                        let to = py(&e["to"]);
                        row(vec![format!("{} applied  pick #{} of t{} (cursor at {}, preference {}): {}{}", head, int(&e["nth"]), int(&e["tmp"]), py(&e["cur"]), py(&e["pref"]), to,
                            if super::flow_truthy(&e["keep"]) || !matches!(to.as_str(), "eax" | "ecx" | "edx") { "" } else { ", cursor after it" })], "applied", false)
                    } else {
                        let refused = e["what"] == "refused";
                        row(vec![format!("{} REFUSED  pick #{} of t{} (cursor at {}): {}", head, int(&e["nth"]), int(&e["tmp"]), py(&e["cur"]), py(&e["why"]))], if refused { "refused" } else { "applied" }, refused)
                    }
                } else {
                    let mut p = t.splitn(3, '#');
                    let (b, n) = (p.next().unwrap_or(""), p.next());
                    row(vec![format!("{} not reached: no RegAssign pick of {}{} in {} (not a scratch temp: a Color web, a temp renamed or folded away; `c2trace.py scratch` lists the picks)", head, b, n.map_or(String::new(), |n| format!(" #{}", n)), f)], "not reached", true)
                }
            }
            "colours" => {
                let (kind, rest) = (s(&d[1]), s(&d[2]));
                let head = format!("  {} {:<22}", kind, rest);
                if bad {
                    badrow(&head)
                } else if es.is_empty() && matches!(kind, "csplit" | "cjoin") {
                    row(vec![format!("{} not reached: colorElemental coloured no element named {} (a parameter, an element a parameter's home took, a name of no element, or no local frame elements)", head, rest.replace(' ', " / "))], "not reached", true)
                } else if let Some(e) = es.last() {
                    let (what, text) = (s(&e["what"]), s(&e["text"]));
                    let refused = what == "refused";
                    let mut lines = vec![format!("{} {}  {}{}", head, if refused { "REFUSED " } else { "applied " }, if what == "same" { "already: " } else { "" }, pystrip(text))];
                    static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
                    if refused && kind == "cjoin" && R.get_or_init(|| regex::Regex::new(r"\b(conflict|size)\b").unwrap()).is_match(text) {
                        let ab: Vec<&str> = rest.split_whitespace().collect();
                        lines.push(format!("      (colorElemental's own {} test: no colouring of our elements puts them together, so the original's liveness, scopes or sizes differ: a source question; `slotwant.py SRC --func {} --asm-vs ORIG --diag` gives the wants the original's offsets show (its frame; which elements share), then `--want` them (with:{},{} if the original really shares them at one offset; partly overlapping offsets mean a smaller element, not a share): the model's edits and the source levers)",
                            if text.contains("conflict") { "conflict" } else { "size" }, fname, ab.first().copied().unwrap_or(""), ab.get(1).copied().unwrap_or("")));
                    }
                    row(lines, if refused { "refused" } else { "applied" }, refused)
                } else {
                    row(vec![format!("{} not reached: the packer never ran for {} (no local frame elements, or not compiled)", head, f)], "not reached", true)
                }
            }
            "pads" => {
                let head = format!("  pad {:<6} {:<3}", py(&d[1]), int(&d[2]));
                let r = &d[3];
                if bad {
                    badrow(&head)
                } else if r[0].is_null() {
                    row(vec![format!("{} REFUSED  {}", head, py(&r[1]))], "refused", true)
                } else if let Some(e) = es.last() {
                    if e["what"] == "applied" {
                        row(vec![format!("{} TEST ONLY {}: {} (a hole: never an equivalent)", head, py(&r[1]), pystrip(s(&e["text"])))], "test-only pad", false)
                    } else {
                        row(vec![format!("{} REFUSED  {}: {}", head, py(&r[1]), pystrip(s(&e["text"])))], "refused", true)
                    }
                } else {
                    row(vec![format!("{} not reached: the packer never ran for {}", head, f)], "not reached", true)
                }
            }
            "slots" => {
                let head = format!("  slot {:<12} {:<6}", py(&d[1]), py(&d[2]));
                if bad {
                    badrow(&head)
                } else if let Some(e) = es.last() {
                    match s(&e["what"]) {
                        "applied" => row(vec![format!("{} applied  {} (elem {}, {} bytes): {} -> {}, in the slot at {} ({} bytes)", head, py(&e["name"]), int(&e["elem"]), int(&e["size"]), py(&e["off"]), py(&e["to"]), py(&e["slot"][0]), int(&e["slot"][1]))], "applied", false),
                        "same" => row(vec![format!("{} applied  {} (elem {}): already at {} (the packer's own choice)", head, py(&e["name"]), int(&e["elem"]), py(&e["off"]))], "applied", false),
                        what => {
                            let detail = if int(&e["elem"]) >= 0 {
                                let size = &e["size"];
                                format!(" (elem {}{}, kept at {}{})", int(&e["elem"]), if size.is_null() { String::new() } else { format!(", {} bytes", int(size)) }, py(&e["off"]),
                                    if e["want"].is_i64() && super::flow_truthy(size) { format!("; wanted {}..{}", int(&e["want"]), int(&e["want"]) + int(size) - 1) } else { String::new() })
                            } else { String::new() };
                            let refused = what == "refused";
                            row(vec![format!("{} REFUSED  {}{}: {}", head, py(&e["name"]), detail, py(&e["why"]))], if refused { "refused" } else { "applied" }, refused)
                        }
                    }
                } else {
                    let why = if f == fname && inp["s0"] == "x64" {
                        format!("the packer coloured nothing for {} (its only frame elements are parameters: StackPacking returns before ColorStackElements; or not compiled)", f)
                    } else if f == fname && inp["s0"] == "none" {
                        format!("the packer never ran for {} (no local frame elements: parameters only, or not compiled)", f)
                    } else if f != fname {
                        format!("{} was not compiled (or another name)", f)
                    } else {
                        "not seen (the function's packing ran without reaching ColorStackElements' exit)".to_string()
                    };
                    row(vec![format!("{} not reached: {}", head, why)], "not reached", true)
                }
            }
            _ => {
                // orders: d = [func, region, [lex]]
                let r = int(&d[1]);
                let ch: Vec<i64> = arr(&d[2]).iter().map(int).collect();
                let head = format!("  {} r{:<3} {:<22}", if inp["hold"][k].as_bool().unwrap_or(false) { "hold " } else { "order" }, r, ch.iter().map(|x| x.to_string()).collect::<Vec<_>>().join("<"));
                let uf = format!("_{}", f);
                let got = arr(&inp["picks"]).iter().find(|p| int(&p[1]) == r && (s(&p[0]) == f || s(&p[0]) == uf)).map(|p| arr(&p[2]).iter().map(int).collect::<Vec<i64>>());
                if bad {
                    badrow(&head)
                } else if let Some(got) = got {
                    let pos = |x: i64| got.iter().rposition(|&y| y == x);
                    let nf = es.iter().filter(|e| e["what"] == "applied").count();
                    let held: Vec<&Value> = es.iter().filter(|e| e["what"] == "held").collect();
                    let hn = if held.is_empty() { String::new() } else {
                        format!(", {} hold(s): {}", held.len(), held.iter().map(|e| format!("{} for {} (issued {})", int(&e["b"]), int(&e["a"]), int(&e["c"]))).collect::<Vec<_>>().join(" "))
                    };
                    let (mut badp, mut badt): (Vec<(i64, i64)>, Vec<String>) = (vec![], vec![]);
                    for w in ch.windows(2) {
                        let (a, b) = (w[0], w[1]);
                        match (pos(a), pos(b)) {
                            (Some(pa), Some(pb)) if pa > pb => {
                                let t = |v: &Value| super::flow_truthy(v);
                                let why = es.iter().find(|e| e["what"] == "refused" && int(&e["a"]) == a && int(&e["b"]) == b).map(|e| &e["why"]).filter(|v| t(v)).map(py)
                                    .or_else(|| es.iter().find(|e| e["what"] == "refused" && int(&e["a"]) == a).map(|e| &e["why"]).filter(|v| t(v)).map(py))
                                    .or_else(|| es.iter().find(|e| e["what"] == "hold" && int(&e["a"]) == a).map(|e| format!("not-ready (hold: {})", py(&e["why"]))))
                                    .unwrap_or_else(|| "another directive's pick or the chain's order in the DAG".to_string());
                                badp.push((a, b));
                                badt.push(format!("{}<{}: {}", a, b, why));
                            }
                            (Some(_), Some(_)) => {}
                            _ => {
                                badp.push((a, b));
                                badt.push(format!("{}<{}: missing (no node of that lex issued in the region)", a, b));
                            }
                        }
                    }
                    let issued = got.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" ");
                    if badt.is_empty() {
                        row(vec![format!("{} applied  ({}{}; issued {})", head, if nf > 0 { format!("{} pick(s) forced", nf) } else { "the scheduler's own order".to_string() }, hn, issued)], "applied", false)
                    } else {
                        let all = badt.len() == ch.len().saturating_sub(1);
                        let mut lines = vec![format!("{} {}  {} of {} pairs hold ({} pick(s) forced{}); issued {}", head, if all { "REFUSED" } else { "PARTLY " }, ch.len() - 1 - badt.len(), ch.len() - 1, nf, hn, issued)];
                        let why: Vec<String> = badt.iter().map(|x| format!("refused {}", x)).collect();
                        lines.extend(why.iter().map(|x| format!("      {}", x)));
                        json!({"lines": lines, "count": if all { "refused" } else { "partly" }, "dead": all, "bad": badp, "got": got, "n": nf + held.len(), "why": why,
                               "notready": badt.iter().any(|x| x.contains(": not-ready"))})
                    }
                } else {
                    row(vec![format!("{} not reached: no region {} was scheduled in {} (sched.md rule 1: /Od, SEH, EH under /EHa; or fewer regions)", head, r, f)], "not reached", true)
                }
            }
        });
    }
    json!(out)
}

/// master64 (c2force.py): a c2 or capstone register name -> its 64-bit GPR or xmm<n>.
fn master64(name: &str) -> Option<String> {
    if name.is_empty() || name == "-" {
        return None;
    }
    for (full, ws) in [("rax", "eax ax al ah"), ("rbx", "ebx bx bl bh"), ("rcx", "ecx cx cl ch"), ("rdx", "edx dx dl dh"),
                       ("rsi", "esi si sil"), ("rdi", "edi di dil"), ("rbp", "ebp bp bpl"), ("rsp", "esp sp spl")] {
        if name == full || ws.split(' ').any(|w| w == name) {
            return Some(full.to_string());
        }
    }
    static R: std::sync::OnceLock<(regex::Regex, regex::Regex)> = std::sync::OnceLock::new();
    let (gp, xmm) = R.get_or_init(|| (regex::Regex::new(r"^(r(?:[89]|1[0-5]))[dwb]?$").unwrap(), regex::Regex::new(r"^[fdi]?[xy]mm(\d+)[lsh]?$").unwrap()));
    if let Some(m) = gp.captures(name) {
        return Some(m[1].to_string());
    }
    xmm.captures(name).map(|m| format!("xmm{}", &m[1]))
}

/// The `reg` rows of the x64 report (c2force.py main64): IN dirs [[func, var, reg]], echo / evs per directive, fname,
/// rec0 / rec1: the NColor record of the unforced / forced compile ({cands: [{name, regions: [{reg, first, last}],
/// final}], given}) | null. -> [{"lines", "count", "dead"}]
fn regs64(inp: &Value) -> Value {
    let fname = s(&inp["fname"]);
    let (rec0, rec1) = (&inp["rec0"], &inp["rec1"]);
    let mut out = vec![];
    for (k, d) in arr(&inp["dirs"]).iter().enumerate() {
        let (f, v, r) = (s(&d[0]), s(&d[1]), s(&d[2]));
        let es = arr(&inp["evs"][k]);
        let head = format!("  reg {:<12} {:<6}", v, r);
        if matches!(s(&inp["echo"][k]), "unsupported" | "bad") {
            out.push(json!({"lines": [head + " BAD directive (the DLL could not read it)"], "count": "bad", "dead": true}));
            continue;
        }
        if es.is_empty() {
            let why = if f != fname || rec0.is_null() {
                "the function was not register-allocated (not compiled, inlined away, or another name)".to_string()
            } else {
                let mut p = v.splitn(2, '#');
                let (base, nth) = (p.next().unwrap_or(""), p.next().unwrap_or(""));
                static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
                let strip = R.get_or_init(|| regex::Regex::new(r"\$\d+$").unwrap());
                let cs: Vec<&Value> = arr(&rec0["cands"]).iter().filter(|c| s(&c["name"]) == base || (!base.contains('$') && strip.replace(s(&c["name"]), "") == base)).collect();
                let n: usize = cs.iter().map(|c| arr(&c["regions"]).len()).sum();
                if cs.is_empty() {
                    format!("no NColor candidate named {} (candidates: {})", base, arr(&rec0["cands"]).iter().take(30).map(|c| s(&c["name"])).collect::<Vec<_>>().join(" "))
                } else if !nth.is_empty() && nth.parse::<usize>().map_or(false, |x| x > n) {
                    format!("{} has {} region(s), not {}", base, n, nth)
                } else {
                    "not seen in the forced compile (an earlier forced choice changed the regions?)".to_string()
                }
            };
            out.push(json!({"lines": [format!("{} not reached: {}", head, why)], "count": "not reached", "dead": true}));
            continue;
        }
        let mut lines = vec![];
        for e in es {
            let (var, nth, first, last, had, want) = (s(&e["var"]), int(&e["nth"]), int(&e["first"]), int(&e["last"]), py(&e["had"]), py(&e["want"]));
            let wm = master64(&want);
            if matches!(s(&e["what"]), "applied" | "same") {
                let c = arr(&rec1["cands"]).iter().filter(|c| s(&c["name"]) == var).last();
                let fin: Vec<&str> = c.map(|c| arr(&c["final"]).iter().map(s).filter(|x| *x != "-").collect()).unwrap_or_default();
                let undone = if !fin.is_empty() && !fin.iter().any(|x| master64(x) == wm) {
                    format!("; UNDONE later: final {}{}", fin.join(","), if arr(&rec1["given"]).iter().any(|g| master64(s(g)) == wm) { " (given back by NColPostspill)" } else { "" })
                } else { String::new() };
                if e["what"] == "applied" {
                    let why = s(&e["why"]);
                    let part = if why.starts_with("partial (") { format!("; a partial cover, as NColBestCoverage takes one ({})", &why["partial (".len()..why.len().saturating_sub(1).max("partial (".len())]) } else { String::new() };
                    lines.push(format!("{} applied  {} region #{} {:x}..{:x}: {} -> {}{}{}", head, var, nth, first, last, had, want, part, undone));
                } else {
                    lines.push(format!("{} applied  {} region #{} {:x}..{:x}: already {} (the compiler's own choice){}", head, var, nth, first, last, had, undone));
                }
            } else {
                let mut why = match s(&e["why"]) { "" => "?".to_string(), w => w.to_string() };
                if why.starts_with("interferes") {
                    let hold = if rec1.is_null() { String::new() } else {
                        let cands = arr(&rec1["cands"]);
                        let me = cands.iter().position(|c| s(&c["name"]) == var).unwrap_or(cands.len());
                        let hit = cands[..me].iter().find_map(|c| arr(&c["regions"]).iter().find(|r| master64(s(&r["reg"])) == wm && int(&r["first"]) <= last && first <= int(&r["last"])).map(|r| (c, r)));
                        let w = wm.clone().unwrap_or_else(|| "None".to_string());
                        match hit {
                            Some((c, r)) => format!("{} holds {} over {:x}..{:x}", s(&c["name"]), s(&r["reg"]), int(&r["first"]), int(&r["last"])),
                            None if matches!(w.as_str(), "rax" | "rcx" | "rdx" | "r8" | "r9" | "r10" | "r11" | "xmm0" | "xmm1" | "xmm2" | "xmm3" | "xmm4" | "xmm5") =>
                                format!("no candidate holds it: a call's clobber, an argument / return register or a fixed operand in {:x}..{:x}", first, last),
                            None => format!("no candidate holds it: a fixed use of {} in {:x}..{:x}", w, first, last),
                        }
                    };
                    why = format!("interferes: {}", hold);
                }
                lines.push(format!("{} REFUSED  {} region #{} {:x}..{:x}: kept {}; {}; useable {}", head, var, nth, first, last, had, why, arr(&e["avail"]).iter().map(s).collect::<Vec<_>>().join(",")));
            }
        }
        let refused = es.iter().all(|e| e["what"] == "refused");
        out.push(json!({"lines": lines, "count": if refused { "refused" } else { "applied" }, "dead": refused}));
    }
    json!(out)
}

/// str.strip() for the ASCII whitespace the DLL writes.
fn pystrip(t: &str) -> &str {
    t.trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c))
}

pub fn answer(inp: &Value) -> Result<Value, String> {
    match s(&inp["op"]) {
        op @ ("scratch" | "colours" | "pads" | "slots" | "orders") => return Ok(rows(inp, op)),
        "regs64" => return Ok(regs64(inp)),
        "derive64" => return Ok(derive64(inp)),
        "holder64" => return Ok(json!(holder64(&inp["rec"], &inp["e"]))),
        "frame_desc64" => return frame_desc64(&inp["frags"]),
        "frame_cmp64" => return frame_cmp64(inp),
        _ => {}
    }
    match s(&inp["op"]) {
        "flow" => Ok(flow(inp)),
        "inline" => Ok(inline(inp)),
        op => Err(format!("report: unknown op {}", op)),
    }
}

const GPR64: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];

/// derive64 (c2force.py): IN {rec, pairs: {our register: the original's}} -> [[name, k, register]] in order.
fn derive64(inp: &Value) -> Value {
    let mut out: Vec<Value> = vec![];
    for c in arr(&inp["rec"]["cands"]) {
        let regs: Vec<&str> = arr(&c["regions"]).iter().map(|r| s(&r["reg"])).collect();
        for (k, r) in regs.iter().enumerate() {
            let Some(m) = master64(r) else { continue };
            let Some(w) = inp["pairs"][&m].as_str() else { continue };
            if w.is_empty() || w == m || w.starts_with("xmm") != m.starts_with("xmm") {
                continue;
            }
            out.push(json!([c["name"], if regs.len() > 1 { k + 1 } else { 0 }, w]));
        }
    }
    json!(out)
}

/// holder64 (c2force.py): for an `interferes` refusal, the earlier candidate whose region holds the register.
fn holder64(rec: &Value, e: &Value) -> String {
    let want = master64(s(&e["want"]));
    let cands = arr(&rec["cands"]);
    let me = cands.iter().position(|c| c["name"] == e["var"]).unwrap_or(cands.len());
    let (first, last) = (int(&e["first"]), int(&e["last"]));
    for c in &cands[..me] {
        for r in arr(&c["regions"]) {
            if master64(s(&r["reg"])) == want && int(&r["first"]) <= last && first <= int(&r["last"]) {
                return format!("{} holds {} over {:x}..{:x}", s(&c["name"]), s(&r["reg"]), int(&r["first"]), int(&r["last"]));
            }
        }
    }
    let w = want.clone().unwrap_or_default();
    let xmm_lo = w.strip_prefix("xmm").and_then(|n| n.parse::<u32>().ok()).map_or(false, |n| n < 6);
    if ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"].contains(&w.as_str()) || xmm_lo {
        return format!("no candidate holds it: a call's clobber, an argument / return register or a fixed operand in {:x}..{:x}", first, last);
    }
    format!("no candidate holds it: a fixed use of {} in {:x}..{:x}", want.map_or("None".to_string(), |x| x), first, last)
}

type Desc = (Vec<(i64, Vec<String>, Option<String>, Vec<String>)>, Vec<BTreeMap<String, i64>>);

fn desc64(frags: &Value) -> Result<Desc, String> {
    let (mut size, mut saves) = (vec![], vec![]);
    for f in arr(frags) {
        let x: Vec<i64> = arr(&f[2]).iter().map(int).collect();
        let at = |i: usize| x.get(i).cloned().ok_or("short unwind info".to_string());
        let n = at(2)? as usize;
        let (mut alloc, mut push, mut sv, mut k): (i64, Vec<String>, BTreeMap<String, i64>, usize) = (0, vec![], BTreeMap::new(), 0);
        let fp = if at(3)? & 15 != 0 { Some(GPR64[(at(3)? & 15) as usize].to_string()) } else { None };
        while k < n {
            let b = at(4 + 2 * k + 1)?;
            let (op, info) = (b & 15, b >> 4);
            let nxt = |j: usize| -> Result<i64, String> { if k + j < n { Ok(at(4 + 2 * (k + j))? | at(4 + 2 * (k + j) + 1)? << 8) } else { Ok(0) } };
            let gp = || GPR64.get(info as usize).map(|x| x.to_string()).ok_or("bad register".to_string());
            match op {
                0 => push.push(gp()?),
                1 => alloc += if info == 0 { nxt(1)? * 8 } else { nxt(1)? | nxt(2)? << 16 },
                2 => alloc += info * 8 + 8,
                4 => { sv.insert(gp()?, nxt(1)? * 8); }
                5 => { sv.insert(gp()?, nxt(1)? | nxt(2)? << 16); }
                8 => { sv.insert(format!("xmm{}", info), nxt(1)? * 16); }
                9 => { sv.insert(format!("xmm{}", info), nxt(1)? | nxt(2)? << 16); }
                _ => {}
            }
            k += 1 + match op { 1 => if info == 0 { 1 } else { 2 }, 4 | 8 => 1, 5 | 9 => 2, _ => 0 };
        }
        size.push((alloc, push, fp, sv.keys().cloned().collect()));
        saves.push(sv);
    }
    Ok((size, saves))
}

/// frame_desc64 (c2force.py): IN frags [[begin, end, [unwind bytes]]] -> [size rows, saves]
fn frame_desc64(frags: &Value) -> Result<Value, String> {
    let (size, saves) = desc64(frags)?;
    Ok(json!([size, saves]))
}

/// frame_cmp64 (c2force.py) for two different frames: IN {want: frags, got: frags, subs_differ} -> [kind, text]
fn frame_cmp64(inp: &Value) -> Result<Value, String> {
    let ((ws, wv), (gs, gv)) = (desc64(&inp["want"])?, desc64(&inp["got"])?);
    let show = |d: &Vec<(i64, Vec<String>, Option<String>, Vec<String>)>| d.iter().map(|(a, p, f, r)| format!("alloc {} push {}{} saves {}", a,
        if p.is_empty() { "-".to_string() } else { p.join(",") }, f.as_ref().map_or(String::new(), |f| format!(" fp {}", f)),
        if r.is_empty() { "-".to_string() } else { r.join(",") })).collect::<Vec<_>>().join("; ");
    if ws != gs || inp["subs_differ"].as_bool().unwrap_or(false) {
        return Ok(json!(["size", format!("{} -> {}", show(&ws), show(&gs))]));
    }
    let mut moved = vec![];
    for (a, b) in wv.iter().zip(gv.iter()) {
        for (r, va) in a {
            match b.get(r) {
                Some(vb) if vb == va => {}
                Some(vb) => moved.push(format!("{} +{:#x} -> +{:#x}", r, va, vb)),
                None => moved.push(format!("{} saved on one side only", r)),
            }
        }
    }
    Ok(json!(["rehomed", if moved.is_empty() { "unwind bytes differ".to_string() } else { moved.join(", ") }]))
}
