//! The listing commands of tools/symkeys.py: sites (print_sites, print_orders), events (print_events), tmps
//! (print_tmps) and keys --imm (print_imms). Same text as the Python code (tests/symkeys_rs_diff.py).

use crate::cmd::Args;
use crate::engine::{h16, shash, Model};
use crate::model::{short, Cls, Func};
use crate::text::{lookup, CREATOR_HINT, LEAFKIND};
use indexmap::IndexMap;
use regex::Regex;
use serde_json::Value;

fn gi(v: &Value, k: &str) -> Option<i64> {
    v.get(k).and_then(|x| x.as_i64())
}

/// Python's str() of a JSON value.
fn pystr(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(b) => if *b { "True".into() } else { "False".into() },
        Value::String(s) => s.clone(),
        x => x.to_string(),
    }
}

fn leafkind(k: Option<i64>) -> String {
    k.and_then(|k| LEAFKIND.iter().find(|(a, _)| *a == k).map(|(_, v)| v.to_string()))
        .unwrap_or_else(|| format!("kind{}", k.map_or("None".into(), |k| k.to_string())))
}

fn is_sort(e: &Value) -> bool {
    e[0] == "sort" && !e[2].as_str().unwrap_or("").ends_with("/eval")
}

/// sort_ordinals: K per event index.
fn ordk(f: &Func) -> Vec<Option<usize>> {
    let mut k = 0;
    f.raw.iter().map(|e| if is_sort(e) { k += 1; Some(k - 1) } else { None }).collect()
}

fn kstr(k: Option<usize>) -> String {
    k.map_or("-".into(), |k| k.to_string())
}

/// event_text: one event as `events` names it.
fn event_text(f: &Func, i: usize) -> String {
    let e = &f.raw[i];
    let tag = e[0].as_str().unwrap_or("");
    match tag {
        "alloc" => {
            let s = &f.syms[e[1].as_u64().unwrap_or(0) as usize];
            format!("alloc {} key {} {} line {}", s.cls.name(), s.key, s.label, s.line)
        }
        "inl+" | "spl+" => format!("{} {} (call line {})", if tag == "inl+" { "read inlinee" } else { "splice" },
                                   short(&format!("{}#{}", pystr(&e[1]), pystr(&e[2]))), pystr(&e[3])),
        "inl-" | "spl-" => format!("{} end", if tag == "inl-" { "read inlinee" } else { "splice" }),
        _ => e.as_array().map(|a| a.iter().take(3).map(pystr).collect::<Vec<_>>().join(" ")).unwrap_or_default(),
    }
}

fn evnum(t: &Option<String>) -> Option<usize> {
    t.as_ref().map(|t| t.trim_start_matches('#').trim().parse().unwrap_or_else(|_| {
        eprintln!("invalid literal for int() with base 10: {}", crate::engine::py_repr(t.trim_start_matches('#')));
        std::process::exit(1)
    }))
}

pub fn print_tmps(m: &Model, a: &Args) {
    let f = m.f;
    let lo = evnum(&a.after).unwrap_or(0);
    let hi = evnum(&a.before).unwrap_or(f.raw.len());
    println!("#### {}: tmp allocations in events [{}, {})", f.name.as_deref().unwrap_or("None"), lo, hi);
    if hi < f.raw.len() {
        println!("# event #{} = {}", hi, event_text(f, hi));
    }
    let mut groups: IndexMap<(String, i64), Vec<usize>> = IndexMap::new();
    for i in lo..hi.min(f.raw.len()) {
        let e = &f.raw[i];
        if e[0] != "alloc" {
            continue;
        }
        let s = &f.syms[e[1].as_u64().unwrap_or(0) as usize];
        if s.cls != Cls::Tmp {
            continue;
        }
        let con = s.inl.as_deref().map(short).unwrap_or_else(|| "(the function's own code)".into());
        groups.entry((con, s.line)).or_default().push(i);
    }
    let total: usize = groups.values().map(|v| v.len()).sum();
    println!("# {} tmp allocations; by construct and line (line = offset from the function's first line):", total);
    let mut rows: Vec<(&(String, i64), &Vec<usize>)> = groups.iter().collect();
    rows.sort_by_key(|(_, v)| std::cmp::Reverse(v.len()));
    for ((con, line), v) in rows {
        let c40: String = con.chars().take(40).collect();
        println!("  {:>4}  {:<40} line {:>4}   events {}{}", v.len(), c40, line,
                 v.iter().take(6).map(|i| format!("#{}", i)).collect::<Vec<_>>().join(", "), if v.len() > 6 { " ..." } else { "" });
    }
}

/// orddesc: an operand of an evaluation-order row (role "order", 13.00.9044).
fn orddesc(f: &Func, o: &Value) -> String {
    let w = gi(o, "w").unwrap_or(0);
    let sym = o.get("sym").and_then(|x| x.as_u64()).map(|i| &f.syms[i as usize]);
    let key = gi(o, "key");
    let mut what = match sym {
        Some(s) if s.cls != Cls::Tmp => format!("{} (key {})", s.label, s.key),
        _ => match key {
            Some(k) => format!("t{}", k),
            None => leafkind(gi(o, "kind")),
        },
    };
    let dop = o.get("dop").and_then(|x| x.as_str()).unwrap_or("");
    if !dop.is_empty() {
        let mut args = vec![];
        let empty = vec![];
        for s in o.get("srcs").and_then(|x| x.as_array()).unwrap_or(&empty) {
            let (sk, key) = (s[0].as_i64(), s[1].as_i64());
            let sy = s[2].as_u64().map(|i| &f.syms[i as usize]);
            let Some(key) = key else {
                args.push(if sk.is_some() { leafkind(sk) } else { "?".into() });
                continue;
            };
            let t = match sy {
                Some(y) if y.cls != Cls::Tmp => format!("{}(key {})", y.label, key),
                _ => format!("t{}", key),
            };
            let hh = if sk == Some(3) { (key & 0xffff) ^ (key >> 16) } else { sy.map_or_else(|| h16(key), |y| shash(y, key)) };
            args.push(format!("{}{} h{:04x}", if sk == Some(3) { "&" } else { "" }, t, hh));
        }
        what += &if args.is_empty() { format!(" = {}(..)", dop) } else { format!(" = {}({})", dop, args.join(", ")) };
    }
    format!("{:<40} SU{} n{} h{:04x}", what, w >> 24, (w >> 16) & 0xff, w & 0xffff)
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map_or(false, |x| x != 0.0),
        _ => false,
    }
}

fn print_orders(f: &Func, a: &Args, lo: i64, hi: i64) {
    let rows: Vec<&Value> = f.orders.iter().filter(|e| {
        let ln = gi(e, "line").unwrap_or(0);
        lo <= ln && ln <= hi && a.pass.map_or(true, |p| p == 0 || gi(e, "npass") == Some(p))
            && e["ops"].as_array().map_or(true, |ops| ops.iter().all(|o| (gi(o, "w").unwrap_or(0) >> 16) & 0xff >= 2))
    }).collect();
    if rows.is_empty() {
        return;
    }
    println!("#### {}: evaluation order of binary nodes (OptRebuildTuples: the 2nd operand's subtree first when its weight is larger)",
             f.name.as_deref().unwrap_or("None"));
    for e in rows {
        let (o0, o1) = (&e["ops"][0], &e["ops"][1]);
        let swap = truthy(e.get("swap"));
        let (first, second) = if swap { (o1, o0) } else { (o0, o1) };
        println!("pass {} line {:>4} {:<10} first  {}{}", pystr(&e["npass"]), pystr(&e["line"]), pystr(&e["op"]), orddesc(f, first),
                 if swap { "   (2nd operand, heavier)".to_string() } else { format!("   (1st operand{})", if o0["w"] == o1["w"] { ", tie" } else { "" }) });
        println!("{:>31} then   {}", "", orddesc(f, second));
    }
}

pub fn print_events(m: &Model) {
    let f = m.f;
    println!("#### {}", f.name.as_deref().unwrap_or("None"));
    println!("# the first column is the event index (add:CLASS@#E); a sort's `K` is its ordinal as `swap FUNC K` takes it");
    let ok = ordk(f);
    let mut si = 0;
    for (i, e) in f.raw.iter().enumerate() {
        let tag = e[0].as_str().unwrap_or("");
        match tag {
            "alloc" => {
                let s = &f.syms[e[1].as_u64().unwrap_or(0) as usize];
                println!("{:>6} alloc {:<5} key {:>5}  {:<26} {} line {}", i, s.cls.name(), s.key, s.label, s.creator, s.line);
            }
            "free" => println!("{:>6} free  {:<5} key {:>5}", i, e[2].as_str().filter(|s| !s.is_empty()).unwrap_or("-"), pystr(&e[1])),
            "sort" => {
                let s = &f.sorts[si];
                si += 1;
                println!("{:>6} sort  K {} pass {} line {} {}: {}", i, kstr(ok[i]), s.pass, s.line, s.opn,
                         s.ops.iter().map(|o| m.opdesc(o)).collect::<Vec<_>>().join(" | "));
            }
            "pool" => {
                let k = e[1].as_i64().unwrap_or(0);
                println!("{:>6} block {}..{}", i, k, k + 31);
            }
            "inl+" | "spl+" => println!("{:>6} {} {} (call line {})", i, if tag == "inl+" { "read inlinee" } else { "splice" },
                                        short(&format!("{}#{}", pystr(&e[1]), pystr(&e[2]))), pystr(&e[3])),
            "inl-" | "spl-" => println!("{:>6} {} end", i, if tag == "inl-" { "read inlinee" } else { "splice" }),
            _ => println!("{:>6} -- {}", i, pystr(&e[1])),
        }
    }
    for e in &f.orders {
        let (o0, o1) = (&e["ops"][0], &e["ops"][1]);
        let swap = truthy(e.get("swap"));
        println!("order pass {} line {} {}: first {} | then {}", pystr(&e["npass"]), pystr(&e["line"]), pystr(&e["op"]),
                 orddesc(f, if swap { o1 } else { o0 }).trim(), orddesc(f, if swap { o0 } else { o1 }).trim());
    }
}

/// line_note
fn line_note(f: &Func) -> String {
    if f.line0 != 0 {
        format!("# line = offset from the function's first line (source line {}): absolute = {} + line", f.line0, f.line0)
    } else {
        "# line = offset from the function's first line (that line was not traced)".into()
    }
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// first_line: the traced first line, else the first source line that declares the undecorated name.
fn first_line(f: &Func, src: Option<&Vec<String>>) -> i64 {
    if f.line0 != 0 {
        return f.line0;
    }
    let rx = Regex::new(r"^\??(?:\?\?\w)?([^@?]+)@").unwrap();
    let (Some(m), Some(src)) = (rx.captures(f.name.as_deref().unwrap_or("")), src) else { return 0 };
    // (?<![\w:])(?:\w+::)?NAME\s*\(
    let at = Regex::new(&format!(r"^(?:\w+::)?{}\s*\(", regex::escape(&m[1]))).unwrap();
    for (i, ln) in src.iter().enumerate() {
        let mut prev: Option<char> = None;
        for (p, c) in ln.char_indices() {
            if !prev.map_or(false, |q| is_word(q) || q == ':') && at.is_match(&ln[p..]) {
                return i as i64 + 1;
            }
            prev = Some(c);
        }
    }
    0
}

/// prov: where the optimiser temporaries of an operand come from.
fn prov(m: &Model, o: &crate::model::Op, src: Option<&Vec<String>>) -> Vec<String> {
    let f = m.f;
    let mut seen: Vec<usize> = vec![];
    for x in o.syms() {
        if f.syms[x].phase == "opt" && !seen.contains(&x) {
            seen.push(x);
        }
    }
    let r1 = Regex::new(r"/\w+$").unwrap();
    let r2 = Regex::new(r"^@|@\d+$").unwrap();
    let mut out = vec![];
    for x in seen {
        let s = &f.syms[x];
        let c = r1.replace(&s.creator, "").into_owned();
        let mk = r2.replace_all(&c, "").into_owned();
        let mut t = format!("{}: made by {} at line {}", s.label, mk, s.line);
        let l0 = first_line(f, src);
        if let Some(src) = src {
            if l0 != 0 && 0 < l0 + s.line && l0 + s.line <= src.len() as i64 {
                let ln: String = src[(l0 + s.line - 1) as usize].trim().chars().take(90).collect();
                t += &format!(" (source {}: {})", l0 + s.line, ln);
            }
        }
        if let Some(h) = lookup(CREATOR_HINT, &mk) {
            t += &format!(", {}", h);
        }
        out.push(t);
    }
    out
}

pub fn print_sites(m: &Model, a: &Args) {
    let f = m.f;
    let (mut lo, mut hi) = (0i64, 1i64 << 30);
    if let Some(l) = a.line.as_deref().filter(|l| !l.is_empty()) {
        let p: Vec<&str> = l.split('-').collect();
        let pi = |x: &str| x.trim().parse::<i64>().unwrap_or_else(|_| {
            eprintln!("invalid literal for int() with base 10: {}", crate::engine::py_repr(x));
            std::process::exit(1)
        });
        lo = pi(p[0]);
        hi = pi(p[p.len() - 1]);
    }
    let src: Option<Vec<String>> = a.source.as_deref().filter(|s| !s.is_empty()).and_then(|p| std::fs::read(p).ok()).map(|b| {
        String::from_utf8_lossy(&b).replace("\r\n", "\n").replace('\r', "\n").split('\n').map(|s| s.to_string()).collect()
    });
    println!("#### {}: commutative operand sorts (OptLeftWeightTree), first operand = evaluated first / loaded", f.name.as_deref().unwrap_or("None"));
    println!("{}", line_note(f));
    println!("# K = the sort's ordinal as `swap FUNC K` takes it (c2force; every pass counted, 0-based)");
    if f.sorts.iter().any(|s| s.opn.ends_with("/eval")) {
        println!("# OP/eval (no K) = a non-commutative node: 1st is the operand whose code is emitted first (symkeys.md 14.6)");
    }
    let ok = ordk(f);
    for (si, e) in f.sorts.iter().enumerate() {
        if !(lo <= e.line && e.line <= hi) || a.pass.map_or(false, |p| p != 0 && e.pass != p) {
            continue;
        }
        if a.leaves && !e.ops.iter().all(|o| matches!(o.kind, 1 | 2 | 6)) {
            continue;
        }
        let tie = e.ops.len() > 1 && e.ops[0].w == e.ops[1].w;
        println!("K {:>4} pass {} line {:>4} {:<10} 1st {}", kstr(ok[f.sort_ev[si]]), e.pass, e.line, e.opn,
                 e.ops.first().map_or("-".into(), |o| m.opdesc(o)));
        for (k, o) in e.ops.iter().skip(1).enumerate() {
            println!("{:>38} {} {}{}", "", ["2nd", "3rd", "4th", "5th"][k.min(3)],
                     if o.w.is_some() { m.opdesc(o) } else { format!("{} (5th or later: not logged)", leafkind(Some(o.kind))) },
                     if tie && k == 0 { "   (tie: source order)" } else { "" });
        }
        let mut shown: Vec<String> = vec![];
        for o in &e.ops {
            for t in prov(m, o, src.as_ref()) {
                if !shown.contains(&t) {
                    println!("{:>38} ^ {}", "", t);
                    shown.push(t);
                }
            }
        }
    }
    print_orders(f, a, lo, hi);
}

/// print_imms: keys --imm (13.00.9044, 13.00.9466): the immediate table of Globregs.
pub fn print_imms(f: &Func) {
    if f.imms.is_empty() {
        println!("# immediates: none traced (pass --imm; 13.00.9044 and 13.00.9466 only)");
        return;
    }
    let ev = |x: &Value| x["ev"].as_str().unwrap_or("").to_string();
    let mut seen: IndexMap<(Option<i64>, String), Vec<&Value>> = IndexMap::new();
    for x in &f.imms {
        if ev(x) == "imm" {
            seen.entry((gi(x, "kind"), pystr(&x["what"]))).or_default().push(x);
        }
    }
    println!("# immediates in first-reference order (GrgRewriteImmedAsReg; integer constants and addresses held in registers \
              are getmem'd SYMs of kind 0xd: no key): c1 number, bucket, references, web number");
    println!("{:<28} {:>6} {:>6} {:>5} {:>6} {}", "immediate", "c1#", "bucket", "refs", "web", "fate");
    let walk: Vec<&Value> = f.imms.iter().filter(|x| matches!(ev(x).as_str(), "walk" | "free")).collect();
    let mut fate: IndexMap<Option<i64>, String> = IndexMap::new();
    let mut last: Option<&Value> = None;
    for x in &walk {
        if ev(x) == "walk" {
            last = Some(x);
        } else if let Some(l) = last {
            fate.insert(gi(x, "gr"), format!("freed (refs {})", pystr(&l["refs"])));
        }
    }
    let order: Vec<String> = walk.iter().filter(|x| ev(x) == "free").map(|x| pystr(&x["gr"])).collect();
    for v in seen.values() {
        let x = v[0];
        let gr = gi(x, "gr");
        println!("{:<28} {:>6} {:>6} {:>5} {:>6} {}", pystr(&x["what"]), gi(x, "fe").map_or(String::new(), |v| v.to_string()),
                 gi(x, "bucket").map_or("?".into(), |v| v.to_string()), v.len(), gr.map_or("-".into(), |g| g.to_string()),
                 fate.get(&gr).cloned().unwrap_or_else(|| if gr.is_some() { "kept".into() } else { "not enregistered".into() }));
    }
    if !order.is_empty() {
        println!("# freed in bucket order (webs): {}; the free list hands them out last-freed first: {}", order.join(" "),
                 order.iter().rev().cloned().collect::<Vec<_>>().join(" "));
    }
    let later: Vec<&Value> = f.imms.iter().filter(|x| ev(x) == "gr").collect();
    if !later.is_empty() {
        println!("# webs numbered after the walk (variables' webs, Color's split pieces): number (reused = a freed one)");
        for x in later {
            let k = gi(x, "kind").unwrap_or(0) & 0xff;
            let what = if k == 0xd {
                match gi(x, "val") {
                    Some(v) if gi(x, "ikind").unwrap_or(0) & 0xff == 7 => format!("piece of {}", if v >= 1 << 31 { v - (1 << 32) } else { v }),
                    _ => "piece of an address immediate".into(),
                }
            } else {
                match x["name"].as_str().filter(|s| !s.is_empty()) {
                    Some(n) => n.to_string(),
                    None if k == 3 => "a temporary's web".into(),
                    None => format!("sym {} (kind {})", pystr(&x["sym"]), k),
                }
            };
            println!("   {:<34} web {:>4}{}", what, pystr(&x["gr"]), if truthy(x.get("reused")) { "  (reused)" } else { "" });
        }
    }
}
