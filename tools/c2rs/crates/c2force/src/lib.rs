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
