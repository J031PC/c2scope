//! The order derive's chain arithmetic (tools/c2force.py "Schedule"): which nodes of a region's wanted order make
//! the `order` chain, what a chain waits on in our DAG, the order closed over those predecessors, the `hold` lines
//! worth a trial. A DAG comes as its predecessor map {lex: [predecessor lex]} (c2force.py dag_preds, each list in
//! the Python set's own order: dag_close breaks ties by it).
//!
//! IN = {"op": ..}:
//!   chain_of {want, lexo} -> [lex]                      chain_runs {ch, bad: [[a, b]]} -> [[lex]]
//!   chain_waits {ch, pred} -> [[lex, [lex]]]            dag_close {want, pred} -> [lex]
//!   dag_after {pred, x} -> [lex] (sorted)
//!   derive_orders {fname, regions: [[region, lexo, want | null, how, pred | null]]}
//!       -> [[fname, region, chain, how, [closed chain, waits] | null]]
//!   hold_pairs {chains: [[func, region, chain, is a hold]], refused: [[chain index, [[a, b, [waits on]]]]],
//!               dags: [[region, pred | null]]} -> [[func, region, [a, b]]]

use indexmap::IndexMap;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

type Pred = HashMap<i64, Vec<i64>>;

fn ints(v: &Value) -> Vec<i64> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_i64()).collect()).unwrap_or_default()
}

fn pred_of(v: &Value) -> Pred {
    v.as_object().map(|m| m.iter().filter_map(|(k, ps)| Some((k.parse().ok()?, ints(ps)))).collect()).unwrap_or_default()
}

pub fn chain_of(want: &[i64], lexo: &[i64]) -> Vec<i64> {
    let mut i = 0;
    while i < want.len() && i < lexo.len() && want[i] == lexo[i] {
        i += 1;
    }
    let mut j = 0;
    while j + i < want.len() && j + i < lexo.len() && want[want.len() - 1 - j] == lexo[lexo.len() - 1 - j] {
        j += 1;
    }
    let (a, b) = (i.saturating_sub(1), want.len() - j.saturating_sub(1));
    if a < b { want[a..b].to_vec() } else { vec![] }
}

pub fn chain_runs(ch: &[i64], bad: &HashSet<(i64, i64)>) -> Vec<Vec<i64>> {
    let mut runs = vec![];
    let Some(&first) = ch.first() else { return runs };
    let mut cur = vec![first];
    for w in ch.windows(2) {
        if bad.contains(&(w[0], w[1])) {
            runs.push(std::mem::replace(&mut cur, vec![w[1]]));
        } else {
            cur.push(w[1]);
        }
    }
    runs.push(cur);
    runs.into_iter().filter(|x| x.len() >= 2).collect()
}

pub fn chain_waits(ch: &[i64], pred: &Pred) -> Vec<(i64, Vec<i64>)> {
    let pos: HashMap<i64, usize> = ch.iter().enumerate().map(|(q, &x)| (x, q)).collect();
    let mut out = vec![];
    for (q, &x) in ch.iter().enumerate() {
        let mut seen = HashSet::new();
        let mut todo: Vec<i64> = pred.get(&x).cloned().unwrap_or_default();
        let mut late = vec![];
        while let Some(p) = todo.pop() {
            if !seen.insert(p) {
                continue;
            }
            if pos.get(&p).map_or(false, |&pp| pp > q) {
                late.push(p);
            }
            if let Some(ps) = pred.get(&p) {
                todo.extend(ps);
            }
        }
        if !late.is_empty() {
            late.sort_by_key(|y| pos[y]);
            out.push((x, late));
        }
    }
    out
}

pub fn dag_close(want: &[i64], pred: &Pred) -> Vec<i64> {
    let mut pos: HashMap<i64, usize> = HashMap::new();
    for (q, &x) in want.iter().enumerate() {
        pos.insert(x, q);
    }
    let mut out = vec![];
    let mut done = HashSet::new();
    fn put(x: i64, stack: &mut HashSet<i64>, done: &mut HashSet<i64>, out: &mut Vec<i64>, pred: &Pred, pos: &HashMap<i64, usize>) {
        if done.contains(&x) || stack.contains(&x) {
            return;
        }
        stack.insert(x);
        let mut ps: Vec<i64> = pred.get(&x).cloned().unwrap_or_default();
        ps.sort_by_key(|y| pos.get(y).copied().unwrap_or(1 << 30));
        for p in ps {
            put(p, stack, done, out, pred, pos);
        }
        stack.remove(&x);
        done.insert(x);
        out.push(x);
    }
    for &x in want {
        put(x, &mut HashSet::new(), &mut done, &mut out, pred, &pos);
    }
    out
}

pub fn dag_after(pred: &Pred, x: i64) -> HashSet<i64> {
    let mut succ: HashMap<i64, Vec<i64>> = HashMap::new();
    for (&b, ps) in pred {
        for &a in ps {
            succ.entry(a).or_default().push(b);
        }
    }
    let mut seen = HashSet::new();
    let mut todo = vec![x];
    while let Some(t) = todo.pop() {
        for &y in succ.get(&t).map(|v| v.as_slice()).unwrap_or(&[]) {
            if seen.insert(y) {
                todo.push(y);
            }
        }
    }
    seen
}

fn derive_orders(inp: &Value) -> Value {
    let fname = inp["fname"].as_str().unwrap_or("");
    let mut out = vec![];
    for r in inp["regions"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
        let (lexo, want) = (ints(&r[1]), ints(&r[2]));
        if want.is_empty() || want == lexo {
            continue;
        }
        let ch = chain_of(&want, &lexo);
        if ch.len() < 2 {
            continue;
        }
        let mut fix = Value::Null;
        if r[4].is_object() {
            let pred = pred_of(&r[4]);
            let waits = chain_waits(&ch, &pred);
            if !waits.is_empty() {
                let fch = chain_of(&dag_close(&want, &pred), &lexo);
                if fch.len() >= 2 && fch != ch {
                    fix = json!([fch, waits.iter().map(|(x, l)| json!([x, l])).collect::<Vec<_>>()]);
                }
            }
        }
        out.push(json!([fname, r[0], ch, r[3], fix]));
    }
    json!(out)
}

fn hold_pairs(inp: &Value) -> Value {
    let mut refused: HashMap<usize, &Value> = HashMap::new();
    for x in inp["refused"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
        refused.insert(x[0].as_u64().unwrap_or(0) as usize, &x[1]);
    }
    let dags: Vec<(&Value, Option<Pred>)> = inp["dags"].as_array().map(|a| a.iter().map(|x| (&x[0], if x[1].is_object() { Some(pred_of(&x[1])) } else { None })).collect()).unwrap_or_default();
    let mut out: IndexMap<String, Value> = IndexMap::new();
    for (k, c) in inp["chains"].as_array().map(|a| a.as_slice()).unwrap_or(&[]).iter().enumerate() {
        let Some(pairs) = refused.get(&k) else { continue };
        if c[3].as_bool().unwrap_or(false) {
            continue;
        }
        let d = dags.iter().find(|(r, _)| **r == c[1]).and_then(|(_, p)| p.as_ref());
        for p in pairs.as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
            let (a, b, ps) = (p[0].as_i64().unwrap_or(0), p[1].as_i64().unwrap_or(0), ints(&p[2]));
            if ps.contains(&b) {
                continue;
            }
            if let Some(pred) = d {
                let after = dag_after(pred, b);
                if after.contains(&a) || ps.iter().any(|x| after.contains(x)) {
                    continue;
                }
            }
            let h = json!([c[0], c[1], [a, b]]);
            out.entry(h.to_string()).or_insert(h);
        }
    }
    json!(out.into_values().collect::<Vec<_>>())
}

/// remap_orders (c2force.py): order / hold lines named against one compile's scheduling regions, renamed to the
/// regions of another compile. IN odirs [[func, region, [lex], hold]], before / after [[region, {lex: text}]].
/// -> {"out": [[func, region, [lex], hold]], "gone": [[func, region, [lex], hold, why]], "say": [line]}
fn remap_orders(inp: &Value) -> Value {
    use std::collections::BTreeMap;
    static NONE: Vec<Value> = Vec::new();
    let regions = |v: &Value| -> Vec<(i64, BTreeMap<i64, String>)> {
        v.as_array().unwrap_or(&NONE).iter().map(|x| (x[0].as_i64().unwrap_or(0), x[1].as_object().map(|o| o.iter().map(|(k, t)| (k.parse().unwrap_or(0), t.as_str().unwrap_or("").to_string())).collect()).unwrap_or_default())).collect()
    };
    let sig = |t: &BTreeMap<i64, String>| -> BTreeMap<String, usize> {
        let mut c = BTreeMap::new();
        for v in t.values() {
            *c.entry(v.clone()).or_insert(0) += 1;
        }
        c
    };
    let mut old: BTreeMap<i64, BTreeMap<i64, String>> = BTreeMap::new();
    for (r, t) in regions(&inp["before"]) {
        old.insert(r, t);
    }
    let new = regions(&inp["after"]);
    let (mut out, mut gone, mut say) = (vec![], vec![], vec![]);
    let word = |h: bool| if h { "hold" } else { "order" };
    let chain = |c: &[i64]| c.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" < ");
    for d in inp["odirs"].as_array().unwrap_or(&NONE) {
        let (f, r, ch, hold) = (&d[0], d[1].as_i64().unwrap_or(0), ints(&d[2]), d[3].as_bool().unwrap_or(false));
        let tx = match old.get(&r) {
            Some(tx) if ch.iter().all(|q| tx.contains_key(q)) => tx,
            _ => {
                gone.push(json!([f, r, ch, hold, "not in the compile the lines were named on"]));
                continue;
            }
        };
        let want = sig(tx);
        let hit = new.iter().filter(|(_, t)| sig(t) == want).min_by_key(|(k, _)| ((k - r).abs(), *k));
        let Some((k, t)) = hit else {
            gone.push(json!([f, r, ch, hold, "no region of the flow lines' compile has its instructions"]));
            continue;
        };
        let ch2: Vec<i64> = ch.iter().map(|q| {
            let text = &tx[q];
            let rank = tx.iter().filter(|(_, y)| *y == text).position(|(x, _)| x == q).unwrap_or(0);
            t.iter().filter(|(_, y)| *y == text).map(|(x, _)| *x).nth(rank).unwrap_or(*q)
        }).collect();
        if (*k, &ch2) != (r, &ch) {
            say.push(format!("#   {} {} {} -> {} {} {}   (the flow lines' regions)", word(hold), r, chain(&ch), word(hold), k, chain(&ch2)));
        }
        out.push(json!([f, k, ch2, hold]));
    }
    for g in &gone {
        say.push(format!("#   {} {} {} dropped: {}", word(g[3].as_bool().unwrap_or(false)), g[1], chain(&ints(&g[2])), g[4].as_str().unwrap_or("")));
    }
    json!({"out": out, "gone": gone, "say": say})
}

pub fn answer(inp: &Value) -> Result<Value, String> {
    Ok(match inp["op"].as_str().unwrap_or("") {
        "remap_orders" => remap_orders(inp),
        "chain_of" => json!(chain_of(&ints(&inp["want"]), &ints(&inp["lexo"]))),
        "chain_runs" => {
            let bad: HashSet<(i64, i64)> = inp["bad"].as_array().map(|a| a.iter().map(|x| (x[0].as_i64().unwrap_or(0), x[1].as_i64().unwrap_or(0))).collect()).unwrap_or_default();
            json!(chain_runs(&ints(&inp["ch"]), &bad))
        }
        "chain_waits" => json!(chain_waits(&ints(&inp["ch"]), &pred_of(&inp["pred"])).iter().map(|(x, l)| json!([x, l])).collect::<Vec<_>>()),
        "dag_close" => json!(dag_close(&ints(&inp["want"]), &pred_of(&inp["pred"]))),
        "dag_after" => {
            let mut v: Vec<i64> = dag_after(&pred_of(&inp["pred"]), inp["x"].as_i64().unwrap_or(0)).into_iter().collect();
            v.sort();
            json!(v)
        }
        "derive_orders" => derive_orders(inp),
        "hold_pairs" => hold_pairs(inp),
        op => return Err(format!("sched: unknown op {}", op)),
    })
}
