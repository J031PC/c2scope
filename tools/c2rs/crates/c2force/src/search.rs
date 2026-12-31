//! Searches of tools/c2force.py that ask for forced compiles: the loop runs here, each compile is the caller's
//! (a closure; from Python through c2scope_py.c2force_minimize, whose callbacks are Python functions). An error
//! of a callback (Python: an exception, such as the --budget stop) ends the search and is handed back.

use regex::Regex;
use std::sync::OnceLock;

/// --minimize (c2force.py _minimize): the line pass and the chain pass, repeated until neither changes anything,
/// at most `passes` times. ok(trial): the trial still gives the match (one forced compile). kept(lines): a state
/// that gives ok() (what a budget stop returns). log(text): the report's lines.
pub fn minimize<E>(
    lines: Vec<String>, passes: usize, ok: &mut dyn FnMut(&[String]) -> Result<bool, E>, log: &mut dyn FnMut(&str) -> Result<(), E>,
    kept: &mut dyn FnMut(&[String]) -> Result<(), E>,
) -> Result<Vec<String>, E> {
    static CH: OnceLock<Regex> = OnceLock::new();
    let ch = CH.get_or_init(|| Regex::new(r"^(order|hold) (\S+) (\d+) (.*)").unwrap());
    let mut lines = lines;
    kept(&lines)?;
    for p in 1..=passes {
        let before = lines.clone();
        // the line pass
        let mut i = 0;
        while i < lines.len() {
            let mut trial = lines.clone();
            let gone = trial.remove(i);
            if ok(&trial)? {
                kept(&trial)?;
                log(&format!("#   not needed: {}", gone))?;
                lines = trial;
            } else {
                i += 1;
            }
        }
        // the chain pass
        for i in 0..lines.len() {
            let x = lines[i].clone();
            let Some(m) = ch.captures(&x) else { continue };
            let mut nodes: Vec<String> = m[4].split('<').map(|y| y.trim().to_string()).collect();
            let mut j = 0;
            while j < nodes.len() && nodes.len() > 2 {
                let mut cut = nodes.clone();
                cut.remove(j);
                let mut trial = lines.clone();
                trial[i] = format!("{} {} {} {}", &m[1], &m[2], &m[3], cut.join(" < "));
                if ok(&trial)? {
                    kept(&trial)?;
                    nodes = cut;
                    lines = trial;
                } else {
                    j += 1;
                }
            }
            if lines[i] != x {
                log(&format!("#   shortened: {} -> {}", x, lines[i]))?;
            }
        }
        if lines == before {
            log(&format!("#   minimize: {} pass(es), the last changed nothing (a fixed point)", p))?;
            return Ok(lines);
        }
    }
    log(&format!("#   minimize: stopped at the cap of {} passes; the last one still changed the set", passes))?;
    Ok(lines)
}

use serde_json::{json, Value};

/// One directive of a search: `v` as Python holds it (a list; an order / hold chain is [func, region, [lex], hold]),
/// its line, and the key two equal directives share (a chain's ignores order / hold, as Python's list equality).
#[derive(Clone)]
struct D {
    v: Value,
    text: String,
    key: String,
}

const KINDS: [&str; 6] = ["reg", "slot", "scratch", "order", "colour", "swap"];

fn order_text(v: &Value) -> String {
    let ch: Vec<String> = v[2].as_array().map(|a| a.iter().map(|x| x.to_string()).collect()).unwrap_or_default();
    format!("{} {} {} {}", if v[3].as_bool().unwrap_or(false) { "hold" } else { "order" }, v[0].as_str().unwrap_or(""), v[1], ch.join(" < "))
}

fn dir(kind: &str, x: &Value) -> D {
    let v = x["v"].clone();
    if kind == "order" {
        return chain(v);
    }
    D { key: v.to_string(), text: x["t"].as_str().unwrap_or("").to_string(), v }
}

fn chain(v: Value) -> D {
    D { key: json!([v[0], v[1], v[2]]).to_string(), text: order_text(&v), v }
}

fn as_hold(d: &D) -> D {
    chain(json!([d.v[0], d.v[1], d.v[2], true]))
}

fn has(l: &[D], d: &D) -> bool {
    l.iter().any(|x| x.key == d.key)
}

#[derive(Clone)]
struct Set(Vec<Vec<D>>);

impl Set {
    fn new(v: &Value) -> Set {
        Set(KINDS.iter().map(|k| v[*k].as_array().map(|a| a.iter().map(|x| dir(k, x)).collect()).unwrap_or_default()).collect())
    }
    fn ix(kind: &str) -> usize {
        KINDS.iter().position(|k| *k == kind).unwrap_or(0)
    }
    fn get(&self, kind: &str) -> &Vec<D> {
        &self.0[Set::ix(kind)]
    }
    fn with(&self, kind: &str, l: Vec<D>) -> Set {
        let mut c = self.clone();
        c.0[Set::ix(kind)] = l;
        c
    }
    fn base(&self, kind: &str) -> usize {
        self.0[..Set::ix(kind)].iter().map(|l| l.len()).sum()
    }
    fn json(&self) -> Value {
        let mut o = serde_json::Map::new();
        for (k, l) in KINDS.iter().zip(&self.0) {
            o.insert(k.to_string(), json!(l.iter().map(|d| d.v.clone()).collect::<Vec<_>>()));
        }
        Value::Object(o)
    }
}

/// drop_worse (c2force.py): the derived directives of a kind are left out when the forced code is closer to the
/// original without them; closed order chains, hold lines, each line of a small kind, each guessed reg line, then
/// the pair trials. `call(what, argument)` asks Python: score ({cur, what} -> [bdiff, rdiff, log id]; one forced
/// compile, memoized there), score_many ([{cur, what}]: compiled ahead together), noops ({cur, log} -> [[kind, index]]),
/// not_ready ({cur, log} -> [[index, [[a, b, [lex]]]]]), hold_pairs ({order, keep} -> [chain]), out_of_time, say,
/// partners ({cur, log, der} -> count) and pair_stage ({kind, cur, best, out} -> {kept: [{v, t}], sc}).
/// IN {cur, der: {kind: [{v, t}]}, fixes: [[{v, t}, {v, t}]], hold, per_line, pairs, dropped: [[line, [why]]]}
/// -> {cur: {kind: [v]}, dropped, stopped: [text]}
pub fn drop_worse<E>(inp: &Value, call: &mut dyn FnMut(&str, Value) -> Result<Value, E>) -> Result<Value, E> {
    type Sc = (i64, i64);
    let mut cur = Set::new(&inp["cur"]);
    let mut der = Set::new(&inp["der"]);
    let hold = inp["hold"].as_bool().unwrap_or(true);
    let per_line = inp["per_line"].as_u64().unwrap_or(4) as usize;
    let mut dropped: Vec<(String, Vec<String>)> = inp["dropped"].as_array().map(|a| a.iter().map(|x| (
        x[0].as_str().unwrap_or("").to_string(), x[1].as_array().map(|w| w.iter().map(|y| y.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default())).collect()).unwrap_or_default();
    let fixes: Vec<(String, D)> = inp["fixes"].as_array().map(|a| a.iter().map(|x| (dir("order", &x[0]).key, dir("order", &x[1]))).collect()).unwrap_or_default();
    let fx = |d: &D| fixes.iter().find(|(k, _)| *k == d.key).map_or_else(|| d.clone(), |(_, f)| f.clone());
    let mut stopped: Vec<String> = vec![];
    let mut blog;

    macro_rules! score {
        ($c:expr, $what:expr) => {{
            let r = call("score", json!({"cur": $c.json(), "what": $what}))?;
            ((r[0].as_i64().unwrap_or(0), r[1].as_i64().unwrap_or(0)), r[2].clone())
        }};
    }
    macro_rules! score_many {
        ($l:expr) => {{
            let l: Vec<(Set, String)> = $l;
            if !l.is_empty() {
                call("score_many", json!(l.iter().map(|(c, w)| json!({"cur": c.json(), "what": w})).collect::<Vec<_>>()))?;
            }
        }};
    }
    macro_rules! say {
        ($($a:tt)*) => { call("say", json!(format!($($a)*)))? };
    }
    macro_rules! timeout {
        () => { call("out_of_time", Value::Null)?.as_bool().unwrap_or(false) };
    }
    macro_rules! budget {
        ($what:expr) => {{
            let over = timeout!();
            if over {
                stopped.push($what.to_string());
            }
            over
        }};
    }
    macro_rules! noops {
        () => {{
            let r = call("noops", json!({"cur": cur.json(), "log": blog}))?;
            r.as_array().map(|a| a.iter().map(|x| (x[0].as_str().unwrap_or("").to_string(), x[1].as_u64().unwrap_or(0) as usize)).collect::<Vec<_>>()).unwrap_or_default()
        }};
    }

    let (mut best, l): (Sc, Value) = score!(cur, "every derived directive");
    blog = l;
    say!("# derived directives checked against leaving each kind out: with all of them bdiff {} rdiff {}", best.0, best.1);
    let nohold = "not tried: upstream's replay (--target upstream4) has no hold; the chain stays an order line, kept only if it brings the code closer, and cut to the part that applies";
    let rep: Vec<D> = der.get("order").iter().filter(|d| fixes.iter().any(|(k, _)| *k == d.key) && has(cur.get("order"), d)).cloned().collect();
    let closed = |c: &Set| c.with("order", c.get("order").iter().map(|d| fx(d)).collect());
    let held = |c: &Set, rep: &[D]| c.with("order", c.get("order").iter().map(|d| if has(rep, d) { as_hold(d) } else { d.clone() }).collect());
    if !rep.is_empty() && !timeout!() {
        let mut l = vec![(closed(&cur), "the order chains closed over our DAG".to_string())];
        if hold {
            l.push((held(&cur, &rep), "the order chains as hold".to_string()));
        }
        score_many!(l);
    }
    if !rep.is_empty() && !budget!("the closed order chains") {
        let trial = closed(&cur);
        let (sc, l) = score!(trial, "the order chains closed over our DAG");
        if sc <= best {
            say!("# order chain(s) closed over the DAG predecessors they wait on (bdiff {} rdiff {} with the derived chains, {} {} closed):", best.0, best.1, sc.0, sc.1);
            for d in &rep {
                say!("#   {} -> {}", d.text, fx(d).text);
            }
            der = der.with("order", der.get("order").iter().map(|d| fx(d)).collect());
            cur = trial;
            best = sc;
            blog = l;
        } else if !hold {
            say!("# order chain(s) closed over the DAG predecessors they wait on: worse (bdiff {} rdiff {} with the derived chains, {} {} closed), not used; as hold: not tried (--target upstream4)", best.0, best.1, sc.0, sc.1);
            dropped.extend(rep.iter().map(|d| (as_hold(d).text, vec![nohold.to_string()])));
        } else if !budget!("the closed chains as hold") {
            say!("# order chain(s) closed over the DAG predecessors they wait on: worse (bdiff {} rdiff {} with the derived chains, {} {} closed), not used", best.0, best.1, sc.0, sc.1);
            let trial = held(&cur, &rep);
            let (sc, l) = score!(trial, "the order chains as hold");
            if sc < best {
                say!("# order chain(s) with a node before a predecessor it waits on, as hold (bdiff {} rdiff {} as order, {} {} as hold):", best.0, best.1, sc.0, sc.1);
                for d in &rep {
                    say!("#   {} -> {}", d.text, as_hold(d).text);
                }
                der = der.with("order", der.get("order").iter().map(|d| if has(&rep, d) { as_hold(d) } else { d.clone() }).collect());
                cur = trial;
                best = sc;
                blog = l;
            } else {
                say!("# the same chain(s) as hold: not better (bdiff {} rdiff {}), not used", sc.0, sc.1);
            }
        }
    }
    // pairs of derived chains refused not-ready in the best compile: hold lines, else the whole chain as hold
    let nr = call("not_ready", json!({"cur": cur.json(), "log": blog}))?;
    let refused: Vec<(usize, Value)> = nr.as_array().map(|a| a.iter().map(|x| (x[0].as_u64().unwrap_or(0) as usize, x[1].clone()))
        .filter(|(k, _)| cur.get("order").get(*k).map_or(false, |d| has(der.get("order"), d))).collect()).unwrap_or_default();
    let hp: Vec<D> = call("hold_pairs", json!({"order": cur.get("order").iter().map(|d| d.v.clone()).collect::<Vec<_>>(), "keep": refused.iter().map(|(k, _)| *k).collect::<Vec<_>>()}))?
        .as_array().map(|a| a.iter().map(|v| chain(v.clone())).collect()).unwrap_or_default();
    let hl: Vec<D> = hp.iter().filter(|h| !has(cur.get("order"), h)).cloned().collect();
    let same_region = |h: &D, d: &D| h.v[0] == d.v[0] && h.v[1] == d.v[1];
    let whole: Vec<usize> = refused.iter().map(|(k, _)| *k).filter(|k| {
        let d = &cur.get("order")[*k];
        !d.v[3].as_bool().unwrap_or(false) && hp.iter().any(|h| same_region(h, d))
    }).collect();
    if !refused.is_empty() {
        let mut srt: Vec<&(usize, Value)> = refused.iter().collect();
        srt.sort_by_key(|(k, _)| *k);
        say!("# order pairs refused not-ready in the derived chains: {}", srt.iter().map(|(k, v)| format!("r{} {}", cur.get("order")[*k].v[1],
            v.as_array().map(|a| a.iter().map(|p| format!("{}<{} (lex {} waits on {})", p[0], p[1], p[0], p[2].as_array().map(|q| q.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",")).unwrap_or_default())).collect::<Vec<_>>().join(" ")).unwrap_or_default())).collect::<Vec<_>>().join("; "));
        if hp.is_empty() {
            say!("#   no hold line: every blocking node waits on the later node through our DAG (a real edge: `schedwant.py ... --dagdiff` names it)");
        }
    }
    let whole_order: Vec<D> = cur.get("order").iter().enumerate().map(|(k, d)| if whole.contains(&k) { as_hold(d) } else { d.clone() }).collect();
    // (label, the trial's order lines, the lines added | None: the chains of `whole` as hold)
    let mut hv: Vec<(&str, Vec<D>, Option<Vec<D>>)> = vec![
        ("hold lines for the refused pairs", cur.get("order").iter().chain(hl.iter()).cloned().collect(), Some(hl.clone())),
        ("the refused chains as hold", whole_order.clone(), None),
    ];
    if !hold {
        let hn: Vec<D> = hl.iter().cloned().chain(whole.iter().map(|k| as_hold(&cur.get("order")[*k]))).collect();
        if !hn.is_empty() {
            say!("# hold lines for the refused pairs: not tried (--target upstream4 replays no hold): {}", hn.iter().map(|h| h.text.clone()).collect::<Vec<_>>().join("; "));
            dropped.extend(hn.iter().map(|h| (h.text.clone(), vec![nohold.to_string()])));
        }
        hv.clear();
    }
    let live = |ad: &Option<Vec<D>>| ad.as_ref().map_or(!whole.is_empty(), |a| !a.is_empty());
    if !timeout!() {
        score_many!(hv.iter().filter(|(_, _, ad)| live(ad)).map(|(lb, o, _)| (cur.with("order", o.clone()), lb.to_string())).collect());
    }
    for (label, trial_order, add) in &hv {
        if !live(add) || budget!(label) {
            continue;
        }
        let trial = cur.with("order", trial_order.clone());
        let (sc, l) = score!(trial, label);
        if sc.0 + sc.1 < best.0 + best.1 {
            say!("# {}: bdiff {} rdiff {} -> {} {}, kept:", label, best.0, best.1, sc.0, sc.1);
            let shown: Vec<D> = match add { Some(a) => a.clone(), None => whole.iter().map(|k| trial_order[*k].clone()).collect() };
            for d in &shown {
                say!("#   {}", d.text);
            }
            der = match add {
                Some(a) => der.with("order", der.get("order").iter().chain(a.iter()).cloned().collect()),
                None => der.with("order", der.get("order").iter().map(|d| match cur.get("order").iter().position(|x| x.key == d.key) { Some(i) => trial_order[i].clone(), None => d.clone() }).collect()),
            };
            cur = trial;
            best = sc;
            blog = l;
            break;
        }
        say!("# {}: not better (bdiff {} rdiff {} with them, {} {} without), not used", label, sc.0, sc.1, best.0, best.1);
    }

    let order6 = ["order", "scratch", "slot", "colour", "reg", "swap"];
    let without = |c: &Set, kind: &str, mine: &[D]| c.with(kind, c.get(kind).iter().filter(|d| !has(mine, d)).cloned().collect());
    let less = |c: &Set, kind: &str, d: &D| c.with(kind, c.get(kind).iter().filter(|x| x.key != d.key).cloned().collect());
    if !timeout!() {
        let nop = noops!();
        let mut l = vec![];
        for kind in order6 {
            let mine: Vec<D> = der.get(kind).iter().filter(|d| has(cur.get(kind), d)).cloned().collect();
            let base = cur.base(kind);
            if mine.is_empty() || cur.get(kind).iter().enumerate().filter(|(_, d)| has(&mine, d)).all(|(k, _)| nop.iter().any(|(n, i)| n == kind && *i == base + k)) {
                continue;
            }
            l.push((without(&cur, kind, &mine), format!("without the derived {} directives", kind)));
        }
        score_many!(l);
    }
    'kinds: for kind in order6 {
        let mine: Vec<D> = der.get(kind).iter().filter(|d| has(cur.get(kind), d)).cloned().collect();
        if mine.is_empty() {
            continue;
        }
        let nop = noops!();
        let base = cur.base(kind);
        let idle: Vec<D> = cur.get(kind).iter().enumerate().filter(|(k, _)| nop.iter().any(|(n, i)| n == kind && *i == base + k)).map(|(_, d)| d.clone()).collect();
        if mine.iter().all(|d| has(&idle, d)) {
            say!("# the derived {} directive(s) did nothing in the forced compile (refused, not reached or c2's own choice): leaving them out gives the same code, not compiled again", kind);
            continue;
        }
        if budget!(format!("leaving out the derived {} directives", kind)) {
            break 'kinds;
        }
        let trial = without(&cur, kind, &mine);
        let (sc, l) = score!(trial, format!("without the derived {} directives", kind));
        if sc < best {
            say!("# WARNING: the derived {} directive(s) made the forced code worse (bdiff {} rdiff {} with them, {} {} without): dropped:", kind, best.0, best.1, sc.0, sc.1);
            for d in &mine {
                say!("#   dropped  {}", d.text);
                dropped.push((d.text.clone(), vec![format!("made the forced code worse with the other derived {} lines (bdiff {} rdiff {} with them, {} {} without)", kind, best.0, best.1, sc.0, sc.1)]));
            }
            cur = trial;
            best = sc;
            blog = l;
            continue;
        }
        if (matches!(kind, "order" | "slot" | "colour" | "swap") && (2..=per_line).contains(&mine.len())) || (kind == "scratch" && (2..=2 * per_line).contains(&mine.len())) {
            let skip = |d: &D| has(&idle, d) && kind != "slot";
            if !timeout!() {
                score_many!(mine.iter().filter(|d| !skip(d)).map(|d| (less(&cur, kind, d), format!("without {}", d.text))).collect());
            }
            for d in &mine {
                if skip(d) {
                    continue;
                }
                if budget!(format!("leaving out each derived {} line", kind)) {
                    break;
                }
                let trial = less(&cur, kind, d);
                let (sc, l) = score!(trial, format!("without {}", d.text));
                if sc < best {
                    say!("# WARNING: the derived line made the forced code worse (bdiff {} rdiff {} with it, {} {} without): dropped {}", best.0, best.1, sc.0, sc.1, d.text);
                    dropped.push((d.text.clone(), vec![format!("made the forced code worse (bdiff {} rdiff {} with it, {} {} without)", best.0, best.1, sc.0, sc.1)]));
                    cur = trial;
                    best = sc;
                    blog = l;
                }
            }
        }
        if kind == "reg" {
            // a guess: every web of one name in the register it moves off (`VAR#1`, `VAR#2` ..), each tried alone
            let name = |d: &D| d.v[1].as_str().unwrap_or("").split('#').next().unwrap_or("").to_string();
            let mut groups: Vec<((Value, String), Vec<D>)> = vec![];
            for d in mine.iter().filter(|d| d.v[1].as_str().map_or(false, |x| x.contains('#'))) {
                let k = (d.v[0].clone(), name(d));
                match groups.iter_mut().find(|(g, _)| *g == k) {
                    Some((_, l)) => l.push(d.clone()),
                    None => groups.push((k, vec![d.clone()])),
                }
            }
            let guess: Vec<D> = groups.iter().filter(|(_, g)| (2..=per_line).contains(&g.len())).flat_map(|(_, g)| g.iter()).filter(|d| !has(&idle, d)).cloned().collect();
            if !guess.is_empty() && !timeout!() {
                score_many!(guess.iter().map(|d| (less(&cur, "reg", d), format!("without {}", d.text))).collect());
            }
            for d in &guess {
                if !has(cur.get("reg"), d) {
                    continue;
                }
                if budget!("leaving out each guessed reg line") {
                    break;
                }
                let trial = less(&cur, "reg", d);
                let (sc, l) = score!(trial, format!("without {}", d.text));
                if sc < best {
                    say!("# WARNING: the guessed line made the forced code worse (bdiff {} rdiff {} with it, {} {} without): dropped {}", best.0, best.1, sc.0, sc.1, d.text);
                    dropped.push((d.text.clone(), vec![format!("a guess among the webs named {}, made the forced code worse (bdiff {} rdiff {} with it, {} {} without)", name(d), best.0, best.1, sc.0, sc.1)]));
                    cur = trial;
                    best = sc;
                    blog = l;
                }
            }
        }
    }
    // the pair trials (--pairs): the derived lines left out above, tried in pairs on top of what is kept
    if inp["pairs"].as_bool().unwrap_or(false) {
        for kind in ["reg", "slot", "colour", "scratch", "order", "swap"] {
            let out: Vec<D> = der.get(kind).iter().filter(|d| !has(cur.get(kind), d)).cloned().collect();
            let partners = if kind == "reg" {
                call("partners", json!({"cur": cur.json(), "log": blog, "der": der.get("reg").iter().map(|d| d.v.clone()).collect::<Vec<_>>()}))?.as_u64().unwrap_or(0)
            } else { 0 };
            if out.len() < 2 && partners == 0 {
                continue;
            }
            if budget!(format!("the {} pair trials", kind)) {
                break;
            }
            let r = call("pair_stage", json!({"kind": kind, "cur": cur.json(), "best": [best.0, best.1], "out": out.iter().map(|d| d.v.clone()).collect::<Vec<_>>()}))?;
            let kept: Vec<D> = r["kept"].as_array().map(|a| a.iter().map(|x| dir(kind, x)).collect()).unwrap_or_default();
            if !kept.is_empty() {
                let mut l = cur.get(kind).clone();
                for u in &kept {
                    if !has(&l, u) {
                        l.push(u.clone());
                    }
                }
                cur = cur.with(kind, l);
                best = (r["sc"][0].as_i64().unwrap_or(0), r["sc"][1].as_i64().unwrap_or(0));
                let (_, lg) = score!(cur, "the kept pairs");
                blog = lg;
                dropped.retain(|x| !kept.iter().any(|u| u.text == x.0));
                let mut l = der.get(kind).clone();
                for u in &kept {
                    if !has(&l, u) {
                        l.push(u.clone());
                    }
                }
                der = der.with(kind, l);
            }
        }
    }
    Ok(json!({"cur": cur.json(), "dropped": dropped.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(), "stopped": stopped}))
}

/// Python's `a < b` for two scores as JSON: numbers, or lists of them compared element by element.
fn key_less(a: &Value, b: &Value) -> bool {
    use std::cmp::Ordering::*;
    fn cmp(a: &Value, b: &Value) -> std::cmp::Ordering {
        match (a.as_array(), b.as_array()) {
            (Some(x), Some(y)) => {
                for (p, q) in x.iter().zip(y) {
                    let c = cmp(p, q);
                    if c != Equal {
                        return c;
                    }
                }
                x.len().cmp(&y.len())
            }
            _ => a.as_f64().unwrap_or(0.0).partial_cmp(&b.as_f64().unwrap_or(0.0)).unwrap_or(Equal),
        }
    }
    cmp(a, b) == Less
}

/// pair_stage (c2force.py): the moves of one search that only help together. Units are numbers into the caller's
/// list; `eq` gives each its equality class, `text` its line. `call` asks Python: trial ([unit] -> null | {id, key
/// | null, fmt}: one forced compile of the kept moves plus these), trial_many ([[unit]] -> [the same]), ok ({id, unit}
/// -> bool: that unit applied in trial id), compat ([a, b] -> bool), out_of_time, say, progress.
/// IN {what, pool: [unit], partners: [[a, b]], eq: [class], text: [line], best: {key, fmt}, cap, jobs, compat: bool}
/// -> {added: [unit], best: trial id | null (the caller's), tried, stop: null | "cap" | "budget", pairs}
pub fn pair_stage<E>(inp: &Value, call: &mut dyn FnMut(&str, Value) -> Result<Value, E>) -> Result<Value, E> {
    use std::collections::HashMap;
    let us = |v: &Value| -> Vec<usize> { v.as_array().map(|a| a.iter().map(|x| x.as_u64().unwrap_or(0) as usize).collect()).unwrap_or_default() };
    let eq = us(&inp["eq"]);
    let text: Vec<&str> = inp["text"].as_array().map(|a| a.iter().map(|x| x.as_str().unwrap_or("")).collect()).unwrap_or_default();
    let (what, cap, jobs, has_compat) = (inp["what"].as_str().unwrap_or(""), inp["cap"].as_u64().unwrap_or(0) as usize, inp["jobs"].as_u64().unwrap_or(1) as usize, inp["compat"].as_bool().unwrap_or(false));
    let pool = us(&inp["pool"]);
    let same = |a: usize, b: usize| eq[a] == eq[b];
    let mut pairs: Vec<(usize, usize)> = inp["partners"].as_array().map(|a| a.iter().map(|p| (p[0].as_u64().unwrap_or(0) as usize, p[1].as_u64().unwrap_or(0) as usize)).collect()).unwrap_or_default();
    for i in 0..pool.len() {
        for j in i + 1..pool.len() {
            let (a, b) = (pool[i], pool[j]);
            if pairs.iter().any(|&(x, y)| (same(x, a) && same(y, b)) || (same(x, b) && same(y, a))) {
                continue;
            }
            if !has_compat || call("compat", json!([a, b]))?.as_bool().unwrap_or(false) {
                pairs.push((a, b));
            }
        }
    }
    if pairs.is_empty() {
        return Ok(json!({"added": [], "best": null, "tried": 0, "stop": null, "pairs": 0}));
    }
    let (mut added, mut tried, mut stop): (Vec<usize>, usize, Option<&str>) = (vec![], 0usize, None);
    let (mut memo, mut pre): (HashMap<Vec<usize>, Value>, HashMap<Vec<usize>, Value>) = (HashMap::new(), HashMap::new());
    let (mut best_key, mut best_fmt, mut best_id) = (inp["best"]["key"].clone(), inp["best"]["fmt"].as_str().unwrap_or("").to_string(), Value::Null);
    let kk = |l: &[usize]| -> Vec<usize> { l.iter().map(|u| eq[*u]).collect() };

    // -> Err(stop word) | Ok(the trial's answer)
    macro_rules! run {
        ($units:expr) => {{
            let units: Vec<usize> = $units;
            let k = kk(&units);
            if let Some(r) = memo.get(&k) {
                Ok(r.clone())
            } else if tried >= cap {
                Err("cap")
            } else if call("out_of_time", Value::Null)?.as_bool().unwrap_or(false) {
                Err("budget")
            } else {
                tried += 1;
                call("progress", json!(format!("pair trial {} ({}): {}", tried, what, units[added.len().min(units.len())..].iter().map(|u| text[*u]).collect::<Vec<_>>().join(" + "))))?;
                let r = match pre.remove(&k) { Some(r) => r, None => call("trial", json!(units))? };
                memo.insert(k, r.clone());
                Ok(r)
            }
        }};
    }
    macro_rules! skip {
        ($a:expr, $b:expr) => {{
            let (a, b): (usize, usize) = ($a, $b);
            let mut s = added.iter().any(|x| same(*x, a) || same(*x, b));
            if !s && has_compat {
                'c: for x in &added {
                    for y in [a, b] {
                        if !call("compat", json!([x, y]))?.as_bool().unwrap_or(false) {
                            s = true;
                            break 'c;
                        }
                    }
                }
            }
            s
        }};
    }
    for at in 0..pairs.len() {
        let (a, b) = pairs[at];
        if skip!(a, b) {
            continue;
        }
        let mut units = added.clone();
        units.extend([a, b]);
        if !pre.contains_key(&kk(&units)) && !memo.contains_key(&kk(&units)) && jobs > 1 {
            // the pair trials the loop reaches next, compiled together
            let (mut todo, mut seen): (Vec<Vec<usize>>, Vec<Vec<usize>>) = (vec![], vec![]);
            for &(x, y) in &pairs[at..] {
                if todo.len() >= jobs || tried + todo.len() >= cap {
                    break;
                }
                let mut u = added.clone();
                u.extend([x, y]);
                let k = kk(&u);
                if skip!(x, y) || memo.contains_key(&k) || pre.contains_key(&k) || seen.contains(&k) {
                    continue;
                }
                seen.push(k);
                todo.push(u);
            }
            if todo.len() > 1 && !call("out_of_time", Value::Null)?.as_bool().unwrap_or(false) {
                let rs = call("trial_many", json!(todo))?;
                for (u, r) in todo.iter().zip(rs.as_array().cloned().unwrap_or_default()) {
                    pre.insert(kk(u), r);
                }
            }
        }
        let r = match run!(units.clone()) {
            Err(w) => {
                stop = Some(w);
                break;
            }
            Ok(r) if r.is_null() => {
                stop = Some("cap");
                break;
            }
            Ok(r) => r,
        };
        if r["key"].is_null() || !key_less(&r["key"], &best_key) {
            continue;
        }
        if !(call("ok", json!({"id": r["id"], "unit": a}))?.as_bool().unwrap_or(false) && call("ok", json!({"id": r["id"], "unit": b}))?.as_bool().unwrap_or(false)) {
            continue;
        }
        let (mut keep, mut sc, mut alone) = (vec![a, b], r.clone(), String::new());
        for u in [a, b] {
            let mut one = added.clone();
            one.push(u);
            if let Ok(r1) = run!(one) {
                if !r1.is_null() && !r1["key"].is_null() && !key_less(&sc["key"], &r1["key"]) && call("ok", json!({"id": r1["id"], "unit": u}))?.as_bool().unwrap_or(false) {
                    keep = vec![u];
                    sc = r1;
                    alone = format!(" (of the pair {} + {}, this one alone is as close)", text[a], text[b]);
                    break;
                }
            }
        }
        call("say", json!(format!("# pair kept ({}): {} ({} -> {}){}", what, keep.iter().map(|u| text[*u]).collect::<Vec<_>>().join(" + "), best_fmt, sc["fmt"].as_str().unwrap_or(""), alone)))?;
        added.extend(keep);
        pre.clear();
        best_key = sc["key"].clone();
        best_fmt = sc["fmt"].as_str().unwrap_or("").to_string();
        best_id = sc["id"].clone();
    }
    Ok(json!({"added": added, "best": best_id, "tried": tried, "stop": stop, "pairs": pairs.len()}))
}

/// derive_flow's loop (c2force.py): the ranked candidate flips tried one at a time on top of the lines kept so far,
/// kept when bdiff + rdiff drops, until the cap, the time budget or bdiff 0. `call` asks Python: trial ({lines, new} ->
/// {sc: [bdiff, rdiff], moved: bool}: one forced compile; moved: the order chains' regions changed), remap ({lines,
/// new} -> null | {sc, said: [line]}: the trial scored again with the chains renamed), keep ({lines}: the trial just
/// made is the state now), elapsed (-> seconds), say.
/// IN {cur: [line], ranked: [[[line], why, distance | null]], best: [bdiff, rdiff], cap, budget: seconds | null}
/// -> {cur: [line]}
pub fn flow_search<E>(inp: &Value, call: &mut dyn FnMut(&str, Value) -> Result<Value, E>) -> Result<Value, E> {
    let strs = |v: &Value| -> Vec<String> { v.as_array().map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default() };
    let pair = |v: &Value| (v[0].as_i64().unwrap_or(0), v[1].as_i64().unwrap_or(0));
    let mut cur = strs(&inp["cur"]);
    let mut best = pair(&inp["best"]);
    let cap = inp["cap"].as_u64().unwrap_or(0) as usize;
    let budget = inp["budget"].as_f64().filter(|b| *b != 0.0);
    let (mut tried, mut stop): (usize, Option<String>) = (0, None);
    let mut left: Vec<(Vec<String>, Option<i64>)> = vec![];
    macro_rules! elapsed {
        () => { call("elapsed", Value::Null)?.as_f64().unwrap_or(0.0) };
    }
    for c in inp["ranked"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
        let lines: Vec<String> = strs(&c[0]).into_iter().filter(|x| !cur.contains(x)).collect();
        let (why, dist) = (c[1].as_str().unwrap_or(""), c[2].as_i64());
        if lines.is_empty() {
            continue;
        }
        if stop.is_none() && tried >= cap {
            stop = Some(format!("the cap of {} compiles", cap));
        }
        if stop.is_none() {
            if let Some(b) = budget {
                if elapsed!() > b {
                    stop = Some(format!("the time budget of {} s ({} s used)", b as i64, elapsed!() as i64));
                }
            }
        }
        if stop.is_some() {
            left.push((lines, dist));
            continue;
        }
        tried += 1;
        let all: Vec<String> = cur.iter().chain(lines.iter()).cloned().collect();
        let r = call("trial", json!({"lines": all, "new": lines}))?;
        let mut sc = pair(&r["sc"]);
        let at = dist.map_or(String::new(), |d| format!(", {} from a difference", d));
        let mut said: Vec<String> = vec![];
        if r["moved"].as_bool().unwrap_or(false) {
            let m = call("remap", json!({"lines": all, "new": lines}))?;
            said = strs(&m["said"]);
            if !m["sc"].is_null() {
                let sc2 = pair(&m["sc"]);
                call("say", json!(format!("#   ({} moves the order regions: scored again with the chains renamed: bdiff {} rdiff {} -> {} {})", lines.join("; "), sc.0, sc.1, sc2.0, sc2.1)))?;
                sc = sc2;
            }
        }
        if sc.0 + sc.1 < best.0 + best.1 {
            call("say", json!(format!("#   {}   ({}{}: bdiff {} rdiff {} -> {} {}, kept)", lines.join("; "), why, at, best.0, best.1, sc.0, sc.1)))?;
            for x in &said {
                call("say", json!(x))?;
            }
            call("keep", json!({"lines": all}))?;
            cur = all;
            best = sc;
            if best.0 == 0 {
                stop = Some("bdiff 0".to_string());
            }
        } else {
            call("say", json!(format!("#   tried {} ({}{}): bdiff {} rdiff {}, not kept", lines.join("; "), why, at, sc.0, sc.1)))?;
        }
    }
    if !left.is_empty() {
        let show = |ln: &Vec<String>| ln.iter().map(|x| {
            let w: Vec<&str> = x.split_whitespace().collect();
            w.iter().take(1).chain(w.iter().skip(2)).cloned().collect::<Vec<_>>().join(" ")
        }).collect::<Vec<_>>().join(" + ");
        let used = elapsed!() as i64;
        call("say", json!(format!("# flow: {} candidate(s) not tried (stopped at {}; {} tried, {} s), nearest first: {}{}", left.len(), stop.clone().unwrap_or_default(), tried, used,
            left.iter().take(8).map(|(ln, d)| format!("{} ({})", show(ln), d.map_or("?".to_string(), |d| format!("{} from a difference", d)))).collect::<Vec<_>>().join("; "),
            if left.len() > 8 { "; ..." } else { "" })))?;
    }
    Ok(json!({"cur": cur}))
}

/// scratch_cascade's loop (c2force.py): each round compiles with the scratch lines so far and re-pins the earliest
/// pick that stock c2 had right and the forced lines moved, until none moved, `rounds` compiles (the last re-pins
/// every moved pick) or the budget. `call` asks Python: picks ({round, added} -> [[n, name, reg | null]]: the named
/// picks of that compile), out_of_time, skip (the round left out for the budget), say.
/// IN {fname, good: [[name, reg]], have: [name], rounds} -> {added: [[fname, name, reg]]}
pub fn scratch_cascade<E>(inp: &Value, call: &mut dyn FnMut(&str, Value) -> Result<Value, E>) -> Result<Value, E> {
    let fname = inp["fname"].as_str().unwrap_or("");
    let good: Vec<(&str, &str)> = inp["good"].as_array().map(|a| a.iter().map(|x| (x[0].as_str().unwrap_or(""), x[1].as_str().unwrap_or(""))).collect()).unwrap_or_default();
    let have0: Vec<&str> = inp["have"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
    let rounds = inp["rounds"].as_u64().unwrap_or(0) as usize;
    let mut added: Vec<(String, String)> = vec![];
    for k in 0..rounds {
        if call("out_of_time", Value::Null)?.as_bool().unwrap_or(false) {
            call("skip", json!(format!("the scratch cascade check (round {})", k + 1)))?;
            break;
        }
        let pk = call("picks", json!({"round": k + 1, "added": added.iter().map(|(n, r)| json!([fname, n, r])).collect::<Vec<_>>()}))?;
        let mut moved: Vec<(i64, String, Option<String>, String)> = vec![];
        for p in pk.as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
            let (n, nm, reg) = (p[0].as_i64().unwrap_or(0), p[1].as_str().unwrap_or(""), p[2].as_str());
            let Some((_, g)) = good.iter().find(|(x, _)| *x == nm) else { continue };
            if have0.contains(&nm) || added.iter().any(|(x, _)| x == nm) || reg == Some(*g) {
                continue;
            }
            moved.push((n, nm.to_string(), reg.map(|x| x.to_string()), g.to_string()));
        }
        moved.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        if moved.is_empty() {
            if !added.is_empty() {
                call("say", json!(format!("# scratch cascade: a fixed point after {} forced compile(s): no pick stock had right moved", k + 1)))?;
            }
            break;
        }
        let take = if k == rounds - 1 { moved.len() } else { 1 };
        for (n, nm, now, g) in moved.into_iter().take(take) {
            call("say", json!(format!("#   scratch {} {} {}   (re-pinned: pick {}, stock {} = the original's, {} once the lines before it are forced: they move the rotation cursor)", fname, nm, g, n, g, now.unwrap_or_else(|| "None".to_string()))))?;
            added.push((nm, g));
        }
    }
    Ok(json!({"added": added.iter().map(|(n, r)| json!([fname, n, r])).collect::<Vec<_>>()}))
}

/// derive_inline's rounds (c2force.py): each round asks for the candidate lines, compiles at most 8 of them, keeps
/// the best trial when it lowers (rdiff, bdiff) without moving the call counts further apart, and starts the next
/// round from it; at most `cap` trial compiles. `call` asks Python: cands ({round} -> {lines: [line], none: the
/// "no candidate" message}), trials ({round, n} -> [[calls apart, rdiff, bdiff]]: the first n lines compiled),
/// keep ({index}: that trial is the state now), out_of_time, say.
/// IN {best: [calls apart, rdiff, bdiff], cap} -> {out: [line]}
pub fn inline_search<E>(inp: &Value, call: &mut dyn FnMut(&str, Value) -> Result<Value, E>) -> Result<Value, E> {
    let three = |v: &Value| (v[0].as_i64().unwrap_or(0), v[1].as_i64().unwrap_or(0), v[2].as_i64().unwrap_or(0));
    let mut best = three(&inp["best"]);
    let cap = inp["cap"].as_i64().unwrap_or(0);
    let (mut compiles, mut rnd) = (0i64, 0i64);
    let mut out: Vec<String> = vec![];
    // the text after `inline FUNC ` (Python's l.split(None, 2)[2])
    let tail_raw = |l: &str| -> String {
        let t = l.trim_start();
        let t = t.split_once(char::is_whitespace).map_or("", |x| x.1).trim_start();
        t.split_once(char::is_whitespace).map_or("", |x| x.1).trim_start().to_string()
    };
    while best.2 != 0 && compiles < cap && !call("out_of_time", Value::Null)?.as_bool().unwrap_or(false) {
        rnd += 1;
        let c = call("cands", json!({"round": rnd}))?;
        let mut lines: Vec<String> = c["lines"].as_array().map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default();
        lines.truncate(std::cmp::max(1, std::cmp::min(8, cap - compiles)) as usize);
        if lines.is_empty() {
            call("say", c["none"].clone())?;
            break;
        }
        call("say", json!(format!("#   round {}, {} trial(s): {}", rnd, lines.len(), lines.iter().map(|l| tail_raw(l)).collect::<Vec<_>>().join("; "))))?;
        let res = call("trials", json!({"round": rnd, "n": lines.len()}))?;
        compiles += lines.len() as i64;
        let mut pick: Option<((i64, i64, i64), usize)> = None;
        for (k, ln) in lines.iter().enumerate() {
            let sc = three(&res[k]);
            let short: String = tail_raw(ln).chars().take(70).collect();
            call("say", json!(format!("#     {:<70} calls {} apart, rdiff {} bdiff {}", short, sc.0, sc.1, sc.2)))?;
            if sc.0 <= best.0 && (sc.1, sc.2) < (best.1, best.2) && pick.map_or(true, |(p, _)| (sc.1, sc.2) < (p.1, p.2)) {
                pick = Some((sc, k));
            }
        }
        let Some((sc, k)) = pick else {
            call("say", json!("#   no trial brought the code closer: stopped"))?;
            break;
        };
        best = sc;
        call("keep", json!({"index": k}))?;
        out.push(lines[k].clone());
        call("say", json!(format!("#   kept: {} (calls {} apart, rdiff {} bdiff {})", lines[k], best.0, best.1, best.2)))?;
    }
    if compiles >= cap && best.1 + best.2 != 0 {
        call("say", json!(format!("#   the inline derive's {} trial compiles are spent (calls {} apart, rdiff {})", cap, best.0, best.1)))?;
    }
    Ok(json!({"out": out}))
}

/// trim_partly's search (c2force.py): each directive applied in part is left out when the forced code is the same
/// without it, else (an order chain) cut to the part that applied; the first candidate that holds is taken.
/// `call` asks Python: same ([[index, [line]]] -> bool: the forced compile with these replacements gives the same
/// code and every pair holds), same_many ([that] -> [bool], compiled together), out_of_time, skip, say.
/// IN {items: [{k, x: the file's line, got: [lex] | null, forced: bool, bad: [[a, b]]}], jobs}
/// -> {fix: [[index, [line]]], ok: bool}
pub fn trim_partly<E>(inp: &Value, call: &mut dyn FnMut(&str, Value) -> Result<Value, E>) -> Result<Value, E> {
    static CH: OnceLock<Regex> = OnceLock::new();
    let re = CH.get_or_init(|| Regex::new(r"^(order|hold) (\S+) (\d+) (.*)").unwrap());
    let jobs = inp["jobs"].as_u64().unwrap_or(1);
    let mut fix: Vec<(Value, Vec<String>)> = vec![];
    let with = |fix: &Vec<(Value, Vec<String>)>, k: &Value, t: &Vec<String>| -> Value {
        let mut l: Vec<Value> = fix.iter().filter(|(q, _)| q != k).map(|(q, t)| json!([q, t])).collect();
        l.push(json!([k, t]));
        json!(l)
    };
    for it in inp["items"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
        let (k, x) = (&it["k"], it["x"].as_str().unwrap_or(""));
        let mut tries: Vec<Vec<String>> = if it["forced"].as_bool().unwrap_or(false) { vec![] } else { vec![vec![]] };
        let bad: Vec<(i64, i64)> = it["bad"].as_array().map(|a| a.iter().map(|p| (p[0].as_i64().unwrap_or(0), p[1].as_i64().unwrap_or(0))).collect()).unwrap_or_default();
        if let (Some(m), false) = (re.captures(x), bad.is_empty()) {
            let ch: Vec<i64> = m[4].split('<').map(|y| y.trim().parse().unwrap_or(0)).collect();
            let line = |c: &Vec<i64>| format!("{} {} {} {}", &m[1], &m[2], &m[3], c.iter().map(|y| y.to_string()).collect::<Vec<_>>().join(" < "));
            let mut cands: Vec<Vec<Vec<i64>>> = vec![
                crate::sched::chain_runs(&ch, &bad.iter().cloned().collect()),
                vec![ch.iter().filter(|y| !bad.iter().any(|(a, _)| a == *y)).cloned().collect()],
                vec![ch.iter().filter(|y| !bad.iter().any(|(_, b)| b == *y)).cloned().collect()],
            ];
            if let Some(got) = it["got"].as_array().filter(|g| !g.is_empty()) {
                cands.push(vec![got.iter().filter_map(|y| y.as_i64()).filter(|y| ch.contains(y)).collect()]);
            }
            for c in cands {
                let ls: Vec<String> = c.iter().filter(|r| r.len() >= 2).map(|r| line(r)).collect();
                if !ls.is_empty() && !tries.contains(&ls) && ls != vec![x.to_string()] {
                    tries.push(ls);
                }
            }
        }
        if call("out_of_time", Value::Null)?.as_bool().unwrap_or(false) {
            call("skip", json!(format!("trimming {} (kept as it is)", x)))?;
            continue;
        }
        let res: Option<Vec<bool>> = if jobs > 1 {
            Some(if tries.is_empty() { vec![] } else {
                call("same_many", json!(tries.iter().map(|t| with(&fix, k, t)).collect::<Vec<_>>()))?.as_array().map(|a| a.iter().map(|b| b.as_bool().unwrap_or(false)).collect()).unwrap_or_default()
            })
        } else { None };
        let mut done = false;
        for (q, t) in tries.iter().enumerate() {
            if res.is_none() && call("out_of_time", Value::Null)?.as_bool().unwrap_or(false) {
                call("skip", json!(format!("trimming {} (kept as it is)", x)))?;
                done = true;
                break;
            }
            let hit = match &res { Some(r) => r.get(q).copied().unwrap_or(false), None => call("same", with(&fix, k, t))?.as_bool().unwrap_or(false) };
            if hit {
                fix.retain(|(p, _)| p != k);
                fix.push((k.clone(), t.clone()));
                call("say", json!(format!("# trimmed a directive applied in part (the forced code holds {}): {}{}", if t.is_empty() { "without it" } else { "with the part that applied" }, x, t.iter().map(|y| format!(" -> {}", y)).collect::<String>())))?;
                done = true;
                break;
            }
        }
        if !done {
            call("say", json!(format!("# WARNING: kept a directive applied in part: the forced code is not the same without it{}: {}", if tries.len() > 1 { " or with only the part that applied" } else { "" }, x)))?;
        }
    }
    Ok(json!({"ok": !fix.is_empty(), "fix": fix.iter().map(|(k, t)| json!([k, t])).collect::<Vec<_>>()}))
}

/// reg_cascade's trials (c2force.py): the derived reg lines, then the lines plus a re-pin of each value they moved
/// off the original's register (repeated while re-pins move others), then, for a callee-saved register the forced
/// code lost, the lines without those that took it; the best by (bdiff, rdiff) is kept, on a tie the earliest.
/// `call` asks Python: run ({ds: [[func, var, reg]], what, first, moved} -> {sc, fn: bool, moved: [[name, stock reg,
/// forced reg]], and for the first run lost: [reg], off: [[func, var, reg]] (the derived lines that take a lost
/// register off stock's value)}), out_of_time, say.
/// IN {dirs: [[func, var, reg]], fname, rounds} -> {dirs: [[func, var, reg]], dropped: [[line, [why]]]}
pub fn reg_cascade<E>(inp: &Value, call: &mut dyn FnMut(&str, Value) -> Result<Value, E>) -> Result<Value, E> {
    let s = |v: &Value| v.as_str().map_or_else(|| if v.is_null() { "None".to_string() } else { v.to_string() }, |x| x.to_string());
    let three = |v: &Value| (s(&v[0]), s(&v[1]), s(&v[2]));
    let list = |v: &Value| -> Vec<(String, String, String)> { v.as_array().map(|a| a.iter().map(three).collect()).unwrap_or_default() };
    let js = |l: &[(String, String, String)]| json!(l.iter().map(|d| json!([d.0, d.1, d.2])).collect::<Vec<_>>());
    let pair = |v: &Value| (v[0].as_i64().unwrap_or(0), v[1].as_i64().unwrap_or(0));
    let dirs = list(&inp["dirs"]);
    let fname = s(&inp["fname"]);
    let same = json!({"dirs": js(&dirs), "dropped": []});
    let r = call("run", json!({"ds": js(&dirs), "what": "the derived reg lines", "first": true, "moved": true}))?;
    if !r["fn"].as_bool().unwrap_or(false) {
        return Ok(same);
    }
    let sc = pair(&r["sc"]);
    let mut moved = list(&r["moved"]);
    let lost: Vec<String> = r["lost"].as_array().map(|a| a.iter().map(s).collect()).unwrap_or_default();
    let off = list(&r["off"]);
    if moved.is_empty() && lost.is_empty() {
        return Ok(same);
    }
    call("say", json!(format!("# reg cascade: with the derived reg lines bdiff {} rdiff {}; {}{}", sc.0, sc.1,
        if moved.is_empty() { "no value moved".to_string() } else { format!("moved off the original's register: {}", moved.iter().map(|m| format!("{} {}->{}", m.0, m.1, m.2)).collect::<Vec<_>>().join(" ")) },
        if lost.is_empty() { String::new() } else { format!("; callee-saved register(s) stock and the original save, the forced code not: {}", lost.join(" ")) })))?;
    // (score, the lines, the derived lines left out, what)
    let mut trials: Vec<((i64, i64), Vec<(String, String, String)>, Vec<(String, String, String)>, String)> = vec![(sc, dirs.clone(), vec![], "the lines as derived".to_string())];
    let mut pins: Vec<(String, String, String)> = vec![];
    for _ in 0..inp["rounds"].as_u64().unwrap_or(3) {
        if moved.is_empty() || call("out_of_time", Value::Null)?.as_bool().unwrap_or(false) {
            break;
        }
        for (nm, r0, _) in &moved {
            let p = (fname.clone(), nm.clone(), r0.clone());
            if !pins.contains(&p) {
                pins.push(p);
            }
        }
        let cur: Vec<_> = dirs.iter().chain(pins.iter()).cloned().collect();
        let r2 = call("run", json!({"ds": js(&cur), "what": format!("with {} re-pin(s)", pins.len()), "first": false, "moved": true}))?;
        trials.push((pair(&r2["sc"]), cur, vec![], format!("with the re-pins ({})", pins.iter().map(|p| format!("{} {}", p.1, p.2)).collect::<Vec<_>>().join(", "))));
        moved = if r2["fn"].as_bool().unwrap_or(false) { list(&r2["moved"]) } else { vec![] };
    }
    if !lost.is_empty() && !call("out_of_time", Value::Null)?.as_bool().unwrap_or(false) && !off.is_empty() {
        let base = |v: &str| v.split('#').next().unwrap_or("").to_string();
        let mut ds: Vec<_> = dirs.iter().filter(|x| !off.contains(x)).cloned().collect();
        ds.extend(pins.iter().filter(|p| !off.iter().any(|d| base(&d.1) == base(&p.1))).cloned());
        let r3 = call("run", json!({"ds": js(&ds), "what": format!("without the line(s) that take {}", lost.join("/")), "first": false, "moved": false}))?;
        trials.push((pair(&r3["sc"]), ds, off.clone(), format!("without {} (they take {} off stock's value; re-pins kept)", off.iter().map(|d| format!("reg {} {}", d.1, d.2)).collect::<Vec<_>>().join(", "), lost.join("/"))));
    }
    let mut best = 0;
    for (k, t) in trials.iter().enumerate() {
        if t.0 < trials[best].0 {
            best = k;
        }
    }
    for (k, t) in trials.iter().enumerate().skip(1) {
        call("say", json!(format!("#   {}: bdiff {} rdiff {}{}", t.3, t.0 .0, t.0 .1, if k == best { "  <- kept" } else { "" })))?;
    }
    if best == 0 {
        call("say", json!("#   kept the reg lines as derived (no trial is closer)"))?;
        return Ok(same);
    }
    let b = &trials[best];
    let dropped: Vec<Value> = b.2.iter().map(|d| json!([format!("reg {} {} {}", d.0, d.1, d.2), [format!("displaced a callee-saved register stock and the original save ({}); closer without it (bdiff {} rdiff {} with, {} {} without)", lost.join("/"), sc.0, sc.1, b.0 .0, b.0 .1)]])).collect();
    for d in &b.1 {
        if !dirs.contains(d) {
            call("say", json!(format!("#   reg {} {} {}   (re-pinned: stock had the original's register; a forced line moved it)", d.0, d.1, d.2)))?;
        }
    }
    for x in &dropped {
        call("say", json!(format!("#   dropped  {}", x[0].as_str().unwrap_or(""))))?;
    }
    Ok(json!({"dirs": js(&b.1), "dropped": dropped}))
}

/// spec_scan (c2force.py): a greedy search's loop with up to `jobs` trials compiled at once. The next `jobs` items
/// are evaluated together against the state as it is, then taken in order; after one is kept the rest of that batch
/// is evaluated again against the new state, so the result is the serial one. `call` asks Python: eval ([item] ->
/// null: those items evaluated together, the results kept there) and take (item -> bool: kept).
/// IN {n: the number of items, jobs}
pub fn spec_scan<E>(inp: &Value, call: &mut dyn FnMut(&str, Value) -> Result<Value, E>) -> Result<Value, E> {
    let n = inp["n"].as_u64().unwrap_or(0) as usize;
    let jobs = std::cmp::max(1, inp["jobs"].as_i64().unwrap_or(1)) as usize;
    let mut i = 0;
    while i < n {
        let batch: Vec<usize> = (i..std::cmp::min(n, i + jobs)).collect();
        call("eval", json!(batch))?;
        for it in batch {
            i += 1;
            if call("take", json!(it))?.as_bool().unwrap_or(false) {
                break;
            }
        }
    }
    Ok(Value::Null)
}

/// The greedy loop of the x64 slot and colour searches (search_slots64, search_colours64 in c2force.py): all the
/// candidates not kept at once, then each alone, on top of the kept ones; the closest trial is kept while it gets
/// closer. `call` asks Python: trial ([candidate index] -> null (no compile left, or its frame does not count) or
/// {k: [edits, mapcost, errors], done: bool}), capped (-> bool: the compiles are spent; slots only), step ([index]:
/// a step was kept; slots only).
/// IN {n, k0: [..] | null, done0: bool, slots: bool} -> {cur: [index], moved: bool}
pub fn grow64<E>(inp: &Value, call: &mut dyn FnMut(&str, Value) -> Result<Value, E>) -> Result<Value, E> {
    let key = |v: &Value| -> Vec<f64> { v.as_array().map(|a| a.iter().map(|x| x.as_f64().unwrap_or(0.0)).collect()).unwrap_or_default() };
    let n = inp["n"].as_u64().unwrap_or(0) as usize;
    let slots = inp["slots"].as_bool().unwrap_or(false);
    let mut cm: Option<Vec<f64>> = if inp["k0"].is_null() { None } else { Some(key(&inp["k0"])) };
    let mut done = inp["done0"].as_bool().unwrap_or(false);
    let mut cur: Vec<usize> = vec![];
    let mut moved = false;
    while !(slots && done) {
        let rest: Vec<usize> = (0..n).filter(|x| !cur.contains(x)).collect();
        if rest.is_empty() {
            break;
        }
        let mut trials: Vec<Vec<usize>> = vec![cur.iter().chain(rest.iter()).cloned().collect()];
        trials.extend(rest.iter().map(|x| cur.iter().cloned().chain(std::iter::once(*x)).collect()));
        let mut best: Option<(Vec<usize>, Vec<f64>, bool)> = None;
        for t in trials {
            let r = call("trial", json!(t))?;
            if r.is_null() {
                if slots && call("capped", Value::Null)?.as_bool().unwrap_or(false) {
                    break;
                }
                continue;
            }
            let (k, d) = (key(&r["k"]), r["done"].as_bool().unwrap_or(false));
            if best.as_ref().map_or(true, |b| k < b.1) {
                best = Some((t, k, d));
            }
            if slots && d {
                break;
            }
        }
        let Some(b) = best else { break };
        if cm.as_ref().map_or(false, |c| b.1 >= *c) {
            break;
        }
        cur = b.0;
        cm = Some(b.1);
        done = b.2;
        moved = true;
        if slots {
            call("step", json!(cur))?;
        } else if done {
            break;
        }
    }
    Ok(json!({"cur": cur, "moved": moved}))
}

/// greedy_lines (c2force.py): the greedy part of the spill, fpreg and constant-web searches. Each candidate line is
/// tried on top of the given lines and the lines kept so far, in spec_scan's batches, and kept when the forced code
/// comes closer (bdiff, then rdiff). A candidate whose `need` is the `key` of a kept one is not tried.
/// `call` asks Python: scores ([[line ..]] -> [[bdiff, rdiff]], compiled together), out_of_time, say.
/// IN {cands: [[line, key | null, need | null]], given: [line], best: [b, r], jobs}
/// -> {kept: [index], alone: [[[b, r], index]], best, stopped}
pub fn greedy_lines<E>(inp: &Value, call: &mut dyn FnMut(&str, Value) -> Result<Value, E>) -> Result<Value, E> {
    let pair = |v: &Value| (v[0].as_i64().unwrap_or(0), v[1].as_i64().unwrap_or(0));
    let cands: Vec<&Value> = inp["cands"].as_array().into_iter().flatten().collect();
    let given: Vec<Value> = inp["given"].as_array().cloned().unwrap_or_default();
    let jobs = std::cmp::max(1, inp["jobs"].as_i64().unwrap_or(1)) as usize;
    let mut best = pair(&inp["best"]);
    let (mut kept, mut alone, mut keys, mut stopped): (Vec<usize>, Vec<Value>, Vec<String>, bool) = (vec![], vec![], vec![], false);
    let mut i = 0;
    while i < cands.len() {
        let batch: Vec<usize> = (i..std::cmp::min(cands.len(), i + jobs)).collect();
        let mut ask: Vec<usize> = vec![];
        for &k in &batch {
            if cands[k][2].as_str().map_or(false, |n| keys.iter().any(|x| x == n)) {
                continue;
            }
            if call("out_of_time", Value::Null)?.as_bool().unwrap_or(false) {
                stopped = true;
                continue;
            }
            ask.push(k);
        }
        let lists: Vec<Value> = ask.iter().map(|&k| {
            let mut l = given.clone();
            l.extend(kept.iter().map(|&q| cands[q][0].clone()));
            l.push(cands[k][0].clone());
            json!(l)
        }).collect();
        let scores = if lists.is_empty() { json!([]) } else { call("scores", json!(lists))? };
        for &k in &batch {
            i += 1;
            let Some(p) = ask.iter().position(|&x| x == k) else { continue };
            let sc = pair(&scores[p]);
            if sc < best {
                kept.push(k);
                best = sc;
                if let Some(key) = cands[k][1].as_str() {
                    keys.push(key.to_string());
                }
                call("say", json!(format!("#   {}   (bdiff {} rdiff {})", cands[k][0].as_str().unwrap_or(""), sc.0, sc.1)))?;
                break;
            }
            alone.push(json!([[sc.0, sc.1], k]));
        }
    }
    Ok(json!({"kept": kept, "alone": alone, "best": [best.0, best.1], "stopped": stopped}))
}
