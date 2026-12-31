//! The flow derive's candidate list (tools/c2force.py flow_candidates; docs/c2/c2force.md "Flow"): from the sites c2
//! met ([kind, site, info]), the flips worth one trial each, cheapest first.
//!
//! IN = {"op": "candidates", "sites": [[kind, site, {walk, size, limit, ret}]]} -> [[[line], why]]

use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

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

pub fn candidates(sites: &[Value]) -> Value {
    let key = |x: &Value| (x[0].as_str().unwrap_or("").to_string(), x[1].as_str().unwrap_or("").to_string());
    let base_of = |s: &str| s.split('#').next().unwrap_or("").to_string();
    let distinct: HashSet<(String, String)> = sites.iter().map(key).collect();
    let mut names: HashMap<(String, String), usize> = HashMap::new();
    for (k, s) in &distinct {
        *names.entry((k.clone(), base_of(s))).or_insert(0) += 1;
    }
    let same = |k: &str, site: &str| -> Vec<&Value> { sites.iter().filter(|x| x[0] == k && x[1] == site).map(|x| &x[2]).collect() };
    let (mut seen, mut out, mut late): (HashSet<(String, String)>, Vec<Value>, Vec<Value>) = (HashSet::new(), vec![], vec![]);
    for x in sites {
        let (k, site) = key(x);
        let info = &x[2];
        let base = base_of(&site);
        let nm = if names[&(k.clone(), base.clone())] == 1 { base.clone() } else { site.clone() };
        if seen.contains(&(k.clone(), nm.clone())) || (k == "tailmerge" && info.get("walk").is_none()) {
            continue;
        }
        seen.insert((k.clone(), nm.clone()));
        let int = |v: &Value| v.as_i64().unwrap_or(0);
        if k == "tailmerge" {
            if int(&info["walk"]) <= 0 {
                continue;
            }
            match same(&k, &site).into_iter().find(|i| i.get("size").is_some()).filter(|i| truthy(i)) {
                Some(size) if int(&size["size"]) <= int(&size["limit"]) => {
                    let why = format!("size {} <= {}", int(&size["size"]), int(&size["limit"]));
                    out.push(json!([[format!("tailmerge {} on", nm)], why]));
                    let mut lines = vec![format!("tailmerge {} on", nm)];
                    lines.extend(base.split(',').map(|x| format!("codemotion L{} off", x.trim_start_matches('L'))));
                    out.push(json!([lines, format!("{}; no copy back", why)]));
                }
                _ => out.push(json!([[format!("tailmerge {} off", nm)], format!("{} matched", int(&info["walk"]))])),
            }
        } else if k == "codemotion" {
            out.push(json!([[format!("codemotion {} {}", nm, if int(&info["size"]) <= int(&info["limit"]) { "off" } else { "on" })],
                            format!("size {}, limit {}", int(&info["size"]), int(&info["limit"]))]));
        } else if k == "cse" {
            if same(&k, &site).iter().any(|i| i["ret"].as_i64() == Some(0) || i["ret"].as_f64() == Some(0.0) || i["ret"] == false) {
                late.push(json!([[format!("cse {} off", nm)], "CSE'd: recomputed instead"]));
            }
        } else if same(&k, &site).iter().any(|i| truthy(&i["ret"])) {
            late.push(json!([[format!("{} {} off", k, nm)], "it returned nonzero"]));
        }
    }
    out.extend(late);
    json!(out)
}

pub fn answer(inp: &Value) -> Result<Value, String> {
    match inp["op"].as_str().unwrap_or("") {
        "candidates" => Ok(candidates(inp["sites"].as_array().map(|a| a.as_slice()).unwrap_or(&[]))),
        op => Err(format!("flow: unknown op {}", op)),
    }
}
