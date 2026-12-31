//! What tools/c2force.py reads off the regs report of a compile (c2regs: one row per web Color popped, the
//! SpillObvious looks, FPColor's events): which rows a directive's VAR names, the DLL's ordinals of `spill` / `fpreg`
//! / `prio` lines, a prio line's number, the web that holds a register, the fpreg candidates.
//!
//! IN = {"op": .., "fn": the report's part _rs_fn (c2force.py) passes | null, ..}; rows are answered by their index.
//!   colourings {name} -> [row]                         prio_rows {var} -> [row]
//!   fp_rows {var} -> [row]                             so_pass {row} -> [pass | null]
//!   spill_ordinals {classes: [cls|null]} -> {"k": [[name, k, j]], "seen": [[name|null, count]]}
//!   fp_ordinals -> the same
//!   prio_resolve {var, mode} -> [value | null, why | null]
//!   prio_candidates {regs: [[func, var, reg]]} -> [[index into regs, prio line]]
//!   holder {e: {gr, had, want, var}} -> text           spilled_webs {var} -> count
//!   reg_targets {name, fr: reg | null} -> [[VAR or VAR#k], note]
//!   fp_candidates -> [[VAR, "st" | "mem", row]]
//!   not_reached {var, missing: [[name, kind, reason]] | null} -> text

use indexmap::IndexMap;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

macro_rules! rx {
    ($p:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| Regex::new($p).unwrap())
    }};
}

static NO_ROWS: Vec<Value> = Vec::new();

pub struct Fn_<'a> {
    f: &'a Value,
    rows: &'a Vec<Value>,
}

fn s<'a>(v: &'a Value) -> &'a str {
    v.as_str().unwrap_or("")
}
fn i(v: &Value) -> i64 {
    v.as_i64().unwrap_or(0)
}
fn pyint(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::String(t) => t.clone(),
        v => v.to_string(),
    }
}

/// c2regs.kname: `k<value>` of an integer-constant row (or of its `imm` dict).
fn kname(r: &Value) -> Option<String> {
    let o = r.as_object()?;
    let im = if o.contains_key("imm") { &r["imm"] } else { r };
    if im.is_object() && im["kind"] == "const" && (im["value"].is_i64() || im["value"].is_u64()) {
        Some(format!("k{}", im["value"]))
    } else {
        None
    }
}

fn named(r: &Value, name: &str) -> bool {
    s(&r["name"]) == name || (name.starts_with('k') && kname(r).as_deref() == Some(name))
}

fn fp_on(out: &Value) -> bool {
    let o = s(out);
    o.starts_with("x87 stack") || rx!(r"^GF[0-7]\b").is_match(o)
}

fn partition<'a>(t: &'a str, sep: char) -> (&'a str, &'a str) {
    match t.find(sep) {
        Some(k) => (&t[..k], &t[k + 1..]),
        None => (t, ""),
    }
}

impl<'a> Fn_<'a> {
    pub fn new(f: &'a Value) -> Self {
        Fn_ { f, rows: f["rows"].as_array().unwrap_or(&NO_ROWS) }
    }
    fn has_fp(&self) -> bool {
        match &self.f["fp"] {
            Value::Null => false,
            Value::Object(o) => !o.is_empty(),
            Value::Bool(b) => *b,
            _ => true,
        }
    }
    /// prio_classes as a test: every class of the rows, less the x87 class when FPColor has its own list.
    fn prio_cls(&self, r: &Value) -> bool {
        !(r["cls"] == 1 && self.has_fp())
    }
    fn colourings(&self, name: &str) -> Vec<usize> {
        (0..self.rows.len()).filter(|&k| {
            let r = &self.rows[k];
            let o = s(&r["out"]);
            named(r, name) && !o.is_empty() && o != "spill/defer" && o != "uncolourable" && !o.starts_with("x87")
        }).collect()
    }
    fn prio_rows(&self, var: &str) -> Vec<usize> {
        let (b, k) = partition(var, '#');
        let rows: Vec<usize> = (0..self.rows.len()).filter(|&x| named(&self.rows[x], b) && self.prio_cls(&self.rows[x])).collect();
        if k.is_empty() {
            return rows;
        }
        let k: usize = k.parse().unwrap_or(0);
        if k >= 1 && k <= rows.len() { vec![rows[k - 1]] } else { vec![] }
    }
    fn fp_row(&self, var: &str) -> String {
        self.f["_fields"].as_object().and_then(|m| m.iter().find(|(_, v)| s(v) == var).map(|(k, _)| k.clone())).unwrap_or_else(|| var.to_string())
    }
    fn fp_rows(&self, var: &str) -> Vec<usize> {
        let var = self.fp_row(var);
        (0..self.rows.len()).filter(|&k| s(&self.rows[k]["name"]) == var && self.rows[k]["cls"] == 1).collect()
    }
    fn so(&self) -> Vec<&'a Value> {
        self.f["dec"].as_array().map(|a| a.iter().filter(|d| d["t"] == "so").collect()).unwrap_or_default()
    }
    fn so_pass(&self, r: &Value) -> Option<i64> {
        self.so().into_iter().filter(|d| d["gr"] == r["gr"] && d["num"] == r["id"] && i(&d["npass"]) <= i(&r["npass"]))
            .map(|d| d["npass"].as_i64()).max().flatten()
    }

    fn spill_ordinals(&self, classes: &[Option<i64>]) -> Value {
        let rows: Vec<&Value> = self.rows.iter().filter(|r| classes.contains(&r["cls"].as_i64())).collect();
        let mut kn: HashMap<i64, String> = HashMap::new();
        for r in &rows {
            if let (Some(k), Some(g)) = (kname(r), r["gr"].as_i64()) {
                kn.insert(g, k);
            }
        }
        let immof: HashMap<(Option<i64>, i64), &Value> = self.f["immof"].as_array().map(|a| a.iter().map(|x| ((x[0].as_i64(), i(&x[1])), &x[2])).collect()).unwrap_or_default();
        let kof = |d: &Value| -> Option<String> {
            if let Some(im) = immof.get(&(d["npass"].as_i64(), i(&d["gr"]))).filter(|im| im.as_object().map_or(false, |o| !o.is_empty())) {
                return kname(im);
            }
            if pyint(&d["name"]).starts_with("imm") && !d["name"].is_null() { kn.get(&i(&d["gr"])).cloned() } else { None }
        };
        let mut nth: IndexMap<Option<String>, i64> = IndexMap::new();
        type K3 = (Option<i64>, i64, i64);
        let (mut idx, mut idx2, mut kidx, mut kidx2): (HashMap<K3, i64>, HashMap<(i64, i64), i64>, HashMap<K3, i64>, HashMap<(i64, i64), i64>) =
            (HashMap::new(), HashMap::new(), HashMap::new(), HashMap::new());
        for d in self.so() {
            let nm = d["name"].as_str().map(|x| x.to_string());
            let n = *nth.entry(nm).and_modify(|x| *x += 1).or_insert(1);
            let (p, g, num) = (d["npass"].as_i64(), i(&d["gr"]), i(&d["num"]));
            idx.insert((p, g, num), n);
            idx2.insert((g, num), n);
            if let Some(k) = kof(d) {
                let n = *nth.entry(Some(k)).and_modify(|x| *x += 1).or_insert(1);
                kidx.insert((p, g, num), n);
                kidx2.insert((g, num), n);
            }
        }
        let mut out: IndexMap<(String, i64), i64> = IndexMap::new();
        let mut seen: HashMap<String, i64> = HashMap::new();
        for r in rows {
            let nm = s(&r["name"]).to_string();
            let c = *seen.entry(nm.clone()).and_modify(|x| *x += 1).or_insert(1);
            // (a row without a GLOBREG or web number never equals an event's)
            let (p, g, num) = (r["npass"].as_i64(), r["gr"].as_i64(), r["id"].as_i64());
            let find = |a: &HashMap<K3, i64>, b: &HashMap<(i64, i64), i64>| -> Option<i64> {
                let (g, num) = (g?, num?);
                a.get(&(p, g, num)).or_else(|| b.get(&(g, num))).copied()
            };
            if let Some(j) = find(&idx, &idx2) {
                out.insert((nm, c), j);
            }
            if let Some(k) = kname(r) {
                let c = *seen.entry(k.clone()).and_modify(|x| *x += 1).or_insert(1);
                if let Some(j) = find(&kidx, &kidx2) {
                    out.insert((k, c), j);
                }
            }
        }
        json!({"k": out.into_iter().map(|((a, b), j)| json!([a, b, j])).collect::<Vec<_>>(),
               "seen": nth.into_iter().map(|(a, c)| json!([a, c])).collect::<Vec<_>>()})
    }

    fn fp_ordinals(&self) -> Value {
        if !self.has_fp() {
            return self.spill_ordinals(&[Some(1)]);
        }
        let rows: Vec<&Value> = self.rows.iter().filter(|r| r["cls"] == 1).collect();
        let mut out: IndexMap<(String, i64), i64> = IndexMap::new();
        let (mut last, mut nins, mut seen): (HashMap<String, (String, i64)>, HashMap<String, i64>, HashMap<String, i64>) = (HashMap::new(), HashMap::new(), HashMap::new());
        let mut k = 0;
        for e in self.f["fp"]["ev"].as_array().unwrap_or(&NO_ROWS) {
            let t = s(&e["t"]);
            if t == "ins" {
                let nm = s(&e["name"]).to_string();
                let n = *nins.entry(nm.clone()).and_modify(|x| *x += 1).or_insert(1);
                last.insert(s(&e["gr"]).to_string(), (nm, n));
            } else if matches!(t, "pop" | "drop" | "rm") && k < rows.len() && format!("{:x}", i(&rows[k]["gr"])) == s(&e["gr"]) {
                let nm = s(&rows[k]["name"]).to_string();
                let c = *seen.entry(nm.clone()).and_modify(|x| *x += 1).or_insert(1);
                if let Some((_, j)) = last.get(s(&e["gr"])) {
                    out.insert((nm, c), *j);
                }
                k += 1;
            }
        }
        json!({"k": out.into_iter().map(|((a, b), j)| json!([a, b, j])).collect::<Vec<_>>(), "seen": []})
    }

    fn prio_resolve(&self, var: &str, mode: &str) -> (Option<String>, Option<String>) {
        if !(mode.starts_with("before:") || mode.starts_with("after:")) {
            return (Some(mode.to_string()), None);
        }
        let (rel, other) = partition(mode, ':');
        let (vs, os) = (self.prio_rows(var), self.prio_rows(other));
        if vs.is_empty() {
            return (None, Some(format!("{} has no pop in the unforced compile (no web, or SpillObvious spilled it, or a split cut it before its pop): \
                                        `{}` needs its priority; `first` / `last` reach every web of the name", var, mode)));
        }
        if os.is_empty() {
            return (None, Some(format!("{} has no pop in the unforced compile, so there is no priority to put {} {}", other, var, rel)));
        }
        let (v, o) = (&self.rows[vs[0]], &self.rows[os[0]]);
        if v["cls"] != o["cls"] {
            return (None, Some(format!("{} is class {} and {} class {}: each class has its own list (Color colours the classes one after the other)",
                                       var, pyint(&v["cls"]), other, pyint(&o["cls"]))));
        }
        let (first, second) = if rel == "before" { (v, o) } else { (o, v) };
        let born = self.so_pass(first).filter(|&x| x != 0).unwrap_or(1);
        if i(&second["npass"]) < born {
            return (None, Some(format!("{} pops in pass {}, before {} exists (a piece of split round {}): no priority puts {} {} it",
                                       s(&second["name"]), i(&second["npass"]), s(&first["name"]), born, var, rel)));
        }
        if (i(&v["pop"]) < i(&o["pop"])) == (rel == "before") {
            return (Some("same".into()), None);
        }
        (Some((i(&o["prio"]) + if rel == "before" { 1 } else { -1 }).to_string()), None)
    }

    /// holder's coloured neighbour that took the register: (its row, the text), or the other reasons' text.
    fn holder(&self, gr: &Value, had: &Value, want: &str, var: &str) -> (Option<usize>, String) {
        let upto = self.rows.iter().filter(|r| r["gr"] == *gr && r["out"] == *had).last().map_or(self.rows.len() as i64 + 1, |r| i(&r["pop"]));
        for (k, r) in self.rows.iter().enumerate() {
            if i(&r["pop"]) >= upto || s(&r["out"]) != want || r["out"].is_null() {
                continue;
            }
            if r["choice"]["nbrs"].as_array().map_or(false, |a| a.iter().any(|n| n["gr"] == *gr)) {
                return (Some(k), format!("{} holds it (pop {}, coloured {}; it lists {} as a neighbour)", s(&r["name"]), i(&r["pop"]), want, var));
            }
        }
        if matches!(want, "eax" | "ecx" | "edx") {
            return (None, "no coloured neighbour has it: a call (eax ecx edx), a shift count (ecx), a division (eax edx) or an argument register in \
                           the web's range clobbers it".into());
        }
        (None, format!("no coloured neighbour has it: a fixed use of {} in the web's range", want))
    }

    fn prio_candidates(&self, regs: &Value) -> Value {
        let mut out = vec![];
        for (di, d) in regs.as_array().unwrap_or(&NO_ROWS).iter().enumerate() {
            let (f, v, reg) = (s(&d[0]), s(&d[1]), s(&d[2]));
            let (b, k) = partition(v, '#');
            let cols = self.colourings(b);
            if cols.is_empty() {
                continue;
            }
            let kk: usize = k.parse().unwrap_or(0);
            let ri = if !k.is_empty() && kk >= 1 && kk <= cols.len() { cols[kk - 1] } else { cols[0] };
            let r = &self.rows[ri];
            if s(&r["out"]) == reg || !self.prio_cls(r) {
                continue;
            }
            let rows = self.prio_rows(b);
            let pos = rows.iter().position(|&x| self.rows[x] == *r).unwrap_or(0);
            let vk = if rows.len() > 1 { format!("{}#{}", b, pos + 1) } else { b.to_string() };
            let (Some(hk), _) = self.holder(&r["gr"], &r["out"], reg, b) else { continue };
            let (hname, hpop) = (s(&self.rows[hk]["name"]), i(&self.rows[hk]["pop"]));
            if hname.chars().any(char::is_whitespace) || hname.is_empty() {
                continue; // (the Python reads the name back as one word)
            }
            let crow = self.rows.iter().find(|x| i(&x["pop"]) == hpop);
            let crows = self.prio_rows(hname);
            let cpos = crow.and_then(|c| crows.iter().position(|&x| self.rows[x] == *c));
            let c = match cpos {
                Some(p) if crows.len() > 1 => format!("{}#{}", hname, p + 1),
                _ => hname.to_string(),
            };
            let mode = format!("before:{}", c);
            let line = format!("prio {} {} {}", f, vk, mode);
            // (the line's fourth word is the mode: a FUNC or VAR with a blank would shift it, as in Python)
            let mode4 = line.split_whitespace().nth(3).unwrap_or("").to_string();
            let _ = mode;
            if !matches!(self.prio_resolve(&vk, &mode4).0.as_deref(), None | Some("same")) {
                out.push(json!([di, line]));
            }
        }
        json!(out)
    }

    fn reg_targets(&self, name: &str, fr: Option<&str>) -> Value {
        let cols = self.colourings(name);
        if cols.len() <= 1 {
            return json!([[name], ""]);
        }
        let ks: Vec<usize> = cols.iter().enumerate().filter(|(_, &r)| fr.map_or(true, |f| s(&self.rows[r]["out"]) == f)).map(|(k, _)| k + 1).collect();
        let which = if ks.is_empty() { "none".to_string() } else { format!("#{}", ks.iter().map(|k| k.to_string()).collect::<Vec<_>>().join(",#")) };
        json!([ks.iter().map(|k| format!("{}#{}", name, k)).collect::<Vec<_>>(),
               format!("{} webs named {} coloured ({}): the {} with {}", cols.len(), name,
                       cols.iter().map(|&r| s(&self.rows[r]["out"])).collect::<Vec<_>>().join(" "), which, fr.unwrap_or("None"))])
    }

    fn fp_candidates(&self) -> Value {
        let fields = self.f["_fields"].as_object();
        let mut k: HashMap<&str, i64> = HashMap::new();
        let mut out = vec![];
        for (ri, r) in self.rows.iter().enumerate() {
            let name = s(&r["name"]);
            if r["cls"] != 1 || rx!(r"^(?:_?_real@\w+|k\d+_\d+)$").is_match(name) {
                continue;
            }
            let c = *k.entry(name).and_modify(|x| *x += 1).or_insert(1);
            let nm = fields.and_then(|m| m.get(name)).map(s).unwrap_or(name);
            let nm = if c > 1 { format!("{}#{}", nm, c) } else { nm.to_string() };
            let on = fp_on(&r["out"]);
            let piece = on && s(&r["out"]).starts_with("GF") && self.so_pass(r).filter(|&x| x != 0).unwrap_or(1) > 1;
            if (!on || piece) && rx!(r"^t\d+$").is_match(name) {
                continue;
            }
            out.push(json!([nm, if on && !piece { "mem" } else { "st" }, ri]));
        }
        json!(out)
    }

    fn not_reached(&self, var: &str, missing: &Value) -> String {
        let (base, nth) = partition(var, '#');
        let rows: Vec<&Value> = self.rows.iter().filter(|r| named(r, base)).collect();
        let col: Vec<&&Value> = rows.iter().filter(|r| {
            let o = s(&r["out"]);
            !o.is_empty() && o != "spill/defer" && o != "uncolourable"
        }).collect();
        if !nth.is_empty() && !col.is_empty() && nth.parse::<usize>().map_or(false, |n| n > col.len()) {
            return format!("{} has {} colourings, not {}", base, col.len(), nth);
        }
        if !rows.is_empty() && col.is_empty() {
            let outs: BTreeSet<&str> = rows.iter().map(|r| Some(s(&r["out"])).filter(|o| !o.is_empty()).unwrap_or("?")).collect();
            return format!("{} has {} web(s), none coloured ({}): no ChoosePhysReg call to force{}", base, rows.len(),
                           outs.into_iter().collect::<Vec<_>>().join(", "),
                           if rows.iter().any(|r| r["out"] == "spill/defer") { format!("; `unspill {}` keeps a spilled or deferred one (section \"Constants\")", var) } else { String::new() });
        }
        if rows.is_empty() {
            if let Some(m) = missing.as_array().and_then(|a| a.iter().filter(|m| s(&m[0]) == base).last()) {
                return format!("{} has no web: {}", base, pyint(&m[2]));
            }
            let fname = pyint(&self.f["name"]);
            let fname = fname.as_str();
            if let Some(m) = rx!(r"^t(\d+)$").captures(base) {
                let want: i64 = m[1].parse().unwrap_or(0);
                let names: BTreeSet<&str> = self.rows.iter().map(|r| s(&r["name"])).filter(|n| rx!(r"^t\d+$").is_match(n)).collect();
                let mut near: Vec<&str> = names.into_iter().collect();
                near.sort_by_key(|x| ((x[1..].parse::<i64>().unwrap_or(0) - want).abs(), x.to_string()));
                near.truncate(8);
                return format!("no web named {} in {}: temp names are per source and per compile (an edit to the function, other flags or a forced \
                                choice upstream renumbers them), so this line was written for another compile; re-derive after editing (`--asm-vs \
                                ORIG --derive reg`, or the whole derive) instead of renaming by hand. The nearest temps with a web here: {}",
                               base, fname, if near.is_empty() { "none (no temp has a Color web)".to_string() } else { near.join(" ") });
            }
            return format!("no web named {} in {} (regs rows: {})", base, fname, self.rows.iter().take(24).map(|r| s(&r["name"])).collect::<Vec<_>>().join(" "));
        }
        "not seen in the forced compile (an earlier forced choice changed the splits?)".into()
    }
}

pub fn answer(inp: &Value) -> Result<Value, String> {
    let f = Fn_::new(&inp["fn"]);
    let none = inp["fn"].is_null();
    let st = |k: &str| s(&inp[k]);
    Ok(match s(&inp["op"]) {
        "colourings" => json!(f.colourings(st("name"))),
        "prio_rows" => json!(f.prio_rows(st("var"))),
        "fp_rows" => json!(f.fp_rows(st("var"))),
        "so_pass" => json!([inp["row"].as_u64().and_then(|k| f.rows.get(k as usize)).and_then(|r| f.so_pass(r))]),
        "spill_ordinals" => {
            let cls: Vec<Option<i64>> = inp["classes"].as_array().map(|a| a.iter().map(|x| x.as_i64()).collect()).unwrap_or_else(|| vec![Some(0), None]);
            f.spill_ordinals(&cls)
        }
        "fp_ordinals" => f.fp_ordinals(),
        "prio_resolve" => {
            let (v, w) = f.prio_resolve(st("var"), st("mode"));
            json!([v, w])
        }
        "prio_candidates" => f.prio_candidates(&inp["regs"]),
        "holder" => json!(if none { String::new() } else { f.holder(&inp["e"]["gr"], &inp["e"]["had"], s(&inp["e"]["want"]), s(&inp["e"]["var"])).1 }),
        "spilled_webs" => json!(if none || st("var").contains('#') { 0 } else { f.rows.iter().filter(|r| named(r, st("var")) && r["out"] == "spill/defer").count() }),
        "reg_targets" => f.reg_targets(st("name"), inp["fr"].as_str()),
        "fp_candidates" => f.fp_candidates(),
        "not_reached" => json!(if none { "the function was not register-allocated (not compiled, inlined away, or another name)".to_string() } else { f.not_reached(st("var"), &inp["missing"]) }),
        op => return Err(format!("regs: unknown op {}", op)),
    })
}
