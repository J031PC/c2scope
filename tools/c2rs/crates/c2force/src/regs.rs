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

    /// mixed_note (c2force.py): the skip line of a value whose regmap votes disagree.
    fn mixed_note(&self, var: &str, note: &str, searched: bool) -> String {
        // re.findall(r"(\w+)->(\w+):(\d+)", note)
        let w = |c: char| c.is_alphanumeric() || c == '_';
        let ch: Vec<char> = note.chars().collect();
        let mut votes: Vec<(String, String, String)> = vec![];
        let mut i = 0;
        while i < ch.len() {
            let mut j = i;
            while j < ch.len() && w(ch[j]) { j += 1; }
            let mut hit = None;
            // the regex backtracks on the first word's length; a match needs "->" right after some prefix end
            let mut e = j;
            while e > i {
                if e + 1 < ch.len() && ch[e] == '-' && ch[e + 1] == '>' {
                    let mut k = e + 2;
                    while k < ch.len() && w(ch[k]) { k += 1; }
                    // second word, backtracking to a ':' followed by digits
                    let mut q = k;
                    while q > e + 2 {
                        if q < ch.len() && ch[q] == ':' {
                            let mut d = q + 1;
                            while d < ch.len() && ch[d].is_numeric() { d += 1; }
                            if d > q + 1 {
                                hit = Some((e, q, d));
                                break;
                            }
                        }
                        q -= 1;
                    }
                    if hit.is_some() { break; }
                }
                e -= 1;
            }
            match hit {
                Some((e, q, d)) => {
                    votes.push((ch[i..e].iter().collect(), ch[e + 2..q].iter().collect(), ch[q + 1..d].iter().collect()));
                    i = d;
                }
                None => i += 1,
            }
        }
        let cols = self.colourings(var);
        let out = |k: usize| self.rows[cols[k]]["out"].as_str().unwrap_or("").to_string();
        if cols.is_empty() {
            return format!("{}; {} has no coloured web, so no `reg` line reaches it", note, var);
        }
        if cols.len() == 1 {
            return format!("{}; {} is one web ({}) whose uses want different registers: the original keeps it in two registers \
(two values, or a split at a call or a loop: `c2trace.py regs --why {}`, `rasim want`), or regmap \
paired some uses wrongly; no single `reg` line gives it", note, var, out(0), var);
        }
        let per: Vec<String> = votes.iter().map(|(fr, to, nv)| {
            let ks: Vec<String> = (0..cols.len()).filter(|k| out(*k) == *fr).map(|k| format!("#{}", k + 1)).collect();
            format!("{} ({}) wants {} ({} vote{})", if ks.is_empty() { "a web".to_string() } else { ks.join(",") }, fr, to, nv, if nv == "1" { "" } else { "s" })
        }).collect();
        format!("{}; {} has {} coloured webs ({}), and the votes differ per web: {}. A line for the whole name moves them \
all; `reg FUNC {}#k REG` moves the k-th colouring only{}", note, var, cols.len(),
            (0..cols.len()).map(|k| format!("#{} {}", k + 1, out(k))).collect::<Vec<_>>().join(" "), per.join("; "), var,
            if searched { format!(" (the derive's web search tries them next: `# {} web search`)", var) } else { " (no web search for this one: write the `#k` line by hand)".to_string() })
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

fn in_reg(out: &str) -> bool {
    !matches!(out, "spill/defer" | "uncolourable" | "?") && !out.starts_with("split")
}

fn or_dash(v: &[String]) -> String {
    if v.is_empty() { "-".to_string() } else { v.join(", ") }
}

impl<'a> Fn_<'a> {
    /// _spill_fates: the `-> reg` column of every class-0 row of var; VAR#k the k-th; with `grs` the rows of those
    /// (GLOBREG, web) pairs, else of those GLOBREGs.
    fn spill_fates(&self, var: &str, grs: Option<&[(Value, Value)]>) -> Vec<String> {
        let (b, k) = partition(var, '#');
        let mut rows: Vec<&Value> = self.rows.iter().filter(|r| named(r, b) && (r["cls"] == 0 || r["cls"].is_null())).collect();
        if let Some(grs) = grs {
            let exact: Vec<&Value> = rows.iter().copied().filter(|r| grs.iter().any(|(g, w)| *g == r["gr"] && *w == r["id"])).collect();
            rows = if exact.is_empty() { rows.into_iter().filter(|r| grs.iter().any(|(g, _)| *g == r["gr"])).collect() } else { exact };
        } else if !k.is_empty() {
            let k: usize = k.parse().unwrap_or(0);
            rows = if k >= 1 && k <= rows.len() { vec![rows[k - 1]] } else { vec![] };
        }
        rows.iter().map(|r| match s(&r["out"]) { "" => "?".to_string(), o => o.to_string() }).collect()
    }
    /// _fp_fates: the same for the x87 rows, a later pass's piece marked.
    fn fp_fates(&self, var: &str, grs: Option<&[Value]>) -> Vec<String> {
        let (b, k) = partition(var, '#');
        let mut rows = self.fp_rows(b);
        if let Some(grs) = grs {
            rows.retain(|&x| grs.contains(&self.rows[x]["gr"]));
        } else if !k.is_empty() {
            let k: usize = k.parse().unwrap_or(0);
            rows = if k >= 1 && k <= rows.len() { vec![rows[k - 1]] } else { vec![] };
        }
        rows.iter().map(|&x| {
            let r = &self.rows[x];
            let o = match s(&r["out"]) { "" => "?", o => o };
            match self.so_pass(r) {
                Some(p) if p > 1 => format!("{} (a piece of pass {})", o, p),
                _ => o.to_string(),
            }
        }).collect()
    }
}

/// report_spill / report_fpreg (c2force.py): the report line of one `spill` / `unspill` / `fpreg` directive, and
/// what it counts as. IN: fn (the unforced compile's report), fn1 (the forced one's), d [func, var, word], echo
/// (the DLL's echo word | null), es (the directive's events), and what only Python knows: seen (SpillObvious's
/// looks at the name), nrtext (not_reached's text), ins (the fpreg insert number | "?"), fpcolor, missing.
/// -> {"lines", "count" (a key | null), "dead", "partly"}
fn report(inp: &Value, fp: bool) -> Value {
    let (f0, f1) = (Fn_::new(&inp["fn"]), Fn_::new(&inp["fn1"]));
    let (func, var, w) = (s(&inp["d"][0]), s(&inp["d"][1]), s(&inp["d"][2]));
    let mut head = if fp { format!("  fpreg {:<12} {:<4}", var, w) } else { format!("  {} {:<17}", w, var) };
    let res = |line: String, count: &str, dead: bool, partly: bool| json!({"lines": [line], "count": count, "dead": dead, "partly": partly});
    if matches!(s(&inp["echo"]), "unsupported" | "bad") {
        return res(head + " BAD directive (the DLL could not read it)", "bad", true, false);
    }
    static NONE: Vec<Value> = Vec::new();
    let es = inp["es"].as_array().unwrap_or(&NONE);
    let (b, nth) = partition(var, '#');
    let nthn: usize = nth.parse().unwrap_or(0);
    if fp {
        if es.is_empty() {
            let nr = f0.fp_rows(b).len();
            let why = if !nth.is_empty() && nr > 0 && nthn > nr {
                format!("{} has {} x87 web(s) in the regs report, not #{}", b, nr, nth)
            } else if !nth.is_empty() && nr > 0 {
                format!("web #{} of {} (insert {}) was not inserted in the forced compile (an earlier forced choice changed the splits?)", nth, b, pyint(&inp["ins"]))
            } else {
                let row = f0.fp_row(b);
                let miss = inp["missing"].as_array().and_then(|a| a.iter().rev().find(|m| s(&m[0]) == row));
                format!("no x87 web named {} went through {} ({})", b,
                        if inp["fpcolor"].as_bool().unwrap_or(false) { "FPColor's list" } else { "Color's class 1 (SpillObvious)" },
                        match miss { Some(m) => format!("{} has no web: {}", b, s(&m[2])), None => format!("not an x87 value of {}", func) })
            };
            return res(head + " not reached: " + &why, "not reached", true, false);
        }
        let was = f0.fp_fates(var, None);
        let grs: Vec<Value> = es.iter().map(|e| e["gr"].clone()).collect();
        let now = if var.contains('#') { f1.fp_fates(b, Some(&grs)) } else { f1.fp_fates(var, None) };
        let onv = |x: &String| fp_on(&json!(x));
        let on = now.iter().any(onv);
        let ok = if w == "st" { on } else { !on };
        let color = es.iter().any(|e| super::flow_truthy(&e["color"]));
        let pieces = es.iter().map(|e| format!("web {:x} prio {} benefit {}", i(&e["web"]), i(&e["prio"]), i(&e["ben"]))).collect::<Vec<_>>().join(", ");
        if ok && w == "st" && !now.iter().all(onv) {
            return res(format!("{} PARTLY   ({}): on the stack in part, split by c2 ({}); unforced: {}; forced: {}", head, pieces,
                if color { "at a call that kills GF0..GF7: OrderGlobregs; where coloured values and temporaries reach K = 8: InsertSplitPoints" }
                else { "at a call: FPInitialRegPressure; where its lifetime does not nest with the webs coloured before it: FPCheckColorability" },
                or_dash(&was), now.join(", ")), "partly", false, true);
        } else if ok {
            return res(format!("{} applied  ({}); unforced: {}; forced: {}", head, pieces, or_dash(&was), or_dash(&now)), "applied", false, false);
        }
        return res(format!("{} REFUSED  ({}): {}: forced {}", head, pieces,
            if color {
                if w == "st" { "Color kept it off the stack (popped first, its GF set was empty or InsertSplitPoints cut it: a killing call, or temporaries alone at K = 8; or SpillObvious dropped a one-reference web)" } else { "a piece kept a GF register" }
            } else { "FPCheckColorability kept it off the stack (its lifetime does not nest with the webs coloured before it, or the stack is 8 deep)" },
            or_dash(&now)), "refused", true, false);
    }
    let was = f0.spill_fates(var, None);
    let grs: Vec<(Value, Value)> = es.iter().map(|e| (e["gr"].clone(), e["web"].clone())).collect();
    let now = if var.contains('#') { f1.spill_fates(var, Some(&grs)) } else { f1.spill_fates(var, None) };
    if es.is_empty() {
        let nr = f0.spill_fates(b, None).len();
        let why = if !nth.is_empty() && nr > 0 && nthn > nr {
            let n = inp["seen"].as_u64().unwrap_or(0) as usize;
            let unrowed = if n <= nr { String::new() } else {
                format!("; SpillObvious looked at {} web(s) of {}: {} of them have no regs row (no pop: a web cut into pieces before it, as InsertSplitPoints does), so no #k (`spill {}` without #k reaches them too)", n, b, n - nr, b)
            };
            format!("{} has {} web(s) in the regs report, not #{}{}", b, nr, nth, unrowed)
        } else if !nth.is_empty() && nr > 0 {
            format!("web #{} of {} was not looked at by SpillObvious in the forced compile", nth, b)
        } else {
            format!("no web named {} went through SpillObvious ({})", var, s(&inp["nrtext"]))
        };
        return res(head + " not reached: " + &why, "not reached", true, false);
    }
    let pieces = es.iter().map(|e| format!("web {:x} nrefs {} benefit {}", i(&e["web"]), i(&e["nrefs"]), i(&e["ben"]))).collect::<Vec<_>>().join(", ");
    let inreg: Vec<String> = now.iter().filter(|x| in_reg(x)).cloned().collect();
    if w == "unspill" {
        head = format!("  unspill {:<15}", var);
        if es.iter().all(|e| super::flow_truthy(&e["kept"])) {
            return res(format!("{} applied  ({}): benefit already positive, not spilled unforced (the compiler's own choice): {}", head, pieces, or_dash(&now)), "applied", false, false);
        } else if !now.is_empty() && inreg.len() == now.len() {
            return res(format!("{} applied  ({}; forced to benefit 1): in a register; unforced: {}; forced: {}", head, pieces, or_dash(&was), now.join(", ")), "applied", false, false);
        } else if !inreg.is_empty() {
            return res(format!("{} PARTLY   ({}; forced to benefit 1): {} of {} web(s) got a register; unforced: {}; forced: {}", head, pieces, inreg.len(), now.len(), or_dash(&was), now.join(", ")), "partly", false, true);
        }
        return res(format!("{} REFUSED  ({}; forced to benefit 1): no register: Color found none free over the web's range (uncolourable, its pieces spilled); forced: {}", head, pieces, or_dash(&now)), "refused", true, false);
    }
    if !was.iter().any(|x| in_reg(x)) {
        res(format!("{} applied  ({}): already in memory unforced (the compiler's own choice)", head, pieces), "applied", false, false)
    } else if inreg.is_empty() {
        res(format!("{} applied  ({}): in memory; unforced: {}; forced: {}", head, pieces, or_dash(&was),
                    if now.is_empty() { "spilled before the priority list".to_string() } else { now.join(", ") }), "applied", false, false)
    } else {
        res(format!("{} PARTLY   ({}): a piece kept a register ({}); unforced: {}; forced: {}", head, pieces, inreg.join(", "), or_dash(&was), now.join(", ")), "partly", false, true)
    }
}

/// report_prio (c2force.py): the report line of one `prio` directive. IN as report_spill's, d = [func, var, "prio",
/// mode], es the prio events.
fn report_prio(inp: &Value) -> Value {
    let (f0, f1) = (Fn_::new(&inp["fn"]), Fn_::new(&inp["fn1"]));
    let (var, mode) = (s(&inp["d"][1]), s(&inp["d"][3]));
    let head = format!("  prio {:<14} {:<10}", var, mode);
    let res = |line: String, count: &str, dead: bool| json!({"lines": [line], "count": count, "dead": dead, "partly": false});
    if matches!(s(&inp["echo"]), "unsupported" | "bad") {
        return res(head + " BAD directive (the DLL could not read it)", "bad", true);
    }
    let (val, why) = f0.prio_resolve(var, mode);
    let Some(val) = val else { return res(head + " REFUSED  " + &why.unwrap_or_default(), "refused", true) };
    static NONE: Vec<Value> = Vec::new();
    let es = inp["es"].as_array().unwrap_or(&NONE);
    let (b, nth) = partition(var, '#');
    if es.is_empty() {
        let nr = f0.prio_rows(b).len();
        let nthn: usize = nth.parse().unwrap_or(0);
        let why = if !nth.is_empty() && nr > 0 && nthn > nr {
            let n = inp["seen"].as_u64().unwrap_or(0) as usize;
            let unrowed = if n <= nr { String::new() } else {
                format!("; SpillObvious looked at {} web(s) of {}: {} of them have no regs row (no pop: a web cut into pieces before it, as InsertSplitPoints does), so no #k (`spill {}` without #k reaches them too)", n, b, n - nr, b)
            };
            format!("{} has {} row(s) in the regs report, not #{}{}", b, nr, nth, unrowed)
        } else if !nth.is_empty() && nr > 0 {
            format!("web #{} of {} was not looked at by SpillObvious in the forced compile", nth, b)
        } else {
            format!("no web named {} went through SpillObvious ({})", var, s(&inp["nrtext"]))
        };
        return res(head + " not reached: " + &why, "not reached", true);
    }
    let rows0: Vec<&Value> = f0.prio_rows(var).into_iter().map(|x| &f0.rows[x]).collect();
    let mut rows1: Vec<&Value> = f1.prio_rows(b).into_iter().map(|x| &f1.rows[x])
        .filter(|r| es.iter().any(|e| e["gr"] == r["gr"] && e["web"] == r["id"])).collect();
    if rows1.is_empty() {
        rows1 = f1.prio_rows(var).into_iter().map(|x| &f1.rows[x]).collect();
    }
    let pieces = es.iter().map(|e| format!("web {:x} prio {} -> {}", i(&e["web"]), i(&e["was"]), i(&e["prio"]))).collect::<Vec<_>>().join(", ");
    let cls = rows0.first().or(rows1.first()).map(|r| r["cls"].clone()).unwrap_or(Value::Null);
    let order = |f: &Fn_| -> Vec<(Value, Value)> { f.rows.iter().filter(|r| r["cls"] == cls).map(|r| (r["name"].clone(), r["npass"].clone())).collect() };
    let pop = |rows: &[&Value]| rows.first().map_or("no pop".to_string(), |r| format!("pop {}", i(&r["pop"])));
    let regs = |rows: &[&Value]| if rows.is_empty() { "-".to_string() } else {
        rows.iter().map(|r| match s(&r["out"]) { "" => "?".to_string(), o => o.to_string() }).collect::<Vec<_>>().join(", ")
    };
    let (p0, p1, regs0, regs1) = (pop(&rows0), pop(&rows1), regs(&rows0), regs(&rows1));
    if val == "same" || (order(&f0) == order(&f1) && es.iter().all(|e| e["was"] == e["prio"])) {
        return res(format!("{} applied  ({}): the unforced order already has it (the compiler's own choice); {}", head, pieces, p0), "applied", false);
    }
    let ben_le0 = |r: &&Value| r.get("ben").map_or(false, |b| !b.is_null() && b.as_f64().unwrap_or(1.0) <= 0.0);
    let mut held = if mode.starts_with("before:") || mode.starts_with("after:") {
        let os1 = f1.prio_rows(partition(mode, ':').1);
        !rows1.is_empty() && !os1.is_empty() && ((i(&rows1[0]["pop"]) < i(&f1.rows[os1[0]]["pop"])) == mode.starts_with("before:"))
    } else {
        rows1.iter().any(|r| !r["prio"].is_null() && r["prio"] == es[0]["prio"])
    };
    if held && !rows1.is_empty() && !rows1.iter().any(|r| r["out"].is_string() && in_reg(s(&r["out"]))) && rows1.iter().all(ben_le0) {
        held = false;
    }
    if held {
        return res(format!("{} applied  ({}): {} -> {}; registers {} -> {}", head, pieces, p0, p1, regs0, regs1), "applied", false);
    }
    let why = if rows1.is_empty() {
        "no pop in the forced compile: SpillObvious spilled it (fewer than 2 references) or a split cut it first"
    } else if rows1.iter().any(ben_le0) {
        "its benefit is not positive: the pop sends it to SpillOrDefer (deferred, then spilled or cut; the deferred tail is ordered by benefit, InsertByBenefit copies a neighbour's prio), whatever its place: `unspill` gives it a benefit"
    } else {
        "c2 re-queued it at another priority (BetterToDefer: a foldable def pops after its components, at min(component prio) - 1), or RestrictToReg pinned it to the head"
    };
    res(format!("{} REFUSED  ({}): set, but c2's own step overrides the order: {}; {} -> {}; registers {} -> {}", head, pieces, why, p0, p1, regs0, regs1), "refused", false)
}

/// report_riscify, report_dest and the swap rows of report_swaps (c2force.py): they read only the events.
/// riscify: d [func, K, "riscify", reg], rnames [[bit, name]]; dest: d [func, K, "dest", n], cands (the function's
/// candidates), ops {hex opcode: name}, listing; swap: d [func, K], ops {opcode: name}.
fn report_plain(inp: &Value, op: &str) -> Value {
    static NONE: Vec<Value> = Vec::new();
    let es = inp["es"].as_array().unwrap_or(&NONE);
    let d = &inp["d"];
    let func = s(&d[0]);
    let kk = i(&d[1]);
    let bad = matches!(s(&inp["echo"]), "unsupported" | "bad");
    let out = |lines: Vec<String>, count: Option<&str>, dead: bool| json!({"lines": lines, "count": count, "dead": dead, "partly": false});
    let opname = |o: &Value| inp["ops"][i(o).to_string()].as_str().map_or(format!("op{:x}", i(o)), |x| x.to_string());
    match op {
        "report_riscify" => {
            let head = format!("  riscify {:<10} {:<5}", format!("call {}", kk), s(&d[3]));
            if bad {
                return out(vec![head + " BAD directive (the DLL could not read it)"], Some("bad"), true);
            }
            let Some(e) = es.first() else {
                return out(vec![format!("{} not reached: {} has no GetReg call {} (Riscify asks GetReg once per candidate instruction: `c2trace.py scratch --func ...` lists them as R rows; /O2 or /Ot only, cl 13.10)", head, func, kk)], Some("not reached"), true);
            };
            let busy: Vec<&str> = inp["rnames"].as_array().unwrap_or(&NONE).iter().filter(|x| i(&x[0]) != 0 && (i(&e["busy"]) >> i(&x[0])) & 1 == 1).map(|x| s(&x[1])).collect();
            let busy = if busy.is_empty() { "-".to_string() } else { busy.join(",") };
            match s(&e["what"]) {
                "same" => out(vec![format!("{} applied  (busy {}): already {} (the compiler's own choice)", head, busy, pyint(&e["got"]))], Some("applied"), false),
                "applied" => out(vec![format!("{} applied  (busy {}, cursor entry {}): {} -> {}{}", head, busy, i(&e["cur"]), pyint(&e["got"]), pyint(&e["to"]),
                    if e["to"] == "none" { "; the instruction is not split".to_string() } else { format!("; the cursor moves to {}'s entry, as GetReg sets it (later calls in the walk follow)", pyint(&e["to"])) })], Some("applied"), false),
                _ => out(vec![format!("{} REFUSED  (busy {}): kept {}; {}", head, busy, pyint(&e["got"]), pyint(&e["why"]))], Some("refused"), true),
            }
        }
        "report_dest" => {
            let listing = inp["listing"].as_bool().unwrap_or(false);
            let n = pyint(&d[3]);
            let head = format!("  dest {:<14}", if listing { "list".to_string() } else { format!("{} source {}", kk, n) });
            let cs = inp["cands"].as_array().unwrap_or(&NONE);
            let name = |c: &Value, k: i64| -> String { c["src"].as_array().and_then(|a| if k >= 1 { a.get(k as usize - 1) } else { a.last() }).map_or("?".to_string(), |x| pyint(x)) };
            let text = |c: &Value| format!("{} line {}: {}, {}", opname(&c["op"]), i(&c["line"]), name(c, 1), name(c, 2));
            if bad {
                return out(vec![head + " BAD directive (the DLL could not read it)"], Some("bad"), true);
            }
            if es.is_empty() {
                let mut lines = vec![format!("{}{}{}", head, if listing { format!(" {} candidate(s) in {}", cs.len(), func) } else { format!(" not reached: {} has {} candidate(s)", func, cs.len()) }, if cs.is_empty() { "" } else { ":" })];
                for c in cs {
                    lines.push(format!("    K {:<3} {}; source {} ({}) is overwritten", i(&c["k"]), text(c), i(&c["dest"]), name(c, i(&c["dest"]))));
                }
                return out(lines, if listing { None } else { Some("not reached") }, true);
            }
            let c = cs.iter().rev().find(|c| i(&c["k"]) == kk);
            let t = c.map_or(String::new(), |c| text(c));
            let ni: i64 = n.parse().unwrap_or(0);
            let mut lines = vec![];
            for e in es {
                lines.push(match s(&e["what"]) {
                    "applied" => format!("{} applied  {}: {} is overwritten instead of {}{}", head, t, c.map_or("?".to_string(), |c| name(c, ni)), c.map_or("?".to_string(), |c| name(c, 3 - ni)),
                                         if super::flow_truthy(&e["copy"]) { " (through a copy, as c2 does for a variable)" } else { "" }),
                    "same" => format!("{} same     {}: c2 overwrites that source already", head, t),
                    _ => format!("{} REFUSED  {}: {}", head, t, pyint(&e["why"])),
                });
            }
            if es.iter().all(|e| e["what"] == "refused") {
                out(lines, Some("refused"), true)
            } else {
                out(lines, Some(if es.iter().any(|e| e["what"] == "applied") { "applied" } else { "same" }), false)
            }
        }
        _ => {
            let head = format!("  swap {:<14}", format!("sort {}", kk));
            if bad {
                return out(vec![head + " BAD directive (the DLL could not read it)"], Some("bad"), true);
            }
            if es.is_empty() {
                return out(vec![format!("{} not reached: {} has no operand sort {} (`symkeys.py sites` numbers them)", head, func, kk)], Some("not reached"), true);
            }
            let lines: Vec<String> = es.iter().map(|e| {
                if e["what"] == "applied" {
                    format!("{} applied  {} ({} operands{}): the first two the other way round", head, opname(&e["op"]), i(&e["n"]), if super::flow_truthy(&e["x87"]) { ", x87" } else { "" })
                } else {
                    format!("{} REFUSED  {} ({} operands): {}", head, opname(&e["op"]), i(&e["n"]), pyint(&e["why"]))
                }
            }).collect();
            if es.iter().all(|e| e["what"] == "refused") { out(lines, Some("refused"), true) } else { out(lines, Some("applied"), false) }
        }
    }
}

/// The `reg` rows of c2force.py's report (x86): IN fn (the unforced compile's report), fn1 (the forced one's), dirs
/// [[func, var, reg]], echo / evs per directive, fname, ebpw [text | null] (the frame-pointer note, Python's),
/// missing (c2regs.missing of fn), unspill [var] (names an unspill line covers).
/// -> [{"lines", "count", "dead"}]
fn report_regs(inp: &Value) -> Value {
    let (f0, f1) = (Fn_::new(&inp["fn"]), Fn_::new(&inp["fn1"]));
    let (none0, none1) = (inp["fn"].is_null(), inp["fn1"].is_null());
    let fname = s(&inp["fname"]);
    static NONE: Vec<Value> = Vec::new();
    let mut out = vec![];
    for (k, d) in inp["dirs"].as_array().unwrap_or(&NONE).iter().enumerate() {
        let (f, v, r) = (s(&d[0]), s(&d[1]), s(&d[2]));
        let es = inp["evs"][k].as_array().unwrap_or(&NONE);
        let head = format!("  reg {:<12} {:<6}", v, r);
        if matches!(s(&inp["echo"][k]), "unsupported" | "bad") {
            out.push(json!({"lines": [head + " BAD directive (the DLL could not read it)"], "count": "bad", "dead": true}));
            continue;
        }
        let ebpw = inp["ebpw"][k].as_str().filter(|x| !x.is_empty());
        let mine = f == fname && !none0;
        let mut lines = vec![];
        if es.is_empty() {
            lines.push(format!("{} not reached: {}", head, if mine { f0.not_reached(v, &inp["missing"]) } else { "the function was not register-allocated (not compiled, inlined away, or another name)".to_string() }));
            lines.extend(ebpw.map(|x| x.to_string()));
            out.push(json!({"lines": lines, "count": "not reached", "dead": true}));
            continue;
        }
        for e in es {
            let (web, nth, had) = (i(&e["web"]), i(&e["nth"]), pyint(&e["had"]));
            lines.push(match s(&e["what"]) {
                "applied" => format!("{} applied  web {:x} (colouring #{}): {} -> {}", head, web, nth, had, pyint(&e["want"])),
                "same" => format!("{} applied  web {:x} (colouring #{}): already {} (the compiler's own choice)", head, web, nth, had),
                _ => {
                    let mut why = s(&e["why"]).to_string();
                    if why.starts_with("interferes") {
                        why = format!("interferes: {}", if none1 { String::new() } else { f1.holder(&e["gr"], &e["had"], s(&e["want"]), s(&e["var"])).1 });
                    }
                    format!("{} REFUSED  web {:x} (colouring #{}): kept {}; {}; avail {}", head, web, nth, had, why,
                            e["avail"].as_array().unwrap_or(&NONE).iter().map(s).collect::<Vec<_>>().join(","))
                }
            });
        }
        lines.extend(ebpw.map(|x| x.to_string()));
        let sd = if !mine || v.contains('#') { 0 } else { f0.rows.iter().filter(|r| named(r, v) && r["out"] == "spill/defer").count() };
        if sd > 0 && !inp["unspill"].as_array().unwrap_or(&NONE).iter().any(|x| s(x) == v) {
            lines.push(format!("      ({}: {} more web(s) of that name {} spilled or deferred (benefit <= 0): no ChoosePhysReg call, so this line does not reach {}; `unspill {}` gives such a web the least positive benefit)",
                               v, sd, if sd == 1 { "was" } else { "were" }, if sd == 1 { "it" } else { "them" }, v));
        }
        let refused = es.iter().all(|e| e["what"] == "refused");
        out.push(json!({"lines": lines, "count": if refused { "refused" } else { "applied" }, "dead": refused}));
    }
    json!(out)
}

/// inherits (c2force.py): the chain of IL names a temp's register comes from (a destination that takes its source's
/// register), source by source to the first value in `colour`. IN final [line], var, colour [regs name], depth.
fn inherits(inp: &Value) -> Value {
    static NONE: Vec<Value> = Vec::new();
    let opreg = rx!(r"\b(e[abcd]x|e[sd]i|ebp|[abcd][lhx]|[sd]i|bp|xmm[0-7][sdl]?|mm[0-7]|ST\(\d\))=([^\s:\]]+):");
    let wide = |r: &str| -> String {
        let r = r.to_lowercase();
        if r.starts_with("xmm") {
            return r.chars().take(4).collect();
        }
        match r.as_str() {
            "al" | "ah" | "ax" => "eax", "bl" | "bh" | "bx" => "ebx", "cl" | "ch" | "cx" => "ecx", "dl" | "dh" | "dx" => "edx",
            "si" => "esi", "di" => "edi", "bp" => "ebp", o => return o.to_string(),
        }.to_string()
    };
    let regs_name = |n: &str| -> String {
        if let Some(t) = n.strip_prefix('_') {
            return t.to_string();
        }
        match rx!(r"^s(\d+)$").captures(n) { Some(m) => format!("local{}", &m[1]), None => n.to_string() }
    };
    let colour: BTreeSet<&str> = inp["colour"].as_array().unwrap_or(&NONE).iter().map(s).collect();
    let fin = inp["final"].as_array().unwrap_or(&NONE);
    let mut chain: Vec<String> = vec![];
    let mut cur = s(&inp["var"]).to_string();
    for _ in 0..inp["depth"].as_i64().unwrap_or(6) {
        let mut nxt = None;
        for ln in fin.iter().map(s) {
            if !ln.starts_with("I ") {
                continue;
            }
            let Some((_, rest)) = ln.split_once('|') else { continue };
            let Some((dst, src)) = rest.split_once("<-") else { continue };
            let Some(d) = opreg.captures_iter(dst).find(|m| m[2] == cur) else { continue };
            let dw = wide(&d[1]);
            if let Some(m) = opreg.captures_iter(src).find(|m| wide(&m[1]) == dw && m[2] != cur) {
                nxt = Some(m[2].to_string());
                break;
            }
        }
        let Some(n) = nxt else { break };
        if chain.contains(&n) {
            break;
        }
        chain.push(n.clone());
        if colour.contains(regs_name(&n).as_str()) {
            return json!(chain);
        }
        cur = n;
    }
    json!([])
}

pub fn answer(inp: &Value) -> Result<Value, String> {
    match s(&inp["op"]) {
        "inherits" => return Ok(inherits(inp)),
        "report_regs" => return Ok(report_regs(inp)),
        "report_prio" => return Ok(report_prio(inp)),
        op @ ("report_riscify" | "report_dest" | "report_swap") => return Ok(report_plain(inp, op)),
        "report_spill" => return Ok(report(inp, false)),
        "report_fpreg" => return Ok(report(inp, true)),
        _ => {}
    }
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
        "mixed_note" => json!(f.mixed_note(st("name"), st("note"), inp["searched"].as_bool().unwrap_or(false))),
        "not_reached" => json!(if none { "the function was not register-allocated (not compiled, inlined away, or another name)".to_string() } else { f.not_reached(st("var"), &inp["missing"]) }),
        op => return Err(format!("regs: unknown op {}", op)),
    })
}
