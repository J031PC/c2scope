//! tools/opsites.py `analyse`: per pass-2 operand sort of a function, the original's order against ours.

use crate::column::{block_starts, globals_of_listing, reg_of, run_column, rx, split_ins, Ctx, Ins, Site, COPY};
use crate::vals::{Node, Vals, V};
use indexmap::IndexMap;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use symkeys::engine::Model;
use symkeys::model::{Cls, Op, Sort};

/// A verdict. Every use matches on all of them.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum Status {
    Unknown,
    Fixed,
    Nary,
    Forced,
    Gone,
    Ambiguous,
    Equal,
    Hidden,
    Memory,
    Either,
    Unpaired,
    Same,
    Swap,
    Part,
}

impl Status {
    pub fn name(self) -> &'static str {
        match self {
            Status::Unknown => "?",
            Status::Fixed => "fixed",
            Status::Nary => "n-ary",
            Status::Forced => "forced",
            Status::Gone => "gone",
            Status::Ambiguous => "ambiguous",
            Status::Equal => "equal",
            Status::Hidden => "hidden",
            Status::Memory => "memory",
            Status::Either => "either",
            Status::Unpaired => "unpaired",
            Status::Same => "same",
            Status::Swap => "swap",
            Status::Part => "part",
        }
    }
    /// Counted as compared (or as nothing to compare) in the tally.
    pub fn settled(self) -> bool {
        match self {
            Status::Same | Status::Swap | Status::Fixed | Status::Either => true,
            Status::Unknown | Status::Nary | Status::Forced | Status::Gone | Status::Ambiguous | Status::Equal | Status::Hidden
            | Status::Memory | Status::Unpaired | Status::Part => false,
        }
    }
}

/// A site of one of the two columns: column (0 ours, 1 the original's), from the scaled-address list, index.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SRef {
    pub col: u8,
    pub extra: bool,
    pub i: usize,
}

pub struct Rec {
    /// index into Func::sorts
    pub si: usize,
    /// the sort's event index
    pub idx: usize,
    pub ptr: Option<u64>,
    pub status: Status,
    pub why: String,
    pub want: Option<Vec<usize>>,
    pub ours: Option<SRef>,
    pub theirs: Option<SRef>,
    pub order: Option<Vec<usize>>,
    pub loose: Option<String>,
    pub chain: Option<Vec<Option<u64>>>,
    pub inner: Option<Vec<Option<usize>>>,
}

pub struct Listing {
    pub off: i128,
    pub mn: String,
    pub ops: String,
    pub lops: String,
    pub ir: bool,
    pub mr: bool,
}

pub struct Input<'a> {
    pub listing: Vec<Listing>,
    pub final_: Vec<String>,
    pub codegen: Vec<String>,
    pub lowered: Vec<String>,
    pub ptrs: Vec<Option<u64>>,
    pub orig: Vec<(String, String)>,
    pub orig_addrs: Option<Vec<i128>>,
    pub ctx: Ctx,
    pub m: &'a Model<'a>,
}

pub struct Analysis {
    pub vals: Vals,
    pub sites: [Vec<Site>; 2],
    pub extra: [Vec<Site>; 2],
    pub recs: Vec<Rec>,
}

impl Analysis {
    pub fn site(&self, r: SRef) -> &Site {
        if r.extra {
            &self.extra[r.col as usize][r.i]
        } else {
            &self.sites[r.col as usize][r.i]
        }
    }
}

pub const EITHER_INT: &str = "a load operand: codegen loads it into the destination whatever the sort, the code is the same for both orders";
pub const EITHER: &str = "a variable and a load through a pointer: this compiler loads the variable first whatever the sort, the code is \
                          the same for both orders";

const CONST_KINDS: [i64; 3] = [7, 8, 9];
const WRITEBACK: [&str; 7] = ["addps", "mulps", "addpd", "mulpd", "andps", "orps", "xorps"];

fn sort_fam(opn: &str) -> &'static [&'static str] {
    match opn {
        "OPADD" => &["add"],
        "OPMUL" => &["mul"],
        "OPAND" => &["and"],
        "OPOR" => &["or"],
        "OPXOR" => &["xor"],
        "OPEQ" | "OPNE" => &["cmp"],
        "OPINTRINSIC" => &["add", "mul", "and", "or", "xor", "cmp", "min", "max", "avg"],
        _ => &[],
    }
}

/// One `I` line of an IL dump: tuple pointer, mnemonic (lower case), the line.
pub struct Il {
    pub p: u64,
    pub m: String,
    pub t: String,
}

impl Il {
    /// The line's third word as written (`OPADD`, `mov`).
    fn op(&self) -> &str {
        self.t.split_whitespace().nth(2).unwrap_or("")
    }
}

pub fn il_instrs(lines: &[String]) -> Vec<Il> {
    let mut out = vec![];
    for ln in lines {
        if ln.starts_with("I ") {
            let p: Vec<&str> = ln.split_whitespace().collect();
            if p.len() >= 3 {
                if let Ok(x) = u64::from_str_radix(p[1], 16) {
                    out.push(Il { p: x, m: p[2].to_lowercase(), t: ln.clone() });
                }
            }
        }
    }
    out
}

fn il_name() -> &'static Regex {
    rx!(r"(?:^|\s)(?:[\w.()]+=)?([^\s\[\]:=()]+):[0-9a-f]+")
}

fn mem_ops() -> &'static Regex {
    rx!(r"\[[^\]]*\]:[0-9a-f]+")
}

/// The part of an IL line between `|` and `;` when it has an arrow.
fn il_body(line: Option<&str>) -> Option<(&str, &str)> {
    let line = line?;
    let (_, b) = line.split_once('|')?;
    let body = b.split(';').next().unwrap_or("");
    body.split_once("<-")
}

/// The first destination name of an IL line (`t76`, `a$1`), or None.
pub fn il_dst(line: Option<&str>) -> Option<String> {
    let (d, _) = il_body(line)?;
    let d = mem_ops().replace_all(d, " ");
    il_name().captures(&d).map(|c| c[1].to_string())
}

/// Source names of an IL line (memory operands left out).
pub fn il_srcs(line: Option<&str>) -> Vec<String> {
    let Some((_, s)) = il_body(line) else { return vec![] };
    let s = mem_ops().replace_all(s, " ");
    il_name().captures_iter(&s).map(|c| c[1].to_string()).collect()
}

/// `x = x op y` in the codegen IL: the destination is one of the operands.
fn forced(line: Option<&str>) -> bool {
    let Some((d, s)) = il_body(line) else { return false };
    let Some(dn) = il_name().captures(d).map(|c| c[1].to_string()) else { return false };
    let s = mem_ops().replace_all(s, " ");
    let found = il_name().captures_iter(&s).any(|c| c[1] == dn);
    found
}

fn is_temp(n: &str) -> bool {
    rx!(r"^t\d+$").is_match(n)
}

pub fn nonconst(e: &Sort) -> Vec<usize> {
    (0..e.ops.len()).filter(|&i| !CONST_KINDS.contains(&e.ops[i].kind)).collect()
}

/// {listing index: final IL index} by mnemonic (pseudo-ops `_x` and pads left out).
fn align_final(fin: &[Il], listing: &[Listing]) -> BTreeMap<usize, usize> {
    let pseudo = |m: &str| -> Option<&'static str> {
        match m {
            "_imul2" => Some("imul"),
            "_epop" => Some("pop"),
            _ => None,
        }
    };
    let fi: Vec<(usize, String)> = fin.iter().enumerate().filter(|(_, x)| !x.m.starts_with('_') || pseudo(&x.m).is_some())
        .map(|(j, x)| (j, pseudo(&x.m).map(|s| s.to_string()).unwrap_or_else(|| x.m.clone()))).collect();
    let li: Vec<(usize, String)> = listing.iter().enumerate().map(|(k, r)| (k, r.mn.to_lowercase())).filter(|(_, m)| m != "npad" && m != "db").collect();
    let key = |m: &str| -> String {
        match m {
            "repe" | "repne" | "repz" | "repnz" => "rep".to_string(),
            _ => m.to_string(),
        }
    };
    let fdst = |t: &str| -> String {
        let body = t.splitn(2, '|').last().unwrap_or("").split(';').next().unwrap_or("");
        let Some((d, _)) = body.split_once("<-") else { return String::new() };
        match rx!(r"^\s*(\w+)=").captures(d) {
            Some(c) => reg_of(&c[1]).map(|r| r.0.clone()).unwrap_or_default(),
            None => String::new(),
        }
    };
    let ldst = |r: &Listing| -> String {
        let o = r.ops.split(',').next().unwrap_or("").trim().to_lowercase();
        reg_of(&o).map(|r| r.0.clone()).unwrap_or_default()
    };
    let run = |fk: &[String], lk: &[String]| -> BTreeMap<usize, usize> {
        let (a, b) = metrics::intern(fk, lk);
        let mut out = BTreeMap::new();
        for (tag, i1, i2, j1, _j2) in metrics::opcodes(&a, &b) {
            if tag == metrics::Tag::Equal {
                for d in 0..(i2 - i1) {
                    out.insert(li[j1 + d].0, fi[i1 + d].0);
                }
            }
        }
        out
    };
    let fk: Vec<String> = fi.iter().map(|(_, m)| key(m)).collect();
    let lk: Vec<String> = li.iter().map(|(_, m)| key(m)).collect();
    let out = run(&fk, &lk);
    // A run of one mnemonic lets the plain alignment slide an inserted or missing instruction anywhere along it; where
    // both sides name the destination register they must agree. The plain alignment stays where the refined one pairs
    // fewer instructions (opsites.py align_final)
    const WR: [&str; 19] = ["mov", "lea", "movzx", "movsx", "add", "sub", "and", "or", "xor", "imul", "shl", "shr", "sar", "inc", "dec", "neg",
                            "not", "adc", "sbb"];
    let fk2: Vec<String> = fi.iter().map(|(j, m)| format!("{}\u{0}{}", key(m), if WR.contains(&m.as_str()) { fdst(&fin[*j].t) } else { String::new() })).collect();
    let lk2: Vec<String> = li.iter().map(|(k, m)| format!("{}\u{0}{}", key(m), if WR.contains(&m.as_str()) { ldst(&listing[*k]) } else { String::new() })).collect();
    let fine = run(&fk2, &lk2);
    if fine.len() >= out.len() {
        fine
    } else {
        out
    }
}

/// A piece of a sum: (value, coefficient) for an integer sum, (value, 0) for the terms of the other families.
pub type Piece = (V, i128);

/// What value v is a sum (product, and, or, xor) of, at a site of s's family, as a sorted list with repeats.
/// Constants of an integer sum are left out (they sort last and end in a displacement).
pub fn pieces(vals: &Vals, s: &Site, v: V) -> Vec<Piece> {
    let n = &vals.node[v as usize];
    let plain = |t: &[V]| t.iter().map(|&x| (x, 0)).collect::<Vec<_>>();
    if s.is_x87() {
        let want = if s.fam == "add" { "fadd" } else { "fmul" };
        return match n {
            Node::Nx(op, t) if *op == want => plain(t),
            _ => vec![(v, 0)],
        };
    }
    if s.fam == "add" {
        return match n {
            Node::Sum(_, ts) => ts.clone(),
            Node::C(_) => vec![],
            _ => vec![(v, 1)],
        };
    }
    match n {
        Node::Comm(f, t) if f == s.fam => plain(t),
        _ => vec![(v, 0)],
    }
}

/// How a chain of steps puts the terms together: a term's index, or (first, second, the site).
enum T {
    Leaf(usize),
    Node(Box<T>, Box<T>, SRef),
}

fn py_list(v: &[usize]) -> String {
    format!("[{}]", v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", "))
}

struct Cx<'a> {
    inp: &'a Input<'a>,
    vals: Vals,
    sites: [Vec<Site>; 2],
    extra: [Vec<Site>; 2],
    /// every site of a column in instruction order (the scaled addresses after the others of one instruction)
    all: [Vec<SRef>; 2],
    fin: Vec<Il>,
    codegen: HashMap<u64, String>,
    cg_op: HashMap<u64, String>,
    cg_def: HashMap<String, u64>,
    cg_use: HashMap<String, Vec<u64>>,
    cg_asg: HashMap<String, Vec<String>>,
    low: Vec<Il>,
    low_text: HashMap<u64, String>,
    low_w: HashMap<String, Vec<usize>>,
    al: BTreeMap<usize, usize>,
    by_k: HashMap<usize, Vec<SRef>>,
    by_kx: HashMap<usize, Vec<SRef>>,
    by_ptr: HashMap<u64, Vec<usize>>,
    ptr_sort: HashMap<u64, usize>,
}

type Key = (&'static str, &'static str, i64, (V, V));

impl<'a> Cx<'a> {
    fn site(&self, r: SRef) -> &Site {
        if r.extra {
            &self.extra[r.col as usize][r.i]
        } else {
            &self.sites[r.col as usize][r.i]
        }
    }

    fn cg(&self, p: Option<u64>) -> Option<&str> {
        p.and_then(|p| self.codegen.get(&p)).map(|s| s.as_str())
    }

    /// The lowered instruction that computes temp `name`: its one writer that is no copy, else through its one copy
    /// (`movaps R <- T`) to T's; None when that is not unique.
    fn lowered_op(&self, name: &str) -> Option<u64> {
        let mut name = name.to_string();
        for _ in 0..8 {
            let empty = vec![];
            let ws = self.low_w.get(&name).unwrap_or(&empty);
            let ops: Vec<usize> = ws.iter().copied().filter(|&w| !COPY.contains(&self.low[w].m.as_str())).collect();
            if ops.len() == 1 {
                return Some(self.low[ops[0]].p);
            }
            if !ops.is_empty() || ws.len() != 1 {
                return None;
            }
            let t = &self.low[ws[0]].t;
            if t.splitn(2, "<-").last().unwrap_or("").contains('[') {
                return None;
            }
            let ss = il_srcs(Some(t));
            if ss.len() != 1 {
                return None;
            }
            name = ss[0].clone();
        }
        None
    }

    /// The variable of an intrinsic's arguments that its result is assigned to (`x = f(y, x)`), or None.
    fn writeback(&self, p: Option<u64>, dn: Option<&str>) -> Option<String> {
        let mut leaves = HashSet::new();
        for x in il_srcs(self.cg(p)) {
            if let Some(&q) = self.cg_def.get(&x) {
                if self.cg_op.get(&q).map(|s| s.as_str()) == Some("OPARG") {
                    leaves.extend(il_srcs(self.cg(Some(q))).into_iter().filter(|y| !is_temp(y)));
                }
            }
        }
        dn.and_then(|d| self.cg_asg.get(d)).and_then(|vs| vs.iter().find(|v| leaves.contains(*v)).cloned())
    }

    /// -> (sites of the final instruction the node p became, how it was found, the verdict when it is an intrinsic
    /// that became none).
    fn find_sites(&self, p: Option<u64>, opn: &str, wide: bool) -> (Vec<SRef>, String, Option<String>) {
        let by_k = if wide { &self.by_kx } else { &self.by_k };
        let fams = sort_fam(opn);
        let at = |k: &usize| -> Vec<SRef> {
            by_k.get(k).map(|v| v.iter().copied().filter(|&s| fams.contains(&self.site(s).fam)).collect()).unwrap_or_default()
        };
        let empty = vec![];
        let ks = |q: Option<u64>| q.and_then(|q| self.by_ptr.get(&q)).unwrap_or(&empty);
        let mut cand: Vec<SRef> = ks(p).iter().flat_map(|k| at(k)).collect();
        let mut how = String::new();
        let dn = il_dst(self.cg(p));
        let has_low = !self.low.is_empty();
        if cand.is_empty() && opn == "OPINTRINSIC" && has_low {
            // an intrinsic is lowered into new tuples made in the memory of freed ones: the instruction is the one that
            // computes its result in the lowered IL, found through the copies
            let q = dn.as_deref().and_then(|d| self.lowered_op(d));
            let js = ks(q);
            cand = js.iter().flat_map(|k| at(k)).collect();
            if cand.is_empty() {
                let l = &self.inp.listing;
                let bad = if let Some(&j0) = js.first() {
                    format!("its lowered instruction `{}` is `{}` in the final code, no site", self.low_text[&q.unwrap()], format!("{} {}", l[j0].mn, l[j0].ops))
                } else if let Some(q) = q {
                    format!("its lowered instruction `{}` is no instruction of the final code", self.low_text[&q])
                } else {
                    format!("no single lowered instruction computes its result {}", dn.as_deref().unwrap_or("None"))
                };
                return (vec![], String::new(), Some(bad));
            }
            how = " (its lowered instruction)".to_string();
        }
        if cand.is_empty() && dn.as_deref().map_or(false, is_temp) && !(opn == "OPINTRINSIC" && has_low) {
            // lowered into a new tuple (an intrinsic): the final instruction that writes the sort's result temp
            let d = dn.as_deref().unwrap();
            cand = self.al.iter().filter(|(_, &j)| il_dst(Some(&self.fin[j].t)).as_deref() == Some(d)).flat_map(|(k, _)| at(k)).collect();
            how = format!(" (found by its result {})", d);
        }
        if cand.is_empty() && self.cg(p).is_some() {
            // x87: `fmul m` takes the tuple of the load it folds (the OPCONVERT that defined a source temp), through
            // conversions and copies; only those (opsites.py find_sites)
            let mut dps: HashSet<u64> = HashSet::new();
            let mut todo: Vec<(String, u32)> = il_srcs(self.cg(p)).into_iter().map(|x| (x, 0)).collect();
            while let Some((x, d)) = todo.pop() {
                let Some(&q) = self.cg_def.get(&x) else { continue };
                let o = self.cg_op.get(&q).map(|s| s.as_str()).unwrap_or("");
                if !["OPCONVERT", "OPPAREN", "OPASSIGN"].contains(&o) || dps.contains(&q) {
                    continue;
                }
                dps.insert(q);
                if d < 4 {
                    todo.extend(il_srcs(self.cg(Some(q))).into_iter().take(1).map(|y| (y, d + 1)));
                }
            }
            cand = self.al.iter().filter(|(_, &j)| dps.contains(&self.fin[j].p)).flat_map(|(k, _)| at(k)).collect();
            how = if cand.is_empty() { String::new() } else { " (found by the tuple of a source's definition)".to_string() };
        }
        (cand, how, None)
    }

    // ------------------------------------------------------------------------------------------ sorts of 3+ operands

    /// How site s and the ones before it put `terms` together; None when a step's operand is no sum of whole terms.
    fn unfold(&self, col: u8, s: SRef, terms: &[Vec<Piece>]) -> Option<T> {
        let mut left: Vec<Option<Vec<Piece>>> = terms.iter().map(|t| Some(t.clone())).collect();
        let t = self.unfold_step(col, s, s, &mut left)?;
        if left.iter().any(|x| x.as_ref().map_or(false, |v| !v.is_empty())) {
            return None;
        }
        Some(t)
    }

    /// The terms whose pieces make up ps: their indexes, or None.
    fn fit(left: &[Option<Vec<Piece>>], ps: &[Piece]) -> Option<Vec<usize>> {
        let mut need: HashMap<Piece, i64> = HashMap::new();
        for &x in ps {
            *need.entry(x).or_insert(0) += 1;
        }
        let mut out = vec![];
        for (i, t) in left.iter().enumerate() {
            let Some(t) = t else { continue };
            if t.is_empty() {
                continue;
            }
            let mut c: HashMap<Piece, i64> = HashMap::new();
            for &x in t {
                *c.entry(x).or_insert(0) += 1;
            }
            if c.iter().all(|(x, n)| need.get(x).copied().unwrap_or(0) >= *n) {
                for (x, n) in c {
                    *need.get_mut(&x).unwrap() -= n;
                }
                out.push(i);
            }
        }
        if need.values().any(|&n| n > 0) || out.is_empty() {
            None
        } else {
            Some(out)
        }
    }

    fn unfold_go(&self, col: u8, s: SRef, v: V, sub: Option<usize>, at: usize, left: &mut Vec<Option<Vec<Piece>>>) -> Option<T> {
        let ss = self.site(s);
        let ps = pieces(&self.vals, ss, v);
        let got = Self::fit(left, &ps)?;
        if got.len() == 1 {
            left[got[0]] = None;
            return Some(T::Leaf(got[0]));
        }
        let q = if ss.is_x87() {
            sub.map(|i| SRef { col, extra: false, i })
        } else {
            self.all[col as usize].iter().rev().copied().find(|&x| {
                let xs = self.site(x);
                xs.k < at && !xs.is_x87() && xs.fam == ss.fam && xs.res().map_or(false, |r| pieces(&self.vals, ss, r) == ps)
            })
        };
        self.unfold_step(col, s, q?, left)
    }

    fn unfold_step(&self, col: u8, s: SRef, q: SRef, left: &mut Vec<Option<Vec<Piece>>>) -> Option<T> {
        let qs = self.site(q);
        let (a, b) = qs.ops;
        let (sa, sb) = qs.sub();
        let x = self.unfold_go(col, s, a, sa, qs.k, left)?;
        let y = self.unfold_go(col, s, b, sb, qs.k, left)?;
        Some(T::Node(Box::new(x), Box::new(y), q))
    }

    /// An unfolded chain `((a + b) + c) + d` -> ([a, b, c, d], why the order of its first two is not visible);
    /// (None, why) when it is grouped otherwise.
    fn chain_order(&self, t: T) -> (Option<Vec<usize>>, Option<String>) {
        let mut rest: Vec<usize> = vec![];
        let mut t = t;
        loop {
            let T::Node(a, b, q) = t else { return (None, None) };
            match (*a, *b) {
                (T::Node(..), T::Node(..)) => {
                    return (None, Some("grouped as (..) + (..), not one term after the other: a source grouping, not a sort".to_string()));
                }
                (n @ T::Node(..), T::Leaf(x)) | (T::Leaf(x), n @ T::Node(..)) => {
                    rest.insert(0, x);
                    t = n;
                }
                (T::Leaf(mut a), T::Leaf(mut b)) => {
                    let qs = self.site(q);
                    let mut why = None;
                    if let Some(f) = qs.form() {
                        if f != qs.ops {
                            std::mem::swap(&mut a, &mut b);
                        }
                    } else if let Some(h) = qs.hide() {
                        why = Some(h.to_string());
                    } else if qs.mem {
                        why = Some(format!("`{}`: the same code whichever comes first", qs.text));
                    }
                    let mut out = vec![a, b];
                    out.extend(rest);
                    return (Some(out), why);
                }
            }
        }
    }

    fn either(&self, a: &Op, b: &Op) -> bool {
        let var = |o: &Op| (o.kind == 1 || o.kind == 2) && o.sym.map_or(false, |s| matches!(self.inp.m.f.syms[s].cls, Cls::Frame | Cls::Glob));
        self.inp.ctx.x87_var_first && (a.kind == 6 && var(b) || b.kind == 6 && var(a))
    }

    /// x86, an integer +, |, ^ or * of a load through a pointer and something else: codegen loads into the destination
    /// and applies the other one for either order (`&` keeps the sort's order).
    fn load_first(&self, a: &Op, b: &Op, opn: &str, x64add: bool) -> bool {
        let ok = if !self.inp.ctx.x64 { ["OPADD", "OPOR", "OPXOR", "OPMUL"].contains(&opn) } else { x64add && opn == "OPADD" };
        ok && ((a.kind == 6) != (b.kind == 6))
    }

    /// The verdict of a sort of three or more operands (opsites.py nary).
    fn nary(&self, r: &mut Rec, e: &Sort, nc: &[usize]) {
        let opn = e.opn.as_str();
        let m = nc.len();
        let p = r.ptr;
        let mut ch: Vec<Option<u64>> = vec![p];
        while ch.len() < m - 1 {
            let d = il_dst(self.cg(*ch.last().unwrap()));
            let us: Vec<u64> = match &d {
                Some(d) if is_temp(d) => self.cg_use.get(d).cloned().unwrap_or_default(),
                _ => vec![],
            };
            let ok = |o: &str| if opn == "OPADD" { o == opn || o == "add" || o == "lea" } else { o == opn };
            if us.len() != 1 || !self.cg_op.get(&us[0]).map_or(false, |o| ok(o)) {
                break;
            }
            ch.push(Some(us[0]));
        }
        r.chain = Some(ch.clone());
        // each operand's own sort (a product in the sum), for the report
        let src = il_srcs(self.cg(p));
        let mut opnd: Vec<Option<String>> = if src.len() == 2 { vec![Some(src[0].clone()), Some(src[1].clone())] } else { vec![None, None] };
        for i in 1..ch.len() {
            let prev = il_dst(self.cg(ch[i - 1]));
            let z: Vec<String> = il_srcs(self.cg(ch[i])).into_iter().filter(|x| Some(x) != prev.as_ref()).collect();
            opnd.push(if z.len() == 1 { Some(z[0].clone()) } else { None });
        }
        let mut inner: Vec<Option<usize>> = opnd.iter().map(|x| x.as_ref().and_then(|x| self.cg_def.get(x)).and_then(|q| self.ptr_sort.get(q)).copied()).collect();
        while inner.len() < m {
            inner.push(None);
        }
        r.inner = Some(inner);
        // the final instruction of each step; an integer sum's last one may be folded into the address that uses it
        let mut steps: Vec<SRef> = vec![];
        for &q in &ch {
            let (c, _how, _bad) = self.find_sites(q, opn, true);
            let ns: Vec<SRef> = c.iter().copied().filter(|&s| !self.site(s).is_sib()).collect();
            let c = if ns.is_empty() { c } else { ns };
            if c.len() != 1 {
                break;
            }
            steps.push(c[0]);
        }
        // The operand of step x that is not the sum so far (value v), or None.
        let tail = |x: &Site, v: Option<V>| -> Option<V> {
            let v = v?;
            let pv = pieces(&self.vals, x, v);
            let z = [pieces(&self.vals, x, x.ops.0) == pv, pieces(&self.vals, x, x.ops.1) == pv];
            match z {
                [false, true] => Some(x.ops.0),
                [true, false] => Some(x.ops.1),
                _ => None,
            }
        };
        if !steps.is_empty() && steps.len() == ch.len() && ch.len() == m - 2 && !self.site(*steps.last().unwrap()).is_x87() && opn == "OPADD" {
            let last = *steps.last().unwrap();
            let ls = self.site(last);
            let c: Vec<SRef> = self.all[0].iter().copied().filter(|&x| {
                let xs = self.site(x);
                xs.is_sib() && xs.k >= ls.k && x != last && tail(xs, ls.res()).is_some()
            }).collect();
            if !c.is_empty() && c.iter().map(|&x| self.site(x).ops).collect::<HashSet<_>>().len() == 1 {
                steps.push(c[0]);
            }
        }
        if steps.len() != m - 1 {
            r.status = Status::Nary;
            r.why = format!("{} operands: {} of its {} additions found in our final code", m, steps.len(), m - 1);
            return;
        }
        let last = *steps.last().unwrap();
        r.ours = Some(last);
        let s0 = self.site(steps[0]);
        let (a, b) = s0.form().unwrap_or(s0.ops);
        let mut terms = vec![a, b];
        for w in steps.windows(2) {
            let (x, y) = (self.site(w[0]), self.site(w[1]));
            let Some(xr) = x.res() else {
                r.status = Status::Nary;
                r.why = format!("{} operands: one of its additions ({}, `{}`) has no result we can follow into the next", m, x.kind_name(),
                                if x.text.is_empty() { "?" } else { &x.text });
                return;
            };
            match tail(y, Some(xr)) {
                None => {
                    r.status = Status::Nary;
                    r.why = format!("{} operands: our final code does not add them one after the other", m);
                    return;
                }
                Some(z) => terms.push(z),
            }
        }
        let ls = self.site(last);
        let terms: Vec<Vec<Piece>> = terms.iter().map(|&t| pieces(&self.vals, ls, t)).collect();
        self.compare_chain(r, e, nc, &terms, last);
    }

    fn compare_chain(&self, r: &mut Rec, e: &Sort, nc: &[usize], terms: &[Vec<Piece>], last: SRef) {
        let m = nc.len();
        let uniq: HashSet<&Vec<Piece>> = terms.iter().collect();
        if uniq.len() < m || terms.iter().any(|t| t.is_empty()) {
            r.status = Status::Equal;
            r.why = "two of its operands hold the same value".to_string();
            return;
        }
        let mut tot: Vec<Piece> = terms.iter().flatten().copied().collect();
        tot.sort();
        let ls = self.site(last);
        let same_total = |col: usize| -> Vec<SRef> {
            self.all[col].iter().copied().filter(|&s| {
                let x = self.site(s);
                x.kind_name() == ls.kind_name() && x.fam == ls.fam && x.res().map_or(false, |res| {
                    let mut p = pieces(&self.vals, ls, res);
                    p.sort();
                    p == tot
                })
            }).collect()
        };
        let (a, b) = (same_total(0), same_total(1));
        if b.is_empty() {
            r.status = Status::Unpaired;
            r.why = format!("no sum of these {} values in the original", m);
            return;
        }
        let us = match self.unfold(0, last, terms) {
            Some(t) => self.chain_order(t),
            None => (None, Some("our own code is not read back".to_string())),
        };
        let rest: Vec<usize> = (2..m).collect();
        let ok = us.0.as_ref().map_or(false, |o| {
            let mut f2 = o[..2.min(o.len())].to_vec();
            f2.sort();
            f2 == [0, 1] && o[2..] == rest[..]
        });
        if !ok {
            r.status = Status::Nary;
            r.why = format!("our own final code does not show the sort's order: {}", match (&us.1, &us.0) {
                (Some(w), _) if !w.is_empty() => w.clone(),
                (_, Some(o)) => py_list(o),
                _ => "None".to_string(),
            });
            return;
        }
        let us0 = us.0.unwrap();
        let mut got: Vec<(Option<Vec<usize>>, Option<String>)> = vec![];
        for &s in &b {
            got.push(match self.unfold(1, s, terms) {
                Some(t) => self.chain_order(t),
                None => (None, Some("its steps are no sums of our terms".to_string())),
            });
        }
        let k = if a.len() == b.len() {
            a.iter().position(|&x| x == last).unwrap_or(0)
        } else if got.iter().map(|x| (x.0.clone().unwrap_or_default(), x.1.clone())).collect::<HashSet<_>>().len() == 1 {
            0
        } else {
            r.status = Status::Unpaired;
            r.why = format!("the original has {} such sums with different orders, ours {}", b.len(), a.len());
            return;
        };
        r.theirs = Some(b[k]);
        let (od, why) = got[k].clone();
        let Some(od) = od else {
            r.status = Status::Unpaired;
            r.why = format!("the original's sum is {}", why.unwrap_or_else(|| "None".to_string()));
            return;
        };
        let mut why = why.filter(|w| !w.is_empty()).or(us.1.clone().filter(|w| !w.is_empty()));
        let o = &e.ops;
        if ls.is_x87() && (self.either(&o[nc[od[0]]], &o[nc[od[1]]]) || self.either(&o[nc[0]], &o[nc[1]])) {
            why = Some(EITHER.to_string());
        } else if !ls.is_x87() && [(0, 1), (od[0], od[1])].iter().any(|&(i, j)| self.load_first(&o[nc[i]], &o[nc[j]], &e.opn, true)) {
            why = Some(EITHER_INT.to_string());
        } else if us0[0] == 1 && us.1.as_ref().map_or(true, |w| w.is_empty()) {
            // our listing shows the first two the other way round than the sort: the scheduler moved them
            why = Some("our own code shows the first two the other way round than the sort (moved after it)".to_string());
        }
        r.order = Some(od.iter().map(|&j| nc[j]).collect());
        let first2: HashSet<usize> = od[..2].iter().copied().collect();
        if let Some(w) = &why {
            if first2 == [0, 1].into_iter().collect() && od[2..] == rest[..] {
                r.status = Status::Part;
                r.why = format!("the operands after the first two are in the original's order; the first two are not read: {}", w);
                return;
            }
            // which two come first, and that the rest differs, is read; not which of them leads
            r.loose = Some(w.clone());
        }
        r.status = if od == (0..m).collect::<Vec<_>>() { Status::Same } else { Status::Swap };
        r.want = r.order.clone();
    }

    // ------------------------------------------------------------------------------------------ adds folded into addresses

    /// {sort index: (sites, how)} for the pass-2 OPADD sorts of two non-constant operands whose tuple is no instruction
    /// of the codegen IL (opsites.py fold_addresses).
    fn fold_addresses(&self, sorts: &[(usize, &Sort)], cgl: &[Il]) -> IndexMap<usize, (Vec<SRef>, String)> {
        let in_cg: HashSet<u64> = cgl.iter().map(|x| x.p).collect();
        let mut want: IndexMap<i64, Vec<usize>> = IndexMap::new();
        let mut reused: Vec<usize> = vec![];
        let ptrs = &self.inp.ptrs;
        for (n, &(_si, e)) in sorts.iter().enumerate() {
            if e.pass == 2 && e.opn == "OPADD" && nonconst(e) == [0, 1] && e.ops.len() <= 3 {
                match ptrs[n] {
                    Some(p) if in_cg.contains(&p) => {
                        if !["OPADD", "add", "lea"].contains(&self.cg_op.get(&p).map(|s| s.as_str()).unwrap_or("")) {
                            reused.push(n);
                        }
                    }
                    _ => want.entry(e.line).or_default().push(n),
                }
            }
        }
        let mut out: IndexMap<usize, (Vec<SRef>, String)> = IndexMap::new();
        if want.is_empty() && reused.is_empty() {
            return out;
        }
        type Add = (u64, String, String, i64);
        let mut have: IndexMap<Option<i64>, Vec<Add>> = IndexMap::new();
        let mut seen: HashSet<(String, String, String)> = HashSet::new();
        let addr2 = rx!(r"\[(\w+):[0-9a-f]+\+(\w+):[0-9a-f]+\*(\d+)\+(-?\w+)\]");
        for x in cgl {
            let ln: Vec<&str> = x.t.split_whitespace().collect();
            let line = if ln.len() > 3 && !ln[3].is_empty() && ln[3].chars().all(|c| c.is_ascii_digit()) { ln[3].parse::<i64>().ok() } else { None };
            let body = x.t.splitn(2, '|').last().unwrap_or("").split(';').next().unwrap_or("");
            for m in addr2.captures_iter(body) {
                let key = (m[1].to_string(), m[2].to_string(), m[3].to_string());
                if !seen.insert(key) {
                    continue;
                }
                have.entry(line).or_default().push((x.p, m[1].to_string(), m[2].to_string(), m[3].parse().unwrap_or(0)));
            }
        }
        let mut pairs: Vec<(usize, Add)> = vec![];
        let mut used: HashSet<(String, String, i64)> = HashSet::new();
        for (line, idx) in &want {
            let empty = vec![];
            let adds = have.get(&Some(*line)).unwrap_or(&empty);
            if adds.len() != idx.len() {
                for &i in idx {
                    out.insert(i, (vec![], format!("its tuple is no instruction of the final code (folded into an address, or removed): \
                                                    line {} has {} such sort(s) and {} two-register address(es), not paired",
                                                   line, idx.len(), adds.len())));
                }
                continue;
            }
            pairs.extend(idx.iter().copied().zip(adds.iter().cloned()));
            used.extend(adds.iter().map(|x| (x.1.clone(), x.2.clone(), x.3)));
        }
        let f = self.inp.m.f;
        let names = |n: usize| -> Vec<String> {
            sorts[n].1.ops.iter().take(2).filter(|o| o.kind == 1 || o.kind == 2).filter_map(|o| o.sym).map(|s| f.syms[s].name.clone()).collect()
        };
        // Not paired by line (a sort made by the optimiser has line 0; a folded add's tuple memory reused by a later
        // instruction): a sort and an address that share a named operand, the only such pair on both sides
        let mut rest: Vec<usize> = reused.clone();
        rest.extend(out.iter().filter(|(_, v)| v.0.is_empty()).map(|(i, _)| *i));
        let mut free: Vec<Add> = have.values().flatten().filter(|x| !used.contains(&(x.1.clone(), x.2.clone(), x.3))).cloned().collect();
        let anon = rx!(r"^(?:\$?[ot]\d+|\$S\d+)$");
        for &i in &rest {
            let nm: Vec<String> = names(i).into_iter().filter(|n| !anon.is_match(n)).collect();
            let hit: Vec<Add> = free.iter().filter(|x| nm.iter().any(|n| *n == x.1 || *n == x.2)).cloned().collect();
            let sharing = rest.iter().filter(|&&j| names(j).iter().any(|n| nm.contains(n))).count();
            if !nm.is_empty() && hit.len() == 1 && sharing == 1 {
                pairs.push((i, hit[0].clone()));
                let pos = free.iter().position(|x| *x == hit[0]).unwrap();
                free.remove(pos);
                out.shift_remove(&i);
            }
        }
        let any2 = rx!(r"\[(\w+)=\w+:[0-9a-f]+\+(\w+)=\w+:[0-9a-f]+\*1\+");
        for (i, (q, a, b, sc)) in pairs {
            if sc != 1 {
                out.insert(i, (vec![], format!("folded into the scaled address `[{} + {}*{}]`: codegen puts the scaled operand in the \
                                                index whatever the sort", a, b, sc)));
                continue;
            }
            // the final IL names the address's temps with their registers (`[ecx=t138:1004+eax=t67:1004*1+0]`); x64:
            // NColor renumbers the temps after codegen, but the instruction keeps its codegen tuple
            let pat = Regex::new(&format!(r"\[(\w+)={}:[0-9a-f]+\+(\w+)={}:[0-9a-f]+\*1\+", regex::escape(&a), regex::escape(&b))).unwrap();
            let mut sites: Vec<SRef> = vec![];
            for (&k, &j) in &self.al {
                let t = &self.fin[j].t;
                let fm = pat.captures(t).or_else(|| if self.fin[j].p == q { any2.captures(t) } else { None });
                let Some(fm) = fm else { continue };
                let rr = Regex::new(&format!(r"\[{} \+ {}\b", regex::escape(&fm[1]), regex::escape(&fm[2]))).unwrap();
                for &x in self.by_k.get(&k).map(|v| v.as_slice()).unwrap_or(&[]) {
                    let xs = self.site(x);
                    if xs.is_sib() && rr.is_match(&xs.text) {
                        sites.push(x);
                    }
                }
            }
            if sites.iter().map(|&x| self.site(x).ops).collect::<HashSet<_>>().len() == 1 {
                sites.truncate(1); // one address used twice
            }
            if sites.len() != 1 {
                out.insert(i, (vec![], format!("folded into the address `[{} + {}]` (codegen tuple {:x}): {} sites in our final code", a, b, q, sites.len())));
                continue;
            }
            let text = self.site(sites[0]).text.clone();
            out.insert(i, (sites, format!(" (folded into the address `{}`: the base is its first operand)", text)));
        }
        out
    }
}

pub fn analyse(inp: &Input) -> Analysis {
    let f = inp.m.f;
    let listing = &inp.listing;
    let fin = il_instrs(&inp.final_);
    let cgl = il_instrs(&inp.codegen);
    let mut codegen = HashMap::new();
    let mut cg_op = HashMap::new();
    let mut cg_def: HashMap<String, u64> = HashMap::new();
    for x in &cgl {
        codegen.insert(x.p, x.t.clone());
        cg_op.insert(x.p, x.op().to_string());
    }
    for x in &cgl {
        if let Some(d) = il_dst(Some(&x.t)) {
            if is_temp(&d) {
                cg_def.entry(d).or_insert(x.p);
            }
        }
    }
    let low = il_instrs(&inp.lowered);
    let mut low_text = HashMap::new();
    let mut low_w: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, x) in low.iter().enumerate() {
        low_text.insert(x.p, x.t.splitn(2, '|').last().unwrap_or("").split(';').next().unwrap_or("").trim().to_string());
        if let Some(d) = il_dst(Some(&x.t)) {
            low_w.entry(d).or_default().push(i);
        }
    }
    // temp -> variables assigned from it (`OPASSIGN x <- t89`)
    let mut cg_asg: HashMap<String, Vec<String>> = HashMap::new();
    for x in &cgl {
        let (d, ss) = (il_dst(Some(&x.t)), il_srcs(Some(&x.t)));
        if let Some(d) = d {
            let lhs = x.t.splitn(2, '|').nth(1).unwrap_or("").split("<-").next().unwrap_or("");
            if x.op() == "OPASSIGN" && !is_temp(&d) && ss.len() == 1 && !lhs.contains('[') {
                cg_asg.entry(ss[0].clone()).or_default().push(d);
            }
        }
    }
    // the sorts symkeys counts (evaluation-order rows left out), with their index into Func::sorts
    let sorts: Vec<(usize, &Sort)> = f.sorts.iter().enumerate().filter(|(_, e)| !e.opn.ends_with("/eval")).collect();
    if inp.ptrs.len() != sorts.len() {
        c2core::die(&format!("opsites: {} sort pointers traced for {} sorts of {}", inp.ptrs.len(), sorts.len(), f.name.as_deref().unwrap_or("?")));
    }
    let mut vals = Vals::default();
    let mut glob = [IndexMap::new(), IndexMap::new()];
    let oc: Vec<Ins> = listing.iter().map(|r| Ins { mn: r.mn.clone(), ops: r.ops.clone(), gl: globals_of_listing(&r.lops, r.ir, r.mr) }).collect();
    // past a jump table inside the function (tsweep cuts its addresses there) is data, not code
    let ncode = match &inp.orig_addrs {
        Some(a) if a.len() < inp.orig.len() => a.len(),
        _ => inp.orig.len(),
    };
    let tc: Vec<Ins> = inp.orig[..ncode].iter().map(|(m, o)| Ins { mn: m.clone(), ops: o.clone(), gl: None }).collect();
    let offs: Vec<i128> = listing.iter().map(|r| r.off).collect();
    let (g0, g1) = glob.split_at_mut(1);
    let (s0, x0) = run_column(&mut vals, &oc, &mut g0[0], 0, &block_starts(&oc, Some(&offs)), inp.ctx);
    let (s1, x1) = run_column(&mut vals, &tc, &mut g1[0], 1, &block_starts(&tc, inp.orig_addrs.as_deref()), inp.ctx);
    let all_of = |col: u8, s: &[Site], x: &[Site]| -> Vec<SRef> {
        let mut v: Vec<SRef> = (0..s.len()).map(|i| SRef { col, extra: false, i }).chain((0..x.len()).map(|i| SRef { col, extra: true, i })).collect();
        v.sort_by_key(|r| if r.extra { x[r.i].k } else { s[r.i].k }); // stable: the sites before the scaled addresses
        v
    };
    let all = [all_of(0, &s0, &x0), all_of(1, &s1, &x1)];
    let al = align_final(&fin, listing);
    let mut by_k: HashMap<usize, Vec<SRef>> = HashMap::new();
    for (i, s) in s0.iter().enumerate() {
        by_k.entry(s.k).or_default().push(SRef { col: 0, extra: false, i });
    }
    let mut by_kx: HashMap<usize, Vec<SRef>> = HashMap::new();
    for &r in &all[0] {
        let k = if r.extra { x0[r.i].k } else { s0[r.i].k };
        by_kx.entry(k).or_default().push(r);
    }
    let mut by_ptr: HashMap<u64, Vec<usize>> = HashMap::new();
    for (&k, &j) in &al {
        by_ptr.entry(fin[j].p).or_default().push(k);
    }
    // temp -> the codegen tuples that read it
    let mut cg_use: HashMap<String, Vec<u64>> = HashMap::new();
    for x in &cgl {
        let mut seen = HashSet::new();
        for s in il_srcs(Some(&x.t)) {
            if seen.insert(s.clone()) {
                cg_use.entry(s).or_default().push(x.p);
            }
        }
    }
    // a sorted node's tuple -> its (last) pass-2 sort (the event index)
    let mut ptr_sort: HashMap<u64, usize> = HashMap::new();
    for (n, &(si, e)) in sorts.iter().enumerate() {
        if e.pass == 2 {
            if let Some(p) = inp.ptrs[n] {
                ptr_sort.insert(p, f.sort_ev[si]);
            }
        }
    }
    let cx = Cx {
        inp, vals, sites: [s0, s1], extra: [x0, x1], all, fin, codegen, cg_op, cg_def, cg_use, cg_asg, low, low_text, low_w, al, by_k, by_kx,
        by_ptr, ptr_sort,
    };

    let skey = |s: &Site| -> Key {
        let (a, b) = s.ops;
        (s.kind_name(), s.fam, s.w, (a.min(b), a.max(b)))
    };
    let lkey = |s: &Site| -> (&'static str, (V, V)) {
        let (a, b) = s.ops;
        (s.fam, (a.min(b), a.max(b)))
    };
    let mut ocs: [HashMap<Key, Vec<SRef>>; 2] = [HashMap::new(), HashMap::new()];
    let mut lcs: [HashMap<(&'static str, (V, V)), Vec<SRef>>; 2] = [HashMap::new(), HashMap::new()];
    for col in 0..2 {
        for (i, s) in cx.sites[col].iter().enumerate() {
            let r = SRef { col: col as u8, extra: false, i };
            ocs[col].entry(skey(s)).or_default().push(r);
            lcs[col].entry(lkey(s)).or_default().push(r);
        }
    }
    let partner = |s: SRef| -> (Option<SRef>, String) {
        let ss = cx.site(s);
        let empty = vec![];
        let a = ocs[0].get(&skey(ss)).unwrap_or(&empty);
        let b = ocs[1].get(&skey(ss)).unwrap_or(&empty);
        if !a.is_empty() && a.len() == b.len() {
            return (Some(b[a.iter().position(|&x| x == s).unwrap()]), String::new());
        }
        let la = lcs[0].get(&lkey(ss)).unwrap_or(&empty);
        let lb = lcs[1].get(&lkey(ss)).unwrap_or(&empty);
        if la.len() == 1 && lb.len() == 1 {
            return (Some(lb[0]), format!(" (paired by values alone: {} in the original)", cx.site(lb[0]).kind_name()));
        }
        if b.is_empty() && lb.is_empty() {
            return (None, "no site in the original with these operand values".to_string());
        }
        (None, format!("the original has {} such sites, ours {}", if !b.is_empty() { b.len() } else { lb.len() }, if !b.is_empty() { a.len() } else { la.len() }))
    };

    let folded = cx.fold_addresses(&sorts, &cgl);
    let mut recs: Vec<Rec> = vec![];
    for (n, &(si, e)) in sorts.iter().enumerate() {
        if e.pass != 2 {
            continue;
        }
        let p = inp.ptrs[n];
        let mut r = Rec { si, idx: f.sort_ev[si], ptr: p, status: Status::Unknown, why: String::new(), want: None, ours: None, theirs: None,
                          order: None, loose: None, chain: None, inner: None };
        let nc = nonconst(e);
        let set = |r: &mut Rec, st: Status, why: String| {
            r.status = st;
            r.why = why;
        };
        'one: {
            if e.ops.len() < 2 {
                set(&mut r, Status::Fixed, "one operand".to_string());
                break 'one;
            }
            if nc.len() < 2 {
                set(&mut r, Status::Fixed, "a constant operand sorts last".to_string());
                break 'one;
            }
            if nc.len() > 2 && e.ops.iter().any(|o| o.w.is_none()) {
                set(&mut r, Status::Nary, format!("{} or more operands: the trace has only the first four", e.ops.len()));
                break 'one;
            }
            if nc.len() > 2 {
                cx.nary(&mut r, e, &nc);
                break 'one;
            }
            if forced(cx.cg(p)) {
                set(&mut r, Status::Forced, "the codegen IL writes one of the operands (`x = x op y`): `op x, y` whatever the order".to_string());
                break 'one;
            }
            let dn = il_dst(cx.cg(p));
            let (mut cand, mut how, bad) = cx.find_sites(p, &e.opn, false);
            if let Some(bad) = bad {
                set(&mut r, Status::Gone, bad);
                break 'one;
            }
            if cand.is_empty() {
                if let Some((c, h)) = folded.get(&n) {
                    // an OPADD folded into an address (`[base + index]`): its first operand is the base
                    cand = c.clone();
                    how = h.clone();
                    if cand.is_empty() {
                        set(&mut r, Status::Gone, how);
                        break 'one;
                    }
                }
            }
            if cand.is_empty() {
                let js: Vec<usize> = cx.al.iter().filter(|(_, &j)| Some(cx.fin[j].p) == p).map(|(k, _)| *k).collect();
                let why = match js.first() {
                    Some(&j0) => format!("its tuple is `{} {}` in the final code, no {} site", listing[j0].mn, listing[j0].ops, e.opn),
                    None => "its tuple is no instruction of the final code (folded into an address, or removed)".to_string(),
                };
                set(&mut r, Status::Gone, why);
                break 'one;
            }
            if cand.len() > 1 {
                let ns: Vec<SRef> = cand.iter().copied().filter(|&s| !cx.site(s).is_sib()).collect();
                if !ns.is_empty() {
                    cand = ns;
                }
            }
            if cand.len() > 1 {
                set(&mut r, Status::Ambiguous, format!("{} sites in its instruction", cand.len()));
                break 'one;
            }
            let sr = cand[0];
            let s = cx.site(sr);
            r.ours = Some(sr);
            r.why = how;
            if s.ops.0 == s.ops.1 {
                set(&mut r, Status::Equal, "both operands hold the same value".to_string());
                break 'one;
            }
            let wb = if e.opn == "OPINTRINSIC" { cx.writeback(p, dn.as_deref()) } else { None };
            if let Some(wb) = wb {
                let mn = split_ins(&listing[s.k].mn, "").0;
                if WRITEBACK.contains(&mn.trim_start_matches('v')) {
                    set(&mut r, Status::Hidden, format!("`{} = ... {} ...`: {} keeps {} in the destination whatever the sort", wb, wb, listing[s.k].mn, wb));
                    break 'one;
                }
            }
            if inp.ctx.x64 && e.opn == "OPADD" && !s.is_x87() && s.kind_name() != "sse"
                && nc[..2].iter().filter(|&&i| e.ops[i].kind == 6 && e.ops[i].mem.is_some()).count() == 1 {
                // `p + *q`: the load goes where codegen puts it whatever the sort says
                let names: Vec<String> = nc[..2].iter().filter(|&&i| e.ops[i].kind == 6).map(|&i| inp.m.opname(&e.ops[i])).collect();
                set(&mut r, Status::Memory, format!("a load operand ({}): placed by codegen, not by the sort", names.join(", ")));
                break 'one;
            }
            let (x, y) = (&e.ops[nc[0]], &e.ops[nc[1]]);
            if s.is_x87() && cx.either(x, y) {
                set(&mut r, Status::Either, EITHER.to_string());
                break 'one;
            }
            if s.kind_name() == "int" && cx.load_first(x, y, &e.opn, false) {
                let o = if x.kind == 6 { y } else { x };
                // (measured for a variable or a temporary)
                set(&mut r, if o.kind == 1 || o.kind == 2 { Status::Either } else { Status::Memory }, EITHER_INT.to_string());
                break 'one;
            }
            let (t, why) = partner(sr);
            let Some(tr) = t else {
                set(&mut r, Status::Unpaired, why);
                break 'one;
            };
            let t = cx.site(tr);
            r.theirs = Some(tr);
            let (mut sops, mut tops) = (s.ops, t.ops);
            if s.hide().is_some() || t.hide().is_some() {
                if !(s.form().is_some() || s.hide().is_none()) || !(t.form().is_some() || t.hide().is_none()) {
                    let h = [s, t].into_iter().find(|x| x.hide().is_some() && x.form().is_none()).unwrap().hide().unwrap().to_string();
                    set(&mut r, Status::Hidden, h + &why);
                    break 'one;
                }
                sops = s.form().unwrap_or(s.ops);
                tops = t.form().unwrap_or(t.ops);
            }
            if s.mem || t.mem {
                let who = if s.mem && !t.mem { "ours" } else if t.mem && !s.mem { "the original's" } else { "both" };
                set(&mut r, Status::Memory, format!("a memory operand ({}): the encoding is the same whichever operand comes first", who));
                break 'one;
            }
            if tops == sops {
                r.status = Status::Same;
                r.want = Some(vec![nc[0], nc[1]]);
            } else if tops == (sops.1, sops.0) {
                r.status = Status::Swap;
                r.want = Some(vec![nc[1], nc[0]]);
            } else {
                r.status = Status::Unpaired;
                r.why = "operand values differ".to_string();
            }
            r.why += &why;
        }
        recs.push(r);
    }
    // one instruction read for two sorts (a lowered tuple found through a shared source): neither is trusted
    // (the same tuple sorted twice in the pass is one sort, read once)
    let mut claim: HashMap<SRef, Vec<usize>> = HashMap::new();
    for (i, r) in recs.iter().enumerate() {
        if let Some(o) = r.ours {
            claim.entry(o).or_default().push(i);
        }
    }
    for rs in claim.values() {
        if rs.iter().map(|&i| recs[i].ptr).collect::<HashSet<_>>().len() > 1 {
            for &i in rs {
                let r = &mut recs[i];
                let touched = match r.status {
                    Status::Memory | Status::Unpaired | Status::Equal | Status::Part => true,
                    Status::Unknown | Status::Fixed | Status::Nary | Status::Forced | Status::Gone | Status::Ambiguous | Status::Hidden
                    | Status::Either | Status::Same | Status::Swap => r.want.is_some(),
                };
                if touched {
                    r.status = Status::Ambiguous;
                    r.want = None;
                    r.why = format!("its instruction is also the one found for {} other sort(s)", rs.len() - 1);
                }
            }
        }
    }
    let Cx { vals, sites, extra, .. } = cx;
    Analysis { vals, sites, extra, recs }
}

/// The site as JSON (for the Python callers and the diff test).
pub fn site_json(s: &Site) -> Value {
    let pair = |p: (V, V)| serde_json::json!([p.0, p.1]);
    serde_json::json!({
        "k": s.k, "kind": s.kind_name(), "fam": s.fam, "w": s.w, "ops": pair(s.ops), "mem": s.mem, "text": s.text,
        "res": s.res(), "form": s.form().map(pair), "hide": s.hide(),
        "j": match &s.kind { crate::column::Kind::Sib { j, .. } => Some(*j), _ => None },
    })
}
