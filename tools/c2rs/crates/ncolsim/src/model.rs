//! The NColor model of tools/ncolsim.py (docs/c2/ncolor.md): priorities, the order walk and its rules, NColBestCoverage,
//! the region minimisation, the preference windows, replay and simulate. Function names follow the Python ones.

use crate::data::{Cand, Rec, Rg, State};
use crate::il::{self, Key, Tup};
use indexmap::IndexMap;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

// ------------------------------------------------------------------------------------------------ registers

pub const INT_ORDER: [&str; 15] = ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "rbx", "rdi", "rsi", "rbp", "r14", "r15", "r12", "r13"];
pub const FULL: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
pub const XMM: [&str; 16] = ["xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12",
    "xmm13", "xmm14", "xmm15"];
const XBANKS: [i64; 2] = [320, 336];
const XMASTER: i64 = 112;
const T1_ORDER: [&str; 7] = ["rax", "rcx", "rdx", "rbx", "rdi", "rsi", "rbp"];
const T2_ORDER: [&str; 8] = ["r8", "r9", "r10", "r11", "r14", "r15", "r12", "r13"];

pub fn num(r: &str) -> Option<i64> {
    if let Some(k) = FULL.iter().position(|x| *x == r) {
        return Some(k as i64 + 1);
    }
    XMM.iter().position(|x| *x == r).map(|k| 144 + k as i64)
}

pub fn saved(r: &str) -> bool {
    matches!(r, "rbx" | "rdi" | "rsi" | "rbp" | "r12" | "r13" | "r14" | "r15") || XMM[6..].contains(&r)
}

/// ncolsim.ALIAS
pub fn alias(name: &str) -> Option<&'static str> {
    static A: OnceLock<HashMap<String, &'static str>> = OnceLock::new();
    let m = A.get_or_init(|| {
        let mut m = HashMap::new();
        for (full, parts) in [("rax", "eax ax al ah"), ("rcx", "ecx cx cl ch"), ("rdx", "edx dx dl dh"), ("rbx", "ebx bx bl bh"),
                              ("rsi", "esi si sil"), ("rdi", "edi di dil"), ("rbp", "ebp bp bpl"), ("rsp", "esp sp spl")] {
            let f: &'static str = FULL[FULL.iter().position(|x| *x == full).unwrap()];
            m.insert(full.to_string(), f);
            for p in parts.split(' ') {
                m.insert(p.to_string(), f);
            }
        }
        for k in 8..16 {
            let f: &'static str = FULL[k];
            for w in ["", "d", "w", "b"] {
                m.insert(format!("r{}{}", k, w), f);
            }
        }
        for k in 0..16 {
            let x: &'static str = XMM[k];
            for pre in ["", "d", "i", "f"] {
                for suf in ["", "h", "l", "s"] {
                    m.insert(format!("{}xmm{}{}", pre, k, suf), x);
                }
            }
            m.insert(format!("ymm{}", k), x);
            m.insert(format!("ymm{}h", k), x);
        }
        m
    });
    m.get(name).copied()
}

/// ncolsim.regname
pub fn regname(n: i64) -> Option<&'static str> {
    if (1..=64).contains(&n) {
        return Some(FULL[((n - 1) % 16) as usize]);
    }
    if (112..=351).contains(&n) {
        return Some(XMM[(n - 144).rem_euclid(16) as usize]);
    }
    None
}

// ---------------------------------------------------------------------------------------------------- walk

static WALK: OnceLock<Vec<String>> = OnceLock::new();

pub fn set_walk(w: Vec<String>) {
    let _ = WALK.set(w);
}

pub fn walk_has(k: &str) -> bool {
    WALK.get().map(|w| w.iter().any(|x| x == k)).unwrap_or(false)
}

pub const WALK_FULL: [&str; 17] = ["extra", "cut", "extend", "r15b", "strict", "used", "cover", "bound", "pwlink", "minreg",
    "swcase", "remainder", "uniq", "loadedmem", "improve", "single", "regfold"];

// --------------------------------------------------------------------------------------------- small pieces

/// Python list[i] with a negative index counted from the end (None: IndexError)
fn pyget<T: Copy>(v: &[T], i: i64) -> Option<T> {
    let k = if i < 0 { v.len() as i64 + i } else { i };
    if k < 0 || k >= v.len() as i64 { None } else { Some(v[k as usize]) }
}

fn pyidx(len: usize, i: i64) -> usize {
    let k = if i < 0 { len as i64 + i } else { i };
    if k < 0 || k >= len as i64 {
        crate::die("IndexError: list index out of range");
    }
    k as usize
}

pub fn blockof(st: &State, t: i64) -> Option<i64> {
    if t >= 0 && (t as usize) < st.blk.len() { Some(st.blk[t as usize]) } else { None }
}

pub fn depth(st: &State, b: i64) -> i64 {
    let i = b * 13 + 11;
    if i < st.info.len() as i64 { pyget(&st.info, i).unwrap_or_else(|| crate::die("IndexError: list index out of range")) } else { 0 }
}

fn blk_req(f: &Rec, t: i64) -> i64 {
    f.blk_of(t).unwrap_or_else(|| crate::die("TypeError: a block number is None"))
}

/// ncolsim.prio
pub fn prio(c: &Cand, st: Option<&State>) -> Option<i64> {
    let st = st?;
    let (ranges, first, last, apps) = match &c.prio_input {
        Some(pi) => (&pi.ranges, pi.first, pi.last, pi.apps.as_slice()),
        None => (&c.ranges, c.first, c.last, c.apps.as_slice()),
    };
    if ranges.is_empty() {
        return None;
    }
    let te = || crate::die("TypeError: '<=' not supported between instances of 'int' and 'NoneType'");
    let (cf, cl) = (first.unwrap_or_else(te), last.unwrap_or_else(te));
    let (bf, bl) = (blockof(st, cf)?, blockof(st, cl)?);
    if bf == bl {
        return Some(st.ntup - (cl - cf));
    }
    let sh = |b: i64| if st.speed { 2 * depth(st, b) } else { 0 };
    let live = |b: i64| if b < st.live.len() as i64 { pyget(&st.live, b).unwrap_or(0) } else { 0 };
    let mut total = 0i64;
    let mut cur = 0usize;
    for &(lo, hi) in ranges.iter() {
        let (bl, bh) = (blockof(st, lo)?, blockof(st, hi)?);
        for b in bl..=bh {
            if cur < apps.len() && blockof(st, apps[cur]) == Some(b) {
                let mut k = 0i64;
                while cur < apps.len() && blockof(st, apps[cur]) == Some(b) {
                    k += 1;
                    cur += 1;
                }
                total += (((st.maxlive + 4) - live(b)) * k * 8) << sh(b);
            } else {
                total -= live(b) << sh(b);
            }
        }
    }
    Some(total)
}

pub fn covers(av: &[Rg], ranges: &[Rg]) -> bool {
    ranges.iter().all(|&(lo, hi)| av.iter().any(|&(b, e)| b <= lo && hi <= e))
}

pub fn cut(av: &[Rg], ranges: &[Rg]) -> Vec<Rg> {
    let mut out = av.to_vec();
    for &(lo, hi) in ranges {
        let mut nxt = vec![];
        for &(b, e) in &out {
            if hi < b || e < lo {
                nxt.push((b, e));
                continue;
            }
            if b < lo {
                nxt.push((b, lo));
            }
            if hi < e {
                nxt.push((hi, e));
            }
        }
        out = nxt;
    }
    out
}

fn free_since(av: &[Rg], lo: i64) -> Option<i64> {
    av.iter().find(|&&(b, e)| b <= lo && lo <= e).map(|&(b, _)| lo - b)
}

fn anti(i: usize) -> &'static [&'static str] {
    match i {
        0 => &["r12"],
        1 => &["rbp", "r13"],
        2 => &["r12", "rbp", "r13"],
        _ => crate::die(&format!("KeyError: {}", i)),
    }
}

/// The availability lists (ncolsim.Avail: the xmm family seen through one bank).
#[derive(Clone, Debug)]
pub struct Avail {
    pub m: IndexMap<i64, Vec<Rg>>,
    pub bank: Option<i64>,
}

impl Avail {
    fn k(&self, n: i64) -> i64 {
        if (144..160).contains(&n) { self.bank.unwrap_or(XBANKS[0]) + (n - 144) } else { n }
    }
    pub fn has(&self, n: i64) -> bool {
        self.m.contains_key(&self.k(n))
    }
    pub fn get(&self, n: i64) -> &Vec<Rg> {
        self.m.get(&self.k(n)).unwrap_or_else(|| crate::die(&format!("KeyError: {}", n)))
    }
    pub fn set(&mut self, n: i64, v: Vec<Rg>) {
        if (144..160).contains(&n) {
            for b in XBANKS {
                if self.m.contains_key(&(b + n - 144)) {
                    self.m.insert(b + n - 144, v.clone());
                }
            }
        } else {
            self.m.insert(n, v);
        }
    }
    pub fn has_r(&self, r: &str) -> bool {
        num(r).map(|n| self.has(n)).unwrap_or(false)
    }
}

pub fn avail_of(st: &State) -> Avail {
    let mut m = IndexMap::new();
    for (r, v) in st.avail.as_ref().unwrap_or_else(|| crate::die("KeyError: 'avail'")) {
        m.insert(*r, v.clone());
    }
    Avail { m, bank: None }
}

/// The preference windows the order walk sees: a dict as read, or the linked lists (PWLinks).
#[derive(Clone, Debug)]
pub enum Pw {
    Dict(IndexMap<i64, Vec<Rg>>),
    Links(PwLinks),
}

#[derive(Clone, Debug)]
pub struct Node {
    w: Rg,
    next: Option<usize>,
    prev: Option<usize>,
    linked: bool,
}

#[derive(Clone, Debug)]
pub struct PwLinks {
    order: Vec<i64>,
    head: HashMap<i64, Option<usize>>,
    nodes: HashMap<i64, Vec<Node>>,
}

/// Python's iteration order of a set of small non-negative ints built by union (ascending; the set's table is larger
/// than its largest key for the register numbers involved).
fn set_order(keys: impl Iterator<Item = i64>) -> Vec<i64> {
    let s: BTreeSet<i64> = keys.collect();
    s.into_iter().collect()
}

impl PwLinks {
    fn new(vis: &IndexMap<i64, Vec<Rg>>, hid: Option<&IndexMap<i64, Vec<Rg>>>) -> PwLinks {
        let empty = IndexMap::new();
        let hid = hid.unwrap_or(&empty);
        let order = set_order(vis.keys().cloned().chain(hid.keys().cloned()));
        let mut head = HashMap::new();
        let mut nodes = HashMap::new();
        for &r in &order {
            let h = hid.get(&r).cloned().unwrap_or_default();
            let ws: Vec<Rg> = h.iter().cloned().chain(vis.get(&r).cloned().unwrap_or_default()).collect();
            let n = ws.len();
            let ns: Vec<Node> = ws.into_iter().enumerate().map(|(i, w)| Node {
                w, next: if i + 1 < n { Some(i + 1) } else { None }, prev: if i > 0 { Some(i - 1) } else { None }, linked: true,
            }).collect();
            head.insert(r, if n > h.len() { Some(h.len()) } else { None });
            nodes.insert(r, ns);
        }
        PwLinks { order, head, nodes }
    }
    fn walk(&self, r: i64) -> Vec<Rg> {
        let mut out = vec![];
        let ns = &self.nodes[&r];
        let mut x = self.head.get(&r).cloned().flatten();
        let mut k = 0;
        while let Some(i) = x {
            if k >= 10000 {
                break;
            }
            out.push(ns[i].w);
            x = ns[i].next;
            k += 1;
        }
        out
    }
    fn drop_(&mut self, own: Rg) {
        for &r in &self.order {
            let ns = self.nodes.get_mut(&r).unwrap();
            let x = match ns.iter().position(|n| n.linked && n.w == own) {
                Some(x) => x,
                None => continue,
            };
            ns[x].linked = false;
            let (nx, pv) = (ns[x].next, ns[x].prev);
            if let Some(n) = nx {
                ns[n].prev = pv;
            }
            match pv {
                Some(p) => ns[p].next = nx,
                None => {
                    self.head.insert(r, nx);
                }
            }
            return;
        }
    }
}

impl Pw {
    pub fn get(&self, n: i64) -> Vec<Rg> {
        match self {
            Pw::Dict(m) => m.get(&n).cloned().unwrap_or_default(),
            Pw::Links(l) => if l.head.contains_key(&n) { l.walk(n) } else { vec![] },
        }
    }
    fn items(&self) -> Vec<(i64, Vec<Rg>)> {
        match self {
            Pw::Dict(m) => m.iter().map(|(k, v)| (*k, v.clone())).collect(),
            Pw::Links(l) => l.order.iter().map(|r| (*r, l.walk(*r))).collect(),
        }
    }
}

fn to_map(v: &[(i64, Vec<Rg>)]) -> IndexMap<i64, Vec<Rg>> {
    v.iter().cloned().collect()
}

/// ncolsim.il_prefwin_lists
fn il_prefwin_lists(cands: &mut Vec<(i64, i64, Rg)>) -> (IndexMap<i64, Vec<Rg>>, IndexMap<i64, Vec<Rg>>) {
    cands.sort();
    let mut lists: IndexMap<i64, Vec<Rg>> = IndexMap::new();
    let mut heads: HashMap<i64, usize> = HashMap::new();
    for &(_i, r, w) in cands.iter() {
        let l = lists.entry(r).or_default();
        let h = *heads.entry(r).or_insert(0);
        let k = (h..l.len()).find(|&j| l[j].0 >= w.0).unwrap_or(l.len());
        l.insert(k, w);
        if k == h && l.len() > 1 {
            heads.insert(r, h + 1);
        }
    }
    let vis = lists.iter().map(|(r, l)| (*r, l[heads[r]..].to_vec())).collect();
    let hid = lists.iter().filter(|(r, _)| heads[*r] != 0).map(|(r, l)| (*r, l[..heads[r]].to_vec())).collect();
    (vis, hid)
}

/// ncolsim.pw_init
fn pw_init(st: &State, cands: &[Cand]) -> Option<Pw> {
    let pwv = st.prefwin.as_ref()?;
    if walk_has("pwlink") {
        if let Some(h) = &st.prefwin_hidden {
            return Some(Pw::Links(PwLinks::new(&to_map(pwv), Some(&to_map(h)))));
        }
        let mut cs: Vec<(i64, i64, Rg)> = cands.iter().filter(|c| c.tied.is_some() && c.prefwin.is_some() && !c.apps.is_empty())
            .map(|c| (c.index.unwrap_or(0), c.tied.unwrap(), c.prefwin.unwrap())).collect();
        let (vis, hid) = il_prefwin_lists(&mut cs);
        let tv: IndexMap<i64, Vec<Rg>> = pwv.iter().filter(|(_, v)| !v.is_empty()).cloned().collect();
        let visn: HashMap<i64, Vec<Rg>> = vis.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (*k, v.clone())).collect();
        let tvn: HashMap<i64, Vec<Rg>> = tv.iter().map(|(k, v)| (*k, v.clone())).collect();
        if visn == tvn {
            return Some(Pw::Links(PwLinks::new(&tv, Some(&hid))));
        }
    }
    Some(Pw::Dict(to_map(pwv)))
}

type Hidden = Option<IndexMap<i64, Vec<Rg>>>;

fn pw_hidden(st: &State) -> Hidden {
    st.prefwin_hidden.as_ref().map(|h| to_map(h))
}

fn pw_drop(pw: &mut Option<Pw>, own: Rg, hidden: &mut Hidden, ghost: &mut HashSet<i64>) {
    match pw {
        Some(Pw::Links(l)) => l.drop_(own),
        Some(Pw::Dict(m)) => {
            if let Some(h) = hidden.as_mut() {
                for (_r, v) in h.iter_mut() {
                    if let Some(k) = v.iter().position(|w| *w == own) {
                        v.remove(k);
                        return;
                    }
                }
            }
            let keys: Vec<i64> = m.keys().cloned().collect();
            for r in keys {
                if m[&r].contains(&own) {
                    if let Some(h) = hidden.as_ref() {
                        if ghost.contains(&r) || (h.get(&r).map(|x| !x.is_empty()).unwrap_or(false) && m[&r][0] == own) {
                            ghost.insert(r);
                            return;
                        }
                    }
                    let v: Vec<Rg> = m[&r].iter().cloned().filter(|x| *x != own).collect();
                    m.insert(r, v);
                    return;
                }
            }
        }
        None => {}
    }
}

/// ncolsim.useable: the master registers of the region's useable set
pub fn useable(c: &Cand) -> Option<HashSet<&'static str>> {
    let u = c.useable0.as_ref()?;
    if u.len() < 3 {
        return None;
    }
    let mask = ((u[2] as i128) << 32) | u[1] as i128;
    Some((0..64).filter(|i| mask >> i & 1 != 0).filter_map(|i| regname(u[0] + i)).collect())
}

fn xbank(c: &Cand) -> Option<i64> {
    let u = c.useable0.as_ref()?;
    if u.len() < 3 {
        return None;
    }
    let mask = ((u[2] as i128) << 32) | u[1] as i128;
    let nums: Vec<i64> = (0..64).filter(|i| mask >> i & 1 != 0).map(|i| u[0] + i).collect();
    XBANKS.iter().cloned().find(|&b| !nums.is_empty() && b <= nums[0] && nums[0] < b + 16)
}

pub fn klass(c: &Cand) -> &'static str {
    let r = c.regions.first().map(|r| r.reg.as_str()).unwrap_or("");
    if alias(r).map(|g| g.starts_with("xmm")).unwrap_or(false) { "xmm" } else { "int" }
}

fn avoid(c: &Cand, st: &State) -> &'static [&'static str] {
    let a = c.anti_r0;
    for (i, x) in st.anti.iter().enumerate() {
        if a != 0 && *x == a {
            return anti(i);
        }
    }
    &[]
}

fn byte_set(c: &Cand) -> bool {
    let u = match &c.useable0 {
        Some(u) if u.len() >= 3 && u[0] == 0 => u,
        _ => return false,
    };
    let m = ((u[2] as i128) << 32) | u[1] as i128;
    (m >> 49) != 0 && (m & ((1i128 << 49) - 2)) == 0
}

// ---------------------------------------------------------------------------------------- the IL predicates

fn phys_in<'a>(texts: impl IntoIterator<Item = &'a String>) -> HashSet<&'static str> {
    let mut out = HashSet::new();
    for x in texts {
        let ch: Vec<char> = x.chars().collect();
        let mut i = 0;
        while i < ch.len() {
            let c = ch[i];
            let prev_ok = i == 0 || !(ch[i - 1].is_alphanumeric() || ch[i - 1] == '_' || ch[i - 1] == '$');
            if c.is_ascii_lowercase() && prev_ok {
                let mut j = i + 1;
                while j < ch.len() && (ch[j].is_ascii_lowercase() || ch[j].is_ascii_digit()) {
                    j += 1;
                }
                if j < ch.len() && ch[j] == '=' {
                    let m: String = ch[i..j].iter().collect();
                    if let Some(g) = alias(&m) {
                        out.insert(g);
                    }
                    i = j;
                    continue;
                }
            }
            i += 1;
        }
    }
    out
}

fn first_overlap(av: &[Rg], lo: i64, hi: i64) -> Option<usize> {
    av.iter().position(|&(b, e)| e >= lo && b <= hi)
}

fn copy_op(t: &Tup) -> bool {
    const C: [&str; 14] = ["mov", "movaps", "movapd", "movdqa", "movdqu", "movsdx", "movsd", "movss", "vmovapd", "vmovaps", "vmovdqa",
        "vmovdqu", "vmovsd", "vmovss"];
    if t.kind != "I" || !C.contains(&t.op.as_str()) {
        return false;
    }
    if matches!(t.op.as_str(), "movsdx" | "movsd" | "movss" | "vmovsd" | "vmovss") {
        let w = t.words();
        return w.len() > 4 && (w[4] & 0x1f000) == 0x5000;
    }
    true
}

fn touches(t: &Tup, sym: Option<i64>, side: char) -> bool {
    let (ks, rs) = if side == 's' { (&t.srck, &t.srcr) } else { (&t.dstk, &t.dstr) };
    ks.iter().enumerate().any(|(i, k)| matches!(k, Some(1) | Some(2)) && i < rs.len() && rs[i] == sym)
}

fn tkind(t: &Tup) -> Option<i64> {
    let w = t.words();
    if w.len() > 3 { Some(w[3] & 0xff) } else { None }
}

fn is_instr(t: Option<&Tup>) -> bool {
    t.map(|t| t.kind == "I").unwrap_or(false)
}

fn noload_def(t: Option<&Tup>, sym: Option<i64>) -> bool {
    let t = match t {
        Some(t) if t.kind == "I" => t,
        _ => return false,
    };
    if sym.is_none() {
        return false;
    }
    let whole = t.dstk.iter().enumerate().any(|(i, k)| {
        i < t.dstr.len() && t.dstr[i] == sym && (i >= t.dstv.len() || t.dstv[i].0) && matches!(k, Some(1) | Some(2))
    });
    whole && !touches(t, sym, 's')
}

type Extra = Vec<(&'static str, i64, i64)>;

/// ncolsim.extra_avail
fn extra_avail(f: &Rec, c: &Cand, av: &mut Avail) -> Extra {
    let sym = match (f.tm(), c.sym) {
        (Some(_), Some(s)) => s,
        _ => return vec![],
    };
    let mut out = vec![];
    let apps: BTreeSet<i64> = c.apps.iter().cloned().collect();
    for n in apps {
        let t = match f.tup(n) {
            Some(t) => t,
            None => continue,
        };
        if !copy_op(t) || t.srck.first() != Some(&Some(1)) || t.dstk.first() != Some(&Some(1)) {
            continue;
        }
        let ls = t.ls();
        let nd = t.dst.len();
        let s0 = if ls.len() > nd { ls[nd].as_ref() } else { None };
        let d0 = ls.first().and_then(|x| x.as_ref());
        let s0 = match s0 { Some(v) if !v.is_empty() => v, _ => continue };
        let d0 = match d0 { Some(v) if !v.is_empty() => v, _ => continue };
        if s0[0] != sym || d0.len() < 4 || (d0[3] & 0xff) != 3 {
            continue;
        }
        let lw: &[i64] = t.leafwords.first().map(|v| v.as_slice()).unwrap_or(&[]);
        if lw.len() < 11 || lw[10] == 0 {
            continue;
        }
        let (_cn, ph) = il::regleaf(&t.dst[0]);
        let p = match ph.as_deref().and_then(alias) {
            Some(p) => p,
            None => continue,
        };
        let pn = match num(p) { Some(n) if av.has(n) => n, _ => continue };
        let lst = av.get(pn).clone();
        let i = match first_overlap(&lst, n, n) {
            Some(i) if lst[i].1 == n && i + 1 < lst.len() => i,
            _ => continue,
        };
        let u = lst[i + 1].0;
        let tu = match f.tup(u) {
            Some(tu) if tu.kind == "I" && tu.op != "op577" => tu,
            _ => continue,
        };
        if f.blk_of(n) != f.blk_of(u) {
            continue;
        }
        if !phys_in(&tu.src).contains(p) || phys_in(&tu.dst).contains(p) {
            continue;
        }
        let mut bad = false;
        for k in n + 1..u {
            let y = match f.tup(k) { Some(y) if y.kind == "I" => y, _ => continue };
            if y.dstr.contains(&Some(sym)) || phys_in(&y.dst).contains(p) {
                bad = true;
                break;
            }
        }
        if bad {
            continue;
        }
        let mut l2 = lst.clone();
        let j = (lst[i].0, lst[i + 1].1);
        l2.splice(i..i + 2, [j]);
        av.set(pn, l2);
        out.push((p, n, u));
    }
    out
}

fn restore_extra(av: &mut Avail, extra: &Extra) {
    for &(p, t, u) in extra {
        let pn = num(p).unwrap();
        let mut lst = av.get(pn).clone();
        let i = match first_overlap(&lst, t, u) {
            Some(i) => i,
            None => continue,
        };
        let (b, e) = lst[i];
        if b > t {
            lst[i] = (u, e);
        } else if e < u {
            lst[i] = (b, t);
        } else {
            lst.splice(i..i + 1, [(b, t), (u, e)]);
        }
        av.set(pn, lst);
    }
}

fn cut_exact(f: &Rec, av: &[Rg], ranges: &[Rg], sym: Option<i64>) -> Vec<Rg> {
    let mut rg: Vec<Rg> = ranges.to_vec();
    rg.sort();
    let mut out = av.to_vec();
    for (k, &(lo, hi)) in rg.iter().enumerate() {
        let (tb, te) = (f.tup(lo), f.tup(hi));
        let keep_lo = is_instr(tb) && !matches!(tkind(tb.unwrap()), Some(0x11) | Some(0x13)) && !touches(tb.unwrap(), sym, 's');
        let mut keep_hi = is_instr(te) && !matches!(tkind(te.unwrap()), Some(0x11) | Some(0x13)) && !touches(te.unwrap(), sym, 'd');
        if keep_hi && k + 1 < rg.len() && rg[k + 1].0 <= hi + 1 {
            if let Some(nb) = f.tup(hi + 1) {
                if nb.kind == "B" {
                    keep_hi = false;
                }
            }
        }
        let mut nxt = vec![];
        for &(b, e) in &out {
            if hi < b || e < lo {
                nxt.push((b, e));
                continue;
            }
            if b < lo {
                nxt.push((b, if keep_lo { lo } else { lo - 1 }));
            }
            if hi < e {
                nxt.push((if keep_hi { hi } else { hi + 1 }, e));
            }
        }
        out = nxt;
    }
    out
}

fn cut_of(f: &Rec, c: &Cand, lst: &[Rg], ranges: &[Rg]) -> Vec<Rg> {
    if walk_has("cut") && c.sym.is_some() && f.tm().is_some() {
        return cut_exact(f, lst, ranges, c.sym);
    }
    cut(lst, ranges)
}

/// root -> [[register, ranges]] of the regions processed so far
pub type Done = IndexMap<Option<i64>, Vec<(&'static str, Vec<Rg>)>>;

/// ncolsim.fold_info (the IL's processing-time folds by root; {} when the IL has none or raises)
fn fold_info(f: &Rec) -> &HashMap<Key, (Vec<i64>, Vec<i64>)> {
    f.folds.get_or_init(|| {
        let mut out = HashMap::new();
        if let Some(il) = &f.il {
            let r = (|| -> il::R<Vec<(Key, i64, Vec<i64>, Vec<i64>)>> {
                let tups = il::il_parse(il)?;
                let x = il::il_inputs(il)?;
                il::proc_folds(&tups, &x)
            })();
            if let Ok(v) = r {
                for (t, _d, uses, srcs) in v {
                    out.insert(t, (uses, srcs));
                }
            }
        }
        out
    })
}

fn fold_extend(f: &Rec, c: &Cand, done: &mut Done, av: &mut Avail) {
    let info = match c.sym.and_then(|s| fold_info(f).get(&Key::Int(s))) {
        Some(i) => i.clone(),
        None => return,
    };
    let (uses, srcs) = info;
    for q in srcs {
        let regs = match done.get_mut(&Some(q)) {
            Some(r) if !r.is_empty() => r,
            _ => continue,
        };
        for &u in &uses {
            if regs.iter().any(|(_r, rg)| rg.iter().any(|&(lo, hi)| lo <= u && u <= hi)) {
                continue;
            }
            let mut best: Option<(usize, usize, i64)> = None;
            for (k, (_r, rg)) in regs.iter().enumerate() {
                for (j, &(_lo, hi)) in rg.iter().enumerate() {
                    if hi < u && (best.is_none() || hi > best.unwrap().2) {
                        best = Some((k, j, hi));
                    }
                }
            }
            let (k, j, hi) = match best {
                Some(b) => b,
                None => continue,
            };
            let r = regs[k].0;
            regs[k].1[j] = (regs[k].1[j].0, u);
            if let Some(rn) = num(r).filter(|n| av.has(*n)) {
                let lst = av.get(rn).clone();
                let te = f.tup(u);
                let keep_hi = is_instr(te) && !matches!(tkind(te.unwrap()), Some(0x11) | Some(0x13)) && !touches(te.unwrap(), Some(q), 'd');
                let mut out = vec![];
                for (b, e) in lst {
                    if u < b || e < hi {
                        out.push((b, e));
                        continue;
                    }
                    if b < hi {
                        out.push((b, hi - 1));
                    }
                    if u < e {
                        out.push((if keep_hi { u } else { u + 1 }, e));
                    }
                }
                av.set(rn, out);
            }
        }
    }
}

/// ncolsim._in_list (NColPhysregInOprList)
fn in_list(f: &Rec, t: i64, side: char, p: &str, done: Option<&Done>) -> bool {
    let x = match f.tup(t) {
        Some(x) if x.kind == "I" => x,
        _ => return false,
    };
    let (texts, ks, rs) = if side == 'd' { (&x.dst, &x.dstk, &x.dstr) } else { (&x.src, &x.srck, &x.srcr) };
    if phys_in(texts).contains(p) {
        return true;
    }
    for (k, r) in ks.iter().zip(rs.iter()) {
        if *k == Some(1) {
            if let Some(d) = done.filter(|d| !d.is_empty()) {
                if let Some(v) = d.get(r) {
                    for (reg, rg) in v {
                        if *reg == p && rg.iter().any(|&(lo, hi)| lo <= t && t <= hi) {
                            return true;
                        }
                    }
                }
            }
        }
        if *k == Some(0xa) {
            for rs_ in &f.regsets {
                if rs_.n == Some(t) && rs_.regs.iter().any(|n| regname(*n) == Some(p)) {
                    return true;
                }
            }
        }
    }
    false
}

fn covers_exact(f: &Rec, c: &Cand, lst: &[Rg], ranges: &[Rg], p: &str, done: Option<&Done>) -> bool {
    let sym = c.sym;
    for &(lo, hi) in ranges {
        let nd = match lst.iter().find(|&&(b, e)| b <= lo && hi <= e) {
            Some(nd) => *nd,
            None => return false,
        };
        if f.tm().is_none() || sym.is_none() {
            continue;
        }
        if lo == nd.0 && is_instr(f.tup(lo)) {
            let x = f.tup(lo);
            if (touches(x.unwrap(), sym, 's') || !noload_def(x, sym)) && in_list(f, lo, 's', p, done) {
                return false;
            }
        }
        if hi == nd.1 && is_instr(f.tup(hi)) {
            if touches(f.tup(hi).unwrap(), sym, 'd') && in_list(f, hi, 'd', p, done) {
                return false;
            }
        }
    }
    true
}

// ------------------------------------------------------------------------------------------ NColBestCoverage

#[derive(Clone, Copy, Debug, Default)]
struct Fb {
    own: i64,
    cont: i64,
    start: i64,
    end: i64,
    mark: i64,
    pas: bool,
}

#[derive(Clone, Debug)]
struct Cl {
    id: i64,
    fb: i64,
    lb: i64,
    begin: i64,
    end: i64,
    benefit: i64,
    cost: i64,
}

fn merge(clusters: &mut Vec<Cl>, cid: i64, f680: &mut HashMap<i64, Fb>, other: i64) {
    let oi = match clusters.iter().position(|x| x.id == other) {
        Some(i) => i,
        None => return,
    };
    if other == cid {
        return;
    }
    let o = clusters.remove(oi);
    let ci = clusters.iter().position(|x| x.id == cid).unwrap();
    clusters[ci].benefit += o.benefit;
    clusters[ci].cost += o.cost;
    for k in o.fb..=o.lb {
        if let Some(v) = f680.get_mut(&k) {
            if v.own == other {
                v.own = cid;
            }
            if v.cont == other {
                v.cont = cid;
            }
        }
    }
    clusters[ci].fb = clusters[ci].fb.min(o.fb);
    clusters[ci].lb = clusters[ci].lb.max(o.lb);
}

fn cluster_pieces(c: &Cl, f680: &HashMap<i64, Fb>, bfirst: &[i64], blast: &[i64]) -> Vec<(i64, i64, i64)> {
    let i = c.id;
    let g = |k: i64| f680.get(&k).cloned().unwrap_or_default();
    if c.fb == c.lb && !(g(c.fb).own == i && g(c.fb).cont == i) {
        return vec![(c.begin, c.end, (g(c.fb).cont != i) as i64)];
    }
    let mut out = vec![];
    for k in c.fb..=c.lb {
        let v = g(k);
        let (bf, bl) = (bfirst[pyidx(bfirst.len(), k)], blast[pyidx(blast.len(), k)]);
        if v.own == i {
            if v.cont == i {
                if v.end != 0 {
                    out.push((bf, v.end, 1));
                    out.push((v.start, bl, 0));
                } else {
                    out.push((bf, bl, 0));
                }
            } else {
                out.push((bf, v.end, 1));
            }
        } else if v.cont == i {
            out.push((v.start, bl, 0));
        }
    }
    out
}

/// ncolsim.best_coverage -> (register or None, the covered ranges, the pieces with their flags)
fn best_coverage(f: &Rec, c: &Cand, av: &Avail, ranges: &[Rg], order: &[&'static str], use_: &Option<HashSet<&'static str>>,
                 done: Option<&Done>) -> (Option<&'static str>, Vec<Rg>, Vec<(i64, i64, i64)>) {
    if f.tm().is_none() || ranges.is_empty() {
        return (None, vec![], vec![]);
    }
    let st = f.st();
    let ctx = f.bc();
    let sym = c.sym;
    let mut rg: Vec<Rg> = ranges.to_vec();
    rg.sort();
    let (first, last) = (rg[0].0, rg[rg.len() - 1].1);
    let blk = |t: i64| f.blk_of(t);
    let (bfirst, blast) = (&ctx.first, &ctx.last);
    let speed = st.speed;
    let sh = |t: i64| if speed { 2 * depth(st, blk_req(f, t)) } else { 0 };
    let (b0, b1) = match (blk(first), blk(last)) {
        (Some(a), Some(b)) => (a, b),
        _ => return (None, vec![], vec![]),
    };
    let bf = |b: i64| bfirst[pyidx(bfirst.len(), b)];
    let bl = |b: i64| blast[pyidx(blast.len(), b)];
    let mut rng_at: HashMap<i64, Rg> = HashMap::new();
    for &r in &rg {
        rng_at.insert(r.0, r);
        for b in blk_req(f, r.0) + 1..=blk_req(f, r.1) {
            rng_at.insert(bf(b), r);
        }
    }
    let mut apps: Vec<i64> = c.apps.iter().cloned().filter(|&a| first <= a && a <= last && rg.iter().any(|&(lo, hi)| lo <= a && a <= hi)).collect();
    apps.sort();
    let mut byblk: HashMap<i64, Vec<i64>> = HashMap::new();
    for &a in &apps {
        byblk.entry(blk_req(f, a)).or_default().push(a);
    }
    let has_ap = |byblk: &HashMap<i64, Vec<i64>>, j: i64| byblk.get(&j).map(|v| !v.is_empty()).unwrap_or(false);
    let node_at = |lst: &[Rg], t: i64| lst.iter().find(|&&(b, e)| b <= t && t <= e).cloned();
    let src_has = |t: i64, p: &str| in_list(f, t, 's', p, done);
    let dst_has = |t: i64, p: &str| in_list(f, t, 'd', p, done);
    let can_start = |t: i64, p: &str| {
        let x = f.tup(t);
        if !is_instr(x) {
            return true;
        }
        if !touches(x.unwrap(), sym, 's') && noload_def(x, sym) {
            return true;
        }
        !src_has(t, p)
    };
    let can_end = |t: i64, p: &str| {
        let x = f.tup(t);
        if !is_instr(x) {
            return true;
        }
        !(dst_has(t, p) && touches(x.unwrap(), sym, 'd'))
    };
    let appears_in_loop = |j: i64| {
        match ctx.loop_[pyidx(ctx.loop_.len(), j)] {
            None => true,
            Some((s0, s1)) => ((s0 as i64).max(b0)..=(s1 as i64).min(b1)).any(|k| has_ap(&byblk, k)),
        }
    };
    let succ = |b: i64| &ctx.succ[pyidx(ctx.succ.len(), b)];
    let preds = |b: i64| &ctx.preds[pyidx(ctx.preds.len(), b)];
    let mut best: Option<i64> = None;
    let mut best_r: Option<&'static str> = None;
    let mut best_cl: Option<Cl> = None;
    let mut best_f680: HashMap<i64, Fb> = HashMap::new();
    for &r in order {
        if let Some(u) = use_ {
            if !u.contains(r) {
                continue;
            }
        }
        if !av.has(num(r).unwrap()) {
            continue;
        }
        let lst = av.get(num(r).unwrap());
        let avail = |t: i64| lst.iter().any(|&(b, e)| b <= t && t <= e);
        let mut f680: HashMap<i64, Fb> = HashMap::new();
        let mut left: HashMap<i64, i64> = HashMap::new();
        for &a in &apps {
            *left.entry(a).or_insert(0) += 1;
        }
        let mut clusters: Vec<Cl> = vec![];
        let mut cid = 1i64;
        for &t in &apps {
            if left.get(&t).cloned().unwrap_or(0) == 0 {
                continue;
            }
            if !avail(t) {
                continue;
            }
            if !avail(t - 1) && !can_start(t, r) {
                continue;
            }
            if !avail(t + 1) && !can_end(t, r) {
                continue;
            }
            let nn = node_at(lst, t).unwrap();
            if nn.0 == t && !can_start(t, r) {
                continue;
            }
            if nn.1 == t && !can_end(t, r) {
                continue;
            }
            let id = cid;
            let b = blk_req(f, t);
            let mut cl = Cl { id, fb: b, lb: b, begin: t, end: t, benefit: 0, cost: 0 };
            cid += 1;
            let myr = *rg.iter().find(|x| x.0 <= t && t <= x.1).unwrap();
            let start;
            if noload_def(f.tup(t), sym) {
                start = t;
                cl.cost = 0;
            } else {
                let mut s = bf(b).max(myr.0);
                if s <= nn.0 {
                    s = if can_start(nn.0, r) { nn.0 } else { nn.0 + 1 };
                }
                start = s;
                cl.cost = 1 << sh(t);
            }
            cl.begin = start;
            if start == bf(b) {
                f680.entry(b).or_default().own = id;
            }
            let be = bl(b);
            let (mut cont, mut end) = if be > myr.1 { (false, myr.1) } else { (true, be) };
            if nn.1 <= end {
                end = nn.1;
                if !can_end(nn.1, r) {
                    end = nn.1 - 1;
                    cont = false;
                } else if nn.1 != be || dst_has(nn.1, r) {
                    cont = false;
                }
            }
            cl.end = end;
            let mut k = 0i64;
            for &a in byblk.get(&b).map(|v| v.as_slice()).unwrap_or(&[]) {
                if a < start {
                    continue;
                }
                if a > end {
                    break;
                }
                k += 1;
                left.insert(a, 0);
            }
            cl.benefit = k << sh(end);
            clusters.insert(0, cl);
            if !cont {
                let e = f680.entry(b).or_default();
                if e.own == id {
                    e.end = end;
                }
                continue;
            }
            {
                let e = f680.entry(b).or_default();
                e.cont = id;
                e.start = start;
            }
            let mut j = b + 1;
            for &s in succ(b) {
                let s = s as i64;
                let bs = bf(s);
                if first <= bs && bs <= last && rng_at.contains_key(&bs) && f680.entry(s).or_default().own != id && avail(bs) {
                    j = j.min(s);
                    f680.entry(s).or_default().mark = 1;
                }
            }
            while j <= b1 {
                let fj = *f680.entry(j).or_default();
                if fj.mark == 0 {
                    j += 1;
                    continue;
                }
                f680.get_mut(&j).unwrap().mark = 0;
                let mut nxt = j + 1;
                if fj.own != 0 && fj.own != id {
                    merge(&mut clusters, id, &mut f680, fj.own);
                    j = nxt;
                    continue;
                }
                let bs = bf(j);
                let nj = node_at(lst, bs);
                let ren = rng_at.get(&bs).map(|r| r.1).unwrap_or(last);
                let be = bl(j);
                let (mut cont, mut end) = if be > ren { (false, ren) } else { (true, be) };
                let mut skip = false;
                if let Some(nj) = nj.filter(|nj| nj.1 <= end) {
                    end = nj.1;
                    let x = f.tup(end);
                    if is_instr(x) && dst_has(end, r) && touches(x.unwrap(), sym, 'd') {
                        end -= 1;
                        cont = false;
                    } else if nj.1 == be {
                        if is_instr(x) && dst_has(end, r) {
                            cont = false;
                        }
                    } else {
                        cont = false;
                    }
                }
                if !cont {
                    match byblk.get(&j) {
                        Some(ap) if !ap.is_empty() && ap[0] <= end => {}
                        _ => skip = true,
                    }
                }
                if skip {
                    j = nxt;
                    continue;
                }
                let (mut ent, mut oth) = (0i64, 0i64);
                let mut own_pass = false;
                for &p in preds(j) {
                    let p = p as i64;
                    if p < b0 || p > b1 {
                        ent += 1;
                        continue;
                    }
                    let fp = *f680.entry(p).or_default();
                    if fp.cont == id {
                        if fp.pas {
                            own_pass = true;
                        }
                        continue;
                    }
                    if fp.cont != 0 {
                        oth += 1;
                        continue;
                    }
                    if p >= j && lst.iter().any(|&(b_, e_)| b_ <= bl(p) && bl(p) <= e_) {
                        continue;
                    }
                    ent += 1;
                }
                let mut w = ent;
                let mut add = true;
                let ent_path;
                if oth != 0 && ent == 0 {
                    if own_pass {
                        w += oth;
                        ent_path = true;
                    } else {
                        for &p in preds(j) {
                            let p = p as i64;
                            if b0 <= p && p <= b1 {
                                let pc = f680.entry(p).or_default().cont;
                                if pc != 0 && pc != id {
                                    merge(&mut clusters, id, &mut f680, pc);
                                }
                            }
                        }
                        ent_path = false;
                    }
                } else {
                    if oth != 0 {
                        w += oth;
                    }
                    ent_path = ent != 0;
                }
                if ent_path {
                    if own_pass {
                        add = false;
                    } else if !has_ap(&byblk, j) {
                        if appears_in_loop(j) {
                            own_pass = true;
                        } else {
                            add = false;
                        }
                    }
                } else if oth == 0 && own_pass && has_ap(&byblk, j) {
                    own_pass = false;
                }
                if !add {
                    j = nxt;
                    continue;
                }
                f680.entry(j).or_default().own = id;
                let ci = clusters.iter().position(|x| x.id == id).unwrap();
                clusters[ci].lb = clusters[ci].lb.max(j);
                clusters[ci].fb = clusters[ci].fb.min(j);
                let mut k = 0i64;
                for &a in byblk.get(&j).map(|v| v.as_slice()).unwrap_or(&[]) {
                    if a < start {
                        continue;
                    }
                    if a > end {
                        break;
                    }
                    k += 1;
                    left.insert(a, 0);
                }
                clusters[ci].benefit += k << sh(end);
                if k != 0 {
                    clusters[ci].cost += w << sh(end);
                }
                if cont {
                    {
                        let e = f680.entry(j).or_default();
                        e.cont = id;
                        e.pas = own_pass;
                    }
                    for &s in succ(j) {
                        let s = s as i64;
                        let bs = bf(s);
                        if first <= bs && bs <= last && rng_at.contains_key(&bs) && f680.entry(s).or_default().own != id && avail(bs) {
                            nxt = nxt.min(s);
                            f680.entry(s).or_default().mark = 1;
                        }
                    }
                } else {
                    f680.entry(j).or_default().end = end;
                }
                j = nxt;
            }
        }
        let mut score: Option<i64> = None;
        let mut sc: Option<&Cl> = None;
        for cl in &clusters {
            let v = cl.benefit - cl.cost;
            if score.is_none() || v > score.unwrap() {
                score = Some(v);
                sc = Some(cl);
            }
        }
        if let Some(s) = score {
            if best.is_none() || s > best.unwrap() {
                best = Some(s);
                best_r = Some(r);
                best_cl = sc.cloned();
                best_f680 = f680.clone();
            }
        }
    }
    let r = match best_r {
        Some(r) => r,
        None => return (None, vec![], vec![]),
    };
    let cp = cluster_pieces(best_cl.as_ref().unwrap(), &best_f680, bfirst, blast);
    let cov = cp.iter().map(|&(lo, hi, _)| (lo, hi)).collect();
    (Some(r), cov, cp)
}

fn intersect(ranges: &[Rg], pieces: &[Rg]) -> Vec<Rg> {
    let s: BTreeSet<Rg> = ranges.iter().flat_map(|&(lo, hi)| pieces.iter().filter(move |&&(a, b)| a <= hi && lo <= b)
        .map(move |&(a, b)| (lo.max(a), hi.min(b)))).collect();
    s.into_iter().collect()
}

fn subtract(ranges: &[Rg], held: &[Rg]) -> Vec<Rg> {
    let mut out = vec![];
    for &(lo, hi) in ranges {
        let mut cur = vec![(lo, hi)];
        for &(a, b) in held {
            let mut nxt = vec![];
            for &(x, y) in &cur {
                if b < x || y < a {
                    nxt.push((x, y));
                    continue;
                }
                if x < a {
                    nxt.push((x, a - 1));
                }
                if b < y {
                    nxt.push((b + 1, y));
                }
            }
            cur = nxt;
        }
        out.extend(cur);
    }
    out.sort();
    out
}

/// fill_appears' entries: [begin, end, first, last, weight, flag]
type Piece = [i64; 6];

fn fill_appears(f: &Rec, c: &Cand, pieces: &[(i64, i64, Option<i64>)]) -> (Vec<Piece>, i64) {
    let st = f.st();
    let speed = st.speed;
    let mut apps = c.apps.clone();
    apps.sort();
    let (mut out, mut tot, mut i) = (vec![], 0i64, 0usize);
    for p in pieces {
        let (lo, hi) = (p.0, p.1);
        let mut e = [lo, hi, 0, 0, 0, p.2.unwrap_or(0)];
        while i < apps.len() {
            let a = apps[i];
            if a < lo {
                i += 1;
                continue;
            }
            if a > hi {
                break;
            }
            if e[2] == 0 {
                e[2] = a;
            }
            let w = if speed { 1i64 << depth(st, blk_req(f, a)) } else { 1 };
            e[3] = a;
            e[4] += w;
            tot += w;
            i += 1;
        }
        out.push(e);
    }
    (out, tot)
}

fn defs_uses_sym(f: &Rec, sym: Option<i64>, apps: &[i64]) -> (Vec<i64>, Vec<i64>) {
    let (mut ds, mut us) = (BTreeSet::new(), BTreeSet::new());
    for &a in apps {
        let t = match f.tup(a) {
            Some(t) if t.kind == "I" => t,
            _ => continue,
        };
        let (d, u) = (touches(t, sym, 'd'), touches(t, sym, 's'));
        if d {
            ds.insert(a);
        }
        if u || !d {
            us.insert(a);
        }
    }
    (ds.into_iter().collect(), us.into_iter().collect())
}

fn defs_uses(f: &Rec, c: &Cand) -> (Vec<i64>, Vec<i64>) {
    defs_uses_sym(f, c.sym, &c.apps)
}

fn can_mem_any(u: &Tup, t: i64) -> bool {
    let tk = Key::Int(t);
    if u.op == "mov" && u.dstk.first() == Some(&Some(1)) && u.srck.first() == Some(&Some(1)) && u.srcr.iter().filter(|r| **r == Some(t)).count() == 1 {
        return true;
    }
    il::can_mem(u, &tk).unwrap_or_else(|_| crate::die("IndexError: list index out of range"))
}

fn loaded_mem_defs(f: &Rec, c: &Cand) -> Vec<i64> {
    let sym = match (f.tm(), c.sym) {
        (Some(_), Some(s)) if klass(c) == "int" => s,
        _ => return vec![],
    };
    let defs: Vec<i64> = c.apps.iter().cloned().filter(|&a| f.tup(a).map(|t| touches(t, Some(sym), 'd')).unwrap_or(false))
        .collect::<BTreeSet<_>>().into_iter().collect();
    if defs.is_empty() {
        return vec![];
    }
    let mut home: Option<(Option<i64>, Option<i64>, i64)> = None;
    for &n in &defs {
        let t = f.tup(n).unwrap();
        let ls = t.ls();
        let ls0 = ls.first().and_then(|x| x.as_ref()).filter(|v| !v.is_empty());
        if !copy_op(t) || t.dst.len() != 1 || t.dstk.first() != Some(&Some(1)) || ls.is_empty() || ls0.is_none() || ls0.unwrap()[0] != sym {
            return vec![];
        }
        let ls1 = ls.get(1).and_then(|x| x.as_ref()).filter(|v| !v.is_empty());
        if t.srck.first() != Some(&Some(2)) || ls.len() < 2 || ls1.is_none() {
            return vec![];
        }
        let w: &[i64] = t.srcw.first().map(|v| v.as_slice()).unwrap_or(&[]);
        let dw: &[i64] = t.leafwords.first().map(|v| v.as_slice()).unwrap_or(&[]);
        if w.len() < 5 || dw.len() < 5 || (w[4] & 0xfff) != (dw[4] & 0xfff) {
            return vec![];
        }
        let l1 = ls1.unwrap();
        let h = (t.srcr.first().cloned().unwrap_or_else(|| crate::die("IndexError")), if l1.len() > 11 { Some(l1[11]) } else { None }, w[4] & 0xfff);
        match home {
            None => home = Some(h),
            Some(x) if x != h => return vec![],
            _ => {}
        }
    }
    let home = home.unwrap();
    let syms = f.cand_syms.get().unwrap();
    if syms.contains(&home.0) {
        return vec![];
    }
    let ls1 = f.tup(defs[0]).unwrap().ls()[1].as_ref().unwrap();
    if ls1.len() > 3 && (ls1[3] & 0xff) == 7 {
        return vec![];
    }
    let uses: Vec<i64> = c.apps.iter().cloned().filter(|a| !defs.contains(a)).collect();
    if defs.len() == 1 && uses.iter().filter_map(|&a| f.tup(a)).all(|t| can_mem_any(t, sym)) {
        return vec![];
    }
    for &(lo, hi) in &c.ranges {
        for n in lo..=hi {
            let t = match f.tup(n) {
                Some(t) if t.kind == "I" && !defs.contains(&n) => t,
                _ => continue,
            };
            for (k, r) in t.dstk.iter().zip(t.dstr.iter()) {
                if *k == Some(2) && *r == home.0 {
                    if !(copy_op(t) && t.srck.first() == Some(&Some(1)) && t.srcr.first().cloned().flatten() == Some(sym)) {
                        return vec![];
                    }
                }
            }
        }
    }
    defs
}

fn drop_loaded_mem(f: &Rec, c: &mut Cand) {
    if c.lm_gone.is_none() {
        c.lm_gone = Some(loaded_mem_defs(f, c));
    }
    let gone = c.lm_gone.clone().unwrap();
    if !gone.is_empty() && c.apps.iter().any(|a| gone.contains(a)) {
        c.apps.retain(|a| !gone.contains(a));
    }
}

fn min_regions(f: &Rec, c: &Cand, pieces: &[Piece], flag: bool) -> Vec<Rg> {
    if f.tm().is_none() || pieces.is_empty() {
        return pieces.iter().map(|p| (p[0], p[1])).collect();
    }
    let ctx = f.bc();
    let (bfirst, blast, ld) = (&ctx.first, &ctx.last, &ctx.ldepth);
    let blk = |t: i64| blk_req(f, t);
    let lt = |t: i64| -> i64 {
        match f.blk_of(t) {
            Some(b) if b < ld.len() as i64 => pyget(ld, b).unwrap_or_else(|| crate::die("IndexError")),
            _ => 0,
        }
    };
    let bf = |b: i64| bfirst[pyidx(bfirst.len(), b)];
    let bl = |b: i64| blast[pyidx(blast.len(), b)];
    let n = pieces.len();
    let (b0, b1) = (blk(pieces[0][0]), blk(pieces[n - 1][1]));
    if b0 == b1 && (lt(pieces[0][0]) == lt(pieces[0][0] - 1) || lt(pieces[n - 1][1]) == lt(pieces[n - 1][1] + 1)) {
        if flag {
            let (mut best, mut mx): (Option<&Piece>, i64) = (None, 0);
            for p in pieces {
                if p[4] > mx {
                    best = Some(p);
                    mx = p[4];
                }
            }
            return best.map(|b| vec![(b[2], b[3])]).unwrap_or_default();
        }
        return pieces.iter().filter(|p| p[4] != 0).map(|p| (p[2], p[3])).collect();
    }
    let nb = bfirst.len();
    #[derive(Clone, Copy, Default)]
    struct Fm { a0: i64, a4: i64, i8: i64, o9: i64, ka: i64, kb: i64, xc: i64, ud: i64 }
    let mut fm = vec![Fm::default(); nb + 1];
    let fi = |b: i64| pyidx(nb + 1, b);
    let (first_t, last_t) = (pieces[0][0], pieces[n - 1][1]);
    let isins = |t: i64| is_instr(f.tup(t));
    let (mut best, mut mx): (Option<usize>, i64) = (None, 0);
    for (i, p) in pieces.iter().enumerate() {
        let (lo, hi) = (p[0], p[1]);
        if p[4] > mx {
            best = Some(i);
            mx = p[4];
        }
        let (bb, be) = (blk(lo), blk(hi));
        if lo > bf(bb) {
            let v = &mut fm[fi(bb)];
            if v.a0 == 0 {
                v.a0 = lo - 1;
            }
            v.a4 = lo - 1;
        }
        if hi < bl(be) {
            let v = &mut fm[fi(be)];
            if v.a0 == 0 {
                v.a0 = hi + 1;
            }
            v.a4 = hi + 1;
        }
        for b in bb + 1..be {
            fm[fi(b)].i8 = 1;
            fm[fi(b)].o9 = 1;
        }
        if bb != be {
            fm[fi(bb)].o9 = 1;
            fm[fi(be)].i8 = 1;
        }
        if lo == bf(bb) {
            fm[fi(bb)].i8 = 1;
        }
        if hi == bl(be) && p[5] == 0 {
            fm[fi(be)].o9 = 1;
        }
        if !(p[5] != 0 || i + 1 == n || pieces[i + 1][0] > hi + 1) {
            continue;
        }
        let mut k = if be < ctx.inner.len() as i64 { ctx.inner[pyidx(ctx.inner.len(), be)] } else { None };
        while let Some(kk) = k {
            let lp = &ctx.loops[kk];
            let last_tt = blast[lp.last];
            if last_tt == hi {
                k = lp.parent;
                continue;
            }
            let hb = lp.header as i64;
            if fm[fi(hb)].i8 == 0 {
                break;
            }
            let hfirst = bf(hb);
            let mut j = i;
            let mut go: Option<bool> = None;
            while go.is_none() {
                let q = &pieces[j];
                if q[3] != 0 {
                    if q[3] <= hfirst {
                        go = Some(true);
                    } else if blk(q[0]) == blk(q[1]) && isins(q[0]) {
                        if j == 0 {
                            go = Some(true);
                        }
                        j = j.wrapping_sub(1);
                        if go.is_none() && j == usize::MAX {
                            crate::die("IndexError");
                        }
                    } else {
                        go = Some(false);
                    }
                } else if j == 0 {
                    go = Some(true);
                } else {
                    j -= 1;
                }
            }
            if go != Some(true) {
                break;
            }
            let mut clear = true;
            for q in pieces.iter().skip(i + 1) {
                if q[2] == 0 {
                    continue;
                }
                if q[2] <= last_tt {
                    clear = false;
                    break;
                }
                if blk(q[0]) == blk(q[1]) && isins(q[0]) {
                    continue;
                }
                break;
            }
            if !clear {
                break;
            }
            fm[fi(hb)].a0 = hfirst;
            for b in hb..=blk(last_tt) {
                fm[fi(b)].i8 = 0;
            }
            k = lp.parent;
        }
    }
    let (defs, uses) = defs_uses(f, c);
    for &d in &defs {
        if d < first_t {
            continue;
        }
        if d > last_t {
            break;
        }
        let v = &mut fm[fi(blk(d))];
        if v.a4 < d {
            v.a4 = d;
            if v.o9 != 0 {
                v.xc = 1;
            }
        }
        if v.a0 == 0 || v.a0 > d + 1 {
            v.a0 = d + 1;
        }
    }
    for &u in &uses {
        if u < first_t {
            continue;
        }
        if u > last_t {
            break;
        }
        let v = &mut fm[fi(blk(u))];
        if v.i8 != 0 && (v.a0 == 0 || v.a0 > u) {
            v.ud = 1;
        }
        if v.o9 != 0 && v.a4 < u {
            v.xc = 1;
        }
    }
    let succ = |b: i64| &ctx.succ[pyidx(ctx.succ.len(), b)];
    let preds = |b: i64| &ctx.preds[pyidx(ctx.preds.len(), b)];
    let mut changed = true;
    while changed {
        changed = false;
        let mut b = b1;
        while b >= b0 {
            let v = fm[fi(b)];
            if !(v.kb != 0 || v.o9 == 0) && succ(b).iter().any(|&s| fm[fi(s as i64)].ud != 0) {
                let w = &mut fm[fi(b)];
                w.kb = 1;
                if w.i8 != 0 && w.ud == 0 && w.a0 == 0 {
                    w.ud = 1;
                    changed = true;
                }
            }
            b -= 1;
        }
    }
    changed = true;
    let ldi = |b: i64| pyget(ld, b).unwrap_or_else(|| crate::die("IndexError"));
    while changed {
        changed = false;
        for b in b0..=b1 {
            let v = fm[fi(b)];
            if ldi(b) == 1 && v.xc == 0 && v.a4 == 0 && v.kb != 0 && b < b1 && ldi(b + 1) == 0 && fm[fi(b + 1)].ud != 0 {
                let mut s = b;
                while s > 0 && ldi(s - 1) >= ldi(b) {
                    s -= 1;
                }
                if fm[fi(s)].ka != 0 && fm[fi(s)].ud != 0 {
                    fm[fi(b)].xc = 1;
                }
            }
            let v = fm[fi(b)];
            if v.ka != 0 || v.i8 == 0 {
                continue;
            }
            if preds(b).iter().any(|&p| fm[fi(p as i64)].xc != 0) {
                let w = &mut fm[fi(b)];
                w.ka = 1;
                if w.o9 != 0 && w.xc == 0 && w.a0 == 0 {
                    w.xc = 1;
                    changed = true;
                }
            }
        }
    }
    for b in b0..=b1 {
        let w = &mut fm[fi(b)];
        w.ka &= w.ud;
        w.kb &= w.xc;
    }
    let mut apps = c.apps.clone();
    apps.sort();
    let (mut ai, mut out) = (0usize, vec![]);
    for (k, p) in pieces.iter().enumerate() {
        let (lo, hi) = (p[0], p[1]);
        let bend = blk(hi);
        let mut cur = lo;
        loop {
            let (mut st_t, mut st_b) = (0i64, 0i64);
            while ai < apps.len() && apps[ai] < cur {
                ai += 1;
            }
            if ai < apps.len() && apps[ai] <= hi {
                st_t = apps[ai];
                st_b = blk(apps[ai]);
            }
            for b in blk(cur)..=bend {
                if fm[fi(b)].ka != 0 {
                    if bf(b) < cur {
                        continue;
                    }
                    if st_t == 0 || bf(b) < st_t {
                        st_t = bf(b);
                        st_b = b;
                    }
                    break;
                }
                if fm[fi(b)].kb != 0 {
                    if bl(b) <= hi && (st_t == 0 || bl(b) < st_t) {
                        st_t = bl(b);
                        st_b = b;
                    }
                    break;
                }
            }
            if st_t == 0 {
                break;
            }
            if ai < apps.len() && apps[ai] == st_t {
                ai += 1;
            }
            let (mut e, mut b) = (st_t, st_b);
            loop {
                while ai < apps.len() && apps[ai] <= hi && blk(apps[ai]) == b {
                    e = apps[ai];
                    ai += 1;
                }
                if bl(b) > hi || fm[fi(b)].kb == 0 {
                    break;
                }
                if fm[fi(b + 1)].ka == 0 || b >= bend {
                    e = bl(b);
                    break;
                }
                b += 1;
                e = bf(b);
            }
            if flag && Some(k) != best && p[2] == st_t && p[3] == e && blk(st_t) == blk(e) && !(fm[fi(st_b)].kb != 0 && e == bl(st_b)) {
                break;
            }
            out.push((st_t, e));
            cur = e + 1;
            if cur > hi {
                break;
            }
        }
    }
    out
}

fn separate(f: &Rec, c: &Cand, ranges: &[Rg], pieces: &[Piece]) -> (Vec<Rg>, Option<Vec<Rg>>) {
    let kept = min_regions(f, c, pieces, true);
    let mut sr: Vec<Rg> = ranges.to_vec();
    sr.sort();
    let rest = subtract(&sr, &kept);
    if rest.is_empty() {
        return (kept, None);
    }
    let rp: Vec<(i64, i64, Option<i64>)> = rest.iter().map(|&(a, b)| (a, b, None)).collect();
    let (ent, tot) = fill_appears(f, c, &rp);
    if tot == 0 {
        return (kept, None);
    }
    (kept, Some(min_regions(f, c, &ent, false)))
}

fn region_ranges(c: &Cand, r: &crate::data::Region) -> Vec<Rg> {
    if c.regions.len() == 1 && c.separate.is_empty() {
        return c.ranges.clone();
    }
    let mut rr: Vec<Rg> = c.ranges.iter().cloned().filter(|&(lo, hi)| lo <= r.last && r.first <= hi).collect();
    if rr.is_empty() {
        rr = vec![(r.first, r.last)];
    }
    let mut best: Option<(i64, Vec<Rg>)> = None;
    for s in &c.separate {
        if s.ranges.is_empty() || (s.ranges.len() as i64) < s.n {
            continue;
        }
        let pieces: Vec<Rg> = s.ranges.iter().map(|w| (w[0], w[1])).collect();
        let got = intersect(&c.ranges, &pieces);
        let inside = |t: i64| got.iter().any(|&(lo, hi)| lo <= t && t <= hi);
        if !got.is_empty() && inside(r.first) && inside(r.last) {
            let size: i64 = got.iter().map(|&(lo, hi)| hi - lo + 1).sum();
            if best.is_none() || size < best.as_ref().unwrap().0 {
                best = Some((size, got));
            }
        }
    }
    best.map(|b| b.1).unwrap_or(rr)
}

/// ncolsim._clip_region
fn clip_region(f: &Rec, r: &crate::data::Region, rr: &[Rg]) -> Vec<Rg> {
    let (ctx, st) = (f.bc(), f.st());
    let sp = block_spans(st);
    let span = |t: i64| -> (i64, i64) {
        let b = if t >= 0 { st.blk.get(t as usize).cloned() } else { None };
        let ls: Vec<(i64, i64)> = ctx.loop_.iter().flatten().map(|x| (x.0 as i64, x.1 as i64))
            .filter(|x| b.map(|b| x.0 <= b && b <= x.1).unwrap_or(false)).collect();
        match (ls.iter().map(|x| x.0).min(), ls.iter().map(|x| x.1).max()) {
            (Some(lo), Some(hi)) => (bspan(&sp, Some(lo)).0.unwrap_or(t), bspan(&sp, Some(hi)).1.unwrap_or(t)),
            _ => (t, t),
        }
    };
    let (first, last) = (span(r.first).0, span(r.last).1);
    rr.iter().filter(|x| x.1 >= first && x.0 <= last).map(|x| (x.0.max(first), x.1.min(last))).collect()
}

fn region_ranges_min(f: &Rec, c: &mut Cand, r: &crate::data::Region) -> Vec<Rg> {
    if f.tm().is_none() {
        return region_ranges(c, r);
    }
    if c.separate.is_empty() {
        let rr = region_ranges(c, r);
        return if c.regions.len() > 1 { clip_region(f, r, &rr) } else { rr };
    }
    if c.minreg.is_none() {
        let mut sets = vec![];
        let mut cur: Vec<Rg> = c.ranges.clone();
        for s in &c.separate {
            if s.ranges.is_empty() || (s.ranges.len() as i64) < s.n {
                continue;
            }
            let pieces: Vec<Piece> = s.ranges.iter().map(|w| {
                let mut p = [0i64; 6];
                for (k, x) in w.iter().take(6).enumerate() {
                    p[k] = *x;
                }
                p
            }).collect();
            let base = if cur.is_empty() { c.ranges.clone() } else { cur.clone() };
            let (kept, rest) = separate(f, c, &base, &pieces);
            sets.push(kept);
            if let Some(rs) = rest.clone().filter(|x| !x.is_empty()) {
                sets.push(rs);
            }
            cur = rest.unwrap_or_default();
        }
        c.minreg = Some(sets);
    }
    let mut best: Option<(i64, &Vec<Rg>)> = None;
    for got in c.minreg.as_ref().unwrap() {
        let inside = |t: i64| got.iter().any(|&(lo, hi)| lo <= t && t <= hi);
        if !got.is_empty() && inside(r.first) && inside(r.last) {
            let size: i64 = got.iter().map(|&(lo, hi)| hi - lo + 1).sum();
            if best.is_none() || size < best.unwrap().0 {
                best = Some((size, got));
            }
        }
    }
    match best {
        Some(b) => b.1.clone(),
        None => region_ranges(c, r),
    }
}

fn used_order(f: &Rec) -> Vec<&'static str> {
    f.regorder.get_or_init(|| {
        let src = f.il_pre.as_ref().or(f.il.as_ref());
        let mut used: HashSet<&'static str> = HashSet::new();
        if let Some(src) = src {
            for t in il::il_parse(src).unwrap_or_else(|_| crate::die("IndexError")) {
                if t.kind == "I" {
                    used.extend(phys_in(t.dst.iter().chain(t.src.iter())));
                }
            }
        }
        for r in &f.regsets {
            used.extend(r.regs.iter().filter_map(|n| regname(*n)));
        }
        let mut o: Vec<&'static str> = T1_ORDER.iter().cloned().filter(|r| !saved(r) || used.contains(r)).collect();
        o.extend(T2_ORDER.iter().cloned().filter(|r| !saved(r)));
        o.extend(T1_ORDER.iter().cloned().filter(|r| saved(r) && !used.contains(r)));
        o.extend(T2_ORDER.iter().cloned().filter(|r| saved(r)));
        o
    }).clone()
}

// ------------------------------------------------------------------------------------------- the order walk

struct WalkArgs {
    recent: i64,
    prefwin: Option<Pw>,
    own: Option<Rg>,
    tied: Option<i64>,
    avoid: &'static [&'static str],
    use_: Option<HashSet<&'static str>>,
    order: Vec<&'static str>,
    strict: bool,
}

fn walk_args(c: &Cand, st: &State, pw: &Option<Pw>) -> WalkArgs {
    let x = klass(c) == "xmm";
    let prefwin = match (x, pw) {
        (true, Some(p)) => {
            let mut m = IndexMap::new();
            for (n, v) in p.items() {
                let k = if (XMASTER..XMASTER + 16).contains(&n) { 144 + n - XMASTER } else { n };
                m.insert(k, v);
            }
            Some(Pw::Dict(m))
        }
        _ => pw.clone(),
    };
    WalkArgs {
        recent: if x { 3 } else { 1 },
        prefwin,
        own: c.prefwin,
        tied: c.tied,
        avoid: if x { &[] } else { avoid(c, st) },
        use_: useable(c),
        order: if x { XMM.to_vec() } else { INT_ORDER.to_vec() },
        strict: false,
    }
}

fn order_walk(av: &Avail, ranges: &[Rg], wa: &WalkArgs, cover: &dyn Fn(&'static str) -> bool) -> Option<&'static str> {
    let (mut fa, mut fb, mut fc): (Option<&'static str>, Option<&'static str>, Option<&'static str>) = (None, None, None);
    let mut fcgap = -1i64;
    let (lo, hi) = ranges[0];
    let tied = wa.tied.and_then(regname).and_then(num);
    let mut seq: Vec<&'static str> = wa.order.iter().cloned().filter(|x| !wa.avoid.contains(x)).collect();
    seq.extend(wa.order.iter().cloned().filter(|x| wa.avoid.contains(x)));
    for r in seq {
        let n = num(r).unwrap();
        if !av.has(n) {
            continue;
        }
        if let Some(u) = &wa.use_ {
            if !u.contains(r) {
                continue;
            }
        }
        if !cover(r) {
            continue;
        }
        if let Some(pw) = &wa.prefwin {
            if Some(n) != tied && pw.get(n).iter().any(|&(b, e)| {
                (if wa.strict { b < hi && lo < e } else { b <= hi && lo <= e }) && Some((b, e)) != wa.own
            }) {
                if saved(r) {
                    fa = fa.or(Some(r));
                } else {
                    fb = fb.or(Some(r));
                }
                continue;
            }
        }
        if saved(r) {
            return fc.or(Some(r));
        }
        let gap = free_since(av.get(n), lo);
        if let Some(g) = gap {
            if g >= wa.recent {
                return Some(r);
            }
            if g > fcgap {
                fc = Some(r);
                fcgap = g;
            }
        }
    }
    fc.or(fb).or(fa)
}

/// ncolsim.pick -> (register or None, the extra windows); sets c.covered / covered_p
fn pick(f: &Rec, c: &mut Cand, st: &State, av: &mut Avail, pw: &Option<Pw>, prefs: &[Option<&'static str>], extra: Option<Extra>,
        done: Option<&Done>) -> (Option<&'static str>, Extra) {
    c.covered = None;
    c.covered_p = None;
    let mut u = useable(c);
    if walk_has("r15b") && u.is_some() && byte_set(c) {
        u.as_mut().unwrap().insert("r15");
    }
    let extra = match extra {
        Some(e) => e,
        None => if walk_has("extra") { extra_avail(f, c, av) } else { vec![] },
    };
    let mut prefs: Vec<Option<&'static str>> = prefs.to_vec();
    if !extra.is_empty() {
        let mut ex: Vec<Option<&'static str>> = vec![];
        for &(p, _, _) in &extra {
            if (u.is_none() || u.as_ref().unwrap().contains(p)) && !prefs.contains(&Some(p)) && !ex.contains(&Some(p)) {
                ex.push(Some(p));
            }
        }
        ex.extend(prefs);
        prefs = ex;
    }
    let mut wa = walk_args(c, st, pw);
    wa.use_ = u.clone();
    if walk_has("strict") {
        wa.strict = true;
    }
    if walk_has("used") && klass(c) == "int" {
        wa.order = used_order(f);
    }
    let bound = walk_has("bound");
    let ranges = c.ranges.clone();
    let cv = |x: &'static str| -> bool {
        let lst = av.get(num(x).unwrap());
        if bound { covers_exact(f, c, lst, &ranges, x, done) } else { covers(lst, &ranges) }
    };
    let mut r = prefs.iter().flatten().cloned().find(|&x| num(x).map(|n| av.has(n)).unwrap_or(false)
        && (u.is_none() || u.as_ref().unwrap().contains(x)) && cv(x));
    if r.is_none() {
        r = order_walk(av, &ranges, &wa, &cv);
    }
    if r.is_none() && walk_has("cover") {
        let av_ = wa.avoid;
        let mut order: Vec<&'static str> = wa.order.iter().cloned().filter(|x| !av_.contains(x)).collect();
        order.extend(wa.order.iter().cloned().filter(|x| av_.contains(x)));
        let (r2, cov, cp) = best_coverage(f, c, av, &ranges, &order, &u, done);
        r = r2;
        if r.is_some() {
            c.covered = Some(cov);
            c.covered_p = Some(cp);
        }
    }
    (r, extra)
}

fn uniq_names(cands: &mut [Cand]) {
    let mut seen: HashMap<String, i64> = HashMap::new();
    for c in cands.iter_mut() {
        let k = seen.get(&c.name).cloned().unwrap_or(0) + 1;
        seen.insert(c.name.clone(), k);
        if k > 1 {
            c.name = format!("{}#{}", c.name, k);
        }
    }
}

fn traced_prio(c: &Cand) -> i64 {
    let p = c.prio.unwrap_or_else(|| crate::die("TypeError: unsupported operand type(s) for &: 'NoneType' and 'int'"));
    if p & 0x8000_0000 != 0 { p - (1i64 << 32) } else { p }
}

fn buckets(cands: &[Cand]) -> Vec<i64> {
    let mut out = vec![];
    let (mut b, mut prev): (i64, Option<i64>) = (0, None);
    for c in cands {
        let p = traced_prio(c);
        if let Some(q) = prev {
            if p > q {
                b += 1;
            }
        }
        out.push(b);
        prev = Some(p);
    }
    out
}

// ------------------------------------------------------------------------------------------------- commands

use crate::py::{self, P};

fn prepare(f: &mut Rec) -> Vec<Cand> {
    let cands = f.cands.take().unwrap_or_else(|| crate::die("KeyError: 'cands'"));
    let _ = f.cand_syms.set(cands.iter().map(|c| c.sym).collect());
    cands
}

pub fn cmd_prio(fns: &mut [Rec], out: &mut String) -> i32 {
    let (mut n, mut ok, mut skipped) = (0, 0, 0);
    let mut bad = vec![];
    for f in fns.iter_mut() {
        let cands = f.cands.as_ref().unwrap_or_else(|| crate::die("KeyError: 'cands'"));
        for c in cands {
            let p = prio(c, f.state.as_ref());
            if p.is_none() || c.prio.is_none() {
                skipped += 1;
                continue;
            }
            n += 1;
            let tp = traced_prio(c);
            if p == Some(tp) {
                ok += 1;
            } else {
                bad.push(format!("  {} {}: traced {}, model {}", f.func, c.name, tp, p.unwrap()));
            }
        }
    }
    out.push_str(&format!("priority: {} of {} candidates as traced ({} without data)\n", ok, n, skipped));
    for b in bad.iter().take(20) {
        out.push_str(b);
        out.push('\n');
    }
    if ok == n { 0 } else { 1 }
}

pub fn cmd_replay(fns: &mut [Rec], show: usize, out: &mut String) -> i32 {
    let mut bad: Vec<String> = vec![];
    let mut kinds: HashMap<&str, (i64, i64)> = [("int", (0, 0)), ("xmm", (0, 0))].into_iter().collect();
    for f in fns.iter_mut() {
        let has = f.state.as_ref().map(|s| s.avail.is_some()).unwrap_or(false);
        if !has {
            continue;
        }
        let mut cands = prepare(f);
        if walk_has("uniq") {
            uniq_names(&mut cands);
        }
        let f = &*f;
        let st = f.st();
        let mut av = avail_of(st);
        let mut pw = pw_init(st, &cands);
        let mut hidden = pw_hidden(st);
        let mut ghost = HashSet::new();
        let mut done: Done = IndexMap::new();
        let mut cmap = search_cands(&cands);
        for ci in 0..cands.len() {
            let c = &mut cands[ci];
            if c.regions.is_empty() || c.ranges.is_empty() {
                if c.regions.is_empty() && !c.ranges.is_empty() && walk_has("extend") {
                    fold_extend(f, c, &mut done, &mut av);
                }
                continue;
            }
            av.bank = xbank(c);
            let got = alias(&c.regions[0].reg);
            if walk_has("loadedmem") {
                drop_loaded_mem(f, c);
                if let Some(m) = c.sym.and_then(|s| cmap.get_mut(&s)) { m.apps = c.apps.clone(); }
            }
            let mut extra = if walk_has("extra") { extra_avail(f, c, &mut av) } else { vec![] };
            if c.regions.len() == 1 && got.and_then(num).map(|n| av.has(n)).unwrap_or(false) {
                let prefs: Vec<Option<&'static str>> = c.prefs0.iter().map(|n| regname(*n)).collect();
                let (model, ex) = pick(f, c, st, &mut av, &pw, &prefs, Some(extra), Some(&done));
                extra = ex;
                let mut model = model;
                let partial = |c: &Cand| matches!(c.covered.as_ref(), Some(v) if !v.is_empty());
                if model.is_some() && partial(c) && walk_has("improve") && f.tm().is_some() {
                    let keep = (av.clone(), done.clone());
                    let imp = try_improve(f, c, st, &mut av, &mut done, &cmap);
                    if imp.is_some() && imp == got {
                        model = imp;                // the victim's window stays taken out of its region
                    } else {
                        if imp.is_some() { model = imp; }
                        av = keep.0;
                        done = keep.1;
                    }
                }
                if model.is_some() && partial(c) && fold_benefits(f, c).is_some() {
                    let keep = (av.clone(), done.clone());
                    model = place_regions(f, c, st, &mut av, &pw, &prefs, &mut done, &cmap, model.unwrap(), c.covered.clone(),
                                          c.covered_p.clone());      // the first region the fold tests keep
                    av = keep.0;
                    done = keep.1;
                }
                let k = kinds.get_mut(klass(c)).unwrap();
                k.0 += 1;
                k.1 += (model == got) as i64;
                if model != got {
                    let near = |r: Option<&'static str>| -> P {
                        let l = match r.and_then(num).filter(|n| av.has(*n)) { Some(n) => av.get(n).clone(), None => vec![] };
                        let (a, b) = (c.ranges[0].0 - 2, c.ranges[c.ranges.len() - 1].1 + 2);
                        py::rgt(&l.into_iter().filter(|w| w.1 >= a && w.0 <= b).take(4).collect::<Vec<_>>())
                    };
                    let prefs_p = P::List(prefs.iter().map(|x| py::os(*x)).collect());
                    let win = match c.prefwin { Some((a, b)) => P::List(vec![P::Int(a), P::Int(b)]), None => P::None };
                    let tied = c.tied.map(|t| py::os(regname(t)).s()).unwrap_or_else(|| "-".into());
                    let detail = format!("prefs {} tied {} window {}; {} {}, {} {}", prefs_p.repr(), tied, win.repr(),
                        py::os(got).s(), near(got).repr(), py::os(model).s(), if model.is_some() { near(model).repr() } else { String::new() });
                    let rg3: Vec<Rg> = c.ranges.iter().take(3).cloned().collect();
                    bad.push(format!("  {} {}: traced {}, model {}  ranges {}\n      {}", f.func, c.name, py::os(got).s(), py::os(model).s(),
                                     py::rgl(&rg3).repr(), detail));
                }
            }
            if pw.is_some() {
                if let Some(w) = c.prefwin {
                    pw_drop(&mut pw, w, &mut hidden, &mut ghost);
                }
            }
            let regs = c.regions.clone();
            if c.separate.is_empty() && walk_has("minreg") && (regs.len() > 1 || matches!(c.covered.as_ref(), Some(v) if !v.is_empty()))
                && replay_regions(f, c, st, &mut av, &pw, &mut done, &cmap, &extra) {
                restore_extra(&mut av, &extra);     // the model's pieces, as the traced regions confirm them
                continue;
            }
            for r in &regs {
                let g = alias(&r.reg);
                if let Some(gn) = g.and_then(num).filter(|n| av.has(*n)) {
                    let rr = if walk_has("cover") {
                        if walk_has("minreg") { region_ranges_min(f, c, r) } else { region_ranges(c, r) }
                    } else {
                        let v: Vec<Rg> = c.ranges.iter().cloned().filter(|&(lo, hi)| lo <= r.last && r.first <= hi).collect();
                        if v.is_empty() { vec![(r.first, r.last)] } else { v }
                    };
                    if mem_singleton(f, c, &rr) {
                        continue;
                    }
                    for (vs, ent) in done.iter_mut() {      // a window the trace took from another candidate's region
                        if *vs != c.sym {
                            for e in ent.iter_mut() {
                                if Some(e.0) == g && !intersect(&e.1, &rr).is_empty() {
                                    let mut cur = e.1.clone();
                                    cur.sort();
                                    e.1 = subtract(&cur, &rr);
                                }
                            }
                        }
                    }
                    let nl = cut_of(f, c, av.get(gn), &rr);
                    av.set(gn, nl);
                    done.entry(c.sym).or_default().push((g.unwrap(), rr));
                }
            }
            restore_extra(&mut av, &extra);
        }
    }
    let ki = kinds["int"];
    out.push_str(&format!("replay: {} of {} single-region integer candidates got the model's register\n", ki.1, ki.0));
    let kx = kinds["xmm"];
    if kx.0 != 0 {
        out.push_str(&format!("replay: {} of {} single-region xmm candidates\n", kx.1, kx.0));
    }
    for b in bad.iter().take(show) {
        out.push_str(b);
        out.push('\n');
    }
    0
}

fn block_spans(st: &State) -> HashMap<i64, (i64, i64)> {
    let mut sp: HashMap<i64, (i64, i64)> = HashMap::new();
    let n = st.ntup.min(st.blk.len() as i64 - 1).max(0);
    for t in 1..=n {
        let b = st.blk[t as usize];
        sp.entry(b).and_modify(|v| v.1 = t).or_insert((t, t));
    }
    sp
}

fn loop_at(ctx: &il::Bc, b: Option<i64>) -> Option<(i64, i64, Option<(i64, i64)>)> {
    let b = b?;
    if b < 0 || b as usize >= ctx.loop_.len() { return None; }
    let (f, l) = ctx.loop_[b as usize]?;
    let mut par = None;
    if let Some(ii) = ctx.inner[b as usize] {
        if let Some(pi) = ctx.loops.get(ii).and_then(|x| x.parent) {
            let h = ctx.loops.get(pi)?.header;
            if let Some(pp) = ctx.loop_.get(h).cloned().flatten() {
                par = Some((pp.0 as i64, pp.1 as i64));
            }
        }
    }
    Some((f as i64, l as i64, par))
}

fn lousy_coverage(f: &Rec, c: &Cand, pieces_raw: &[(i64, i64, i64)], ctx: &il::Bc, sp: &HashMap<i64, (i64, i64)>) -> Option<(i64, i64)> {
    let st = f.st();
    if c.apps.is_empty() || c.ranges.is_empty() || f.tm().is_none() { return None; }
    let pr: Vec<(i64, i64, Option<i64>)> = pieces_raw.iter().map(|&(a, b, x)| (a, b, Some(x))).collect();
    let (filled, _) = fill_appears(f, c, &pr);
    if filled.is_empty() { return None; }
    let mut best_d = -1i64;
    let mut best_loop = None;
    for p in &filled {
        if p[4] == 0 { continue; }
        let b = blockof(st, p[0]);
        let d = b.and_then(|x| if x >= 0 && (x as usize) < ctx.ldepth.len() { Some(ctx.ldepth[x as usize]) } else { None }).unwrap_or(0);
        if d > best_d {
            if let Some(lp) = loop_at(ctx, b) {
                best_d = d;
                best_loop = Some(lp);
            }
        }
    }
    let (lo_b, hi_b, _) = best_loop?;
    if best_d <= 0 { return None; }
    let lf = sp.get(&lo_b)?.0;
    let ll = sp.get(&hi_b)?.1;
    let fst = c.ranges[0].0;
    let lst = c.ranges[c.ranges.len() - 1].1;
    if fst > lf || lst < ll { return None; }
    let mut ps: Vec<(i64, i64, i64)> = filled.iter().map(|p| (p[0], p[1], p[5])).collect();
    ps.sort();
    let mut i = 0usize;
    while i < ps.len() && ps[i].1 < lf { i += 1; }
    let mut full = i < ps.len() && ps[i].0 <= lf;
    let mut j = i;
    if full {
        while j < ps.len() && ps[j].1 < ll {
            let (pe, flag) = (ps[j].1, ps[j].2);
            let bl = blockof(st, pe).and_then(|b| sp.get(&b).map(|x| x.1));
            if bl.map(|x| pe != x).unwrap_or(false) {
                if !c.ranges.iter().any(|&(lo, hi)| hi == pe && lo <= pe) { full = false; break; }
            } else if flag != 0 { full = false; break; }
            j += 1;
        }
    }
    if full && (j >= ps.len() || ps[j].0 > ll) { full = false; }
    if full { return None; }
    let (ds, us) = defs_uses(f, c);
    let acc: BTreeSet<i64> = ds.into_iter().chain(us.into_iter()).collect();
    let mut saved = None;
    for b in lo_b..=hi_b {
        let (bf, bl) = match sp.get(&b) { Some(x) => *x, None => continue };
        let ab: Vec<i64> = acc.iter().cloned().filter(|&t| bf <= t && t <= bl).collect();
        if ab.is_empty() { continue; }
        let (fa, la) = (ab[0], *ab.last().unwrap());
        let cov = ps.iter().any(|&(lo, hi, _)| lo <= bl && hi >= bf && lo <= fa && la <= hi);
        if !cov { return Some((fa, la)); }
        saved = Some((fa, la));
    }
    saved
}

#[derive(Clone)]
struct SearchCand {
    index: i64,
    first: i64,
    apps: Vec<i64>,
}

struct Gap {
    vsym: Option<i64>,
    vreg: &'static str,
    b: i64,
    e: i64,
}

/// ncolsim._postdom_blocks
fn postdom_blocks(ctx: &il::Bc) -> Vec<HashSet<usize>> {
    let n = ctx.first.len();
    let mut pd: Vec<HashSet<usize>> = (0..n).map(|_| (0..n).collect()).collect();
    if n > 0 {
        pd[n - 1].clear();
        pd[n - 1].insert(n - 1);
    }
    let mut changed = true;
    while changed {
        changed = false;
        for b in (0..n.saturating_sub(1)).rev() {
            let ss = &ctx.succ[b];
            let mut nd: HashSet<usize> = HashSet::new();
            nd.insert(b);
            if !ss.is_empty() {
                let first = ss[0];
                let mut inter = if first < pd.len() { pd[first].clone() } else { HashSet::new() };
                for &s in &ss[1..] {
                    if s < pd.len() {
                        let ps = &pd[s];
                        inter.retain(|x| ps.contains(x));
                    } else {
                        inter.clear();
                    }
                }
                nd.extend(inter);
            }
            if nd != pd[b] {
                pd[b] = nd;
                changed = true;
            }
        }
    }
    pd
}

fn bspan(sp: &HashMap<i64, (i64, i64)>, b: Option<i64>) -> (Option<i64>, Option<i64>) {
    match b.and_then(|x| sp.get(&x).copied()) {
        Some((f, l)) => (Some(f), Some(l)),
        None => (None, None),
    }
}

/// ncolsim._reach_blocks: block -> the blocks reachable from it over one or more arcs
fn reach_blocks(ctx: &il::Bc) -> Vec<HashSet<usize>> {
    let n = ctx.succ.len();
    (0..n).map(|b| {
        let mut seen: HashSet<usize> = HashSet::new();
        let mut stack: Vec<usize> = ctx.succ[b].clone();
        while let Some(x) = stack.pop() {
            if seen.insert(x) && x < n {
                stack.extend(ctx.succ[x].iter().cloned());
            }
        }
        seen
    }).collect()
}

/// ncolsim._zone_chain: the hot zones around block b, innermost first, as (first block, last block)
fn zone_chain(ctx: &il::Bc, b: Option<i64>) -> Vec<(i64, i64)> {
    let mut out: Vec<(i64, i64)> = vec![];
    let b = match b { Some(b) if b >= 0 && (b as usize) < ctx.loop_.len() => b as usize, _ => return out };
    let l0 = match ctx.loop_[b] { Some(x) => x, None => return out };
    out.push((l0.0 as i64, l0.1 as i64));
    let mut k = ctx.inner[b];
    let mut seen: HashSet<usize> = HashSet::new();
    while let Some(kk) = k {
        if kk >= ctx.loops.len() || seen.contains(&kk) { break; }
        seen.insert(kk);
        k = ctx.loops[kk].parent;
        let pk = match k { Some(p) if p < ctx.loops.len() => p, _ => break };
        let h = ctx.loops[pk].header;
        let z = if h < ctx.loop_.len() { ctx.loop_[h] } else { None };
        match z {
            Some(x) if (x.0 as i64, x.1 as i64) != *out.last().unwrap() => out.push((x.0 as i64, x.1 as i64)),
            _ => break,
        }
    }
    out
}

/// the cost-0 path of gap_recalc_cost (a switch for experiments, as ncolsim.GAP_RECALC0)
const GAP_RECALC0: bool = true;

/// ncolsim._gap_recalc_cost: NColSearchForRegionWithGap's test of a victim that needs no spill
fn gap_recalc_cost(f: &Rec, csym: Option<i64>, vsym: i64, vdefs: &[i64], done: &Done, gap_e: i64) -> Option<i64> {
    if vdefs.len() != 1 { return None; }
    let d = match f.tup(vdefs[0]) { Some(d) if d.kind == "I" => d, _ => return None };
    if !d.srck.iter().any(|k| matches!(k, Some(1) | Some(2) | Some(6))) { return Some(-1); }
    if !GAP_RECALC0 { return None; }
    let x = f.inputs()?;
    let tups = f.tm()?;
    if !il::can_recalc_def(tups, x, d, vsym).unwrap_or(false) { return None; }
    for (k, r) in d.srck.iter().zip(d.srcr.iter()) {
        if *k != Some(1) { continue; }
        if *r == csym { return None; }
        let held = match done.get(r) { Some(h) if !h.is_empty() => h, _ => return None };
        if !held.iter().any(|(_g, rr)| rr.iter().any(|&(lo, hi)| lo <= gap_e && gap_e <= hi)) { return None; }
    }
    Some(0)
}

/// ncolsim._search_gap (NColSearchForRegionWithGap)
fn search_gap(f: &Rec, c: &Cand, st: &State, done: &Done, begin: i64, end: i64, u: &HashSet<&'static str>,
              ctx: &il::Bc, sp: &HashMap<i64, (i64, i64)>, cmap: &HashMap<i64, SearchCand>) -> Option<Gap> {
    f.tm()?;
    let pd = postdom_blocks(ctx);
    let reach = reach_blocks(ctx);
    let bb = blockof(st, begin);
    let ldep = |t: i64| -> i64 {
        match blockof(st, t) { Some(b) if b >= 0 && (b as usize) < ctx.ldepth.len() => ctx.ldepth[b as usize], _ => 0 }
    };
    let (mut zs, mut ze) = (0i64, 0i64);
    if let Some(&(a, b)) = zone_chain(ctx, bb).first() {
        if let (Some(zf), Some(zl)) = (bspan(sp, Some(a)).0, bspan(sp, Some(b)).1) {
            zs = zf;
            ze = zl;
        }
    }
    let mut items: Vec<(i64, i64, Option<i64>)> = vec![];
    for &vsym in done.keys() {
        let s = match vsym { Some(s) => s, None => continue };
        if let Some(vc) = cmap.get(&s) {
            items.push((vc.index, vc.first, vsym));
        }
    }
    items.sort_by_key(|x| (x.0, x.1));
    let mut best: Option<Gap> = None;
    let (mut bs, mut be, mut bcost) = (0i64, 0i64, 0x7fffffffi64);
    for (_idx, _fst, vsym) in items {
        let s = match vsym { Some(s) => s, None => continue };
        let meta = match cmap.get(&s) { Some(m) => m, None => continue };
        let ents = match done.get(&vsym) {
            Some(x) if !x.is_empty() => x,
            _ => continue,
        };
        let (ds, us) = defs_uses_sym(f, Some(s), &meta.apps);
        let mut vapps = meta.apps.clone();
        vapps.sort();
        vapps.dedup();
        let vdefs = ds.clone();
        for (vreg0, vranges0) in ents.iter().rev() {
            let mut vranges: Vec<Rg> = vranges0.clone();
            vranges.sort();
            if vranges.is_empty() { continue; }
            let vreg = match alias(vreg0) { Some(x) if u.contains(x) => x, _ => continue };
            let ri = match vranges.iter().position(|&(lo, hi)| lo <= begin && end <= hi) { Some(i) => i, None => continue };
            let (rlo, rhi) = (vranges[0].0, vranges[vranges.len() - 1].1);
            if ds.iter().chain(us.iter()).any(|&t| rlo <= t && t <= rhi && begin <= t && t <= end) { continue; }
            if bb == blockof(st, end)
                && (begin..=end).any(|t| f.tup(t).map(|tu| tu.kind == "I" && phys_in(tu.src.iter()).contains(vreg)).unwrap_or(false)) {
                continue;
            }
            let mut lo = vapps.iter().cloned().filter(|&a| a <= begin).last().map(|a| a + 1).unwrap_or(rlo);
            let mut hi = vapps.iter().cloned().find(|&a| a > begin).map(|a| a - 1).unwrap_or(rhi);
            for _k in 0..64 {
                let lp = match blockof(st, lo) {
                    Some(b0) if b0 >= 0 && (b0 as usize) < ctx.loop_.len() => ctx.loop_[b0 as usize],
                    _ => None,
                };
                let lp = match lp { Some(x) => x, None => break };
                match bspan(sp, Some(lp.1 as i64 + 1)).0 {
                    Some(after) if after < begin => lo = after,
                    _ => break,
                }
            }
            let mut i = ri;
            while vranges[i].1 < hi {
                if i + 1 >= vranges.len() || vranges[i].1 + 1 != vranges[i + 1].0 {
                    hi = vranges[i].1;
                    break;
                }
                i += 1;
            }
            i = ri;
            while vranges[i].0 > lo {
                if i == 0 || vranges[i].0 - 1 != vranges[i - 1].1 {
                    lo = vranges[i].0;
                    break;
                }
                i -= 1;
            }
            let cost = match gap_recalc_cost(f, c.sym, s, &vdefs, done, hi) {
                Some(x) => x,
                None => {
                    let mut cost = 0i64;
                    for (k, &d) in vdefs.iter().enumerate() {
                        let bd = match blockof(st, d) { Some(b) => b, None => continue };
                        if Some(bd) == bb {
                            if !(d < begin || ldep(d) != 0) { continue; }
                        } else {
                            match bb {
                                Some(b) if bd >= 0 && (bd as usize) < reach.len() && b >= 0 && reach[bd as usize].contains(&(b as usize)) => {}
                                _ => continue,
                            }
                        }
                        let mut hid = false;
                        for &d2 in &vdefs[k + 1..] {
                            if d2 > begin { break; }
                            let b2 = blockof(st, d2);
                            let post = match b2 {
                                Some(b2v) => bd >= 0 && (bd as usize) < pd.len() && b2v >= 0 && pd[bd as usize].contains(&(b2v as usize)),
                                None => false,
                            };
                            if b2 == Some(bd) || post {
                                hid = true;
                                break;
                            }
                        }
                        if !hid { cost += 1i64 << depth(st, bd); }
                    }
                    cost
                }
            };
            let covers = lo < zs && hi > ze;
            let bcovers = be > ze && bs < zs;
            let better = if covers && !bcovers { true } else if !covers && bcovers { false } else {
                cost < bcost || (cost == bcost && hi - lo > be - bs)
            };
            if better {
                bcost = cost;
                bs = lo;
                be = hi;
                best = Some(Gap { vsym, vreg, b: lo, e: hi });
            }
        }
    }
    best
}

/// ncolsim._adjust_window (NColAdjustWindow)
fn adjust_window(st: &State, begin: i64, end: i64, gap_b: i64, gap_e: i64, ctx: &il::Bc,
                 sp: &HashMap<i64, (i64, i64)>) -> (i64, i64) {
    let n = ctx.succ.len() as i64;
    let (lower, limit) = match (blockof(st, gap_b), blockof(st, gap_e), blockof(st, begin)) {
        (Some(a), Some(b), Some(_)) => (a, b),
        _ => return (begin, end),
    };
    let pd = postdom_blocks(ctx);
    let zone_of = |b: i64| -> Option<(usize, usize)> { if b >= 0 && (b as usize) < ctx.loop_.len() { ctx.loop_[b as usize] } else { None } };
    let back = |b: i64| -> bool { ctx.succ[b as usize].iter().any(|&s| (s as i64) <= b) };
    let chain = zone_chain(ctx, blockof(st, begin));
    let (mut begin, mut end) = (begin, end);
    for (a, b) in chain {
        if lower >= a || limit <= b { break; }
        match (bspan(sp, Some(a)).0, bspan(sp, Some(b + 1)).0) {
            (Some(fa), Some(fb)) => {
                begin = fa - 1;
                end = fb;
            }
            _ => break,
        }
    }
    let mut hi = blockof(st, end);
    while let Some(h) = hi {
        if !(h >= 0 && h < limit && h < n) { break; }
        let hu = h as usize;
        if ctx.succ[hu].iter().any(|&s| ctx.preds[s].len() > 1) || back(h) { break; }
        let z = zone_of(h);
        if let Some(zz) = z {
            if !pd[hu].contains(&zz.1) { break; }
        }
        let mut j = h + 1;
        while j <= limit && j < n {
            if zone_of(j) == z {
                if pd[hu].contains(&(j as usize)) {
                    if ctx.dom[j as usize].contains(&hu) { break; }
                } else if back(j) {
                    j = limit + 1;
                    break;
                }
            }
            j += 1;
        }
        if j > limit || j >= n { break; }
        hi = Some(j);
    }
    let mut lo = blockof(st, begin);
    while let Some(l) = lo {
        if !(l > lower && l >= 0 && l < n) { break; }
        let lu = l as usize;
        if ctx.preds[lu].iter().any(|&p| ctx.succ[p].len() > 1) { break; }
        let mut j = l - 1;
        while j >= lower && j >= 0 && !(ctx.dom[lu].contains(&(j as usize)) && pd[j as usize].contains(&lu)) {
            j -= 1;
        }
        if j < lower || j < 0 { break; }
        lo = Some(j);
    }
    let first = if lo == Some(lower) { Some(gap_b) } else { bspan(sp, lo).0 };
    let last = if hi == Some(limit) { Some(gap_e) } else { bspan(sp, hi).1 };
    match (first, last) {
        (Some(a), Some(b)) => (a, b),
        _ => (begin, end),
    }
}

/// ncolsim._recomputable
fn recomputable(f: &Rec, c: &Cand) -> bool {
    let (text, sym) = match (&f.il, c.sym) {
        (Some(t), Some(s)) => (t, s),
        _ => return false,
    };
    let (ds, us) = defs_uses(f, c);
    let (tups, x) = match (f.tm(), f.inputs()) {
        (Some(t), Some(x)) => (t, x),
        _ => {
            let r = (|| -> il::R<bool> { il::recomputable(&il::il_parse(text)?, &il::il_inputs(text)?, sym, &ds, &us) })();
            return r.unwrap_or(false);
        }
    };
    il::recomputable(tups, x, sym, &ds, &us).unwrap_or(false)
}

/// ncolsim._steal_window (NColTryToImproveAllocation): -> (register, the candidate's ranges inside the window)
fn steal_window(f: &Rec, c: &Cand, st: &State, av: &mut Avail, done: &mut Done, begin: i64, end: i64,
                cmap: &HashMap<i64, SearchCand>, force: bool) -> Option<(&'static str, Vec<(i64, i64, i64)>)> {
    f.tm()?;
    c.sym?;
    let ctx = f.bc();
    let sp = block_spans(st);
    let u = useable(c).unwrap_or_else(|| INT_ORDER.iter().cloned().collect());
    let gap = search_gap(f, c, st, done, begin, end, &u, ctx, &sp, cmap)?;
    let (nb, mut ne) = adjust_window(st, begin, end, gap.b, gap.e, ctx, &sp);
    let ldepth = |t: i64| -> i64 {
        if t >= 0 && (t as usize) < st.blk.len() {
            let b = st.blk[t as usize];
            if b >= 0 && (b as usize) < ctx.ldepth.len() { ctx.ldepth[b as usize] } else { 0 }
        } else { 0 }
    };
    if !force {
        if ldepth(ne) == ldepth(end) { return None; }
        let (_ds, us) = defs_uses(f, c);
        let nx = us.iter().cloned().filter(|&t| c.ranges.iter().any(|&(lo, hi)| lo <= t && t <= hi)).find(|&t| t >= nb);
        match nx {
            Some(x) if x <= ne => {}
            _ => return None,
        }
    }
    let vreg = gap.vreg;
    let vn = num(vreg)?;
    if !av.has(vn) { return None; }
    if let Some(te) = f.tup(ne) {
        if matches!(tkind(te), Some(0x11) | Some(0x13)) && !(touches(te, c.sym, 's') || touches(te, c.sym, 'd')) {
            ne -= 1;
        }
    }
    let mut lst: Vec<Rg> = av.get(vn).clone();
    lst.push((nb, ne));
    lst.sort();
    let mut merged: Vec<Rg> = vec![];
    for &(lo, hi) in &lst {
        if let Some(last) = merged.last_mut() {
            if lo <= last.1 + 1 { last.1 = last.1.max(hi); continue; }
        }
        merged.push((lo, hi));
    }
    av.set(vn, merged);
    let vsym = gap.vsym;
    if let Some(ents) = done.get_mut(&vsym) {
        for e in ents.iter_mut() {
            if alias(e.0) == Some(vreg) {
                e.1 = subtract(&e.1, &[(nb, ne)]);
            }
        }
        ents.retain(|e| !e.1.is_empty());
    }
    let pieces = intersect(&c.ranges, &[(nb, ne)]);
    if pieces.is_empty() { return None; }
    Some((vreg, pieces.iter().map(|&(a, b)| (a, b, 0)).collect()))
}

/// ncolsim._try_improve: NColIsLousyCoverage, then NColTryToImproveAllocation on the window it names
fn try_improve(f: &Rec, c: &mut Cand, st: &State, av: &mut Avail, done: &mut Done,
               cmap: &HashMap<i64, SearchCand>) -> Option<&'static str> {
    if !matches!(c.covered.as_ref(), Some(v) if !v.is_empty()) || c.ranges.is_empty() || c.sym.is_none() { return None; }
    if f.tm().is_none() { return None; }
    let ctx = f.bc();
    let sp = block_spans(st);
    let cp = c.covered_p.clone()?;
    let (begin, end) = lousy_coverage(f, c, &cp, ctx, &sp)?;
    if recomputable(f, c) { return None; }
    let (vreg, pieces) = steal_window(f, c, st, av, done, begin, end, cmap, false)?;
    c.covered = Some(pieces.iter().map(|&(a, b, _)| (a, b)).collect());
    c.covered_p = Some(pieces);
    Some(vreg)
}

/// ncolsim._replace_mem (NColMdCanReplaceCandWithMem for the instructions modelled)
fn replace_mem(t: Option<&Tup>, sym: i64) -> bool {
    let t = match t { Some(t) if t.kind == "I" => t, _ => return false };
    let nd = t.dst.len();
    let (sk, sr, dk, dr) = (&t.srck, &t.srcr, &t.dstk, &t.dstr);
    let is_c = |k: Option<i64>, r: Option<i64>| k == Some(1) && r == Some(sym);
    let pos = (0..sk.len()).find(|&j| matches!(sk[j], Some(1) | Some(2)) && j < sr.len() && sr[j] == Some(sym));
    let dst_c = !dk.is_empty() && !dr.is_empty() && is_c(dk[0], dr[0]);
    if t.op != "mov" {
        return pos.is_some() && !dst_c && il::can_mem(t, &Key::Int(sym)).unwrap_or_else(|_| crate::die("IndexError: list index out of range"));
    }
    if let Some(pos) = pos {
        if let Some(w) = t.leafwords.get(nd + pos) {
            if w.len() > 7 && w[7] & 0x80 != 0 { return false; }
        }
        if sk.iter().zip(sr.iter()).skip(pos + 1).any(|(k, r)| is_c(*k, *r)) || dst_c { return false; }
        if matches!(sk.first(), Some(Some(3)) | Some(Some(4))) || pos != 0 { return false; }
        return !matches!(dk.first(), Some(Some(2)) | Some(Some(5)) | Some(Some(6)));
    }
    if !dst_c { return false; }
    if sk.is_empty() || matches!(sk[0], Some(3) | Some(4) | Some(2) | Some(5) | Some(6)) { return false; }
    if sk[0] == Some(7) {
        let ty = if t.words().len() > 4 { t.words()[4] } else { 0 };
        if let Some(w) = t.leafwords.get(nd) {
            if (ty & 0xfff) == 8 && w.len() > 11 {
                let v = (((w[11] as u64) << 32) | (w[10] as u64 & 0xffff_ffff)) as i64;
                if v > 0x7fffffff || v < -0x80000000 { return false; }
            }
        }
    }
    true
}

/// ncolsim._mem_singleton (NColUpdateRegisterUsage, `single`): a single-tuple region rewritten on the memory home
fn mem_singleton(f: &Rec, c: &Cand, held: &[Rg]) -> bool {
    if !walk_has("single") || held.is_empty() { return false; }
    let sym = match (f.tm(), c.sym) { (Some(_), Some(s)) => s, _ => return false };
    let mut held: Vec<Rg> = held.to_vec();
    held.sort();
    if held.iter().any(|&(lo, hi)| lo != hi) { return false; }
    let (ds, us) = defs_uses(f, c);
    let inside = |t: i64| held.iter().any(|&(lo, hi)| lo <= t && t <= hi);
    let rd: Vec<i64> = ds.iter().cloned().filter(|&t| inside(t)).collect();
    let ru: Vec<i64> = us.iter().cloned().filter(|&t| inside(t)).collect();
    if (held.len() > 1 && !rd.is_empty()) || (rd.is_empty() && ru.is_empty()) || !is_instr(f.tup(held[0].0)) { return false; }
    if !rd.iter().chain(ru.iter()).all(|&t| replace_mem(f.tup(t), sym)) { return false; }
    !ru.is_empty() || us.iter().any(|&t| !inside(t))
}

/// ncolsim._fold_benefits (`regfold`): (the definition, [(use, benefit)]) of a recalculable constant, favoring speed
fn fold_benefits(f: &Rec, c: &Cand) -> Option<(i64, Vec<(i64, i64)>)> {
    if !walk_has("regfold") || !f.st().speed { return None; }
    f.tm()?;
    c.sym?;
    if !recomputable(f, c) { return None; }
    let (ds, us) = defs_uses(f, c);
    let d = f.tup(*ds.first()?)?;
    if d.op != "mov" || d.srck.first() != Some(&Some(7)) { return None; }
    let text = d.src.first()?.split(':').next().unwrap_or("");
    let (neg, body) = match text.strip_prefix('-') { Some(b) => (true, b), None => (false, text) };
    let mag = if let Some(h) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        i128::from_str_radix(h, 16).ok()?
    } else if !body.is_empty() && body.chars().all(|ch| ch.is_ascii_digit()) {
        body.parse::<i128>().ok()?
    } else {
        return None;
    };
    let val = if neg { -mag } else { mag };
    let mut uses = vec![];
    for &n in us.iter().filter(|n| !ds.contains(n)) {
        let u = f.tup(n)?;
        let w = u.words();
        let size = if w.len() > 4 { w[4] & 0xfff } else { 0 };
        let b = (size >= 4 && val == 0 && u.op == "mov" && u.dstk.first() != Some(&Some(1))) as i64;
        uses.push((n, b));
    }
    Some((ds[0], uses))
}

/// ncolsim._region_loads (NColBuildRegionLoads): the load points of a region with the ranges `held`
fn region_loads(f: &Rec, c: &Cand, held: &[Rg]) -> Vec<i64> {
    let ctx = f.bc();
    let mut held: Vec<Rg> = held.to_vec();
    held.sort();
    let live = |p: usize| held.iter().any(|&(lo, hi)| lo <= ctx.last[p] && ctx.last[p] <= hi);
    let mut out = vec![];
    for &(lo, hi) in &held {
        let (b0, b1) = match (f.blk_of(lo), f.blk_of(hi)) { (Some(a), Some(b)) => (a, b), _ => continue };
        for b in b0..=b1 {
            if b == b0 {
                if noload_def(f.tup(lo), c.sym) { continue; }
                if f.tup(lo).map(|t| t.kind != "B").unwrap_or(true) {
                    out.push(lo);
                    continue;
                }
            }
            let ps = &ctx.preds[b as usize];
            let lv: Vec<usize> = ps.iter().cloned().filter(|&p| live(p)).collect();
            if lv.is_empty() {
                out.push(ctx.first[b as usize]);
            } else if lv.len() != ps.len() {
                out.extend(ps.iter().filter(|p| !lv.contains(p)).map(|&p| ctx.last[p]));
            }
        }
    }
    out
}

fn zone_weight(f: &Rec, t: i64) -> i64 {
    1i64 << (2 * depth(f.st(), blk_req(f, t)))
}

/// ncolsim._region_folds: NColProcessCandidateRegion's second fold test (after NColBuildRegionLoads)
fn region_folds(f: &Rec, c: &Cand, fb: &(i64, Vec<(i64, i64)>), held: &[Rg]) -> bool {
    let inside = |t: i64| held.iter().any(|&(lo, hi)| lo <= t && t <= hi);
    let mut cost: i64 = region_loads(f, c, held).iter().map(|&t| zone_weight(f, t)).sum();
    if inside(fb.0) { cost += zone_weight(f, fb.0); }
    cost >= fb.1.iter().filter(|(u, _)| inside(*u)).map(|&(u, b)| b * zone_weight(f, u)).sum::<i64>()
}

/// ncolsim._rest_folds: NColProcessCandidateRegion's first fold test for the rest of a lifetime
fn rest_folds(f: &Rec, fb: &(i64, Vec<(i64, i64)>), rem: &[Rg]) -> bool {
    let (lo, hi) = (rem[0].0, rem[rem.len() - 1].1);
    zone_weight(f, fb.0) >= fb.1.iter().filter(|(u, _)| lo <= *u && *u <= hi).map(|&(u, b)| b * zone_weight(f, u)).sum::<i64>()
}

/// separate / intersect a region's part: -> (held, rest)
fn split_held(f: &Rec, c: &Cand, ranges: &[Rg], mr: bool, cov: &Option<Vec<Rg>>, cvp: &Option<Vec<(i64, i64, i64)>>) -> (Vec<Rg>, Vec<Rg>) {
    let has = cov.as_ref().map(|v| !v.is_empty()).unwrap_or(false);
    if mr && has {
        let src: Vec<(i64, i64, Option<i64>)> = match cvp.as_ref().filter(|v| !v.is_empty()) {
            Some(p) => p.iter().map(|&(a, b, x)| (a, b, Some(x))).collect(),
            None => cov.as_ref().unwrap().iter().map(|&(a, b)| (a, b, None)).collect(),
        };
        let ent = fill_appears(f, c, &src).0;
        let (h, rm) = separate(f, c, ranges, &ent);
        (h, rm.unwrap_or_default())
    } else if has {
        let held = intersect(ranges, cov.as_ref().unwrap());
        let rem = subtract(ranges, &held);
        (held, rem)
    } else {
        (ranges.to_vec(), vec![])
    }
}

/// ncolsim._place_regions: NColProcessCandidate's loop after the first region got register r
#[allow(clippy::too_many_arguments)]
fn place_regions(f: &Rec, c: &Cand, st: &State, av: &mut Avail, pw: &Option<Pw>, prefs: &[Option<&'static str>], done: &mut Done,
                 cmap: &HashMap<i64, SearchCand>, r: &'static str, cov: Option<Vec<Rg>>, cvp: Option<Vec<(i64, i64, i64)>>) -> Option<&'static str> {
    let has = cov.as_ref().map(|v| !v.is_empty()).unwrap_or(false);
    let mr = walk_has("minreg") && has && f.tm().is_some();
    let (held, mut rem) = split_held(f, c, &c.ranges, mr, &cov, &cvp);
    let fb = if has { fold_benefits(f, c) } else { None };
    let mut first = Some(r);
    done.insert(c.sym, vec![]);
    if fb.as_ref().map(|fb| region_folds(f, c, fb, &held)).unwrap_or(false) {
        first = None;
    } else if !mem_singleton(f, c, &held) {
        let rn = num(r).unwrap();
        let nl = cut_of(f, c, av.get(rn), &held);
        av.set(rn, nl);
        done.insert(c.sym, vec![(r, held)]);
    }
    let loops = if walk_has("remainder") { 8 } else { 0 };
    for _k in 0..loops {
        if rem.is_empty() { break; }
        if fb.as_ref().map(|fb| rest_folds(f, fb, &rem)).unwrap_or(false) { break; }
        let mut c2 = c.clone();
        c2.ranges = rem.clone();
        c2.first = Some(rem[0].0);
        c2.last = Some(rem[rem.len() - 1].1);
        let (r2, _x) = pick(f, &mut c2, st, av, pw, prefs, Some(vec![]), Some(&*done));
        let mut r2 = r2;
        if r2.is_some() && walk_has("improve") && f.tm().is_some() {
            if let Some(rr) = try_improve(f, &mut c2, st, av, done, cmap) { r2 = Some(rr); }
        }
        let cov2 = c2.covered.take();
        let cvp2 = c2.covered_p.take();
        let r2 = match r2 {
            Some(r2) => r2,
            None => break,
        };
        let (h2, rem2) = split_held(f, &c2, &rem, mr, &cov2, &cvp2);
        if fb.as_ref().map(|fb| region_folds(f, c, fb, &h2)).unwrap_or(false) {
        } else if !mem_singleton(f, c, &h2) {
            let rn2 = num(r2).unwrap();
            let nl = cut_of(f, &c2, av.get(rn2), &h2);
            av.set(rn2, nl);
            done.entry(c.sym).or_default().push((r2, h2));
            if first.is_none() { first = Some(r2); }
        }
        // c2's caches (its _minreg, _lm_gone) live on the copy only, as dict(c, ...) makes them
        rem = rem2;
    }
    first
}

fn search_cands(cands: &[Cand]) -> HashMap<i64, SearchCand> {
    let mut cmap: HashMap<i64, SearchCand> = HashMap::new();
    for c in cands.iter() {
        if let Some(sym) = c.sym {
            cmap.insert(sym, SearchCand { index: c.index.unwrap_or(1 << 30), first: c.first.unwrap_or(0), apps: c.apps.clone() });
        }
    }
    cmap
}

/// ncolsim._replay_regions: the model's pieces of a lifetime whose export has no `separate`, when the trace confirms them
#[allow(clippy::too_many_arguments)]
fn replay_regions(f: &Rec, c: &mut Cand, st: &State, av: &mut Avail, pw: &Option<Pw>, done: &mut Done,
                  cmap: &HashMap<i64, SearchCand>, extra: &Extra) -> bool {
    if f.tm().is_none() || c.sym.is_none() { return false; }
    let keep = (av.clone(), done.clone());
    let prefs: Vec<Option<&'static str>> = c.prefs0.iter().map(|n| regname(*n)).collect();
    let mut ok = false;
    let (r, _x) = pick(f, c, st, av, pw, &prefs, Some(extra.clone()), Some(&*done));
    if let Some(mut r) = r {
        if walk_has("improve") {
            if let Some(rr) = try_improve(f, c, st, av, done, cmap) { r = rr; }
        }
        let (cov, cvp) = (c.covered.take(), c.covered_p.take());
        place_regions(f, c, st, av, pw, &prefs, done, cmap, r, cov, cvp);
        let mut left: Vec<(Option<&'static str>, i64, i64)> = c.regions.iter().map(|x| (alias(&x.reg), x.first, x.last)).collect();
        ok = true;
        for (g, held) in done.get(&c.sym).cloned().unwrap_or_default() {
            let inside = |t: i64| held.iter().any(|&(lo, hi)| lo <= t && t <= hi);
            match left.iter().position(|x| x.0 == Some(g) && inside(x.1) && inside(x.2)) {
                Some(i) => { left.remove(i); }
                None => { ok = false; break; }
            }
        }
        ok = ok && left.iter().all(|x| x.1 == x.2);
    }
    c.covered = None;
    c.covered_p = None;
    if !ok {
        *av = keep.0;
        *done = keep.1;
    }
    ok
}

/// ncolsim.simulate for the CLI's records (no prio_of / lists / prefs_of / foldsim / constfold)
fn simulate(f: &Rec, cands: &mut [Cand]) -> IndexMap<String, Option<&'static str>> {
    let st = f.st();
    let mut av = avail_of(st);
    let mut pw: Option<Pw> = if walk_has("pwlink") { pw_init(st, cands) } else {
        Some(Pw::Dict(st.prefwin.as_ref().map(|p| to_map(p)).unwrap_or_default()))
    };
    let mut hidden = pw_hidden(st);
    let mut ghost = HashSet::new();
    let pr: Vec<i64> = cands.iter().map(|c| prio(c, Some(st)).unwrap_or_else(|| traced_prio(c))).collect();
    let bk = buckets(cands);
    let mut order: Vec<usize> = (0..cands.len()).collect();
    order.sort_by_key(|&i| (bk[i], -pr[i], cands[i].index.unwrap_or(i as i64)));
    let mut got: IndexMap<String, Option<&'static str>> = IndexMap::new();
    let mut done: Done = IndexMap::new();
    let ext = walk_has("extend");
    let mut cmap = search_cands(cands);
    for i in order {
        let c = &mut cands[i];
        av.bank = xbank(c);
        let reg0 = c.regions.first().map(|r| alias(&r.reg));
        let modelled = !c.ranges.is_empty() && !c.regions.is_empty() && reg0.flatten().and_then(num).map(|n| av.has(n)).unwrap_or(false);
        if !modelled {
            if c.regions.is_empty() && !c.ranges.is_empty() {
                // `not c["regions"] and not c.get("_split")`: no region, not modelled
            }
            for r in c.regions.clone() {
                if let Some(gn) = alias(&r.reg).and_then(num).filter(|n| av.has(*n) && !mem_singleton(f, c, &[(r.first, r.last)])) {
                    let nl = cut_of(f, c, av.get(gn), &[(r.first, r.last)]);
                    av.set(gn, nl);
                    done.entry(c.sym).or_default().push((alias(&r.reg).unwrap(), vec![(r.first, r.last)]));
                }
            }
            if ext && c.regions.is_empty() && !c.ranges.is_empty() {
                fold_extend(f, c, &mut done, &mut av);
            }
            continue;
        }
        if walk_has("loadedmem") {
            drop_loaded_mem(f, c);
            if let Some(m) = c.sym.and_then(|s| cmap.get_mut(&s)) { m.apps = c.apps.clone(); }
        }
        let prefs: Vec<Option<&'static str>> = c.prefs0.iter().map(|n| regname(*n)).collect();
        let (mut r, extra) = pick(f, c, st, &mut av, &pw, &prefs, None, Some(&done));
        if r.is_some() && walk_has("improve") && f.tm().is_some() {
            if let Some(rr) = try_improve(f, c, st, &mut av, &mut done, &cmap) { r = Some(rr); }
        }
        let cov = c.covered.take();
        let cvp = c.covered_p.take();
        got.insert(c.name.clone(), r);
        if let Some(r) = r {
            let first = place_regions(f, c, st, &mut av, &pw, &prefs, &mut done, &cmap, r, cov, cvp);
            got.insert(c.name.clone(), first);
        }
        restore_extra(&mut av, &extra);
        if let Some(w) = c.prefwin {
            pw_drop(&mut pw, w, &mut hidden, &mut ghost);
        }
    }
    got
}

pub fn cmd_sim(fns: &mut [Rec], show: usize, out: &mut String) -> i32 {
    let (mut n, mut ok) = (0, 0);
    let mut bad = vec![];
    for f in fns.iter_mut() {
        let has = f.state.as_ref().map(|s| s.avail.is_some()).unwrap_or(false);
        if !has {
            continue;
        }
        let mut cands = prepare(f);
        if walk_has("uniq") {
            uniq_names(&mut cands);
        }
        let got = simulate(f, &mut cands);
        for c in &cands {
            if !got.contains_key(&c.name) || c.regions.len() != 1 {
                continue;
            }
            n += 1;
            let t = alias(&c.regions[0].reg);
            if got[&c.name] == t {
                ok += 1;
            } else {
                bad.push(format!("  {} {}: traced {}, model {}", f.func, c.name, py::os(t).s(), py::os(got[&c.name]).s()));
            }
        }
    }
    out.push_str(&format!("sim: {} of {} single-region candidates as traced (model order and choices from the start)\n", ok, n));
    for b in bad.iter().take(show) {
        out.push_str(b);
        out.push('\n');
    }
    0
}

/// cmd_ilin; Err(()) when no record had an IL and a state (ncolsim exits with the empty Counter)
pub fn cmd_ilin(fns: &mut [Rec], show: usize, out: &mut String) -> Result<(), ()> {
    let mut cnt: IndexMap<&str, i64> = IndexMap::new();
    let mut bad: IndexMap<&str, Vec<P>> = IndexMap::new();
    let mut any = false;
    for f in fns.iter() {
        let (il, st) = match (&f.il, &f.state) {
            (Some(il), Some(st)) => (il, st),
            _ => continue,
        };
        any = true;
        let x = il::il_inputs(il).unwrap_or_else(|_| crate::die("IndexError: list index out of range"));
        let mut add = |k: &'static str, v: i64| *cnt.entry(k).or_insert(0) += v;
        add("functions", 1);
        let nt = st.ntup;
        add("tuples", 1);
        add("ntup same", (x.ntup == nt) as i64);
        let sl = |v: &[i64], n: i64| -> Vec<i64> { let n = if n < 0 { (v.len() as i64 + n).max(0) } else { n.min(v.len() as i64) }; v[..n as usize].to_vec() };
        add("blk same", (sl(&x.blk, nt) == sl(&st.blk, nt)) as i64);
        let nb = x.blocks.len();
        add("blocks", nb as i64);
        add("live same", (0..nb.min(st.live.len())).filter(|&b| x.live[b] == st.live[b]).count() as i64);
        add("depth same", (0..nb).filter(|&b| x.depth[b] == depth(st, b as i64)).count() as i64);
        add("maxlive same", (x.maxlive == st.maxlive) as i64);
        for b in 0..nb {
            if b < st.live.len() && x.live[b] != st.live[b] {
                bad.entry("live").or_default().push(P::Tuple(vec![P::Str(f.func.clone()), P::Int(b as i64), P::Int(st.live[b]), P::Int(x.live[b])]));
            }
            if x.depth[b] != depth(st, b as i64) {
                bad.entry("depth").or_default().push(P::Tuple(vec![P::Str(f.func.clone()), P::Int(b as i64), P::Int(depth(st, b as i64)), P::Int(x.depth[b])]));
            }
        }
        let cands = f.cands.as_ref().unwrap_or_else(|| crate::die("KeyError: 'cands'"));
        for cd in cands {
            if cd.ranges.is_empty() {
                continue;
            }
            add("cands", 1);
            let y = match cd.sym.and_then(|s| x.get(&Key::Int(s))) {
                Some(y) => Some(y),
                None => x.cands.iter().find(|(_, y)| y.name.as_deref() == Some(cd.name.as_str())).map(|(_, y)| y),
            };
            let y = match y {
                Some(y) => y,
                None => {
                    bad.entry("missing").or_default().push(P::Tuple(vec![P::Str(f.func.clone()), P::Str(cd.name.clone())]));
                    continue;
                }
            };
            let mut sa = cd.apps_json.clone();
            sa.sort();
            add("apps same", (sa == y.apps) as i64);
            let rs = &cd.ranges;
            add("ranges same", (*rs == y.ranges) as i64);
            if sa != y.apps {
                bad.entry("apps").or_default().push(P::Tuple(vec![P::Str(f.func.clone()), P::Str(cd.name.clone()),
                    py::il(&cd.apps_json.iter().take(8).cloned().collect::<Vec<_>>()), py::il(&y.apps.iter().take(8).cloned().collect::<Vec<_>>())]));
            } else if *rs != y.ranges {
                bad.entry("ranges").or_default().push(P::Tuple(vec![P::Str(f.func.clone()), P::Str(cd.name.clone()),
                    py::rgl(&rs.iter().take(5).cloned().collect::<Vec<_>>()), py::rgl(&y.ranges.iter().take(5).cloned().collect::<Vec<_>>())]));
            }
        }
    }
    for k in ["functions", "ntup same", "blk same", "blocks", "live same", "depth same", "maxlive same", "cands", "apps same", "ranges same"] {
        out.push_str(&format!("ilin: {:<13} {}\n", k, cnt.get(k).cloned().unwrap_or(0)));
    }
    for (k, v) in &bad {
        out.push_str(&format!("  {}: {}\n", k, v.len()));
        for b in v.iter().take(show) {
            out.push_str(&format!("     {}\n", b.repr()));
        }
    }
    if any { Ok(()) } else { Err(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_op_accepts_scalar_movsd() {
        let mk = |op: &str, ty: i64| Tup {
            kind: "I".to_string(),
            op: op.to_string(),
            words: Some(vec![0, 0, 0, 0, ty]),
            ..Default::default()
        };
        assert!(copy_op(&mk("movsd", 0x5008)));
        assert!(!copy_op(&mk("movsd", 0x1008)));
        assert!(copy_op(&mk("movsdx", 0x5008)));
        assert!(copy_op(&mk("movss", 0x5004)));
        assert!(!copy_op(&mk("movss", 0x1004)));
    }
}
