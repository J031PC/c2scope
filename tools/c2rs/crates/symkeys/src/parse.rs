//! The trace parser of tools/symkeys.py (`parse`, `_parse`, `to_json`): a traced compile's log -> the export.
//!
//! `c2scope symkeys parse CFG.json`: CFG = {"log": PATH, "out": PATH, "want": --func value or null, "roles": [role
//! per hook index], "base": the image's preferred base, "text_vsize": N, "has_table": bool, "funcs": [[va, size,
//! symbol] sorted by va], "build": NAME, "params": the build's symkeys options as symkeys.py resolved them}.
//! Writes {"funcs": the export (symkeys.py to_json), "seen": the function names of the log}.
//! tests/symkeys_parse_diff.py holds it against the Python parser.

use crate::model::short;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

const DEF_FIELDS: usize = 18;
const WT_AT: usize = 12;
const WT_FIELDS: usize = 69;
const WT_SRC: usize = 16;

struct P {
    kind_class: HashMap<i64, String>,
    inl_ret: i64,
    sort_ret: i64,
    skip: HashMap<String, i64>,
    free_by: String,
    free_map: HashMap<i64, String>,
    free_default: String,
    kind_shift: Option<(i64, i64)>,
    mem_src: bool,
    sort_disp: bool,
    equiv_rel: bool,
    hash_op0: i64,
    wt_op0: i64,
    wt_idx: String,
    opnames: HashMap<String, String>,
    ppc: bool,
    pass1: bool,
    float_class: i64,
    tycls: HashMap<i64, String>,
    roles: Vec<String>,
    base: i64,
    text_vsize: i64,
    has_table: bool,
    funcs: Vec<(i64, i64, String)>,
    build: String,
}

fn imap(v: &Value) -> HashMap<i64, String> {
    v.as_object().map(|o| o.iter().filter_map(|(k, x)| Some((k.parse().ok()?, x.as_str()?.to_string()))).collect()).unwrap_or_default()
}

impl P {
    fn load(c: &Value) -> P {
        let p = &c["params"];
        let i = |k: &str| p[k].as_i64().unwrap_or(0);
        let s = |k: &str| p[k].as_str().unwrap_or("").to_string();
        P {
            kind_class: imap(&p["kind_class"]),
            inl_ret: i("inl_ret"),
            sort_ret: i("sort_ret"),
            skip: p["skip"].as_object().map(|o| o.iter().filter_map(|(k, x)| Some((k.clone(), x.as_i64()?))).collect()).unwrap_or_default(),
            free_by: s("free_by"),
            free_map: imap(&p["free_map"]),
            free_default: s("free_default"),
            kind_shift: p["kind_shift"].as_array().and_then(|a| Some((a.first()?.as_i64()?, a.get(1)?.as_i64()?))),
            mem_src: p["mem_src"].as_bool().unwrap_or(false),
            sort_disp: p["sort_disp"].as_bool().unwrap_or(false),
            equiv_rel: p["equiv_rel"].as_bool().unwrap_or(false),
            hash_op0: i("hash_op0"),
            wt_op0: i("wt_op0"),
            wt_idx: s("wt_idx"),
            opnames: p["opnames"].as_object().map(|o| o.iter().filter_map(|(k, x)| Some((k.clone(), x.as_str()?.to_string()))).collect()).unwrap_or_default(),
            ppc: p["ppc"].as_bool().unwrap_or(false),
            pass1: p["pass1"].as_bool().unwrap_or(false),
            float_class: i("float_class"),
            tycls: imap(&p["tycls"]),
            roles: c["roles"].as_array().map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default(),
            base: c["base"].as_i64().unwrap_or(0),
            text_vsize: c["text_vsize"].as_i64().unwrap_or(0),
            has_table: c["has_table"].as_bool().unwrap_or(false),
            funcs: c["funcs"].as_array().map(|a| a.iter().map(|r| (r[0].as_i64().unwrap_or(0), r[1].as_i64().unwrap_or(0),
                                                                    r[2].as_str().unwrap_or("").to_string())).collect()).unwrap_or_default(),
            build: c["build"].as_str().unwrap_or("").to_string(),
        }
    }
    fn tkind(&self, k: i64) -> i64 {
        match self.kind_shift {
            Some((lo, d)) if k >= lo => k + d,
            _ => k,
        }
    }
    fn tk(&self, k: Option<i64>) -> Option<i64> {
        k.map(|k| self.tkind(k & 0xff))
    }
    fn opn(&self, op: Option<i64>) -> Option<String> {
        op.and_then(|op| self.opnames.get(&format!("{:x}", op)).cloned())
    }
    fn role_index(&self, r: &str) -> Option<usize> {
        self.roles.iter().position(|x| x == r)
    }
}

fn h16(key: i64) -> i64 {
    let e = ((key >> 16) ^ (key & 0xffff)) & 0xffffffff;
    ((((e << 5) & 0xffffffff) >> 16) ^ ((e & 0x7ff) << 5)) & 0xffff
}

fn wt_fn(f: u8, k: i64) -> i64 {
    match f {
        0 => h16(k),
        1 => (k << 6) & 0xffff,
        _ => ((k >> 16) ^ k) & 0xffff,
    }
}

const WT_FNAME: [&str; 3] = ["h16", "t6", "fold"];

/// c2trace._split: blank-separated values, a `[..]` (nested) or `".."` token kept whole.
fn split(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut lvl, mut q) = (vec![], String::new(), 0i32, false);
    for ch in s.trim().chars().chain(std::iter::once(' ')) {
        if ch == '"' {
            q = !q;
        } else if ch == '[' && !q {
            lvl += 1;
        } else if ch == ']' && !q {
            lvl -= 1;
        }
        if ch == ' ' && lvl == 0 && !q {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    out
}

fn hex(x: &str) -> Option<i64> {
    let t = x.trim();
    let (neg, t) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t),
    };
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    i64::from_str_radix(t, 16).ok().map(|v| if neg { -v } else { v })
}

/// num(x): None for '?' (and for a missing value).
fn num(v: &[String], i: usize) -> Option<i64> {
    v.get(i).filter(|x| x.as_str() != "?").and_then(|x| hex(x))
}

fn nums(v: &[String], lo: usize, n: usize) -> Vec<Option<i64>> {
    (lo..lo + n).map(|i| num(v, i)).collect()
}

fn pstr(v: &[String], i: usize) -> Option<String> {
    v.get(i).filter(|x| x.starts_with('"')).map(|x| {
        let c: Vec<char> = x.chars().collect();
        if c.len() >= 2 { c[1..c.len() - 1].iter().collect() } else { String::new() }
    })
}

fn raw<'a>(v: &'a [String], i: usize) -> &'a str {
    v.get(i).map(|x| x.as_str()).unwrap_or("?")
}

#[derive(Default)]
struct Sym {
    idx: usize,
    cls: String,
    kind: i64,
    key: i64,
    ptr: String,
    name: Option<String>,
    creator: String,
    line: i64,
    inl: Option<String>,
    base: Option<usize>,
    off: Option<i64>,
    phase: &'static str,
    freed: Option<usize>,
    user: bool,
    ssr: Option<String>,
    fe: Option<String>,
    hph: Option<&'static str>,
}

#[derive(Clone)]
enum Disp {
    Int(i64),
    Q,
    None,
}

type Mem = (Option<i64>, Disp, Option<usize>);

#[derive(Clone, Default)]
struct Op {
    kind: i64,
    w: Option<i64>,
    key: Option<i64>,
    dkey: Option<i64>,
    sym: Option<usize>,
    dsym: Option<usize>,
    d2: Option<(i64, Option<usize>)>,
    mem: Option<Mem>,
    mem2: Option<Mem>,
    b2: Option<i64>,
    tree: Option<Value>,
    nth: bool,
    wt: Option<usize>,
    wtsyms: Option<Vec<usize>>,
    wtcall: &'static str,
    what: Option<String>,
}

enum Ev {
    Alloc(usize),
    Raw(Value),
    Sort { nopt: i64, opn: String, line: i64, ops: Vec<Op> },
}

#[derive(Clone, Copy, PartialEq)]
enum WT {
    Sym,
    Fix,
    Unk,
    Mem,
    Op,
}

struct W {
    t: WT,
    s: usize,
    f: u8,
    c: i64,
    a: Vec<usize>,
    w: Option<i64>,
    srt: bool,
    k: i64,
    op: i64,
    more: bool,
    ok: Option<bool>,
    kd: bool,
}

impl W {
    fn new(t: WT, w: Option<i64>) -> W {
        W { t, s: 0, f: 0, c: 0, a: vec![], w, srt: false, k: 0, op: 0, more: false, ok: None, kd: false }
    }
}

#[derive(Default)]
struct Func {
    name: Option<String>,
    order: usize,
    events: Vec<Ev>,
    syms: Vec<Sym>,
    optidx: Option<usize>,
    line0: i64,
    imms: Vec<Value>,
    orders: Vec<Value>,
    wn: Vec<W>,
    grpend: Option<Value>,
}

fn label(f: &Func, i: usize) -> String {
    let s = &f.syms[i];
    let name = s.name.clone().unwrap_or_default();
    let b = name.as_bytes();
    let unnamed = b.len() >= 3 && b[0] == b'$' && b"tfgo".contains(&b[1]) && b[2].is_ascii_digit();
    match &s.inl {
        Some(i) if !i.is_empty() && !unnamed => format!("{}@{}", name, short(i)),
        _ => name,
    }
}

fn sg(f: &Func, s: usize, key: i64) -> Option<i64> {
    match f.syms[s].cls.as_str() {
        "frame" | "glob" => Some(h16(key)),
        "tmp" | "hash" => Some((key << 6) & 0xffff),
        _ => None,
    }
}

fn wt_check(wn: &mut Vec<W>, syms: &[Sym], i: usize) {
    let (t, w) = (wn[i].t, wn[i].w);
    match t {
        WT::Sym => {
            wn[i].ok = Some(w.map_or(true, |w| wt_fn(wn[i].f, syms[wn[i].s].key) == w & 0xffff));
            wn[i].kd = true;
        }
        WT::Fix => {
            wn[i].ok = Some(w.is_some());
            wn[i].kd = false;
        }
        WT::Unk => {
            wn[i].ok = Some(false);
            wn[i].kd = false;
        }
        WT::Mem => {
            let b = wn[i].a[0];
            if wn[b].ok.is_none() {
                wt_check(wn, syms, b);
            }
            let ok = wn[b].ok == Some(true) && w.map_or(false, |w| (wn[i].c + (wt_fn(wn[b].f, syms[wn[b].s].key) << 8)) & 0xffff == w & 0xffff);
            wn[i].ok = Some(ok);
            wn[i].kd = wn[b].kd;
        }
        WT::Op => {
            let a = wn[i].a.clone();
            let mut ok = !wn[i].more && w.is_some() && a.iter().all(|&x| wn[x].ok == Some(true) && wn[x].w.is_some());
            if ok {
                let mut h = wn[i].c;
                for (j, &x) in a.iter().enumerate() {
                    h += (wn[x].w.unwrap() & 0xffff) << (j & 7);
                }
                ok = h & 0xffff == w.unwrap() & 0xffff && (!wn[i].srt || (0..a.len().saturating_sub(1)).all(|j| wn[a[j]].w >= wn[a[j + 1]].w));
            }
            wn[i].ok = Some(ok);
            wn[i].kd = a.iter().any(|&x| wn[x].kd);
        }
    }
}

fn wt_leaves(wn: &[W], i: usize, out: &mut Vec<usize>) {
    if wn[i].t == WT::Sym {
        out.push(wn[i].s);
    }
    if matches!(wn[i].t, WT::Mem | WT::Op) {
        for &a in &wn[i].a {
            wt_leaves(wn, a, out);
        }
    }
}

struct St<'p> {
    p: &'p P,
    names: HashMap<i64, (String, String, String)>,
    rx1: Regex,
    rx2: Regex,
    delta: i64,
}

impl<'p> St<'p> {
    fn containing(&self, va: i64) -> Option<(i64, String)> {
        let p = self.p;
        let k = p.funcs.partition_point(|r| r.0 <= va);
        let r = if k > 0 { Some(&p.funcs[k - 1]) } else { None };
        let inside = r.map_or(false, |r| va < r.0 + r.1);
        if p.has_table && !inside && p.base + 0x1000 <= va && va < p.base + p.text_vsize + 0x1000 {
            return Some((va, format!("{:08x}", va)));
        }
        if inside { r.map(|r| (r.0, r.2.clone())) } else { None }
    }

    fn creator(&mut self, words: &[String]) -> String {
        let a: Vec<i64> = words.iter().map(|x| if x == "?" { 0 } else { (hex(x).unwrap_or(0) - self.delta) & 0xffffffff }).collect();
        let (mut k, mut fn_) = (0usize, "?".to_string());
        while k < a.len() {
            if !self.names.contains_key(&a[k]) {
                let r = self.containing(a[k]);
                let nm = r.as_ref().map(|r| r.1.clone()).unwrap_or_else(|| format!("{:08x}", a[k]));
                let short = if let Some(m) = self.rx1.captures(&nm) {
                    m[1].to_string()
                } else if let Some(m) = self.rx2.captures(&nm) {
                    format!("{}::{}", &m[2], &m[1])
                } else {
                    nm.clone()
                };
                self.names.insert(a[k], (short, nm, r.map(|r| format!("{:08x}", r.0)).unwrap_or_default()));
            }
            let hit = &self.names[&a[k]];
            fn_ = hit.0.clone();
            let step = [&hit.1, &hit.2, &hit.0].iter().filter_map(|n| self.p.skip.get(n.as_str()).copied().filter(|&s| s != 0)).next();
            match step {
                Some(s) => k += s as usize,
                None => return fn_,
            }
        }
        fn_
    }
}

fn leaf(p: &P, f: &Func, bykey: &HashMap<i64, usize>, kind: Option<i64>, key: Option<i64>, w: Option<i64>) -> Value {
    let kind = p.tk(kind);
    if !matches!(kind, Some(1) | Some(2)) {
        return json!({"key": null, "sym": null});
    }
    let mut s = key.and_then(|k| bykey.get(&k).copied());
    if let Some(lo) = w.map(|w| w & 0xffff) {
        if s.map_or(true, |x| sg(f, x, f.syms[x].key) != Some(lo)) {
            let hit: Vec<usize> = bykey.values().copied().filter(|&x| matches!(f.syms[x].cls.as_str(), "frame" | "glob") && h16(f.syms[x].key) == lo).collect();
            s = if hit.len() == 1 { Some(hit[0]) } else { None };
        }
    }
    json!({"key": s.map(|x| f.syms[x].key).or(key), "sym": s})
}

fn node(p: &P, op: Option<i64>, args: Vec<Value>, key: Option<i64>, more: bool, sev: Option<usize>) -> Value {
    json!({"op": p.opn(op), "c": (op.unwrap_or(0) - p.hash_op0) & 0xffff, "t": key, "args": args, "more": more, "sev": sev})
}

fn tkey(t: &Value) -> Option<i64> {
    if t.get("op").is_some() { t["t"].as_i64() } else { t["key"].as_i64() }
}

fn keyset(mut k: Vec<Option<i64>>) -> Vec<Option<i64>> {
    k.sort();
    k.dedup();
    k
}

fn def_tree(p: &P, f: &Func, o: &Op, d: &[Option<i64>], bykey: &HashMap<i64, usize>, bykeys: &HashMap<Vec<Option<i64>>, usize>) -> Option<Value> {
    if !matches!(o.kind, 1 | 2) || !o.sym.map_or(false, |s| matches!(f.syms[s].cls.as_str(), "tmp" | "hash")) {
        return None;
    }
    let (dop, sk, skey, sw, iop) = (d[0], d[1], d[2], d[3], d[4]);
    if p.opn(dop).as_deref() != Some("OPARG") {
        return None;
    }
    if p.opn(iop).as_deref() == Some("OPINTRINSIC") && skey.is_some() {
        let mut args = vec![];
        for j in [5usize, 11] {
            let (ak, akey, adop, ask, askey, asw) = (d[j], d[j + 1], d[j + 2], d[j + 3], d[j + 4], d[j + 5]);
            if p.opn(adop).as_deref() == Some("OPARG") {
                args.push(node(p, adop, vec![leaf(p, f, bykey, ask, askey, asw)], akey, false, None));
            } else {
                args.push(leaf(p, f, bykey, ak, akey, None));
            }
        }
        let sev = bykeys.get(&keyset(args.iter().map(tkey).collect())).copied();
        if let Some(sev) = sev {
            if let Ev::Sort { ops, .. } = &f.events[sev] {
                for a in args.iter_mut() {
                    let tk = tkey(a);
                    // prev = {p["key"]: p}: the last operand with that key
                    if let Some(pv) = ops.iter().rev().find(|q| q.key == tk) {
                        if let Some(t) = &pv.tree {
                            *a = t.clone();
                        }
                    }
                }
            }
        }
        let inner = node(p, iop, args, skey, d[17].is_some(), sev);
        return Some(node(p, dop, vec![inner], o.key, false, None));
    }
    Some(node(p, dop, vec![leaf(p, f, bykey, sk, skey, sw)], o.key, false, None))
}

fn wt_leaf(f: &mut Func, bykey: &HashMap<i64, usize>, kind: Option<i64>, key: Option<i64>, skb: Option<i64>, w: Option<i64>) -> usize {
    let n = match key.and_then(|k| bykey.get(&k).copied()) {
        None => W::new(WT::Unk, w),
        Some(s) => {
            let mut n = W::new(WT::Sym, w);
            n.s = s;
            n.f = if kind == Some(3) { 2 } else if skb.map_or(false, |x| x & 0xff == 3) { 1 } else { 0 };
            n
        }
    };
    f.wn.push(n);
    f.wn.len() - 1
}

fn wt_ref(f: &mut Func, wrec: &HashMap<i64, usize>, ptr: Option<i64>, w: Option<i64>) -> usize {
    let r = ptr.filter(|&x| x != 0).and_then(|x| wrec.get(&x).copied());
    match r {
        Some(r) if !(w.is_some() && f.wn[r].w != w) => r,
        _ => {
            f.wn.push(W::new(WT::Unk, w));
            f.wn.len() - 1
        }
    }
}

fn s32(x: i64) -> i64 {
    if x >= 1 << 31 { x - (1 << 32) } else { x }
}

fn wt_src(p: &P, f: &mut Func, s: &[Option<i64>], wrec: &HashMap<i64, usize>, bykey: &HashMap<i64, usize>) -> usize {
    let (ptr, pw, popc, key, skb, sdef) = (s[0], s[2], s[3], s[4], s[5], s[6]);
    let (base_, bkey, bskb, bsdef, disp, isdef) = (s[8], s[10], s[11], s[12], s[13], s[15]);
    let _ = base_;
    let (k, bk, ik) = (p.tk(s[1]), p.tk(s[9]), p.tk(s[14]));
    let t = |x: Option<i64>| x.map_or(false, |v| v != 0);
    let is12 = |x: Option<i64>| matches!(x, Some(1) | Some(2));
    let unk = |f: &mut Func| {
        f.wn.push(W::new(WT::Unk, pw));
        f.wn.len() - 1
    };
    if is12(k) {
        return if t(sdef) { wt_ref(f, wrec, sdef, pw) } else { wt_leaf(f, bykey, k, key, skb, pw) };
    }
    if k == Some(3) {
        return wt_leaf(f, bykey, Some(3), key, skb, pw);
    }
    if matches!(k, Some(5) | Some(6)) {
        if p.wt_idx == "both" && is12(bk) && t(bsdef) {
            if ik.is_none() || (is12(ik) && t(isdef)) {
                return wt_ref(f, wrec, bsdef, pw);
            }
            return unk(f);
        }
        if is12(bk) && t(bsdef) {
            return wt_ref(f, wrec, bsdef, pw);
        }
        if p.wt_idx != "both" && is12(ik) && t(isdef) {
            return wt_ref(f, wrec, isdef, pw);
        }
        if matches!(bk, Some(1) | Some(2) | Some(3)) && popc.is_some() && disp.is_some() {
            let d = disp.unwrap();
            let c = ((s32(d) >> 16) ^ (d & 0xffff)) + (popc.unwrap() & 0xffff) - p.wt_op0;
            let b = wt_leaf(f, bykey, bk, bkey, bskb, None);
            let mut n = W::new(WT::Mem, pw);
            n.c = c & 0xffff;
            n.a = vec![b];
            f.wn.push(n);
            return f.wn.len() - 1;
        }
        return unk(f);
    }
    if matches!(k, Some(4) | Some(7) | Some(8) | Some(9) | Some(10) | Some(11) | Some(12)) {
        f.wn.push(W::new(WT::Fix, pw));
        return f.wn.len() - 1;
    }
    if k.map_or(false, |k| k >= 13) {
        return wt_ref(f, wrec, ptr, pw);
    }
    unk(f)
}

fn wt_record(p: &P, f: &mut Func, v: &[String], wrec: &mut HashMap<i64, usize>, bykey: &HashMap<i64, usize>, srt: bool) -> Option<usize> {
    let x = nums(v, WT_AT, WT_FIELDS);
    let (ptr, opc, kind, w) = (x[0], x[1], x[2], x[3]);
    let ptr = ptr.filter(|&q| q != 0)?;
    if w.is_none() || kind.is_none() {
        return None;
    }
    let kind = p.tkind(kind.unwrap() & 0xff);
    let mut srcs = vec![];
    for i in 0..4 {
        let s = &x[4 + WT_SRC * i..4 + WT_SRC * (i + 1)];
        if !s[0].map_or(false, |q| q != 0) {
            break;
        }
        srcs.push(s.to_vec());
    }
    let n = if kind < 13 || srcs.is_empty() || opc.is_none() {
        f.wn.push(W::new(WT::Unk, w));
        f.wn.len() - 1
    } else {
        let a: Vec<usize> = srcs.iter().map(|s| wt_src(p, f, s, wrec, bykey)).collect();
        for &c in &a {
            if f.wn[c].ok.is_none() {
                let (wn, syms) = (&mut f.wn, &f.syms);
                wt_check(wn, syms, c);
            }
        }
        let mut n = W::new(WT::Op, w);
        n.c = ((opc.unwrap() & 0xffff) - p.wt_op0) & 0xffff;
        n.a = a;
        n.srt = srt;
        n.k = kind;
        n.op = opc.unwrap() & 0xffff;
        n.more = x[4 + 4 * WT_SRC].map_or(false, |q| q != 0);
        f.wn.push(n);
        f.wn.len() - 1
    };
    {
        let (wn, syms) = (&mut f.wn, &f.syms);
        wt_check(wn, syms, n);
    }
    wrec.insert(ptr, n);
    Some(n)
}

/// call_name (Xbox 360): the symbols a call's result reads.
fn call_name(p: &P, f: &Func, o: &mut Op) {
    let Some(n) = o.wt else { return };
    if !p.ppc || f.wn[n].t != WT::Op {
        return;
    }
    fn walk(wn: &[W], x: usize, d: usize, at: &mut Vec<usize>) {
        if wn[x].t == WT::Op && wn[x].k == 15 {
            at.push(d);
        }
        if matches!(wn[x].t, WT::Mem | WT::Op) {
            for &a in &wn[x].a {
                walk(wn, a, d + 1, at);
            }
        }
    }
    let mut at = vec![];
    walk(&f.wn, n, 0, &mut at);
    if at.is_empty() && o.key.is_some() {
        return;
    }
    let mut lv = vec![];
    wt_leaves(&f.wn, n, &mut lv);
    let mut seen: Vec<usize> = vec![];
    for s in lv {
        if !seen.contains(&s) {
            seen.push(s);
        }
    }
    seen.truncate(4);
    o.wtsyms = Some(seen);
    o.wtcall = if at.first() == Some(&0) { "call" } else { "expr" };
}

fn sortx_srcs(p: &P, ops: &mut [Op], v: &[String], bykey: &HashMap<i64, usize>) {
    for (o, j) in ops.iter_mut().zip([0usize, 6]) {
        if o.kind != 13 {
            continue;
        }
        let (sk, key, base, disp, sk2, key2) = (num(v, j), num(v, j + 1), num(v, j + 2), num(v, j + 3), num(v, j + 4), num(v, j + 5));
        let (sk, sk2) = (p.tk(sk), p.tk(sk2));
        match sk2.map(|x| x & 0xff) {
            Some(1) | Some(2) if key2.is_some() => o.d2 = Some((key2.unwrap(), bykey.get(&key2.unwrap()).copied())),
            Some(6) if o.b2.is_some() => o.mem2 = Some((o.b2, Disp::None, bykey.get(&o.b2.unwrap()).copied())),
            _ => {}
        }
        match sk.map(|x| x & 0xff) {
            Some(1) | Some(2) if key.is_some() => {
                o.dkey = key;
                o.dsym = bykey.get(&key.unwrap()).copied();
            }
            Some(6) if base.is_some() => o.mem = Some((base, disp.map_or(Disp::None, Disp::Int), bykey.get(&base.unwrap()).copied())),
            _ => {}
        }
    }
}

fn parse_order(p: &P, f: &mut Func, nopt: i64, v: &[String], bykey: &HashMap<i64, usize>) {
    let vals = |i: usize| num(v, i);
    let (op, line, ty) = (vals(0), vals(1), vals(2));
    let mut ops = vec![];
    let mut ws = vec![];
    for (j, b) in [3usize, 7].iter().enumerate() {
        let kind = p.tk(vals(*b));
        let (w, key, dop) = (vals(b + 1), vals(b + 2), vals(b + 3));
        let leaf = if matches!(kind, Some(1) | Some(2)) { key } else { None };
        let dopn = p.opn(dop);
        let mut srcs = vec![];
        for k in 0..2 {
            let at = 11 + 8 * j + 4 * k;
            let (sk, key, sk2, key2) = (p.tk(vals(at)), vals(at + 1), p.tk(vals(at + 2)), vals(at + 3));
            if matches!(sk, Some(1) | Some(2)) && key.is_some() && matches!(sk2, Some(1) | Some(2) | Some(3)) && key2.is_some()
                && dopn.as_deref().map_or(false, |d| !d.is_empty()) {
                srcs.push(json!([sk2, key2, bykey.get(&key2.unwrap())]));
            } else if matches!(sk, Some(1) | Some(2) | Some(3)) && key.is_some() {
                srcs.push(json!([sk, key, bykey.get(&key.unwrap())]));
            } else {
                srcs.push(json!([sk, null, null]));
            }
        }
        ws.push(w);
        ops.push(json!({"kind": kind, "w": w, "key": leaf, "sym": leaf.and_then(|l| bykey.get(&l)), "dop": dopn, "srcs": srcs}));
    }
    if ws[0].is_none() || ws[1].is_none() {
        return;
    }
    let swap = ty.unwrap_or(0) & 0xf000 != 0x4000 && ws[0] < ws[1];
    let o = op.unwrap_or(0);
    f.orders.push(json!({"npass": nopt, "op": p.opnames.get(&format!("{:x}", o)).cloned().filter(|s| !s.is_empty()).unwrap_or_else(|| format!("op{:x}", o)),
                         "line": line.unwrap_or(0) & 0xffff, "ops": ops, "swap": swap}));
}

fn parse_imm(f: &mut Func, hk: &str, ent: bool, v: &[String]) {
    match hk {
        "immnew" => {
            let kind = num(v, 0).map(|k| k & 0xff);
            let val = num(v, 1);
            let (name, fe) = match kind {
                Some(3) => (pstr(v, 2), num(v, 3)),
                Some(4) => (pstr(v, 4), num(v, 5)),
                _ => (None, None),
            };
            let (what, bucket) = if kind == Some(7) && val.is_some() {
                let x = val.unwrap();
                (format!("{}", s32(x)), Some(x & 0x3f))
            } else {
                (format!("{}{}", if kind == Some(3) { "&" } else { "" }, name.filter(|n| !n.is_empty()).unwrap_or_else(|| "?".into())), fe.map(|x| x & 0x3f))
            };
            f.imms.push(json!({"ev": "imm", "kind": kind, "what": what, "fe": if matches!(kind, Some(3) | Some(4)) { fe } else { None },
                               "bucket": bucket, "gr": null}));
        }
        "immwalk" => f.imms.push(json!({"ev": "walk", "sym": raw(v, 0), "bucket": num(v, 1).unwrap_or(0).div_euclid(4), "refs": num(v, 2)})),
        "immfree" => f.imms.push(json!({"ev": "free", "gr": num(v, 0)})),
        "newgr" => {
            if ent {
                f.grpend = Some(json!({"ev": "gr", "sym": raw(v, 0), "kind": num(v, 1), "ikind": num(v, 2), "val": num(v, 3),
                                       "name": pstr(v, 4), "top": num(v, 5)}));
                return;
            }
            let Some(mut g) = f.grpend.take() else { return };
            let gr = num(v, 0);
            g["gr"] = json!(gr);
            g["reused"] = json!(g["top"].as_i64().is_some() && g["top"].as_i64() == gr);
            let walked = f.imms.iter().any(|x| x["ev"] == "walk");
            if !walked {
                if g["kind"].as_i64().unwrap_or(0) & 0xff == 0xd {
                    if let Some(l) = f.imms.last_mut() {
                        if l["ev"] == "imm" && l["gr"].is_null() {
                            l["gr"] = json!(gr);
                        }
                    }
                }
                return;
            }
            f.imms.push(g);
        }
        _ => {}
    }
}

fn rebuild_row(p: &P, f: &Func, nopt: i64, v: &[String], wrec: &HashMap<i64, usize>) -> Option<Ev> {
    let x = nums(v, 0, 8);
    let (op, line, ty, nodep, k0, w0, k1, w1) = (x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]);
    let n = nodep.and_then(|q| wrec.get(&q).copied());
    let (op, ty, w0, w1, n) = (op?, ty?, w0?, w1?, n?);
    let nn = &f.wn[n];
    if ty & 0xf000 == p.float_class || nn.t != WT::Op || nn.srt || nn.a.len() < 2 {
        return None;
    }
    let mut ops = vec![];
    for (kind, w, wt) in [(k0, w0, nn.a[0]), (k1, w1, nn.a[1])] {
        if (w >> 16) & 0xff < 2 {
            return None;
        }
        let mut o = Op { kind: p.tkind(kind.unwrap_or(0) & 0xff), w: Some(w), ..Default::default() };
        if f.wn[wt].w == Some(w) {
            o.wt = Some(wt);
        }
        call_name(p, f, &mut o);
        ops.push(o);
    }
    if w0 < w1 {
        ops.reverse();
    }
    Some(Ev::Sort { nopt, opn: format!("{}/eval", p.opn(Some(op & 0xffff)).filter(|s| !s.is_empty()).unwrap_or_else(|| format!("op{:x}", op))),
                    line: line.unwrap_or(0) & 0xffff, ops })
}

fn tyname(p: &P, ty: i64) -> String {
    let (c, n) = (ty >> 12, ty & 0xfff);
    format!("{}{}", p.tycls.get(&c).cloned().unwrap_or_else(|| format!("t{:x}_", c)), n)
}

fn name_syms(p: &P, f: &mut Func) {
    let mut nopt = 0;
    for i in 0..f.syms.len() {
        if f.syms[i].phase == "opt" {
            nopt += 1;
        }
        if f.syms[i].name.as_deref().map_or(false, |n| !n.is_empty()) {
            continue;
        }
        let bname = f.syms[i].base.and_then(|b| f.syms[b].name.clone()).filter(|n| !n.is_empty());
        let s = &f.syms[i];
        let name = if s.phase == "opt" && bname.is_none() {
            format!("$o{}", nopt)
        } else if let Some(b) = bname {
            let mut n = format!("{}+{}", b, s.off.unwrap_or(0));
            if let Some(fe) = s.fe.as_deref().filter(|x| !x.is_empty()) {
                n += &format!(".{}", tyname(p, i64::from_str_radix(fe.split('/').next().unwrap_or("0"), 16).unwrap_or(0)));
            }
            n
        } else if s.cls == "frame" {
            format!("$f{}", s.key)
        } else if s.cls == "glob" {
            format!("$g{}", s.key)
        } else {
            format!("$t{}", s.key)
        };
        f.syms[i].name = Some(name);
    }
    for i in 0..f.syms.len() {
        if let Some(b) = f.syms[i].base {
            let bn = f.syms[b].name.clone().unwrap_or_default();
            if f.syms[i].name.as_deref().unwrap_or("").starts_with('$') && !bn.is_empty() && !bn.starts_with('$') {
                f.syms[i].name = Some(format!("{}+{}", bn, f.syms[i].off.unwrap_or(0)));
            }
        }
    }
}

/// pass1_rows (Xbox 360): a pass-1 row of two calls repeated as a pass-2 `OP/p1/eval` row.
fn pass1_rows(p: &P, f: &mut Func) {
    if !p.pass1 || !p.ppc {
        return;
    }
    let pair = |f: &Func, e: &Ev| -> Option<(String, i64, Vec<Vec<usize>>)> {
        let Ev::Sort { opn, line, ops, .. } = e else { return None };
        let sel: Vec<&Op> = ops.iter().filter(|o| o.w.unwrap_or(0) >> 24 >= 7 && o.wt.is_some()).collect();
        if ops.len() != 2 || sel.len() != 2 {
            return None;
        }
        let mut lv: Vec<Vec<usize>> = sel.iter().map(|o| {
            let mut l = vec![];
            wt_leaves(&f.wn, o.wt.unwrap(), &mut l);
            let mut l: Vec<usize> = l.into_iter().filter(|&s| f.syms[s].cls != "tmp").map(|s| f.syms[s].idx).collect();
            l.sort();
            l
        }).collect();
        lv.sort();
        Some((opn.split('/').next().unwrap_or("").to_string(), *line, lv))
    };
    let have: Vec<Option<(String, i64, Vec<Vec<usize>>)>> = f.events.iter().filter(|e| matches!(e, Ev::Sort { nopt: 2, .. })).map(|e| pair(f, e)).collect();
    let mut add: Vec<(usize, Ev)> = vec![];
    for (i, e) in f.events.iter().enumerate() {
        if let Ev::Sort { nopt: 1, opn, line, ops } = e {
            let k = pair(f, e);
            if k.is_some() && !have.contains(&k) {
                add.push((i, Ev::Sort { nopt: 2, opn: format!("{}/p1/eval", opn.split('/').next().unwrap_or("")), line: *line, ops: ops.clone() }));
            }
        }
    }
    for (i, e) in add.into_iter().rev() {
        f.events.insert(i + 1, e);
    }
}

fn finish_names(p: &P, f: &mut Func) {
    pass1_rows(p, f);
    let mut todo = vec![];
    for (i, e) in f.events.iter().enumerate() {
        if let Ev::Sort { ops, .. } = e {
            for (j, o) in ops.iter().enumerate() {
                if let Some(ws) = &o.wtsyms {
                    let a: Vec<String> = ws.iter().map(|&s| {
                        let y = &f.syms[s];
                        if y.cls != "tmp" || y.phase == "opt" { format!("{} key {}", label(f, s), y.key) } else { format!("t{}", y.key) }
                    }).collect();
                    todo.push((i, j, format!("{}{}({})", o.key.map_or(String::new(), |k| format!("t{} = ", k)), o.wtcall, a.join(", "))));
                }
            }
        }
    }
    for (i, j, t) in todo {
        if let Ev::Sort { ops, .. } = &mut f.events[i] {
            ops[j].what = Some(t);
            ops[j].wtsyms = None;
        }
    }
}

fn parse_lines(p: &P, lines: &[(usize, &str)]) -> Vec<Func> {
    let mut funcs: Vec<Func> = vec![];
    let mut st = St { p, names: HashMap::new(), rx1: Regex::new(r"^\?(\w+)@@").unwrap(), rx2: Regex::new(r"^\?(\w+)@(\w+)@@").unwrap(), delta: 0 };
    struct Fr {
        kind: i64,
        cr: String,
        line: i64,
    }
    let mut stack: Vec<Fr> = vec![];
    let mut uvar: Vec<(Option<String>, String, String)> = vec![];
    let mut equiv: Vec<(String, i64)> = vec![];
    let mut inl: Vec<(String, i64)> = vec![];
    let mut rd_inl: Vec<bool> = vec![];
    let mut sorts: Vec<(i64, Vec<[Option<i64>; 5]>)> = vec![];
    let mut nopt = 0i64;
    let mut lastsort: Option<usize> = None;
    let mut pend3: Option<usize> = None;
    let mut wrec: HashMap<i64, usize> = HashMap::new();
    let mut bykeys: HashMap<Vec<Option<i64>>, usize> = HashMap::new();
    let mut live: HashMap<String, usize> = HashMap::new();
    let mut bykey: HashMap<i64, usize> = HashMap::new();
    let mut counts: HashMap<String, i64> = HashMap::new();
    let mut hsh = [0i64, 0];
    let has_hsh = p.roles.iter().any(|r| r == "hshwalk");

    for &(lno, ln) in lines {
        if ln.starts_with("# c2trace base ") {
            st.delta = ln.split_whitespace().nth(3).and_then(hex).unwrap_or(0) - p.base;
            continue;
        }
        if !(ln.starts_with("E ") || ln.starts_with("X ")) {
            continue;
        }
        let (head, rest) = match ln.find('|') {
            Some(k) => (&ln[..k], &ln[k + 1..]),
            None => (ln, ""),
        };
        let hd: Vec<&str> = head.split_whitespace().collect();
        let hk = hd.get(3).and_then(|x| x.parse::<usize>().ok()).and_then(|i| p.roles.get(i)).map(|s| s.as_str()).unwrap_or("");
        let v = split(rest);
        let ent = hd[0] == "E";
        if hk == "init" && ent {
            funcs.push(Func { order: lno, ..Default::default() });
            live.clear();
            bykey.clear();
            stack.clear();
            uvar.clear();
            equiv.clear();
            inl.clear();
            rd_inl.clear();
            sorts.clear();
            nopt = 0;
            lastsort = None;
            wrec.clear();
            bykeys.clear();
            pend3 = None;
            counts.clear();
            continue;
        }
        let Some(f) = funcs.last_mut() else { continue };
        match hk {
            "alloc" | "alloc2" => {
                if ent {
                    stack.push(Fr { kind: if hk == "alloc" { hex(raw(&v, 0)).unwrap_or(0) & 0xff } else { 3 },
                                    cr: st.creator(v.get(2..).unwrap_or(&[])),
                                    line: num(&v, 1).map_or(0, |x| x & 0xffff) });
                } else if let Some(fr) = stack.pop() {
                    let idx = f.events.len();
                    let mut s = Sym {
                        idx,
                        cls: p.kind_class.get(&fr.kind).cloned().unwrap_or_else(|| "tmp".into()),
                        kind: fr.kind,
                        key: hex(raw(&v, 0)).unwrap_or(0),
                        ptr: raw(&v, 1).to_string(),
                        creator: fr.cr,
                        line: fr.line,
                        inl: inl.last().map(|(n, c)| format!("{}#{}", n, c)),
                        phase: if f.optidx.is_some() { "opt" } else if !inl.is_empty() { "inline" } else { "reader" },
                        ..Default::default()
                    };
                    s.user = !uvar.is_empty();
                    if let Some((b, off)) = equiv.last() {
                        s.off = Some(*off);
                        s.base = live.get(b).copied();
                    }
                    if s.cls == "hash" && has_hsh {
                        s.hph = Some(if hsh[0] != 0 && hsh[1] != 0 { "assign" } else if hsh[0] != 0 { "walk" } else { "later" });
                    }
                    let si = f.syms.len();
                    live.insert(s.ptr.clone(), si);
                    bykey.insert(s.key, si);
                    f.events.push(Ev::Alloc(si));
                    f.syms.push(s);
                }
            }
            "free" | "free2" | "free3" | "free4" | "free5" => {
                let k = hex(raw(&v, 0)).unwrap_or(0);
                let v1 = num(&v, 1);
                let cls: Option<String> = match p.free_by.as_str() {
                    "kind" => Some(match v1.map(|x| x & 0xff) {
                        Some(3) => "tmp".into(),
                        _ => "frame".into(),
                    }),
                    "kindmap" => Some(v1.and_then(|x| p.free_map.get(&(x & 0xff)).cloned()).unwrap_or_else(|| p.free_default.clone())),
                    _ => match v1 {
                        Some(0) => Some("tmp".into()),
                        Some(1) | Some(2) => Some("frame".into()),
                        Some(4) | Some(5) => Some("glob".into()),
                        Some(6) | Some(7) | Some(8) => Some("other".into()),
                        _ => None,
                    },
                };
                f.events.push(Ev::Raw(json!(["free", k, cls, hd.get(1).copied().unwrap_or("")])));
                if let Some(s) = bykey.remove(&k) {
                    f.syms[s].freed = Some(f.events.len() - 1);
                    let ptr = f.syms[s].ptr.clone();
                    live.remove(&ptr);
                }
            }
            "uservar" => {
                if ent {
                    uvar.push((pstr(&v, 0), raw(&v, 1).to_string(), raw(&v, 2).to_string()));
                } else if let Some((name, ssr, fek)) = uvar.pop() {
                    if let Some(&s) = live.get(raw(&v, 0)) {
                        if f.syms[s].name.is_none() {
                            f.syms[s].name = name.filter(|n| !n.is_empty()).or_else(|| if fek != "?" { Some(format!("$T{}", hex(&fek).unwrap_or(0))) } else { None });
                            f.syms[s].ssr = Some(ssr);
                        }
                    }
                }
            }
            "equiv" => {
                if ent {
                    let mut off = hex(raw(&v, 2)).unwrap_or(0);
                    if p.equiv_rel && v.len() > 3 && v[3] != "?" {
                        off = s32((off - hex(&v[3]).unwrap_or(0)) & 0xffffffff);
                    }
                    equiv.push((raw(&v, 1).to_string(), off));
                } else if equiv.pop().is_some() {
                    if let Some(&s) = live.get(raw(&v, 0)) {
                        if v.len() > 2 && v[2] != "?" {
                            f.syms[s].fe = Some(format!("{:x}/{}", hex(&v[1]).unwrap_or(0) & 0xffff, hex(&v[2]).unwrap_or(0)));
                        }
                    }
                }
            }
            "equivp" => {
                if let Some(&sm) = live.get(raw(&v, 0)) {
                    if f.syms[sm].base.is_none() {
                        f.syms[sm].base = live.get(raw(&v, 1)).copied();
                        f.syms[sm].off = Some(num(&v, 2).unwrap_or(0));
                        if v.len() > 4 && v[3] != "?" && v[4] != "?" {
                            f.syms[sm].fe = Some(format!("{:x}/{}", hex(&v[3]).unwrap_or(0) & 0xffff, hex(&v[4]).unwrap_or(0)));
                        }
                    }
                }
            }
            "splice" | "getinl" => {
                if ent {
                    let nm = pstr(&v, 0).filter(|n| !n.is_empty()).unwrap_or_else(|| "?".into());
                    if hk == "getinl" || !counts.contains_key(&nm) {
                        *counts.entry(nm.clone()).or_insert(0) += 1;
                    }
                    let c = counts[&nm];
                    inl.push((nm.clone(), c));
                    f.events.push(Ev::Raw(json!([if hk == "getinl" { "inl+" } else { "spl+" }, nm, c, num(&v, 1).map_or(0, |x| x & 0xffff)])));
                } else if inl.pop().is_some() {
                    f.events.push(Ev::Raw(json!([if hk == "getinl" { "inl-" } else { "spl-" }])));
                }
            }
            "read" => {
                if p.inl_ret != 0 && ent {
                    let hit = v.len() > 2 && v[2] != "?" && (hex(&v[2]).unwrap_or(0) - st.delta) & 0xffffffff == p.inl_ret;
                    rd_inl.push(hit);
                    if hit {
                        let nm = pstr(&v, 0).filter(|n| !n.is_empty()).unwrap_or_else(|| "?".into());
                        *counts.entry(nm.clone()).or_insert(0) += 1;
                        let c = counts[&nm];
                        inl.push((nm.clone(), c));
                        f.events.push(Ev::Raw(json!(["inl+", nm, c, num(&v, 1).map_or(0, |x| x & 0xffff)])));
                    }
                }
                f.events.push(Ev::Raw(json!(["mark", if ent { "read" } else { "read-end" }])));
                if p.inl_ret != 0 && !ent && rd_inl.pop() == Some(true) && inl.pop().is_some() {
                    f.events.push(Ev::Raw(json!(["inl-"])));
                }
            }
            "opt" => {
                if f.name.is_none() {
                    f.name = pstr(&v, 0);
                    f.line0 = if v.len() > 1 { num(&v, 1).unwrap_or(0) } else { 0 };
                }
                if f.optidx.is_none() {
                    f.optidx = Some(f.events.len());
                }
                nopt += 1;
                wrec.clear();
                f.events.push(Ev::Raw(json!(["mark", "OptFuncExpr"])));
            }
            "gc" => f.events.push(Ev::Raw(json!(["mark", "GC"]))),
            "immnew" | "immwalk" | "immfree" | "newgr" => parse_imm(f, hk, ent, &v),
            "order" => parse_order(p, f, nopt, &v, &bykey),
            "rebuild" | "rebuild2" => {
                if let Some(row) = rebuild_row(p, f, nopt, &v, &wrec) {
                    f.events.push(row);
                }
            }
            "hshwalk" | "hshasg" => {
                let j = if hk == "hshwalk" { 0 } else { 1 };
                hsh[j] = (hsh[j] + if ent { 1 } else { -1 }).max(0);
                if hk == "hshwalk" {
                    f.events.push(Ev::Raw(json!(["mark", if ent { "HshBuildTable" } else { "HshBuildTable-end" }])));
                }
            }
            "pool" if !ent => f.events.push(Ev::Raw(json!(["pool", hex(raw(&v, 0)).unwrap_or(0)]))),
            "sort" => {
                if ent && p.sort_ret != 0 {
                    let mut pre = vec![];
                    for (k, j) in [1usize, 5].iter().enumerate() {
                        if v.len() >= j + 4 {
                            pre.push([num(&v, *j), num(&v, j + 1), num(&v, j + 2), num(&v, j + 3), if v.len() > 9 + k { num(&v, 9 + k) } else { None }]);
                        }
                    }
                    sorts.push((if raw(&v, 0) != "?" { (hex(&v[0]).unwrap_or(0) - st.delta) & 0xffffffff } else { 0 }, pre));
                } else if (ent && p.sort_ret == 0) || (!ent && sorts.last().map_or(false, |s| s.0 == p.sort_ret)) {
                    let mut pre = if ent && p.sort_ret == 0 { vec![] } else { sorts.pop().unwrap().1 };
                    let mut ops: Vec<Op> = vec![];
                    for j in [2usize, 7] {
                        let (kind, w, key, skind, skey) = (num(&v, j), num(&v, j + 1), num(&v, j + 2), num(&v, j + 3), num(&v, j + 4));
                        let Some(kind) = kind else { break };
                        let kind = p.tkind(kind & 0xff);
                        let skind = p.tk(skind);
                        let leaf = if matches!(kind, 1 | 2) { key } else { None };
                        let sub = if kind == 13 && matches!(skind.map(|x| x & 0xff), Some(1) | Some(2)) { skey } else { None };
                        let mut o = Op { kind, w, key: leaf, dkey: sub, sym: leaf.and_then(|l| bykey.get(&l).copied()),
                                         dsym: sub.and_then(|l| bykey.get(&l).copied()), ..Default::default() };
                        if p.mem_src && kind == 6 && matches!(skind, Some(1) | Some(2)) && skey.is_some() {
                            let dv = if p.sort_disp && v.len() > 13 { num(&v, 12 + ops.len()) } else { None };
                            o.mem = Some((skey, dv.map_or(Disp::Q, |d| Disp::Int(s32(d))), bykey.get(&skey.unwrap()).copied()));
                        }
                        if let Some(q) = pre.iter().position(|r| r[1].map_or(false, |pk| pk & 0xff == kind) && r[0] == w) {
                            let r = pre.remove(q);
                            if kind == 6 && r[2].is_some() {
                                o.mem = Some((r[2], r[3].map_or(Disp::None, Disp::Int), bykey.get(&r[2].unwrap()).copied()));
                            }
                            if kind == 13 && r[4].is_some() {
                                o.b2 = r[4];
                            }
                        }
                        ops.push(o);
                    }
                    if v.len() >= 14 + 2 * DEF_FIELDS {
                        for (i, j) in [14usize, 14 + DEF_FIELDS].iter().enumerate() {
                            if i < ops.len() {
                                if let Some(t) = def_tree(p, f, &ops[i], &nums(&v, *j, DEF_FIELDS), &bykey, &bykeys) {
                                    ops[i].tree = Some(t);
                                }
                            }
                        }
                    }
                    let opn = pstr(&v, 0).filter(|s| !s.is_empty())
                        .or_else(|| p.opnames.get(&format!("{:x}", num(&v, 0).unwrap_or(0))).cloned().filter(|s| !s.is_empty()))
                        .unwrap_or_else(|| format!("op{}", raw(&v, 0)));
                    if ops.iter().all(|o| o.key.is_some()) {
                        bykeys.insert(keyset(ops.iter().map(|o| o.key).collect()), f.events.len());
                    }
                    let two = ops.len() == 2;
                    f.events.push(Ev::Sort { nopt, opn, line: num(&v, 1).unwrap_or(0) & 0xffff, ops });
                    lastsort = Some(f.events.len() - 1);
                    pend3 = if two { lastsort } else { None };
                } else if !sorts.is_empty() {
                    sorts.pop();
                }
            }
            "sort3" if pend3.is_some() => {
                let vals: Vec<Option<i64>> = (0..12).map(|i| num(&v, i)).collect();
                let mut add = vec![];
                for (n, (kind, w, key, skind, skey, mb, md)) in [(vals[0], vals[1], vals[2], vals[3], vals[4], vals[5], vals[6]),
                                                                (vals[7], vals[8], vals[9], vals[10], None, None, None)].into_iter().enumerate() {
                    let _ = n;
                    let (Some(kind), Some(_)) = (kind, w) else { break };
                    let kind = p.tkind(kind & 0xff);
                    let skind = p.tk(skind);
                    if !matches!(kind, 1 | 2 | 6 | 7 | 8 | 9 | 13 | 3 | 4 | 5) {
                        break;
                    }
                    let is12 = matches!(kind, 1 | 2);
                    let mut o = Op { kind, w, key: if is12 { key } else { None }, sym: if is12 { key.and_then(|k| bykey.get(&k).copied()) } else { None },
                                     nth: true, ..Default::default() };
                    if kind == 13 && matches!(skind.map(|x| x & 0xff), Some(1) | Some(2)) && skey.is_some() {
                        o.dkey = skey;
                        o.dsym = bykey.get(&skey.unwrap()).copied();
                    }
                    if kind == 6 && mb.is_some() {
                        o.mem = Some((mb, md.map_or(Disp::None, Disp::Int), bykey.get(&mb.unwrap()).copied()));
                    }
                    add.push(o);
                }
                if let Ev::Sort { ops, .. } = &mut f.events[pend3.unwrap()] {
                    ops.extend(add);
                    if vals[11].is_some() && ops.len() == 4 {
                        ops.push(Op { kind: p.tkind(vals[11].unwrap() & 0xff), nth: true, ..Default::default() });
                    }
                }
                pend3 = None;
            }
            "sortx" if !ent && v.len() >= WT_AT + WT_FIELDS => {
                let rec = wt_record(p, f, &v, &mut wrec, &bykey, lastsort.is_some());
                if let Some(ls) = lastsort.take() {
                    let mut ops = match &mut f.events[ls] {
                        Ev::Sort { ops, .. } => std::mem::take(ops),
                        _ => vec![],
                    };
                    if let Some(r) = rec.filter(|&r| f.wn[r].t == WT::Op) {
                        let a = f.wn[r].a.clone();
                        for (o, ch) in ops.iter_mut().zip(a) {
                            o.wt = Some(ch);
                            if matches!(o.kind, 1 | 2) {
                                call_name(p, f, o);
                            }
                        }
                    }
                    sortx_srcs(p, &mut ops, &v, &bykey);
                    if let Ev::Sort { ops: slot, .. } = &mut f.events[ls] {
                        *slot = ops;
                    }
                }
            }
            "sortx" if !ent && lastsort.is_some() => {
                if let Ev::Sort { ops, .. } = &mut f.events[lastsort.take().unwrap()] {
                    sortx_srcs(p, ops, &v, &bykey);
                }
            }
            _ => {}
        }
    }
    for f in funcs.iter_mut() {
        name_syms(p, f);
        finish_names(p, f);
    }
    funcs
}

/// _select: the lines without the functions whose name `want` rejects; the names seen.
fn select<'a>(p: &P, lines: Vec<(usize, &'a str)>, want: Option<&str>, seen: &mut Vec<String>) -> Vec<(usize, &'a str)> {
    let Some(want) = want else { return lines };
    let (Some(init), Some(opt)) = (p.role_index("init"), p.role_index("opt")) else { return lines };
    let is = |ln: &str, idx: usize| {
        let mut t = ln.split(' ');
        t.next() == Some("E") && t.clone().count() >= 3 && {
            let x: Vec<&str> = ln.split_whitespace().take(4).collect();
            x.len() == 4 && x[3] == idx.to_string()
        }
    };
    let ok = |n: &Option<String>| n.as_ref().map_or(false, |n| c2core::func_match(want, n));
    let mut out = vec![];
    let mut cur: Option<Vec<(usize, &str)>> = None;
    let mut name: Option<String> = None;
    for item in lines {
        let ln = item.1;
        if let Some(r) = ln.strip_prefix("# other ") {
            seen.push(r.to_string());
            continue;
        }
        if ln.starts_with("E ") && is(ln, init) {
            if let Some(c) = cur.take() {
                if ok(&name) {
                    out.extend(c);
                }
            }
            cur = Some(vec![item]);
            name = None;
        } else if let Some(c) = cur.as_mut() {
            c.push(item);
            if name.is_none() && ln.starts_with("E ") && is(ln, opt) {
                let v = split(ln.find('|').map_or("", |k| &ln[k + 1..]));
                name = pstr(&v, 0);
                if let Some(n) = name.as_ref().filter(|n| !n.is_empty()) {
                    seen.push(n.clone());
                }
            }
        } else {
            out.push(item);
        }
    }
    if let Some(c) = cur {
        if ok(&name) {
            out.extend(c);
        }
    }
    out
}

fn mem_json(m: &Mem) -> Value {
    json!([m.0, match &m.1 { Disp::Int(i) => json!(i), Disp::Q => json!("?"), Disp::None => Value::Null }, m.2])
}

fn export(p: &P, f: &Func) -> Value {
    let mut wn: Vec<Value> = vec![];
    let mut wix: HashMap<usize, usize> = HashMap::new();
    fn wnode(f: &Func, n: usize, wn: &mut Vec<Value>, wix: &mut HashMap<usize, usize>) -> usize {
        if let Some(&i) = wix.get(&n) {
            return i;
        }
        let x = &f.wn[n];
        let (ok, kd) = (x.ok == Some(true), x.kd);
        let mut d = Map::new();
        if !(ok && kd) {
            d.insert("t".into(), json!(if ok { "fix" } else { "unk" }));
            d.insert("w".into(), json!(x.w));
        } else {
            d.insert("t".into(), json!(match x.t { WT::Sym => "sym", WT::Fix => "fix", WT::Unk => "unk", WT::Mem => "mem", WT::Op => "op" }));
            d.insert("w".into(), json!(x.w));
            if x.t == WT::Sym {
                d.insert("s".into(), json!(x.s));
                d.insert("f".into(), json!(WT_FNAME[x.f as usize]));
            } else {
                let a: Vec<usize> = x.a.iter().map(|&c| wnode(f, c, wn, wix)).collect();
                d.insert("c".into(), json!(x.c));
                d.insert("a".into(), json!(a));
                if x.srt {
                    d.insert("srt".into(), json!(1));
                }
                if x.t == WT::Op {
                    d.insert("k".into(), json!(x.k));
                    d.insert("op".into(), json!(x.op));
                }
            }
        }
        if ok {
            d.insert("ok".into(), json!(1));
        }
        if kd && ok {
            d.insert("kd".into(), json!(1));
        }
        wix.insert(n, wn.len());
        wn.push(Value::Object(d));
        wn.len() - 1
    }
    let syms: Vec<Value> = f.syms.iter().map(|s| json!({
        "idx": s.idx, "cls": s.cls, "kind": s.kind, "key": s.key, "ptr": s.ptr, "name": s.name, "creator": s.creator, "line": s.line,
        "inl": s.inl, "off": s.off, "phase": s.phase, "freed": s.freed, "user": if s.user { json!(true) } else { Value::Null },
        "ssr": s.ssr, "fe": s.fe, "hph": s.hph, "base": s.base})).collect();
    let mut evs = vec![];
    for e in &f.events {
        evs.push(match e {
            Ev::Alloc(i) => json!(["alloc", i]),
            Ev::Raw(v) => v.clone(),
            Ev::Sort { nopt, opn, line, ops } => {
                let mut out = vec![];
                for o in ops {
                    let mut d = Map::new();
                    d.insert("kind".into(), json!(o.kind));
                    d.insert("w".into(), json!(o.w));
                    d.insert("key".into(), json!(o.key));
                    d.insert("dkey".into(), json!(o.dkey));
                    d.insert("op".into(), Value::Null);
                    d.insert("sym".into(), json!(o.sym));
                    d.insert("dsym".into(), json!(o.dsym));
                    if o.nth {
                        d.insert("nth".into(), json!(true));
                    }
                    if let Some((k, s)) = &o.d2 {
                        d.insert("dkey2".into(), json!(k));
                        d.insert("dsym2".into(), json!(s));
                    }
                    if let Some(m) = &o.mem {
                        d.insert("mem".into(), mem_json(m));
                    }
                    if let Some(m) = &o.mem2 {
                        d.insert("mem2".into(), mem_json(m));
                    }
                    if let Some(b) = o.b2 {
                        d.insert("b2".into(), json!(b));
                    }
                    if let Some(t) = &o.tree {
                        d.insert("tree".into(), t.clone());
                    }
                    if let Some(w) = o.wt {
                        d.insert("wt".into(), json!(wnode(f, w, &mut wn, &mut wix)));
                    }
                    if let Some(w) = &o.what {
                        d.insert("what".into(), json!(w));
                    }
                    out.push(Value::Object(d));
                }
                json!(["sort", nopt, opn, line, out])
            }
        });
    }
    let mut d = json!({"name": f.name, "build": p.build, "optidx": f.optidx, "line0": f.line0, "syms": syms, "events": evs,
                       "imms": f.imms, "orders": f.orders});
    if !wn.is_empty() {
        d["wn"] = json!(wn);
    }
    d
}

pub fn run(argv: &[String]) -> i32 {
    let Some(cfgp) = argv.first() else {
        eprintln!("usage: c2scope symkeys parse CFG.json");
        return 2;
    };
    let cfg = c2core::read_json(cfgp);
    let p = P::load(&cfg);
    let bytes = std::fs::read(cfg["log"].as_str().unwrap_or("")).unwrap_or_else(|e| {
        eprintln!("c2scope symkeys parse: {}: {}", cfg["log"], e);
        std::process::exit(1)
    });
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
    let want = cfg["want"].as_str().filter(|w| !w.is_empty());
    let mut seen = vec![];
    let mut funcs: Vec<Func>;
    if !lines.iter().any(|l| l.starts_with("# thread ")) {
        funcs = parse_lines(&p, &select(&p, lines.iter().copied().enumerate().collect(), want, &mut seen));
    } else {
        let mut order: Vec<String> = vec![];
        let mut groups: HashMap<String, Vec<(usize, &str)>> = HashMap::new();
        let mut head = vec![];
        let mut thr = "0".to_string();
        for (i, ln) in lines.iter().copied().enumerate() {
            if ln.starts_with("# thread ") {
                thr = ln.split_whitespace().nth(2).unwrap_or("").to_string();
            } else if ln.starts_with("# c2trace base ") {
                head.push((i, ln));
            } else {
                if !groups.contains_key(&thr) {
                    order.push(thr.clone());
                }
                groups.entry(thr.clone()).or_default().push((i, ln));
            }
        }
        funcs = vec![];
        for t in order {
            let mut l = head.clone();
            l.extend(groups.remove(&t).unwrap());
            funcs.extend(parse_lines(&p, &select(&p, l, want, &mut seen)));
        }
        funcs.sort_by_key(|f| f.order);
    }
    // "order": per function the log line of its SymInit (Func.order: tools/opsites.py pairs its own rows by it)
    let out = json!({"funcs": funcs.iter().map(|f| export(&p, f)).collect::<Vec<_>>(), "seen": seen,
                     "order": funcs.iter().map(|f| f.order).collect::<Vec<_>>()});
    let s = serde_json::to_string(&out).unwrap();
    match cfg["out"].as_str() {
        Some(o) => std::fs::write(o, s).unwrap_or_else(|e| {
            eprintln!("c2scope symkeys parse: {}: {}", o, e);
            std::process::exit(1)
        }),
        None => println!("{}", s),
    }
    0
}
