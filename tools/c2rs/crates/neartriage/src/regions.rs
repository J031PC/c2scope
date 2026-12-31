//! A big function region by region (--regions).
use crate::ins::{cond, is_cmp, is_jcc, is_jump, is_ret, rx, Ins, Kind, Side};
use crate::listing::Listing;
use crate::result::{CaseOrder, ConstDiff};
use crate::util::{fmt_g, matched, Counter};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// An instruction with registers, frame displacements and jump / call targets masked, as the aligner reads it.
fn masked(x: &Ins) -> String {
    let m = if is_jcc(&x.mn) || cond(&x.mn).is_some() { &x.mid[0] } else { &x.mn };
    format!("{} {}", m, x.omid.join(", ")).trim().to_string()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Cut {
    #[default]
    All,
    Calls,
    Branches,
}

impl Cut {
    pub fn name(self) -> &'static str {
        match self {
            Cut::All => "all",
            Cut::Calls => "calls",
            Cut::Branches => "branches",
        }
    }
}

/// The region index of each instruction of one side.
fn region_cuts(s: &Side, cut: Cut, every: i64) -> Vec<usize> {
    let (mut out, mut r, mut n) = (vec![], 0, 0i64);
    for (i, x) in s.iter().enumerate() {
        out.push(r);
        let call = x.mn == "call";
        let br = is_jump(&x.mn) || is_cmp(&x.mn) && !s.get(i + 1).is_some_and(|y| is_jcc(&y.mn) || cond(&y.mn).is_some());
        let end = is_ret(&x.mn) || match cut {
            Cut::Calls => call,
            Cut::Branches => br,
            Cut::All => call || br || matches!(x.mn.as_str(), "fsqrt" | "sqrtss" | "sqrtsd" | "sqrtps"),
        };
        if end {
            n += 1;
            if n % every.max(1) == 0 || is_ret(&x.mn) {
                r += 1;
            }
        }
    }
    out
}

/// Pair two sequences of regions by content, in order.
pub fn pair_regions(ka: &[Vec<String>], kb: &[Vec<String>]) -> Vec<(usize, usize)> {
    let (n, m) = (ka.len(), kb.len());
    if n == 0 || m == 0 {
        return vec![];
    }
    let ca: Vec<Counter<&String>> = ka.iter().map(|k| Counter::of(k.iter())).collect();
    let cb: Vec<Counter<&String>> = kb.iter().map(|k| Counter::of(k.iter())).collect();
    let band = (n * m > 250000).then(|| n.abs_diff(m) + 120);
    const NEG: f64 = -1e9;
    let mut prev = vec![0.0f64; m + 1];
    let mut bt = vec![vec![0u8; m + 1]; n + 1];
    for i in 1..=n {
        let (lo, hi) = match band {
            None => (1, m),
            Some(b) => ((i * m / n).saturating_sub(b).max(1), m.min(i * m / n + b)),
        };
        let mut row = vec![NEG; m + 1];
        row[lo - 1] = if prev[lo - 1] > NEG / 2.0 { prev[lo - 1] } else { 0.0 };
        for j in lo..=hi {
            let v = if ka[i - 1] == kb[j - 1] {
                1.0
            } else {
                let q = ka[i - 1].len().max(kb[j - 1].len());
                if q != 0 { ca[i - 1].common(&cb[j - 1]) as f64 / q as f64 } else { 1.0 }
            };
            let mut best = if v >= 0.5 { prev[j - 1] + v } else { NEG };
            let mut how = 0; // the diagonal first: ties pair
            if prev[j] > best {
                best = prev[j];
                how = 1;
            }
            if row[j - 1] > best {
                best = row[j - 1];
                how = 2;
            }
            row[j] = best;
            bt[i][j] = how;
        }
        prev = row;
    }
    let (mut i, mut j, mut out) = (n, m, vec![]);
    while i > 0 && j > 0 {
        match bt[i][j] {
            0 => {
                out.push((i - 1, j - 1));
                i -= 1;
                j -= 1;
            }
            1 => i -= 1,
            _ => j -= 1,
        }
    }
    out.reverse();
    out
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Row {
    pub region: usize,
    pub orig_at: String,
    pub draft_at: String,
    pub orig: usize,
    pub draft: usize,
    pub missing: usize,
    pub extra: usize,
    pub ends: String,
    pub orig_only: String,
    pub draft_only: String,
    pub moved: usize,
    pub same_opcodes: bool,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Hunk {
    pub region: usize,
    pub orig_at: String,
    pub lines: Vec<String>,
    pub missing: usize,
    pub extra: usize,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Moved {
    pub draft_region: usize,
    pub draft_at: String,
    pub draft_n: usize,
    pub orig_regions: Vec<usize>,
    pub orig_at: String,
    pub orig_n: usize,
    pub common: f64,
    pub orig_span: [Option<i64>; 2],
    pub draft_span: [Option<i64>; 2],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_body: Option<bool>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Regions {
    pub rows: Vec<Row>,
    pub hunks: Vec<Hunk>,
    pub n: usize,
    pub same: i64,
    pub paired: usize,
    pub missing: usize,
    pub repaired: usize,
    pub within: Vec<usize>,
    pub extra: usize,
    pub sizes: [usize; 2],
    pub reg_of: Vec<usize>,
    pub breg: Vec<usize>,
    pub pairs: Vec<(usize, usize)>,
    pub unpaired: [usize; 2],
    pub swaps: Vec<(String, String, String, String)>,
    pub in_place: usize,
    pub in_place_of: usize,
    pub in_place_share: f64,
    pub moved: Vec<Moved>,
    pub cut: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cases: Option<Option<CaseOrder>>,
}

fn place(s: &Side, k: usize) -> String {
    match s.get(k).and_then(|x| x.va) {
        Some(v) => format!("0x{:x}", v),
        None => format!("#{}", k),
    }
}

pub fn regions(a: &Side, b: &Side, min_lines: usize, cut: Cut, every: i64) -> Regions {
    let (reg_of, rb) = (region_cuts(a, cut, every), region_cuts(b, cut, every));
    let nreg = reg_of.last().map_or(0, |x| x + 1);
    let nb_reg = rb.last().map_or(0, |x| x + 1);
    let mut ia = vec![vec![]; nreg];
    let mut ib = vec![vec![]; nb_reg];
    for (i, q) in reg_of.iter().enumerate() {
        ia[*q].push(i);
    }
    for (j, q) in rb.iter().enumerate() {
        ib[*q].push(j);
    }
    let ma: Vec<String> = a.iter().map(masked).collect();
    let mb: Vec<String> = b.iter().map(masked).collect();
    let keys = |v: &[Vec<usize>], m: &[String]| v.iter().map(|x| x.iter().map(|&i| m[i].clone()).collect::<Vec<_>>()).collect::<Vec<_>>();
    let rp = pair_regions(&keys(&ia, &ma), &keys(&ib, &mb));
    let b2a: HashMap<usize, usize> = rp.iter().map(|p| (p.1, p.0)).collect();
    let blocks = |xa: &[usize], xb: &[usize]| -> Vec<(usize, usize)> {
        let x: Vec<&String> = xa.iter().map(|&i| &ma[i]).collect();
        let y: Vec<&String> = xb.iter().map(|&j| &mb[j]).collect();
        matched(&x, &y).into_iter().map(|(p, q)| (xa[p], xb[q])).collect()
    };
    let mut pairs: Vec<(usize, usize)> = rp.iter().flat_map(|&(qa, qb)| blocks(&ia[qa], &ib[qb])).collect();
    // across the regions' borders: what stayed unpaired on both sides between two consecutive pairs is aligned once more
    pairs.sort();
    let mut repaired = 0;
    let mono = pairs.windows(2).all(|w| w[1].1 > w[0].1);
    if mono && !pairs.is_empty() {
        let ps: HashSet<(i64, i64)> = pairs.iter().map(|p| (p.0 as i64, p.1 as i64)).collect();
        let solid: Vec<(usize, usize)> = pairs.iter().copied().filter(|p| {
            let at = |t: i64| ps.contains(&(p.0 as i64 + t, p.1 as i64 + t));
            [-2, -1, 1, 2].iter().filter(|&&t| at(t)).count() >= 2 && (at(-1) || at(1))
        }).collect();
        let (mut out, mut pi, mut pj, mut k): (Vec<(usize, usize)>, i64, i64, usize) = (vec![], -1, -1, 0);
        for (i, j) in solid.into_iter().chain([(a.len(), b.len())]) {
            let ga: Vec<usize> = ((pi + 1) as usize..i).collect();
            let gb: Vec<usize> = ((pj + 1) as usize..j).collect();
            let mut old = vec![];
            while k < pairs.len() && pairs[k] < (i, j) {
                if pairs[k].0 as i64 > pi {
                    old.push(pairs[k]);
                }
                k += 1;
            }
            old.retain(|p| pi < p.0 as i64 && p.0 < i);
            let mut got = old.clone();
            if !ga.is_empty() && !gb.is_empty() && old.len() < ga.len().min(gb.len()) {
                let new = blocks(&ga, &gb);
                if new.len() >= old.len() + 4 {
                    repaired += new.len() - old.len();
                    got = new;
                }
            }
            out.extend(got);
            if i < a.len() {
                out.push((i, j));
            }
            (pi, pj) = (i as i64, j as i64);
        }
        out.sort();
        pairs = out;
    }
    let pa: HashSet<usize> = pairs.iter().map(|p| p.0).collect();
    let pb: HashSet<usize> = pairs.iter().map(|p| p.1).collect();
    let miss: Vec<usize> = (0..a.len()).filter(|i| !pa.contains(i)).collect();
    let extra: Vec<usize> = (0..b.len()).filter(|j| !pb.contains(j)).collect();
    let (mut breg, mut cur) = (vec![], 0);
    for j in 0..b.len() {
        cur = b2a.get(&rb[j]).copied().unwrap_or(cur);
        breg.push(cur);
    }
    let unpaired = [nreg - rp.len(), nb_reg - rp.len()];
    // [a+b] against [b+a] (no scale): count the pairs whose two address registers correspond crosswise
    let mut m: HashMap<&str, &str> = HashMap::new();
    let mut swaps = vec![];
    let mut sorted = pairs.clone();
    sorted.sort();
    for (i, j) in sorted {
        let (x, y) = (&a[i], &b[j]);
        for (ox, oy) in x.ops.iter().zip(&y.ops) {
            if ox.kind == Kind::Mem && oy.kind == Kind::Mem && ox.regs.len() == 2 && oy.regs.len() == 2
                && !ox.regs.iter().chain(&oy.regs).any(|r| r.contains('*'))
            {
                let (a1, a2, b1, b2) = (ox.regs[0].as_str(), ox.regs[1].as_str(), oy.regs[0].as_str(), oy.regs[1].as_str());
                if m.get(a1) == Some(&b2) && m.get(a2) == Some(&b1) && a1 != a2 && b1 != b2 {
                    swaps.push((place(a, i), place(b, j), ox.text.clone(), oy.text.clone()));
                }
            }
        }
        if x.ops.first().is_some_and(|o| o.kind == Kind::Reg) && y.ops.first().is_some_and(|o| o.kind == Kind::Reg)
            && !matches!(x.mn.as_str(), "cmp" | "test" | "push")
        {
            m.insert(&x.ops[0].reg, &y.ops[0].reg);
        }
    }
    // moved blocks: a run of draft-only instructions that is the code of original-only runs elsewhere
    let runs_of = |idx: &[usize]| -> Vec<Vec<usize>> {
        let mut out: Vec<Vec<usize>> = vec![];
        for &k in idx {
            match out.last_mut() {
                Some(r) if k - r[r.len() - 1] <= 2 => r.push(k),
                _ => out.push(vec![k]),
            }
        }
        out.retain(|r| r.len() >= 8);
        out
    };
    let (ra, rb_) = (runs_of(&miss), runs_of(&extra));
    let (mut moved, mut used, mut within) = (vec![], HashSet::new(), vec![]);
    let (mut mv_a, mut mv_b): (HashSet<usize>, HashSet<usize>) = Default::default();
    for rd in &rb_ {
        let cd = Counter::of(rd.iter().map(|&j| &mb[j]));
        let mut best: Option<(f64, Vec<usize>)> = None;
        for s0 in 0..ra.len() {
            if used.contains(&s0) {
                continue;
            }
            let mut acc: Counter<&String> = Counter::default();
            let mut got = vec![];
            for s1 in s0..(s0 + 8).min(ra.len()) {
                if used.contains(&s1) {
                    break;
                }
                for &i in &ra[s1] {
                    acc.add(&ma[i], 1);
                }
                got.push(s1);
                let n = (acc.total() as usize).max(rd.len());
                let v = acc.common(&cd) as f64 / n as f64;
                if v >= 0.7 && best.as_ref().is_none_or(|b| v > b.0) {
                    best = Some((v, got.clone()));
                }
            }
        }
        let Some((v, got)) = best else { continue };
        used.extend(got.iter().copied());
        let oi: Vec<usize> = got.iter().flat_map(|&q| ra[q].iter().copied()).collect();
        let regs: BTreeSet<usize> = oi.iter().map(|&i| reg_of[i]).collect();
        if regs.len() == 1 && regs.contains(&breg[rd[0]]) {
            within.push(breg[rd[0]]); // the same code in another order inside one region: not a move
            continue;
        }
        mv_a.extend(oi.iter().copied());
        mv_b.extend(rd.iter().copied());
        moved.push(Moved {
            draft_region: breg[rd[0]],
            draft_at: place(b, rd[0]),
            draft_n: rd.len(),
            orig_regions: regs.into_iter().collect(),
            orig_at: place(a, oi[0]),
            orig_n: oi.len(),
            common: (v * 100.0).round_ties_even() / 100.0,
            orig_span: [a[oi[0]].va, a[oi[oi.len() - 1]].va],
            draft_span: [b[rd[0]].va, b[rd[rd.len() - 1]].va],
            case_body: None,
        });
    }
    let mut ms: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut es: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &i in &miss {
        ms.entry(reg_of[i]).or_default().push(i);
    }
    for &j in &extra {
        es.entry(breg[j]).or_default().push(j);
    }
    let nb = Counter::of(breg.iter().copied());
    let mut bfirst: HashMap<usize, usize> = HashMap::new();
    for (j, q) in breg.iter().enumerate() {
        bfirst.entry(*q).or_insert(j);
    }
    let mut rows = vec![];
    let touched: BTreeSet<usize> = ms.keys().chain(es.keys()).copied().collect();
    let none = vec![];
    for q in touched {
        let (m_, e_) = (ms.get(&q).unwrap_or(&none), es.get(&q).unwrap_or(&none));
        let (first, last) = ia.get(q).map_or((0, 0), |v| (v.first().copied().unwrap_or(0), v.last().copied().unwrap_or(0)));
        let ca = Counter::of(m_.iter().map(|&i| a[i].mn.clone()));
        let cb = Counter::of(e_.iter().map(|&j| b[j].mn.clone()));
        let (oa, ob) = (ca.minus(&cb), cb.minus(&ca));
        let fmt = |c: &Counter<String>| {
            let mut v: Vec<(&String, &i64)> = c.0.iter().collect();
            v.sort();
            let t = v.iter().map(|(m, n)| if **n > 1 { format!("{}x{}", m, n) } else { m.to_string() }).collect::<Vec<_>>().join(" ");
            if t.is_empty() { "-".to_string() } else { t }
        };
        let end = a.get(last);
        let ends = end.filter(|e| e.mn == "call" || is_jump(&e.mn) || is_ret(&e.mn) || is_cmp(&e.mn))
            .map_or("(end)".to_string(), |e| format!("{} {}", e.mn, e.op_texts()));
        let (same_opcodes, orig_only, draft_only) = (oa.0.is_empty() && ob.0.is_empty(), fmt(&oa), fmt(&ob));
        rows.push(Row {
            region: q,
            orig_at: place(a, first),
            draft_at: bfirst.get(&q).map_or("-".to_string(), |&j| place(b, j)),
            orig: if ia.get(q).is_some() { last - first + 1 } else { 0 },
            draft: nb.get(&q) as usize,
            missing: m_.len(),
            extra: e_.len(),
            ends,
            orig_only,
            draft_only,
            moved: m_.iter().filter(|i| mv_a.contains(i)).count() + e_.iter().filter(|j| mv_b.contains(j)).count(),
            same_opcodes,
        });
    }
    // hunks: maximal runs of lines on one side only, joined across one paired instruction
    let mut pj: Vec<(usize, usize)> = pairs.iter().map(|p| (p.1, p.0)).collect();
    pj.sort();
    // the original instruction paired with the next paired draft instruction
    let after = |j: usize| pj.get(pj.partition_point(|p| p.0 <= j)).map_or(a.len(), |p| p.1);
    let mut marks: Vec<(usize, u8, usize)> = miss.iter().map(|&i| (i, 0, 0)).chain(extra.iter().map(|&j| (after(j), 1, j))).collect();
    marks.sort();
    let mut hunks: Vec<Vec<(usize, u8, usize)>> = vec![];
    for m in marks {
        match hunks.last_mut() {
            Some(h) if m.0 - h[h.len() - 1].0 <= 2 => h.push(m),
            _ => hunks.push(vec![m]),
        }
    }
    let out = hunks.into_iter().filter(|h| h.len() >= min_lines && !h.is_empty()).map(|h| {
        let lines = h.iter().map(|m| {
            if m.1 == 0 {
                format!("- {:<10} {}", place(a, m.0), ma[m.0])
            } else {
                format!("+ {:<10} {}", place(b, m.2), mb[m.2])
            }
        }).collect();
        let i0 = h[0].0.min(a.len().saturating_sub(1));
        Hunk {
            region: reg_of.get(i0).copied().unwrap_or(0),
            orig_at: place(a, i0),
            lines,
            missing: h.iter().filter(|m| m.1 == 0).count(),
            extra: h.iter().filter(|m| m.1 == 1).count(),
        }
    }).collect();
    let share = if a.is_empty() { 1.0 } else { ((pairs.len() as f64 / a.len() as f64) * 10000.0).round_ties_even() / 10000.0 };
    Regions {
        same: nreg as i64 - rows.len() as i64,
        rows,
        hunks: out,
        n: nreg,
        paired: pairs.len(),
        missing: miss.len(),
        repaired,
        within,
        extra: extra.len(),
        sizes: [a.len(), b.len()],
        reg_of,
        breg,
        in_place: pairs.len(),
        in_place_of: a.len(),
        in_place_share: share,
        pairs,
        unpaired,
        swaps,
        moved,
        cut: if every <= 1 { cut.name().to_string() } else { format!("{}, every {}", cut.name(), every) },
        cases: None,
    }
}

// ---- the original's float constants ----

fn float_mn(mn: &str) -> bool {
    rx!(r"\A(?:f[a-z]+|[a-z]+s[sd]|[a-z]+p[sd]|cvt[a-z0-9]+|u?comis[sd])\z").is_match(mn)
}

/// (instruction address, value, size) behind the original's float instructions that read an absolute address.
pub fn const_values(orig: &Listing, read: &dyn Fn(i64, usize) -> Vec<u8>) -> Vec<(i64, String, f64, usize)> {
    let mut out = vec![];
    let (Some(addrs), Some(dec)) = (&orig.addrs, &orig.decoded) else { return out };
    for (va, d) in addrs.iter().zip(dec) {
        if !float_mn(&d.0) {
            continue;
        }
        let Some(m) = rx!(r"\b(dword|qword) ptr \[(0x[0-9a-f]+)\]").captures(&d.1) else { continue };
        let n = if &m[1] == "dword" { 4 } else { 8 };
        let Some(at) = crate::util::pyint(&m[2]) else { continue };
        let raw = read(at, n);
        if let Some(v) = float_of(&raw, n, false) {
            out.push((*va, m[2].to_string(), v, n));
        }
    }
    out
}

fn float_of(raw: &[u8], n: usize, big: bool) -> Option<f64> {
    if raw.len() != n {
        return None;
    }
    Some(match n {
        4 => {
            let b = [raw[0], raw[1], raw[2], raw[3]];
            (if big { f32::from_be_bytes(b) } else { f32::from_le_bytes(b) }) as f64
        }
        _ => {
            let b: [u8; 8] = raw.try_into().ok()?;
            if big { f64::from_be_bytes(b) } else { f64::from_le_bytes(b) }
        }
    })
}

/// The same behind the draft's float instructions that read a `__real@XXXXXXXX` constant.
pub fn draft_const_values(lst: &Listing) -> HashMap<i64, (f64, usize)> {
    let mut out = HashMap::new();
    let sym: HashMap<i64, (&Option<String>, &Option<String>)> =
        lst.symat.iter().flatten().map(|r| (r.0, (&r.1, &r.2))).collect();
    let dec = lst.dec();
    for (k, va) in lst.addrs.iter().flatten().enumerate() {
        let Some(d) = dec.get(k) else { break };
        if !float_mn(&d.0) {
            continue;
        }
        let mut names: Vec<String> = sym.get(va).into_iter().flat_map(|s| [s.0.clone(), s.1.clone()]).flatten().collect();
        let real = rx!(r"__real@[0-9a-f]+");
        names.extend(real.find_iter(&d.1).map(|m| m.as_str().to_string()));
        if let Some(r) = lst.rows.get(k) {
            names.extend(real.find_iter(&r.1).map(|m| m.as_str().to_string()));
        }
        let Some(h) = names.iter().find_map(|n| rx!(r"\A__real@([0-9a-f]{8}|[0-9a-f]{16})\z").captures(n).map(|c| c[1].to_string())) else {
            continue;
        };
        let raw: Vec<u8> = (0..h.len() / 2).filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect();
        if let Some(v) = float_of(&raw, h.len() / 2, true) {
            out.insert(*va, (v, h.len() / 2));
        }
    }
    out
}

/// The paired instructions whose float constants are known on both sides and are not the same number.
pub fn const_diffs(a: &Side, b: &Side, pairs: &[(usize, usize)], co: &[(i64, String, f64, usize)], cd: &HashMap<i64, (f64, usize)>) -> Vec<ConstDiff> {
    let co: HashMap<i64, (f64, usize)> = co.iter().map(|x| (x.0, (x.2, x.3))).collect();
    pairs.iter().filter_map(|&(i, j)| {
        let x = a[i].va.and_then(|v| co.get(&v))?;
        let y = b[j].va.and_then(|v| cd.get(&v))?;
        (x.1 == y.1 && x.0 != y.0 && !(x.0.is_nan() && y.0.is_nan())).then_some((a[i].va, b[j].va, x.0, y.0))
    }).collect()
}

/// The text appended to a line for one constant.
pub fn const_note(c: &(i64, String, f64, usize)) -> String {
    let v = if c.3 == 4 { format!("{}f", fmt_g(c.2, 9)) } else { fmt_g(c.2, 17) };
    format!("   ; [{}] = {}", c.1, v)
}

/// region_full's lines with the original's float constants' values appended.
pub fn annotate_consts(lines: Vec<String>, consts: &[(i64, String, f64, usize)], diffs: &[ConstDiff]) -> Vec<String> {
    annotate(lines, &consts.iter().map(|c| (c.0, const_note(c))).collect(), diffs)
}

pub fn annotate(lines: Vec<String>, text: &HashMap<i64, String>, diffs: &[ConstDiff]) -> Vec<String> {
    let bad: HashMap<i64, &ConstDiff> = diffs.iter().filter_map(|d| d.0.map(|v| (v, d))).collect();
    let mut out: Vec<String> = lines.into_iter().map(|mut ln| {
        let va = rx!(r"\A[=~-] (0x[0-9a-f]+)\b").captures(&ln).and_then(|c| crate::util::pyint(&c[1]));
        let Some(va) = va else { return ln };
        let mut c = text.get(&va).cloned().unwrap_or_default();
        if let Some(d) = bad.get(&va).filter(|_| ln.starts_with('=') || ln.starts_with('~')) {
            ln.replace_range(..1, "!");
            c += &format!("   <- ANOTHER CONSTANT in the draft: {} (original {})", fmt_g(d.3, 9), fmt_g(d.2, 9));
        }
        ln + &c
    }).collect();
    if !diffs.is_empty() && out.len() > 1 {
        let n = out.iter().filter(|x| x.starts_with('!')).count();
        if n > 0 {
            out[0] += &format!("; {} paired line(s) read another float constant (!): a `values` difference", n);
        }
    }
    out
}

/// Region k side by side, every line.
pub fn region_full(a: &Side, b: &Side, r: &Regions, k: i64) -> Vec<String> {
    let ia: Vec<usize> = r.reg_of.iter().enumerate().filter(|x| *x.1 as i64 == k).map(|x| x.0).collect();
    let jb: Vec<usize> = r.breg.iter().enumerate().filter(|x| *x.1 as i64 == k).map(|x| x.0).collect();
    if ia.is_empty() && jb.is_empty() {
        return vec![format!("no region {}: the original has regions 0 .. {}", k, r.n as i64 - 1)];
    }
    let text = |x: &Ins| format!("{} {}", x.mn, x.op_texts()).trim().to_string();
    let at = |x: &Ins| x.va.map_or(String::new(), |v| format!("0x{:x}", v));
    let pj: HashMap<usize, usize> = r.pairs.iter().copied().collect();
    let paired: HashSet<usize> = pj.values().copied().collect();
    let mut out: Vec<String> = vec![];
    let mut done: HashSet<usize> = HashSet::new();
    let only = |q: usize| format!("+ {:<10} {:<10} {}", "", at(&b[q]), text(&b[q]));
    for &i in &ia {
        let Some(&j) = pj.get(&i) else {
            out.push(format!("- {:<10} {:<10} {}", at(&a[i]), "", text(&a[i])));
            continue;
        };
        for &q in &jb {
            if q < j && !done.contains(&q) && !paired.contains(&q) {
                out.push(only(q));
                done.insert(q);
            }
        }
        let (ta, tb) = (text(&a[i]), text(&b[j]));
        let (mark, t) = if ta == tb { ("=", ta) } else { ("~", format!("{:<44} | {}", ta, tb)) };
        out.push(format!("{} {:<10} {:<10} {}", mark, at(&a[i]), at(&b[j]), t));
        done.insert(j);
    }
    for &q in &jb {
        if !done.contains(&q) && !paired.contains(&q) {
            out.push(only(q));
        }
    }
    let n = |c: char| out.iter().filter(|x| x.starts_with(c)).count();
    let mut head = vec![
        format!("region {}: original {} instruction(s), draft {}; {} equal, {} equal up to registers / slots / targets (~), {} only in \
            the original (-), {} only in the draft (+)", k, ia.len(), jb.len(), n('='), n('~'), n('-'), n('+')),
        format!("  {:<10} {:<10}", "original", "draft"),
    ];
    head.extend(out);
    head
}

pub fn show_regions(r: &Regions, top: i64, min_lines: usize) {
    println!("regions: the original cut at its calls, compares and branches into {}; {} with nothing on one side only (registers, \
        frame slots and jump targets masked). {} instruction(s) paired, {} only in the original, {} only in the draft (original {}, \
        draft {})", r.n, r.same, r.paired, r.missing, r.extra, r.sizes[0], r.sizes[1]);
    println!("  in place: {} of {} original instructions paired in place after masking ({:.1}%; registers, frame displacements and \
        jump / call targets masked; a moved block's instructions are not in place). The figure to rank two drafts by: higher is \
        nearer", r.in_place, r.in_place_of, 100.0 * r.in_place_share);
    println!("  cut: {} (--cut calls|branches|all, --every K for fewer regions); the two sides' regions are paired by content: {} of \
        the original's and {} of the draft's have no counterpart", r.cut, r.unpaired[0], r.unpaired[1]);
    if let Some(s) = r.swaps.first() {
        println!("  {} paired address(es) have base and index exchanged (`{}` against `{}` at {} / {}{}): counted as equal here. They \
            are the operand-order class, not structure: `addrwhy.py SRC --func F --asm-vs ORIG.s`, c2force `swap`",
            r.swaps.len(), s.2, s.3, s.0, s.1, if r.swaps.len() > 1 { ", .." } else { "" });
    }
    let span = |v: &[usize]| if v.len() == 1 { v[0].to_string() } else { format!("{}-{}", v[0], v[v.len() - 1]) };
    if r.repaired > 0 {
        println!("  {} of the paired instructions were paired across a region border (the same code in region K of one side and K-1 \
            or K+1 of the other, or in two regions the pairing left without a partner)", r.repaired);
    }
    if !r.within.is_empty() {
        let w: BTreeSet<usize> = r.within.iter().copied().collect();
        println!("  region(s) {}: a block of the region stands at another place inside the same region (its lines are listed with \
            the region, not as `moved:`)", w.iter().map(usize::to_string).collect::<Vec<_>>().join(", "));
    }
    for m in &r.moved {
        let lever = if m.case_body == Some(true) {
            "A case body in another position: the order of the `case` labels in the source (`--by-case` gives the original's order), \
             not a branch's sense"
        } else {
            "The lever is the block's placement: which arm of the branch is the fall-through (the condition's sense, `if (!c) \
             continue;` against `if (c) { .. }`), where the body is written (a body the original places at the loop's bottom); \
             docs/c2/layout.md"
        };
        println!("  moved: draft region {} ({} instructions only in the draft, at {}) = original region{} {} ({} only in the original, \
            from {}; {}% of the masked instructions in common). The same code at another place: not missing or extra. {}",
            m.draft_region, m.draft_n, m.draft_at, if m.orig_regions.len() > 1 { "s" } else { "" }, span(&m.orig_regions), m.orig_n,
            m.orig_at, (100.0 * m.common).round_ties_even(), lever);
    }
    let mut rows: Vec<&Row> = r.rows.iter().collect();
    rows.sort_by_key(|x| -((x.missing + x.extra) as i64 - x.moved as i64));
    if !rows.is_empty() {
        println!("\n  {:>6} {:<10} {:<10} {:>5} {:>5} {:>5} {:>5}  opcodes only in the original / only in the draft; ends with",
            "region", "original", "draft", "orig", "draft", "-", "+");
    }
    let shown = if top < 0 { (rows.len() as i64 + top).max(0) as usize } else { (top as usize).min(rows.len()) };
    for x in rows.iter().take(shown) {
        println!("  {:>6} {:<10} {:<10} {:>5} {:>5} {:>5} {:>5}  {} / {}; {}{}", x.region, x.orig_at, x.draft_at, x.orig, x.draft,
            x.missing, x.extra, if x.same_opcodes { "(same opcodes, other operands)" } else { &x.orig_only },
            if x.same_opcodes { "" } else { &x.draft_only }, x.ends,
            if x.moved > 0 { format!("  [{} of these moved: see `moved:`]", x.moved) } else { String::new() });
    }
    if rows.len() as i64 > top {
        println!("  ... {} more region(s) with smaller differences (--top N)", rows.len() as i64 - top);
    }
    println!("\n{} block(s) of {} or more differing lines (- original, + draft){}", r.hunks.len(), min_lines,
        if r.hunks.is_empty() { "" } else { ":" });
    for h in &r.hunks {
        println!("\n  region {}, near {}: {} line(s) only in the original, {} only in the draft", h.region, h.orig_at, h.missing, h.extra);
        for ln in &h.lines {
            println!("    {}", ln);
        }
    }
}
