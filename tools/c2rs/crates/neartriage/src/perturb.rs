//! Synthetic near misses of a known class, made from an original's rows (`neartriage.py perturb`).
use crate::ins::{cc_inv, cc_mirror, fam, rx, width, x87_rev};
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub const KINDS: [&str; 23] = ["saved", "scratch", "x87", "commute", "cmp", "sib", "fsub", "fxch", "order", "motion", "slot", "frame",
    "invert", "delete", "call", "value", "tail", "pushpop", "pad", "headorder", "sink", "bias", "layout"];

/// A seeded generator (splitmix64).
pub struct Rng(pub u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn choice<T: Clone>(&mut self, v: &[T]) -> Option<T> {
        (!v.is_empty()).then(|| v[self.below(v.len())].clone())
    }
    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i + 1);
            v.swap(i, j);
        }
    }
    fn order(&mut self, n: usize) -> Vec<usize> {
        let mut v: Vec<usize> = (0..n).collect();
        self.shuffle(&mut v);
        v
    }
    fn chance(&mut self, p: f64) -> bool {
        (self.next() as f64 / u64::MAX as f64) < p
    }
}

#[derive(Clone, PartialEq)]
pub struct Row {
    pub va: i64,
    pub mn: String,
    pub ops: String,
}

fn row(mn: &str, ops: &str) -> Row {
    Row { va: 0, mn: mn.into(), ops: ops.into() }
}

/// The `VA mnemonic operands` rows of a listing.
pub fn parse_s(text: &str) -> Vec<Row> {
    text.lines().filter_map(|ln| {
        let mut it = ln.trim_start().splitn(2, char::is_whitespace);
        let (a, rest) = (it.next()?, it.next()?.trim_start());
        let (mn, ops) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        if mn.is_empty() || !rx!(r"\A(?:0x)?[0-9a-fA-F]+:?\z").is_match(a) {
            return None;
        }
        let a = a.trim_end_matches(':');
        let va = u64::from_str_radix(a.strip_prefix("0x").unwrap_or(a), 16).ok()? as i64;
        Some(Row { va, mn: mn.into(), ops: ops.trim().into() })
    }).collect()
}

/// Jump targets by row index -> target row index.
type Targets = BTreeMap<usize, Option<usize>>;

fn emit_s(rows: &[Row], tg: &Targets) -> String {
    let mut out = String::new();
    for (k, r) in rows.iter().enumerate() {
        let mut ops = r.ops.clone();
        if let Some(Some(t)) = tg.get(&k) {
            if let Some(x) = rows.get(*t) {
                ops = format!("0x{:x}", x.va);
            }
        }
        out += &format!("{:08x}  {}  {}\n", r.va, r.mn, ops);
    }
    out
}

fn cs_num(v: i64) -> String {
    if v < 10 { v.to_string() } else { format!("{:#x}", v) }
}

fn family_names(f: &str) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = match f {
        "a" => vec!["eax", "ax", "al", "ah"], "c" => vec!["ecx", "cx", "cl", "ch"], "d" => vec!["edx", "dx", "dl", "dh"],
        "b" => vec!["ebx", "bx", "bl", "bh"], "si" => vec!["esi", "si", "sil"], "di" => vec!["edi", "di", "dil"],
        "bp" => vec!["ebp", "bp", "bpl"], _ => vec!["esp", "sp", "spl"],
    };
    v.sort_by(|a, b| (width(a), *a).cmp(&(width(b), *b)));
    v
}

fn is_pad(mn: &str, ops: &str) -> bool {
    mn == "nop" || (mn, ops) == ("mov", "edi, edi")
        || mn == "lea" && rx!(r"\A(\w+), (?:dword ptr )?\[(\w+)(?: \+ 0)?\]\z").captures(ops).is_some_and(|c| c[1] == c[2])
}

fn word_in(text: &str, w: &str) -> bool {
    let is = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(w).any(|(i, _)| !text[..i].ends_with(is) && !text[i + w.len()..].starts_with(is))
}

/// The registers of families r1 and r2 exchanged in the rows lo..hi.
fn swap_regs(rows: &mut [Row], r1: &str, r2: &str, lo: usize, hi: usize, keep_pushpop: bool) -> usize {
    let (a, b) = (family_names(fam(r1)), family_names(fam(r2)));
    let mut m: BTreeMap<&str, &str> = a.iter().copied().zip(b.iter().copied()).collect();
    let back: Vec<(&str, &str)> = m.iter().map(|(k, v)| (*v, *k)).collect();
    m.extend(back);
    let mut n = 0;
    for r in rows.iter_mut().take(hi).skip(lo) {
        if keep_pushpop && matches!(r.mn.as_str(), "push" | "pop") || is_pad(&r.mn, &r.ops) {
            continue;
        }
        let new = rx!(r"\b(?:r(?:[89]|1[0-5])[dwb]?|[re]?[abcd]x|[abcd][lh]|[re]?[sd]il?|[re]?[sb]pl?|st\(\d\)|[xy]mm\d+)\b")
            .replace_all(&r.ops, |c: &regex::Captures| {
                let t = &c[0];
                m.get(t).map_or_else(|| t.to_string(), |x| x.to_string())
            }).into_owned();
        n += (new != r.ops) as usize;
        r.ops = new;
    }
    n
}

fn espd(t: &str) -> Option<i64> {
    rx!(r"\[esp \+ (0x[0-9a-f]+|\d+)\]").captures(t).and_then(|c| crate::util::pyint(&c[1]))
}

fn map_espd(t: &str, f: impl Fn(i64) -> i64) -> String {
    rx!(r"\[esp \+ (0x[0-9a-f]+|\d+)\]")
        .replace_all(t, |c: &regex::Captures| format!("[esp + {}]", cs_num(f(crate::util::pyint(&c[1]).unwrap_or(0))))).into_owned()
}

fn split2(t: &str) -> Option<(String, String)> {
    t.split_once(',').map(|(a, b)| (a.trim().to_string(), b.trim().to_string()))
}

/// A near miss of a known class made from an original's rows; None when the function has no site for this kind, Err for
/// an unknown kind.
pub fn perturb(input: &[Row], kind: &str, rng: &mut Rng) -> Result<Option<String>, String> {
    if !KINDS.contains(&kind) {
        return Err(format!("perturb: unknown kind {} ({})", kind, KINDS.join(", ")));
    }
    Ok(make(input, kind, rng))
}

fn make(input: &[Row], kind: &str, rng: &mut Rng) -> Option<String> {
    let mut rows = input.to_vec();
    let n = rows.len();
    let vas: BTreeMap<i64, usize> = rows.iter().enumerate().map(|(k, r)| (r.va, k)).collect();
    let mut tg: Targets = BTreeMap::new();
    for (k, r) in rows.iter().enumerate() {
        if r.mn.starts_with('j') || r.mn.starts_with("loop") {
            let t = rx!(r"\A0x[0-9a-f]+\z").is_match(&r.ops).then(|| u64::from_str_radix(&r.ops[2..], 16).ok()).flatten();
            tg.insert(k, t.and_then(|t| vas.get(&(t as i64)).copied()));
        }
    }
    let targets_in: BTreeSet<usize> = tg.values().flatten().copied().collect();
    // an instruction inside a block: not a jump target, not a jump, call or ret
    let block_ok = |rows: &[Row], k: usize| {
        !targets_in.contains(&k) && !["j", "ret", "call", "loop", "push", "pop"].iter().any(|p| rows[k].mn.starts_with(p))
    };
    let old_vas: Vec<i64> = rows.iter().map(|r| r.va).collect();
    let finish = |mut rows: Vec<Row>, tg: &Targets| -> Option<String> {
        // the original's addresses by position
        for (k, r) in rows.iter_mut().enumerate() {
            let m = old_vas.len();
            r.va = if k < m { old_vas[k] } else { old_vas[m - 1] + 4 * (k - m + 1) as i64 };
        }
        Some(emit_s(&rows, tg))
    };
    let used = |rows: &[Row], r: &str| rows.iter().any(|x| word_in(&x.ops, r));
    let has = |rows: &[Row], mn: &str, ops: &str| rows.iter().any(|x| x.mn == mn && x.ops == ops);
    let shift = |tg: &Targets, at: usize| -> Targets {
        tg.iter().map(|(&q, &t)| (if q >= at { q + 1 } else { q }, t.map(|t| if t >= at { t + 1 } else { t }))).collect()
    };
    let removed = |tg: &Targets, k: usize| -> Targets {
        tg.iter().map(|(&s, &t)| (if s > k { s - 1 } else { s }, t.map(|t| if t > k { t - 1 } else { t }))).collect()
    };
    let head = |m: usize| n.min(m);
    match kind {
        "saved" => {
            let cand: Vec<(&str, &str)> = [("esi", "edi"), ("ebx", "esi"), ("ebx", "edi"), ("ebp", "esi")].into_iter()
                .filter(|(a, b)| used(&rows, a) && used(&rows, b)
                    && !rows.iter().any(|x| ["bl", "bh", "bx"].iter().any(|r| word_in(&x.ops, r))) && !has(&rows, "mov", "ebp, esp"))
                .collect();
            let (a, b) = rng.choice(&cand)?;
            if swap_regs(&mut rows, a, b, 0, n, true) == 0 {
                return None;
            }
            finish(rows, &tg)
        }
        "scratch" => {
            // a window between two calls where both registers are written
            let calls: Vec<i64> = (0..n).filter(|&k| matches!(rows[k].mn.as_str(), "call" | "ret")).map(|k| k as i64).collect();
            let mut wins: Vec<(i64, i64)> = std::iter::once(-1).chain(calls.iter().copied()).zip(calls.iter().copied()).collect();
            rng.shuffle(&mut wins);
            for (lo, hi) in wins {
                for (a, b) in [("ecx", "edx"), ("eax", "edx"), ("eax", "ecx")] {
                    let (s, e) = ((lo + 1) as usize, hi as usize);
                    let seg = rows[s..e].iter().map(|r| r.ops.as_str()).collect::<Vec<_>>().join(" ");
                    if word_in(&seg, a) && word_in(&seg, b)
                        && !rows[s..e].iter().any(|r| matches!(r.mn.as_str(), "rep" | "div" | "idiv" | "mul" | "cdq" | "movsd" | "stosd"))
                        && hi - lo > 3 && swap_regs(&mut rows, a, b, s, e, false) > 0
                    {
                        return finish(rows, &tg);
                    }
                }
            }
            None
        }
        "commute" => {
            let ptr = |k: usize| rows[k].ops.contains("ptr");
            let mut cand: Vec<usize> = (0..n.saturating_sub(1)).filter(|&k| {
                let next = rows[k + 1].mn.as_str();
                let ok = match rows[k].mn.as_str() {
                    "mov" => matches!(next, "add" | "imul" | "and" | "or" | "xor"),
                    "fld" => matches!(next, "fadd" | "fmul"),
                    _ => return false,
                };
                ok && block_ok(&rows, k + 1) && (rows[k].mn != "mov" || rows[k + 1].ops.contains(','))
            }).collect();
            // (the mov rows above are kept only with a `,` in the next row)
            cand.retain(|&k| rows[k].mn == "mov");
            cand.extend((0..n.saturating_sub(1)).filter(|&k| {
                rows[k].mn == "fld" && matches!(rows[k + 1].mn.as_str(), "fadd" | "fmul") && ptr(k) && ptr(k + 1)
            }));
            let mut cand2: Vec<(usize, Option<String>, String, String)> = vec![];
            for k in cand {
                if rows[k].mn == "mov" {
                    let (Some((d, s)), Some((p0, p1))) = (split2(&rows[k].ops), split2(&rows[k + 1].ops)) else { continue };
                    if p0 == d && p1 != s && crate::ins::is_reg(&d) && !s.contains(&d) && !p1.contains(&d) && !p0.contains("ptr")
                        && !rx!(r"\A-?(?:0x)?[0-9a-f]+\z").is_match(&p1)
                    {
                        cand2.push((k, Some(d), s, p1));
                    }
                } else {
                    cand2.push((k, None, rows[k].ops.clone(), rows[k + 1].ops.clone()));
                }
            }
            let tests: Vec<usize> = (0..n).filter(|&k| {
                rows[k].mn == "test" && rx!(r"\A(\w+), (\w+)\z").captures(&rows[k].ops).is_some_and(|c| c[1] != c[2])
            }).collect();
            if cand2.is_empty() && tests.is_empty() {
                return None;
            }
            if !cand2.is_empty() && (tests.is_empty() || rng.chance(0.7)) {
                let (k, d, s, y) = rng.choice(&cand2)?;
                match d {
                    None => (rows[k].ops, rows[k + 1].ops) = (y, s),
                    Some(d) => (rows[k].ops, rows[k + 1].ops) = (format!("{}, {}", d, y), format!("{}, {}", d, s)),
                }
            } else {
                let k = rng.choice(&tests)?;
                rows[k].ops = rows[k].ops.split(", ").collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(", ");
            }
            finish(rows, &tg)
        }
        "cmp" => {
            let cand: Vec<usize> = (0..n.saturating_sub(1)).filter(|&k| {
                let next = rows[k + 1].mn.as_str();
                rows[k].mn == "cmp" && next.strip_prefix('j').and_then(cc_mirror).is_some()
                    && rx!(r"\A\w+, (?:\w+|dword ptr \[[^\]]+\])\z").is_match(&rows[k].ops)
                    && crate::ins::is_reg(rows[k].ops.split(", ").next().unwrap_or("")) && !matches!(next, "je" | "jne")
            }).collect();
            let k = rng.choice(&cand)?;
            rows[k].ops = rows[k].ops.split(", ").collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(", ");
            let m = rows[k + 1].mn[1..].to_string();
            rows[k + 1].mn = format!("j{}", cc_mirror(&m)?);
            finish(rows, &tg)
        }
        "sib" => {
            let re = rx!(r"\[(e\w\w) \+ (e\w\w)( [+-]|\])");
            let cand: Vec<usize> = (0..n).filter(|&k| re.captures(&rows[k].ops).is_some_and(|c| c[1] != c[2])).collect();
            let k = rng.choice(&cand)?;
            rows[k].ops = re.replace(&rows[k].ops, "[$2 + $1$3").into_owned();
            finish(rows, &tg)
        }
        "fsub" => {
            let cand: Vec<usize> = (0..n).filter(|&k| x87_rev(&rows[k].mn).is_some()).collect();
            let k = rng.choice(&cand)?;
            rows[k].mn = x87_rev(&rows[k].mn)?.into();
            finish(rows, &tg)
        }
        "order" => {
            let cand: Vec<usize> = (0..n.saturating_sub(1))
                .filter(|&k| block_ok(&rows, k) && block_ok(&rows, k + 1) && (&rows[k].mn, &rows[k].ops) != (&rows[k + 1].mn, &rows[k + 1].ops))
                .collect();
            let k = rng.choice(&cand)?;
            rows.swap(k, k + 1);
            finish(rows, &tg)
        }
        "motion" => {
            // an instruction from the start of a fall-through block moved up before the compare of the branch above
            let jcc = |m: &str| m.strip_prefix('j').and_then(cc_inv).is_some();
            let cand: Vec<usize> = (2..n.saturating_sub(1)).filter(|&k| {
                jcc(&rows[k - 1].mn) && matches!(rows[k - 2].mn.as_str(), "cmp" | "test") && block_ok(&rows, k)
                    && matches!(rows[k].mn.as_str(), "mov" | "lea") && !targets_in.contains(&k)
            }).collect();
            let k = rng.choice(&cand)?;
            let x = rows.remove(k);
            rows.insert(k - 2, x);
            let tg2: Targets = tg.iter().map(|(&s, &t)| {
                let s2 = if k - 2 <= s && s < k { s + 1 } else { s };
                (s2, t.map(|t| if k - 2 <= t && t < k { t + 1 } else { t }))
            }).collect();
            finish(rows, &tg2)
        }
        "slot" => {
            if rows.iter().take(6).any(|r| r.mn == "mov" && r.ops == "ebp, esp") {
                return None;
            }
            let frame = rows[..head(4)].iter().find(|r| r.mn == "sub" && r.ops.starts_with("esp, 0x"))
                .and_then(|r| crate::util::pyint(r.ops.get(5..)?)).filter(|f| *f != 0)?;
            let disps: BTreeSet<i64> = rows.iter().filter_map(|r| espd(&r.ops)).collect();
            let mut pick: Vec<i64> = disps.into_iter().filter(|v| *v < frame && v % 4 == 0).collect();
            if pick.len() < 2 {
                return None;
            }
            rng.shuffle(&mut pick);
            let (a, b) = (pick[0], pick[1]);
            for r in &mut rows {
                r.ops = map_espd(&r.ops, |v| if v == a { b } else if v == b { a } else { v });
            }
            finish(rows, &tg)
        }
        "frame" => {
            let k = rows[..head(4)].iter().position(|r| r.mn == "sub" && rx!(r"\Aesp, 0x[0-9a-f]+\z").is_match(&r.ops))?;
            if rows.iter().take(6).any(|r| r.mn == "mov" && r.ops == "ebp, esp") {
                return None;
            }
            let v = crate::util::pyint(&rows[k].ops[5..])?;
            rows[k].ops = format!("esp, 0x{:x}", v + 8);
            for r in rows.iter_mut().skip(k + 1) {
                r.ops = map_espd(&r.ops, |d| if d >= v { d + 8 } else { d });
                if r.mn == "add" && r.ops == format!("esp, 0x{:x}", v) {
                    r.ops = format!("esp, 0x{:x}", v + 8);
                }
            }
            finish(rows, &tg)
        }
        "invert" => {
            // if / else: jcc T; A..; jmp J; T: B..; J:  ->  jncc A'; B..; jmp J; A': A..; J:
            for k in rng.order(n) {
                let Some(inv) = rows[k].mn.strip_prefix('j').and_then(cc_inv) else { continue };
                let Some(&Some(t)) = tg.get(&k) else { continue };
                if t <= k + 1 || rows[t - 1].mn != "jmp" {
                    continue;
                }
                let Some(&Some(j)) = tg.get(&(t - 1)) else { continue };
                if j <= t || (k + 1..j).any(|s| tg.get(&s).copied().flatten().is_some_and(|x| !(k < x && x <= j)))
                    || targets_in.iter().any(|&u| k < u && u < j && u != t && u != j && (0..=k).any(|s| tg.get(&s) == Some(&Some(u))))
                {
                    continue;
                }
                let a: Vec<usize> = (k + 1..t - 1).collect();
                let order: Vec<usize> = (0..=k).chain(t..j).chain([t - 1]).chain(a.iter().copied()).chain(j..n).collect();
                let pos: BTreeMap<usize, usize> = order.iter().enumerate().map(|(new, old)| (*old, new)).collect();
                let mut new: Vec<Row> = order.iter().map(|&o| rows[o].clone()).collect();
                new[pos[&k]].mn = format!("j{}", inv);
                let mut tg2: Targets = tg.iter().filter_map(|(s, x)| Some((*pos.get(s)?, x.and_then(|x| pos.get(&x).copied())))).collect();
                tg2.insert(pos[&k], Some(match a.first() {
                    Some(f) => pos[f],
                    None => *pos.get(&j)?,
                }));
                return finish(new, &tg2);
            }
            None
        }
        "delete" => {
            let cand: Vec<usize> = (0..n).filter(|&k| {
                block_ok(&rows, k) && matches!(rows[k].mn.as_str(), "mov" | "lea" | "add" | "and" | "or") && !is_pad(&rows[k].mn, &rows[k].ops)
                    && !matches!(rows[k].ops.as_str(), "ebp, esp" | "esp, ebp")
            }).collect();
            let k = rng.choice(&cand)?;
            rows.remove(k);
            finish(rows, &removed(&tg, k))
        }
        "call" => {
            let cand: Vec<usize> = (0..n).filter(|&k| rows[k].mn == "call" && !targets_in.contains(&k)).collect();
            let k = rng.choice(&cand)?;
            rows.remove(k);
            finish(rows, &removed(&tg, k))
        }
        "value" => {
            let re = rx!(r"\[(e(?:ax|bx|cx|dx|si|di)) \+ 0x([0-9a-f]+)\]");
            let cand: Vec<usize> = (0..n).filter(|&k| re.is_match(&rows[k].ops) && rows[k].mn != "lea" && !rows[k].mn.starts_with('j')).collect();
            let k = rng.choice(&cand)?;
            rows[k].ops = re.replace(&rows[k].ops, |m: &regex::Captures| {
                format!("[{} + 0x{:x}]", &m[1], i64::from_str_radix(&m[2], 16).unwrap_or(0) + 4)
            }).into_owned();
            finish(rows, &tg)
        }
        "tail" => {
            // a jmp to a short tail that ends in ret: the tail copied in place of the jmp
            for k in rng.order(n) {
                if rows[k].mn != "jmp" {
                    continue;
                }
                let Some(&Some(t)) = tg.get(&k) else { continue };
                let Some(e) = (t..(t + 6).min(n)).find(|&q| matches!(rows[q].mn.as_str(), "ret" | "jmp")) else { continue };
                if rows[e].mn != "ret" || e - t < 1 || (t..e).any(|q| tg.get(&q).copied().flatten().is_some()) {
                    continue;
                }
                let copy: Vec<Row> = rows[t..=e].to_vec();
                let d = copy.len() - 1;
                let new: Vec<Row> = rows[..k].iter().cloned().chain(copy).chain(rows[k + 1..].iter().cloned()).collect();
                let tg2: Targets = tg.iter().filter(|x| *x.0 != k)
                    .map(|(&s, &x)| (if s > k { s + d } else { s }, x.map(|x| if x > k { x + d } else { x }))).collect();
                return finish(new, &tg2);
            }
            None
        }
        "x87" => {
            let re = rx!(r"\bst\(([12])\)");
            let cand: Vec<usize> = (0..n).filter(|&k| re.is_match(&rows[k].ops) && rows[k].mn != "fxch").collect();
            let k = rng.choice(&cand)?;
            rows[k].ops = re.replace(&rows[k].ops, |m: &regex::Captures| format!("st({})", if &m[1] == "1" { 2 } else { 1 })).into_owned();
            finish(rows, &tg)
        }
        "fxch" => {
            let cand: Vec<usize> = (0..n)
                .filter(|&k| matches!(rows[k].mn.as_str(), "fmul" | "fadd" | "fmulp" | "faddp" | "fstp" | "fcomp") && block_ok(&rows, k))
                .collect();
            let k = rng.choice(&cand)?;
            rows.insert(k, row("fxch", "st(1)"));
            finish(rows, &shift(&tg, k))
        }
        "pushpop" => {
            let free: Vec<&str> = ["ebx", "esi", "edi", "ebp"].into_iter().filter(|r| !used(&rows, r)).collect();
            let rets: Vec<usize> = (0..n).filter(|&k| rows[k].mn == "ret").collect();
            if free.is_empty() || rets.len() != 1 || rows[0].mn != "push" && rows[0].mn != "sub" {
                return None;
            }
            let tg2 = shift(&tg, rets[0]);
            rows.insert(rets[0], row("pop", free[0]));
            rows.insert(0, row("push", free[0]));
            let tg3: Targets = tg2.iter().map(|(&q, &t)| (q + 1, t.map(|t| t + 1))).collect();
            finish(rows, &tg3)
        }
        "pad" => {
            let k = tg.iter().filter_map(|(&s, &t)| t.filter(|&t| t <= s && t > 0 && rows[t - 1].mn != "jmp")).min()?;
            rows.insert(k, row("lea", "ecx, [ecx]"));
            finish(rows, &shift(&tg, k))
        }
        "headorder" => {
            let cand: Vec<usize> = targets_in.iter().copied().filter(|&t| {
                t + 1 < n && !targets_in.contains(&(t + 1))
                    && ![t, t + 1].iter().any(|&q| {
                        ["j", "ret", "call", "loop", "push", "pop"].iter().any(|p| rows[q].mn.starts_with(p)) || is_pad(&rows[q].mn, &rows[q].ops)
                    })
                    && (&rows[t].mn, &rows[t].ops) != (&rows[t + 1].mn, &rows[t + 1].ops)
            }).collect();
            let k = rng.choice(&cand)?;
            rows.swap(k, k + 1);
            finish(rows, &tg)
        }
        "sink" => {
            let first = |t: &str| t.split(',').next().unwrap_or("").to_string();
            let cand: Vec<usize> = (1..n.saturating_sub(1)).filter(|&k| {
                if rows[k].mn.strip_prefix('j').and_then(cc_inv).is_none() {
                    return false;
                }
                let Some(&Some(t)) = tg.get(&k) else { return false };
                let p = &rows[k - 1];
                t != 0 && t > k + 1 && !matches!(rows[t - 1].mn.as_str(), "jmp" | "ret") && block_ok(&rows, k - 1)
                    && matches!(p.mn.as_str(), "mov" | "lea") && !is_pad(&p.mn, &p.ops)
                    && !(k + 1..=t).any(|q| q < n && ((&rows[q].mn, &rows[q].ops) == (&p.mn, &p.ops) || first(&rows[q].ops) == first(&p.ops)))
            }).collect();
            let k = rng.choice(&cand)?;
            let t = (*tg.get(&k)?)?;
            let x = rows.remove(k - 1);
            rows.insert(t - 1, x);
            let moved = |q: usize| if k <= q && q < t { q - 1 } else { q };
            let tg2: Targets = tg.iter().map(|(&q, &u)| (moved(q), u.map(|u| if u == t { t - 1 } else { moved(u) }))).collect();
            finish(rows, &tg2)
        }
        _ => {
            // bias: `lea r, [b + X]` starts 8 bytes further along and every displacement off r is 8 less; layout: the
            // displacements alone (two or more) 4 more, the pointer made as before
            let bias = kind == "bias";
            let part = |r: &str| match r {
                "eax" => "(?:e?ax|a[lh])".to_string(), "ebx" => "(?:e?bx|b[lh])".into(), "ecx" => "(?:e?cx|c[lh])".into(),
                "edx" => "(?:e?dx|d[lh])".into(), "esi" => "e?si".into(), "edi" => "e?di".into(), _ => r.to_string(),
            };
            let mut cand: Vec<(usize, String, Vec<(usize, i64)>)> = vec![];
            for (k, x) in rows.iter().enumerate() {
                let m = rx!(r"\A(e(?:ax|bx|cx|dx|si|di)), (?:\[(e\w\w) \+ (0x[0-9a-f]+|\d)\]|dword ptr \[.*\]|e\w\w)\z").captures(&x.ops);
                let Some(m) = m else { continue };
                if x.mn != if bias { "lea" } else { "mov" }
                    || bias && m.get(2).is_none_or(|g| matches!(g.as_str(), "esp" | "ebp") || g.as_str() == &m[1])
                {
                    continue;
                }
                let r = m[1].to_string();
                let use_re = regex::Regex::new(&format!(r"\[{}(?: ([+-]) (0x[0-9a-f]+|\d))?\]", r)).ok()?;
                let start_re = regex::Regex::new(&format!(r"\A{}\b", r)).ok()?;
                let word_re = regex::Regex::new(&format!(r"\b{}\b", part(&r))).ok()?;
                let mut us: Option<Vec<(usize, i64)>> = Some(vec![]);
                for q in k + 1..n {
                    let (mn, o) = (rows[q].mn.as_str(), rows[q].ops.as_str());
                    if is_pad(mn, o) {
                        continue;
                    }
                    if o.contains("es:[") && matches!(r.as_str(), "esi" | "edi") {
                        us = None; // a string instruction steps it
                        break;
                    }
                    if mn == "call" && matches!(r.as_str(), "eax" | "ecx" | "edx") {
                        break;
                    }
                    if start_re.is_match(o) && matches!(mn, "mov" | "lea" | "pop" | "movzx" | "movsx") && !o.contains(&format!("[{}", r)) {
                        break;
                    }
                    if let Some(u) = use_re.captures(o) {
                        let v = crate::util::pyint(u.get(2).map_or("0", |g| g.as_str())).unwrap_or(0);
                        let v = if u.get(1).is_some_and(|g| g.as_str() == "-") { -v } else { v };
                        if let Some(us) = us.as_mut() {
                            us.push((q, v));
                        }
                        if start_re.is_match(o) {
                            break;
                        }
                    } else if word_re.is_match(o) {
                        us = None; // its value goes elsewhere
                        break;
                    }
                }
                if let Some(us) = us.filter(|u| !u.is_empty()) {
                    if bias || us.iter().map(|x| x.1).collect::<HashSet<_>>().len() > 1 {
                        cand.push((k, r, us));
                    }
                }
            }
            let (k, r, us) = rng.choice(&cand)?;
            let d: i64 = if bias { -8 } else { 4 };
            if bias {
                rows[k].ops = rx!(r"(0x[0-9a-f]+|\d)\]$")
                    .replace(&rows[k].ops, |m: &regex::Captures| format!("{}]", cs_num(crate::util::pyint(&m[1]).unwrap_or(0) + 8)))
                    .into_owned();
            }
            let use_re = regex::Regex::new(&format!(r"\[{}(?: [+-] (?:0x[0-9a-f]+|\d))?\]", r)).ok()?;
            for (q, v) in us {
                let v = v + d;
                let t = if v != 0 { format!(" {} {}", if v < 0 { "-" } else { "+" }, cs_num(v.abs())) } else { String::new() };
                rows[q].ops = use_re.replace(&rows[q].ops, regex::NoExpand(&format!("[{}{}]", r, t))).into_owned();
            }
            finish(rows, &tg)
        }
    }
}
