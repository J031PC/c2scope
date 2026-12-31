//! tools/c2slots.py orig_slots, x86: the frame slots each instruction of a function touches, read by following the
//! stack depth. (c2slots.py keeps its own for the commands that are not ported.)
use crate::ins::rx;
use crate::util::pyint;
use std::collections::{HashMap, HashSet};

fn num(t: &str) -> Option<i64> {
    pyint(t.trim()).filter(|_| !t.trim().is_empty())
}

/// The prologue's frame instructions: pushes there are not call arguments.
fn prologue(ins: &[(i64, &str, &str)], chk: bool) -> HashSet<i64> {
    let (mut out, mut saved, mut other, mut alloc) = (HashSet::new(), HashSet::new(), false, false);
    for (k, &(a, mn, ops)) in ins.iter().take(32).enumerate() {
        if k == 0 && chk || k == 1 && chk && mn == "call" {
            out.insert(a);
            alloc = true;
            continue;
        }
        if mn == "push" {
            if matches!(ops, "ebx" | "ebp" | "esi" | "edi") && !saved.contains(ops) {
                saved.insert(ops);
                out.insert(a);
                continue;
            }
            if ops == "ecx" && !(other || alloc || !saved.is_empty()) {
                out.insert(a); // `push ecx` for a 4-byte frame
                alloc = true;
                continue;
            }
            break;
        }
        if mn == "sub" && ops.starts_with("esp,") || mn == "and" && ops.starts_with("esp,") || mn == "mov" && ops == "ebp, esp" {
            out.insert(a);
            alloc = alloc || mn == "sub";
            continue;
        }
        if mn == "mov" && rx!(r"\Ae[a-d]x, dword ptr \[0x[0-9a-f]+\]$").is_match(ops) || mn == "xor" && rx!(r"\Ae[a-d]x, e[bs]p$").is_match(ops) {
            out.insert(a);
            continue;
        }
        if matches!(mn, "call" | "pop" | "ret" | "leave" | "enter") || mn.starts_with('j') || mn.starts_with("push") || mn.starts_with("pop")
            || rx!(r"\Aesp\b").is_match(ops) || mn == "lea" && ops.starts_with("esp")
        {
            break;
        }
        other = true;
    }
    out
}

fn frame_ops(ops: &str) -> Vec<(bool, i64)> {
    rx!(r"\[(esp|ebp)(?:\s*\+\s*e[a-z]{2}(?:\s*\*\s*\d)?)?(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]").captures_iter(ops).map(|m| {
        let d = m.get(3).and_then(|g| num(g.as_str())).map_or(0, |v| v * if &m[2] == "+" { 1 } else { -1 });
        (&m[1] == "esp", d)
    }).collect()
}

type Slots = Vec<(usize, Vec<i64>)>;

/// ([(index, frame keys)], instructions reached, instructions). A key is the operand's address relative to the
/// return-address slot at entry.
pub fn orig_slots(ins: &[(i64, &str, &str)]) -> Option<(Slots, usize, usize)> {
    let first = ins.first()?;
    let mut by: HashMap<i64, usize> = HashMap::new();
    for (k, x) in ins.iter().enumerate() {
        by.insert(x.0, k);
    }
    let nxt: HashMap<i64, i64> = ins.windows(2).map(|w| (w[0].0, w[1].0)).collect();
    let mut depth: HashMap<i64, (i64, Option<i64>)> = HashMap::new();
    let mut order: Vec<i64> = vec![];
    let mut work: Vec<(i64, i64, i64, Option<i64>)> = vec![(first.0, 0, 0, None)];
    let m0 = if first.1 == "mov" { rx!(r"\Aeax, (0x[0-9a-f]+|\d+)$").captures(first.2).and_then(|c| num(&c[1])) } else { None };
    let frame = m0;
    let pro = prologue(ins, m0.is_some());
    // call targets the caller cleans up after (cdecl)
    let mut cdecl: HashSet<&str> = HashSet::new();
    for (k, &(_, mn, ops)) in ins.iter().enumerate() {
        if mn != "call" {
            continue;
        }
        for &(_, m2, o2) in &ins[(k + 1).min(ins.len())..(k + 64).min(ins.len())] {
            if m2 == "add" && o2.starts_with("esp,") {
                cdecl.insert(ops);
                break;
            }
            if matches!(m2, "call" | "ret" | "push") || m2.starts_with('j') {
                break;
            }
        }
    }
    let most = |it: &mut dyn Iterator<Item = i64>| -> Option<i64> {
        let c = crate::util::Counter::of(it);
        c.most_common().first().map(|x| x.0)
    };
    let mut seeded = false;
    while !work.is_empty() || !seeded {
        if work.is_empty() {
            // code the descent did not reach: walked at the body depth
            seeded = true;
            if depth.is_empty() {
                break;
            }
            let body = most(&mut order.iter().map(|a| depth[a].0)).unwrap_or(0);
            let eb = most(&mut order.iter().filter_map(|a| depth[a].1));
            work = ins.iter().filter(|x| !depth.contains_key(&x.0)).map(|x| (x.0, body, 0, eb)).rev().collect();
            if work.is_empty() {
                break;
            }
        }
        let Some((mut a, mut d, mut since, mut ebp)) = work.pop() else { break };
        if seeded && depth.contains_key(&a) {
            continue;
        }
        while let Some(&k) = by.get(&a) {
            if depth.contains_key(&a) {
                break;
            }
            depth.insert(a, (d, ebp));
            order.push(a);
            let (_, mn, ops) = ins[k];
            if mn == "push" {
                d += 4;
                if !pro.contains(&a) {
                    since += 4;
                }
            } else if mn == "pop" {
                d -= 4;
            } else if matches!(mn, "sub" | "add") && ops.starts_with("esp, ") {
                if let Some(n) = num(&ops[5..]) {
                    d += if mn == "sub" { n } else { -n };
                    if mn == "add" {
                        since = 0;
                    }
                }
            } else if mn == "mov" && ops == "ebp, esp" {
                ebp = Some(d);
            } else if mn == "lea" && ops.starts_with("ebp, [esp") {
                let disp = frame_ops(ops).first().map_or(0, |x| x.1);
                ebp = Some(d - disp);
            } else if mn == "call" {
                let start = ins[1.min(ins.len() - 1)].0;
                if frame.is_some() && a == start && depth.get(&first.0).map_or(1, |x| x.0) == 0 {
                    d += frame.unwrap_or(0);
                } else if !cdecl.contains(ops) {
                    d -= since; // stdcall / thiscall / virtual: the callee pops its pushes
                }
                since = 0;
            }
            if mn == "ret" {
                break;
            }
            if mn.starts_with('j') && ops.starts_with("0x") {
                if let Ok(t) = i64::from_str_radix(&ops[2..], 16) {
                    work.push((t, d, since, ebp));
                }
                if mn == "jmp" {
                    break;
                }
            } else if mn == "jmp" {
                break;
            }
            match nxt.get(&a) {
                Some(n) => a = *n,
                None => break,
            }
        }
    }
    let mut out = vec![];
    for (k, &(a, _, ops)) in ins.iter().enumerate() {
        let Some(&(d, ebp)) = depth.get(&a) else { continue };
        let mut keys = vec![];
        for (esp, disp) in frame_ops(ops) {
            if esp {
                keys.push(disp - d);
            } else if let Some(e) = ebp {
                keys.push(disp - e);
            }
        }
        if !keys.is_empty() {
            out.push((k, keys));
        }
    }
    Some((out, depth.len(), ins.len()))
}
