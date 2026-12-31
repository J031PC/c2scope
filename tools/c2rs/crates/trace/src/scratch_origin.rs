//! Where the registers of the final code come from that are no scratch picks: Color, Riscify's GetReg calls (cl 13.10,
//! docs/c2/regalloc.md 6.6), or a phase no hook of ours sees.

use crate::events::Addr;
use crate::final_il::{instrs, is_temp, operands, placed, regs_name, temp_regs, Instr, Places};
use crate::scratch::{Colours, GetReg, Origin};
use crate::x86reg::{Gpr, Reg, RegClass};
use regex::Regex;
use serde::{Serialize, Serializer};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::LazyLock;

/// Why Riscify split the instruction of a GetReg call or not, and whether the split survived to the final code. GetReg
/// is called for every instruction whose opcode has _Opcode_dope & 0x400 (add adc and cmp or sbb sub test xor inc dec
/// neg not push shifts rotates xchg; never mov, lea, imul); the first memory operand is split unless no register is
/// free; RiscifyEarlyUndo undoes a 16-bit one, and Riscify_undo (PreEncode, after Schedule) one whose load is still
/// right before its use (and the operation right before the store).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Split {
    NoRegister,
    NoMemory,
    Refused(String),
    UndoneEarly,
    UndoneLate,
    /// what was scheduled between the load and its use or store
    Kept(Vec<String>),
    /// kept: the use no longer names the split register
    Narrowed(Reg),
}

impl fmt::Display for Split {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Split::NoRegister => write!(f, "not split: GetReg found no free register"),
            Split::NoMemory => write!(f, "not split: no memory operand (GetReg is called anyway: the cursor moves)"),
            Split::Refused(m) => write!(f, "not split: its memory operand {:.40} was refused (type class 0x4000, leaf flag 0x20, or a byte operand with no byte register)", m),
            Split::UndoneEarly => write!(f, "split, undone by RiscifyEarlyUndo (a 16-bit operation)"),
            Split::UndoneLate => write!(f, "split, undone after Schedule (Riscify_undo: the load was still right before its use)"),
            Split::Kept(g) => write!(f, "split, kept: {} scheduled between the load and its use or store, so Riscify_undo leaves it", g[..g.len().min(4)].join(" ")),
            Split::Narrowed(r) => write!(f, "split, kept: the use no longer names {r} as the split register (narrowed, e.g. test ecx,0x100 -> test ch,1), so Riscify_undo does not match it"),
        }
    }
}

impl Serialize for Split {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// One GetReg call with its instruction, in call order. Riscify walks every block from its last instruction up; the
/// cursor restarts at a block's start, and every call moves it, whether or not the instruction is then split.
#[derive(Clone, Debug, Serialize)]
pub struct RiscifyCall {
    pub n: usize,
    /// in the IL after Riscify, from 1
    pub block: Option<usize>,
    pub busy: Vec<Reg>,
    pub byte: bool,
    /// None at a block's start
    pub cur: Option<Reg>,
    pub cur_idx: Option<i64>,
    pub order: Vec<Option<Reg>>,
    pub count: i64,
    pub used: Vec<Reg>,
    pub reg: Option<Reg>,
    /// the new temps of the riscified instruction that have the register
    pub made: Vec<String>,
    pub off: Option<i64>,
    pub op: String,
    pub instr: String,
    pub why: Split,
}

static TEMP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(t\d+):").expect("a constant pattern"));
/// An operand that is no memory variable: a register without a value, a constant, a label, a set.
static NO_VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:e[abcd]x|e[sd]i|e[sb]p|[abcd][lhx]|[sd]i|[sb]p|f?cc|-?\d+|pas\d+|regset|fconst|k\d+|L\w+)$").expect("a constant pattern")
});

/// The memory operands of a tuple at Riscify's entry: `[..]`, and memory variables (names without `reg=`; after
/// RegSimpleAssign every register operand is written reg=tN or as a register).
fn memory_operands(body: &str) -> Vec<String> {
    let (mut out, mut depth, mut cur) = (vec![], 0, String::new());
    for ch in body.replace("<-", " ").chars().chain([' ']) {
        match ch {
            '[' => depth += 1,
            ']' => depth -= 1,
            _ => {}
        }
        if ch == ' ' && depth == 0 {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    out.push(cur);
    out.retain(|t| {
        let t = t.trim();
        let name = t.rsplit_once(':').map_or(t, |x| x.0);
        let left_out = t.is_empty() || t == "->" || t.starts_with(';');
        !left_out && (t.starts_with('[') || !(name.contains('=') || name.starts_with(['?', '@']) || NO_VARIABLE.is_match(name)))
    });
    out.iter().map(|t| t.trim().to_string()).collect()
}

/// An operand `=temp:` in a line's text.
fn names(text: &str, temp: &str) -> bool {
    text.contains(&format!("={temp}:"))
}

/// The operand `=temp:` has a 16-bit type (`=t12:1002`).
fn is_word(text: &str, temp: &str) -> bool {
    text.split(&format!("={temp}:")).skip(1).any(|t| {
        let ty = &t[..t.find(|c: char| !(c.is_alphanumeric() || c == '_')).unwrap_or(t.len())];
        ty.ends_with("002") && ty.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn split_outcome(reg: Option<Reg>, made: &[String], before: Option<&Instr>, after: Option<&Instr>, final_il: &[String]) -> Split {
    let Some(reg) = reg else { return Split::NoRegister };
    if made.is_empty() {
        return match before.map(|i| memory_operands(i.body)).unwrap_or_default().into_iter().next() {
            Some(m) => Split::Refused(m),
            None => Split::NoMemory,
        };
    }
    let Some(t) = made.iter().find(|t| final_il.iter().any(|l| names(l, t))) else {
        let word = after.is_some_and(|i| made.iter().any(|t| is_word(i.body, t)));
        return if word { Split::UndoneEarly } else { Split::UndoneLate };
    };
    let il: Vec<Instr> = instrs(final_il).collect();
    let uses: Vec<usize> = (0..il.len()).filter(|k| names(il[*k].srcs(), t)).collect();
    let ops = |from: usize, to: usize| il.get(from..to).unwrap_or(&[]).iter().map(|i| i.op.to_string()).collect::<Vec<_>>();
    let mut gaps = vec![];
    if let (Some(def), false) = (il.iter().position(|i| names(i.dsts(), t)), uses.is_empty()) {
        let first = uses.iter().copied().find(|u| *u > def).unwrap_or(def);
        gaps = ops(def + 1, first);
        if let Some(store) = uses.iter().copied().filter(|k| *k > first && il[*k].op == "mov").next_back() {
            gaps.extend(ops(first + 1, store));             // read-modify-write: between the operation and the store
        }
    }
    if gaps.is_empty() { Split::Narrowed(reg) } else { Split::Kept(gaps) }
}

/// The GetReg calls of a function (none without the IL after Riscify).
pub fn riscify_calls(o: &Origin, pos: &Places, final_il: &[String]) -> Vec<RiscifyCall> {
    let Some(rm) = o.rm.as_ref().filter(|_| !o.gr.is_empty()) else { return vec![] };
    let rp = o.rp.as_deref().unwrap_or(&[]);
    let old: HashSet<&str> = rp.iter().flat_map(|l| TEMP.captures_iter(l)).filter_map(|c| Some(c.get(1)?.as_str())).collect();
    let before: HashMap<Addr, Instr> = instrs(rp).map(|i| (i.tuple, i)).collect();
    let mut after: HashMap<Addr, (usize, Instr)> = HashMap::new();
    let mut block = 0;
    for l in rm {
        if l.starts_with("B ") {
            block += 1;
        } else if let Some(i) = Instr::of(l) {
            after.insert(i.tuple, (block, i));
        }
    }
    o.gr.iter().enumerate().map(|(k, c)| one_call(k + 1, c, &old, &before, &after, pos, final_il)).collect()
}

fn one_call(n: usize, c: &GetReg, old: &HashSet<&str>, before: &HashMap<Addr, Instr>, after: &HashMap<Addr, (usize, Instr)>, pos: &Places, final_il: &[String]) -> RiscifyCall {
    let at = c.tup.and_then(|t| after.get(&t));
    let mut made: Vec<String> = vec![];
    if let (Some((_, i)), Some(reg)) = (at, c.reg) {
        for o in operands(i.body).filter(|o| o.reg == reg && is_temp(o.name) && !old.contains(o.name)) {
            if !made.iter().any(|t| t == o.name) {
                made.push(o.name.to_string());
            }
        }
    }
    let order: Vec<Option<Reg>> = c.order.iter().map(|r| r.filter(|r| *r != 0).and_then(Reg::number)).collect();
    let count = c.count.filter(|n| *n != 0).unwrap_or(order.len() as i64);
    let cur = c.cur.filter(|k| *k < count - 1).and_then(|k| order.get(usize::try_from(k).ok()?).copied().flatten());
    let stack = Reg::Int(Gpr::Esp);
    let used = c.used.iter().enumerate().skip(1).filter(|(_, w)| w.is_some_and(|w| w != 0)).filter_map(|(r, _)| Reg::number(r as i64)).filter(|r| *r != stack);
    RiscifyCall {
        n, block: at.map(|a| a.0), busy: c.busy.iter().copied().filter(|r| *r != stack).collect(), byte: c.byte, cur, cur_idx: c.cur, count, used: used.collect(),
        reg: c.reg, off: c.tup.and_then(|t| pos.get(&t)).map(|p| p.off), op: at.map_or("?".into(), |a| a.1.op.to_string()),
        instr: at.map_or(String::new(), |a| a.1.body.trim().to_string()),
        why: split_outcome(c.reg, &made, c.tup.and_then(|t| before.get(&t)), at.map(|a| &a.1), final_il), made, order,
    }
}

/// The phase that gave a temp its register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GivenBy {
    /// a temp tied to a fixed register
    Color(Reg),
    BeforeRiscify,
    Riscify,
    AfterRiscify,
    /// without the IL at Riscify's entry
    AfterColor,
}

impl fmt::Display for GivenBy {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            GivenBy::Color(r) => write!(f, "Color: given {r} before RewriteAsReal without a ChoosePhysReg pop (a temp tied to a fixed register)"),
            GivenBy::BeforeRiscify => f.write_str("RewriteAsReal or RegSimpleAssign without a RegAssign call (a destination that takes its source's register)"),
            GivenBy::Riscify => f.write_str("Riscify (no GetReg call of it matched)"),
            GivenBy::AfterRiscify => f.write_str("after Riscify (RiscifyEarlyUndo, MdmAvoidMOBStalls or a later pass)"),
            GivenBy::AfterColor => f.write_str("RewriteAsReal, RegSimpleAssign without a RegAssign call, or a later pass"),
        }
    }
}

impl Serialize for GivenBy {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// A temp of the final code whose register no pick, Color pop or GetReg call gave.
#[derive(Clone, Debug, Serialize)]
pub struct Unmodelled {
    pub tmp: String,
    pub reg: Reg,
    pub off: i64,
    pub phase: GivenBy,
    pub instr: String,
}

/// Those temps. `known`: the names that have a pick, a Color pop or a GetReg call.
pub fn unmodelled(o: &Origin, final_il: &[String], known: &HashSet<String>) -> Vec<Unmodelled> {
    const CLASSES: [RegClass; 2] = [RegClass::Int, RegClass::Xmm];
    let regs = |d: &Option<Vec<String>>| d.as_ref().map(|l| temp_regs(l, &CLASSES).into_iter().map(|(t, r)| (t.to_string(), r)).collect::<HashMap<_, _>>());
    let (ra, rp, rm) = (regs(&o.ra).unwrap_or_default(), regs(&o.rp), regs(&o.rm));
    let (mut out, mut seen) = (vec![], HashSet::new());
    for (off, i) in placed(final_il) {
        for x in operands(i.body).filter(|x| is_temp(x.name) && CLASSES.contains(&x.reg.class())) {
            if known.contains(x.name) || !seen.insert(x.name) {
                continue;
            }
            let phase = match (ra.get(x.name), &rp, &rm) {
                (Some(r), ..) => GivenBy::Color(*r),
                (None, Some(rp), _) if rp.contains_key(x.name) => GivenBy::BeforeRiscify,
                (None, Some(_), Some(rm)) if rm.contains_key(x.name) => GivenBy::Riscify,
                (None, Some(_), _) => GivenBy::AfterRiscify,
                (None, None, _) => GivenBy::AfterColor,
            };
            out.push(Unmodelled { tmp: x.name.to_string(), reg: x.reg, off, phase, instr: i.text() });
        }
    }
    out
}

/// The final code writes a value Color allocated.
#[derive(Clone, Debug)]
pub struct ColourRow {
    pub off: i64,
    /// the register as the IL writes it
    pub reg: String,
    pub name: String,
    pub instr: String,
}

/// Those places, for temporaries only (t591, $S9: the ones that read like scratch temps) or for every variable (`all`),
/// and how many rows of named variables are left out.
pub fn colour_rows(color: &Colours, final_il: &[String], picked: &HashSet<String>, all: bool) -> (Vec<ColourRow>, usize) {
    let (mut rows, mut hidden) = (vec![], 0);
    for (off, i) in placed(final_il) {
        for x in operands(i.dsts()).filter(|x| x.reg.class() == RegClass::Int) {
            let name = regs_name(x.name);
            if picked.contains(x.name) || !color.contains_key(&name) {
                continue;
            }
            if all || is_temp(&name) || name.starts_with('$') {
                rows.push(ColourRow { off, reg: x.text.to_string(), name, instr: i.text() });
            } else {
                hidden += 1;
            }
        }
    }
    (rows, hidden)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn operands_in_memory() {
        assert_eq!(memory_operands(" eax=t1:1004 cc:8000 <- eax=t2:1004 [esi=_this:1004+4]:1004 _tbl:1004 12:1004"), ["[esi=_this:1004+4]:1004", "_tbl:1004"]);
        assert!(is_word("cx=t9:1002 cc", "t9") && !is_word("ecx=t9:1004", "t9") && !is_word("ecx=t9:0x1002", "t9"));
    }
}
