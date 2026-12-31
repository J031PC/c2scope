//! The lines of an IL dump after register allocation, above all the final IL (at Encode's entry), where each allocated
//! operand is written `reg=name:type`.

use crate::events::{words, Addr};
use crate::x86reg::{Reg, RegClass};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::LazyLock;

/// One tuple: `I <tuple> <opcode> <line> <length> | <destinations> <- <sources>`.
#[derive(Clone, Debug)]
pub struct Instr<'a> {
    pub tuple: Addr,
    pub op: &'a str,
    pub line: Option<&'a str>,
    /// the length of its code, once encoded
    pub len: i64,
    /// what follows the `|`
    pub body: &'a str,
}

/// A register operand: `eax=t12:1004`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Named<'a> {
    /// as the IL writes it, a part of a register too
    pub text: &'a str,
    pub reg: Reg,
    /// the value's IL name (`_this`, `s386`, `t591`)
    pub name: &'a str,
}

static OPERAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(e[abcd]x|e[sd]i|ebp|[abcd][lhx]|[sd]i|bp|xmm[0-7][sdl]?|mm[0-7]|ST\(\d\))=([^\s:\]]+):").expect("a constant pattern")
});

/// The register operands of a line's text, in order.
pub fn operands(text: &str) -> impl Iterator<Item = Named<'_>> {
    OPERAND.captures_iter(text).filter_map(|c| {
        let (t, n) = (c.get(1)?.as_str(), c.get(2)?.as_str());
        Some(Named { text: t, reg: Reg::of_part(t)?, name: n })
    })
}

/// `t12`: a temporary's IL name.
pub fn is_temp(name: &str) -> bool {
    name.strip_prefix('t').is_some_and(|d| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()))
}

/// The name the regs report gives the value the IL calls `il`.
pub fn regs_name(il: &str) -> String {
    match il.strip_prefix('_') {
        Some(n) => n.to_string(),
        None => match il.strip_prefix('s').filter(|d| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit())) {
            Some(d) => format!("local{d}"),
            None => il.to_string(),
        },
    }
}

impl<'a> Instr<'a> {
    /// None: another kind of dump line, or none at all.
    pub fn of(ln: &'a str) -> Option<Instr<'a>> {
        let (head, body) = ln.split_once('|').unwrap_or((ln, ""));
        let mut w = words(head);
        if w.next() != Some("I") {
            return None;
        }
        let tuple = Addr(crate::py_hex(w.next()?)?);
        Some(Instr { tuple, op: w.next().unwrap_or("?"), line: w.next(), len: w.next().and_then(|n| n.parse().ok()).unwrap_or(0), body })
    }
    /// The destinations, and the sources when there is a `<-`.
    pub fn sides(&self) -> (&'a str, Option<&'a str>) {
        self.body.split_once("<-").map_or((self.body, None), |(d, s)| (d, Some(s)))
    }
    pub fn dsts(&self) -> &'a str {
        self.sides().0
    }
    /// The sources; the whole text of a tuple that has no `<-`.
    pub fn srcs(&self) -> &'a str {
        self.sides().1.unwrap_or(self.body)
    }
    /// `mov | eax=t1:1004 <- ..`
    pub fn text(&self) -> String {
        format!("{} | {}", self.op, self.body.trim())
    }
}

/// The tuples of an IL dump.
pub fn instrs(lines: &[String]) -> impl Iterator<Item = Instr<'_>> {
    lines.iter().filter_map(|l| Instr::of(l))
}

/// The tuples of the final IL with their listing offsets.
pub fn placed(lines: &[String]) -> impl Iterator<Item = (i64, Instr<'_>)> {
    let mut off = 0;
    instrs(lines).map(move |i| {
        let at = off;
        off += i.len;
        (at, i)
    })
}

/// Where the final code has a tuple.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    pub off: i64,
    pub op: String,
}

pub type Places = HashMap<Addr, Place>;

pub fn places(lines: &[String]) -> Places {
    placed(lines).map(|(off, i)| (i.tuple, Place { off, op: i.op.to_string() })).collect()
}

/// The first register each temporary has in an IL dump (`classes`: only registers of these classes).
pub fn temp_regs<'a>(lines: &'a [String], classes: &[RegClass]) -> HashMap<&'a str, Reg> {
    let mut out = HashMap::new();
    for i in instrs(lines) {
        for o in operands(i.body).filter(|o| is_temp(o.name) && classes.contains(&o.reg.class())) {
            out.entry(o.name).or_insert(o.reg);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_line() {
        let i = Instr::of("I dba10 movss 3 4 | t615:5004 <- xmm0s=t333:d004 [esi=_this:1004+4]:1004").unwrap();
        assert_eq!((i.tuple, i.op, i.len, i.dsts()), (Addr(0xdba10), "movss", 4, " t615:5004 "));
        let ops: Vec<_> = operands(i.srcs()).map(|o| (o.text, o.reg.to_string(), o.name)).collect();
        assert_eq!(ops, [("xmm0s", "xmm0".into(), "t333"), ("esi", "esi".into(), "_this")]);
        assert!(Instr::of("B fb2dec").is_none());
        assert_eq!([regs_name("_this"), regs_name("s386"), regs_name("t5"), regs_name("size")], ["this", "local386", "t5", "size"]);
    }
}
