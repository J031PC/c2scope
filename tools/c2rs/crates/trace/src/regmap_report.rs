//! The regmap table: per variable our registers, the original's votes and a verdict. The integer rows come first, in the
//! format `rasim want` reads; the other classes follow, each under a `#` line.

use crate::final_il::regs_name;
use crate::regmap::{Ballot, Counts, Source, Verdict, Votes};
use crate::x86reg::{Reg, RegClass};
use indexmap::IndexMap;
use std::fmt::{Display, Write};

struct Row<'a> {
    var: &'a str,
    class: RegClass,
    ballot: &'a Ballot,
    verdict: Verdict,
}

impl Row<'_> {
    fn verdict_text(&self) -> String {
        match self.verdict {
            Verdict::Ok => "ok".into(),
            Verdict::Wants { theirs, .. } if self.ballot.have.0.len() == 1 => format!("WANTS {theirs}"),
            Verdict::Wants { ours, theirs } => format!("WANTS {theirs} for {ours}"),
            Verdict::Mixed => {
                let moves = self.ballot.moves();
                let top: Vec<String> = moves.ranked().iter().take(3).map(|((a, b), n)| format!("{a}->{b}:{n}")).collect();
                format!("mixed ({} of {} votes differ: {})", moves.total(), moves.total() + self.ballot.agree, top.join(" "))
            }
        }
    }
}

fn ranked<K: Display + Clone + std::hash::Hash + Eq>(c: &Counts<K>, top: usize) -> String {
    c.ranked().iter().take(top).map(|(k, n)| format!("{k}:{n}")).collect::<Vec<_>>().join(" ")
}

/// The report's text. `all`: also the variables that agree.
pub fn text(v: &Votes, sources: &IndexMap<String, Source>, all: bool) -> String {
    let mut w = String::new();
    write(&mut w, v, sources, all).expect("writing to a string");
    w
}

fn write(w: &mut String, v: &Votes, sources: &IndexMap<String, Source>, all: bool) -> std::fmt::Result {
    let mut rows: Vec<Row> = v.by.iter().filter_map(|((var, class), b)| Some(Row { var, class: *class, ballot: b, verdict: b.verdict()? })).collect();
    rows.sort_by_key(|r| (r.class, std::cmp::Reverse(r.ballot.have.total())));
    let of = |c: RegClass| rows.iter().filter(move |r| r.class == c);
    let agree = |c: RegClass| of(c).filter(|r| r.verdict == Verdict::Ok).count();
    writeln!(w, "{:<12} {:<14} {:<24} {:<28} verdict", "var (IL)", "regs name", "ours", "original's votes")?;
    let mut class = RegClass::Int;
    for r in &rows {
        if r.class != class {
            class = r.class;
            let what = match class {
                RegClass::Int => "integer values",
                RegClass::Xmm => "XMM values (Color class 6)",
                RegClass::Mmx => "MMX values (Color class 5)",
                RegClass::X87 => "x87 values, by stack position",
            };
            writeln!(w, "# {what}: {} checked, {} agree everywhere", of(class).count(), agree(class))?;
            if class == RegClass::X87 {
                writeln!(w, "#   the columns are the positions ST(i) a value has at each aligned instruction, not colours; a difference means the\n\
                             #   original's stack holds other values, or another order, at that point (x87.md rules 5, 8, 11; `regs --all-classes`)")?;
            }
        }
        if r.verdict == Verdict::Ok && !all {
            continue;
        }
        writeln!(w, "{:<12} {:<14} {:<24} {:<28} {}", r.var, regs_name(r.var), ranked(&r.ballot.have, usize::MAX), ranked(&r.ballot.votes, usize::MAX), r.verdict_text())?;
        if r.verdict == Verdict::Ok {
            continue;
        }
        for d in r.ballot.differs.iter().take(3) {
            writeln!(w, "      {:05x}  ours {:<36.36} orig {}", d.off, d.ours, d.orig)?;
        }
        if r.ballot.order > 0 {
            writeln!(w, "      note: {} of these votes are a commutative two-address op with the same operands in the other order: the original's result is in the other operand's \
                         register; that is the IL's operand order (which operand is the destination; symkeys.py), not a register choice", r.ballot.order)?;
        }
        if r.class == RegClass::Int {
            writeln!(w, "      from: {}", sources.get(r.var).map_or("not found in the trace (an untraced phase)".into(), |s| s.text(r.var)))?;
        }
    }
    writeln!(w, "# {} variables checked, {} agree with the original everywhere", rows.len(), rows.iter().filter(|r| r.verdict == Verdict::Ok).count())?;
    if v.addr.total() > 0 {
        writeln!(w, "# base/index order: {} votes had the same registers in another order inside an address ({}), counted as agreeing: which value is the base is the address's \
                     operand order, not a register choice (Mount & Blade PartyWindow::frame_update: keyed by the CSE temp of the address)", v.addr.total(), ranked(&v.addr, 6))?;
    }
    if !v.swapped.is_empty() {
        writeln!(w, "# issue order: {} pairs of nearby instructions the original issues the other way round, paired crosswise (registers agree): scheduling, not allocation \
                     (c2sched.py, schedwant.py)", v.swapped.len())?;
    }
    let present: Vec<RegClass> = RegClass::ALL.into_iter().filter(|c| of(*c).next().is_some()).collect();
    if present.iter().any(|c| *c != RegClass::Int) {
        let per: Vec<String> = present.iter().map(|c| format!("{c} {} of {}", agree(*c), of(*c).count())).collect();
        writeln!(w, "# by class: {}", per.join(", "))?;
    }
    swaps(w, &rows)
}

/// A has what B wants and B has what A wants: usually an ordering constraint for rasim.
fn swaps(w: &mut String, rows: &[Row]) -> std::fmt::Result {
    let wants: Vec<(&Row, Reg, Reg)> = rows.iter().filter(|r| r.class != RegClass::X87 && r.ballot.have.0.len() == 1).filter_map(|r| match r.verdict {
        Verdict::Wants { theirs, .. } => Some((r, *r.ballot.have.0.first()?.0, theirs)),
        _ => None,
    }).collect();
    for class in RegClass::ALL {
        let mine: Vec<_> = wants.iter().filter(|x| x.0.class == class).collect();
        let pairs: Vec<_> = mine.iter().flat_map(|a| mine.iter().map(move |b| (*a, *b))).filter(|(a, b)| a.0.var < b.0.var && a.1 == b.2 && b.1 == a.2).collect();
        let mut show = pairs.len();
        if class != RegClass::Int && show > 12 {               // a large SSE function has thousands of XMM pairs
            writeln!(w, "# {class}: {show} swap pairs, the first 12 listed")?;
            show = 12;
        }
        for (a, b) in &pairs[..show] {
            let (x, y) = (regs_name(a.0.var), regs_name(b.0.var));
            writeln!(w, "swap: {} ({}, wants {}) <-> {} ({}, wants {}): try rasim need ... '{x}>{y}' or '{y}>{x}'", a.0.var, a.1, a.2, b.0.var, b.1, b.2)?;
        }
    }
    Ok(())
}
