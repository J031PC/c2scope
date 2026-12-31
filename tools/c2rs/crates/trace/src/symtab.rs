//! `c2trace.py il --leafkind | --symtab`: what a second compile's plain dump with raw words (C2TRACE_ILRAW,
//! C2TRACE_ILSYMW, C2TRACE_PASDUMP) says about the operands of the first: each leaf tuple's kind byte, and the SYM
//! record each operand names (14.00 / 15.00 layout, docs/c2/il_sym.md 2). The two are paired by position.

use crate::il::{Instr, Leaf, Line, Stream, SymId, Words};
use std::collections::{HashMap, HashSet};
use std::fmt;

/// An instruction of the plain dump with the words of its operands, destinations first.
struct Record<'a> {
    ins: &'a Instr,
    /// Per leaf: its own words, its symbol's.
    leaves: Vec<(&'a Words, Option<&'a Words>)>,
}

fn records(raw: &Stream) -> Vec<Record<'_>> {
    let mut out: Vec<Record> = vec![];
    let mut own = false;                      // the first R line after a tuple of the stream is its own
    for l in &raw.0 {
        match l {
            Line::Instr(ins) => {
                out.push(Record { ins, leaves: vec![] });
                own = true;
            }
            Line::Raw(_) if own => own = false,
            Line::Raw(w) => {
                if let Some(r) = out.last_mut() {
                    r.leaves.push((w, None));
                }
            }
            Line::SymWords(w) => {
                if let Some((_, s)) = out.last_mut().and_then(|r| r.leaves.last_mut()) {
                    *s = Some(w);
                }
            }
            Line::Kind { .. } | Line::Block(_) | Line::Label(_) => own = true,
            Line::Marker(_) | Line::Case(_) | Line::Unwind(_) | Line::Number { .. }
            | Line::SwitchWords { .. } | Line::Alias(_) => {}
        }
    }
    out
}

fn kind_byte(w: &Words) -> Option<u8> {
    w.words.get(2).map(|x| *x as u8)
}

/// The leaf kinds of each instruction of `ext` (il_tuple.md 2: 1 a temp in a register, 2 a symbol or a temp variable,
/// 5 / 6 memory, 7 int ..), as `K <tuple> <dst kinds> | <src kinds>`; None where the two dumps differ.
pub fn leaf_kinds(ext: &Stream, raw: &Stream) -> Vec<Option<String>> {
    let recs = records(raw);
    ext.instrs().enumerate().map(|(k, i)| {
        let r = recs.get(k).filter(|r| r.ins.op == i.op && r.ins.line == i.line)?;
        let kinds: Vec<String> = r.leaves.iter().map(|(w, _)| kind_byte(w).map_or(-1, i32::from).to_string()).collect();
        let nd = r.ins.dsts.len().min(kinds.len());
        Some(format!("K {} {} | {}", i.tuple, kinds[..nd].join(" "), kinds[nd..].join(" ")))
    }).collect()
}

/// A SYM record's words (0x60 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymRec(Vec<u32>);

impl SymRec {
    fn word(&self, off: usize) -> u32 {
        self.0.get(off / 4).copied().unwrap_or(0)
    }
    fn byte(&self, off: usize) -> u8 {
        (self.word(off & !3) >> (8 * (off & 3))) as u8
    }
    fn kind(&self) -> u8 {
        self.byte(4)
    }
    fn base(&self) -> SymId {
        SymId(self.word(8))
    }
    /// The symbol has a place in the frame.
    fn homed(&self) -> bool {
        self.byte(5) & 0x20 != 0
    }
}

/// What one dump of the second compile says about the SYMs.
#[derive(Default)]
struct Known {
    words: HashMap<SymId, SymRec>,
    names: HashMap<SymId, String>,
    homes: HashMap<SymId, i32>,
    /// The symbols operands name, in the order of their first mention.
    order: Vec<SymId>,
    /// Kind and flags from the alias dump's member lists.
    members: HashMap<SymId, (u8, u8)>,
}

fn known(raw: &Stream) -> Known {
    let mut k = Known::default();
    for r in records(raw) {
        for (o, (w, s)) in r.ins.dsts.iter().chain(&r.ins.srcs).zip(&r.leaves) {
            let (id, name, rec, home) = match (kind_byte(w), &o.leaf, s) {
                (Some(1..=3), leaf, Some(s)) => {
                    let rec = SymRec(s.words.clone());
                    if rec.0.len() < 12 || matches!(rec.kind(), 1 | 0x10) {
                        continue;                         // a physical register, or a SYM already freed
                    }
                    let (name, home) = match leaf {
                        Leaf::Assigned(_, s) => (s.to_string(), None),
                        Leaf::Sym { sym, home, .. } => (sym.to_string(), home.map(|h| h.loc)),
                        _ => (o.text(), None),
                    };
                    (SymId(s.at), Some(name), Some(rec), home)
                }
                (Some(5 | 6), Leaf::Mem(m), _) if w.words.len() > 9 =>
                    (SymId(w.words[9]), m.sym.as_ref().map(|s| s.to_string()), None, None),
                _ => continue,
            };
            if id.0 == 0 {
                continue;
            }
            if !k.names.contains_key(&id) {
                k.order.push(id);
            }
            if let Some(n) = name {
                k.names.entry(id).or_insert(n);
            }
            if let Some(r) = rec {
                k.words.insert(id, r);
            }
            if let Some(h) = home {
                k.homes.entry(id).or_insert(h);
            }
        }
    }
    for l in &raw.0 {
        let Line::Alias(a) = l else { continue };
        for m in a.members() {
            k.names.entry(m.sym).or_insert_with(|| m.name.to_string());
            k.members.insert(m.sym, (m.kind, m.flags));
            if let Some(h) = m.home {
                k.homes.entry(m.sym).or_insert(h.loc);
            }
        }
    }
    k
}

/// Where a symbol's words come from: this dump, an earlier or a later one of the same compile.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    This,
    Earlier,
    Later,
}

struct Opt<T>(Option<T>, &'static str);

impl<T: fmt::Display> fmt::Display for Opt<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self.0 {
            Some(x) => write!(f, "{}", x),
            None => f.write_str(self.1),
        }
    }
}

/// The dumps nearest to `j`: itself, the earlier ones backwards, the later ones.
fn nearest(j: usize, n: usize) -> impl Iterator<Item = usize> {
    std::iter::once(j).chain((0..j).rev()).chain(j + 1..n)
}

/// The `S` lines of each dump of one function (docs in tools/c2il.py SYMTAB); `raw`: with the whole record.
pub fn symtab(dumps: &[Stream], raw: bool) -> Vec<Vec<String>> {
    let all: Vec<Known> = dumps.iter().map(known).collect();
    let n = all.len();
    (0..n).map(|j| {
        let look = |a: SymId| nearest(j, n).find_map(|i| all[i].words.get(&a).map(|w| (w, match i.cmp(&j) {
            std::cmp::Ordering::Equal => Source::This,
            std::cmp::Ordering::Less => Source::Earlier,
            std::cmp::Ordering::Greater => Source::Later,
        })));
        let member = |a: SymId| nearest(j, n).find_map(|i| all[i].members.get(&a).copied());
        let name = |a: SymId| all[j].names.get(&a).or_else(|| all.iter().find_map(|k| k.names.get(&a))).map_or("?", |s| s.as_str());
        let homes = &all[j].homes;
        let (mut todo, mut seen, mut lines) = (std::collections::VecDeque::from(all[j].order.clone()), HashSet::new(), vec![]);
        while let Some(a) = todo.pop_front() {
            if !seen.insert(a) {
                continue;
            }
            let home = homes.get(&a).copied();
            let Some((w, src)) = look(a) else {
                let m = member(a);
                lines.push(format!("S {} {} k={} f={} home={} homed={} src={}", name(a), a, Opt(m.map(|x| format!("{:x}", x.0)), "?"),
                                   Opt(m.map(|x| format!("{:x}", x.1)), "?"), Opt(home, "-"),
                                   Opt(m.map(|x| (x.1 & 0x20 != 0) as u8), "?"), if m.is_some() { "p" } else { "-" }));
                continue;
            };
            let b = w.base();
            let own = b == a;
            let bw = if own { Some(w) } else { look(b).map(|x| x.0) };
            if b.0 != 0 && !own && !seen.contains(&b) {
                todo.push_back(b);
            }
            let (boff, homed) = match bw {
                Some(bw) => (Some((w.word(0x24) as i32).wrapping_sub(bw.word(0x24) as i32)), Some(bw.homed())),
                None => (home.zip(homes.get(&b)).map(|(h, bh)| h.wrapping_sub(*bh)), member(b).map(|m| m.1 & 0x20 != 0)),
            };
            let mut l = format!("S {} {} k={:x} f={:x}.{:x}.{:x} base={} boff={} size={} key={} home={} homed={} ssr={:x} w10={:x} \
w14={:x} w24={:x} w28={:x} b36={:x} src={}", name(a), a, w.kind(), w.byte(5), w.byte(6), w.byte(7),
                                if own { "-".to_string() } else { format!("{}@{}", name(b), b) }, Opt(boff, "?"),
                                w.word(0x20) as i32, w.word(0x1c), Opt(home, "-"), Opt(homed.map(|h| h as u8), "?"), w.word(0), w.word(0x10),
                                w.word(0x14), w.word(0x24), w.word(0x28), w.byte(0x36), match src {
                Source::This => "d",
                Source::Earlier => "e",
                Source::Later => "l",
            });
            if raw {
                l += " raw=";
                l += &w.0.iter().map(|x| format!("{:x}", x)).collect::<Vec<_>>().join(",");
            }
            lines.push(l);
        }
        lines
    }).collect()
}
