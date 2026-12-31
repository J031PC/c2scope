//! The value table of tools/opsites.py (`Vals`): hash-consed symbolic values shared by both columns.

use std::collections::{BTreeMap, HashMap};

pub type V = u32;
/// An absent argument of an `Op` node (Python's None in the tuple).
pub const NONE: V = u32::MAX;

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum Node {
    /// a register's value at the function's entry
    In(String),
    C(i64),
    /// c0 + sum(k * v), the terms sorted by value
    Sum(i128, Vec<(V, i128)>),
    /// an x87 sum or product (`fadd` / `fmul`) as the multiset of its terms
    Nx(&'static str, Vec<V>),
    Comm(String, Vec<V>),
    Lo(u32, V),
    Ins(u32, V, V),
    Ld(u32, V),
    Rip1(String, u8),
    Seg(String, V),
    StQ(u32, usize),
    Op(String, Vec<V>),
    Fc(String),
    Fsw(usize),
    Ret(u32, String),
    /// ("clob", n, register): n a call's ordinal or a `rep` instruction's index (one tag for both, as in Python)
    Clob(usize, String),
    Ext(String, u32, V),
    N2(String, V, V),
    Txt(String),
    G(usize),
}

#[derive(Default)]
pub struct Vals {
    ids: HashMap<Node, V>,
    pub node: Vec<Node>,
}

impl Vals {
    pub fn mk(&mut self, t: Node) -> V {
        if let Some(&i) = self.ids.get(&t) {
            return i;
        }
        let i = self.node.len() as V;
        self.ids.insert(t.clone(), i);
        self.node.push(t);
        i
    }

    /// A constant, as a signed 64-bit value.
    pub fn c(&mut self, k: i128) -> V {
        self.mk(Node::C(k as u64 as i64))
    }

    pub fn is_c(&self, v: V) -> bool {
        matches!(self.node[v as usize], Node::C(_))
    }

    pub fn lin(&mut self, terms: &[(V, i128)], mut c0: i128) -> V {
        let mut acc: BTreeMap<V, i128> = BTreeMap::new();
        for &(v, k) in terms {
            match &self.node[v as usize] {
                Node::C(c) => c0 = c0.wrapping_add(k.wrapping_mul(*c as i128)),
                Node::Sum(c, ts) => {
                    c0 = c0.wrapping_add(k.wrapping_mul(*c));
                    for &(v2, k2) in ts {
                        let e = acc.entry(v2).or_insert(0);
                        *e = e.wrapping_add(k.wrapping_mul(k2));
                    }
                }
                _ => {
                    let e = acc.entry(v).or_insert(0);
                    *e = e.wrapping_add(k);
                }
            }
        }
        let ts: Vec<(V, i128)> = acc.into_iter().filter(|&(_, k)| k != 0).collect();
        if ts.is_empty() {
            return self.c(c0);
        }
        if c0 == 0 && ts.len() == 1 && ts[0].1 == 1 {
            return ts[0].0;
        }
        self.mk(Node::Sum(c0, ts))
    }

    /// An x87 sum or product as the multiset of its terms (`a + b + c` is one value however it is grouped).
    pub fn assoc(&mut self, op: &'static str, vs: &[V]) -> V {
        let mut flat = vec![];
        for &v in vs {
            match &self.node[v as usize] {
                Node::Nx(o, t) if *o == op => flat.extend(t.iter().copied()),
                _ => flat.push(v),
            }
        }
        flat.sort();
        self.mk(Node::Nx(op, flat))
    }

    pub fn comm(&mut self, fam: &str, vs: &[V]) -> V {
        let mut flat = vec![];
        for &v in vs {
            match &self.node[v as usize] {
                Node::Comm(f, t) if f == fam => flat.extend(t.iter().copied()),
                _ => flat.push(v),
            }
        }
        if fam == "mul" {
            let mut k: i128 = 1;
            let mut rest = vec![];
            for &v in &flat {
                match self.node[v as usize] {
                    Node::C(c) => k = k.wrapping_mul(c as i128),
                    _ => rest.push(v),
                }
            }
            if rest.is_empty() || k == 0 {
                return self.c(k);
            }
            if rest.len() == 1 {
                return self.lin(&[(rest[0], k)], 0);
            }
            flat = rest;
            if k != 1 {
                let c = self.c(k);
                flat.push(c);
            }
        } else if fam == "xor" {
            let mut cnt: BTreeMap<V, usize> = BTreeMap::new();
            for &v in &flat {
                *cnt.entry(v).or_insert(0) += 1;
            }
            flat = cnt.into_iter().filter(|&(_, n)| n & 1 == 1).map(|(v, _)| v).collect();
        } else {
            flat.sort();
            flat.dedup();
        }
        if flat.is_empty() {
            return self.c(0);
        }
        if flat.len() == 1 {
            return flat[0];
        }
        flat.sort();
        self.mk(Node::Comm(fam.to_string(), flat))
    }
}
