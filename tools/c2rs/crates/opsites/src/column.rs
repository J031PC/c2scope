//! One column (our listing, or the original's) walked instruction by instruction: tools/opsites.py `run_column`.
//! Every `mk` is made in the order the Python code makes it, so the value ids of both implementations are the same.

use crate::vals::{Node, Vals, NONE, V};
use indexmap::IndexMap;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

macro_rules! rx {
    ($s:expr) => {{
        static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| regex::Regex::new($s).unwrap())
    }};
}
pub(crate) use rx;

#[derive(Clone, Copy)]
pub struct Ctx {
    pub x64: bool,
    /// the compilers before 14.00: an x87 variable is loaded first whatever the sort (opsites.py X87_VAR_FIRST)
    pub x87_var_first: bool,
}

/// What a site is, with exactly the fields that kind has.
#[derive(Clone, Debug)]
pub enum Kind {
    /// fadd / fmul: `sub` are the sites that computed its two operands (indexes into the column's sites)
    X87 { hide: Option<String>, form: Option<(V, V)>, once: Option<(V, u32)>, sub: (Option<usize>, Option<usize>), res: V },
    /// an address `[base + index]`; operand j of its instruction
    Sib { j: usize, res: V },
    /// add, and, or, xor, imul, test, cmp (the last two compute no value)
    Int { res: Option<V> },
    /// an SSE instruction: no linear result to follow
    Sse,
}

#[derive(Clone, Debug)]
pub struct Site {
    pub k: usize,
    pub fam: &'static str,
    pub w: i64,
    pub ops: (V, V),
    pub mem: bool,
    pub text: String,
    pub kind: Kind,
}

impl Site {
    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            Kind::X87 { .. } => "x87",
            Kind::Sib { .. } => "sib",
            Kind::Int { .. } => "int",
            Kind::Sse => "sse",
        }
    }
    pub fn is_x87(&self) -> bool {
        matches!(self.kind, Kind::X87 { .. })
    }
    pub fn is_sib(&self) -> bool {
        matches!(self.kind, Kind::Sib { .. })
    }
    /// The value the site computes, where its kind has one.
    pub fn res(&self) -> Option<V> {
        match &self.kind {
            Kind::X87 { res, .. } | Kind::Sib { res, .. } => Some(*res),
            Kind::Int { res } => *res,
            Kind::Sse => None,
        }
    }
    pub fn form(&self) -> Option<(V, V)> {
        match &self.kind {
            Kind::X87 { form, .. } => *form,
            Kind::Sib { .. } | Kind::Int { .. } | Kind::Sse => None,
        }
    }
    pub fn hide(&self) -> Option<&str> {
        match &self.kind {
            Kind::X87 { hide, .. } => hide.as_deref(),
            Kind::Sib { .. } | Kind::Int { .. } | Kind::Sse => None,
        }
    }
    pub fn sub(&self) -> (Option<usize>, Option<usize>) {
        match &self.kind {
            Kind::X87 { sub, .. } => *sub,
            Kind::Sib { .. } | Kind::Int { .. } | Kind::Sse => (None, None),
        }
    }
}

// ------------------------------------------------------------------------------------------------- operand text

fn regs() -> &'static HashMap<String, (String, u32)> {
    static M: OnceLock<HashMap<String, (String, u32)>> = OnceLock::new();
    M.get_or_init(|| {
        let mut m = HashMap::new();
        let r64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];
        let r8 = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"];
        for (i, n) in r64.iter().enumerate() {
            m.insert(n.to_string(), (n.to_string(), 8));
            m.insert(format!("e{}", &n[1..]), (n.to_string(), 4));
            m.insert(n[1..].to_string(), (n.to_string(), 2));
            m.insert(r8[i].to_string(), (n.to_string(), 1));
        }
        for n in ["ah", "ch", "dh", "bh"] {
            m.insert(n.to_string(), (format!("r{}x", &n[..1]), 0));
        }
        for i in 8..16 {
            let n = format!("r{}", i);
            m.insert(n.clone(), (n.clone(), 8));
            m.insert(format!("{}d", n), (n.clone(), 4));
            m.insert(format!("{}w", n), (n.clone(), 2));
            m.insert(format!("{}b", n), (n.clone(), 1));
        }
        for i in 0..16 {
            m.insert(format!("xmm{}", i), (format!("xmm{}", i), 16));
            m.insert(format!("ymm{}", i), (format!("xmm{}", i), 32));
        }
        for i in 0..8 {
            m.insert(format!("mm{}", i), (format!("mm{}", i), 8));
            m.insert(format!("st({})", i), (format!("st{}", i), 10));
        }
        m.insert("st".to_string(), ("st0".to_string(), 10));
        m
    })
}

/// A register's full name and width, when the text is one.
pub fn reg_of(t: &str) -> Option<&'static (String, u32)> {
    regs().get(t)
}

pub fn is_reg_name(t: &str) -> bool {
    regs().contains_key(t)
}

fn size_of(t: &str) -> u32 {
    match t {
        "byte" => 1,
        "word" => 2,
        "dword" => 4,
        "qword" => 8,
        "xmmword" => 16,
        "ymmword" => 32,
        "tbyte" => 10,
        "fword" => 6,
        "mmword" => 8,
        "oword" => 16,
        _ => 0,
    }
}

/// Python's int(t, 0) for the digits it meets here.
fn pyint0(t: &str) -> Option<i128> {
    let t = t.trim();
    let digits = |s: &str, radix: u32| -> Option<i128> {
        let s = s.replace('_', "");
        if s.is_empty() {
            return None;
        }
        i128::from_str_radix(&s, radix).ok()
    };
    if let Some(r) = t.strip_prefix("0x") {
        return digits(r, 16);
    }
    if let Some(r) = t.strip_prefix("0o") {
        return digits(r, 8);
    }
    if let Some(r) = t.strip_prefix("0b") {
        return digits(r, 2);
    }
    if t.is_empty() || !t.bytes().all(|c| c.is_ascii_digit() || c == b'_') {
        return None;
    }
    if t.len() > 1 && t.starts_with('0') && !t.bytes().all(|c| c == b'0' || c == b'_') {
        return None;
    }
    digits(t, 10)
}

pub fn num(t: &str) -> Option<i128> {
    let t = t.trim().to_lowercase();
    let neg = t.starts_with('-');
    let t = t.trim_start_matches(|c| c == '+' || c == '-');
    let v = if t.ends_with('h') && rx!(r"^[0-9][0-9a-f]*h$").is_match(t) {
        i128::from_str_radix(&t[..t.len() - 1], 16).ok()?
    } else {
        pyint0(t)?
    };
    Some(if neg { -v } else { v })
}

pub fn split_ops(ops: &str) -> Vec<String> {
    let (mut out, mut depth, mut cur) = (vec![], 0i32, String::new());
    for ch in ops.chars() {
        if ch == ',' && depth == 0 {
            out.push(cur.trim().to_string());
            cur.clear();
            continue;
        }
        if ch == '[' {
            depth += 1;
        }
        if ch == ']' {
            depth -= 1;
        }
        cur.push(ch);
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

#[derive(Clone, Debug)]
pub struct M {
    pub size: u32,
    pub isrip: bool,
    pub rip: Option<String>,
    pub disp: i128,
    pub base: Option<String>,
    pub index: Option<String>,
    pub scale: i128,
    pub seg: Option<String>,
    /// the address value, set by the walk
    pub a: V,
}

#[derive(Clone, Debug)]
pub enum O {
    Reg { r: String, w: u32 },
    Mem(M),
    Imm(i128),
    Txt(String),
}

impl O {
    fn is_reg(&self) -> bool {
        matches!(self, O::Reg { .. })
    }
    fn is_mem(&self) -> bool {
        matches!(self, O::Mem(_))
    }
    fn reg_or_mem(&self) -> bool {
        self.is_reg() || self.is_mem()
    }
    fn reg_name(&self) -> Option<&str> {
        match self {
            O::Reg { r, .. } => Some(r),
            O::Mem(_) | O::Imm(_) | O::Txt(_) => None,
        }
    }
    /// A register's width, a memory operand's size (0 for the others).
    fn width(&self) -> u32 {
        match self {
            O::Reg { w, .. } => *w,
            O::Mem(m) => m.size,
            O::Imm(_) | O::Txt(_) => 0,
        }
    }
}

/// One capstone operand.
pub fn parse_op(t: &str) -> O {
    let s = t.trim().to_lowercase();
    if let Some((r, w)) = regs().get(&s) {
        return O::Reg { r: r.clone(), w: *w };
    }
    if let Some(m) = rx!(r"^(?:(\w+) ptr )?(?:(\w\w):)?\[(.*)\]$").captures(&s) {
        let size = size_of(m.get(1).map_or("", |x| x.as_str()));
        let inner = m[3].trim().to_string();
        if inner.starts_with("rip") {
            let nm = rx!(r"->\s*(.+)$").captures(&inner).map(|c| c[1].trim().to_string());
            let d = rx!(r"rip\s*([+-])\s*(0x[0-9a-f]+|\d+)").captures(&inner);
            let disp = match d {
                Some(d) => num(&d[2]).unwrap_or(0) * if &d[1] == "-" { -1 } else { 1 },
                None => 0,
            };
            return O::Mem(M { size, isrip: true, rip: nm, disp, base: None, index: None, scale: 1, seg: None, a: NONE });
        }
        let (mut base, mut index): (Option<String>, Option<String>) = (None, None);
        let (mut scale, mut disp) = (1i128, 0i128);
        for c in rx!(r"(^|[+-])\s*([^+-]+)").captures_iter(&inner) {
            let tok = c[2].trim();
            let sg = if &c[1] == "-" { -1 } else { 1 };
            if let Some(p) = tok.find('*') {
                let (a, b) = (&tok[..p], &tok[p + 1..]);
                if let Some((r, _)) = regs().get(a.trim()) {
                    index = Some(r.clone());
                    scale = match num(b) {
                        Some(0) | None => 1,
                        Some(x) => x,
                    };
                    continue;
                }
            }
            if let Some((r, _)) = regs().get(tok) {
                if base.is_none() {
                    base = Some(r.clone());
                } else {
                    index = Some(r.clone());
                }
                continue;
            }
            match num(tok) {
                None => return O::Txt(s),
                Some(v) => disp += sg * v,
            }
        }
        return O::Mem(M { size, isrip: false, rip: None, disp, base, index, scale, seg: m.get(2).map(|x| x.as_str().to_string()), a: NONE });
    }
    match num(&s) {
        Some(v) => O::Imm(v),
        None => O::Txt(s),
    }
}

/// (mnemonic, operands); a prefix (`rep`, `lock`) is dropped.
pub fn split_ins(mn: &str, ops: &str) -> (String, Vec<O>) {
    let mut mn = mn.to_lowercase();
    let mut ops = ops.to_string();
    if ["rep", "repe", "repne", "repz", "repnz", "lock", "notrack", "bnd"].contains(&mn.as_str()) && !ops.trim().is_empty() {
        let t = ops.trim_start();
        let (a, b) = match t.find(char::is_whitespace) {
            Some(p) => (&t[..p], t[p..].trim_start()),
            None => (t, ""),
        };
        mn = a.to_lowercase();
        ops = b.to_string();
    }
    let p = split_ops(&ops).iter().map(|o| parse_op(o)).collect();
    (mn, p)
}

pub fn int_fam(mn: &str) -> Option<&'static str> {
    Some(match mn {
        "add" => "add",
        "and" | "test" => "and",
        "or" => "or",
        "xor" => "xor",
        "imul" => "mul",
        "cmp" => "cmp",
        _ => return None,
    })
}

pub fn sse_fam(mn: &str) -> Option<&'static str> {
    Some(match mn {
        "addss" | "addsd" | "addps" | "addpd" | "paddb" | "paddw" | "paddd" | "paddq" | "paddsb" | "paddsw" | "paddusb" | "paddusw" => "add",
        "mulss" | "mulsd" | "mulps" | "mulpd" | "pmullw" | "pmulld" | "pmulhw" | "pmulhuw" | "pmuludq" | "pmuldq" | "pmaddwd" => "mul",
        "andps" | "andpd" | "pand" => "and",
        "orps" | "orpd" | "por" => "or",
        "xorps" | "xorpd" | "pxor" => "xor",
        "pcmpeqb" | "pcmpeqw" | "pcmpeqd" | "pcmpeqq" | "cmpeqps" | "cmpeqpd" | "cmpneqps" | "cmpneqpd" | "cmpordps" | "cmpordpd"
        | "cmpunordps" | "cmpunordpd" => "cmp",
        "pminub" | "pminsw" | "pminsd" | "pminud" => "min",
        "pmaxub" | "pmaxsw" | "pmaxsd" | "pmaxud" => "max",
        "pavgb" | "pavgw" => "avg",
        _ => return None,
    })
}

pub const COPY: [&str; 16] = ["mov", "movabs", "movaps", "movups", "movapd", "movupd", "movdqa", "movdqu", "movq", "movd", "movss", "movsd",
                              "movlps", "movlpd", "movhps", "movhpd"];
const NOWRITE: [&str; 17] = ["cmp", "test", "comiss", "ucomiss", "comisd", "ucomisd", "ptest", "bt", "nop", "ret", "jmp", "int3", "npad",
                             "db", "push", "fnstsw", "fstsw"];

/// Indices of the instructions that start a basic block: after a jump or return, and every jump target.
pub fn block_starts(ins: &[Ins], addrs: Option<&[i128]>) -> HashSet<usize> {
    let jl = |m: &str| m.starts_with('j') || m.starts_with("loop");
    let mut tgt = HashSet::new();
    for i in ins {
        if jl(&i.mn.to_lowercase()) && !i.ops.trim().is_empty() {
            if let Some(v) = i.ops.split_whitespace().last().and_then(num) {
                tgt.insert(v);
            }
        }
    }
    let mut out = HashSet::new();
    out.insert(0);
    for k in 0..ins.len() {
        if k > 0 {
            let p = ins[k - 1].mn.to_lowercase();
            if jl(&p) || p.starts_with("ret") {
                out.insert(k);
            }
        }
        if let Some(a) = addrs {
            if k < a.len() && tgt.contains(&a[k]) {
                out.insert(k);
            }
        }
    }
    out
}

/// One instruction of a column: mnemonic, operand text, the global each operand names (our listing's relocations).
pub struct Ins {
    pub mn: String,
    pub ops: String,
    pub gl: Option<Vec<Option<String>>>,
}

/// An x87 stack entry (a Python list in opsites.py, shared by reference: here an index into `ents`).
struct Ent {
    v: V,
    birth: i64,
    used: bool,
    site: Option<usize>,
    leaf: bool,
    seen: Option<(V, u32)>,
}

pub struct Col<'a> {
    v: &'a mut Vals,
    glob: &'a mut IndexMap<String, usize>,
    col: u8,
    ctx: Ctx,
    reg: HashMap<String, V>,
    mem: HashMap<V, (V, u32)>,
    pub sites: Vec<Site>,
    pub extra: Vec<Site>,
    blk: i64,
    sp: V,
    ncall: u32,
    ents: Vec<Ent>,
    fst: Vec<usize>,
    raised: Option<usize>,
    reads: HashMap<(V, u32), u32>,
}

impl<'a> Col<'a> {
    fn gid(&mut self, ident: &str) -> V {
        let n = self.glob.len();
        let i = *self.glob.entry(ident.to_string()).or_insert(n);
        self.v.mk(Node::G(i))
    }

    fn raw(&mut self, r: &str) -> V {
        match self.reg.get(r) {
            Some(&v) => v,
            None => self.v.mk(Node::In(r.to_string())),
        }
    }

    fn rd(&mut self, r: &str, w: u32) -> V {
        let x = self.raw(r);
        if w == 1 || w == 2 || w == 0 {
            return self.v.mk(Node::Lo(w, x));
        }
        x
    }

    fn addr(&mut self, o: &M, g: Option<&str>) -> V {
        let mut terms = vec![];
        if let Some(b) = &o.base {
            terms.push((self.raw(b), 1));
        }
        if let Some(i) = &o.index {
            terms.push((self.raw(i), o.scale));
        }
        if let Some(g) = g {
            if g.starts_with("rip#") {
                return self.v.mk(Node::Rip1(g.to_string(), self.col));
            }
            terms.push((self.gid(g), 1));
            return self.v.lin(&terms, 0);
        }
        if let Some(s) = &o.seg {
            let a = self.v.lin(&terms, o.disp);
            return self.v.mk(Node::Seg(s.clone(), a));
        }
        self.v.lin(&terms, o.disp)
    }

    fn load(&mut self, o: &M) -> V {
        if let Some(&(v, sz)) = self.mem.get(&o.a) {
            if sz == o.size || o.size == 0 {
                return v;
            }
        }
        self.v.mk(Node::Ld(o.size, o.a))
    }

    fn write(&mut self, o: &O, mut v: V) {
        match o {
            O::Reg { r, w } => {
                if (*w == 1 || *w == 2 || *w == 0) && r != "st0" {
                    let old = self.raw(r);
                    v = self.v.mk(Node::Ins(*w, old, v));
                }
                self.reg.insert(r.clone(), v);
            }
            O::Mem(m) => {
                self.mem.insert(m.a, (v, m.size));
            }
            O::Imm(_) | O::Txt(_) => {}
        }
    }

    fn val(&mut self, o: &O) -> V {
        match o {
            O::Reg { r, w } => self.rd(r, *w),
            O::Mem(m) => self.load(m),
            O::Imm(v) => self.v.c(*v),
            O::Txt(t) => self.v.mk(Node::Txt(t.clone())),
        }
    }

    // ---------------------------------------------------------------------------------------------- the x87 stack

    fn seen(&mut self, o: &M) -> (V, u32) {
        let x = (o.a, self.ncall);
        *self.reads.entry(x).or_insert(0) += 1;
        x
    }

    fn new_ent(&mut self, v: V, birth: i64, used: bool, site: Option<usize>, leaf: bool, seen: Option<(V, u32)>) -> usize {
        self.ents.push(Ent { v, birth, used, site, leaf, seen });
        self.ents.len() - 1
    }

    /// The entry at stack position i (0 the top); unknown entries below the bottom are made on demand.
    fn ent(&mut self, i: usize) -> usize {
        while i >= self.fst.len() {
            let v = self.v.mk(Node::StQ(self.ncall, self.fst.len()));
            let e = self.new_ent(v, -1, true, None, false, None);
            self.fst.insert(0, e);
        }
        self.fst[self.fst.len() - 1 - i]
    }

    fn st_set(&mut self, i: usize, e: usize) {
        self.ent(i);
        let n = self.fst.len();
        self.fst[n - 1 - i] = e;
    }

    fn copy_ent(&mut self, e: usize) -> usize {
        let x = &self.ents[e];
        let (v, b, u, s, l, sn) = (x.v, x.birth, x.used, x.site, x.leaf, x.seen);
        self.new_ent(v, b, u, s, l, sn)
    }

    fn sti(o: &O) -> Option<usize> {
        match o {
            O::Reg { r, .. } if r.starts_with("st") => r[2..].parse().ok(),
            O::Reg { .. } | O::Mem(_) | O::Imm(_) | O::Txt(_) => None,
        }
    }

    /// One x87 instruction; false when it is not one this model knows (then the generic rule applies).
    fn x87(&mut self, mn: &str, p: &[O], k: usize, mn0: &str, ops: &str) -> bool {
        let n = p.len();
        let up = self.raised.take();
        let base = mn.strip_suffix('p').unwrap_or(mn);
        let pop = mn.ends_with('p') && !["fcomp", "fucomp", "ficomp"].contains(&mn) || mn == "fcompp" || mn == "fucompp";
        let ki = k as i64;
        if ["fld", "fild", "fbld"].contains(&mn) {
            if n == 1 && Self::sti(&p[0]).is_some() {
                let e = self.ent(Self::sti(&p[0]).unwrap());
                self.ents[e].used = true;
                let v = self.ents[e].v;
                let ne = self.new_ent(v, ki, false, None, true, None);
                self.fst.push(ne);
            } else if let (1, O::Mem(m)) = (n, &p[0]) {
                let mut v = self.load(m);
                if mn != "fld" {
                    v = self.v.mk(Node::Op(mn.to_string(), vec![v]));
                }
                let sn = self.seen(m);
                let ne = self.new_ent(v, ki, false, None, true, Some(sn));
                self.fst.push(ne);
            } else {
                return false;
            }
            return true;
        }
        if ["fld1", "fldz", "fldpi", "fldl2e", "fldl2t", "fldlg2", "fldln2"].contains(&mn) {
            let v = self.v.mk(Node::Fc(mn.to_string()));
            let ne = self.new_ent(v, ki, false, None, true, None);
            self.fst.push(ne);
            return true;
        }
        if ["fst", "fstp", "fist", "fistp", "fisttp", "fbstp"].contains(&mn) {
            let e = self.ent(0);
            if n == 1 && Self::sti(&p[0]).is_some() {
                let c = self.copy_ent(e);
                self.st_set(Self::sti(&p[0]).unwrap(), c);
            } else if let (1, O::Mem(m)) = (n, &p[0]) {
                let ev = self.ents[e].v;
                let v = if mn.starts_with("fst") { ev } else { self.v.mk(Node::Op(mn.trim_end_matches('p').to_string(), vec![ev])) };
                self.mem.insert(m.a, (v, m.size));
            } else {
                return false;
            }
            self.ents[e].used = true;
            if mn.ends_with('p') && !self.fst.is_empty() {
                self.fst.pop();
            }
            return true;
        }
        if mn == "fxch" {
            let i = if n == 1 { Self::sti(&p[0]) } else { Some(1) };
            let Some(i) = i else { return false };
            let a = self.ent(0);
            let b = self.ent(i);
            self.st_set(0, b);
            self.st_set(i, a);
            self.raised = Some(b);
            return true;
        }
        if ["fchs", "fabs", "fsqrt", "fsin", "fcos", "frndint", "f2xm1", "fscale", "fxtract", "fprem", "fprem1"].contains(&mn) {
            let e = self.ent(0);
            let x = self.ents[e].v;
            let v = self.v.mk(Node::Op(mn.to_string(), vec![x]));
            let ne = self.new_ent(v, ki, false, None, false, None);
            self.st_set(0, ne);
            return true;
        }
        if ["fadd", "fmul", "fsub", "fsubr", "fdiv", "fdivr", "fiadd", "fimul", "fisub", "fisubr", "fidiv", "fidivr"].contains(&base) {
            // the destination's stack position and the source's entry (a memory operand: a new entry)
            let (d, se);
            if let (1, O::Mem(m)) = (n, &p[0]) {
                let mut v = self.load(m);
                if base.starts_with("fi") {
                    v = self.v.mk(Node::Op("fild".to_string(), vec![v]));
                }
                let sn = self.seen(m);
                d = 0;
                se = self.new_ent(v, ki, false, None, true, Some(sn));
            } else if n == 0 {
                d = 1;
                se = self.ent(0);
            } else if n == 1 && Self::sti(&p[0]).is_some() {
                let i = Self::sti(&p[0]).unwrap();
                if pop {
                    d = i;
                    se = self.ent(0);
                } else {
                    d = 0;
                    se = self.ent(i);
                }
            } else if n == 2 && Self::sti(&p[0]).is_some() && Self::sti(&p[1]).is_some() {
                d = Self::sti(&p[0]).unwrap();
                se = self.ent(Self::sti(&p[1]).unwrap());
            } else {
                return false;
            }
            let de = self.ent(d);
            let mut by = None;
            let (dv, src) = (self.ents[de].v, self.ents[se].v);
            let op: String = if base.starts_with("fi") { base.replacen("fi", "f", 1) } else { base.to_string() };
            let res;
            if op == "fadd" || op == "fmul" {
                let opn: &'static str = if op == "fadd" { "fadd" } else { "fmul" };
                res = self.v.assoc(opn, &[dv, src]);
                if dv != src {
                    let kept = n >= 1 && p[n - 1].is_reg() && !pop;
                    let blk = self.blk;
                    let held = |x: &Ent| x.used || x.birth < blk;
                    let fresh = |x: &Ent| x.leaf && !held(x);
                    let (mut hide, mut form, mut once) = (None, None, None);
                    // An operand held on the stack for later (a variable in an x87 register) still shows the order
                    // where the other one is fetched from memory at this op (opsites.py has the full account)
                    let (ed, es) = (&self.ents[de], &self.ents[se]);
                    if !self.ctx.x87_var_first {
                    } else if n >= 1 && p[0].is_mem() {
                        if held(ed) && up == Some(de) {
                            form = Some((dv, src));
                        }
                    } else if fresh(ed) && kept && Self::sti(&p[n - 1]).map_or(false, |i| i >= 2) {
                        form = Some((dv, src));
                        once = ed.seen;
                    } else if pop && fresh(es) && held(ed) && d >= 2 {
                        form = Some((src, dv));
                        once = es.seen;
                    }
                    if kept {
                        hide = Some(format!("an x87 operand stays on the stack (`{}`): its place does not follow the sort, or a peephole \
                                             gives both orders this code", mn0));
                    } else if ed.used || es.used {
                        hide = Some("an x87 operand was used before (copied or stored: a value held for later)".to_string());
                    } else if ed.birth.min(es.birth) < blk {
                        hide = Some("an x87 operand was on the stack before this block (held across a branch)".to_string());
                    }
                    let first = ed.birth <= es.birth;
                    self.sites.push(Site {
                        k,
                        fam: if op == "fadd" { "add" } else { "mul" },
                        w: 10,
                        ops: if first { (dv, src) } else { (src, dv) },
                        mem: false,
                        text: format!("{} {}", mn0, ops),
                        kind: Kind::X87 { hide, form, once, res, sub: if first { (ed.site, es.site) } else { (es.site, ed.site) } },
                    });
                    by = Some(self.sites.len() - 1);
                }
            } else if let Some(o) = op.strip_suffix('r') {
                res = self.v.mk(Node::Op(o.to_string(), vec![src, dv]));
            } else {
                res = self.v.mk(Node::Op(op.clone(), vec![dv, src]));
            }
            if !pop && n >= 1 && p[n - 1].is_reg() {
                self.ents[se].used = true;
            }
            let ne = self.new_ent(res, ki, false, by, false, None);
            self.st_set(d, ne);
            if pop && !self.fst.is_empty() {
                self.fst.pop();
            }
            return true;
        }
        if ["fcom", "fucom", "fcomi", "fucomi", "ficom", "ftst", "fxam"].contains(&base) || ["fcompp", "fucompp", "fcomip", "fucomip"].contains(&mn) {
            for o in p {
                if let O::Mem(m) = o {
                    self.load(m);
                }
            }
            let npop = if mn == "fcompp" || mn == "fucompp" { 2 } else if mn.ends_with('p') || mn == "fcomip" || mn == "fucomip" { 1 } else { 0 };
            for _ in 0..npop {
                if !self.fst.is_empty() {
                    self.fst.pop();
                }
            }
            return true;
        }
        if ["fnstsw", "fstsw", "fnstcw", "fldcw", "fstcw", "fwait", "fnclex", "fninit", "ffree", "fincstp", "fdecstp"].contains(&mn) {
            if (mn == "fnstsw" || mn == "fstsw") && n == 1 && p[0].is_reg() {
                let v = self.v.mk(Node::Fsw(k));
                self.write(&p[0], v);
            }
            return true;
        }
        false
    }

    // ---------------------------------------------------------------------------------------------- the walk

    fn step(&mut self, k: usize, i: &Ins, with_extra: bool) {
        let (mn0, ops) = (i.mn.as_str(), i.ops.as_str());
        let (mn, mut p) = split_ins(mn0, ops);
        if mn.is_empty() || mn == "nop" || mn == "npad" {
            return;
        }
        let mn = mn.as_str();
        let x64 = self.ctx.x64;
        let mut gl: Vec<Option<String>> = i.gl.clone().unwrap_or_default();
        gl.resize(gl.len() + p.len(), None);
        for j in 0..p.len() {
            let O::Mem(o) = &mut p[j] else { continue };
            if gl[j].is_none() {
                let nosegbig = o.seg.is_none() && o.disp.abs() >= 0x100000
                    || (o.seg.is_none() && o.base.is_none() && o.index.is_none() && o.disp.abs() >= 0x10000);
                if o.isrip {
                    // unnamed: this operand only
                    gl[j] = Some(match &o.rip {
                        Some(r) if !r.is_empty() => format!("rip:{}", r),
                        _ => format!("rip#{}", k),
                    });
                } else if nosegbig {
                    // an absolute address (x86), or a table [eax*4 + 0x4a3f10]
                    gl[j] = Some(if o.disp < 0 { format!("abs:-{:x}", -o.disp) } else { format!("abs:{:x}", o.disp) });
                }
            }
            if gl[j].is_some() {
                o.disp = 0;
            }
            let oc = o.clone();
            let a = self.addr(&oc, gl[j].as_deref());
            if let O::Mem(o) = &mut p[j] {
                o.a = a;
            }
        }
        let p = p;
        let text = || format!("{} {}", mn0, ops);
        // addresses [base + index] (scale 1): which register is the base is the order of an OPADD
        for (j, o) in p.iter().enumerate() {
            let O::Mem(o) = o else { continue };
            let w = if mn == "lea" { -1 } else { o.size as i64 };
            if o.base.is_some() && o.index.is_some() && o.scale == 1 && o.base != o.index && o.base.as_deref() != Some("rip") && o.seg.is_none() {
                let a = self.raw(o.base.as_ref().unwrap());
                let b = self.raw(o.index.as_ref().unwrap());
                if a != b {
                    let res = self.v.lin(&[(a, 1), (b, 1)], 0);
                    self.sites.push(Site { k, fam: "add", w, ops: (a, b), mem: false, text: text(), kind: Kind::Sib { j, res } });
                }
            } else if with_extra && o.index.is_some() && !o.isrip && o.seg.is_none() && (o.base.is_some() || gl[j].is_some()) {
                let a = match &o.base {
                    Some(b) => self.raw(b),
                    None => self.gid(gl[j].as_deref().unwrap()),
                };
                let ri = self.raw(o.index.as_ref().unwrap());
                let b = self.v.lin(&[(ri, o.scale)], 0);
                let res = self.v.lin(&[(a, 1), (b, 1)], 0);
                self.extra.push(Site { k, fam: "add", w, ops: (a, b), mem: true, text: text(), kind: Kind::Sib { j, res } });
            }
        }
        let n = p.len();
        let fam_i = int_fam(mn);
        let fam_s = sse_fam(mn);
        let avx = fam_s.is_none() && mn.starts_with('v') && sse_fam(&mn[1..]).is_some() && n == 3;
        let same_reg = |a: &O, b: &O| a.is_reg() && b.is_reg() && a.reg_name() == b.reg_name();
        if COPY.contains(&mn) && n == 2 {
            let v = self.val(&p[1]);
            self.write(&p[0], v);
        } else if ["movzx", "movsx", "movsxd"].contains(&mn) && n == 2 {
            let w = p[1].width();
            let x = self.val(&p[1]);
            let v = self.v.mk(Node::Ext(mn.to_string(), w, x));
            self.write(&p[0], v);
        } else if let ("lea", 2, O::Mem(m)) = (mn, n, p.get(1).unwrap_or(&O::Imm(0))) {
            self.write(&p[0], m.a);
        } else if fam_i.is_some() && n == 2 {
            let fam = fam_i.unwrap();
            let same = same_reg(&p[0], &p[1]);
            if same && (mn == "xor" || mn == "sub") {
                let z = self.v.c(0);
                self.write(&p[0], z);
                return;
            }
            let a = self.val(&p[0]);
            let b = self.val(&p[1]);
            let res = if mn == "add" {
                Some(self.v.lin(&[(a, 1), (b, 1)], 0))
            } else if mn == "cmp" || mn == "test" {
                None
            } else {
                Some(self.v.comm(fam, &[a, b]))
            };
            if !same && p[1].reg_or_mem() && p[0].reg_or_mem() {
                self.sites.push(Site {
                    k,
                    fam,
                    w: p[0].width() as i64,
                    ops: (a, b),
                    mem: p[0].is_mem() || p[1].is_mem(),
                    text: text(),
                    kind: Kind::Int { res },
                });
            }
            if let Some(r) = res {
                self.write(&p[0], r);
            }
        } else if mn == "sub" && n == 2 {
            let v = if same_reg(&p[0], &p[1]) {
                self.v.c(0)
            } else {
                let a = self.val(&p[0]);
                let b = self.val(&p[1]);
                self.v.lin(&[(a, 1), (b, -1)], 0)
            };
            self.write(&p[0], v);
        } else if let ("imul", 3, O::Imm(c)) = (mn, n, p.get(2).unwrap_or(&O::Txt(String::new()))) {
            let a = self.val(&p[1]);
            let v = self.v.lin(&[(a, *c)], 0);
            self.write(&p[0], v);
        } else if (mn == "inc" || mn == "dec") && n == 1 {
            let a = self.val(&p[0]);
            let v = self.v.lin(&[(a, 1)], if mn == "inc" { 1 } else { -1 });
            self.write(&p[0], v);
        } else if mn == "neg" && n == 1 {
            let a = self.val(&p[0]);
            let v = self.v.lin(&[(a, -1)], 0);
            self.write(&p[0], v);
        } else if let (true, 2, O::Imm(c @ 0..=63)) = (mn == "shl" || mn == "sal", n, p.get(1).unwrap_or(&O::Txt(String::new()))) {
            let a = self.val(&p[0]);
            let v = self.v.lin(&[(a, 1i128 << *c)], 0);
            self.write(&p[0], v);
        } else if (fam_s.is_some() || avx) && n >= 2 {
            let fam = fam_s.unwrap_or_else(|| sse_fam(&mn[1..]).unwrap());
            let (x, y) = if avx { (1, 2) } else { (0, 1) };
            let same = same_reg(&p[x], &p[y]);
            if same && fam == "xor" {
                let z = self.v.c(0);
                self.write(&p[0], z);
                return;
            }
            let a = self.val(&p[x]);
            let b = self.val(&p[y]);
            let res = if ["and", "or", "xor"].contains(&fam) {
                self.v.comm(&format!("v{}", fam), &[a, b])
            } else {
                self.v.mk(Node::N2(mn.trim_start_matches('v').to_string(), a.min(b), a.max(b)))
            };
            if !same && p[y].reg_or_mem() {
                let w = if mn.ends_with("ps") || mn.ends_with("pd") || mn.starts_with('p') || mn.starts_with("vp") {
                    16
                } else if mn.ends_with("ss") {
                    4
                } else {
                    8
                };
                self.sites.push(Site { k, fam, w, ops: (a, b), mem: p[x].is_mem() || p[y].is_mem(), text: text(), kind: Kind::Sse });
            }
            self.write(&p[0], res);
        } else if mn.starts_with('f') && mn != "fs" && mn != "fwait" && self.x87(mn, &p, k, mn0, ops) {
        } else if mn == "push" && n == 1 {
            let sz: u32 = if x64 { 8 } else { 4 };
            let r = self.raw("rsp");
            let nsp = self.v.lin(&[(r, 1)], -(sz as i128));
            self.reg.insert("rsp".to_string(), nsp);
            let v = self.val(&p[0]);
            self.mem.insert(nsp, (v, sz));
        } else if mn == "pop" && n == 1 {
            let sz: u32 = if x64 { 8 } else { 4 };
            let a = self.raw("rsp");
            let v = match self.mem.get(&a) {
                Some(&(v, _)) => v,
                None => self.v.mk(Node::Ld(sz, a)),
            };
            self.write(&p[0], v);
            let r = self.raw("rsp");
            let nsp = self.v.lin(&[(r, 1)], sz as i128);
            self.reg.insert("rsp".to_string(), nsp);
        } else if mn == "leave" {
            let bp = self.raw("rbp");
            self.reg.insert("rsp".to_string(), bp);
            let a = self.raw("rsp");
            let v = match self.mem.get(&a) {
                Some(&(v, _)) => v,
                None => self.v.mk(Node::Ld(4, a)),
            };
            self.reg.insert("rbp".to_string(), v);
            let nsp = self.v.lin(&[(a, 1)], 4);
            self.reg.insert("rsp".to_string(), nsp);
        } else if mn == "call" {
            for o in &p {
                if o.reg_or_mem() {
                    self.val(o);
                }
            }
            self.ncall += 1;
            self.fst.clear();
            let v = self.v.mk(Node::Ret(self.ncall, "st0".to_string()));
            let e = self.new_ent(v, k as i64, false, None, false, None);
            self.fst.push(e);
            let mut vol: Vec<String> = if x64 {
                ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"].iter().map(|s| s.to_string()).collect()
            } else {
                ["rax", "rcx", "rdx"].iter().map(|s| s.to_string()).collect()
            };
            vol.extend((0..if x64 { 6 } else { 8 }).map(|i| format!("xmm{}", i)));
            for r in vol {
                let v = if r == "rax" { self.v.mk(Node::Ret(self.ncall, r.clone())) } else { self.v.mk(Node::Clob(self.ncall as usize, r.clone())) };
                self.reg.insert(r, v);
            }
            let (sp, vals) = (self.sp, &self.v);
            self.mem.retain(|a, _| is_frame(vals, *a, sp));
        } else if mn == "xchg" && n == 2 && p[0].is_reg() && p[1].is_reg() {
            let a = self.val(&p[0]);
            let b = self.val(&p[1]);
            self.write(&p[0], b);
            self.write(&p[1], a);
        } else if ["cdqe", "cwde", "cdq", "cqo", "cwd"].contains(&mn) {
            let a = self.raw("rax");
            if mn == "cdqe" || mn == "cwde" {
                let v = self.v.mk(Node::Ext(mn.to_string(), 0, a));
                self.reg.insert("rax".to_string(), v);
            } else {
                let v = self.v.mk(Node::Op(mn.to_string(), vec![a]));
                self.reg.insert("rdx".to_string(), v);
            }
        } else if ["div", "idiv", "mul"].contains(&mn) || (mn == "imul" && n == 1) {
            let a = self.raw("rax");
            let d = self.raw("rdx");
            let x = if n > 0 { self.val(&p[0]) } else { NONE };
            let va = self.v.mk(Node::Op(format!("{}.a", mn), vec![a, d, x]));
            self.reg.insert("rax".to_string(), va);
            let vd = self.v.mk(Node::Op(format!("{}.d", mn), vec![a, d, x]));
            self.reg.insert("rdx".to_string(), vd);
        } else if mn.starts_with("rep") || ["movsb", "movsd", "movsw", "movsq", "stosb", "stosd", "stosw", "stosq"].contains(&mn) && n == 0 {
            for r in ["rcx", "rdi", "rsi"] {
                let v = self.v.mk(Node::Clob(k, r.to_string()));
                self.reg.insert(r.to_string(), v);
            }
        } else if NOWRITE.contains(&mn) || mn.starts_with('j') {
            for o in &p {
                if o.reg_or_mem() && mn != "push" {
                    self.val(o);
                }
            }
        } else if n >= 1 && p[0].reg_or_mem() {
            let mut vs = vec![];
            for o in &p {
                vs.push(self.val(o));
            }
            let v = self.v.mk(Node::Op(mn.to_string(), vs));
            self.write(&p[0], v);
        }
    }
}

pub fn is_frame(v: &Vals, a: V, sp: V) -> bool {
    a == sp || matches!(&v.node[a as usize], Node::Sum(_, ts) if ts.iter().any(|&(x, _)| x == sp))
}

/// Values and sites of one column -> (sites, the addresses with a scaled index).
pub fn run_column(v: &mut Vals, ins: &[Ins], glob: &mut IndexMap<String, usize>, col: u8, starts: &HashSet<usize>, ctx: Ctx) -> (Vec<Site>, Vec<Site>) {
    let sp = v.mk(Node::In("rsp".to_string()));
    let mut c = Col {
        v,
        glob,
        col,
        ctx,
        reg: HashMap::new(),
        mem: HashMap::new(),
        sites: vec![],
        extra: vec![],
        blk: 0,
        sp,
        ncall: 0,
        ents: vec![],
        fst: vec![],
        raised: None,
        reads: HashMap::new(),
    };
    for (k, i) in ins.iter().enumerate() {
        if starts.contains(&k) {
            c.blk = k as i64;
        }
        c.step(k, i, true);
    }
    let reads = c.reads;
    let mut sites = c.sites;
    for s in sites.iter_mut() {
        if let Kind::X87 { form, once: Some(o), .. } = &mut s.kind {
            if reads.get(o).copied().unwrap_or(0) > 1 {
                *form = None;
            }
        }
    }
    (sites, c.extra)
}

/// Global identities of our relocated operands, from the listing text (`DWORD PTR ?gs@@3US@@A+4` -> '?gs@@3US@@A+4',
/// `_tab[eax*4]` -> '_tab'), in operand order; None for an operand without one.
pub fn globals_of_listing(text_ops: &str, ir: bool, mr: bool) -> Option<Vec<Option<String>>> {
    if !(mr || ir) {
        return None;
    }
    let mut out = vec![];
    for o in split_ops(text_ops) {
        let o2 = rx!(r"\b(?:BYTE|WORD|DWORD|QWORD|TBYTE|FWORD|XMMWORD|MMWORD|OWORD)\s+PTR\s+").replace_all(o.trim(), "").into_owned();
        let o2 = rx!(r"^[cdefgs]s:").replace(&o2, "").into_owned();
        let o2 = rx!(r"^(?:OFFSET\s+)?(?:FLAT:)?").replace(&o2, "").into_owned();
        let m = rx!(r"^([A-Za-z_?@$.][\w?@$.]*)((?:\s*[+-]\s*\d+)?)").captures(&o2);
        match m {
            Some(m) if !rx!(r"^\w+\$(?:\d+\$)?$").is_match(&m[1]) && !is_reg_name(&m[1].to_lowercase()) && !m[1].contains('[') => {
                let end = m.get(0).unwrap().end();
                if rx!(r"^\s*\[").is_match(&o2[end..]) && m[1].ends_with('$') {
                    out.push(None);
                    continue;
                }
                let tail: String = m[2].chars().filter(|c| !c.is_whitespace()).collect();
                out.push(Some(format!("{}{}", &m[1], tail)));
            }
            _ => out.push(None),
        }
    }
    Some(out)
}
