//! c2's IL as c2trace.dll prints it (tools/c2trace_dll.c `dumpil`, `dumpilx`; docs/c2/il_tuple.md, tracer.md `il`): one
//! `Line` per `T ` line of a trace log, each kind of line its own type.
//!
//!   B <bb>                          `Line::Block`      a basic block starts
//!   L <tuple> [name]                `Line::Label`
//!   P <tuple> <opcode> <word> [name] `Line::Marker`    a tuple that is no instruction (OPENTRY, OPBLKSTART ..)
//!   I <tuple> <opcode> <line> <len> | dsts <- srcs [->] [ ; notes]   `Line::Instr`
//!   C <switch> <low> <high> L<label> `Line::Case`      one case of the OPSWITCH before it
//!   A <line>                        `Line::Unwind`     a line of the unwind action of the OPPUSHSTATE before it
//!   K, R, S, N, D                   raw words a second compile asks for (C2TRACE_ILRAW, ILSYMW, ILNUM, CASEDBG)
//!   P next|map|psp|ovl|bv|set       `Line::Alias`      the alias data (C2TRACE_PASDUMP)
//!
//! (`T X ..` and `T G ..` are no IL: the register reports' views of FPColor and Globregs.)
//!
//! `Line::parse(text, arch)` reads one line, `Display` writes it back as it was; `{:#}` writes float constants in
//! their shortest spelling (`0.10000000149011612(0.1f)`). A `Stream` is one dump: the function's lines at one pass,
//! with its blocks.
//!
//! What the text leaves open: the dump prints names without a mark, so a user variable of an undecorated build named
//! `t5` reads as temporary 5, and one named `eax` as the register.

use std::fmt;
use std::sync::Arc;

/// Which back end wrote the dump: it decides which names are registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Arch {
    X86,
    X64,
    Ppc,
}

impl Arch {
    pub fn of(b: &c2core::Build) -> Arch {
        match b.get("arch").and_then(|a| a.as_str()) {
            Some("x64") => Arch::X64,
            Some(a) if a.starts_with("ppc") => Arch::Ppc,
            _ if b.name.ends_with("-xbox360") => Arch::Ppc,
            _ => Arch::X86,
        }
    }
}

/// The address of a tuple: what names it within one compile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TupleId(pub u32);

/// The address of a basic block's BB record (0: the tuples after the last block).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlockId(pub u32);

/// The address of a back-end SYM record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SymId(pub u32);

macro_rules! hex_id {
    ($($t:ident),*) => {$(
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "{:x}", self.0)
            }
        }
    )*};
}
hex_id!(TupleId, BlockId, SymId);

/// A name of the compiled program (or a machine mnemonic), cheap to clone.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name(Arc<str>);

impl Name {
    pub fn new(s: &str) -> Name {
        Name(Arc::from(s))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A type word (+0x0a of a tuple): the size in its low 12 bits, the class above them. The class numbers are the
/// build's own (floats: 5 on 14.00 / 15.00, 4 on 13.x).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TypeWord(pub u16);

impl TypeWord {
    pub fn size(self) -> u16 {
        self.0 & 0xfff
    }
    pub fn class(self) -> u8 {
        (self.0 >> 12) as u8
    }
}

/// A line that is no IL line of a form the DLL writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IlError {
    pub line: String,
    pub why: &'static str,
}

impl fmt::Display for IlError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "IL line `{}`: {}", self.line, self.why)
    }
}

impl std::error::Error for IlError {}

type Parsed<T> = Result<T, &'static str>;

fn hex32(s: &str) -> Parsed<u32> {
    u32::from_str_radix(s, 16).map_err(|_| "a hex number was expected")
}

fn dec<T: std::str::FromStr>(s: &str) -> Parsed<T> {
    s.parse().map_err(|_| "a decimal number was expected")
}

/// `prefix` followed by a decimal number: t12, pas-1.
fn numbered(s: &str, prefix: &str) -> Option<i32> {
    let d = s.strip_prefix(prefix)?;
    if d.starts_with('+') { None } else { d.parse().ok() }
}

fn label_ref(s: &str) -> Option<TupleId> {
    let h = s.strip_prefix('L')?;
    if h.is_empty() || h.len() > 8 || !h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    hex32(h).ok().map(TupleId)
}

// ------------------------------------------------------------------------------------------------ opcodes

macro_rules! il_ops {
    ($($v:ident $n:literal,)*) => {
        /// The IL opcodes (docs/c2/il_tuple.md 7; one list for every build, the numbers are each build's own).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum IlOp { $($v,)* }
        impl IlOp {
            pub fn name(self) -> &'static str {
                match self { $(IlOp::$v => $n,)* }
            }
            pub fn from_name(s: &str) -> Option<IlOp> {
                match s { $($n => Some(IlOp::$v),)* _ => None }
            }
        }
    };
}
il_ops! {
    Illegal "OPILLEGAL", Iconst "OPICONST", Sconst "OPSCONST", Fconst "OPFCONST", Text "OPTEXT", Reg "OPREG",
    Local "OPLOCAL", Global "OPGLOBAL", Based "OPBASED", Indexed "OPINDEXED", Localscaled "OPLOCALSCALED",
    Scaled "OPSCALED", Symoff "OPSYMOFF", Symseg "OPSYMSEG", Segoff "OPSEGOFF", External "OPEXTERNAL",
    Internal "OPINTERNAL", Laboff "OPLABOFF", Pcrel "OPPCREL", Framesize "OPFRAMESIZE", Regset "OPREGSET",
    Symset "OPSYMSET", Arg "OPARG", Outarg "OPOUTARG", Mgdconvert "OPMGDCONVERT", Assign "OPASSIGN",
    Volatileassign "OPVOLATILEASSIGN", Load "OPLOAD", Store "OPSTORE", Convert "OPCONVERT", Not "OPNOT", Neg "OPNEG",
    Paren "OPPAREN", Enterload "OPENTERLOAD", Exitsave "OPEXITSAVE", Hash "OPHASH", Hardintrin "OPHARDINTRIN",
    Ovcheck "OPOVCHECK", Ovconvert "OPOVCONVERT", Lea "OPLEA", LeaLab "OPLEA_LAB", Mbarg "OPMBARG",
    Mbassign "OPMBASSIGN", Mboutarg "OPMBOUTARG", Mbvolatileassign "OPMBVOLATILEASSIGN", Ret "OPRET", Phi "OPPHI",
    Rho "OPRHO", Inlineargs "OPINLINEARGS", Add "OPADD", Sub "OPSUB", Mul "OPMUL", Mulhi "OPMULHI", Shl "OPSHL",
    And "OPAND", Or "OPOR", Xor "OPXOR", Div "OPDIV", Rem "OPREM", Divrem "OPDIVREM", Shr "OPSHR",
    Rngcheck "OPRNGCHECK", Ivadd "OPIVADD", Ivsub "OPIVSUB", Ivmul "OPIVMUL", Ivconvert "OPIVCONVERT", Cmp "OPCMP",
    Eq "OPEQ", Ne "OPNE", Lt "OPLT", Gt "OPGT", Le "OPLE", Ge "OPGE", Spadjust "OPSPADJUST", Call "OPCALL",
    Branch "OPBRANCH", Goto "OPGOTO", Catchret "OPCATCHRET", Finallycall "OPFINALLYCALL", Finallyret "OPFINALLYRET",
    Scopegoto "OPSCOPEGOTO", Scopeexitgoto "OPSCOPEEXITGOTO", Onerror "OPONERROR", Exitgoto "OPEXITGOTO",
    Leave "OPLEAVE", Switch "OPSWITCH", Scopeexit "OPSCOPEEXIT", Question "OPQUESTION", Intrinsic "OPINTRINSIC",
    Tuplist "OPTUPLIST", Asm "OPASM", Try "OPTRY", Tryend "OPTRYEND", Finally "OPFINALLY", Finallyend "OPFINALLYEND",
    Except "OPEXCEPT", Exceptend "OPEXCEPTEND", Filterstart "OPFILTERSTART", Filter "OPFILTER",
    Filterend "OPFILTEREND", Killregs "OPKILLREGS", Sideeffect "OPSIDEEFFECT", Scopeindex "OPSCOPEINDEX",
    Pushstate "OPPUSHSTATE", Popstate "OPPOPSTATE", Dtoraction "OPDTORACTION", Dtorend "OPDTOREND", Ehtry "OPEHTRY",
    Catch "OPCATCH", Ehendtry "OPEHENDTRY", Ehret "OPEHRET", Newstate "OPNEWSTATE", Setstate "OPSETSTATE",
    Argplace "OPARGPLACE", Corthrow "OPCORTHROW", Correthrow "OPCORRETHROW", Ehfinally "OPEHFINALLY",
    Ehfinallyend "OPEHFINALLYEND", Comobject "OPCOMOBJECT", Ehendcatch "OPEHENDCATCH", Fault "OPFAULT",
    Ehfault "OPEHFAULT", Ehfaultend "OPEHFAULTEND", Assume "OPASSUME", Assumeexpr "OPASSUMEEXPR", Probe "OPPROBE",
    Label "OPLABEL", Block "OPBLOCK", Entry "OPENTRY", Exit "OPEXIT", Splitpoint "OPSPLITPOINT",
    Prologend "OPPROLOGEND", Ehprologstart "OPEHPROLOGSTART", Epilogstart "OPEPILOGSTART", Blkstart "OPBLKSTART",
    Blkend "OPBLKEND", Inline "OPINLINE", Interlock "OPINTERLOCK", Aligncode "OPALIGNCODE",
    Emptyblock "OPEMPTYBLOCK", Userlabel "OPUSERLABEL", Segment "OPSEGMENT", Statement "OPSTATEMENT",
    Userstatement "OPUSERSTATEMENT", Deadcatchret "OPDEADCATCHRET", Inlinestart "OPINLINESTART",
    Inlineend "OPINLINEEND", Pogoprologend "OPPOGOPROLOGEND", Region "OPREGION",
    Exceptcodewarnoffstart "OPEXCEPTCODEWARNOFFSTART", Exceptcodewarnoffend "OPEXCEPTCODEWARNOFFEND",
    OmpSecstart "OPOMP_SECSTART", OmpSingle "OPOMP_SINGLE", OmpBarrier "OPOMP_BARRIER", OmpMaster "OPOMP_MASTER",
    OmpOrdered "OPOMP_ORDERED", OmpLastprivate "OPOMP_LASTPRIVATE", OmpCopyin "OPOMP_COPYIN",
    MsilDanglingcodeStart "OPMSIL_DANGLINGCODE_START", MsilDanglingcodeEnd "OPMSIL_DANGLINGCODE_END",
    Loopbranch "OPLOOPBRANCH",
}

/// What a tuple does: an IL opcode before Lower's work on it, a machine instruction after.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Opcode {
    Il(IlOp),
    /// An IL opcode the build's table names with a `?`: its number is not confirmed for that build.
    IlGuess(IlOp),
    Machine(Name),
    /// `op<number>`: the build's table has no name for it.
    Number(u32),
}

impl Opcode {
    pub fn parse(s: &str) -> Opcode {
        if let Some(op) = IlOp::from_name(s) {
            return Opcode::Il(op);
        }
        if let Some(op) = s.strip_suffix('?').and_then(IlOp::from_name) {
            return Opcode::IlGuess(op);
        }
        match s.strip_prefix("op").and_then(|h| u32::from_str_radix(h, 16).ok().filter(|n| format!("{:x}", n) == h)) {
            Some(n) => Opcode::Number(n),
            None => Opcode::Machine(Name::new(s)),
        }
    }
    pub fn il(&self) -> Option<IlOp> {
        match self {
            Opcode::Il(op) | Opcode::IlGuess(op) => Some(*op),
            Opcode::Machine(_) | Opcode::Number(_) => None,
        }
    }
    pub fn machine(&self) -> Option<&str> {
        match self {
            Opcode::Machine(n) => Some(n.as_str()),
            Opcode::Il(_) | Opcode::IlGuess(_) | Opcode::Number(_) => None,
        }
    }
    pub fn is_call(&self) -> bool {
        self.il() == Some(IlOp::Call) || self.machine().is_some_and(|m| m.contains("call"))
    }
    /// A conditional branch (IL or machine).
    pub fn is_jcc(&self) -> bool {
        self.il() == Some(IlOp::Branch) || self.machine().is_some_and(|m| m.contains("jcc"))
    }
}

impl fmt::Display for Opcode {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Opcode::Il(op) => f.write_str(op.name()),
            Opcode::IlGuess(op) => write!(f, "{}?", op.name()),
            Opcode::Machine(n) => write!(f, "{}", n),
            Opcode::Number(n) => write!(f, "op{:x}", n),
        }
    }
}

// ------------------------------------------------------------------------------------------------ registers

/// The eight x86 general registers in c2's (the encoding's) order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Gpr {
    Ax,
    Cx,
    Dx,
    Bx,
    Sp,
    Bp,
    Si,
    Di,
}

/// Which part of a general register an operand names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Part {
    Low8,
    High8,
    Word,
    Dword,
    Full64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VecWidth {
    Xmm,
    Ymm,
    Zmm,
}

/// A machine register as c2's register name table spells it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Reg {
    Gpr(Gpr, Part),
    /// r8 .. r15 of x64 (with their d / w / b parts), r0 .. r31 of PowerPC.
    Numbered(u8, Part),
    /// ST(n): a place on the x87 stack.
    St(u8),
    /// GF<n>: c2's flat x87 register before the stack mapping, with the suffix of a narrower view (`GF2f`).
    Gf(u8, Option<char>),
    Mmx(u8),
    /// An SSE / AVX register: the prefix of its view (d, f, i), width, number, and lane suffix (l, s, h, W).
    Vec { view: Option<char>, width: VecWidth, num: u8, lane: Option<char> },
    /// The flags: `cc`, or some of them (`cc_zf`, `cc_soz`).
    Flags(Option<Name>),
    /// PowerPC fp0 .. fp31.
    Fp(u8),
    /// PowerPC vr0 .. vr127.
    Vmx(u8),
    /// cr<n>: PowerPC condition field, x86 control register.
    Cr(u8),
    /// Any other register of the build's name table (segment, debug, ctr, lr, noreg ..).
    Special(Name),
}

const GPR_STEM: [&str; 8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
const GPR_LOW: [&str; 8] = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"];
const GPR_HIGH: [&str; 4] = ["ah", "ch", "dh", "bh"];
const GPRS: [Gpr; 8] = [Gpr::Ax, Gpr::Cx, Gpr::Dx, Gpr::Bx, Gpr::Sp, Gpr::Bp, Gpr::Si, Gpr::Di];

impl Reg {
    /// The register `s` names on `arch`, or None: a symbol of the program.
    pub fn parse(s: &str, arch: Arch) -> Option<Reg> {
        let num = |t: &str, max: u8| -> Option<u8> {
            if t.is_empty() || t.len() > 3 || !t.bytes().all(|c| c.is_ascii_digit()) || t.len() > 1 && t.starts_with('0') {
                return None;
            }
            t.parse().ok().filter(|n| *n <= max)
        };
        if let Some(r) = s.strip_prefix("cc") {
            return match r.strip_prefix('_') {
                Some(w) if !w.is_empty() => Some(Reg::Flags(Some(Name::new(w)))),
                None if r.is_empty() => Some(Reg::Flags(None)),
                _ => None,
            };
        }
        if let Some(n) = s.strip_prefix("cr").and_then(|t| num(t, 15)) {
            return Some(Reg::Cr(n));
        }
        if arch == Arch::Ppc {
            if let Some(n) = s.strip_prefix('r').and_then(|t| num(t, 31)) {
                return Some(Reg::Numbered(n, Part::Full64));
            }
            if let Some(n) = s.strip_prefix("fp").and_then(|t| num(t, 31)) {
                return Some(Reg::Fp(n));
            }
            if let Some(n) = s.strip_prefix("vr").and_then(|t| num(t, 127)) {
                return Some(Reg::Vmx(n));
            }
            return matches!(s, "ctr" | "lr" | "xer" | "noreg").then(|| Reg::Special(Name::new(s)));
        }
        let x64 = arch == Arch::X64;
        let stem = |t: &str| GPR_STEM.iter().position(|x| *x == t).map(|k| GPRS[k]);
        if let Some(k) = GPR_LOW.iter().position(|x| *x == s).filter(|k| *k < 4 || x64) {
            return Some(Reg::Gpr(GPRS[k], Part::Low8));
        }
        if let Some(k) = GPR_HIGH.iter().position(|x| *x == s) {
            return Some(Reg::Gpr(GPRS[k], Part::High8));
        }
        if let Some(g) = stem(s) {
            return Some(Reg::Gpr(g, Part::Word));
        }
        if let Some(g) = s.strip_prefix('e').and_then(stem) {
            return Some(Reg::Gpr(g, Part::Dword));
        }
        if x64 {
            if let Some(g) = s.strip_prefix('r').and_then(stem) {
                return Some(Reg::Gpr(g, Part::Full64));
            }
            if let Some(t) = s.strip_prefix('r') {
                let (t, part) = match t.as_bytes().last() {
                    Some(b'd') => (&t[..t.len() - 1], Part::Dword),
                    Some(b'w') => (&t[..t.len() - 1], Part::Word),
                    Some(b'b') => (&t[..t.len() - 1], Part::Low8),
                    _ => (t, Part::Full64),
                };
                if let Some(n) = num(t, 15).filter(|n| *n >= 8) {
                    return Some(Reg::Numbered(n, part));
                }
            }
        }
        if let Some(n) = s.strip_prefix("ST(").and_then(|t| t.strip_suffix(')')).and_then(|t| num(t, 7)) {
            return Some(Reg::St(n));
        }
        if let Some(t) = s.strip_prefix("GF") {
            let (t, suffix) = split_suffix(t);
            return num(t, 7).map(|n| Reg::Gf(n, suffix));
        }
        if let Some(n) = s.strip_prefix("mm").and_then(|t| num(t, 7)) {
            return Some(Reg::Mmx(n));
        }
        let (view, t) = match s.as_bytes().first() {
            Some(c @ (b'd' | b'f' | b'i')) if s[1..].contains("mm") => (Some(*c as char), &s[1..]),
            _ => (None, s),
        };
        for (p, width) in [("xmm", VecWidth::Xmm), ("ymm", VecWidth::Ymm), ("zmm", VecWidth::Zmm)] {
            if let Some(t) = t.strip_prefix(p) {
                let (t, lane) = split_suffix(t);
                return num(t, 31).map(|num| Reg::Vec { view, width, num, lane });
            }
        }
        matches!(s, "noreg" | "fcc" | "es" | "cs" | "ss" | "ds" | "fs" | "gs").then(|| Reg::Special(Name::new(s)))
    }

    /// The register before a `=` (`reg=value`): there it is one whatever its name.
    fn assigned(s: &str, arch: Arch) -> Reg {
        Reg::parse(s, arch).unwrap_or_else(|| Reg::Special(Name::new(s)))
    }

    /// A general register, whole or part.
    pub fn is_general(&self) -> bool {
        matches!(self, Reg::Gpr(..) | Reg::Numbered(..))
    }

    pub fn is_stack_pointer(&self) -> bool {
        matches!(self, Reg::Gpr(Gpr::Sp, Part::Dword | Part::Full64))
    }
}

fn split_suffix(t: &str) -> (&str, Option<char>) {
    match t.chars().last() {
        Some(c) if c.is_ascii_alphabetic() => (&t[..t.len() - 1], Some(c)),
        _ => (t, None),
    }
}

impl fmt::Display for Reg {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Reg::Gpr(g, p) => {
                let k = *g as usize;
                match p {
                    Part::Low8 => f.write_str(GPR_LOW[k]),
                    Part::High8 => f.write_str(GPR_HIGH.get(k).unwrap_or(&"?")),
                    Part::Word => f.write_str(GPR_STEM[k]),
                    Part::Dword => write!(f, "e{}", GPR_STEM[k]),
                    Part::Full64 => write!(f, "r{}", GPR_STEM[k]),
                }
            }
            Reg::Numbered(n, p) => write!(f, "r{}{}", n, match p {
                Part::Low8 | Part::High8 => "b",
                Part::Word => "w",
                Part::Dword => "d",
                Part::Full64 => "",
            }),
            Reg::St(n) => write!(f, "ST({})", n),
            Reg::Gf(n, s) => write!(f, "GF{}{}", n, s.map(String::from).unwrap_or_default()),
            Reg::Mmx(n) => write!(f, "mm{}", n),
            Reg::Vec { view, width, num, lane } => write!(f, "{}{}{}{}", view.map(String::from).unwrap_or_default(), match width {
                VecWidth::Xmm => "xmm",
                VecWidth::Ymm => "ymm",
                VecWidth::Zmm => "zmm",
            }, num, lane.map(String::from).unwrap_or_default()),
            Reg::Flags(None) => f.write_str("cc"),
            Reg::Flags(Some(w)) => write!(f, "cc_{}", w),
            Reg::Fp(n) => write!(f, "fp{}", n),
            Reg::Vmx(n) => write!(f, "vr{}", n),
            Reg::Cr(n) => write!(f, "cr{}", n),
            Reg::Special(n) => write!(f, "{}", n),
        }
    }
}

// ------------------------------------------------------------------------------------------------ symbols, operands

/// A back-end symbol (SYM) as the dump names it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Sym {
    /// A symbol with a name: a variable, parameter, function, string.
    Named(Name),
    /// t<key>: a temporary.
    Temp(i32),
    /// k<key>: a constant that is a candidate for a register.
    Const(i32),
    /// s<key>: a symbol without a name (a field of a local, a compiler's local).
    Numbered(i32),
    /// ^<symbol>: a symbol that stands for another one (SYM kind 2; None: its other symbol is not set).
    Via(Option<Box<Sym>>),
}

impl Sym {
    pub fn parse(s: &str) -> Sym {
        if let Some(r) = s.strip_prefix('^') {
            return Sym::Via((r != "?").then(|| Box::new(Sym::parse(r))));
        }
        numbered(s, "t").map(Sym::Temp)
            .or_else(|| numbered(s, "k").map(Sym::Const))
            .or_else(|| numbered(s, "s").map(Sym::Numbered))
            .unwrap_or_else(|| Sym::Named(Name::new(s)))
    }
    pub fn name(&self) -> Option<&str> {
        match self {
            Sym::Named(n) => Some(n.as_str()),
            Sym::Temp(_) | Sym::Const(_) | Sym::Numbered(_) | Sym::Via(_) => None,
        }
    }
}

impl fmt::Display for Sym {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Sym::Named(n) => write!(f, "{}", n),
            Sym::Temp(k) => write!(f, "t{}", k),
            Sym::Const(k) => write!(f, "k{}", k),
            Sym::Numbered(k) => write!(f, "s{}", k),
            Sym::Via(Some(s)) => write!(f, "^{}", s),
            Sym::Via(None) => f.write_str("^?"),
        }
    }
}

/// Where a symbol lives (C2TRACE_PASDUMP: `~<kind>.<+5 flags>.<leaf kind>.<frame loc>.<size>.<base>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Home {
    pub kind: u8,
    pub flags: u8,
    pub leaf: u8,
    pub loc: i32,
    pub size: u32,
    pub base: SymId,
}

impl Home {
    fn parse(s: &str) -> Option<Home> {
        let w: Vec<u32> = s.split('.').map(|x| hex32(x).ok()).collect::<Option<_>>()?;
        match w[..] {
            [kind, flags, leaf, loc, size, base] => Some(Home {
                kind: kind as u8, flags: flags as u8, leaf: leaf as u8, loc: loc as i32, size, base: SymId(base),
            }),
            _ => None,
        }
    }
}

impl fmt::Display for Home {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "~{:x}.{:x}.{:x}.{:x}.{:x}.{}", self.kind, self.flags, self.leaf, self.loc, self.size, self.base)
    }
}

/// A memory operand `[sym+base+index*scale+disp]@<points-at set>`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Mem {
    /// The symbol the address is relative to; on x64 also the temporary that names the location's value (loadcse.md).
    pub sym: Option<Sym>,
    pub base: Option<Operand>,
    pub index: Option<(Operand, u32)>,
    pub disp: i32,
    /// The points-at set of the reference (C2TRACE_ILPAS only).
    pub alias_set: Option<u32>,
}

/// What an operand (a leaf tuple) is.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Leaf {
    /// A machine register that stands for itself.
    Reg(Reg),
    /// `eax=t12`: the value t12, allocated to eax.
    Assigned(Reg, Sym),
    /// A value or variable not allocated (yet). `view`: C2TRACE_ILVIEW's `a~b`, a read of a as a view of b.
    Sym { sym: Sym, view: Option<Sym>, home: Option<Home> },
    Int(i32),
    /// A float constant; its value is in the instruction's notes.
    Float,
    Mem(Box<Mem>),
    /// The set of registers a call may change.
    RegSet,
    /// The locations a call or a store may read or write: a points-at set.
    AliasSet(i32),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Operand {
    pub leaf: Leaf,
    pub ty: TypeWord,
}

impl Operand {
    pub fn parse(tok: &str, arch: Arch) -> Parsed<Operand> {
        if tok.starts_with('[') {
            let end = tok.rfind(']').ok_or("a memory operand without its `]`")?;
            let mut mem = Mem::parse(&tok[1..end], arch)?;
            let (at, ty) = tok[end + 1..].split_once(':').ok_or("an operand without its type")?;
            if !at.is_empty() {
                mem.alias_set = Some(hex32(at.strip_prefix('@').ok_or("text after a memory operand")?)?);
            }
            return Ok(Operand { leaf: Leaf::Mem(Box::new(mem)), ty: type_word(ty)? });
        }
        let (t, ty) = tok.rsplit_once(':').ok_or("an operand without its type")?;
        Ok(Operand { leaf: Leaf::parse(t, arch), ty: type_word(ty)? })
    }

    /// The machine register the operand is, if it is one.
    pub fn reg(&self) -> Option<&Reg> {
        match &self.leaf {
            Leaf::Reg(r) | Leaf::Assigned(r, _) => Some(r),
            Leaf::Sym { .. } | Leaf::Int(_) | Leaf::Float | Leaf::Mem(_) | Leaf::RegSet | Leaf::AliasSet(_) => None,
        }
    }

    /// The value or variable the operand is, if it is one.
    pub fn sym(&self) -> Option<&Sym> {
        match &self.leaf {
            Leaf::Assigned(_, s) | Leaf::Sym { sym: s, .. } => Some(s),
            Leaf::Reg(_) | Leaf::Int(_) | Leaf::Float | Leaf::Mem(_) | Leaf::RegSet | Leaf::AliasSet(_) => None,
        }
    }

    pub fn mem(&self) -> Option<&Mem> {
        match &self.leaf {
            Leaf::Mem(m) => Some(m),
            _ => None,
        }
    }

    /// The operand is the same place in memory or the same register: what an instruction writing both would overwrite.
    pub fn same_place(&self, o: &Operand) -> bool {
        match (&self.leaf, &o.leaf) {
            (Leaf::Mem(a), Leaf::Mem(b)) => {
                let part = |x: Option<&Operand>, y: Option<&Operand>| match (x, y) {
                    (Some(x), Some(y)) => x.same_place(y),
                    (None, None) => true,
                    _ => false,
                };
                a.disp == b.disp && a.sym == b.sym && part(a.base.as_ref(), b.base.as_ref())
                    && a.index.as_ref().map(|x| x.1) == b.index.as_ref().map(|x| x.1)
                    && part(a.index.as_ref().map(|x| &x.0), b.index.as_ref().map(|x| &x.0))
            }
            (a, b) => match (self.reg(), o.reg()) {
                (Some(x), Some(y)) => x == y,
                (None, None) => a == b,
                _ => false,
            },
        }
    }

    /// The operand without its type.
    pub fn text(&self) -> String {
        self.leaf.to_string()
    }
}

fn type_word(s: &str) -> Parsed<TypeWord> {
    u16::from_str_radix(s, 16).map(TypeWord).map_err(|_| "a type word was expected")
}

impl fmt::Display for Operand {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}:{:x}", self.leaf, self.ty.0)
    }
}

impl Leaf {
    fn parse(t: &str, arch: Arch) -> Leaf {
        match t {
            "fconst" => return Leaf::Float,
            "regset" => return Leaf::RegSet,
            _ => {}
        }
        if let Some(n) = numbered(t, "pas") {
            return Leaf::AliasSet(n);
        }
        if t.bytes().next().is_some_and(|c| c == b'-' || c.is_ascii_digit()) {
            if let Ok(n) = t.parse() {
                return Leaf::Int(n);
            }
        }
        if let Some((r, s)) = t.split_once('=') {
            return Leaf::Assigned(Reg::assigned(r, arch), Sym::parse(s));
        }
        if let Some(r) = Reg::parse(t, arch) {
            return Leaf::Reg(r);
        }
        match t.split_once('~') {
            Some((s, r)) => match Home::parse(r) {
                Some(h) => Leaf::Sym { sym: Sym::parse(s), view: None, home: Some(h) },
                None => Leaf::Sym { sym: Sym::parse(s), view: Some(Sym::parse(r)), home: None },
            },
            None => Leaf::Sym { sym: Sym::parse(t), view: None, home: None },
        }
    }
}

impl fmt::Display for Leaf {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Leaf::Reg(r) => write!(f, "{}", r),
            Leaf::Assigned(r, s) => write!(f, "{}={}", r, s),
            Leaf::Sym { sym, view, home } => {
                write!(f, "{}", sym)?;
                if let Some(v) = view {
                    write!(f, "~{}", v)?;
                }
                home.map_or(Ok(()), |h| write!(f, "{}", h))
            }
            Leaf::Int(n) => write!(f, "{}", n),
            Leaf::Float => f.write_str("fconst"),
            Leaf::Mem(m) => write!(f, "{}", m),
            Leaf::RegSet => f.write_str("regset"),
            Leaf::AliasSet(n) => write!(f, "pas{}", n),
        }
    }
}

impl Mem {
    /// The text between the brackets: `sym+base:ty+index:ty*scale+disp`, each part but the last optional.
    fn parse(s: &str, arch: Arch) -> Parsed<Mem> {
        let mut parts = split_level(s, '+');
        let disp = dec(parts.pop().unwrap_or(""))?;
        let mut m = Mem { sym: None, base: None, index: None, disp, alias_set: None };
        for p in parts {
            if !p.contains(':') {
                m.sym = Some(Sym::parse(p));
            } else if let Some((o, k)) = p.rsplit_once('*').filter(|(_, k)| k.bytes().all(|c| c.is_ascii_digit())) {
                m.index = Some((Operand::parse(o, arch)?, dec(k)?));
            } else {
                m.base = Some(Operand::parse(p, arch)?);
            }
        }
        Ok(m)
    }

    /// The registers and values of the address: base, then index.
    pub fn address(&self) -> impl Iterator<Item = &Operand> {
        self.base.iter().chain(self.index.iter().map(|x| &x.0))
    }
}

impl fmt::Display for Mem {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("[")?;
        if let Some(s) = &self.sym {
            write!(f, "{}+", s)?;
        }
        if let Some(b) = &self.base {
            write!(f, "{}+", b)?;
        }
        if let Some((i, k)) = &self.index {
            write!(f, "{}*{}+", i, k)?;
        }
        write!(f, "{}]", self.disp)?;
        self.alias_set.map_or(Ok(()), |a| write!(f, "@{:x}", a))
    }
}

/// `s` cut at each `sep` outside brackets; empty parts are left out.
fn split_level(s: &str, sep: char) -> Vec<&str> {
    let (mut out, mut lvl, mut from) = (vec![], 0i32, 0);
    for (k, c) in s.char_indices() {
        match c {
            '[' => lvl += 1,
            ']' => lvl -= 1,
            _ if c == sep && lvl == 0 => {
                out.push(&s[from..k]);
                from = k + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&s[from..]);
    out.retain(|x| !x.is_empty());
    out
}

// ------------------------------------------------------------------------------------------------ instruction notes

/// The condition of a branch or an OPQUESTION.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cond {
    None,
    E,
    Ne,
    L,
    G,
    Le,
    Ge,
    B,
    A,
    Be,
    Ae,
    S,
    Ns,
    P,
    Np,
    O,
    No,
}

const CONDS: [(Cond, &str); 17] = [
    (Cond::None, "0"), (Cond::E, "e"), (Cond::Ne, "ne"), (Cond::L, "l"), (Cond::G, "g"), (Cond::Le, "le"), (Cond::Ge, "ge"),
    (Cond::B, "b"), (Cond::A, "a"), (Cond::Be, "be"), (Cond::Ae, "ae"), (Cond::S, "s"), (Cond::Ns, "ns"), (Cond::P, "p"),
    (Cond::Np, "np"), (Cond::O, "o"), (Cond::No, "no"),
];

impl Cond {
    pub fn name(self) -> &'static str {
        CONDS[self as usize].1
    }
    pub fn parse(s: &str) -> Option<Cond> {
        CONDS.iter().find(|x| x.1 == s).map(|x| x.0)
    }
    /// The condition that holds when this one does not (il_tuple.md 6.4, TupCCInverse).
    pub fn inverse(self) -> Cond {
        use Cond::*;
        match self {
            None => None,
            E => Ne,
            Ne => E,
            L => Ge,
            Ge => L,
            G => Le,
            Le => G,
            B => Ae,
            Ae => B,
            A => Be,
            Be => A,
            S => Ns,
            Ns => S,
            P => Np,
            Np => P,
            O => No,
            No => O,
        }
    }
}

/// A float constant as the DLL prints it (17 digits; `1.#INF` and the like for what is no number).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FloatConst(Name);

impl FloatConst {
    pub fn value(&self) -> Option<f64> {
        self.0.as_str().parse().ok()
    }
    /// The shortest text of the value, with the float literal when it is exactly a float: 0.10000000149011612(0.1f).
    pub fn short(&self) -> String {
        let Some(v) = self.value() else { return self.0.to_string() };
        let mut s = shortest(v);
        if v.is_finite() && (v as f32) as f64 == v {
            let e = format!("{:e}", v as f32);              // the shortest digits that read back as this float
            if e.parse::<f64>().ok() != Some(v) {
                s += &format!("({}f)", general(&e));
            }
        }
        s
    }
}

/// The shortest text that reads back as `v`, in Python's repr() layout.
fn shortest(v: f64) -> String {
    if !v.is_finite() {
        return if v.is_nan() { "nan" } else if v < 0.0 { "-inf" } else { "inf" }.to_string();
    }
    let e = format!("{:e}", v);
    let x: i32 = e.split_once('e').and_then(|p| p.1.parse().ok()).unwrap_or(0);
    if (-4..16).contains(&x) { format!("{:?}", v) } else { general(&e) }
}

/// `1.5e-7` as C's %g lays the same digits out: 1.5e-07; plain digits for the exponents -4 up to the digit count.
fn general(e: &str) -> String {
    let (m, x) = e.split_once('e').unwrap_or((e, "0"));
    let x: i32 = x.parse().unwrap_or(0);
    let digits = m.bytes().filter(|c| c.is_ascii_digit()).count() as i32;
    if x < -4 || x >= digits {
        return format!("{}e{}{:02}", m, if x < 0 { '-' } else { '+' }, x.abs());
    }
    format!("{}", e.parse::<f64>().unwrap_or(0.0))
}

/// What the dump says about one operand after the ` ; `.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum OperandNote {
    /// `&`: the operand is the address of the printed symbol or memory expression.
    Address,
    /// The code address of a label: a branch's target.
    Label(TupleId),
    /// The code address of a function: a call's target, `&f`.
    Function(Name),
    Float(FloatConst),
    /// `?`: the name could not be read.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Side {
    Src,
    Dst,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OperandRef {
    pub side: Side,
    pub index: usize,
    pub note: OperandNote,
}

/// The state an EH record leads to: its number, the state it unwinds to, its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EhInfo {
    pub state: i32,
    pub to: i32,
    pub kind: u8,
}

/// The first words of the EH record of an OPPUSHSTATE .. OPSETSTATE tuple.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EhRecord {
    /// OPPUSHSTATE.
    Push { flags: u32 },
    /// OPPOPSTATE, OPDTORACTION: how many states.
    Count { n: i32, flags: u32 },
    /// OPNEWSTATE. `next`: the state of the record's second ehinfo.
    NewState { flag: u32, next: Option<i32> },
    /// OPCATCH as the reader makes it: the catch object and the type descriptor (names, or addresses in hex).
    Catch { object: Name, ty: Name, flags: u32 },
    Words([u32; 3]),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EhNote {
    pub record: EhRecord,
    pub info: Option<EhInfo>,
    /// The address of the OPEHTRY's record.
    pub try_record: Option<u32>,
}

/// An OPSWITCH's default label and number of cases.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SwitchNote {
    pub default: TupleId,
    pub cases: u32,
}

/// What the extended dump adds to an instruction after ` ; `.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Notes {
    pub cond: Option<Cond>,
    /// OPINTRINSIC's number.
    pub intrinsic: Option<u16>,
    pub operands: Vec<OperandRef>,
    pub switch: Option<SwitchNote>,
    pub eh: Option<EhNote>,
}

impl Notes {
    fn parse(s: &str, call: bool) -> Parsed<Notes> {
        let mut n = Notes::default();
        let (s, eh) = match s.find("eh{") {
            Some(k) if k == 0 || s.as_bytes()[k - 1] == b' ' => (&s[..k], Some(&s[k + 3..])),
            _ => (s, None),
        };
        if let Some(e) = eh {
            n.eh = Some(EhNote::parse(e.trim_end().strip_suffix('}').ok_or("an eh{ note without its `}`")?)?);
        }
        let mut default = None;
        for t in split_level(s, ' ') {
            let (k, v) = t.split_once('=').ok_or("a note without a `=`")?;
            match k {
                "cc" => n.cond = Some(Cond::parse(v).ok_or("an unknown condition")?),
                "intrin" => n.intrinsic = Some(dec(v)?),
                "default" => default = Some(label_ref(v).ok_or("a label was expected")?),
                "cases" => n.switch = Some(SwitchNote { default: default.ok_or("cases= without default=")?, cases: dec(v)? }),
                _ => {
                    let side = match k.as_bytes().first() {
                        Some(b's') => Side::Src,
                        Some(b'd') => Side::Dst,
                        _ => return Err("an unknown note"),
                    };
                    let note = match v {
                        "&" => OperandNote::Address,
                        "?" => OperandNote::Unknown,
                        _ => match label_ref(v).filter(|_| !call) {
                            Some(l) => OperandNote::Label(l),
                            None if v.starts_with(|c: char| c == '-' || c.is_ascii_digit()) || v.starts_with("raw[") =>
                                OperandNote::Float(FloatConst(Name::new(v))),
                            None => OperandNote::Function(Name::new(v)),
                        },
                    };
                    n.operands.push(OperandRef { side, index: dec(&k[1..])?, note });
                }
            }
        }
        Ok(n)
    }

    pub fn is_empty(&self) -> bool {
        self.cond.is_none() && self.intrinsic.is_none() && self.operands.is_empty() && self.switch.is_none() && self.eh.is_none()
    }

    pub fn of(&self, side: Side, index: usize) -> Option<&OperandNote> {
        self.operands.iter().find(|o| o.side == side && o.index == index).map(|o| &o.note)
    }
}

impl fmt::Display for Notes {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut sep = "";
        if let Some(c) = self.cond {
            write!(f, "cc={}", c.name())?;
            sep = " ";
        }
        if let Some(i) = self.intrinsic {
            write!(f, "{}intrin={}", sep, i)?;
            sep = " ";
        }
        for o in &self.operands {
            write!(f, "{}{}{}=", sep, match o.side {
                Side::Src => 's',
                Side::Dst => 'd',
            }, o.index)?;
            sep = " ";
            match &o.note {
                OperandNote::Address => f.write_str("&")?,
                OperandNote::Label(l) => write!(f, "L{}", l)?,
                OperandNote::Function(n) => write!(f, "{}", n)?,
                OperandNote::Float(c) if f.alternate() => f.write_str(&c.short())?,
                OperandNote::Float(c) => write!(f, "{}", c.0)?,
                OperandNote::Unknown => f.write_str("?")?,
            }
        }
        if let Some(s) = self.switch {
            write!(f, "{}default=L{} cases={}", sep, s.default, s.cases)?;
            sep = " ";
        }
        self.eh.as_ref().map_or(Ok(()), |e| write!(f, "{}{}", sep, e))
    }
}

impl EhNote {
    fn parse(s: &str) -> Parsed<EhNote> {
        let kv: Vec<(&str, &str)> = s.split(' ').filter(|x| !x.is_empty()).map(|t| t.split_once('=').ok_or("an EH field without a `=`"))
            .collect::<Parsed<_>>()?;
        let get = |k: &str| kv.iter().find(|x| x.0 == k).map(|x| x.1);
        let hex = |k: &str| get(k).map(hex32).transpose();
        let num = |k: &str| get(k).map(dec::<i32>).transpose();
        let need = |v: Option<u32>| v.ok_or("an EH record without its flags");
        let record = if let Some(w) = get("w") {
            let w: Vec<u32> = w.split(',').map(hex32).collect::<Parsed<_>>()?;
            EhRecord::Words(w.try_into().map_err(|_| "an EH record has three words")?)
        } else if let Some(flag) = hex("flag")? {
            EhRecord::NewState { flag, next: num("next")? }
        } else if let (Some(o), Some(t)) = (get("obj"), get("type")) {
            EhRecord::Catch { object: Name::new(o), ty: Name::new(t), flags: need(hex("fl")?)? }
        } else if let Some(n) = num("n")? {
            EhRecord::Count { n, flags: need(hex("fl")?)? }
        } else {
            EhRecord::Push { flags: need(hex("fl")?)? }
        };
        let info = match (num("state")?, num("to")?, get("kind").map(dec::<u8>).transpose()?) {
            (Some(state), Some(to), Some(kind)) => Some(EhInfo { state, to, kind }),
            _ => None,
        };
        Ok(EhNote { record, info, try_record: hex("try")? })
    }
}

impl fmt::Display for EhNote {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut next = None;
        match &self.record {
            EhRecord::Push { flags } => write!(f, "eh{{fl={:x}", flags)?,
            EhRecord::Count { n, flags } => write!(f, "eh{{n={} fl={:x}", n, flags)?,
            EhRecord::NewState { flag, next: x } => {
                next = *x;
                write!(f, "eh{{flag={:x}", flag)?
            }
            EhRecord::Catch { object, ty, flags } => write!(f, "eh{{obj={} type={} fl={:x}", object, ty, flags)?,
            EhRecord::Words([a, b, c]) => write!(f, "eh{{w={:x},{:x},{:x}", a, b, c)?,
        }
        if let Some(i) = self.info {
            write!(f, " state={} to={} kind={}", i.state, i.to, i.kind)?;
        }
        if let Some(n) = next {
            write!(f, " next={}", n)?;
        }
        if let Some(t) = self.try_record {
            write!(f, " try={:x}", t)?;
        }
        f.write_str("}")
    }
}

// ------------------------------------------------------------------------------------------------ lines

/// An instruction tuple.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Instr {
    pub tuple: TupleId,
    pub op: Opcode,
    /// The source line, counted from the function's first.
    pub line: u16,
    /// A sequence number in the early passes; the encoded length once EncSetOffsets has run.
    pub len: u8,
    pub dsts: Vec<Operand>,
    pub srcs: Vec<Operand>,
    /// `->`: a branch whose first source is a code address.
    pub to_code: bool,
    pub notes: Notes,
}

impl Instr {
    /// The label tuple a branch goes to.
    pub fn target(&self) -> Option<TupleId> {
        if let Some(OperandNote::Label(l)) = self.notes.of(Side::Src, 0) {
            return Some(*l);
        }
        // the plain dump of a build with `fename`: the operand itself is printed as the label
        self.srcs.first().filter(|_| self.to_code).and_then(|o| o.sym()).and_then(Sym::name).and_then(label_ref)
    }

    /// The function a direct call (or tail jump) goes to.
    pub fn callee(&self) -> Option<&str> {
        match self.notes.of(Side::Src, 0) {
            Some(OperandNote::Function(n)) => Some(n.as_str()),
            _ => None,
        }
    }

    /// The part between `|` and the notes: `dsts <- srcs`.
    pub fn operands(&self) -> String {
        let mut s = String::new();
        for o in &self.dsts {
            s += &format!("{} ", o);
        }
        s += "<-";
        for o in &self.srcs {
            s += &format!(" {}", o);
        }
        if self.to_code {
            s += " ->";
        }
        s
    }
}

impl fmt::Display for Instr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "I {} {} {} {} | {}", self.tuple, self.op, self.line, self.len, self.operands())?;
        if self.notes.is_empty() {
            Ok(())
        } else if f.alternate() {
            write!(f, " ; {:#}", self.notes)
        } else {
            write!(f, " ; {}", self.notes)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Label {
    pub tuple: TupleId,
    /// User labels (`$out`) and EH funclets (`__catch$f$0`) have one.
    pub name: Option<Name>,
}

/// A tuple that is no instruction: entry, exit, a scope's start or end, a user label.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Marker {
    pub tuple: TupleId,
    pub op: Opcode,
    /// Its +0x20 word: a matching OPBLKSTART / OPBLKEND pair carries the same one.
    pub word: u32,
    pub name: Option<Name>,
}

/// The selector values low..=high of `switch` go to `label`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Case {
    pub switch: TupleId,
    pub low: i32,
    pub high: i32,
    pub label: TupleId,
}

/// A symbol in the alias dump: `<sym>/<kind>/<+5>:<name>[~home]`; a set that holds others lists them.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AliasMember {
    pub sym: SymId,
    pub kind: u8,
    pub flags: u8,
    pub name: Sym,
    pub home: Option<Home>,
    pub members: Option<Vec<AliasMember>>,
}

/// A line of the alias data (C2TRACE_PASDUMP).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AliasLine {
    Next { next: u32, sensitivity: u32, dummies: u32, unknown_global: SymId, known_global: SymId },
    Map { index: u32, parent: u32, vn: u32, size: u32, off: u32 },
    Psp(u32),
    Overlay { a: u32, b: u32, members: Vec<AliasMember> },
    /// The points-at sets that set `index` meets, as a bit vector.
    Meets { index: u32, words: Vec<u32> },
    Set { index: u32, members: Vec<AliasMember> },
}

/// Raw words of a record at an address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Words {
    pub at: u32,
    pub words: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Line {
    Block(BlockId),
    Label(Label),
    Marker(Marker),
    Instr(Instr),
    Case(Case),
    /// A line of the unwind action of the OPPUSHSTATE before it (the destructor call the state stands for).
    Unwind(Box<Line>),
    /// C2TRACE_ILRAW: a tuple that is no instruction, in the plain dump.
    Kind { tuple: TupleId, kind: u8, op: u32 },
    /// C2TRACE_ILRAW: the words of the tuple or operand before it.
    Raw(Words),
    /// C2TRACE_ILSYMW: the words of the operand's symbol (address 0: it has none).
    SymWords(Words),
    /// C2TRACE_ILNUM: the instruction's number.
    Number { tuple: TupleId, number: u32 },
    /// C2TRACE_CASEDBG: a switch record and the first words of its case list.
    SwitchWords { tuple: TupleId, ext: u32, head: u32, words: Vec<u32> },
    Alias(AliasLine),
}

impl Line {
    /// One line of a dump, without the log's `T `.
    pub fn parse(s: &str, arch: Arch) -> Result<Line, IlError> {
        Line::read(s, arch).map_err(|why| IlError { line: s.to_string(), why })
    }

    fn read(s: &str, arch: Arch) -> Parsed<Line> {
        const SHORT: &str = "the line ends early";
        let (k, rest) = s.split_once(' ').ok_or(SHORT)?;
        if k == "I" {
            return Line::instr(rest, arch).map(Line::Instr);
        }
        if k == "A" {
            return Line::read(rest, arch).map(|l| Line::Unwind(Box::new(l)));
        }
        let f: Vec<&str> = rest.split(' ').filter(|x| !x.is_empty()).collect();
        let at = |i: usize| f.get(i).copied().ok_or(SHORT);
        let words = |from: usize| f.iter().skip(from).map(|x| hex32(x)).collect::<Parsed<Vec<u32>>>();
        let tuple = || at(0).and_then(hex32).map(TupleId);
        Ok(match k {
            "B" => Line::Block(BlockId(hex32(at(0)?)?)),
            "L" => Line::Label(Label { tuple: tuple()?, name: f.get(1).map(|n| Name::new(n)) }),
            "C" => Line::Case(Case {
                switch: tuple()?, low: dec(at(1)?)?, high: dec(at(2)?)?,
                label: at(3)?.strip_prefix('L').ok_or("a label was expected").and_then(hex32).map(TupleId)?,
            }),
            "K" => Line::Kind { tuple: tuple()?, kind: dec(at(2)?)?, op: hex32(at(4)?)? },
            "R" => Line::Raw(Words { at: hex32(at(0)?)?, words: words(1)? }),
            "S" => Line::SymWords(Words { at: hex32(at(0)?)?, words: words(1)? }),
            "N" => Line::Number { tuple: tuple()?, number: hex32(at(1)?)? },
            "D" => Line::SwitchWords { tuple: at(1).and_then(hex32).map(TupleId)?, ext: hex32(at(3)?)?, head: hex32(at(5)?)?, words: words(7)? },
            "P" => match at(0)? {
                "next" | "map" | "psp" | "ovl" | "bv" | "set" => Line::Alias(AliasLine::read(f[0], &f[1..])?),
                _ => Line::Marker(Marker {
                    tuple: tuple()?, op: Opcode::parse(at(1)?), word: hex32(at(2)?)?, name: f.get(3).map(|n| Name::new(n)),
                }),
            },
            _ => return Err("an unknown kind of line"),
        })
    }

    fn instr(s: &str, arch: Arch) -> Parsed<Instr> {
        let (head, ops) = s.split_once(" |").ok_or("an instruction without its `|`")?;
        let h: Vec<&str> = head.split(' ').collect();
        let [tuple, op, line, len] = h[..] else { return Err("an instruction has a tuple, an opcode, a line and a length") };
        let op = Opcode::parse(op);
        let (ops, notes) = match ops.split_once(" ; ") {
            Some((o, n)) => (o, Notes::parse(n, op.is_call())?),
            None => (ops, Notes::default()),
        };
        let (d, r) = ops.split_once("<-").ok_or("an instruction without its `<-`")?;
        let list = |s: &str| split_level(s, ' ').into_iter().map(|t| Operand::parse(t, arch)).collect::<Parsed<Vec<_>>>();
        let (r, to_code) = match r.trim_end().strip_suffix("->") {
            Some(r) => (r, true),
            None => (r, false),
        };
        Ok(Instr { tuple: TupleId(hex32(tuple)?), op, line: dec(line)?, len: dec(len)?, dsts: list(d)?, srcs: list(r)?, to_code, notes })
    }

    pub fn as_instr(&self) -> Option<&Instr> {
        match self {
            Line::Instr(i) => Some(i),
            _ => None,
        }
    }
}

impl AliasLine {
    fn read(k: &str, f: &[&str]) -> Parsed<AliasLine> {
        const SHORT: &str = "the alias line ends early";
        let n = match k {
            "next" | "map" => 5,
            "psp" | "bv" | "set" => 1,
            _ => 2,
        };
        let w: Vec<u32> = f.iter().take(n).map(|x| hex32(x)).collect::<Parsed<_>>()?;
        if w.len() < n {
            return Err(SHORT);
        }
        let members = || AliasMember::list(&mut f[n..].iter().copied());
        Ok(match k {
            "next" => AliasLine::Next { next: w[0], sensitivity: w[1], dummies: w[2], unknown_global: SymId(w[3]), known_global: SymId(w[4]) },
            "map" => AliasLine::Map { index: w[0], parent: w[1], vn: w[2], size: w[3], off: w[4] },
            "psp" => AliasLine::Psp(w[0]),
            "ovl" => AliasLine::Overlay { a: w[0], b: w[1], members: members()? },
            "bv" => AliasLine::Meets { index: w[0], words: f[1..].iter().map(|x| hex32(x)).collect::<Parsed<_>>()? },
            _ => AliasLine::Set { index: w[0], members: members()? },
        })
    }

    /// The symbols the line names, the members of members included.
    pub fn members(&self) -> Vec<&AliasMember> {
        match self {
            AliasLine::Overlay { members, .. } | AliasLine::Set { members, .. } =>
                members.iter().flat_map(|m| std::iter::once(m).chain(m.members.iter().flatten())).collect(),
            AliasLine::Next { .. } | AliasLine::Map { .. } | AliasLine::Psp(_) | AliasLine::Meets { .. } => vec![],
        }
    }
}

impl AliasMember {
    /// Members up to the end or a closing `}`.
    fn list(f: &mut dyn Iterator<Item = &str>) -> Parsed<Vec<AliasMember>> {
        let mut out: Vec<AliasMember> = vec![];
        while let Some(t) = f.next() {
            match t {
                "}" => break,
                "{" => {
                    let inner = AliasMember::list(f)?;
                    out.last_mut().ok_or("a `{` without its member")?.members = Some(inner);
                }
                _ => {
                    const BAD: &str = "a member is sym/kind/flags:name";
                    let (ids, name) = t.split_once(':').ok_or(BAD)?;
                    let v: Vec<u32> = ids.split('/').map(hex32).collect::<Parsed<_>>()?;
                    let [sym, kind, flags] = v[..] else { return Err(BAD) };
                    let (name, home) = match name.split_once('~') {
                        Some((n, h)) => (n, Some(Home::parse(h).ok_or("a symbol's home was expected")?)),
                        None => (name, None),
                    };
                    out.push(AliasMember { sym: SymId(sym), kind: kind as u8, flags: flags as u8, name: Sym::parse(name), home, members: None });
                }
            }
        }
        Ok(out)
    }
}

impl fmt::Display for AliasMember {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, " {}/{:x}/{:x}:{}", self.sym, self.kind, self.flags, self.name)?;
        if let Some(h) = self.home {
            write!(f, "{}", h)?;
        }
        if let Some(m) = &self.members {
            f.write_str(" {")?;
            m.iter().try_for_each(|x| write!(f, "{}", x))?;
            f.write_str(" }")?;
        }
        Ok(())
    }
}

impl fmt::Display for AliasLine {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            AliasLine::Next { next, sensitivity, dummies, unknown_global, known_global } =>
                write!(f, "P next {:x} {:x} {:x} {} {}", next, sensitivity, dummies, unknown_global, known_global),
            AliasLine::Map { index, parent, vn, size, off } => write!(f, "P map {:x} {:x} {:x} {:x} {:x}", index, parent, vn, size, off),
            AliasLine::Psp(v) => write!(f, "P psp {:x}", v),
            AliasLine::Overlay { a, b, members } => {
                write!(f, "P ovl {:x} {:x}", a, b)?;
                members.iter().try_for_each(|m| write!(f, "{}", m))
            }
            AliasLine::Meets { index, words } => {
                write!(f, "P bv {:x}", index)?;
                words.iter().try_for_each(|w| write!(f, " {:x}", w))
            }
            AliasLine::Set { index, members } => {
                write!(f, "P set {:x}", index)?;
                members.iter().try_for_each(|m| write!(f, "{}", m))
            }
        }
    }
}

fn write_words(f: &mut fmt::Formatter, w: &[u32]) -> fmt::Result {
    w.iter().try_for_each(|x| write!(f, " {:x}", x))
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let named = |f: &mut fmt::Formatter, n: &Option<Name>| n.as_ref().map_or(Ok(()), |n| write!(f, " {}", n));
        match self {
            Line::Block(b) => write!(f, "B {}", b),
            Line::Label(l) => {
                write!(f, "L {}", l.tuple)?;
                named(f, &l.name)
            }
            Line::Marker(m) => {
                write!(f, "P {} {} {:x}", m.tuple, m.op, m.word)?;
                named(f, &m.name)
            }
            Line::Instr(i) if f.alternate() => write!(f, "{:#}", i),
            Line::Instr(i) => write!(f, "{}", i),
            Line::Case(c) => write!(f, "C {} {} {} L{}", c.switch, c.low, c.high, c.label),
            Line::Unwind(l) if f.alternate() => write!(f, "A {:#}", l),
            Line::Unwind(l) => write!(f, "A {}", l),
            Line::Kind { tuple, kind, op } => write!(f, "K {} kind {} op {:x}", tuple, kind, op),
            Line::Raw(w) => {
                write!(f, "R {:x}", w.at)?;
                write_words(f, &w.words)
            }
            Line::SymWords(w) => {
                write!(f, "S {:x}", w.at)?;
                write_words(f, &w.words)
            }
            Line::Number { tuple, number } => write!(f, "N {} {:x}", tuple, number),
            Line::SwitchWords { tuple, ext, head, words } => {
                write!(f, "D switch {} ext {:x} head {:x} words", tuple, ext, head)?;
                write_words(f, words)
            }
            Line::Alias(a) => write!(f, "{}", a),
        }
    }
}

// ------------------------------------------------------------------------------------------------ one dump

/// A basic block of a dump: its lines up to the next one's (the first may have no `B` line before it).
#[derive(Clone, Copy, Debug)]
pub struct Block<'a> {
    pub id: Option<BlockId>,
    pub lines: &'a [Line],
}

impl<'a> Block<'a> {
    pub fn instrs(&self) -> impl DoubleEndedIterator<Item = &'a Instr> {
        self.lines.iter().filter_map(Line::as_instr)
    }
    pub fn labels(&self) -> impl Iterator<Item = &'a Label> {
        self.lines.iter().filter_map(|l| match l {
            Line::Label(l) => Some(l),
            _ => None,
        })
    }
}

/// The IL of one function at one point of the compile, in stream order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stream(pub Vec<Line>);

impl Stream {
    pub fn parse<'a>(lines: impl IntoIterator<Item = &'a str>, arch: Arch) -> Result<Stream, IlError> {
        lines.into_iter().map(|l| Line::parse(l, arch)).collect::<Result<_, _>>().map(Stream)
    }

    /// The function's instructions (those of unwind actions left out).
    pub fn instrs(&self) -> impl DoubleEndedIterator<Item = &Instr> {
        self.0.iter().filter_map(Line::as_instr)
    }

    pub fn blocks(&self) -> Vec<Block<'_>> {
        let (mut out, mut from, mut id) = (vec![], 0, None);
        for (k, l) in self.0.iter().enumerate() {
            if let Line::Block(b) = l {
                if k > from || id.is_some() {
                    out.push(Block { id, lines: &self.0[from..k] });
                }
                (from, id) = (k + 1, Some(*b));
            }
        }
        if from < self.0.len() || id.is_some() {
            out.push(Block { id, lines: &self.0[from..] });
        }
        out
    }

    /// Each instruction's offset in the function's code: only for a dump at Encode or later, where `len` is the
    /// encoded length.
    pub fn offsets(&self) -> std::collections::HashMap<TupleId, u32> {
        let mut at = 0;
        self.instrs().map(|i| {
            let o = at;
            at += i.len as u32;
            (i.tuple, o)
        }).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn same(s: &str, arch: Arch) -> Line {
        let l = Line::parse(s, arch).unwrap_or_else(|e| panic!("{}", e));
        assert_eq!(l.to_string(), s);
        l
    }

    #[test]
    fn lines_read_back() {
        for s in ["B d3d4ec", "L d5f914 $out", "P d5f6a8 OPENTRY d5bf74", "C d6064c -3 5 Ld5f914", "K d50b80 kind 24 op 2f4",
                  "I 20 mov 3 2 | eax=t12:1004 <- [_a+ebx=t3:1004+ecx=t4:1004*4+-8]@1f:1004",
                  "I d6 OPQUESTION 0 0 | cc:9000 t5:1004 <- -1:1004 ^?:1004 a~b:1001 regset:0 pas-1:8000 ; cc=ne",
                  "I 1 OPSWITCH 5 0 | <- t1:1004 ; default=Lab cases=3", "I 1 op3f2 5 0 | <- ; intrin=7 s0=& d1=?",
                  "A I d89428 lea 0 0 | ecx=t86:1004 <- _s:1004 ; s0=&", "S 0", "N 10 2f",
                  "I 1 OPNEWSTATE 3 0 | s14:2001 <- 1:2001 ; eh{flag=1 state=2 to=1 kind=1 next=1}",
                  "I 1 OPCATCH 3 0 | <- ; eh{w=d89368,d83bf0,0 state=3 to=0 kind=6 try=d8929c}",
                  "P set 5 d1/4/20:_a~4.20.0.fffffff8.4.d1 d2/c/0:s7 { d3/7/0:?g@@3HA }", "P next 5 1 0 aa bb"] {
            same(s, Arch::X86);
        }
        for bad in ["I 20 mov 3 | eax:1004 <-", "I 20 mov 3 2 | eax <-", "B", "X 1", "I z mov 1 1 | <-", "C 1 2 3 4"] {
            assert!(Line::parse(bad, Arch::X86).is_err(), "{}", bad);
        }
    }

    #[test]
    fn floats() {
        let s = |t: &str| FloatConst(Name::new(t)).short();
        assert_eq!(s("0.10000000149011612"), "0.10000000149011612(0.1f)");
        assert_eq!([s("2.5"), s("0.29999999999999999"), s("10000000000"), s("1e+020")], ["2.5", "0.3", "10000000000.0", "1e+20"]);
        assert_eq!(s("9.9999999747524271e-007"), "9.999999974752427e-07(1e-06f)");
        assert_eq!(s("1.#INF"), "1.#INF");
    }

    #[test]
    fn registers() {
        assert_eq!(Reg::parse("r9d", Arch::X64), Some(Reg::Numbered(9, Part::Dword)));
        assert_eq!(Reg::parse("r9d", Arch::X86), None);
        assert_eq!(Reg::parse("f1", Arch::Ppc), None);
        for (r, a) in [("fxmm13s", Arch::X64), ("ST(1)", Arch::X86), ("GF2f", Arch::X86), ("cc_soz", Arch::X86), ("fp12", Arch::Ppc), ("bh", Arch::X86)] {
            assert_eq!(Reg::parse(r, a).map(|x| x.to_string()).as_deref(), Some(r));
        }
    }

    #[test]
    fn blocks_and_targets() {
        let s = Stream::parse(["P 1 OPENTRY 0", "B 10", "I 2 jmp 1 2 | <- s0:0 -> ; s0=L3", "B 20", "L 3", "I 4 ret 1 3 | <- ", "B 0"].into_iter()
            .map(|l| l.trim_end()), Arch::X86).unwrap();
        let b = s.blocks();
        assert_eq!(b.iter().map(|b| (b.id, b.instrs().count())).collect::<Vec<_>>(),
                   [(None, 0), (Some(BlockId(0x10)), 1), (Some(BlockId(0x20)), 1), (Some(BlockId(0)), 0)]);
        assert_eq!(s.instrs().next().unwrap().target(), Some(TupleId(3)));
        assert_eq!(s.offsets()[&TupleId(4)], 2);
    }
}
