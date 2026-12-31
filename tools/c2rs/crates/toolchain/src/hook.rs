//! Hooks: where c2trace.dll takes over in c2.dll, and what it logs there (docs/c2/tracer.md "Hooks").
use crate::builds::{Hex, HookTexts};
use crate::error::{refused, Error, Result};
use crate::image::{Image, Row, RowKind};
use crate::points::*;
use iced_x86::{FlowControl, Formatter, Instruction, OpKind};

/// An instruction moved out of the way of a hook's jump, as the DLL is told of it.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Moved {
    pub len: usize,
    pub kind: MovedKind,
    /// the target's RVA (0: position independent)
    pub target: u32,
}

/// How the DLL writes the instruction again at its new place.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum MovedKind {
    /// copied
    Plain,
    /// a jcc, with its condition
    Jcc(u8),
    Jmp,
    Call,
}

impl Moved {
    /// The arguments of the configuration's `i` line.
    pub fn line(&self) -> String {
        let (k, cc) = match self.kind {
            MovedKind::Plain => (0, 0),
            MovedKind::Jcc(c) => (1, c),
            MovedKind::Jmp => (2, 0),
            MovedKind::Call => (3, 0),
        };
        format!("{} {} {} {:x}", self.len, k, cc, self.target)
    }
}

/// What c2force (and a batch, and c2feed) makes the DLL do at a hook besides logging.
#[derive(Clone, Debug)]
pub enum Payload {
    /// several files in one process: _InvokeCompilerPassW, once per file
    Batch,
    Slot(SlotPoint),
    /// a second exit of the frame packer
    Slot2,
    Colour(SlotPoint),
    Elem(ElemPoint),
    Fpreg(FpregPoint),
    /// callee conventions: the point's number, what it reads
    Conv(u32, Vec<Hex>),
    Flow(u32, FlowAt),
    Frame(FrameHook),
    Counts(CountsAt, Box<Counts>),
    /// the point's number
    Shrink(u32, Shrinkwrap),
    Speed(Hex, Loc),
    /// the flag, the point's number
    SpeedNcolor(Hex, u32),
    /// the point, TupCCExclude
    Layout(LayoutPoint, Option<Hex>),
    Inline(InlineHook),
    Order(OrderPoint),
    Spill(SpillPoint),
    Recalc7(Vec<Loc>),
    RecalcLoad(RecalcLoadPoint),
    Riscify(RiscifyPoint),
    Swap(SwapPoint),
    Dest(DestPoint),
    Scratch(ScratchPoint),
    /// the pick point; the region point is the next hook
    Sched(SchedPoint),
    /// the IL replacement point (Lower's entry): c2feed's file
    Feed(String),
    Reg(RegPoint),
}

/// One point of the frame's alignment.
#[derive(Clone, Debug)]
pub enum FrameHook {
    /// 14.00, 15.00: the point's number, MdmFixFrameAlignment; the first one carries the layout
    Pad { point: u32, fix: Hex, layout: Option<Box<FramePad>> },
    /// 17.00 x86: the point's number, what it reads; the first one carries the weighing's addresses
    V17 { point: u32, reads: Vec<Hex>, weights: Option<Vec<Hex>> },
}

/// One inline decision's point.
#[derive(Clone, Debug)]
pub struct InlineHook {
    pub point: u32,
    pub loc: Loc,
    pub node: Hex,
    pub flags: Hex,
    pub layout: Vec<Hex>,
}

#[derive(Clone, Debug)]
pub struct Hook {
    pub va: u32,
    /// the function, `+0x..` inside it
    pub name: String,
    /// at a function's entry (its return is seen too); else a probe
    pub entry: bool,
    pub function: Row,
    /// what is logged at the entry, and at the return
    pub on_entry: Vec<String>,
    pub on_exit: Vec<String>,
    pub payloads: Vec<Payload>,
}

impl Hook {
    /// NAME[+0xOFF] or VA, `=` entry specs, `/x` exit specs. A hook that is not at a function's start is a probe: it
    /// logs when that instruction is reached, sN are words at the current esp, and it has no exit.
    pub fn parse(img: &Image, text: &str) -> Result<Hook> {
        let (text, xspecs) = text.split_once("/x").unwrap_or((text, ""));
        let (name, specs) = text.split_once('=').unwrap_or((text, ""));
        let (base, off) = name.split_once('+').unwrap_or((name, ""));
        let start = match base.trim().parse::<Hex>() {
            Ok(h) => h.0,
            Err(_) => match img.index.named(base) {
                Some(r) => r.va,
                None => return refused(format!("no c2 function {}", base)),
            },
        };
        let off = if off.is_empty() { Some(0) } else { offset(off.trim()) };
        let Some(off) = off else { return refused(format!("{}: not an offset", name)) };
        Hook::at(img, start.wrapping_add(off), list(specs), list(xspecs))
    }

    pub fn at(img: &Image, va: u32, on_entry: Vec<String>, on_exit: Vec<String>) -> Result<Hook> {
        let Some(f) = img.containing(va) else { return refused(format!("{:08x} is not inside a known c2 function", va)) };
        let start = f.va == va;
        let name = if start { f.symbol.clone() } else { format!("{}+0x{:x}", f.symbol, va - f.va) };
        let entry = match f.kind {
            RowKind::Probe => false,
            RowKind::Address => !on_exit.is_empty(),
            _ => {
                // a probe must sit on an instruction boundary (linear sweep of the function)
                if !start && !img.pe.decode(f.va, f.size as usize).any(|i| i.ip32() == va) {
                    return refused(format!("{} ({:08x}) is not an instruction boundary", name, va));
                }
                start
            }
        };
        if !on_exit.is_empty() && !entry {
            return refused(format!("{}: exit specs need a function-entry hook", name));
        }
        Ok(Hook { va, name, entry, function: f, on_entry, on_exit, payloads: vec![] })
    }

    pub fn with(mut self, p: Payload) -> Hook {
        self.payloads.push(p);
        self
    }
}

fn list(s: &str) -> Vec<String> {
    s.split(',').filter(|x| !x.is_empty()).map(String::from).collect()
}

fn offset(s: &str) -> Option<u32> {
    match s.strip_prefix("0x").or(s.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// The hook texts of a build table's entry (`hooks`), each a list; None: it has none, or not in that form.
pub fn table_texts(h: Option<&HookTexts>) -> Option<Vec<String>> {
    match h {
        Some(HookTexts::Texts(t)) => Some(t.all().to_vec()),
        _ => None,
    }
}

fn target(i: &Instruction) -> Option<u32> {
    matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32).then(|| i.near_branch32())
}

/// The whole instructions (5 bytes or more) at va that a hook's jump displaces.
pub fn displaced(img: &Image, va: u32) -> Result<Vec<Moved>> {
    let (mut n, mut out) = (0, vec![]);
    for i in img.pe.decode(va, 32) {
        let flow = i.flow_control();
        let relative = target(&i);
        let kind = match flow {
            FlowControl::Next => MovedKind::Plain,
            FlowControl::Call if relative.is_some() => MovedKind::Call,
            FlowControl::UnconditionalBranch if relative.is_some() => MovedKind::Jmp,
            FlowControl::ConditionalBranch if i.is_jcc_short_or_near() => MovedKind::Jcc(i.condition_code() as u8 - 1),
            _ => return refused(format!("{:08x}: cannot displace {} from the hooked prologue", i.ip32(), show(&i))),
        };
        let target = relative.filter(|_| kind != MovedKind::Plain).map_or(0, |t| t.wrapping_sub(img.pe.base));
        out.push(Moved { len: i.len(), kind, target });
        n += i.len() as u32;
        if n >= 5 || kind == MovedKind::Jmp {
            break;
        }
    }
    if n < 5 {
        return refused(format!("{:08x}: function too short to hook", va));
    }
    let Some(f) = img.containing(va) else { return Ok(out) };
    if f.end() < va + n {
        return refused(format!("{:08x}: the 5-byte detour would run past the end of {}", va, f.symbol));
    }
    for i in img.pe.decode(f.va, f.size as usize) {
        if i.flow_control() != FlowControl::Call && target(&i).is_some_and(|t| va < t && t < va + n) {
            return Err(Error::Refused(format!("{:08x} branches into the hooked prologue of {:08x}", i.ip32(), va)));
        }
    }
    Ok(out)
}

fn show(i: &Instruction) -> String {
    let mut s = String::new();
    iced_x86::IntelFormatter::new().format(i, &mut s);
    s
}
