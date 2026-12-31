//! The x86 registers as c2 numbers and names them, and as its IL, its listing and a disassembly write them.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Gpr {
    Eax,
    Ecx,
    Edx,
    Ebx,
    Esp,
    Ebp,
    Esi,
    Edi,
}

use Gpr::*;

const GPRS: [(Gpr, &str); 8] = [(Eax, "eax"), (Ecx, "ecx"), (Edx, "edx"), (Ebx, "ebx"), (Esp, "esp"), (Ebp, "ebp"), (Esi, "esi"), (Edi, "edi")];
/// The narrower names, each with the register it is part of.
const PARTS: [(&str, Gpr); 16] = [("al", Eax), ("ah", Eax), ("ax", Eax), ("cl", Ecx), ("ch", Ecx), ("cx", Ecx), ("dl", Edx), ("dh", Edx),
                                  ("dx", Edx), ("bl", Ebx), ("bh", Ebx), ("bx", Ebx), ("sp", Esp), ("bp", Ebp), ("si", Esi), ("di", Edi)];

/// A register.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Reg {
    /// c2's number 0
    NoReg,
    Int(Gpr),
    /// c2's x87 pseudo registers
    Gf(u8),
    Mm(u8),
    Xmm(u8),
    /// an x87 stack position
    St(u8),
}

/// The classes of values that never compete for a register.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegClass {
    Int,
    Xmm,
    Mmx,
    X87,
}

impl RegClass {
    pub const ALL: [RegClass; 4] = [RegClass::Int, RegClass::Xmm, RegClass::Mmx, RegClass::X87];
}

impl fmt::Display for RegClass {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.pad(match self {
            RegClass::Int => "int",
            RegClass::Xmm => "xmm",
            RegClass::Mmx => "mmx",
            RegClass::X87 => "x87",
        })
    }
}

/// eax ecx edx: the registers RegAssign rotates over.
pub const SCRATCH: [Reg; 3] = [Reg::Int(Eax), Reg::Int(Ecx), Reg::Int(Edx)];
/// The order in which RegAssign tries the integer registers for a first fit (_IntPhysRegs).
pub const INT_ORDER: [Reg; 7] = [Reg::Int(Eax), Reg::Int(Ecx), Reg::Int(Edx), Reg::Int(Esi), Reg::Int(Edi), Reg::Int(Ebx), Reg::Int(Ebp)];
pub const GF_ORDER: [Reg; 8] = [Reg::Gf(0), Reg::Gf(1), Reg::Gf(2), Reg::Gf(3), Reg::Gf(4), Reg::Gf(5), Reg::Gf(6), Reg::Gf(7)];
/// c2's number of GF0.
pub const GF0: i64 = 0x1f;

impl Reg {
    /// Register `n` of c2's _RegName (docs/c2/regalloc.md 2.1).
    pub fn number(n: i64) -> Option<Reg> {
        Some(match n {
            0 => Reg::NoReg,
            1..=8 => Reg::Int(GPRS[n as usize - 1].0),
            0x1f..=0x26 => Reg::Gf((n - 0x1f) as u8),
            0x4c..=0x53 => Reg::Mm((n - 0x4c) as u8),
            0x54..=0x5b => Reg::Xmm((n - 0x54) as u8),
            _ => return None,
        })
    }
    /// Every named register but number 0, by number.
    pub fn numbered() -> impl Iterator<Item = (i64, Reg)> {
        (1..=0x5b).filter_map(|n| Some((n, Reg::number(n)?)))
    }
    /// A register's full name, as `Display` writes it.
    pub fn named(s: &str) -> Option<Reg> {
        if s == "noreg" {
            return Some(Reg::NoReg);
        }
        if let Some(g) = GPRS.iter().find(|g| g.1 == s) {
            return Some(Reg::Int(g.0));
        }
        let digit = |p: &str, end: &str| match s.strip_prefix(p)?.strip_suffix(end)?.as_bytes() {
            [d @ b'0'..=b'9'] => Some(d - b'0'),
            _ => None,
        };
        digit("xmm", "").map(Reg::Xmm).or_else(|| digit("mm", "").map(Reg::Mm)).or_else(|| digit("GF", "").map(Reg::Gf)).or_else(|| digit("st(", ")").map(Reg::St))
    }
    /// The register an operand's text names, whatever part of it and in either case: `bl`, `xmm1s`, `ST(2)`.
    pub fn of_part(s: &str) -> Option<Reg> {
        let s = s.to_ascii_lowercase();
        let whole = if s.len() == 5 && s.starts_with("xmm") { &s[..4] } else { &s[..] };
        Reg::named(whole).or_else(|| PARTS.iter().find(|p| p.0 == s).map(|p| Reg::Int(p.1)))
    }
    pub fn class(self) -> RegClass {
        match self {
            Reg::NoReg | Reg::Int(_) => RegClass::Int,
            Reg::Xmm(_) => RegClass::Xmm,
            Reg::Mm(_) => RegClass::Mmx,
            Reg::Gf(_) | Reg::St(_) => RegClass::X87,
        }
    }
    /// Its place in the rotation.
    pub fn scratch_index(self) -> Option<usize> {
        SCRATCH.iter().position(|r| *r == self)
    }
}

impl fmt::Display for Reg {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Reg::NoReg => f.pad("noreg"),
            Reg::Int(g) => f.pad(GPRS[*g as usize].1),
            Reg::Gf(n) => f.pad(&format!("GF{n}")),
            Reg::Mm(n) => f.pad(&format!("mm{n}")),
            Reg::Xmm(n) => f.pad(&format!("xmm{n}")),
            Reg::St(n) => f.pad(&format!("st({n})")),
        }
    }
}

impl Serialize for Reg {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Reg {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Reg, D::Error> {
        let s = String::deserialize(d)?;
        Reg::named(&s).ok_or_else(|| D::Error::custom(format!("not a register: {s:?}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names() {
        for (n, r) in Reg::numbered() {
            assert_eq!(Reg::named(&r.to_string()), Some(r), "{n}");
        }
        assert_eq!(Reg::numbered().count(), 32);
        assert_eq!([Reg::of_part("BL"), Reg::of_part("xmm3d"), Reg::of_part("ST(2)"), Reg::of_part("xmm9x9")],
                   [Some(Reg::Int(Ebx)), Some(Reg::Xmm(3)), Some(Reg::St(2)), None]);
    }
}
