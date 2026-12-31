//! The compiler builds and their tables (tools/c2builds/<build>.json; the keys are described in tools/c2build.py).
//! 14.00.50727.762, the default, has no table: its addresses are the tools' own.
use crate::error::{Error, Result};
use crate::points::Force;
use indexmap::IndexMap;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};

/// A 32-bit number the tables hold as hexadecimal text: an address, an offset or a mask.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct Hex(pub u32);

impl fmt::Display for Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:x}", self.0)
    }
}

impl std::str::FromStr for Hex {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Hex, String> {
        let (neg, t) = s.strip_prefix('-').map_or((false, s), |t| (true, t));
        let v = u32::from_str_radix(t.trim_start_matches("0x"), 16).map_err(|_| format!("{:?} is not a hexadecimal number", s))?;
        Ok(Hex(if neg { v.wrapping_neg() } else { v }))
    }
}

impl<'de> Deserialize<'de> for Hex {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Hex, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

/// A build's full name: `14.00`, `13.10.3077`, `17.00.61030-x64`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct BuildId(String);

impl BuildId {
    /// The build a name or an alias (`--c2`, C2_BUILD) stands for; empty: the default.
    pub fn named(s: &str) -> BuildId {
        BuildId(c2core::build_name(s))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn is_default(&self) -> bool {
        self.0 == c2core::DEFAULT_BUILD
    }
}

impl fmt::Display for BuildId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What the build's cl compiles for (its c2.dll is a 32-bit x86 image in every case).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    X86,
    X64,
    Ppc,
}

/// Where the entry-point patch that loads c2trace.dll goes.
#[derive(Clone, Debug, Deserialize)]
pub struct Patch {
    pub text_vsize: Hex,
}

/// `functions`: [rva, size, confidence, how it was found (or its PDB name)].
#[derive(Clone, Debug, Deserialize)]
#[serde(from = "Vec<Cell>")]
pub struct FunctionRow {
    pub rva: Option<Hex>,
    pub size: u32,
    pub how: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum Cell {
    Num(u32),
    Text(String),
}

impl From<Vec<Cell>> for FunctionRow {
    fn from(v: Vec<Cell>) -> FunctionRow {
        let text = |k: usize| if let Some(Cell::Text(s)) = v.get(k) { s.as_str() } else { "" };
        let num = |k: usize| if let Some(Cell::Num(n)) = v.get(k) { *n } else { 0 };
        FunctionRow { rva: text(0).parse().ok(), size: num(1), how: text(3).into() }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    pub fn all(&self) -> &[String] {
        match self {
            OneOrMany::One(s) => std::slice::from_ref(s),
            OneOrMany::Many(v) => v,
        }
    }
}

/// An entry of `hooks`: hook texts, or something only its own tool reads.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum HookTexts {
    Texts(OneOrMany),
    Other(serde::de::IgnoredAny),
}

/// The part of a build table this crate reads.
#[derive(Clone, Debug, Deserialize)]
pub struct Table {
    pub version: String,
    pub c2_sha256: String,
    pub image_base: Hex,
    pub patch: Patch,
    pub arch: Option<Arch>,
    pub dll_build: Option<OneOrMany>,
    /// c2trace.dll's settings, by name (directive `set`)
    #[serde(default)]
    pub dll: BTreeMap<String, String>,
    #[serde(default)]
    pub opnames: BTreeMap<String, String>,
    #[serde(default)]
    pub kinds: BTreeMap<String, String>,
    #[serde(default)]
    pub globals: HashMap<String, Option<String>>,
    /// the IL reader's FUNC argument -> its name
    pub reader_name: Option<String>,
    #[serde(default)]
    pub gen17: Option<bool>,
    #[serde(default)]
    pub functions: IndexMap<String, FunctionRow>,
    #[serde(default)]
    pub icount_passes: IndexMap<String, String>,
    #[serde(default)]
    pub probes: IndexMap<Hex, String>,
    #[serde(default)]
    pub chunks: IndexMap<String, Vec<(Hex, u32)>>,
    #[serde(default)]
    pub hooks: HashMap<String, HookTexts>,
    #[serde(default)]
    pub force: Force,
}

pub struct Build {
    pub id: BuildId,
    /// None: the default build
    pub table: Option<Table>,
    default_force: Option<Force>,
}

/// 14.00.50727.762's c2force points.
pub const FORCE_1400: &str = include_str!("force1400.json");

impl Build {
    fn read(root: &str, id: &BuildId) -> Result<Build> {
        let bad = |p: &str, e: serde_json::Error| Error::Refused(format!("{}: {}", p, e));
        if id.is_default() {
            let f = serde_json::from_str(FORCE_1400).map_err(|e| bad("force1400.json", e))?;
            return Ok(Build { id: id.clone(), table: None, default_force: Some(f) });
        }
        let rel = format!("tools/c2builds/{}.json", id);
        let text = std::fs::read_to_string(std::path::Path::new(root).join(&rel))
            .map_err(|_| Error::Refused(format!("C2_BUILD={}: no build table {}", id, rel)))?;
        Ok(Build { id: id.clone(), table: Some(serde_json::from_str(&text).map_err(|e| bad(&rel, e))?), default_force: None })
    }

    /// The build's c2force decision points.
    pub fn force(&self) -> &Force {
        match (&self.table, &self.default_force) {
            (Some(t), _) => &t.force,
            (None, Some(f)) => f,
            (None, None) => unreachable!("a build has a table or is the default"),
        }
    }

    pub fn arch(&self) -> Option<Arch> {
        self.table.as_ref().and_then(|t| t.arch)
    }

    /// A setting of c2trace.dll's.
    pub fn dll(&self, k: &str) -> Option<&str> {
        self.table.as_ref().and_then(|t| t.dll.get(k)).map(String::as_str)
    }

    pub fn is_gen17(&self) -> bool {
        self.table.as_ref().is_some_and(|t| t.gen17 == Some(true))
    }

    /// The c2 address of _CurFunc (the FUNC being compiled), as the configuration has it.
    pub fn curfunc(&self) -> &str {
        const V1400: &str = "10d123ac";
        match self.table.as_ref().map(|t| t.globals.get("_CurFunc")) {
            None | Some(None) => V1400,
            Some(Some(None)) => "None", // (what the configurations of such a build have always said; the DLL reads 0)
            Some(Some(Some(v))) => v,
        }
    }

    /// The size of .text in c2.dll's header.
    pub fn text_vsize(&self) -> u32 {
        self.table.as_ref().map_or(0x1D6BAB, |t| t.patch.text_vsize.0)
    }

    /// The hooks of a trace that asks for none.
    pub fn default_hooks(&self) -> Result<Vec<String>> {
        let Some(t) = &self.table else {
            return Ok(vec!["@Color@4=s1,s2".into(), "@Spillcosts@12=s1,s2,s3".into()]);
        };
        match t.hooks.get("default") {
            Some(HookTexts::Texts(v)) => Ok(v.all().to_vec()),
            _ => Err(Error::Refused(format!("c2 {}: no 'default' hooks in the build table (not ported; see docs/c2/port-1310.md)", self.id))),
        }
    }
}

/// The build's table, read once per process.
pub fn load(root: &str, id: &BuildId) -> Result<Arc<Build>> {
    static ALL: OnceLock<Mutex<HashMap<(String, BuildId), Arc<Build>>>> = OnceLock::new();
    let mut all = ALL.get_or_init(Default::default).lock().unwrap();
    let k = (root.to_string(), id.clone());
    if let Some(b) = all.get(&k) {
        return Ok(b.clone());
    }
    let b = Arc::new(Build::read(root, id)?);
    all.insert(k, b.clone());
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_table_is_read() {
        let root = c2core::repo_root().unwrap().to_string_lossy().into_owned();
        let mut n = 0;
        for f in std::fs::read_dir(std::path::Path::new(&root).join("tools/c2builds")).unwrap().flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            let Some(id) = name.strip_suffix(".json") else { continue };
            let b = load(&root, &BuildId::named(id)).unwrap_or_else(|e| panic!("{}: {}", id, e));
            let t = b.table.as_ref().unwrap();
            assert!(!t.functions.is_empty() && t.functions.values().all(|f| f.rva.is_some()), "{}", id);
            n += 1;
        }
        assert!(n >= 14);
        assert!(load(&root, &BuildId::named("")).unwrap().force().reg.is_some());
        assert!(load(&root, &BuildId::named("1.2")).is_err());
    }
}
