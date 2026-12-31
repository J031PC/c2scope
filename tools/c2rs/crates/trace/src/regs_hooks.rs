//! The events the register reports trace: one hook list per report and build, and what each hook is for.
//!
//! 14.00's lists are written here; another build's come from its table (tools/c2builds/*.json: hooks.regs, regs_dec,
//! regs_fp, regs_cand, scratch, scratch_x, origin). `HookLists::of` gives the texts c2trace.run_trace takes, `Layout`
//! the roles by which regs.rs reads the events back, so the two cannot disagree. What a value means is with its decoder
//! (regs_events.rs, scratch.rs); the hook syntax is c2trace.py's (docs/c2/tracer.md).

use c2core::Build;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

const REGNAME: &str = "10cec7b8";
const WEIGHTS: &str = "10d14f10";
const FUNC_NAME: &str = "g10d123ac>0>0>4$";
const IL_PATH: &str = "g10d123ac>0>8>0>0x1c";
const NEXT_INT_POS: &str = "10d0f854";

/// What a hook of the regs list is for.
#[derive(Clone, Debug, PartialEq)]
pub enum Role {
    /// Color's entry: the function, its base line, its IL
    Function,
    /// OrderGlobregs: the register class about to be coloured
    Class,
    /// a globreg popped off the priority list
    Pop,
    /// ChoosePhysReg (entry and exit), or a probe after it
    Colour,
    /// one candidate register and its weight
    Candidate,
    SpillOrDefer,
    Uncolourable,
    /// a Spillcosts pass starts
    CostPass,
    BlockEnd,
    /// a referenced globreg's term of the block (dies in it, or is live out of it)
    Referenced,
    LiveThrough,
    SplitRemoved,
    Neighbour,
    NeighbourPref,
    OwnAvail,
    OwnPref,
    Partner,
    Insert,
    InsertMorePrefs,
    InsertDeferred,
    /// Spillcosts gave a globreg a preference, at this kind of copy
    Preference(String),
    /// 13.10's FPColor popped a web (with its outcome when that is final)
    FpPop { cls: i64, out: Option<String> },
    /// the outcome of the web FPColor popped last
    FpOutcome(String),
    Decision(DecisionHook),
    Fp(FpHook),
    /// GrgIdentifyCandidates looks at a variable's leaf
    Leaf,
    /// .. and makes it a candidate
    LeafConverted,
    /// the IL before GlobalOptimize
    EarlyIl,
    /// --pieces: ColProcessSplitGlobregs, the globreg view of the IL
    SplitRound,
    /// --pieces: the cost of one reference (true: a source)
    RefCost { src: bool },
    /// a hook of another reader in the same log
    Other,
}

/// The spill, defer and split decisions, in the order of a table's hooks.regs_dec (regalloc.md 3.6, 3.6.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionHook {
    SpillObvious,
    Spill,
    CmdSubstDef,
    Remove,
    RestrictToReg,
    ForceSingleBlockLives,
    ForceNoAirlocks,
    BetterToDefer,
    FoldAway,
    MarkSplitSet,
    MarkByteNeighbour,
    MarkNeighbour,
    /// the record of a globreg that enters the priority list
    InsertRecord,
    /// the record of the globreg just popped
    PopRecord,
    Recalc,
    NeedLives,
    /// CmdUpdateCost: the benefit changes by the logged amount, by 1, by 2, by the logged amount
    CostA,
    CostOne,
    CostTwo,
    CostB,
    BytePressure,
    BytePressureSplit,
    PieceNewRange,
    PieceUse,
    PieceDef,
    Reload,
    FreeList,
    NewGlobreg,
    /// Xbox 360: RestrictToReg's load cost, ProcessFoldableDefs' fold test
    LoadCost,
    NoFold,
}

const DECISIONS: [DecisionHook; 30] = {
    use DecisionHook::*;
    [SpillObvious, Spill, CmdSubstDef, Remove, RestrictToReg, ForceSingleBlockLives, ForceNoAirlocks, BetterToDefer, FoldAway,
     MarkSplitSet, MarkByteNeighbour, MarkNeighbour, InsertRecord, PopRecord, Recalc, NeedLives, CostA, CostOne, CostTwo, CostB,
     BytePressure, BytePressureSplit, PieceNewRange, PieceUse, PieceDef, Reload, FreeList, NewGlobreg, LoadCost, NoFold]
};

/// 13.10's FPColor events, in the order of a table's hooks.regs_fp (docs/c2/port-1310.md 12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FpHook {
    Block,
    Edge,
    Use,
    Enter,
    Def,
    Insert,
    Pass,
    Split,
    Check,
    TestEnd,
    TestJoin,
    TestPost,
    TestExtend,
    Pressure,
    InitialPressure,
    Removed,
    Kept,
    ColSplitPoint,
    FpSplitPoint,
}

const FP_HOOKS: [FpHook; 19] = {
    use FpHook::*;
    [Block, Edge, Use, Enter, Def, Insert, Pass, Split, Check, TestEnd, TestJoin, TestPost, TestExtend, Pressure, InitialPressure,
     Removed, Kept, ColSplitPoint, FpSplitPoint]
};

/// A build table's regs_model: another target's registers (Xbox 360: r0 .. r31, fp0 .. fp31, vr0 .. vr127).
#[derive(Clone, Debug, Deserialize)]
pub struct RegModel {
    /// _RegName's first entries
    pub names: Vec<String>,
    /// _RegOrders per class
    pub order: IndexMap<String, Vec<i64>>,
    #[serde(default)]
    pub clobber: Vec<i64>,
    /// 8153's vector class: the order of a web whose fl6 has none of these bits (docs/c2/port-x360.md 5.2)
    #[serde(default)]
    pub order_alt: IndexMap<String, AltOrder>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AltOrder {
    pub fl6_clear: i64,
    pub order: Vec<i64>,
}

/// regs_imm of the VC6 back ends: where an address candidate's leaf has its symbol, and that its name.
#[derive(Clone, Debug, Deserialize)]
struct ImmLayout {
    pay: String,
    name: String,
}

/// How to read a regs log of one build.
#[derive(Clone, Debug, Default)]
pub struct Layout {
    pub build: String,
    pub roles: Vec<Role>,
    /// a decision read at the exit of a regs hook (15.00)
    pub exit_decisions: HashMap<usize, DecisionHook>,
    /// the avail set's later 64-register chunks: hook -> position of each chunk's first value
    pub avail_more: HashMap<usize, Vec<usize>>,
    /// where the immediate candidate's values start in an event of this hook
    pub imm_at: HashMap<usize, usize>,
    /// the block events log an address candidate's symbol after the other values (the VC6 back ends)
    pub imm_symbol_last: bool,
    /// ChoosePhysReg's choice events come before its colour (the Xbox 360 builds)
    pub choice_first: bool,
    /// every register of the class is logged as a candidate, also those that are not available
    pub cands_all: bool,
    /// the type class GrgIdentifyCandidates excludes
    pub cand_xclass: i64,
    /// the build's opcode numbers the decision rules test (empty: 14.00's)
    pub ops: IndexMap<String, i64>,
    pub model: Option<RegModel>,
}

/// The hook lists of one build, as tools/c2regs.py and tools/c2scratch.py hand them to c2trace.run_trace.
#[derive(Clone, Debug, Default, Serialize)]
pub struct HookLists {
    /// None: not ported to this build
    pub regs: Option<Vec<String>>,
    /// --pieces: the globreg view at every split round; --spilldumps puts the same view on hook 7
    pub piece: Option<String>,
    /// --pieces: the cost of each reference
    pub piece_cost: Vec<String>,
    pub scratch: Option<Vec<String>>,
    /// with what RegAssign decides from (--why, --all, --export); None: no such events in the build's table
    pub scratch_x: Option<Vec<String>>,
    /// Color's own allocations, for the scratch report
    pub color: Vec<String>,
    /// (role, hook): the IL at RewriteAsReal and, on 13.10, around Riscify, and GetReg's calls
    pub origin: Vec<(OriginRole, String)>,
}

/// What an origin hook shows (hooks.origin of a build table).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OriginRole {
    /// the IL at RewriteAsReal's entry (the end of Color)
    Ra,
    /// the IL at Riscify's entry
    Rp,
    /// a GetReg call: the register Riscify gives a load it splits off
    Gr,
    /// the IL after Riscify
    Rm,
}

const ORIGIN_ROLES: [(OriginRole, &str); 4] = [(OriginRole::Ra, "ra"), (OriginRole::Rp, "rp"), (OriginRole::Gr, "gr"), (OriginRole::Rm, "rm")];

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn regs14() -> Vec<String> {
    let term = "eax,eax>0x18,esi,eax>0>0>4$,eax>0>0x1c,eax>0>4";
    vec![
        format!("@Color@4={FUNC_NAME},g10d123ac>0>0x44,{IL_PATH}%"),
        "@OrderGlobregs@12=s1".into(),
        "@Color@4+0x401=ebp,ebp>0xc,ebp>0x40,ebp>0x24,ebp>0x44,ebp>0x1c,ebp>0>0x1c,ebp>0>4,ebp>0>0>4$,ebx".into(),
        format!("@ChoosePhysReg@12=s1/xa1,a1>0x10>0x1c~{REGNAME}$"),
        format!("@ChoosePhysReg@12+0x279=esi~{REGNAME}$,esi~{WEIGHTS}"),
        "@SpillOrDefer@12=ecx".into(),
        "@HandleCurrUncolorable@8=s1".into(),
        "@Spillcosts@12".into(),
        "10b11487=edi,ebp,s7".into(),                       // the end of block B: P_B*w_B, w_B, BB*
        format!("10b11495={term}"),                         // a globreg that died in B: prio += blkcost*P*w
        format!("10b114c4={term}"),                         // referenced in B and live out of it: the same
        "10b114d2=eax,esi,eax>0>0>4$,eax>0>0x1c,eax>0>4".into(), // live through B, unreferenced: prio -= P*w
        "10b11ae9=edx".into(),                              // RemoveSplitGlobregs: a globreg (fl5 & 2) unlinked
    ]
}

/// What ChoosePhysReg reads per colouring (regalloc.md 4) and the preferences Spillcosts gives, after regs14's events.
fn choice14() -> Vec<String> {
    let av = |r: &str| format!("{r}>0x1c,{r}>0x20>0>0,{r}>0x20>0>4,{r}>0x20>0>8");   // number; avail's first chunk
    let name = |r: &str| format!("{r}>0>0>4$,{r}>0>0x1c,{r}>0>4");
    let prefs = |r: &str, n: std::ops::Range<usize>| n.map(|k| format!("{r}>0x38{0}>4>0x1c,{r}>0x38{0}>8", ">0".repeat(k)))
        .collect::<Vec<_>>().join(",");
    let copy = |off: usize, g: &str, s: &str| format!("@Spillcosts@12+0x{off:x}={g},{g}>0x1c,{s},ebp,ebp>4,ebp>0x1c,{g}>0x10");
    vec![
        format!("@ChoosePhysReg@12+0x62=ebx,{},ebx>0x40,ebx>0x10,{}", av("ebx"), name("ebx")),
        "@ChoosePhysReg@12+0x73=ebx,esi>4>0x1c,esi>8".into(),
        format!("@ChoosePhysReg@12+0x1cf=s8,{}", av("s8")),
        "@ChoosePhysReg@12+0x1e0=eax>4>0x1c,eax>8".into(),
        "@ChoosePhysReg@12+0x5e2=esi,esi>0x1c,esi>0x10".into(),
        format!("@InsertInList@8=eax,{},eax>0x40,{}", av("eax"), prefs("eax", 0..3)),
        format!("@InsertInList@8+0x6=eax,{}", prefs("eax", 3..7)),
        "@InsertByBenefit@8".into(),
        copy(0x40d, "esi", "edi>0x1c"),          // use side: mov G, S   (S a coloured globreg)
        copy(0x463, "esi", "ebp>0x10>0x1c"),     // use side: lea G, [S] (S a coloured globreg)
        copy(0x811, "esi", "ebp>0x1c"),          // use side: mov G, S   (S a physical register)
        copy(0x97c, "esi", "edi>0x1c"),          // def side: lea S, [G] (S a coloured globreg)
        copy(0xa3f, "ebx", "ebp>0x10>0x1c"),     // def side: mov S, G   (S coloured)
        copy(0xe18, "ebx", "ebp>0x1c"),          // def side: mov S, G   (S physical)
    ]
}

const COPY_SITES: [&str; 6] = ["mov G,gr", "lea G,[gr]", "mov G,reg", "lea gr,[G]", "mov gr,G", "mov reg,G"];

fn decisions14() -> Vec<String> {
    let rec = |r: &str| format!("{r}>4,{r}>0x24,{r}>0x28,{r}>0x2c,{r}>0x34");
    let name = |r: &str| format!("{r}>0>0>4$,{r}>0>0x1c,{r}>0>4");
    // the first 11 ids of the free list; the offsets decimal: c2trace reads a spec of at most 63 characters
    let free = (0..11).map(|k| format!("g10d0d7d8>0{}>28", ">48".repeat(k))).collect::<Vec<_>>().join(",");
    let byte = "g10d0dd54>0>0>0,g10d0dd54>0>0>4,g10d0dd54>0>0>8";
    vec![
        format!("10b115b2=eax,eax>0x1c,eax>0x24,eax>0x40,eax>0x3c>4,eax>4,{}", name("eax")),
        "@Spill@8=s2,s2>0x1c".into(),
        "@CmdSubstDef@12=s1/xa1".into(),
        "@ColRemoveGlobregFromHashTable@8=edi,edi>0x1c".into(),
        "@RestrictToReg@4=s1/xa1".into(),
        "@ForceSingleBlockLives@4=s1".into(),
        "@ForceNoAirlocks@4=s1".into(),
        "@BetterToDefer@4=eax,ecx/xeax".into(),
        "@FoldAwaySplitGlobreg@4=s1/xa1".into(),
        "10b156de=esi".into(),
        "10b158aa=esi".into(),
        "10b15ab2=esi".into(),
        format!("@InsertInList@8+0xd=eax,{},eax>0xc,eax>0x44,eax>0x3c>4,{}", rec("eax"), name("eax")),
        format!("10b0d350=ebp,{},ebp>0x20>0,ebp>0x3c>4,ebp>0x3c>4~10ce1e60,ebp>0x3c>0x2c>0x10,g10d0d71c>0", rec("ebp")),
        "@TryToRecalc@4=s1".into(),
        "10b1788f=eax".into(),
        "10c2435a=esi,ebx".into(),
        "10c24387=esi,ebx".into(),
        "10c243c2=esi".into(),
        "10c243f9=esi>0x1c,eax".into(),
        format!("10c25147=esi,{byte}"),
        format!("10b148ec=s36,{byte}"),
        "10b12771=eax,eax>0x1c,esi,esi>0x1c".into(),
        "10b1301b=eax,eax>0x1c,ebx,ebx>0x1c".into(),
        "10b13235=eax,eax>0x1c,edi,edi>0x1c".into(),
        "10b59678=esi,esi>0x1c,eax".into(),
        format!("10b0cf45=g10d12270>0,{free}"),
        "@GrgNewGlobreg@4=eax/xeax,eax>0x1c".into(),
    ]
}

fn scratch14() -> Vec<String> {
    vec![
        format!("@RegSimpleAssignBody@4={FUNC_NAME}"),
        format!("@RegAssign@8=s1>0x1c>0x1c,g{NEXT_INT_POS}>0>0~{REGNAME}$,s2,s2!/xeax>0x1c~{REGNAME}$,a1>0x1c>0x30>0x1c~{REGNAME}$"),
        "@CmdSetNextPos@8=eax".into(),
        format!("@Encode@4={FUNC_NAME},{IL_PATH}%"),
    ]
}

fn scratch_x14(plain: &[String]) -> Vec<String> {
    let (map, avail, pos, reg) = ("10d0fd10", "10d0f9f0", NEXT_INT_POS, REGNAME);
    let gc = "@RegBuildGlobalConflict@4";
    vec![
        format!("{},g10d0d71c>0", plain[0]),
        // the temp's symbol, its operand word (type), flags (byte), the preference the conflict builder set,
        // _RegMap[0..8], regAvail[0..8], the cursor; exit: register, cursor after, preference
        format!("@RegAssign@8=s1>0x1c>0x1c,g{pos}>0>0~{reg}$,s2,s2!,s1>0x1c,s1>8,s1>0x1c>4,s1>0x1c>0x30>0x1c,g{map}#9,g{avail}#9,\
                 g{pos}>0>0/xeax>0x1c~{reg}$,a1>0x1c>0x30>0x1c~{reg}$,eax>0x1c,g{pos}>0>0,a1>0x1c>0x30>0x1c"),
        "@CmdSetNextPos@8=eax,ecx".into(),
        plain[3].clone(),
        "@RegResetRegMap@4=eax>0x20".into(),
        "@RegSpill@12".into(),
        "@RegFixConflict@8=s2".into(),
        gc.into(),
        format!("{gc}+0x422=esi"),
        format!("{gc}+0x5dd=edi"),
        format!("{gc}+0x7a3=edi"),
        format!("{gc}+0xc7d=esi"),
        format!("{gc}+0x996=edi"),
        format!("{gc}+0xa20=eax"),
        format!("{gc}+0x335=ebx>0x1c"),
    ]
}

fn table_strings(v: Option<&Value>) -> Result<Vec<String>, String> {
    v.map_or(Ok(vec![]), |v| serde_json::from_value(v.clone()).map_err(|e| format!("build table: a hook list that is none: {e}")))
}

/// (the specs of an entry hook)
fn specs(h: &str) -> Vec<&str> {
    h.split_once('=').map_or("", |x| x.1).split(',').collect()
}

fn hex(v: &Value) -> Option<i64> {
    v.as_str().and_then(|s| i64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
}

fn index_map(b: &Build, v: Option<&Value>) -> Result<Vec<(usize, Value)>, String> {
    v.and_then(Value::as_object).into_iter().flatten().map(|(k, v)| Ok((k.parse().map_err(|_| format!("{}: hook number {k:?}", b.name))?, v.clone()))).collect()
}

/// The specs of an immediate candidate, appended to the pop event (2) and the end-of-block events (9, 10, 11): its SYM
/// (kind 0xd) keeps the constant's leaf at +0x28 (GrgRewriteImmedAsReg): leaf +0x18 the value or the symbol, +8 the
/// kind, flags and type. A hook takes 12 specs, so the pop event has room for these two only and the symbol's name is
/// read at the block events: a data symbol's base name and offset, a code symbol's name.
fn add_imm(list: &mut [String], own: Option<&ImmLayout>, at: &mut HashMap<usize, usize>) {
    let (pay, name) = own.map_or(("0x18", "4"), |i| (&i.pay, &i.name));
    for (ev, full) in [(2, false), (9, true), (10, true), (11, true)] {
        let Some(h) = list.get_mut(ev).filter(|h| !h.contains("/x")) else { continue };
        let n = specs(h).len();
        let Some(leaf) = specs(h).iter().find_map(|s| s.strip_suffix(">4").filter(|s| s.ends_with(">0"))).map(|s| format!("{s}>0x28")) else { continue };
        let mut add = vec![format!("{leaf}>0x18"), format!("{leaf}>8")];
        if full {
            add.extend([format!("{leaf}>{pay}>8>0>{name}$"), format!("{leaf}>{pay}>{name}$"), format!("{leaf}>{pay}>0x24")]);
            if own.is_some() {
                add.push(format!("{leaf}>{pay}"));
            }
        }
        if n + add.len() > 12 {
            continue;
        }
        at.insert(ev, n);
        *h = format!("{h},{}", add.join(","));
    }
}

/// The hook lists and the reading of a build's regs log.
pub fn of(b: &Build) -> Result<(HookLists, Layout), String> {
    let default = b.table.is_none();
    let hook = |k: &str| b.get("hooks").and_then(|h| h.get(k)).filter(|v| !v.is_null());
    let mut h = HookLists::default();
    let partial = b.table.as_ref().and_then(|t| t.get("partial")).and_then(Value::as_bool).unwrap_or(false);
    let unported = |key: &str| {
        if partial { Ok(None) } else { Err(format!("c2 {}: no '{key}' hooks in the build table (not ported; see docs/c2/port-1310.md)", b.name)) }
    };
    let mut l = Layout { build: b.name.clone(), cand_xclass: b.get("regs_cand_xclass").and_then(hex).unwrap_or(0x5000), ..Default::default() };
    let base = if default {
        Some(regs14().into_iter().chain(choice14()).collect())
    } else if hook("regs").is_some() {
        Some(table_strings(hook("regs"))?)
    } else {
        unported("regs")?
    };
    if let Some(mut list) = base {
        use Role::*;
        l.choice_first = !list.get(3).is_some_and(|x| x.starts_with("@ChoosePhysReg"));
        l.roles = vec![Function, Class, Pop, Colour, Candidate, SpillOrDefer, Uncolourable, CostPass, BlockEnd, Referenced, Referenced,
                       LiveThrough, SplitRemoved, Neighbour, NeighbourPref, OwnAvail, OwnPref, Partner, Insert, InsertMorePrefs, InsertDeferred];
        l.roles.resize(list.len(), Other);
        match b.get("regs_pref_sites") {
            Some(t) => for (k, site) in index_map(b, Some(t))? {
                if let Some(r) = l.roles.get_mut(k) {
                    *r = Preference(site.as_str().unwrap_or("").into());
                }
            },
            None => for (k, site) in COPY_SITES.iter().enumerate() {
                if let Some(r) = l.roles.get_mut(21 + k) {
                    *r = Preference(site.to_string());
                }
            },
        }
        for (k, v) in index_map(b, b.get("regs_events"))? {
            let text = |i: usize| v.get(i).and_then(Value::as_str).map(str::to_string);
            let role = match text(0).as_deref() {
                Some("pop") => FpPop { cls: v.get(1).and_then(Value::as_i64).unwrap_or(1), out: text(2) },
                Some("out") => FpOutcome(text(1).unwrap_or_default()),
                k => return Err(format!("{}: regs_events kind {k:?}", b.name)),
            };
            if let Some(r) = l.roles.get_mut(k) {
                *r = role;
            }
        }
        let dec = if default { decisions14() } else { table_strings(hook("regs_dec"))? };
        for (k, d) in dec.into_iter().enumerate() {
            if d == "-" {                       // an event the build has no code for
                continue;
            }
            l.roles.push(Decision(*DECISIONS.get(k).ok_or_else(|| format!("{}: regs_dec has more than {} events", b.name, DECISIONS.len()))?));
            list.push(d);
        }
        for (k, v) in index_map(b, hook("regs_dec_exit"))? {
            let d = v.as_u64().and_then(|d| DECISIONS.get(d as usize)).ok_or_else(|| format!("{}: regs_dec_exit {v}", b.name))?;
            l.exit_decisions.insert(k, *d);
        }
        for (k, f) in table_strings(hook("regs_fp"))?.into_iter().enumerate() {
            l.roles.push(Fp(*FP_HOOKS.get(k).ok_or_else(|| format!("{}: regs_fp has more than {} events", b.name, FP_HOOKS.len()))?));
            list.push(f);
        }
        let entry = specs(&list[0]).iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let il = entry.iter().find(|s| s.ends_with('%')).cloned().ok_or_else(|| format!("{}: the first regs hook dumps no IL", b.name))?;
        let cand = if default {
            strings(&["10b56361=esi,esi>0x14,esi>0xa,esi>0x18,esi>0x18>4,esi>0x18>8>0,esi>0x18>0x1c,esi>0x18>0>4$", "10b563c2=esi>0x18"])
        } else {
            table_strings(hook("regs_cand"))?
        };
        if !cand.is_empty() {
            l.roles.extend([Leaf, LeafConverted, EarlyIl]);
            list.extend(cand);
            list.push(format!("@dop2_PreLowerGlobalOpts@4={},{il}", entry[0]));
        }
        let imm = b.table.as_ref().and_then(|t| t.get("regs_imm"));
        if !matches!(imm, Some(Value::Bool(false) | Value::Null)) {
            let own = imm.filter(|v| v.is_object()).map(|v| serde_json::from_value::<ImmLayout>(v.clone())).transpose()
                .map_err(|e| format!("{}: regs_imm: {e}", b.name))?;
            add_imm(&mut list, own.as_ref(), &mut l.imm_at);
            l.imm_symbol_last = own.is_some();
        }
        h.piece = Some(format!("@ColProcessSplitGlobregs@12={}^", il.trim_end_matches('%')));
        h.piece_cost = if default { strings(&["10b109b7=eax,ebp>0x1c,s17", "10b10ff9=eax,ebp>0x1c,esi"]) } else { table_strings(hook("regs_pieces"))? };
        h.color = vec![format!("@Color@4={}", entry[0]), list[2].clone(), list[3].clone()];
        h.regs = Some(list);
    }
    for (k, v) in index_map(b, b.get("regs_avail2"))? {
        let at = match &v {
            Value::Array(a) => a.iter().filter_map(Value::as_u64).map(|x| x as usize).collect(),
            v => v.as_u64().map(|x| x as usize).into_iter().collect(),
        };
        l.avail_more.insert(k, at);
    }
    l.cands_all = b.get("regs_cands_all").and_then(Value::as_bool).unwrap_or(false);
    for (k, v) in b.get("regs_ops").and_then(Value::as_object).into_iter().flatten() {
        l.ops.insert(k.clone(), hex(v).ok_or_else(|| format!("{}: regs_ops {k}", b.name))?);
    }
    l.model = b.get("regs_model").map(|v| serde_json::from_value(v.clone())).transpose().map_err(|e| format!("{}: regs_model: {e}", b.name))?;

    h.scratch = if default { Some(scratch14()) } else if hook("scratch").is_some() { Some(table_strings(hook("scratch"))?) } else { unported("scratch")? };
    h.scratch_x = match (&h.scratch, default) {
        (Some(p), true) => Some(scratch_x14(p)),
        _ => hook("scratch_x").map(|v| table_strings(Some(v))).transpose()?,
    };
    if let Some(x) = h.scratch_x.as_mut() {
        if let Some(gf) = X87Regs::of(b)? {
            gf.extend(&mut x[1]);
        }
    }
    for (role, key) in ORIGIN_ROLES {
        if default {
            if role == OriginRole::Ra {
                h.origin.push((role, format!("@RewriteAsReal@4={FUNC_NAME},{IL_PATH}%")));
            }
        } else if let Some(t) = hook("origin").and_then(|o| o.get(key)).and_then(Value::as_str) {
            h.origin.push((role, t.to_string()));
        }
    }
    Ok((h, l))
}

/// 14.00 and 15.00 give an x87 temp (type class 5) one of GF0..GF7 from a list and a cursor of its own: the RegAssign
/// hook logs their _RegMap and _regAvail slots (registers 31..38), the opcode and that cursor after its own values.
struct X87Regs {
    map: i64,
    avail: i64,
    pos: i64,
    name: i64,
}

impl X87Regs {
    fn of(b: &Build) -> Result<Option<X87Regs>, String> {
        if b.table.is_none() {
            return Ok(Some(X87Regs { map: 0x10d0fd10, avail: 0x10d0f9f0, pos: 0x10d0f850, name: 0x10cec7b8 }));
        }
        let version = b.get("version").and_then(Value::as_str).unwrap_or("");
        if !matches!(b.get("arch").and_then(Value::as_str), None | Some("x86")) || !(version.starts_with("14.00") || version.starts_with("15.00")) {
            return Ok(None);
        }
        let g = |k: &str| b.get("globals").and_then(|g| g.get(k)).and_then(hex);
        let need = |k: &str| g(k).ok_or_else(|| format!("{}: no global {k} in the build table", b.name));
        let pos = match g("_NextGFXPos") {
            Some(p) => p,
            None => need("_NextIntPos")? - 4,
        };
        Ok(Some(X87Regs { map: need("_RegMap")?, avail: need("_regAvail")?, pos, name: need("_RegName")? }))
    }

    fn extend(&self, hook: &mut String) {
        let (enter, exit) = hook.split_once("/x").unwrap_or((hook, ""));
        let slots = |g: i64| (0..8).map(|i| format!(",g{:x}>0x{:x}", g, 31 * 4 + 4 * i)).collect::<String>();
        let cur = format!("g{:x}>0>0~{:x}$", self.pos, self.name);
        *hook = format!("{enter}{}{},s2>4,{cur}/x{exit}{}{cur}", slots(self.map), slots(self.avail), if exit.is_empty() { "" } else { "," });
    }
}

impl Layout {
    /// What hook k is for. `pieces`: the compile had the --pieces hooks after the list.
    pub fn role(&self, k: usize, pieces: bool) -> &Role {
        const PIECES: [Role; 3] = [Role::SplitRound, Role::RefCost { src: true }, Role::RefCost { src: false }];
        match self.roles.get(k) {
            Some(r) => r,
            None if pieces => PIECES.get(k - self.roles.len()).unwrap_or(&Role::Other),
            None => &Role::Other,
        }
    }

    /// The name of integer register k (_RegName).
    pub fn reg_name(&self, k: i64) -> Option<&str> {
        match &self.model {
            Some(m) => m.names.get(k as usize).filter(|_| k > 0).map(String::as_str),
            None => X86_REGS.iter().find(|r| r.0 == k).map(|r| r.1),
        }
    }

    /// Every named register, by number.
    pub fn reg_names(&self) -> Vec<(i64, &str)> {
        match &self.model {
            Some(m) => m.names.iter().enumerate().skip(1).map(|(k, n)| (k as i64, n.as_str())).collect(),
            None => X86_REGS.to_vec(),
        }
    }

    /// The order ChoosePhysReg tries the integer registers in.
    pub fn int_order(&self) -> &[i64] {
        self.model.as_ref().and_then(|m| m.order.get("0")).map_or(&[1, 2, 3, 7, 8, 4, 6], Vec::as_slice)
    }
}

const X86_REGS: [(i64, &str); 8] = [(1, "eax"), (2, "ecx"), (3, "edx"), (4, "ebx"), (5, "esp"), (6, "ebp"), (7, "esi"), (8, "edi")];

/// A hook as a c2trace.cfg has it: its address in c2, and what it logs on entry and at the exit.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Resolved {
    pub rva: i64,
    pub enter: Vec<String>,
    pub exit: Vec<String>,
}

/// The hooks of a c2trace.cfg, by number.
fn cfg_hooks(cfg: &str) -> Result<Vec<Option<Resolved>>, String> {
    let mut out: Vec<Option<Resolved>> = vec![];
    let mut cur = None;
    for (n, ln) in cfg.lines().enumerate() {
        let f: Vec<&str> = ln.split_whitespace().collect();
        match f[..] {
            [] => {}
            ["hook", k, rva, ..] => {
                let bad = || format!("c2trace.cfg line {}: {ln}", n + 1);
                let k: usize = k.parse().map_err(|_| bad())?;
                if k > 4096 {
                    return Err(bad());
                }
                if out.len() <= k {
                    out.resize(k + 1, None);
                }
                out[k] = Some(Resolved { rva: crate::py_hex(rva).ok_or_else(bad)?, enter: vec![], exit: vec![] });
                cur = Some(k);
            }
            [w @ ("e" | "x"), spec] => if let Some(h) = cur.and_then(|k| out[k].as_mut()) {
                if w == "e" { &mut h.enter } else { &mut h.exit }.push(spec.to_string());
            },
            ["i" | "e" | "x", ..] => {}
            _ => cur = None,
        }
    }
    Ok(out)
}

/// A kept log read as this tool's.
#[derive(Serialize)]
pub struct Renumbered {
    /// None: the log's hooks are ours already
    pub log: Option<String>,
    /// how many of its hooks are ours, of how many
    pub ours: usize,
    pub hooks: usize,
}

/// The log with the hook numbers of `ours` and without the events of other hooks. Another tool's log (c2force's puts
/// the scratch hooks first) numbers its hooks otherwise. A hook is ours when it sits at the same address and logs the
/// same; the function hook (0) also when it logs only the first of our values. An error: 0 is not among them.
pub fn renumber(log: &str, cfg: &str, ours: &[Option<Resolved>]) -> Result<Renumbered, String> {
    let theirs = cfg_hooks(cfg)?;
    let same = |j: usize, o: &Resolved, t: &Resolved| o.rva == t.rva && (o == t || j == 0 && o.enter.starts_with(&t.enter));
    let map: HashMap<usize, usize> = theirs.iter().enumerate().filter_map(|(k, t)| {
        let t = t.as_ref()?;
        Some((k, ours.iter().enumerate().position(|(j, o)| o.as_ref().is_some_and(|o| same(j, o, t)))?))
    }).collect();
    let mut r = Renumbered { log: None, ours: map.len(), hooks: theirs.iter().flatten().count() };
    if theirs.len() == ours.len() && (0..ours.len()).all(|k| map.get(&k) == Some(&k)) {
        return Ok(r);
    }
    if !map.values().any(|j| *j == 0) {
        return Err("none of its hooks is the function hook (Color's entry): not a register-allocation trace".into());
    }
    let mut out = String::with_capacity(log.len());
    for ln in log.split_inclusive('\n') {
        let event = (ln.starts_with("E ") || ln.starts_with("X ")) && ln.contains('|');
        let mut f = ln.splitn(5, ' ');
        if let (true, Some(ev), Some(tid), Some(depth), Some(k)) = (event, f.next(), f.next(), f.next(), f.next().and_then(|k| k.parse().ok())) {
            if let Some(j) = map.get(&k) {
                out.push_str(&format!("{ev} {tid} {depth} {j} {}", f.next().unwrap_or("\n")));
            }
        } else {
            out.push_str(ln);
        }
    }
    r.log = Some(out);
    Ok(r)
}
