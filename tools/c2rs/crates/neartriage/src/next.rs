//! The next command to run for a verdict (AGENTS.md "Which tool for which symptom").
use crate::ins::rx;
use crate::result::{Class, Res};
use serde::{Deserialize, Serialize};

/// The compiler build, as tools/c2build.py names it.
#[derive(Clone, Serialize, Deserialize, Debug, Default)]
pub struct Target {
    pub x64: bool,
    /// the canonical name, e.g. `15.00.30729.1`
    pub name: String,
    /// the build has a table (every build but 14.00)
    pub table: bool,
    pub has_ncol: bool,
    pub has_symkeys: bool,
    pub has_slots: bool,
    pub has_probes: bool,
}

impl Target {
    /// `sel`: a `--c2` value, else C2_BUILD.
    pub fn select(sel: Option<&str>) -> Target {
        let b = c2core::Build::select(sel);
        let hook = |k: &str| b.get("hooks").and_then(|h| h.get(k)).is_some();
        Target {
            x64: b.get("arch").and_then(|v| v.as_str()) == Some("x64"),
            has_ncol: hook("ncol"),
            has_symkeys: hook("symkeys"),
            has_slots: hook("slots"),
            has_probes: b.get("probes").is_some_and(|p| p.as_object().map_or(true, |m| !m.is_empty())),
            table: b.table.is_some(),
            name: b.name,
        }
    }
    /// The shortest `--c2` spelling of this build.
    pub fn cli_name(&self) -> String {
        c2core::ALIASES.iter().filter(|(k, v)| *v == self.name && rx!(r"\A\d+\.[\d.]+\z").is_match(k)).map(|(k, _)| *k)
            .min_by_key(|k| (k.len(), *k)).map_or_else(|| self.name.clone(), str::to_string)
    }
}

/// What the next commands are written from.
#[derive(Clone, Serialize, Deserialize, Debug, Default)]
#[serde(default)]
pub struct Ctx {
    pub src: Option<String>,
    pub func: Option<String>,
    pub orig: Option<String>,
    pub draft: Option<String>,
    pub flags: Option<String>,
}

impl Ctx {
    pub fn get<'a>(v: &'a Option<String>, or: &'a str) -> &'a str {
        v.as_deref().filter(|s| !s.is_empty()).unwrap_or(or)
    }
}

/// Every `uv run tools/NAME.py` command of a text with `--c2 BUILD` after the tool's name.
pub fn with_build(cmd: &str, build: &str) -> String {
    let cmd = cmd.replace("--c2 BUILD", &format!("--c2 {}", build));
    let re = rx!(r"uv run tools/\w+\.py");
    let found: Vec<(usize, usize)> = re.find_iter(&cmd).map(|m| (m.start(), m.end())).collect();
    let mut out = cmd[..found.first().map_or(cmd.len(), |f| f.0)].to_string();
    for (k, &(a, b)) in found.iter().enumerate() {
        let rest = &cmd[b..found.get(k + 1).map_or(cmd.len(), |f| f.0)];
        out.push_str(&cmd[a..b]);
        let has = rest.match_indices("--c2 ").any(|(i, _)| rest[..i].chars().next_back().is_none_or(char::is_whitespace));
        if !has {
            out.push_str(&format!(" --c2 {}", build));
        }
        out.push_str(rest);
    }
    out
}

pub fn next_step(t: &Target, res: &Res, ctx: &Ctx) -> String {
    let mut cmd = step(t, res, ctx);
    if !cmd.is_empty() && t.table {
        let n = t.cli_name();
        cmd = with_build(&cmd, &n);
        cmd += &format!("   [compiler: `--c2 {}` on every tool named here, or C2_BUILD={} in the environment]", n, n);
    }
    cmd
}

fn step(t: &Target, res: &Res, ctx: &Ctx) -> String {
    let s = Ctx::get(&ctx.src, "SRC");
    let f = Ctx::get(&ctx.func, "F");
    let o = Ctx::get(&ctx.orig, "orig.s");
    let fl = Ctx::get(&ctx.flags, "FLAGS");
    let d = Ctx::get(&ctx.draft, "my.s");
    let obj = |p: &str| p.to_lowercase().ends_with(".obj") || p.to_lowercase().ends_with(".o");
    let d = if obj(d) { "my.s" } else { d }; // callform reads listings
    let o = if obj(o) { "orig.s" } else { o };
    let u = "uv run tools/";
    let (cls, sub) = (res.cls(), res.sub.as_deref().unwrap_or(""));
    let ncolor_x86 = t.table && t.name.starts_with("17.00") && !t.x64;
    let il = |at: &str| format!("{u}c2trace.py il {s} --func {f} --at {at} -- {fl}");
    if t.x64 {
        if t.has_ncol && t.has_symkeys {
            let v = match cls {
                Class::Registers => Some(format!("{u}c2ncol.py {s} --func {f} --why -- {fl}   (then ncolsim.py whatif)")),
                Class::OperandOrder => Some(format!("{u}addrwhy.py {s} --func {f} --asm-vs {o} -- {fl}")),
                Class::IssueOrder => Some(format!("{u}c2sched_x64.py {s} --func {f} --ready -- {fl}")),
                Class::Slots => Some(format!("{u}c2force.py {s} --func {f} --image EXE --va VA --size N -- {fl}   (slot lines: which \
                    element goes where)")),
                _ => None,
            };
            if let Some(v) = v.filter(|_| !(cls == Class::OperandOrder && sub != "sib")) {
                return v;
            }
        } else {
            let v = match cls {
                Class::Registers => Some(if t.has_ncol {
                    format!("{u}c2ncol.py {s} --func {f} --why -- {fl}   (then ncolsim.py whatif)")
                } else {
                    il("@NColor@4,@Encode@4") + "   (c2ncol is not ported to this build)"
                }),
                Class::IssueOrder => Some(if t.has_probes || matches!(t.name.as_str(), "19.29.30159-x64" | "19.38.33145-x64") {
                    format!("{u}c2sched_x64.py {s} --func {f} --ready -- {fl}")
                } else {
                    il("@Schedule@8,@Encode@4") + "   (c2sched_x64 is not ported to this build)"
                }),
                Class::Slots => Some(if t.has_slots {
                    format!("{u}c2slots.py {s} --func {f} -- {fl}")
                } else {
                    il("@NColor@4,@Encode@4") + "   (c2slots is not ported to this build)"
                }),
                Class::FrameSize => Some(il("@NColor@4,@Encode@4")),
                Class::TailMerge => Some(il("@FgDoLateFlowOpts@8,@Encode@4")),
                Class::BlockOrder => Some(il("@FgCodeMotion@4,@Encode@4")),
                Class::OperandOrder => Some(if t.has_ncol && sub == "sib" {
                    format!("{u}addrwhy.py {s} --func {f} --asm-vs {o} -- {fl}")
                } else {
                    il("@Lower@4,@NColor@4") + "   (symkeys is not ported to this build)"
                }),
                Class::Motion => Some(format!("{u}c2trace.py il {s} --func {f} --diff @Lower@4,@Schedule@8 -- {fl}")),
                Class::SavedSet => Some(format!("{u}icount.py {s} --func {f} --asm-vs {o} -- {fl}")),
                _ => None,
            };
            if let Some(v) = v {
                return v;
            }
        }
    }
    if ncolor_x86 && cls == Class::Registers {
        // cl 17.00 x86 runs NColor: regs / scratch / rasim do not apply
        return format!("{u}c2ncol.py {s} --func {f} --why -- {fl}   (then ncolsim.py why / whatif)");
    }
    if cls == Class::Values && sub == "biased-pointer" {
        // which access a loop pointer starts at follows the order the loop body reads the fields in (loopopt.md 4)
        let fams = "swap,reread,subst,alias,unalias";
        if !res.detail.iter().any(|d| d.contains("a loop pointer")) {
            return format!("{u}rwsweep.py {s} --func {f} --asm-vs {o} --families {fams} -- {fl}");
        }
        return format!("{u}c2trace.py il {s} --func {f} --at @LoptStrengthReduce@12,@LoptFindInductionVariables@4,\
            @LoptEliminateInductionVariables@8 -- {fl}   (the loop's pointers before and after they are merged into one: \
            loopopt.md 4; then the order the body reads the fields in: rwsweep.py --families {fams})");
    }
    let hint = if cls == Class::IssueOrder && res.regs.as_deref() == Some("scratch") {
        "   (a scratch register differs too: where a moved instruction needs it, the pick decided the order; start with \
         c2trace.py scratch --why)"
    } else {
        ""
    };
    match cls {
        Class::Structure => format!("{u}lift.py {s} --func {f} --asm-vs {o} -- {fl}   (what the original computes; judge.py --listing \
            for equivalence; a draft much longer or shorter with the same logic: {u}callset.py {o} {d} --func F, which callees one \
            side expands inline; no source yet, or the draft is another function: {u}il2c_lift.py lift BINARY VA --size N --c2 BUILD \
            writes a first C++ draft from the binary, start there)"),
        Class::Calls => format!("{u}callset.py {o} {d} --func F  (per callee: calls in the original / in the draft, which side \
            expands it inline); dispatch forms: {u}callform.py {o} {d} --targets"),
        Class::TailMerge => format!("{u}c2trace.py merges {s} --func {f} --pairs -- {fl}   (then c2force --derive flow)"),
        Class::SavedSet => format!("{u}icount.py {s} --func {f} --asm-vs {o} -- {fl}   (one saved register more or fewer: \
            c2trace.py regs)"),
        Class::X87Fxch => format!("{u}symkeys.py sites {s} --func {f} -- {fl}   (x87 operand order; icount's flags: line for \
            /fp:fast; a sum whose terms come in an order no spelling of ONE expression gives: accumulate in separate statements, \
            `d = y*y; d += z*z; d += x*x;`, first the term the original computes first)"),
        Class::Count => format!("{u}icount.py {s} --func {f} --asm-vs {o} -- {fl}"),
        Class::Values => format!("{u}lift.py {s} --func {f} --asm-vs {o} -- {fl}   (a constant, member offset or type: the \
            declaration)"),
        Class::FrameSize => format!("{u}slotwant.py {s} --func {f} --asm-vs {o} -- {fl}"),
        Class::BlockOrder => format!("{u}c2trace.py merges {s} --func {f} -- {fl}   (layout.md; rwsweep --families cflow for an \
            inverted branch)"),
        Class::Motion => format!("{u}c2trace.py il {s} --func {f} --diff @Globregs@4,@Color@4 -- {fl}   (which pass moved it)"),
        Class::IssueOrder => format!("{u}schedwant.py {s} --func {f} --asm-vs {o} -- {fl}{hint}   (no answer there: the variant \
            search, {u}rwsweep.py {s} --func {f} --asm-vs {o} -- {fl}; your own spellings: tsweep.py with {{{{a<|>b}}}})"),
        Class::Slots => format!("{u}c2trace.py slots {s} --func {f} --orig {o} -- {fl}   (a local stored once before a branch and \
            addressed in every arm: one declaration at the head of each arm, slots.md rule 3)"),
        Class::Pad => format!("{u}c2trace.py loopheads {s} --func {f} --orig {o} -- {fl}"),
        Class::OperandOrder => match sub {
            "sib" => format!("{u}addrwhy.py {s} --func {f} --asm-vs {o} -- {fl}"),
            "compare" => format!("{u}rwsweep.py {s} --func {f} --asm-vs {o} --families cmp -- {fl}   (symkeys.py sites for the \
                compare's key)"),
            _ => format!("{u}symkeys.py sites {s} --func {f} -- {fl}   (then symkeys.py levers)"),
        },
        Class::Registers => match sub {
            "scratch" => format!("{u}c2trace.py scratch {s} --func {f} --why -- {fl}"),
            "x87" => format!("{u}c2trace.py regs {s} --func {f} --export snap.json -- {fl}; then rasim check snap.json --predict"),
            _ => format!("{u}c2trace.py regmap {s} --func {f} --asm-vs {o} --all -- {fl}   (then rasim want; regs --why A,B for \
                two swapped callee-saved values)"),
        },
        Class::Match | Class::Error => String::new(),
    }
}
