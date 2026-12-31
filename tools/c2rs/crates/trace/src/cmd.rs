//! `c2scope trace ...`: the reports made from a kept c2trace.log (docs/c2/tracer.md). tools/c2trace.py compiles and
//! starts these with the log's path.
//!
//!   c2scope trace regs LOG [--func F] [--c2 BUILD] [--pieces] [--all-classes] [--why VAR,..]
//!                      [--block N] [--blocks LO-HI] [--pass N] [--export PATH [--export-only]]
//!       the globregs Color popped and why (c2trace.py regs --help); --export writes the snapshot(s) rasim reads:
//!       PATH with %s = one file per function (%s = its decorated name, made file-safe), else the first function's.
//!       --pieces: the log was traced with --pieces (three more hooks)

use crate::{regs, regs_hooks, regs_report, regs_snapshot};
use std::collections::BTreeSet;

pub fn read_log(path: &str) -> Result<String, String> {
    let b = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let s = String::from_utf8_lossy(&b).into_owned();
    Ok(if s.contains('\r') { s.replace("\r\n", "\n").replace('\r', "\n") } else { s })
}

/// What went wrong, and the exit status it gives.
pub enum Failure {
    /// 2: the command line
    Usage(String),
    /// 1
    Error(String),
}

impl From<String> for Failure {
    fn from(e: String) -> Failure {
        Failure::Error(e)
    }
}

/// The options of a command: `--name value`, or `--name` for the flags it declares.
pub struct Args {
    given: Vec<(String, Option<String>)>,
    pub free: Vec<String>,
}

impl Args {
    pub fn parse(argv: &[String], values: &[&str], flags: &[&str]) -> Result<Args, Failure> {
        let mut a = Args { given: vec![], free: vec![] };
        let mut it = argv.iter();
        while let Some(x) = it.next() {
            if flags.contains(&x.as_str()) {
                a.given.push((x.clone(), None));
            } else if values.contains(&x.as_str()) {
                a.given.push((x.clone(), Some(it.next().ok_or_else(|| Failure::Usage(format!("{x} needs a value")))?.clone())));
            } else if x.starts_with("--") {
                return Err(Failure::Usage(format!("unknown option {x}")));
            } else {
                a.free.push(x.clone());
            }
        }
        Ok(a)
    }
    pub fn has(&self, name: &str) -> bool {
        self.given.iter().any(|g| g.0 == name)
    }
    pub fn get(&self, name: &str) -> Option<&str> {
        self.given.iter().rev().find(|g| g.0 == name).and_then(|g| g.1.as_deref())
    }
    pub fn number(&self, name: &str) -> Result<Option<usize>, Failure> {
        self.get(name).map(|x| x.parse().map_err(|_| Failure::Usage(format!("{name} {x}: not a number")))).transpose()
    }
    pub fn log(&self) -> Result<&str, Failure> {
        self.free.first().map(String::as_str).ok_or_else(|| Failure::Usage("need LOG".into()))
    }
}

/// PATH with %s = the function's name, made file-safe.
pub fn export_path(path: &str, func: &str) -> String {
    let mut safe = String::new();
    for c in func.chars() {
        let ok = c.is_alphanumeric() || matches!(c, '_' | '@' | '$');
        if ok || !safe.ends_with('\u{0}') {
            safe.push(if ok { c } else { '\u{0}' });
        }
    }
    let safe: String = safe.replace('\u{0}', "_").chars().take(120).collect();
    path.replacen("%s", &safe, 1).replace("%%", "%")
}

pub fn write_export(path: &str, func: &str, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("{path}: {e}"))?;
    println!("# exported {path} ({func})");
    Ok(())
}

pub fn run(argv: Vec<String>) -> i32 {
    let r = match argv.split_first() {
        Some((c, rest)) => match c.as_str() {
            "regs" => regs_cmd(rest),
            c => Err(Failure::Usage(format!("unknown command {c:?}"))),
        },
        None => Err(Failure::Usage("no command".into())),
    };
    match r {
        Ok(rc) => rc,
        Err(Failure::Error(e)) => {
            eprintln!("{e}");
            1
        }
        Err(Failure::Usage(e)) => {
            let doc: Vec<&str> = include_str!("cmd.rs").lines().take_while(|l| l.starts_with("//!")).map(|l| l.trim_start_matches("//!")).collect();
            eprintln!("c2scope trace: {e}\n{}", doc.join("\n"));
            2
        }
    }
}

fn regs_cmd(argv: &[String]) -> Result<i32, Failure> {
    let a = Args::parse(argv, &["--func", "--c2", "--why", "--block", "--blocks", "--pass", "--export"], &["--pieces", "--all-classes", "--export-only"])?;
    let range = a.get("--blocks").map(|r| {
        let (lo, hi) = r.split_once('-').filter(|x| !x.1.is_empty()).unwrap_or((r.trim_end_matches('-'), r.trim_end_matches('-')));
        lo.parse::<usize>().ok().zip(hi.parse::<usize>().ok()).ok_or_else(|| Failure::Usage(format!("--blocks {r}: LO-HI")))
    }).transpose()?;
    let (_, l) = regs_hooks::of(&c2core::Build::select(a.get("--c2")))?;
    let text = read_log(a.log()?)?;
    let funcs = regs::parse(&text, a.get("--func").unwrap_or(""), &l, a.has("--pieces")).map_err(|e| e.to_string())?;
    let Some(first) = funcs.first() else {
        return Err(Failure::Error(format!("no function matching {} was register-allocated", a.get("--func").map_or("None".into(), |f| format!("'{f}'")))));
    };
    if !a.has("--export-only") {
        let why: BTreeSet<String> = a.get("--why").unwrap_or("").split(',').filter(|x| !x.is_empty()).map(str::to_string).collect();
        println!("{}", regs_report::report(&funcs, &l, a.has("--all-classes"), &why));
    }
    if let Some(path) = a.get("--export") {
        let fs = if path.contains("%s") { &funcs[..] } else { std::slice::from_ref(first) };
        for f in fs {
            let to = if path.contains("%s") { export_path(path, &f.name) } else { path.to_string() };
            write_export(&to, &f.name, &regs_snapshot::snapshot(f, &l).to_json()?)?;
        }
    }
    let npass = a.number("--pass")?;
    if let Some(n) = a.number("--block")? {
        funcs.iter().for_each(|f| println!("{}", regs_report::block_view(f, n, npass)));
    }
    if let Some((lo, hi)) = range {
        funcs.iter().for_each(|f| println!("{}", regs_report::blocks(f, lo, hi, npass.unwrap_or(1))));
    }
    Ok(0)
}
