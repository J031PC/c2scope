//! What Python asks of this crate in its own process (crates/pyext: `c2scope_py.trace(call, log)`): one JSON call in,
//! one JSON answer out. The tools that print start the binary instead (cmd.rs).

use crate::{regs, regs_hooks, regs_snapshot};
use c2core::Build;
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
struct Request {
    /// the build's name and the repository its table is in
    build: String,
    root: String,
    #[serde(flatten)]
    call: Call,
}

#[derive(Deserialize)]
#[serde(tag = "call", rename_all = "snake_case")]
enum Call {
    /// the hook lists of the register reports
    Hooks,
    /// c2regs.parse: the functions of a regs log
    Regs {
        func: String,
        pieces: bool,
    },
    /// c2regs.export: the snapshot of the k-th of them
    RegsExport {
        func: String,
        pieces: bool,
        k: usize,
    },
    /// a kept log's hook numbers made those of `hooks`
    Renumber {
        cfg: String,
        hooks: Vec<Option<regs_hooks::Resolved>>,
    },
}

/// The build `name`, its table read from `root`.
pub fn build_at(root: &str, name: &str) -> Result<Build, String> {
    let name = c2core::build_name(name);
    if name == c2core::DEFAULT_BUILD {
        return Ok(Build { name, table: None });
    }
    let p = Path::new(root).join("tools/c2builds").join(format!("{name}.json"));
    let text = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    let table = serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(Build { name, table: Some(table) })
}

fn json<T: serde::Serialize>(x: &T) -> Result<String, String> {
    serde_json::to_string(x).map_err(|e| e.to_string())
}

pub fn call(request: &str, log: &str) -> Result<String, String> {
    let r: Request = serde_json::from_str(request).map_err(|e| format!("trace call: {e}"))?;
    let (lists, layout) = regs_hooks::of(&build_at(&r.root, &r.build)?)?;
    let parse = |func: &str, pieces| regs::parse(log, func, &layout, pieces).map_err(|e| e.to_string());
    match r.call {
        Call::Hooks => json(&lists),
        Call::Regs { func, pieces } => json(&parse(&func, pieces)?.iter().map(|f| regs_snapshot::view(f, &layout)).collect::<Vec<_>>()),
        Call::RegsExport { func, pieces, k } => {
            let fs = parse(&func, pieces)?;
            json(&regs_snapshot::snapshot(fs.get(k).ok_or("no such function in the log")?, &layout))
        }
        Call::Renumber { cfg, hooks } => json(&regs_hooks::renumber(log, &cfg, &hooks)?),
    }
}
