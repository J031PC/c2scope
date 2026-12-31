//! Compile servers on another machine, used for every traced compile when one is reachable.
//!
//! The clients come from C2TRACE_REMOTE (one path; "0" turns remote compiles off) or from ~/.config/c2trace-remote: one
//! client per line, tried in order, each optionally followed by the build prefixes it serves (`/path/client.py 13.10`).
//! A client takes cl's arguments, MB_RC_TC (the traced compiler directory's name), MB_RC_TRACE_CFG and MB_RC_TRACE_LOG,
//! ships the source and the headers it reaches, and writes the listing, object and trace log back.
use crate::builds::BuildId;
use crate::error::{Notes, Result};
use crate::msvc::{ask_client, pch_refused, uses_pch, without_pch};
use crate::paths::{basename, exists, expanduser, is_file};
use crate::process::Ran;
use crate::workspace::{Env, Workspace};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[derive(Clone, Debug, PartialEq)]
pub struct Client {
    pub path: String,
    /// the builds it serves, by prefix; none: all
    pub builds: Vec<String>,
}

/// The clients of the configuration file.
pub fn configured_clients(env: &Env) -> Vec<Client> {
    let home = env.some("HOME").or(env.some("USERPROFILE"));
    let text = std::fs::read_to_string(expanduser("~/.config/c2trace-remote", home)).unwrap_or_default();
    let mut out = vec![];
    for ln in text.lines() {
        let mut w = ln.split_whitespace();
        if let Some(p) = w.next().filter(|p| !p.starts_with('#')) {
            out.push(Client { path: expanduser(p, home), builds: w.map(String::from).collect() });
        }
    }
    out
}

/// The clients in use.
pub fn clients(env: &Env) -> Vec<Client> {
    match env.some("C2TRACE_REMOTE") {
        Some("0") => vec![],
        Some(p) => vec![Client { path: p.into(), builds: vec![] }],
        None => configured_clients(env),
    }
}

/// Would a traced compile that no server took be refused rather than run here? Only while a server is configured, and
/// not when local compiles were asked for (--allow-local, C2S_OFF=1, C2TRACE_REMOTE=0).
pub fn local_refused(env: &Env) -> bool {
    !env.is("EFFECTMINE_ALLOW_LOCAL", "1") && !env.is("C2S_OFF", "1") && !clients(env).is_empty()
}

/// A traced compile on a server; None: compile here.
pub fn run(ws: &Workspace, build: &BuildId, args: &[String], cfg: &str, log: &str, notes: &Notes) -> Result<Option<Ran>> {
    // headers a server refused before: those compiles go there without them
    static PCH_LOCAL: Mutex<Option<HashSet<String>>> = Mutex::new(None);
    let has = |f: &dyn Fn(&str) -> bool| args.iter().any(|a| f(a));
    if has(&|a| matches!(a, "/Zi" | "/ZI" | "/Z7") || a.get(..3).is_some_and(|o| o.eq_ignore_ascii_case("/GL"))) {
        return Ok(None); // /GL objects belong to the local link
    }
    let mut pch = args.iter().find(|a| uses_pch(args) && (a.starts_with("/Fp") || a.starts_with("-Fp"))).cloned();
    let plain = without_pch(args);
    let mut args = args;
    if pch.as_ref().is_some_and(|p| PCH_LOCAL.lock().unwrap().as_ref().is_some_and(|s| s.contains(p))) {
        (args, pch) = (&plain, None);
    }
    for c in clients(&ws.env) {
        if !is_file(&c.path) || !(c.builds.is_empty() || c.builds.iter().any(|b| build.as_str().starts_with(b))) {
            continue;
        }
        let mut r = one(ws, build, &c, args, cfg, log, notes)?;
        if let Some(p) = pch.as_ref().filter(|_| r.as_ref().is_none_or(|r| r.status != 0 && pch_refused(&r.text))) {
            // a header the cl there cannot use, or the client would not ship: the whole unit there instead
            PCH_LOCAL.lock().unwrap().get_or_insert_with(HashSet::new).insert(p.clone());
            let _ = std::fs::remove_file(log);
            r = one(ws, build, &c, &plain, cfg, log, notes)?;
        }
        if r.is_some() {
            return Ok(r);
        }
    }
    Ok(None)
}

fn one(ws: &Workspace, build: &BuildId, c: &Client, args: &[String], cfg: &str, log: &str, notes: &Notes) -> Result<Option<Ran>> {
    static SAID: AtomicBool = AtomicBool::new(false);
    // only /Zi writes a PDB, and /Zi compiles stay here
    let args: Vec<String> = args.iter().filter(|a| !a.starts_with("/Fd") && !a.starts_with("-Fd")).cloned().collect();
    let mut e = ws.env.clone();
    e.set("MB_RC_TC", basename(&ws.traced(build))).set("MB_RC_TRACE_CFG", cfg).set("MB_RC_TRACE_LOG", log);
    let r = ask_client(ws, &c.path, &args, &e, ws.env.some("C2TRACE_REMOTE_DEBUG").map(|_| "c2trace"), notes)?;
    let r = r.filter(|r| r.status != 0 || exists(log));
    if r.is_some() && !SAID.swap(true, Ordering::Relaxed) {
        let who = basename(&c.path);
        notes.err(format!("c2trace: traced compiles run on the remote compile server ({}); C2TRACE_REMOTE=0 keeps them local", who));
    }
    Ok(r)
}
