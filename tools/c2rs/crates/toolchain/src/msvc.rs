//! Microsoft's tools (cl, link, lib, ..): directly on Windows, elsewhere under this project's own Wine prefix.
//!
//! Output goes through a temporary file, never the caller's pipe: Wine's services inherit cl's stdio and would hold the
//! caller's pipe open until the Wine session ends.
use crate::builds::{Arch, Build, BuildId};
use crate::error::{io, refused, Notes, Result};
use crate::paths::{abspath, basename, exists, is_dir, is_file, join, list, tcpath, winpath, z_drive, NATIVE};
use crate::process::{self, Ran};
use crate::workspace::{Env, Workspace};
use regex::Regex;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

pub const TOOLS: [&str; 6] = ["cl", "link", "lib", "dumpbin", "undname", "ml"];
/// The most of a tool's output that is read (cl can print gigabytes).
pub const OUTPUT_CAP: u64 = 1 << 20;

/// One toolchain (a directory with VC/ and SDK/) and how its programs are run.
pub struct Msvc<'a> {
    pub ws: &'a Workspace,
    pub dir: String,
    build: Arc<Build>,
}

/// What a finished run was: `timed_out` runs were ended at their limit, and their status means nothing.
#[derive(Clone, Debug, PartialEq)]
pub struct Finished {
    pub ran: Ran,
    pub timed_out: bool,
}

/// cl says that it cannot use the precompiled header it was given.
pub fn pch_refused(text: &str) -> bool {
    static RX: OnceLock<Regex> = OnceLock::new();
    let rx = r"error C(?:1023\b|1083: Cannot open (?:precompiled header|source) file|1852\b|1853\b|2859\b|3859\b)";
    RX.get_or_init(|| Regex::new(rx).unwrap()).is_match(text)
}

fn starts(a: &str, opts: &[&str]) -> bool {
    opts.iter().any(|o| a.strip_prefix(['/', '-']).is_some_and(|r| r.starts_with(o)))
}

/// The arguments without a precompiled header (/Yu, /Fp).
pub fn without_pch(args: &[String]) -> Vec<String> {
    args.iter().filter(|a| !starts(a, &["Yu", "Fp"])).cloned().collect()
}

pub fn uses_pch(args: &[String]) -> bool {
    args.iter().any(|a| starts(a, &["Yu"]))
}

/// cl's arguments with this machine's paths as Windows programs under Wine read them.
pub fn convert(args: &[String]) -> Vec<String> {
    const OPTS: [&str; 12] = ["/libpath:", "/out:", "/def:", "/implib:", "/pdb:", "/map:", "/fo", "/fa", "/fe", "/fd", "/fp", "/i"];
    if NATIVE {
        return args.to_vec();
    }
    let one = |a: &String| {
        let low = a.to_ascii_lowercase();
        for o in OPTS {
            if low.starts_with(o) && a[o.len()..].starts_with('/') {
                return format!("{}{}", &a[..o.len()], winpath(&a[o.len()..]));
            }
        }
        if a.starts_with('/') && a.len() > 1 && exists(a) { winpath(a) } else { a.clone() }
    };
    args.iter().map(one).collect()
}

/// A compile client's view of cl's arguments: paths in full on drive Z:. Not `winpath`: that follows links, and the
/// client tells a toolchain header (already on the server) from a file to ship by the path as written. A path that has
/// a drive already is passed as written.
pub fn for_client(args: &[String]) -> Vec<String> {
    let wp = |q: &str| {
        let b = q.as_bytes();
        if b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\') { q.to_string() } else { z_drive(&abspath(q)) }
    };
    let one = |a: &String| {
        if let Some(d) = a.strip_prefix("/I").or(a.strip_prefix("-I")).filter(|d| !d.is_empty() && !d.starts_with('{')) {
            return format!("/I{}", wp(d));
        }
        if let Some((o, p)) = a.split_at_checked(3).filter(|(o, p)| matches!(*o, "/Fa" | "/Fo" | "/Fp") && !p.is_empty()) {
            return format!("{}{}", o, wp(p));
        }
        if !a.starts_with(['/', '-']) || is_file(a) {
            return wp(a); // a source: an absolute path here starts with "/" like an option
        }
        // the client reads every /E.. as "preprocess"; -EHsc is the same option as /EHsc
        if a.starts_with("/E") && a != "/E" && a != "/EP" { format!("-{}", &a[1..]) } else { a.clone() }
    };
    args.iter().map(one).collect()
}

/// Run a compile client (a Python script) until it has a free slot; None: it declined, or it crashed.
/// It exits with cl's status, 75 (every slot there is busy) or 76 (it cannot compile this).
pub fn ask_client(ws: &Workspace, client: &str, args: &[String], env: &Env, debug: Option<&str>, notes: &Notes) -> Result<Option<Ran>> {
    let mut cmd = vec![ws.python.clone(), client.to_string()];
    cmd.extend(for_client(args));
    let (mut st, mut out, mut err) = (75, String::new(), String::new());
    for attempt in 0..40u64 {
        (st, out, err) = process::capture(&cmd, env)?;
        if st != 75 {
            break;
        }
        // (a compile there is far cheaper than one more Wine process here)
        std::thread::sleep(Duration::from_millis(500 + 100 * attempt));
    }
    if matches!(st, 75 | 76) || err.contains("Traceback (most recent call last)") {
        if let Some(who) = debug {
            notes.err(format!("{}: remote compile declined ({}), compiling here\n{}{}", who, st, out, err).trim_end());
        }
        return Ok(None);
    }
    Ok(Some(Ran { status: st, text: out + &err }))
}

impl<'a> Msvc<'a> {
    /// The toolchain in `dir`; it is of the build C2_BUILD names.
    pub fn new(ws: &'a Workspace, dir: &str) -> Result<Msvc<'a>> {
        Ok(Msvc { ws, dir: dir.into(), build: ws.build()? })
    }

    /// VS8_ROOT's toolchain, else the selected build's own.
    pub fn selected(ws: &'a Workspace) -> Result<Msvc<'a>> {
        let dir = ws.env.some("VS8_ROOT").map(String::from).unwrap_or_else(|| ws.stock(&ws.build_id()));
        Msvc::new(ws, &dir)
    }

    pub fn build_id(&self) -> &BuildId {
        &self.build.id
    }

    fn at(&self, rel: &str) -> String {
        tcpath(&self.dir, rel)
    }

    /// The latest VC/Tools/MSVC/<version> of a toolchain without VC/Bin/cl.exe (Visual Studio 2017 and later).
    fn modern(&self) -> Option<String> {
        if is_file(&join(&self.at("VC/Bin"), "cl.exe")) {
            return None;
        }
        let base = self.at("VC/Tools/MSVC");
        list(&base).into_iter().map(|n| join(&base, &n)).filter(|p| is_dir(p)).max()
    }

    /// (a toolchain without an architecture is for x64 where only modern ones are asked)
    fn modern_dir(&self, x64: &str, x86: &str, old: &str) -> String {
        let is64 = matches!(self.build.arch(), None | Some(Arch::X64));
        let new = self.modern().map(|m| tcpath(&m, if is64 { x64 } else { x86 })).filter(|p| is_dir(p));
        new.unwrap_or_else(|| self.at(old))
    }

    pub fn bin(&self) -> String {
        self.modern_dir("bin/Hostx86/x64", "bin/Hostx86/x86", "VC/Bin")
    }
    pub fn include(&self) -> String {
        self.modern_dir("include", "include", "VC/INCLUDE")
    }
    pub fn lib(&self) -> String {
        self.modern_dir("lib/x64", "lib/x86", "VC/LIB")
    }

    /// The latest versioned Windows 10/11 SDK directory in base, or base itself.
    fn sdk_version(base: &str) -> String {
        if !is_dir(base) || ["ucrt", "shared", "um"].iter().any(|s| is_dir(&join(base, s))) {
            return base.into();
        }
        list(base).into_iter().filter(|n| n.starts_with("10.")).map(|n| join(base, &n)).filter(|p| is_dir(p)).max().unwrap_or_else(|| base.into())
    }

    /// SDK/Include: flat, Windows 8's shared and um, or Windows 10/11's [version/]ucrt, shared, um.
    pub fn sdk_include(&self) -> Vec<String> {
        let inc = self.at("SDK/Include");
        let root = Self::sdk_version(&inc);
        let split = is_dir(&join(&root, "um")) || is_dir(&join(&root, "ucrt"));
        if split && !exists(&join(&inc, "windows.h")) {
            return ["ucrt", "shared", "um"].iter().map(|s| join(&root, s)).filter(|p| is_dir(p)).collect();
        }
        vec![inc]
    }

    /// SDK/Lib: flat, or [version/]{ucrt,um}/{x64,x86}.
    pub fn sdk_lib(&self) -> Vec<String> {
        let lib = self.at("SDK/Lib");
        let root = Self::sdk_version(&lib);
        let arch = if self.build.arch() == Some(Arch::X64) { "x64" } else { "x86" };
        let dirs: Vec<String> = ["ucrt", "um"].iter().map(|s| join(&join(&root, s), arch)).filter(|p| is_dir(p)).collect();
        if dirs.is_empty() { vec![lib] } else { dirs }
    }

    /// The directories of the compiler's programs and the DLLs beside them (mspdb*.dll may lie elsewhere).
    pub fn tool_dirs(&self) -> Vec<String> {
        let bin = self.bin();
        let dirs = [bin.clone(), self.at("Common7/IDE"), self.at("COMMON/MSDEV98/BIN")];
        let v: Vec<String> = dirs.iter().filter(|p| exists(p)).map(|p| winpath(p)).collect();
        if v.is_empty() { vec![winpath(&bin)] } else { v }
    }

    pub fn prefix(&self) -> String {
        self.ws.env.some("VS8_PREFIX").map(String::from).unwrap_or_else(|| self.ws.path("work/toolchain/wineprefix"))
    }

    /// The environment its programs run in.
    pub fn env(&self) -> Env {
        let mut e = self.ws.env.clone();
        let dirs = self.tool_dirs().join(";");
        if NATIVE {
            // cl finds its DLLs beside itself; PATH is for the ones it starts
            let path = format!("{};{}", dirs, e.get("PATH").unwrap_or(""));
            e.set("PATH", path);
        } else {
            e.set("WINEPREFIX", self.prefix()).set("WINEDEBUG", "-all").set("WINEPATH", dirs);
        }
        let all = |v: Vec<String>| v.iter().map(|p| winpath(p)).collect::<Vec<_>>().join(";");
        e.set("INCLUDE", all([vec![self.ws.path("src/include"), self.include()], self.sdk_include()].concat()));
        e.set("LIB", all([vec![self.lib()], self.sdk_lib()].concat()));
        e
    }

    /// Start the Wine prefix's server if it is not running (Windows: nothing).
    pub fn ensure_wine(&self, env: &Env, reset: bool) -> Result<()> {
        #[cfg(unix)]
        crate::wine::Prefix { dir: &self.prefix(), env }.ensure(reset)?;
        #[cfg(windows)]
        let _ = (env, reset);
        Ok(())
    }

    fn wine_answers(&self, env: &Env) -> bool {
        #[cfg(unix)]
        return crate::wine::Prefix { dir: &self.prefix(), env }.answers();
        #[cfg(windows)]
        {
            let _ = env;
            true
        }
    }

    /// The client that takes plain compiles, when cl compiles go to a server first.
    fn client(&self) -> Option<String> {
        let c = self.ws.path("tools/remote/c2s_client.py");
        (!self.ws.env.is("MSVC_REMOTE", "0") && !self.ws.env.is("C2TRACE_REMOTE", "0") && is_file(&c)).then_some(c)
    }

    pub fn remote_on(&self) -> bool {
        self.client().is_some()
    }

    /// A plain compile on the server, with this build's traced compiler there and no configuration, so its c2trace.dll
    /// stays idle. None: compile here.
    pub fn run_remote(&self, args: &[String], notes: &Notes) -> Result<Option<Ran>> {
        let Some(client) = self.client() else { return Ok(None) };
        let mut e = self.ws.env.clone();
        e.set("MB_RC_TC", basename(&self.ws.traced(&self.build.id))).set("MB_RC_PLAIN", "1");
        e.unset("MB_RC_TRACE_CFG").unset("MB_RC_TRACE_LOG");
        ask_client(self.ws, &client, args, &e, self.ws.env.some("MSVC_REMOTE_DEBUG").map(|_| "msvc"), notes)
    }

    /// Run a tool: cl on a compile server when one takes it, everything else here.
    pub fn run(&self, tool: &str, args: &[String], limit: Option<Duration>, notes: &Notes) -> Result<Finished> {
        let done = |ran| Ok(Finished { ran, timed_out: false });
        if tool == "cl" {
            let mut r = self.run_remote(args, notes)?;
            if r.as_ref().is_some_and(|r| r.status != 0 && uses_pch(args) && pch_refused(&r.text)) {
                // a header the cl there cannot use (made here, or its source is gone there): the whole unit there
                r = self.run_remote(&without_pch(args), notes)?;
            }
            if let Some(r) = r {
                return done(r);
            }
        }
        self.run_here(tool, args, &[], limit)
    }

    /// Run a tool on this machine, with `more` in its environment. C2_NO_LOCAL=1: nothing runs under Wine, status 97.
    pub fn run_here(&self, tool: &str, args: &[String], more: &[(&str, String)], limit: Option<Duration>) -> Result<Finished> {
        if self.ws.env.is("C2_NO_LOCAL", "1") && !NATIVE {
            let text = format!("msvc: C2_NO_LOCAL=1: no compile server took this {}, and nothing is compiled here\n", tool);
            return Ok(Finished { ran: Ran { status: 97, text }, timed_out: false });
        }
        let env = self.env().with(more);
        self.ensure_wine(&env, false)?;
        let mut cmd = if NATIVE { vec![] } else { vec!["wine".to_string()] };
        cmd.push(join(&self.bin(), &format!("{}.exe", tool)));
        cmd.extend(convert(args));
        let first = self.once(&cmd, &env, limit)?;
        let (st, text) = (first.ran.status, &first.ran.text);
        if NATIVE || first.timed_out {
            return Ok(first);
        }
        if st != 0 && text.contains("cannot find the server port") {
            // a stale server socket can answer a connect while wine cannot reach the server: reset the prefix once
            self.ensure_wine(&env, true)?;
        } else if tool == "cl" && st > 0 && text.trim().is_empty() {
            // cl failed without a word: every failure of its own prints something, so cl did not get to run. Once more;
            // the server is reset only when a trivial client fails on it too (a reset ends every compile running in the
            // prefix). A second silent failure is returned as it is.
            if !self.wine_answers(&env) {
                self.ensure_wine(&env, true)?;
            }
        } else {
            return Ok(first);
        }
        self.once(&cmd, &env, limit)
    }

    fn once(&self, cmd: &[String], env: &Env, limit: Option<Duration>) -> Result<Finished> {
        let name = crate::paths::temp_name("c2out_");
        let out = io(&name, std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&name))?;
        let r = start(cmd, env, &out, limit);
        drop(out);
        let text = std::fs::File::open(&name).and_then(|f| {
            let mut b = vec![];
            std::io::Read::read_to_end(&mut std::io::Read::take(f, OUTPUT_CAP), &mut b)?;
            Ok(b.iter().map(|c| *c as char).collect::<String>())
        });
        let _ = std::fs::remove_file(&name);
        let (st, text) = (r?, io(&name, text)?);
        Ok(Finished { ran: Ran { status: st.unwrap_or(-9), text }, timed_out: st.is_none() })
    }
}

/// Run cmd with its output in `out`; None: ended at the limit, with everything it started.
pub fn start(cmd: &[String], env: &Env, out: &std::fs::File, limit: Option<Duration>) -> Result<Option<i32>> {
    let mut c = process::command(cmd, env);
    c.stdout(io("output", out.try_clone())?).stderr(io("output", out.try_clone())?);
    #[cfg(unix)]
    let p = c.spawn();
    #[cfg(windows)]
    let p = crate::win::spawn(&mut c);
    let mut p = match p {
        Ok(p) => p,
        Err(e) => return refused(format!("{}: {}", cmd[0], e)),
    };
    let r = io(&cmd[0], process::wait(&mut p, limit))?;
    if r.is_none() {
        process::kill_tree(&mut p);
    }
    Ok(r)
}
