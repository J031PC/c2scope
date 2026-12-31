//! The front end's output kept between traced compiles of one unchanged source: only c2 runs again.
//!
//! cl runs two programs: c1 / c1xx (the front end) writes a few intermediate files, and c2 reads them. On a unit with 200
//! headers the front end is most of the time, and every tool, and every trial of c2force, repeats it for one source.
//!
//!   first    cl ... /Bk<dir>/il /showIncludes      /Bk (undocumented): the intermediate files stay, under that name
//!   then     cl ... /Bk<copy>/il /B1 /Bx nofe.dll  /B1, /Bx (undocumented): the C and C++ front end to run; nofe.dll does
//!                                                  nothing, so c2 reads the kept files
//!
//! cl still starts c2 with its own arguments, so listing and object are the ones of a whole compile, byte for byte. Kept
//! output is used for the same source text and path, arguments, front end and compiler, with every header cl said it read
//! (`<..>` ones and the toolchain's too) unchanged. A failure of the short run is never a result: the whole compile
//! decides (except c2's own internal error, which the front end has no part in). C2_FECACHE=0 turns it off.
use crate::builds::BuildId;
use crate::ccache::{file_sha, Cache, Mode};
use crate::error::{Error, Notes, Result};
use crate::msvc::OUTPUT_CAP;
use crate::paths::{abspath, host_path, is_file, join, list, winpath, TempDir};
use crate::process::Ran;
use crate::workspace::Workspace;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

/// Compilers whose cl takes the switches and gives the whole compile's bytes.
const BUILDS: [&str; 7] = ["13.00.9466", "13.10.", "14.00.50727", "14.00.6251", "15.00.30729", "15.00.8153", "17.00."];

const NOFE: &str = "/* a front end that does nothing: its output is there already (tools/fecache.py) */
int __stdcall DllEntry(void *h, unsigned r, void *p) { return 1; }
__declspec(dllexport) int __stdcall InvokeCompilerPass(int a, int b, int c) { return 0; }
__declspec(dllexport) int __stdcall InvokeCompilerPassW(int a, int b, int c, int d) { return 0; }
__declspec(dllexport) int __stdcall AbortCompilerPass(int a) { return 0; }
__declspec(dllexport) int __stdcall CloseTypeServerPDB(void) { return 0; }
";

/// How a compile's front end went.
#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub enum FrontEnd {
    /// a whole compile
    #[default]
    Ran,
    /// a whole compile whose front end's output is kept now
    Kept,
    /// c2 alone, on kept output
    Reused,
}

/// A kept front end run.
#[derive(Serialize, Deserialize)]
struct Kept {
    files: Vec<String>,
    /// every file it read, with its hash
    deps: BTreeMap<String, String>,
    out: String,
}

pub fn runs_here(b: &BuildId) -> bool {
    b.is_default() || BUILDS.iter().any(|x| b.as_str().starts_with(x))
}

/// Not with options that change what cl runs, or with which the front end writes or reads another file than its output:
/// precompiled headers, debug information, /GL.
fn refuses(a: &str) -> bool {
    static RX: OnceLock<Regex> = OnceLock::new();
    let rx = r"^(?:[/-](?:Y|GL|Z[iI7]|clr|EP?$|P$|Z[sg]|MP|F[rR]|analyze|B|showIncludes|LTCG|link)|@)";
    RX.get_or_init(|| Regex::new(rx).unwrap()).is_match(a)
}

pub fn usable(ws: &Workspace, args: &[String]) -> bool {
    !ws.env.is("C2_FECACHE", "0") && Cache::new(ws).mode() == Mode::On && runs_here(&ws.build_id()) && !args.iter().any(|a| refuses(a))
}

/// A compiler run: arguments -> status and output.
pub type RunCl<'a> = dyn Fn(&[String]) -> Result<Ran> + 'a;

pub struct FrontEndCache<'a> {
    pub ws: &'a Workspace,
    /// the traced compiler's directory
    pub bin: &'a str,
    /// runs the traced cl
    pub run: &'a RunCl<'a>,
    /// runs the cl nofe.dll is built with
    pub build: &'a RunCl<'a>,
    /// removes what a failed short run left behind
    pub clean: &'a dyn Fn(),
    pub notes: &'a Notes,
}

impl FrontEndCache<'_> {
    /// The path of nofe.dll in the traced toolchain, built there the first time; None when it cannot be.
    fn nofe(&self) -> Option<String> {
        static DONE: Mutex<BTreeMap<String, bool>> = Mutex::new(BTreeMap::new());
        let p = join(self.bin, "nofe.dll");
        let mut done = DONE.lock().unwrap();
        let there = match done.get(&p) {
            Some(b) => *b,
            None => {
                if !is_file(&p) {
                    let _ = self.build_nofe(&p); // (without it every compile is a whole one)
                }
                is_file(&p)
            }
        };
        done.insert(p.clone(), there);
        there.then_some(p)
    }

    fn build_nofe(&self, to: &str) -> Result<()> {
        let bad = |e: std::io::Error| Error::Refused(e.to_string());
        let d = TempDir::new("c2nofe_").map_err(bad)?;
        let (src, dll) = (d.file("nofe.c"), d.file("nofe.dll"));
        std::fs::write(&src, NOFE).map_err(bad)?;
        let args = ["/nologo", "/O1", "/LD", &src, &format!("/Fo{}", d.file("nofe.obj")), &format!("/Fe{}", dll), "/link", "/NODEFAULTLIB", "/ENTRY:DllEntry@12"];
        if (self.build)(&args.map(String::from))?.status == 0 {
            crate::paths::replace_file(to, &std::fs::read(&dll).map_err(bad)?).map_err(bad)?;
        }
        Ok(())
    }

    fn cache(&self) -> Cache<'_> {
        Cache::new(self.ws)
    }

    /// The kept run of k, if every file it read is unchanged: (its directory, it).
    fn kept(&self, k: &str) -> Option<(String, Kept)> {
        let e = self.cache().get(k)?;
        let info: Kept = self.cache().meta(&e)?;
        let same = info.deps.iter().all(|(p, h)| file_sha(p).is_ok_and(|x| x == *h));
        if !same {
            let _ = std::fs::remove_dir_all(&e);
        }
        same.then_some((e, info))
    }

    /// Run cl with args, the source last.
    pub fn compile(&self, args: &[String], src: &str) -> Result<(Ran, FrontEnd)> {
        let whole = || Ok(((self.run)(args)?, FrontEnd::Ran));
        let Some((last, opts)) = args.split_last().filter(|_| usable(self.ws, args)) else { return whole() };
        let Some(dll) = self.nofe() else { return whole() };
        let full = abspath(src);
        let mut extra = vec![full.clone(), "front end 1".into()];
        for n in ["cl.exe", "c1.dll", "c1xx.dll"] {
            let Ok(h) = file_sha(&join(self.bin, n)) else { return whole() };
            extra.push(h);
        }
        let extra: Vec<&[u8]> = extra.iter().map(|x| x.as_bytes()).collect();
        let Ok(k) = self.cache().key(src, args, &extra) else { return whole() };
        // threads that compile one source wait for the first one's front end; the others then run at once
        static KEYS: OnceLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> = OnceLock::new();
        let lock = KEYS.get_or_init(Default::default).lock().unwrap().entry(k.clone()).or_default().clone();
        let Ok(d) = TempDir::new("c2fe_") else { return whole() };
        let il = format!("/Bk{}", winpath(&d.file("il")));
        let with = |more: &[String]| -> Vec<String> { [opts, more, std::slice::from_ref(last)].concat() };
        {
            let _one = lock.lock().unwrap_or_else(|e| e.into_inner());
            if self.kept(&k).is_none() {
                return self.first(args, &with(&[il, "/showIncludes".into()]), &full, &k, &d);
            }
        }
        if let Some((e, info)) = self.kept(&k) {
            if info.files.iter().all(|n| std::fs::copy(join(&e, n), d.file(n)).is_ok()) {
                // (else it was pruned meanwhile)
                let w = winpath(&dll);
                let r = (self.run)(&with(&[il, format!("/B1{}", w), format!("/Bx{}", w)]))?;
                if r.status == 0 || r.text.contains("C1001") {
                    return Ok((Ran { status: r.status, text: merge(&info.out, &r.text) }, FrontEnd::Reused));
                }
                (self.clean)();
            }
        }
        whole()
    }

    /// The first run of a source, whose front end's output is kept.
    fn first(&self, args: &[String], keeping: &[String], src: &str, k: &str, d: &TempDir) -> Result<(Ran, FrontEnd)> {
        let t0 = SystemTime::now();
        let r = (self.run)(keeping)?;
        if r.text.len() as u64 >= OUTPUT_CAP {
            (self.clean)(); // cut there: the list of headers may not be whole
            return Ok(((self.run)(args)?, FrontEnd::Ran));
        }
        let (read, out) = split(&r.text);
        let mut files: Vec<String> = list(&d.path).into_iter().filter(|n| n.starts_with("il")).collect();
        files.sort();
        let dep = |p: String| {
            // edited while cl read it, or a name this machine cannot read: not kept
            let old = std::fs::metadata(&p).and_then(|m| m.modified()).is_ok_and(|t| t < t0);
            file_sha(&p).ok().filter(|_| old).map(|h| (p, h))
        };
        let deps: Option<BTreeMap<String, String>> = read.into_iter().chain([src.to_string()]).map(dep).collect();
        let mut how = FrontEnd::Ran;
        if let Some(deps) = deps.filter(|_| r.status == 0 && !files.is_empty()) {
            let paths: Vec<(String, String)> = files.iter().map(|n| (n.clone(), d.file(n))).collect();
            let info = Kept { files, deps, out: out.clone() };
            if self.cache().put(k, &paths, &info, &out, self.notes)?.is_some() {
                how = FrontEnd::Kept;
            }
        }
        Ok((Ran { status: r.status, text: out }, how))
    }
}

/// cl's output with /showIncludes -> (the files it read, the output without those lines).
fn split(out: &str) -> (Vec<String>, String) {
    let (mut deps, mut rest) = (vec![], String::new());
    for ln in out.split_inclusive('\n') {
        match ln.trim_end_matches(['\r', '\n']).strip_prefix("Note: including file:").map(|p| p.trim_start_matches(' ')) {
            Some(p) if !p.is_empty() => deps.push(host_path(p)),
            _ => rest.push_str(ln),
        }
    }
    (deps, rest)
}

/// The whole compile's output: the front end's messages from the kept run, and c2's from this one.
fn merge(kept: &str, new: &str) -> String {
    let have: HashSet<&str> = kept.lines().collect();
    let more = new.split_inclusive('\n').filter(|l| !have.contains(l.trim_end_matches(['\r', '\n'])));
    kept.to_string() + &more.collect::<String>()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn output() {
        let (d, r) = split("a.cpp\r\nNote: including file: Z:\\a\\b.h\r\nNote: including file:   c.h\nx\n");
        assert_eq!((d, &r[..]), (vec!["/a/b.h".to_string(), "c.h".into()], "a.cpp\r\nx\n"));
        assert_eq!(merge("a.cpp\nw1\n", "a.cpp\nw1\nw2\n"), "a.cpp\nw1\nw2\n");
        for (a, w) in [("/Yuatomic", true), ("/Zi", true), ("/EHsc", false), ("/E", true), ("/EP", true), ("/P", true), ("@r", true), ("/GLx", true), ("/O2", false), ("/Bk", true)] {
            assert_eq!(refuses(a), w, "{}", a);
        }
    }
}
