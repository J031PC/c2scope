//! What a run depends on besides its arguments: the environment, the checkout and the compiler build chosen in it.
use crate::builds::{self, Build, BuildId};
use crate::error::{Error, Result};
use crate::paths::{join, tcpath};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::sync::Arc;

/// The environment at one moment. Programs are started with exactly this one, so a caller's other threads may change
/// the process's own meanwhile.
#[derive(Clone, Default, Debug)]
pub struct Env(BTreeMap<OsString, OsString>);

impl Env {
    pub fn process() -> Env {
        std::env::vars_os().collect()
    }
    /// The variable's value (None: not set, or not text).
    pub fn get(&self, k: &str) -> Option<&str> {
        self.0.get(&name(OsStr::new(k))).and_then(|v| v.to_str())
    }
    /// The value when it is set and not empty.
    pub fn some(&self, k: &str) -> Option<&str> {
        self.get(k).filter(|v| !v.is_empty())
    }
    pub fn is(&self, k: &str, v: &str) -> bool {
        self.get(k) == Some(v)
    }
    pub fn set(&mut self, k: &str, v: impl Into<OsString>) -> &mut Env {
        self.0.insert(name(OsStr::new(k)), v.into());
        self
    }
    pub fn unset(&mut self, k: &str) -> &mut Env {
        self.0.remove(&name(OsStr::new(k)));
        self
    }
    pub fn with(&self, more: &[(&str, String)]) -> Env {
        let mut e = self.clone();
        for (k, v) in more {
            e.set(k, v);
        }
        e
    }
    /// Make this the environment of `cmd`.
    pub fn apply(&self, cmd: &mut std::process::Command) {
        cmd.env_clear().envs(&self.0);
    }
    pub fn vars(&self) -> impl Iterator<Item = (&OsString, &OsString)> {
        self.0.iter()
    }
}

/// Windows does not tell names apart by their case: they are kept in upper case there.
fn name(k: &OsStr) -> OsString {
    if cfg!(windows) { k.to_ascii_uppercase() } else { k.to_owned() }
}

impl FromIterator<(OsString, OsString)> for Env {
    fn from_iter<T: IntoIterator<Item = (OsString, OsString)>>(it: T) -> Env {
        Env(it.into_iter().map(|(k, v)| (name(&k), v)).collect())
    }
}

#[derive(Clone, Debug)]
pub struct Workspace {
    /// the checkout: it has tools/, Bin/ and work/
    pub root: String,
    /// where compiles are kept (work/cache)
    pub cache_dir: String,
    pub env: Env,
    /// the interpreter compile-server clients run in (they are Python scripts)
    pub python: String,
    /// the tool's own --func: what a trace logs when neither the caller nor C2TRACE_FUNC says
    pub func: Option<String>,
}

impl Workspace {
    pub fn new(root: &str, env: Env) -> Workspace {
        let python = env.some("C2SCOPE_PYTHON").unwrap_or(if cfg!(windows) { "python" } else { "python3" }).to_string();
        Workspace { root: root.into(), cache_dir: join(&join(root, "work"), "cache"), env, python, func: None }
    }

    /// The checkout this program belongs to, with the process's environment.
    pub fn here() -> Result<Workspace> {
        let root = c2core::repo_root().ok_or_else(|| Error::Refused("c2scope: cannot find the repository (tools/c2builds); set C2_ROOT".into()))?;
        Ok(Workspace::new(&root.to_string_lossy(), Env::process()))
    }

    pub fn build_id(&self) -> BuildId {
        BuildId::named(self.env.get("C2_BUILD").unwrap_or(""))
    }

    /// The build C2_BUILD names, with its table.
    pub fn build(&self) -> Result<Arc<Build>> {
        builds::load(&self.root, &self.build_id())
    }

    pub fn path(&self, rel: &str) -> String {
        rel.split('/').fold(self.root.clone(), |p, x| join(&p, x))
    }

    fn toolchain_base(&self) -> String {
        self.env.some("C2_TOOLCHAIN_DIR").map(String::from).unwrap_or_else(|| self.path("work/toolchain"))
    }

    /// A build's own compiler. The default build's copies have their names from before there were others.
    pub fn stock(&self, b: &BuildId) -> String {
        if b.is_default() { self.path("work/toolchain/vs2005") } else { join(&self.toolchain_base(), &format!("c2-{}", b)) }
    }

    /// A build's copy whose c2.dll loads c2trace.dll.
    pub fn traced(&self, b: &BuildId) -> String {
        if b.is_default() { self.path("work/toolchain/vs2005-trace") } else { join(&self.toolchain_base(), &format!("c2-{}-trace", b)) }
    }

    /// Microsoft's c2.dll of the build, unchanged.
    pub fn original_c2(&self, b: &BuildId) -> String {
        if b.is_default() { self.path("Bin/c2.dll") } else { tcpath(&self.stock(b), "VC/Bin/c2.dll") }
    }
}
