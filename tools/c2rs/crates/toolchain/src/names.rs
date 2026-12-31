//! Function names: --func values against decorated names and listings (c2core has func_pat, func_match and anon_ns).
use crate::error::{Error, Result};
use c2core::{anon_ns, func_pat};
use regex::Regex;
use std::sync::OnceLock;

macro_rules! rx {
    ($r:expr) => {{
        static RX: OnceLock<Regex> = OnceLock::new();
        RX.get_or_init(|| Regex::new($r).unwrap())
    }};
}

/// The `func` lines of the configuration for a --func value: the text it is looked up as, split around
/// anonymous-namespace hashes (the DLL tests plain substrings, and the hash depends on the compile's path).
pub fn func_filter(pat: &str) -> Vec<String> {
    let p = func_pat(pat);
    rx!(r"\?A0x[0-9a-fA-F]*@").split(&p).filter(|x| !x.trim().is_empty()).take(4).map(String::from).collect()
}

/// A --func value as the start of a decorated member name, where one is needed to find the definition in the source:
/// `Class::method` and `method@Class` are `?method@Class@`; others are unchanged.
pub fn func_decl(pat: &str) -> String {
    let p = func_pat(pat);
    match rx!(r"^(\w+)@(\w+)$").captures(&p) {
        Some(c) => format!("?{}@{}@", &c[1], &c[2]),
        None => p,
    }
}

/// The PROC..ENDP text (its byte range) of the function a --func value selects in a /FAsc listing: a PROC of exactly
/// that name, else the first whose name contains it (the names of a function's local classes contain its own).
pub fn listing_proc(text: &str, func: &str) -> Result<std::ops::Range<usize>> {
    let pat = anon_ns(&func_pat(func));
    let end = |from: usize| text[from..].find("ENDP").map(|k| from + k).ok_or_else(|| Error::Refused(format!("{}: no ENDP in the listing", func)));
    let mut first = None;
    for m in rx!(r"(?m)^(\S+)[ \t]+PROC\b").captures_iter(text) {
        let (all, name) = (m.get(0).expect("the match"), anon_ns(&m[1]));
        if name == pat {
            return Ok(all.start()..end(all.end())?);
        }
        if first.is_none() && name.contains(&pat) {
            first = Some(all);
        }
    }
    match first {
        Some(m) => Ok(m.start()..end(m.end())?),
        None => Err(Error::Refused(format!("{} PROC not in the listing", func))),
    }
}

/// (the tool's arguments, cl's): everything after the first `--` is cl's.
pub fn split_cl(argv: &[String]) -> (&[String], &[String]) {
    match argv.iter().position(|a| a == "--") {
        Some(k) => (&argv[..k], &argv[k + 1..]),
        None => (argv, &[]),
    }
}

/// The --func value of a tool's arguments, so that every trace of the run logs that function only.
pub fn argv_func(argv: &[String]) -> Option<String> {
    let (a, _) = split_cl(argv);
    a.iter().enumerate().find_map(|(k, x)| if x == "--func" { a.get(k + 1).cloned() } else { x.strip_prefix("--func=").map(String::from) })
}
