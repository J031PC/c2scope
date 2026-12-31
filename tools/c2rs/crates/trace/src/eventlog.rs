//! The lines of a c2trace.log as records, and the IL dumps in it. Each hook that is reached writes
//! `E <seq> <depth> <hook> <registers> | <values>`, its exit (with exit specs) `X <seq> <depth> <hook> <eax> | <values>`;
//! a value that is an IL dump follows as `T ` lines (il.rs). `# thread N` says whose lines follow (cl 17.00 compiles
//! functions on worker threads).

use crate::il::{Arch, IlError, Stream};
use std::fmt;

/// A log line that cannot be read, by number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogError {
    pub line: usize,
    pub why: String,
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "line {} of the trace log: {}", self.line, self.why)
    }
}

impl std::error::Error for LogError {}

/// What an `E` or `X` line starts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub seq: u32,
    pub depth: u32,
    /// The hook's place in the trace's hook list.
    pub hook: usize,
    /// eax at the hook (an exit's: the function's answer).
    pub eax: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Record<'a> {
    /// A hook reached; `values`: the text after `|` (`crate::split` cuts it).
    Enter { head: Head, values: &'a str },
    Exit { head: Head, values: &'a str },
    /// One line of the IL dump of the event before it, without its `T `.
    Il(&'a str),
    /// The lines from here on are this thread's.
    Thread(u32),
    /// `# c2trace base <hex>`: where c2.dll is loaded.
    Base(u32),
    /// Any other line (`#` notes; what a tool other than the tracer wrote).
    Other(&'a str),
}

fn head(s: &str) -> Option<Head> {
    let mut f = s.split_ascii_whitespace();
    let (seq, depth, hook) = (f.next()?.parse().ok()?, f.next()?.parse().ok()?, f.next()?.parse().ok()?);
    Some(Head { seq, depth, hook, eax: f.next().and_then(|x| u32::from_str_radix(x, 16).ok()) })
}

/// The records of a log, with their line numbers (from 1).
pub fn records(log: &str) -> impl Iterator<Item = Result<(usize, Record<'_>), LogError>> {
    log.lines().enumerate().map(|(k, ln)| {
        let r = match ln.as_bytes() {
            [b'T', b' ', ..] => Record::Il(&ln[2..]),
            [kind @ (b'E' | b'X'), b' ', ..] => {
                let (h, values) = ln[2..].split_once('|').unwrap_or((&ln[2..], ""));
                let head = head(h).ok_or_else(|| LogError { line: k + 1, why: format!("an event without its numbers: `{}`", ln) })?;
                if *kind == b'E' { Record::Enter { head, values } } else { Record::Exit { head, values } }
            }
            _ => {
                let hex = |p: &str| ln.strip_prefix(p).and_then(|r| r.split(' ').next()).and_then(|x| u32::from_str_radix(x, 16).ok());
                if let Some(n) = ln.strip_prefix("# thread ").and_then(|n| n.trim().parse().ok()) {
                    Record::Thread(n)
                } else if let Some(b) = hex("# c2trace base ") {
                    Record::Base(b)
                } else {
                    Record::Other(ln)
                }
            }
        };
        Ok((k + 1, r))
    })
}

/// The records one thread after the other, in the order the threads appear: a function's events, from its first pass
/// to its last, are on one thread.
pub fn by_thread(log: &str) -> Result<Vec<(usize, Record<'_>)>, LogError> {
    let mut per: Vec<(u32, Vec<(usize, Record)>)> = vec![(0, vec![])];
    let mut at = 0;
    for r in records(log) {
        let (n, r) = r?;
        if let Record::Thread(t) = r {
            at = per.iter().position(|p| p.0 == t).unwrap_or_else(|| {
                per.push((t, vec![]));
                per.len() - 1
            });
        } else {
            per[at].1.push((n, r));
        }
    }
    Ok(per.into_iter().flat_map(|p| p.1).collect())
}

/// The first `".."` of an event's values: the function a pass hook names (`?`: it could not be read).
pub fn quoted(values: &str) -> &str {
    values.split('"').nth(1).unwrap_or("?")
}

/// One pass hook's event of a function, with the lines of its IL dump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DumpText<'a> {
    pub hook: usize,
    pub func: &'a str,
    /// The event's values.
    pub values: &'a str,
    pub first_line: usize,
    pub lines: Vec<&'a str>,
}

impl DumpText<'_> {
    pub fn parse(&self, arch: Arch) -> Result<Stream, LogError> {
        self.lines.iter().enumerate().map(|(k, l)| {
            crate::il::Line::parse(l, arch).map_err(|e: IlError| LogError { line: self.first_line + k, why: e.to_string() })
        }).collect::<Result<_, _>>().map(Stream)
    }
}

/// Every event of a function `func` selects (a --func value; "": all), in event order.
pub fn dumps<'a>(log: &'a str, func: &str) -> Result<Vec<DumpText<'a>>, LogError> {
    let mut out: Vec<DumpText> = vec![];
    let mut on = false;
    for r in records(log) {
        match r? {
            (_, Record::Il(l)) => {
                if let Some(d) = out.last_mut().filter(|_| on) {
                    d.lines.push(l);
                }
            }
            (n, Record::Enter { head, values }) => {
                let name = quoted(values);
                on = c2core::func_match(func, name);
                if on {
                    out.push(DumpText { hook: head.hook, func: name, values, first_line: n + 1, lines: vec![] });
                }
            }
            (_, Record::Exit { .. } | Record::Thread(_) | Record::Base(_) | Record::Other(_)) => {}
        }
    }
    Ok(out)
}
