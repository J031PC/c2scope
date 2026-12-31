//! The lines of a c2trace.log as typed records: what every reader of a trace starts from.
//!
//! A log line is an event (`E` a hook reached, `X` its function's exit), a line of the IL dump that follows an event
//! (`T B` a block, `T I` a tuple, ..) or a note (`# ..`). A reader gives each hook number a role and takes the values
//! of its events with `Values`, which names the line in every error.

use crate::{py_space, split};
use serde::Serialize;
use std::fmt;

/// What is wrong with a log, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogError {
    /// 1-based line number, 0 for the log as a whole
    pub line: usize,
    pub what: String,
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.line == 0 { write!(f, "{}", self.what) } else { write!(f, "trace log line {}: {}", self.line, self.what) }
    }
}

/// An address c2 had at run time (a globreg record, a block, a tuple, a symbol): hexadecimal in the log and in JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Addr(pub i64);

impl fmt::Display for Addr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:x}", self.0)
    }
}

impl Serialize for Addr {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Addr {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Addr, D::Error> {
        let s = <String as serde::Deserialize>::deserialize(d)?;
        crate::py_hex(&s).map(Addr).ok_or_else(|| serde::de::Error::custom(format!("not an address: {s:?}")))
    }
}

/// A number the tracer logged, or `?` where it could not read the memory (also in JSON).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Num {
    Is(i64),
    Unread,
}

impl Num {
    pub fn get(self) -> Option<i64> {
        match self {
            Num::Is(n) => Some(n),
            Num::Unread => None,
        }
    }
}

impl fmt::Display for Num {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Num::Is(n) => f.pad(&n.to_string()),
            Num::Unread => f.pad("?"),
        }
    }
}

impl Serialize for Num {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Num::Is(n) => s.serialize_i64(*n),
            Num::Unread => s.serialize_str("?"),
        }
    }
}

/// The signed value of a 32-bit word.
pub fn s32(x: i64) -> i64 {
    if x & 0x8000_0000 != 0 { x - (1 << 32) } else { x }
}

/// Which view of the function's IL follows the event as `T` lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dump {
    /// the plain dump (`T B`, `T I`)
    Il,
    /// the x87 view (`T X`)
    X87,
    /// the globreg view (`T G`)
    Globregs,
}

/// One value of an event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Word {
    Int(i64),
    /// a string c2 had, without the quotes
    Text(String),
    Unread,
    Dump(Dump),
    /// a `[..]` list of words, or anything else the tracer printed raw
    Raw(String),
}

impl Word {
    pub fn of(t: &str) -> Word {
        match t {
            "?" => Word::Unread,
            "IL" => Word::Dump(Dump::Il),
            "FP" => Word::Dump(Dump::X87),
            "GV" => Word::Dump(Dump::Globregs),
            _ if t.starts_with('"') => Word::Text(t.trim_matches('"').to_string()),
            _ => crate::py_hex(t).map(Word::Int).unwrap_or_else(|| Word::Raw(t.to_string())),
        }
    }
    pub fn int(&self) -> Option<i64> {
        match self {
            Word::Int(i) => Some(*i),
            _ => None,
        }
    }
    /// The text of a string that is not empty.
    pub fn text(&self) -> Option<&str> {
        match self {
            Word::Text(s) if !s.is_empty() => Some(s),
            _ => None,
        }
    }
}

/// `E`: the hook was reached; `X`: its function returned with this eax.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Enter,
    Exit { eax: i64 },
}

/// One event line.
#[derive(Clone, Debug)]
pub struct Event<'a> {
    pub line: usize,
    pub phase: Phase,
    /// the hook's number in the list the compile was traced with
    pub hook: usize,
    rest: &'a str,
}

/// One line of a log.
#[derive(Clone, Debug)]
pub enum Line<'a> {
    Event(Event<'a>),
    /// a dump line without its `T `
    Dump(&'a str),
    Note(&'a str),
}

impl<'a> Event<'a> {
    pub fn values(&self) -> Values {
        Values { line: self.line, w: split(self.rest).iter().map(|t| Word::of(t)).collect() }
    }
}

/// Blank-separated words (Python's str.split()).
pub fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split(py_space).filter(|x| !x.is_empty())
}

/// The lines of a log; a line that is none of the three kinds is left out.
pub fn lines(log: &str) -> impl Iterator<Item = Result<Line<'_>, LogError>> {
    log.lines().enumerate().filter_map(|(k, ln)| line_of(k + 1, ln).transpose())
}

fn line_of(line: usize, ln: &str) -> Result<Option<Line<'_>>, LogError> {
    if let Some(d) = ln.strip_prefix("T ") {
        return Ok(Some(Line::Dump(d)));
    }
    if ln.starts_with('#') {
        return Ok(Some(Line::Note(ln)));
    }
    let Some((head, rest)) = ln.split_once('|') else { return Ok(None) };
    let bad = |what: String| LogError { line, what };
    let mut f = words(head);
    let ev = f.next().unwrap_or("");
    let hook = f.nth(2).and_then(|x| x.parse().ok()).ok_or_else(|| bad(format!("no hook number: {:.80}", ln)))?;
    let phase = match ev {
        "E" => Phase::Enter,
        "X" => Phase::Exit { eax: f.next().and_then(crate::py_hex).ok_or_else(|| bad("an exit event without eax".into()))? },
        _ => return Err(bad(format!("neither E nor X: {:.80}", ln))),
    };
    Ok(Some(Line::Event(Event { line, phase, hook, rest })))
}

/// The values of one event, by position; an error names the line.
#[derive(Clone, Debug)]
pub struct Values {
    line: usize,
    w: Vec<Word>,
}

impl Values {
    pub fn len(&self) -> usize {
        self.w.len()
    }
    pub fn is_empty(&self) -> bool {
        self.w.is_empty()
    }
    pub fn err<T>(&self, what: impl Into<String>) -> Result<T, LogError> {
        Err(LogError { line: self.line, what: what.into() })
    }
    pub fn at(&self, i: usize) -> Result<&Word, LogError> {
        self.w.get(i).map_or_else(|| self.err(format!("the event has {} values, value {} is needed (another build's log?)", self.w.len(), i + 1)), Ok)
    }
    /// Value i, None also when the event is shorter.
    pub fn opt(&self, i: usize) -> Option<&Word> {
        self.w.get(i)
    }
    pub fn int(&self, i: usize) -> Result<i64, LogError> {
        match self.at(i)? {
            Word::Int(n) => Ok(*n),
            w => self.err(format!("value {} is not a number: {:?}", i + 1, w)),
        }
    }
    pub fn s32(&self, i: usize) -> Result<i64, LogError> {
        self.int(i).map(s32)
    }
    /// A number, None where the tracer could not read it.
    pub fn maybe(&self, i: usize) -> Result<Option<i64>, LogError> {
        Ok(self.at(i)?.int())
    }
    pub fn num(&self, i: usize) -> Result<Num, LogError> {
        Ok(self.maybe(i)?.map_or(Num::Unread, Num::Is))
    }
    pub fn snum(&self, i: usize) -> Result<Num, LogError> {
        Ok(self.maybe(i)?.map_or(Num::Unread, |n| Num::Is(s32(n))))
    }
    pub fn addr(&self, i: usize) -> Result<Addr, LogError> {
        self.int(i).map(Addr)
    }
    pub fn maybe_addr(&self, i: usize) -> Result<Option<Addr>, LogError> {
        Ok(self.maybe(i)?.map(Addr))
    }
    /// A string, "?" when c2 had none there.
    pub fn name(&self, i: usize) -> Result<&str, LogError> {
        Ok(match self.at(i)? {
            Word::Text(s) => s,
            _ => "?",
        })
    }
    /// A `[a b c]` list of numbers (None for a word in it that could not be read).
    pub fn list(&self, i: usize) -> Result<Vec<Option<i64>>, LogError> {
        Ok(match self.at(i)? {
            Word::Raw(s) if s.starts_with('[') => words(s.trim_matches(|c| c == '[' || c == ']')).map(crate::py_hex).collect(),
            _ => vec![],
        })
    }
    pub fn has_dump(&self, d: Dump) -> bool {
        self.w.contains(&Word::Dump(d))
    }
}
