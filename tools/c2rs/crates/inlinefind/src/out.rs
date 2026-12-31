//! The records of the JSON lines: a `scan`'s rows (also what `find --json` prints and `leads` reads) and the lines of a
//! `--drafts` file.
use crate::pattern::Source;
use crate::report::Confidence;
use serde::{Deserialize, Serialize};

/// Which copy of a candidate in a function a hit is.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum CopyKind {
    #[serde(rename = "first")]
    First,
    /// found on looking again, less strictly
    #[serde(rename = "second copy")]
    Second,
}

/// One place a function's code holds a candidate's.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Hit {
    pub helper: String,
    pub va: Option<u32>,
    pub size: u32,
    pub source: Source,
    pub kind: CopyKind,
    pub ranges: Vec<(u32, u32)>,
    pub args: Vec<String>,
    pub result: String,
    pub bits: f64,
    pub evidence: f64,
    pub ratio: f64,
    pub missing: Vec<String>,
    pub folded: usize,
    pub confidence: Confidence,
    pub twin: bool,
    /// other names that fit the place: (name, address, where from)
    pub also: Vec<(String, Option<u32>, Source)>,
    pub spliced: Vec<String>,
    /// in how many other functions of the image (`--df`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub others: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft_inlined: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft_calls: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_has: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_twin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub twin_calls: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_calls: Option<usize>,
    /// of the names that fit, the one to show
    pub shown: String,
}

/// A function searched.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Row {
    pub va: String,
    pub name: String,
    pub size: u32,
    pub blocks: usize,
    /// (candidates tried, possible) when the work limit stopped the search
    pub limited: Option<(usize, usize)>,
    pub cut_short: u32,
    pub hits: Vec<Hit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_compared: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Skipped {
    pub va: String,
    pub unit: String,
    pub why: String,
}

/// The last line of a scan.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Totals {
    pub searched: usize,
    pub generic: usize,
    pub missing_units: Vec<String>,
    pub not_compared: Vec<Skipped>,
}

/// A line of a scan.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Line {
    Row(Box<Row>),
    Failed { va: String, error: String },
    Totals(Totals),
}

/// A line of `--drafts`.
#[derive(Clone, Default, Debug, Deserialize)]
pub struct DraftOf {
    pub va: String,
    pub obj: Option<String>,
    pub func: Option<String>,
    /// the unit's /Ob0 object
    pub ob0: Option<String>,
    pub unit: Option<String>,
    /// why there is no object
    pub error: Option<String>,
}
