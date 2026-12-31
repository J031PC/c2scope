//! `leads`: a `scan --drafts` as a list to read: the places where the original has a function's code that the draft's
//! source does not call, or calls and the compiler left as a call, or writes in another form.
//!
//! Which instructions of the original a draft does not have is neartriage's alignment (`--image --drafts`).
use crate::cli::undecorate;
use crate::out::{DraftOf, Hit, Line, Row, Skipped, Totals};
use crate::report::Confidence;
use crate::text::call_share;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A function's line of a scan.
enum Scanned {
    Row(Box<Row>),
    Failed(String),
}

/// ({va: line}, the last line) of a `scan`.
fn read_scan(path: &str) -> Result<(BTreeMap<String, Scanned>, Totals), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let (mut rows, mut last) = (BTreeMap::new(), Totals::default());
    for (n, ln) in text.lines().enumerate() {
        match serde_json::from_str(ln).map_err(|e| format!("{path}: line {}: not a line of a scan: {e}", n + 1))? {
            Line::Row(r) => {
                rows.insert(r.va.clone(), Scanned::Row(r));
            }
            Line::Failed { va, error } => {
                rows.insert(va, Scanned::Failed(error));
            }
            Line::Totals(t) => last = t,
        }
    }
    Ok((rows, last))
}

/// What the draft has of the helper at a lead's places.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Has {
    Nothing,
    SomeCopies,
    ACall,
    /// an inlining difference: the original has the code, the draft calls the function
    Calls,
    /// the same is computed there, compiled to something else
    OtherInstructions,
    SameCode,
}

impl Has {
    fn missing(self) -> bool {
        matches!(self, Has::Nothing | Has::SomeCopies | Has::ACall)
    }
}

/// (va, helper)
type Key = (String, String);

struct Lead<'a> {
    row: &'a Row,
    hits: Vec<&'a Hit>,
    have: usize,
    has: Has,
    evidence: f64,
    /// differing instructions at the lead's places; None: not known
    diff: Option<usize>,
    form: usize,
    named: Vec<String>,
}

/// High confidence hits of the rows compared with a draft whose source does not call the helper, or where it does and the
/// draft's code has a call left that the original inlined, or not that code.
fn leads_of(rows: &BTreeMap<String, Scanned>) -> BTreeMap<Key, Lead<'_>> {
    let mut out = BTreeMap::new();
    for (va, r) in rows {
        let Scanned::Row(r) = r else { continue };
        if r.not_compared.is_some() {
            continue;
        }
        // per helper: the hit, a call is left, the source calls it
        let mut by: BTreeMap<&str, Vec<(&Hit, bool, bool)>> = BTreeMap::new();
        for h in &r.hits {
            if h.confidence != Confidence::High || h.twin || h.draft.is_none() {
                continue;
            }
            let calls = if h.source_twin.is_some() {
                h.twin_calls.unwrap_or(0)
            } else if h.source_has == Some(true) {
                h.draft_calls.unwrap_or(0)
            } else {
                0
            };
            let left = calls > h.original_calls.unwrap_or(0); // (some calls the original has as well)
            let source = h.source_has == Some(true) || h.source_twin.is_some();
            by.entry(&h.helper).or_default().push((h, left, source));
        }
        for (helper, hs) in by {
            let calls = hs.iter().any(|x| x.1);
            let form = hs.iter().any(|x| !x.1 && x.2);
            let hits: Vec<&Hit> = hs.iter().map(|x| x.0).collect();
            let have = hits.iter().filter_map(|h| h.draft_inlined).max().unwrap_or(0);
            if !calls && form && have >= hits.len() && !hits.iter().any(|h| h.source_twin.is_some()) {
                continue; // the source calls this very function, and its code is there
            }
            let has = if calls {
                Has::Calls
            } else if form {
                Has::OtherInstructions
            } else if hits.iter().any(|h| h.draft_calls.unwrap_or(0) > 0) {
                Has::ACall
            } else if have >= hits.len() {
                Has::SameCode
            } else if have > 0 {
                Has::SomeCopies
            } else {
                Has::Nothing
            };
            let evidence = hits.iter().map(|h| h.evidence).fold(f64::MIN, f64::max);
            out.insert((va.clone(), helper.to_string()), Lead { row: r, hits, have, has, evidence, diff: None, form: 0, named: vec![] });
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Gone {
    Rule,
    Renamed,
    Draft,
    Skipped,
}

/// Why a lead of an earlier scan is none now. The classes are kept apart: only `Rule` is a finding.
fn why_gone(key: &Key, new: &BTreeMap<String, Scanned>) -> (Gone, String) {
    let (va, helper) = key;
    let Some(r) = new.get(va) else { return (Gone::Skipped, "the row is not in this scan".into()) };
    let r = match r {
        Scanned::Failed(e) => return (Gone::Skipped, e.clone()),
        Scanned::Row(r) => r,
    };
    if let Some(e) = &r.not_compared {
        return (Gone::Skipped, e.clone());
    }
    let hs: Vec<&Hit> = r.hits.iter().filter(|h| h.helper == *helper || h.also.iter().any(|a| a.0 == *helper)).collect();
    if hs.iter().any(|h| h.source_has == Some(true) || h.source_twin.is_some()) {
        let as_ = hs[0].source_twin.as_ref().map_or(" now".into(), |t| format!(" (as {})", undecorate(t)));
        return (Gone::Draft, format!("the draft's source calls it{as_}"));
    }
    match hs.first() {
        Some(h) if h.helper != *helper && h.confidence == Confidence::High => {
            (Gone::Renamed, format!("reported as {}, the same code", undecorate(&h.helper)))
        }
        Some(h) => {
            let c = format!("{:?}", h.confidence).to_lowercase();
            (Gone::Rule, format!("reported with {c} confidence, {:.0} bits", h.evidence))
        }
        None => (Gone::Rule, "not reported".into()),
    }
}

/// The text between the braces of every definition of `func` (Class::name or name) in a source file, comments and strings
/// blanked; "" when there is none (a macro made it, or it is defined inside its class under a bare name: then that).
pub fn source_body(text: &str, func: &str) -> String {
    let Ok(blank) = Regex::new(r#"(?s)//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'"#) else { return String::new() };
    let text = blank.replace_all(text, " ");
    let b = text.as_bytes();
    // past the bracket that closes the one before i
    let close = |mut i: usize, open: u8, shut: u8| {
        let mut deep = 1;
        while i < b.len() && deep > 0 {
            deep += i32::from(b[i] == open) - i32::from(b[i] == shut);
            i += 1;
        }
        i
    };
    // the `{` of a body behind the parameters: const, a constructor's initialisers
    let body_at = |from: usize| -> Option<usize> {
        for (i, c) in b.iter().enumerate().skip(from) {
            match c {
                b'{' => return Some(i),
                b';' | b'}' | b'(' | b')' | b'=' => break,
                _ => {}
            }
        }
        let colon = (from..b.len())
            .take_while(|i| !b";{}()=".contains(&b[*i]))
            .find(|i| b[*i] == b':' && b.get(i + 1) != Some(&b':'))?;
        let i = colon + 1 + b[colon + 1..].iter().position(|c| b";{}".contains(c))?;
        (b[i] == b'{').then_some(i)
    };
    let parts: Vec<&str> = func.split("::").collect();
    let last = parts[parts.len() - 1];
    let two = parts[parts.len().saturating_sub(2)..].join("::");
    let names: &[&str] = if two == last { &[last] } else { &[two.as_str(), last] };
    for name in names {
        let pattern = name.split("::").map(regex::escape).collect::<Vec<_>>().join(r"\s*::\s*");
        let Ok(rx) = Regex::new(&format!(r"{pattern}\s*\(")) else { continue };
        let (mut out, mut from) = (vec![], 0);
        while let Some(m) = rx.find_at(&text, from) {
            let before = text[..m.start()].chars().next_back();
            if before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '~') {
                from = m.start() + text[m.start()..].chars().next().map_or(1, |c| c.len_utf8());
                continue;
            }
            from = m.end();
            let params = close(m.end(), b'(', b')');
            let Some(brace) = body_at(params) else { continue };
            let end = close(brace + 1, b'{', b'}');
            out.push(format!("{}{}", &text[params..brace + 1], &text[brace + 1..end]));
        }
        if !out.is_empty() {
            return out.join("\n");
        }
    }
    String::new()
}

/// The functions of `names` (decorated) whose bare name is called in a source text.
pub fn named_in(body: &str, names: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for n in names {
        let short = undecorate(n);
        let bare = short.rsplit("::").next().unwrap_or("");
        if bare.is_empty() || !bare.chars().all(|c| c.is_alphanumeric() || c == '_') {
            continue;
        }
        let called = Regex::new(&format!(r"(?:^|[^\w]){bare}\s*(?:<[^<>;()]*>)?\s*\(")).is_ok_and(|r| r.is_match(body));
        if called && !out.contains(&short) {
            out.push(short);
        }
    }
    out
}

/// The original's instructions that a draft does not have (neartriage's alignment, `neartriage::apart`; that crate uses
/// this one, so the command hands the function over): (x64, image, address, size, object, function).
pub type Align = fn(bool, &str, u32, usize, &str, &str) -> Result<Vec<(u32, bool)>, String>;

pub struct Options {
    pub scan: String,
    pub out: String,
    pub against: Option<String>,
    pub title: Option<String>,
    pub notes: Vec<String>,
    pub drafts: Option<String>,
    pub image: Option<String>,
    pub align: Align,
    pub source: Option<String>,
}

fn address(t: &str) -> Result<u32, String> {
    u64::from_str_radix(t.trim_start_matches("0x"), 16).map(|v| v as u32).map_err(|_| format!("{t} is not an address"))
}

fn cell(t: &str) -> String {
    t.replace('|', "/").replace('\n', " ")
}

fn short(n: &str, k: usize) -> String {
    let n = undecorate(n);
    if n.chars().count() <= k {
        n
    } else {
        n.chars().take(k - 3).collect::<String>() + "..."
    }
}

fn line(key: &Key, x: &Lead, apart: &HashMap<String, Vec<(u32, bool)>>) -> String {
    let (r, h) = (x.row, x.hits[0]);
    let mut d = match x.diff {
        None => "?".to_string(),
        Some(n) => format!("{n} of {}", apart.get(&key.0).map_or(0, |a| a.len())),
    };
    let name = h.shown.as_str();
    let own = (key.1.as_str(), h.va);
    let also: Vec<(&str, Option<u32>)> = std::iter::once(own).chain(h.also.iter().map(|a| (a.0.as_str(), a.1))).filter(|s| s.0 != name).collect();
    if x.has == Has::Calls {
        let calls = |y: &&Hit| if y.source_twin.is_some() { y.twin_calls } else { y.draft_calls };
        let n = x.hits.iter().filter_map(calls).max().unwrap_or(0);
        let callee = h.source_twin.as_deref().unwrap_or(name);
        d += &format!("; the draft calls {} {n} time{}, the original {}", short(callee, 80), if n > 1 { "s" } else { "" }, h.original_calls.unwrap_or(0));
    }
    let mut have = format!("{} of {}", x.have, x.hits.len());
    if !x.named.is_empty() {
        have += &format!("; the source names {}", x.named[..x.named.len().min(3)].join(", "));
    }
    let at = match h.va {
        Some(v) if v != 0 && name == key.1 => format!(" (0x{v:x})"),
        _ => String::new(),
    };
    let ranges = |y: &&Hit| y.ranges.iter().take(4).map(|t| format!("{:x}..{:x}", t.0, t.1)).collect::<Vec<_>>().join(", ");
    let mut fits = also.iter().take(4).map(|s| short(s.0, 50)).collect::<Vec<_>>().join(", ");
    if also.len() > 4 {
        fits += &format!(" and {} more", also.len() - 4);
    }
    format!(
        "| {} | {} | {} | {} | {} | {:.0}, {}% | {} | {} | {} |",
        cell(&r.va),
        cell(&short(&r.name, 80)),
        cell(&(short(name, 80) + &at)),
        cell(&d),
        cell(&have),
        x.evidence,
        call_share(&key.1, h.size, x.hits.len()),
        cell(&x.hits.iter().take(6).map(ranges).collect::<Vec<_>>().join("; ")),
        cell(&h.args.join("; ").chars().take(200).collect::<String>()),
        cell(&fits)
    )
}

/// {address: its line} of a --drafts file.
fn drafts_of(path: &str, text: &str) -> Result<HashMap<u32, DraftOf>, String> {
    let line = |l: &str| serde_json::from_str::<DraftOf>(l).map_err(|e| format!("{path}: {e}")).and_then(|d| Ok((address(&d.va)?, d)));
    text.lines().filter(|l| !l.trim().is_empty()).map(line).collect()
}

/// Write the list; the exit status: 3 when rows or units are missing from the scan.
pub fn run(o: &Options) -> Result<i32, String> {
    let (rows, last) = read_scan(&o.scan)?;
    let mut leads = leads_of(&rows);
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
    // row -> its differing instructions; why a row's are not known
    let (mut apart, mut cannot) = (HashMap::new(), BTreeMap::new());
    if let (Some(image), Some(drafts)) = (&o.image, &o.drafts) {
        let x64 = crate::image::Img::open(image)?.arch == crate::slim::Arch::X64;
        let of = drafts_of(drafts, &read(drafts)?)?;
        let sizes: BTreeMap<&str, u32> = leads.iter().map(|(k, x)| (k.0.as_str(), x.row.size)).collect();
        for (va, size) in sizes {
            let a = address(va)?;
            let r = match of.get(&a) {
                Some(DraftOf { obj: Some(obj), func: Some(func), .. }) => (o.align)(x64, image, a, size as usize, obj, func),
                Some(d) => Err(d.error.clone().unwrap_or_else(|| "no object".into())),
                None => Err(format!("{drafts} has no line for it")),
            };
            match r {
                Ok(x) => {
                    apart.insert(va.to_string(), x);
                }
                Err(e) => {
                    eprintln!("inlinefind: {va}: draft and original not aligned: {e}");
                    cannot.insert(va.to_string(), e);
                }
            }
        }
    }
    for ((va, _), x) in &mut leads {
        let there: Option<Vec<bool>> = apart.get(va).map(|a: &Vec<(u32, bool)>| {
            let inside = |i: u32| x.hits.iter().any(|h| h.ranges.iter().any(|t| t.0 <= i && i < t.1));
            a.iter().filter(|d| inside(d.0)).map(|d| d.1).collect()
        });
        x.diff = there.as_ref().map(|t| t.len());
        x.form = there.as_ref().map_or(0, |t| t.iter().filter(|f| **f).count());
        if x.diff == Some(0) && x.has != Has::Calls {
            x.has = Has::SameCode; // nothing to gain there, whatever the source says
        } else if x.has == Has::SameCode && x.form > 0 {
            x.has = Has::OtherInstructions;
        } else if x.has == Has::OtherInstructions && there.is_some() && x.form == 0 {
            x.has = Has::SameCode; // registers and slots only
        }
    }
    let mut unread: BTreeSet<String> = BTreeSet::new();
    if let Some(dir) = &o.source {
        let drafts = o.drafts.as_ref().ok_or("--source needs --drafts")?;
        let units = drafts_of(drafts, &read(drafts)?)?;
        let mut texts: HashMap<String, Option<String>> = HashMap::new();
        for ((va, helper), x) in &mut leads {
            let u = units.get(&address(va)?).and_then(|d| d.unit.clone()).unwrap_or_default();
            let text = texts.entry(u.clone()).or_insert_with(|| {
                let p = std::path::Path::new(dir).join(&u);
                (!u.is_empty() && p.is_file()).then(|| std::fs::read(&p).ok().map(|b| String::from_utf8_lossy(&b).into_owned())).flatten()
            });
            let body = text.as_ref().map_or(String::new(), |t| source_body(t, &undecorate(&x.row.name)));
            if body.is_empty() {
                unread.insert(va.clone());
            }
            let mut names = vec![helper.as_str()];
            for h in &x.hits {
                names.push(&h.shown);
                names.extend(h.also.iter().map(|a| a.0.as_str()));
            }
            x.named = named_in(&body, &names);
        }
    }
    // first what can close a row: a place where the two differ, and the larger part of what differs
    let gain = |k: &Key| leads[k].diff.unwrap_or(0) as f64 / apart.get(&k.0).map_or(0, |a| a.len()).max(1) as f64;
    let mut order: Vec<&Key> = leads.keys().collect();
    order.sort_by(|a, b| gain(b).total_cmp(&gain(a)).then_with(|| leads[*b].evidence.total_cmp(&leads[*a].evidence)).then_with(|| a.cmp(b)));
    let library = |k: &Key| k.1.contains("@std@@") || k.1.contains('$');
    let (miss, units): (&[Skipped], &[String]) = (&last.not_compared, &last.missing_units);
    let title = o.title.clone().unwrap_or_else(|| "Helpers inlined in the original whose draft lacks them".into());
    let head = [
        "| row | function | helper | differing instructions there, of the row's | draft has | bits, calls | where | arguments of the first copy | fits as well |"
            .to_string(),
        "|---".repeat(9) + "|",
    ];
    let mut out = vec![format!("# {title}"), String::new()];
    let compared = rows.len().saturating_sub(miss.len());
    if !miss.is_empty() || !units.is_empty() {
        // first of all: what this list cannot say
        out.push(format!("**INCOMPLETE: {} rows were not compared, {} units are not in the library.**", miss.len(), units.len()));
        out.push(String::new());
        let mut by: Vec<((&str, &str), Vec<&str>)> = vec![];
        for r in miss {
            let k = (if r.unit.is_empty() { "(no unit named)" } else { r.unit.as_str() }, r.why.as_str());
            match by.iter_mut().find(|x| x.0 == k) {
                Some(x) => x.1.push(&r.va),
                None => by.push((k, vec![&r.va])),
            }
        }
        by.sort_by_key(|x| std::cmp::Reverse(x.1.len()));
        out.extend(by.iter().map(|((u, w), v)| format!("- {} rows skipped: {u}: {} ({})", v.len(), cell(w), v.join(", "))));
        out.extend(units.iter().map(|u| format!("- not in the library, it did not compile: {u}")));
        out.push(String::new());
    }
    let limited: Vec<&str> = rows
        .iter()
        .filter(|(_, r)| matches!(r, Scanned::Row(r) if r.limited.is_some()))
        .map(|(v, _)| v.as_str())
        .collect();
    out.push(format!(
        "{compared} rows compared. **This code is there; whether the original called the function is not known.** In byte-exact functions the source calls the \
         helper at such a place in the share given beside the bits (\"calls\"); in the rest, writing the code out gave the same bytes. Untested: no \
         draft was compiled with the call. High confidence only. \"fits as well\": other functions with the same code, which the binary cannot \
         tell apart."
    ));
    out.extend([
        String::new(),
        "**A lead says where to look.** The exact form of the inline body (a named local or a direct return) can decide the match: try both \
         forms before dropping a lead."
            .to_string(),
        String::new(),
    ]);
    out.extend(o.notes.iter().cloned());
    if !apart.is_empty() {
        out.push("Ordered by how much of what differs between draft and original (neartriage's alignment) lies at the place.".into());
    }
    if !unread.is_empty() {
        out.push(format!(
            "No definition of the row found in its unit, so not checked for the helper's name: {}",
            unread.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if !cannot.is_empty() {
        out.push(format!("Not aligned, so without that order: {}", cannot.keys().cloned().collect::<Vec<_>>().join(", ")));
    }
    if !limited.is_empty() {
        out.push(format!("The search stopped early (work limit) in: {}", limited.join(", ")));
    }
    type Part<'a> = (&'a str, &'a dyn Fn(&Key) -> bool);
    let parts: [Part; 5] = [
        ("Not in the draft in any form, or not in every place", &|k| leads[k].has.missing() && !library(k)),
        ("The same, library templates", &|k| leads[k].has.missing() && library(k)),
        ("An inlining difference: the original has the code here, the draft calls the function (or its twin, a template for another type)", &|k| {
            leads[k].has == Has::Calls
        }),
        ("The draft computes the same here, in other instructions (not registers only): the form of the inline body is the lead", &|k| {
            leads[k].has == Has::OtherInstructions
        }),
        ("The draft has this code (at most registers and stack slots differ there)", &|k| leads[k].has == Has::SameCode),
    ];
    for (n, (t, f)) in parts.iter().enumerate() {
        let ks: Vec<&&Key> = order.iter().filter(|k| f(k)).collect();
        out.extend([String::new(), format!("## {}. {t} ({})", n + 1, ks.len()), String::new()]);
        out.extend(head.iter().cloned());
        out.extend(ks.iter().map(|k| line(k, &leads[**k], &apart)));
    }
    if let Some(f) = &o.against {
        let (old_rows, _) = read_scan(f)?;
        let old = leads_of(&old_rows);
        let new: Vec<&&Key> = order.iter().filter(|k| !old.contains_key(**k)).collect();
        let mut gone: Vec<&Key> = old.keys().filter(|k| !leads.contains_key(*k)).collect();
        gone.sort_by(|a, b| old[*b].evidence.total_cmp(&old[*a].evidence).then_with(|| a.cmp(b)));
        out.extend([String::new(), format!("## New since the earlier list ({})", new.len()), String::new()]);
        out.extend(head.iter().cloned());
        out.extend(new.iter().map(|k| line(k, &leads[**k], &apart)));
        let moved: Vec<&&Key> = order
            .iter()
            .filter(|k| old.get(**k).is_some_and(|x| x.has.missing()) && matches!(leads[**k].has, Has::SameCode | Has::OtherInstructions))
            .collect();
        out.extend([String::new(), format!("## Was listed as not in the draft, and the draft has it ({})", moved.len()), String::new()]);
        out.extend(moved.iter().map(|k| format!("- {} {}: {}", k.0, short(&leads[**k].row.name, 80), short(&k.1, 80))));
        let why: BTreeMap<&Key, (Gone, String)> = gone.iter().map(|k| (*k, why_gone(k, &rows))).collect();
        for (c, t) in [
            (Gone::Rule, "Gone: compared again, and no longer reported"),
            (Gone::Renamed, "Gone from this name: the same code under another"),
            (Gone::Draft, "Gone: the draft has it now"),
            (Gone::Skipped, "NOT KNOWN: the row was not compared this time"),
        ] {
            let ks: Vec<&&Key> = gone.iter().filter(|k| why[**k].0 == c).collect();
            out.extend([String::new(), format!("## {t} ({})", ks.len()), String::new()]);
            out.extend(ks.iter().map(|k| {
                format!("- {} {}: {} ({:.0} bits before): {}", k.0, short(&old[**k].row.name, 80), short(&k.1, 80), old[**k].evidence, why[**k].1)
            }));
        }
    }
    std::fs::write(&o.out, out.join("\n") + "\n").map_err(|e| format!("{}: {e}", o.out))?;
    let skipped = if miss.is_empty() { String::new() } else { format!("; {} rows NOT compared", miss.len()) };
    println!("{}: {} leads from {compared} rows{skipped}", o.out, leads.len());
    Ok(if miss.is_empty() && units.is_empty() { 0 } else { 3 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definitions_and_calls() {
        let text = "int C::f(int a);\nint g(int a) { return C::f(near(a)); }   // old(1)\n\
                    C::C(int a) : x(a), y(0) { clamp<int>(a); }\nint C::f(int a) const\n\
                    { /* gone(a) */ if (a) { return near (a); } return \"far(\" ? a : other_near; }\n";
        let names = ["?near@@YAHH@Z", "?old@@YAHH@Z", "?gone@@YAHH@Z", "?far@@YAHH@Z", "?f@C@@QBEHH@Z", "?clamp@@YAHH@Z"];
        let got: Vec<Vec<String>> = ["C::f", "g", "C::C", "C::h"].iter().map(|f| named_in(&source_body(text, f), &names)).collect();
        assert_eq!(got, [vec!["near"], vec!["near", "C::f"], vec!["clamp"], vec![]]);
    }
}
