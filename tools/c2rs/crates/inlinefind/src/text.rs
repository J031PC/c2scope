//! The hits of one function as text (`inlinefind.py --va`).
use crate::out::{CopyKind, Hit, Row, Totals};
use crate::pattern::Source;
use crate::report::Confidence;
use crate::search::{WORK_EACH, WORK_LIMIT};
use std::collections::HashMap;
use std::fmt::Write;

/// In how many percent of the high reports in byte-exact functions the source calls the helper; where it does not,
/// writing the code out gave the same bytes. Mount & Blade, 2,491 functions (docs/c2/inlinefind.md 5): size up to -> one
/// copy, several.
const CALLS: [(u32, u32, u32); 4] = [(25, 26, 15), (40, 31, 40), (60, 27, 32), (u32::MAX, 27, 45)];
/// std:: templates (measured the same way)
const CALLS_LIBRARY: u32 = 85;

pub fn call_share(helper: &str, size: u32, copies: usize) -> u32 {
    if helper.contains("@std@@") {
        return CALLS_LIBRARY;
    }
    let row = CALLS.iter().find(|x| size <= x.0).unwrap_or(&CALLS[3]);
    if copies > 1 {
        row.2
    } else {
        row.1
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 {
        ""
    } else {
        "s"
    }
}

/// `name`: the function's, decorated; `va`: its address.
pub fn show(d: &Row, va: u32, totals: &Totals, undecorate: fn(&str) -> String) -> String {
    let mut o = String::new();
    let name = if d.name.is_empty() { "function".into() } else { undecorate(&d.name) };
    let rows = &d.hits;
    let _ = writeln!(o, "{name} at {va:x}, {} bytes, {} blocks: the code of known functions is there at {} place{}", d.size, d.blocks, rows.len(), plural(rows.len()));
    let mut n: HashMap<&str, usize> = HashMap::new();
    rows.iter().for_each(|r| *n.entry(&r.helper).or_default() += 1);
    let mut seen: HashMap<&str, usize> = HashMap::new();
    for r in rows {
        show_hit(&mut o, r, n[r.helper.as_str()], {
            let k = seen.entry(&r.helper).or_default();
            *k += 1;
            *k
        }, undecorate);
    }
    if let Some((tried, all)) = d.limited {
        let _ = writeln!(o, "\nLIMIT: the search stopped after {tried} of {all} possible candidates ({WORK_LIMIT} steps)");
    }
    if d.cut_short > 0 {
        let _ = writeln!(o, "\nLIMIT: {} candidate(s) not tried at every place ({WORK_EACH} steps each)", d.cut_short);
    }
    let _ = writeln!(o, "\n{} candidates searched, {} more left out as too generic (they would match by chance)", totals.searched, totals.generic);
    if let Some(e) = &d.not_compared {
        let _ = writeln!(o, "\nNOT COMPARED with the draft: {e}");
    }
    o
}

fn show_hit(o: &mut String, r: &Hit, copies: usize, nth: usize, undecorate: fn(&str) -> String) {
    let copy = if copies > 1 {
        let less = if r.kind == CopyKind::First { "" } else { ", compiled differently: less of it found" };
        format!("   copy {nth} of {copies}{less}")
    } else {
        String::new()
    };
    let at = |va: Option<u32>| va.filter(|v| *v != 0);
    let own = (r.helper.as_str(), r.va, r.source);
    let same: Vec<(&str, Option<u32>, Source)> =
        std::iter::once(own).chain(r.also.iter().map(|a| (a.0.as_str(), a.1, a.2))).filter(|s| s.0 != r.shown).collect();
    let twin = same.iter().position(|s| s.2 != r.source);
    let mut place = at(r.va).map_or(String::new(), |v| format!("0x{v:x}, "));
    let _ = write!(place, "{} bytes{}", r.size, if r.source == Source::Image { "" } else { ", project" });
    if let Some(t) = twin.map(|n| same[n]) {
        let _ = write!(place, "; = {}", undecorate(t.0));
        if let (Some(v), None) = (at(t.1), at(r.va)) {
            let _ = write!(place, " at 0x{v:x}");
        }
    }
    let ranges: Vec<String> = r.ranges.iter().map(|t| format!("{:x}..{:x}", t.0, t.1)).collect();
    let _ = writeln!(o, "\n{}  {} ({place}){copy}", ranges.join(", "), undecorate(&r.shown));
    if !r.args.is_empty() {
        let _ = writeln!(o, "    {}", r.args.join("; "));
    }
    if !r.result.is_empty() {
        let _ = writeln!(o, "    result {}", r.result);
    }
    let confidence = match r.confidence {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    };
    let _ = write!(o, "    confidence {confidence}: {:.0}% of the candidate matched, {:.0} bits of evidence", 100.0 * r.ratio, r.evidence);
    if let Some(n) = r.others {
        let _ = write!(o, "; also in {}{n} other function{} of the image", if n >= 400 { "over " } else { "" }, plural(n as usize));
    }
    if r.folded > 0 {
        let _ = write!(o, "; {} test(s) decided by a constant argument", r.folded);
    }
    let _ = writeln!(o, "\n    the source calls it, going by byte-exact code elsewhere: in {}% of such places", call_share(&r.helper, r.size, copies));
    if r.twin {
        let _ = writeln!(o, "    most of this function is that code: perhaps two variants of one source, no inlined call");
    }
    if !r.missing.is_empty() {
        let _ = writeln!(o, "    not found: {}", r.missing[..r.missing.len().min(6)].join(", "));
    }
    let rest: Vec<String> = same
        .iter()
        .enumerate()
        .filter(|(n, _)| Some(*n) != twin)
        .map(|(_, s)| undecorate(s.0) + &at(s.1).map_or(String::new(), |v| format!(" 0x{v:x}")))
        .collect();
    if !rest.is_empty() {
        let more = if rest.len() > 5 { format!(" and {} more", rest.len() - 5) } else { String::new() };
        let _ = writeln!(o, "    fits as well: {}{more}", rest[..rest.len().min(5)].join(", "));
    }
    if let Some(d) = r.draft.as_deref().filter(|d| !d.is_empty()) {
        let _ = writeln!(o, "    draft: {d}");
    }
}
