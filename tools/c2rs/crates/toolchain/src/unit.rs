//! Composed translation units: a candidate traced inside the unit a checker really compiles (docs/c2/tracer.md
//! "Composed units"; tools/unitcompose.py describes the specs).
use crate::error::{io, refused, Error, Result};
use crate::hash::sha1;
use crate::paths::{abspath, basename, dirname, is_abs, is_dir, is_file, join, splitext};
use crate::pattern::Pattern;
use crate::workspace::Workspace;
use serde::{Deserialize, Deserializer, Serialize};

const SOURCES: [&str; 5] = [".c", ".cpp", ".cc", ".cxx", ".cp"];

/// f3decomp's filters for the candidate: `#include <..>` other than windows.h, and intrinsic pragmas, are hoisted; every
/// other directive is dropped.
const F3_HOIST: [&str; 2] =
    [r"^[ \t]*#[ \t]*include[ \t]*<(?!windows\.h>)[^>]+>[ \t]*$", r"^[ \t]*#[ \t]*pragma[ \t]+(?:intrinsic|function)[ \t]*\("];
const F3_DROP: &str = r"^[ \t]*(?:#|%:)";

/// null, or the thing's default.
fn nullable<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(d: D) -> std::result::Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Spec {
    #[serde(default, deserialize_with = "nullable")]
    pub parts: Vec<Part>,
    /// cl flags, before the ones given on the command line
    #[serde(default, deserialize_with = "nullable")]
    pub flags: Vec<String>,
    /// the function's symbol
    pub func: Option<String>,
    /// the unit's file name, without its extension
    pub name: Option<String>,
    /// where the spec came from
    pub origin: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum Part {
    Text {
        text: String,
    },
    Include {
        include: String,
    },
    Inline {
        inline: String,
        #[serde(default, deserialize_with = "nullable")]
        drop: Vec<String>,
    },
    /// where hoisted candidate lines go
    Hoisted {
        hoisted: bool,
    },
    Candidate(CandidatePart),
}

#[derive(Clone, Debug, Deserialize)]
pub struct CandidatePart {
    pub candidate: Candidate,
    /// lines that are removed, and lines that are moved to the `hoisted` part
    #[serde(default, deserialize_with = "nullable")]
    pub drop: Vec<String>,
    #[serde(default, deserialize_with = "nullable")]
    pub hoist: Vec<String>,
    #[serde(default, deserialize_with = "nullable")]
    pub incdirs: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum Candidate {
    Path(String),
    /// the tool's source argument
    Given(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PartKind {
    Text,
    Include,
    Inline,
    Hoisted,
    Candidate,
}

impl PartKind {
    pub fn name(self) -> &'static str {
        match self {
            PartKind::Text => "text",
            PartKind::Include => "include",
            PartKind::Inline => "inline",
            PartKind::Hoisted => "hoisted",
            PartKind::Candidate => "candidate",
        }
    }
    fn is_candidate(self) -> bool {
        matches!(self, PartKind::Hoisted | PartKind::Candidate)
    }
}

/// A stretch of the composed unit: its first line there, how many, and each one's line in its own file (none: literal).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MapPart {
    pub kind: PartKind,
    pub file: Option<String>,
    pub first: usize,
    pub n: usize,
    pub lines: Vec<usize>,
}

/// The line map of a composed unit (written beside it).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Map {
    pub candidate: String,
    pub origin: Option<String>,
    pub flags: Vec<String>,
    pub func: Option<String>,
    pub parts: Vec<MapPart>,
    pub dropped: Vec<(usize, String)>,
}

/// Where a line of the unit comes from.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Place<'a> {
    /// None: in no part
    pub kind: Option<PartKind>,
    pub file: Option<&'a str>,
    pub line: Option<usize>,
}

impl Map {
    pub fn read(unit: &str) -> Option<Map> {
        serde_json::from_str(&std::fs::read_to_string(map_path(unit)).ok()?).ok()
    }

    pub fn place(&self, n: i64) -> Place<'_> {
        for p in &self.parts {
            let k = n - p.first as i64;
            if 0 <= k && k < p.n as i64 {
                return Place { kind: Some(p.kind), file: p.file.as_deref(), line: p.lines.get(k as usize).copied() };
            }
        }
        Place { kind: None, file: None, line: None }
    }

    /// The candidate's line for the unit's line n (None outside the candidate).
    pub fn candidate_line(&self, n: i64) -> Option<usize> {
        let p = self.place(n);
        p.line.filter(|_| p.kind.is_some_and(PartKind::is_candidate))
    }

    /// The unit's line for a line of the candidate (None: it was dropped).
    pub fn unit_line(&self, c: i64) -> Option<usize> {
        let at = |p: &MapPart| p.lines.iter().position(|l| *l as i64 == c).map(|k| p.first + k);
        self.parts.iter().filter(|p| p.kind.is_candidate()).find_map(at)
    }

    /// How a report prints the unit's line n: the candidate's line, `name.h:L` for an inlined file's, else `tu:N`.
    pub fn label(&self, n: i64) -> String {
        match self.place(n) {
            Place { kind: Some(k), line: Some(l), .. } if k.is_candidate() => l.to_string(),
            Place { kind: Some(PartKind::Inline), file: Some(f), line: Some(l) } => format!("{}:{}", basename(f), l),
            _ => format!("tu:{}", n),
        }
    }

    /// (the candidate's first line in the unit, that less its line in the candidate).
    pub fn offsets(&self) -> Option<(usize, i64)> {
        let p = self.parts.iter().find(|p| p.kind == PartKind::Candidate && !p.lines.is_empty())?;
        Some((p.first, p.first as i64 - p.lines[0] as i64))
    }

    fn delta(&self) -> i64 {
        self.offsets().map_or(0, |o| o.1)
    }
}

// ---- text whose bytes may not be UTF-8: a byte that is none is kept as a character of a private plane

const RAW: u32 = 0x10_FF00;

pub fn text_of(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    for c in b.utf8_chunks() {
        out.push_str(c.valid());
        out.extend(c.invalid().iter().filter_map(|x| char::from_u32(RAW + *x as u32)));
    }
    out
}

pub fn bytes_of(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        match c as u32 {
            r @ 0x10_FF80..=0x10_FFFF => out.push((r - RAW) as u8),
            _ => out.extend(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    out
}

fn read(path: &str) -> Result<String> {
    Ok(text_of(&io(path, std::fs::read(path))?))
}

/// The file's lines, `\r\n` as `\n`; a final newline is not a line.
fn lines(path: &str) -> Result<Vec<String>> {
    let text = read(path)?.replace("\r\n", "\n");
    let mut v: Vec<String> = text.split('\n').map(String::from).collect();
    if v.last().is_some_and(String::is_empty) {
        v.pop();
    }
    Ok(v)
}

fn patterns(v: &[String]) -> Result<Vec<Pattern>> {
    v.iter().map(|r| Pattern::new(r).map_err(|e| Error::Refused(format!("unit spec: {}", e)))).collect()
}

// ---- specs

#[derive(Deserialize)]
struct F3Pack {
    #[serde(default, deserialize_with = "nullable")]
    headers: Vec<String>,
    #[serde(default, deserialize_with = "nullable")]
    flags: Vec<String>,
    symbol: Option<String>,
    source: Option<String>,
}

fn escaped(s: &str) -> String {
    s.chars().flat_map(|c| (!c.is_alphanumeric() && c != '_').then_some('\\').into_iter().chain([c])).collect()
}

impl Spec {
    /// `f3pack:DIR`, a pack's directory, or a JSON file, whose relative paths are taken against its directory.
    pub fn load(s: &str) -> Result<Spec> {
        if let Some(d) = s.strip_prefix("f3pack:") {
            return Spec::f3pack(d);
        }
        if is_dir(s) && is_file(&join(s, "pack.json")) {
            return Spec::f3pack(s);
        }
        let text = std::fs::read_to_string(s).map_err(|e| Error::Refused(format!("unit spec {}: {}", s, e)))?;
        let mut spec: Spec = serde_json::from_str(&text).map_err(|e| Error::Refused(format!("unit spec {}: {}", s, e)))?;
        let full = abspath(s);
        let base = dirname(&full);
        for p in &mut spec.parts {
            match p {
                Part::Include { include: f } | Part::Inline { inline: f, .. } => *f = join(base, f),
                Part::Candidate(CandidatePart { candidate: Candidate::Path(f), .. }) => *f = join(base, f),
                Part::Candidate(_) | Part::Text { .. } | Part::Hoisted { .. } => {}
            }
        }
        spec.origin = Some(full);
        Ok(spec)
    }

    /// The spec of an f3decomp pack directory.
    fn f3pack(d: &str) -> Result<Spec> {
        let d = abspath(d);
        let bad = |e: String| Error::Refused(format!("f3pack {}: no readable pack.json ({})", d, e));
        let text = std::fs::read_to_string(join(&d, "pack.json")).map_err(|e| bad(e.to_string()))?;
        let pk: F3Pack = serde_json::from_str(&text).map_err(|e| bad(e.to_string()))?;
        let mut parts = vec![Part::Text { text: "#include <windows.h>".into() }, Part::Hoisted { hoisted: true }];
        parts.extend(pk.headers.iter().map(|h| Part::Include { include: join(&d, h) }));
        if let Some(src) = pk.source.filter(|s| !s.is_empty()).map(|s| join(&d, &s)).filter(|s| is_file(s)) {
            let own: Vec<String> = pk.headers.iter().map(|h| format!(r#"^[ \t]*#[ \t]*include[ \t]*"{}""#, escaped(h))).collect();
            let rx = patterns(&own)?;
            if lines(&src)?.iter().any(|l| !l.trim().is_empty() && !rx.iter().any(|r| r.found(l))) {
                parts.push(Part::Inline { inline: src, drop: own });
            }
        }
        parts.push(Part::Text { text: "#pragma optimize(\"\", on)".into() });
        parts.push(Part::Candidate(CandidatePart {
            candidate: Candidate::Given(true),
            drop: vec![F3_DROP.into()],
            hoist: F3_HOIST.map(String::from).to_vec(),
            incdirs: vec![],
        }));
        Ok(Spec { parts, flags: pk.flags, func: pk.symbol.filter(|s| !s.is_empty()), name: None, origin: Some(format!("f3pack:{}", d)) })
    }

    fn candidate(&self) -> Result<&CandidatePart> {
        let all: Vec<&CandidatePart> = self.parts.iter().filter_map(|p| if let Part::Candidate(c) = p { Some(c) } else { None }).collect();
        match all[..] {
            [c] => Ok(c),
            _ => refused(format!("unit spec: exactly one candidate part is needed ({})", all.len())),
        }
    }
}

/// `#include "X"` of a line -> (what is before the quote, X, what is after it).
fn quoted_include(ln: &str) -> Option<(&str, &str, &str)> {
    let blank = |s: &'static str| move |r: &'_ str| -> Option<usize> { r.trim_start_matches([' ', '\t']).strip_prefix(s).map(str::len) };
    let after = blank("include")(&ln[ln.len() - blank("#")(ln)?..])?;
    let rest = ln[ln.len() - after..].trim_start_matches([' ', '\t']).strip_prefix('"')?;
    let (name, tail) = rest.split_once('"').filter(|(n, _)| !n.is_empty())?;
    Some((&ln[..ln.len() - rest.len() - 1], name, tail))
}

/// The unit's text and its line map; cand: the candidate's file, unless the spec names it.
pub fn compose(spec: &Spec, cand: Option<&str>) -> Result<(String, Map)> {
    let cp = spec.candidate()?;
    let cand = match (cand.filter(|c| !c.is_empty()), &cp.candidate) {
        (Some(c), _) => abspath(c),
        (None, Candidate::Path(c)) => abspath(c),
        (None, Candidate::Given(_)) => return refused("unit spec: no candidate (give SRC, or a path in the candidate part)"),
    };
    let (drop, hoist) = (patterns(&cp.drop)?, patterns(&cp.hoist)?);
    let (mut body, mut hoisted, mut dropped) = (vec![], vec![], vec![]);
    for (n, mut ln) in (1..).zip(lines(&cand)?) {
        if let Some((a, name, b)) = quoted_include(&ln).filter(|x| !cp.incdirs.is_empty() && !is_abs(x.1)) {
            if let Some(hit) = cp.incdirs.iter().map(|d| join(d, name)).find(|p| is_file(p)) {
                ln = format!("{}\"{}\"{}", a, hit.replace('\\', "/"), b);
            }
        }
        let to = if hoist.iter().any(|r| r.found(&ln)) { &mut hoisted } else if drop.iter().any(|r| r.found(&ln)) { &mut dropped } else { &mut body };
        to.push((n, ln));
    }
    let (mut out, mut parts): (Vec<String>, Vec<MapPart>) = (vec![], vec![]);
    let mut emit = |kind, file: Option<&str>, rows: Vec<(usize, String)>, literal: bool| {
        let own = if literal { vec![] } else { rows.iter().map(|r| r.0).collect() };
        parts.push(MapPart { kind, file: file.map(String::from), first: out.len() + 1, n: rows.len(), lines: own });
        out.extend(rows.into_iter().map(|r| r.1));
    };
    if !hoisted.is_empty() && !spec.parts.iter().any(|p| matches!(p, Part::Hoisted { hoisted: true })) {
        emit(PartKind::Hoisted, Some(&cand), hoisted.clone(), false);
    }
    for p in &spec.parts {
        match p {
            Part::Text { text } => emit(PartKind::Text, None, text.split('\n').map(|l| (0, l.to_string())).collect(), true),
            Part::Include { include } => emit(PartKind::Include, Some(include), vec![(0, format!("#include \"{}\"", abspath(include)))], true),
            Part::Inline { inline, drop } => {
                let rx = patterns(drop)?;
                let rows = (1..).zip(lines(inline)?).filter(|(_, l)| !rx.iter().any(|r| r.found(l))).collect();
                emit(PartKind::Inline, Some(inline), rows, false);
            }
            Part::Hoisted { hoisted: true } => emit(PartKind::Hoisted, Some(&cand), hoisted.clone(), false),
            Part::Hoisted { hoisted: false } => return refused("unit spec: unknown part {\"hoisted\": false}"),
            Part::Candidate(_) => emit(PartKind::Candidate, Some(&cand), std::mem::take(&mut body), false),
        }
    }
    let map = Map { candidate: cand, origin: spec.origin.clone(), flags: spec.flags.clone(), func: spec.func.clone().filter(|f| !f.is_empty()), parts, dropped };
    Ok((out.join("\n") + "\n", map))
}

pub fn map_path(unit: &str) -> String {
    format!("{}.json", splitext(unit).0)
}

/// Compose and write the unit and its line map, each by rename: parallel tools may compose the same unit.
pub fn write(spec: &Spec, cand: Option<&str>, out: &str) -> Result<Map> {
    let (text, map) = compose(spec, cand)?;
    let full = abspath(out);
    io(dirname(&full), std::fs::create_dir_all(dirname(&full)))?;
    let json = serde_json::to_string_pretty(&map).map_err(|e| Error::Refused(e.to_string()))?;
    io(&full, crate::paths::replace_file(&full, &bytes_of(&text)))?;
    io(&full, crate::paths::replace_file(&map_path(&full), json.as_bytes()))?;
    Ok(map)
}

/// Where a composed unit goes: the --keep directory, else next to --export, else work/units/<hash>/.
pub fn default_out(ws: &Workspace, spec: &Spec, cand: &str, argv: &[String]) -> String {
    let stem = spec.name.as_deref().filter(|n| !n.is_empty()).unwrap_or(splitext(basename(cand)).0);
    let file = |d: &str| join(d, &format!("{}.unit.cpp", stem));
    let after = |opt: &str| argv.iter().position(|a| a == opt).and_then(|k| argv.get(k + 1));
    let keep = argv.iter().enumerate().find_map(|(k, a)| if a == "--keep" { argv.get(k + 1).map(String::as_str) } else { a.strip_prefix("--keep=") });
    if let Some(d) = keep {
        return file(&abspath(d));
    }
    if let Some(e) = after("--export") {
        return file(dirname(&abspath(e)));
    }
    let h = sha1(format!("{}\0{}", abspath(cand), spec.origin.as_deref().unwrap_or("None")));
    file(&ws.path(&format!("work/units/{}", &h[..10])))
}

/// An option that stands for `--unit PREFIX:DIR`, of a local adapter that reads such directories itself.
pub struct Adapter {
    pub option: String,
    pub prefix: String,
}

/// A tool's command line with its unit composed.
pub struct Taken {
    pub argv: Vec<String>,
    pub map: Map,
    /// the function a trace is limited to, when the command line names none
    pub func: Option<String>,
    /// a line for the user
    pub said: String,
}

/// Take --unit / --f3pack / --unit-out (before any `--`) out of a tool's command line (argv[0]: its name); compose the
/// unit; put its path where the candidate (the first source file argument) was; add the spec's flags after `--`, before
/// the user's, and `--func SYMBOL` when no --func is given. None: it asks for no unit.
pub fn take_argv(ws: &Workspace, argv: &[String], adapters: &[Adapter], load: &dyn Fn(&str) -> Result<Spec>) -> Result<Option<Taken>> {
    let mut a = argv.to_vec();
    let split = a.iter().position(|x| x == "--").unwrap_or(a.len());
    let mut cl = a.split_off(split);
    let (mut want, mut out, mut k) = (None::<String>, None::<String>, 1);
    while k < a.len() {
        let opts = ["--unit", "--f3pack", "--unit-out"].into_iter().chain(adapters.iter().map(|x| &x.option[..]));
        let last = k + 1 == a.len();
        let hit = opts.into_iter().find_map(|o| {
            if a[k] == o && !last { Some((o, 2)) } else { a[k].strip_prefix(o).filter(|r| r.starts_with('=')).map(|_| (o, 1)) }
        });
        let Some((opt, n)) = hit.map(|(o, n)| (o.to_string(), n)) else {
            k += 1;
            continue;
        };
        let val = if n == 2 { a[k + 1].clone() } else { a[k][opt.len() + 1..].to_string() };
        a.drain(k..k + n);
        match &opt[..] {
            "--unit-out" => out = Some(val),
            _ if want.is_some() => return refused("unitcompose: only one --unit / --f3pack"),
            "--f3pack" => want = Some(format!("f3pack:{}", val)),
            "--unit" => want = Some(val),
            o => want = adapters.iter().find(|x| x.option == o).map(|x| x.prefix.clone() + &val),
        }
    }
    let Some(want) = want else {
        return if out.is_some() { refused("unitcompose: --unit-out needs --unit or --f3pack") } else { Ok(None) };
    };
    let spec = load(&want)?;
    let source = |k: &usize| {
        let x = &a[*k];
        !x.starts_with('-') && SOURCES.iter().any(|e| x.to_lowercase().ends_with(e)) && is_file(x) && a[k - 1] != "--with"
    };
    let Some(at) = (1..a.len()).find(source) else {
        return match spec.candidate() {
            Ok(CandidatePart { candidate: Candidate::Path(c), .. }) => {
                refused(format!("unitcompose: the spec names the candidate {}; give it as the tool's SRC argument too", c))
            }
            _ => refused("unitcompose: no candidate: give the candidate source as the tool's SRC argument"),
        };
    };
    let cand = a[at].clone();
    let out = out.filter(|o| !o.is_empty()).map(|o| abspath(&o)).unwrap_or_else(|| default_out(ws, &spec, &cand, &a[1..]));
    let map = write(&spec, Some(&cand), &out)?;
    let func = map.func.clone().filter(|_| !a[1..].iter().any(|x| x == "--func" || x.starts_with("--func=")));
    a[at] = out.clone();
    if let Some(f) = &func {
        a.splice(at + 1..at + 1, ["--func".to_string(), f.clone()]);
    }
    if !spec.flags.is_empty() {
        if cl.is_empty() {
            cl.push("--".into());
        }
        cl.splice(1..1, spec.flags.iter().cloned());
    }
    a.extend(cl);
    let said = format!(
        "unitcompose: {} -> {} (candidate line L is unit line L{:+}{}{}{})",
        basename(&cand), out, map.delta(),
        if map.dropped.is_empty() { String::new() } else { format!("; {} line(s) dropped", map.dropped.len()) },
        if spec.flags.is_empty() { String::new() } else { format!("; flags {}", spec.flags.join(" ")) },
        map.func.as_ref().map_or(String::new(), |f| format!("; func {}", f)),
    );
    Ok(Some(Taken { argv: a, map, func: func.filter(|_| ws.env.get("C2TRACE_FUNC").is_none()), said }))
}

/// The candidate's part of a composed unit (or of `variant`, an edited copy of it): the text after the unit's prefix,
/// which must be unchanged.
pub fn extract(unit: &str, variant: Option<&str>) -> Result<String> {
    let Some(m) = Map::read(unit) else { return refused(format!("{}: no line map ({})", unit, map_path(unit))) };
    let Some(p) = m.parts.iter().find(|p| p.kind == PartKind::Candidate) else { return refused(format!("{}: no candidate in the line map", unit)) };
    let split = |f: &str| -> Result<Vec<String>> { Ok(crate::paths::newlines(read(f)?).split('\n').map(String::from).collect()) };
    let (all, own) = (split(variant.unwrap_or(unit))?, split(unit)?);
    let pre = &own[..(p.first - 1).min(own.len())];
    if !all.starts_with(pre) {
        return refused(format!("{}: the lines before the candidate differ from {}", variant.unwrap_or(unit), unit));
    }
    if m.parts.iter().any(|q| q.first > p.first) {
        return refused(format!("{}: parts after the candidate: extract only handles a candidate at the end", unit));
    }
    let kept = m.dropped.iter().map(|d| &d.1).chain(&all[pre.len()..]);
    Ok(kept.cloned().collect::<Vec<_>>().join("\n"))
}

/// The command `unitcompose compose|line|extract`: what it prints.
pub fn command(args: &[String], load: &dyn Fn(&str) -> Result<Spec>) -> Result<Vec<u8>> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words[..] {
        ["compose", ref rest @ ..] => {
            let k = rest.iter().position(|a| *a == "-o");
            let out = k.and_then(|k| rest.get(k + 1));
            let free: Vec<&str> = rest.iter().enumerate().filter(|(i, _)| k.is_none_or(|k| *i != k && *i != k + 1)).map(|x| *x.1).collect();
            let Some(spec) = free.first() else { return refused("unitcompose compose SPEC [CANDIDATE] [-o OUT]") };
            let (spec, cand) = (load(spec)?, free.get(1).copied());
            match out {
                None => Ok(bytes_of(&compose(&spec, cand)?.0)),
                Some(o) => {
                    let m = write(&spec, cand, o)?;
                    Ok(format!("{} (candidate line L = unit line L{:+})\n", abspath(o), m.delta()).into_bytes())
                }
            }
        }
        ["line", unit, ref ns @ ..] => {
            let Some(m) = Map::read(unit) else { return refused(format!("{}: no line map", unit)) };
            let mut s = String::new();
            for n in ns {
                let k: i64 = n.parse().map_err(|_| Error::Refused(format!("{}: not a line number", n)))?;
                s += &match m.place(k) {
                    Place { kind: Some(k), file: Some(f), line: Some(l) } => format!("{}: {} {} line {}\n", n, k.name(), f, l),
                    Place { kind: Some(k), .. } => format!("{}: {}\n", n, k.name()),
                    Place { kind: None, .. } => format!("{}: tu\n", n),
                };
            }
            Ok(s.into_bytes())
        }
        ["extract", unit] => Ok(bytes_of(&extract(unit, None)?)),
        ["extract", unit, variant, ..] => Ok(bytes_of(&extract(unit, Some(variant))?)),
        _ => refused("unitcompose: compose SPEC [CANDIDATE] [-o OUT] | line OUT N.. | extract OUT [VARIANT]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bytes_that_are_no_text() {
        let b = b"a\xff\xc3\xa9\x80\n";
        assert_eq!(bytes_of(&text_of(b)), b);
        assert_eq!(quoted_include(" # include\t\"a/b.h\" // x"), Some((" # include\t", "a/b.h", " // x")));
        assert_eq!(quoted_include("#include <a.h>"), None);
        assert_eq!(quoted_include("// \"a.h\""), None);
    }
}
