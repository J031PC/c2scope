//! `c2trace.py loopheads --search`: the loop at a source line written another way (for, while, guarded do-while,
//! for(;;) with its break at the top or the bottom, goto), and the loop of an inline helper called on that line, in
//! the helper or in a copy of it for this call. Each replacement is one line, so the file's line numbers stay.

use regex::Regex;
use std::ops::Range;
use std::sync::LazyLock;

fn rx(p: &str) -> Regex {
    Regex::new(p).expect("a constant pattern")
}

static KEYWORD_PAREN: LazyLock<Regex> = LazyLock::new(|| rx(r"\A(?:for|while|if|switch)\s*\("));
static LOOP_PAREN: LazyLock<Regex> = LazyLock::new(|| rx(r"\A(for|while)\s*\("));
static DO: LazyLock<Regex> = LazyLock::new(|| rx(r"\Ado\b"));
static DO_WHILE: LazyLock<Regex> = LazyLock::new(|| rx(r"\A\s*while\s*\("));
static LOOP_WORD: LazyLock<Regex> = LazyLock::new(|| rx(r"\b(?:for|while|do)\b"));
static CONTINUE: LazyLock<Regex> = LazyLock::new(|| rx(r"\bcontinue\b"));
static CALL: LazyLock<Regex> = LazyLock::new(|| rx(r"\b([A-Za-z_]\w*)\s*\("));
static BODY: LazyLock<Regex> = LazyLock::new(|| rx(r"\A\s*(?:const\s*)?\{"));
static INCLUDE: LazyLock<Regex> = LazyLock::new(|| rx("#include \"([^\"/][^\"]*)\""));

/// Text put in the place of a range of the source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edit {
    pub at: Range<usize>,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variant {
    pub name: String,
    pub edits: Vec<Edit>,
}

impl Variant {
    pub fn apply(&self, src: &str) -> String {
        let mut edits: Vec<&Edit> = self.edits.iter().collect();
        edits.sort_by_key(|e| std::cmp::Reverse(e.at.start));
        let mut t = src.to_string();
        for e in edits {
            t.replace_range(e.at.clone(), &e.text);
        }
        t
    }
}

/// The index of the bracket that closes the one at (or after) `i`.
fn closing(t: &str, i: usize, open: u8, close: u8) -> Option<usize> {
    let mut d = 0;
    t.bytes().enumerate().skip(i).find_map(|(k, c)| {
        d += (c == open) as i32 - (c == close) as i32;
        (c == close && d == 0).then_some(k)
    })
}

/// The first `;` from `i` on outside brackets.
fn semicolon(t: &str, i: usize) -> Option<usize> {
    let mut d = 0;
    t.bytes().enumerate().skip(i).find_map(|(k, c)| {
        d += matches!(c, b'(' | b'[' | b'{') as i32 - matches!(c, b')' | b']' | b'}') as i32;
        (c == b';' && d == 0).then_some(k)
    })
}

/// The end of the statement at `i`: a braced block, or up to its `;` (the statement an if or a loop controls included).
fn statement_end(t: &str, i: usize) -> Option<usize> {
    let i = i + t[i..].find(|c: char| !c.is_whitespace())?;
    if t[i..].starts_with('{') {
        return closing(t, i, b'{', b'}').map(|k| k + 1);
    }
    if let Some(m) = KEYWORD_PAREN.find(&t[i..]) {
        return statement_end(t, closing(t, i + m.end() - 1, b'(', b')')? + 1);
    }
    if DO.is_match(&t[i..]) {
        let (_, end) = do_while(t, i)?;
        return Some(end);
    }
    Some(semicolon(t, i).map_or(t.len(), |k| k + 1))
}

/// The condition's range and the end of the do statement at `i`.
fn do_while(t: &str, i: usize) -> Option<(Range<usize>, usize)> {
    let e = statement_end(t, i + 2)?;
    let open = e + DO_WHILE.find(&t[e..])?.end() - 1;
    let close = closing(t, open, b'(', b')')?;
    Some((open + 1..close, close + t[close..].find(';')? + 1))
}

/// `for` / `while`: tested before the body; a `while` has no `init` and `step`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    TestFirst { init: String, step: String },
    Do,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Loop {
    kind: Kind,
    cond: String,
    body: String,
    at: Range<usize>,
}

impl Loop {
    /// The loop statement at `i`.
    fn parse(t: &str, i: usize) -> Option<Loop> {
        if let Some(m) = LOOP_PAREN.captures(&t[i..]) {
            let open = i + m.get(0)?.end() - 1;
            let close = closing(t, open, b'(', b')')?;
            let end = statement_end(t, close + 1)?;
            let head = &t[open + 1..close];
            let (init, cond, step) = if &m[1] == "for" {
                let a = semicolon(head, 0)?;
                let b = semicolon(head, a + 1)?;
                if semicolon(head, b + 1).is_some() {
                    return None;
                }
                let cond = one_line(&head[a + 1..b]);
                (one_line(&head[..a]), if cond.is_empty() { "1".to_string() } else { cond }, one_line(&head[b + 1..]))
            } else {
                (String::new(), one_line(head), String::new())
            };
            return Some(Loop { kind: Kind::TestFirst { init, step }, cond, body: braced(&t[close + 1..end]), at: i..end });
        }
        if !DO.is_match(&t[i..]) {
            return None;
        }
        let (cond, end) = do_while(t, i)?;
        let body = braced(&t[i + 2..statement_end(t, i + 2)?]);
        Some(Loop { kind: Kind::Do, cond: one_line(&t[cond]), body, at: i..end })
    }

    /// The loop's spellings, each on one line; `tag` makes the goto labels unique.
    fn spellings(&self, tag: &str) -> Vec<(&'static str, String)> {
        let (c, b) = (&self.cond, &self.body);
        let (l, t, e) = (format!("rz_l{}", tag), format!("rz_t{}", tag), format!("rz_e{}", tag));
        let skips = CONTINUE.is_match(b);
        match &self.kind {
            Kind::Do => {
                let mut out = vec![("do-while", format!("do {} while ({});", b, c)),
                                   ("for(;;) break at bottom", format!("for (;;) {{ {} if (!({})) break; }}", b, c)),
                                   ("while(1) break at bottom", format!("while (1) {{ {} if (!({})) break; }}", b, c))];
                if !skips {
                    out.push(("goto back-edge", format!("{{ {}: {} if ({}) goto {}; }}", l, b, c, l)));
                }
                out
            }
            Kind::TestFirst { init, step } => {
                let i = if init.is_empty() { String::new() } else { format!("{};", init) };
                let s = if step.is_empty() { String::new() } else { format!("{};", step) };
                let mut out = vec![("for", if i.is_empty() {
                    format!("for (; {}; {}) {}", c, step, b)
                } else {
                    format!("{{ for ({} {}; {}) {} }}", i, c, step, b)
                })];
                if skips && !step.is_empty() {
                    return out;                 // `continue` would skip the step in the other forms
                }
                out.extend([
                    ("while", format!("{{ {} while ({}) {{ {} {}}} }}", i, c, b, s)),
                    ("guarded do-while", format!("{{ {} if ({}) do {{ {} {}}} while ({}); }}", i, c, b, s, c)),
                    ("for(;;) break at top", format!("{{ {} for (;;) {{ if (!({})) break; {} {}}} }}", i, c, b, s)),
                    ("guarded for(;;) break at bottom", format!("{{ {} if ({}) for (;;) {{ {} {}if (!({})) break; }} }}", i, c, b, s, c)),
                    ("goto rotated", format!("{{ {} goto {}; {}: {} {}{}: if ({}) goto {}; }}", i, t, l, b, s, t, c, l)),
                    ("goto test at top", format!("{{ {} {}: if (!({})) goto {}; {} {}goto {}; {}: ; }}", i, l, c, e, b, s, l, e)),
                ]);
                out
            }
        }
    }
}

fn braced(s: &str) -> String {
    let s = one_line(s);
    if s.starts_with('{') { s } else { format!("{{ {} }}", s) }
}

/// The text without comments, on one line.
fn one_line(s: &str) -> String {
    static COMMENT: LazyLock<Regex> = LazyLock::new(|| rx(r"//[^\n]*"));
    static BLOCK: LazyLock<Regex> = LazyLock::new(|| rx(r"(?s)/\*.*?\*/"));
    static BREAK: LazyLock<Regex> = LazyLock::new(|| rx(r"\s*\n\s*"));
    let s = COMMENT.replace_all(s, "");
    let s = BLOCK.replace_all(&s, " ");
    BREAK.replace_all(&s, " ").trim().to_string()
}

/// A function defined in the file: where its name, its `(` and its body's braces are.
struct Helper {
    name: usize,
    paren: usize,
    open: usize,
    close: usize,
}

fn helper(t: &str, name: &str) -> Option<Helper> {
    let find = Regex::new(&format!(r"\b{}\s*\(", regex::escape(name))).ok()?;
    let mut found = find.find_iter(t);
    found.find_map(|m| {
        let paren = m.end() - 1;
        let p1 = closing(t, paren, b'(', b')')?;
        let open = p1 + BODY.find(&t[p1 + 1..])?.end();
        let close = closing(t, open, b'{', b'}')?;
        let before = t[..m.start()].rsplit([';', '}']).next().unwrap_or("");
        // `= f(..) {` and `return f(..) {`: a call, no definition
        (!before.contains('=') && !before.contains("return")).then_some(Helper { name: m.start(), paren, open, close })
    })
}

/// The variants for the loop at source `line` (from 1); `body`: the function's body, where a loop of its own must be.
pub fn variants(t: &str, body: Range<usize>, line: usize) -> Vec<Variant> {
    let start = match line {
        0 => return vec![],
        1 => 0,
        n => match t.match_indices('\n').nth(n - 2) {
            Some((k, _)) => k + 1,
            None => return vec![],
        },
    };
    let text = t[start..].split('\n').next().unwrap_or("");
    let lines = |r: &Range<usize>| "\n".repeat(t[r.clone()].matches('\n').count());        // the line count stays
    let mut out = vec![];
    if let Some(l) = LOOP_WORD.find(text).map(|m| start + m.start()).filter(|k| body.contains(k)).and_then(|k| Loop::parse(t, k)) {
        out.extend(l.spellings("0").into_iter().map(|(n, s)| Variant {
            name: format!("loop: {}", n), edits: vec![Edit { at: l.at.clone(), text: s + &lines(&l.at) }],
        }));
    }
    for m in CALL.captures_iter(text) {
        let Some(call) = m.get(1) else { continue };
        let name = call.as_str();
        if matches!(name, "if" | "for" | "while" | "switch" | "return" | "sizeof") {
            continue;
        }
        let Some(h) = helper(t, name).filter(|h| h.name != start + call.start()) else { continue };       // the line defines it
        let Some(l) = LOOP_WORD.find(&t[h.open + 1..h.close]).and_then(|m| Loop::parse(t, h.open + 1 + m.start())) else { continue };
        out.extend(l.spellings("h").into_iter().map(|(n, s)| Variant {
            name: format!("helper {}: {}", name, n), edits: vec![Edit { at: l.at.clone(), text: s + &lines(&l.at) }],
        }));
        // this call only: a copy of the helper with the respelled loop behind it on its last line, and the call renamed
        let before = &t[..h.paren];
        let from = [before.rfind(';'), before.rfind('}'), before.rfind("\n#")].into_iter().flatten().max().map_or(0, |k| k + 1);
        let from = if t[from..].starts_with('#') { from + t[from..].find('\n').map_or(0, |k| k + 1) } else { from };
        if from > h.name {
            continue;
        }
        for (k, (n, s)) in l.spellings("c").into_iter().enumerate() {
            let new = format!("rz_{}_{}", name, k);
            let copy = one_line(&[&t[from..h.name], &new, &t[h.name + name.len()..l.at.start], &s, &t[l.at.end..h.close + 1]].concat());
            let call = start + call.start()..start + call.end();
            out.push(Variant {
                name: format!("copy of {} for this call: {}", name, n),
                edits: vec![Edit { at: h.close + 1..h.close + 1, text: format!(" {}", copy) }, Edit { at: call, text: new }],
            });
        }
    }
    out
}

/// The source with the includes of its own directory written as full paths: a variant is compiled elsewhere.
pub fn full_includes(t: &str, dir: &std::path::Path) -> String {
    INCLUDE.replace_all(t, |m: &regex::Captures| {
        let p = dir.join(&m[1]);
        if p.exists() { format!("#include \"{}\"", p.display()) } else { m[0].to_string() }
    }).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    const SRC: &str = "#include <x.h>\nstatic void fill(int* p, int n)\n{\n    for (int i = 0; i < n; i++)\n        p[i] = 0;\n}\n\
                       void f(int* p)\n{\n    fill(p, 3);\n    while (*p) // go\n        p++;\n}\n";

    #[test]
    fn own_loop_and_helper() {
        let body = SRC.find("fill(p, 3)").unwrap()..SRC.len();
        let v = variants(SRC, body.clone(), 10);
        assert_eq!(v.len(), 7);
        assert!(v[1].apply(SRC).contains("    {  while (*p) { { p++; } } }\n\n}\n"), "{}", v[1].apply(SRC));
        let v = variants(SRC, body.clone(), 9);
        assert_eq!(v.iter().filter(|v| v.name.starts_with("helper fill")).count(), 7);
        let copy = v.iter().find(|v| v.name == "copy of fill for this call: while").unwrap().apply(SRC);
        assert!(copy.contains("} static void rz_fill_1(int* p, int n) { { int i = 0; while (i < n) { { p[i] = 0; } i++;} } }\n"), "{}", copy);
        assert!(copy.contains("    rz_fill_1(p, 3);"));
        assert!(v.iter().all(|v| v.apply(SRC).lines().count() == SRC.lines().count()));
        // the line of a definition is no call of it
        assert_eq!(variants(SRC, body, 2), []);
    }

    #[test]
    fn broken_source() {
        for t in ["for (", "do {", "while (1) { ", "f(", "do x; while"] {
            assert_eq!(variants(t, 0..t.len(), 1), [], "{}", t);
        }
    }
}
