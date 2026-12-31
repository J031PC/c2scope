//! One function of a cl listing with code bytes (/FAsc): its instructions with offset, length and source line, and
//! its labels. (Scores of listings against an original: crates/c2force score.rs.)

use regex::Regex;
use std::sync::LazyLock;

fn rx(p: &str) -> Regex {
    Regex::new(p).expect("a constant pattern")
}

static PROC: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^(\S+)[ \t]+PROC\b"));
static LINE: LazyLock<Regex> = LazyLock::new(|| rx(r"^; (\d+)\s*:"));
/// $LL3@f, $L277 (13.10), $user$88394.
static LABEL: LazyLock<Regex> = LazyLock::new(|| rx(r"^(\$(?:L[A-Z]?|\w+\$)(\d+)(?:@\w+)?):"));
static CODE: LazyLock<Regex> = LazyLock::new(|| rx(r"^  ([0-9a-f]{5})\t((?:[0-9a-f]{2} ?)+)(?:\t\s*(.*))?$"));
/// The rest of an instruction whose bytes take more than one line.
static MORE: LazyLock<Regex> = LazyLock::new(|| rx(r"^\t((?:[0-9a-f]{2} ?)+)(?:\t\s*(.*))?$"));

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub offset: u32,
    pub len: u32,
    /// Mnemonic and operands, one blank between words, without the comment.
    pub text: String,
    pub line: Option<u32>,
}

impl Row {
    pub fn mnemonic(&self) -> &str {
        self.text.split(' ').next().unwrap_or("")
    }
    /// The bytes of an alignment pad (`npad N`).
    pub fn pad(&self) -> Option<u32> {
        self.text.strip_prefix("npad ").and_then(|n| n.split(' ').next()).and_then(|n| n.parse().ok())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label {
    /// The index of the instruction it stands before.
    pub at: usize,
    pub name: String,
    pub number: u32,
    pub line: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pub rows: Vec<Row>,
    pub labels: Vec<Label>,
}

/// The PROC .. ENDP text of the function `func` (a --func value) selects: the PROC of that name, else the first whose
/// name contains it.
pub fn proc_text<'a>(text: &'a str, func: &str) -> Option<&'a str> {
    let pat = c2core::anon_ns(&c2core::func_pat(func));
    let mut first = None;
    for m in PROC.captures_iter(text) {
        let (all, name) = (m.get(0)?, c2core::anon_ns(&m[1]));
        if name == pat {
            first = Some(all);
            break;
        }
        if first.is_none() && name.contains(&pat) {
            first = Some(all);
        }
    }
    let m = first?;
    text[m.end()..].find("ENDP").map(|e| &text[m.start()..m.end() + e])
}

impl Listing {
    /// None: the function is not in the listing. The EH funclets behind the function's code are left out.
    pub fn of(text: &str, func: &str) -> Option<Listing> {
        let body: Vec<&str> = proc_text(text, func)?.lines().collect();
        let mut l = Listing::default();
        let (mut line, mut k) = (None, 0);
        while let Some(s) = body.get(k) {
            k += 1;
            if let Some(m) = LINE.captures(s) {
                line = m[1].parse().ok();
            }
            if let Some(m) = LABEL.captures(s) {
                if let Ok(number) = m[2].parse() {
                    l.labels.push(Label { at: l.rows.len(), name: m[1].to_string(), number, line });
                }
            }
            let Some(m) = CODE.captures(s) else { continue };
            let Ok(offset) = u32::from_str_radix(&m[1], 16) else { continue };
            let mut len = m[2].split_whitespace().count();
            let mut code = m.get(3).map_or("", |x| x.as_str());
            while let Some(m) = body.get(k).and_then(|s| MORE.captures(s)) {
                len += m[1].split_whitespace().count();
                code = m.get(2).map(|x| x.as_str()).filter(|x| !x.is_empty()).unwrap_or(code);
                k += 1;
            }
            let words: Vec<&str> = code.split(';').next().unwrap_or("").split_whitespace().collect();
            l.rows.push(Row { offset, len: len as u32, text: words.join(" "), line });
        }
        let main = l.rows.windows(2).position(|w| w[1].offset < w[0].offset).map_or(l.rows.len(), |k| k + 1);
        l.rows.truncate(main);
        l.labels.retain(|x| x.at < main);
        Some(l)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_function() {
        let t = "_g\tPROC\n  00000\tc3\t\t ret\t 0\n_g\tENDP\n_f\tPROC\t\t; COMDAT\n; 7    : {\n  00000\t81 c1 00 00 00\n\t00\t\t add\t ecx, 0\t; x\n\
                 $LL3@f:\n  00006\t75 f8\t\t jne\t SHORT $LL3@f\n  00008\tc3\t\t ret\t 0\n  00000\t90\t\t nop\n_f\tENDP\n";
        let l = Listing::of(t, "_f").unwrap();
        assert_eq!(l.rows.iter().map(|r| (r.offset, r.len, r.text.as_str())).collect::<Vec<_>>(),
                   [(0, 6, "add ecx, 0"), (6, 2, "jne SHORT $LL3@f"), (8, 1, "ret 0")]);
        assert_eq!(l.labels, [Label { at: 1, name: "$LL3@f".into(), number: 3, line: Some(7) }]);
        assert!(Listing::of(t, "_h").is_none());
    }
}
