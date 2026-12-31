//! A trace log as people read it: each event with its hook's name, its values with their specs.
use crate::error::{Error, Result};

/// The part of a hook the events are printed with.
pub struct Named {
    pub name: String,
    pub on_entry: Vec<String>,
    pub on_exit: Vec<String>,
}

pub fn decode(log: &str, hooks: &[Named]) -> Result<String> {
    let mut out = String::new();
    for ln in log.lines() {
        match event(ln, hooks) {
            Event::Text => out += ln,
            Event::Line(s) => out += &s,
            Event::Bad => return Err(Error::Refused(format!("not an event of these hooks: {}", ln))),
        }
        out.push('\n');
    }
    if out.is_empty() {
        out.push('\n');
    }
    Ok(out)
}

enum Event {
    /// a comment, or a line of a tuple dump: printed as it is
    Text,
    Line(String),
    Bad,
}

/// `E seq depth hook eax ecx edx ebx ebp esi edi esp | values` at an entry or a probe, `X seq depth hook eax | values`
/// at a return.
fn event(ln: &str, hooks: &[Named]) -> Event {
    let Some((head, rest)) = ln.split_once('|').filter(|_| !ln.starts_with('#') && !ln.starts_with("T ")) else { return Event::Text };
    let f: Vec<&str> = head.split_whitespace().collect();
    let (Some(depth), Some(h)) = (f.get(2).and_then(|d| d.parse().ok()), f.get(3).and_then(|k| hooks.get(k.parse::<usize>().ok()?))) else { return Event::Bad };
    let (seq, ind): (&str, String) = (f[1], "  ".repeat(depth));
    let values = trace::split(rest);
    let show = |specs: &[String]| {
        let v: Vec<String> = specs.iter().zip(&values).map(|(s, v)| format!("{}={}", s, v)).collect();
        if v.is_empty() { String::new() } else { format!("  {}", v.join(" ")) }
    };
    match f[..] {
        ["E", _, _, _, eax, ecx, edx, _, _, _, _, esp, ..] => {
            Event::Line(format!("{:>5} {}> {}  ecx={} edx={} eax={} esp={}{}", seq, ind, h.name, ecx, edx, eax, esp, show(&h.on_entry)))
        }
        ["E", ..] | [_, _, _, _] => Event::Bad,
        _ => Event::Line(format!("{:>5} {}< {}  eax={}{}", seq, ind, h.name, f[4], show(&h.on_exit))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn events() {
        let h = [Named { name: "@F@4".into(), on_entry: vec!["s1".into(), "ecx>4\"".into()], on_exit: vec!["eax".into()] }];
        let log = "# x\nE 1 1 0 a b c d e f 10 11 | 5 \"p q\"\nX 2 1 0 7 | 9\nT 1 | 2\n";
        let want = "# x\n    1   > @F@4  ecx=b edx=c eax=a esp=11  s1=5 ecx>4\"=\"p q\"\n    2   < @F@4  eax=7  eax=9\nT 1 | 2\n";
        assert_eq!(decode(log, &h).unwrap(), want);
        assert!(decode("E 1 1 4 a | 5\n", &h).is_err());
    }
}
