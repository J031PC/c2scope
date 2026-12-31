//! Regular expressions with look-ahead and look-behind, as unit specs write them (`<(?!windows\.h>)`): the regex crate
//! has neither. A backtracking matcher over one line of source text; Python's `re` syntax, and what it does not know is
//! refused by name.

#[derive(Debug, Clone, PartialEq)]
enum Node {
    Char(char),
    Any,
    Set(bool, Vec<Item>),
    Start,
    End,
    /// \Z
    VeryEnd,
    Edge(bool),
    /// alternatives, each a sequence; the number of a capturing group
    Group(Vec<Vec<Node>>, Option<usize>),
    /// (ahead, wanted, alternatives)
    Look(bool, bool, Vec<Vec<Node>>),
    Repeat(Box<Node>, usize, usize, bool),
    Back(usize),
}

#[derive(Debug, Clone, PartialEq)]
enum Item {
    Range(char, char),
    /// \d \w \s, and their opposites
    Class(char),
}

pub struct Pattern {
    alts: Vec<Vec<Node>>,
    fold: bool,
    multi: bool,
    dotall: bool,
    groups: usize,
}

struct Parser<'a> {
    s: Vec<char>,
    i: usize,
    p: &'a mut Pattern,
    names: Vec<(String, usize)>,
}

type Parsed<T> = Result<T, String>;

fn class(c: char, x: char) -> bool {
    let yes = match c.to_ascii_lowercase() {
        'd' => x.is_numeric(),
        'w' => x.is_alphanumeric() || x == '_',
        _ => x.is_whitespace() || ('\x1c'..='\x1f').contains(&x),
    };
    yes != c.is_ascii_uppercase()
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.s.get(self.i).copied()
    }
    fn eat(&mut self, t: &str) -> bool {
        let n = t.chars().count();
        let hit = self.s[self.i..].iter().take(n).copied().eq(t.chars());
        self.i += if hit { n } else { 0 };
        hit
    }
    fn next(&mut self) -> Parsed<char> {
        let c = self.peek().ok_or("it ends too early")?;
        self.i += 1;
        Ok(c)
    }

    fn alts(&mut self) -> Parsed<Vec<Vec<Node>>> {
        let mut out = vec![vec![]];
        while let Some(c) = self.peek().filter(|c| *c != ')') {
            if c == '|' {
                self.i += 1;
                out.push(vec![]);
                continue;
            }
            if let Some(n) = self.atom()? {
                let n = self.repeat(n)?;
                out.last_mut().expect("one alternative at least").push(n);
            }
        }
        Ok(out)
    }

    fn close(&mut self) -> Parsed<()> {
        if self.eat(")") { Ok(()) } else { Err("a ) is missing".into()) }
    }

    fn until(&mut self, end: char) -> Parsed<String> {
        let mut t = String::new();
        loop {
            match self.next()? {
                c if c == end => return Ok(t),
                c => t.push(c),
            }
        }
    }

    fn atom(&mut self) -> Parsed<Option<Node>> {
        Ok(Some(match self.next()? {
            '.' => Node::Any,
            '^' => Node::Start,
            '$' => Node::End,
            '[' => self.set()?,
            '\\' => self.escape()?,
            '(' => return self.group(),
            c @ ('*' | '+' | '?') => return Err(format!("nothing to repeat before {}", c)),
            c => Node::Char(c),
        }))
    }

    fn group(&mut self) -> Parsed<Option<Node>> {
        for (t, ahead, want) in [("?=", true, true), ("?!", true, false), ("?<=", false, true), ("?<!", false, false)] {
            if self.eat(t) {
                let a = self.alts()?;
                self.close()?;
                return Ok(Some(Node::Look(ahead, want, a)));
            }
        }
        let mut n = None;
        if self.eat("?#") {
            self.until(')')?;
            return Ok(None);
        } else if self.eat("?P=") {
            let name = self.until(')')?;
            let k = self.names.iter().find(|x| x.0 == name).ok_or(format!("no group {}", name))?.1;
            return Ok(Some(Node::Back(k)));
        } else if self.eat("?P<") {
            let name = self.until('>')?;
            self.p.groups += 1;
            self.names.push((name, self.p.groups));
            n = Some(self.p.groups);
        } else if self.eat("?:") {
        } else if self.eat("?") {
            let at_start = self.i == 2;
            for f in self.until(')')?.chars() {
                match f {
                    'i' if at_start => self.p.fold = true,
                    'm' if at_start => self.p.multi = true,
                    's' if at_start => self.p.dotall = true,
                    'a' | 'u' if at_start => {}
                    _ => return Err(format!("(?{}..) is not known here", f)),
                }
            }
            return Ok(None);
        } else {
            self.p.groups += 1;
            n = Some(self.p.groups);
        }
        let a = self.alts()?;
        self.close()?;
        Ok(Some(Node::Group(a, n)))
    }

    fn code(&mut self, n: usize) -> Parsed<char> {
        let t: String = self.s[self.i..].iter().take(n).collect();
        self.i += n;
        u32::from_str_radix(&t, 16).ok().filter(|_| t.len() == n).and_then(char::from_u32).ok_or("a bad escape".into())
    }

    /// The character of an escape that stands for one, in a set or outside.
    fn plain_escape(&mut self, c: char) -> Parsed<char> {
        Ok(match c {
            't' => '\t',
            'n' => '\n',
            'r' => '\r',
            'f' => '\x0c',
            'v' => '\x0b',
            'a' => '\x07',
            '0' => '\0',
            'x' => self.code(2)?,
            'u' => self.code(4)?,
            c if c.is_ascii_alphanumeric() => return Err(format!("\\{} is not known here", c)),
            c => c,
        })
    }

    fn escape(&mut self) -> Parsed<Node> {
        Ok(match self.next()? {
            c @ ('d' | 'D' | 'w' | 'W' | 's' | 'S') => Node::Set(true, vec![Item::Class(c)]),
            'b' => Node::Edge(true),
            'B' => Node::Edge(false),
            'A' => {
                Node::Look(false, false, vec![vec![Node::Set(false, vec![])]]) // nothing before it
            }
            'Z' => Node::VeryEnd,
            c @ '1'..='9' => Node::Back(c as usize - '0' as usize),
            c => Node::Char(self.plain_escape(c)?),
        })
    }

    fn set(&mut self) -> Parsed<Node> {
        let want = !self.eat("^");
        let mut v = vec![];
        while v.is_empty() || self.peek() != Some(']') {
            let a = match self.next()? {
                '\\' => match self.next()? {
                    c @ ('d' | 'D' | 'w' | 'W' | 's' | 'S') => {
                        v.push(Item::Class(c));
                        continue;
                    }
                    'b' => '\x08',
                    c => self.plain_escape(c)?,
                },
                c => c,
            };
            let ranged = self.peek() == Some('-') && self.s.get(self.i + 1).is_some_and(|c| *c != ']');
            let b = if ranged {
                self.i += 1;
                match self.next()? {
                    '\\' => {
                        let c = self.next()?;
                        self.plain_escape(c)?
                    }
                    c => c,
                }
            } else {
                a
            };
            if b < a {
                return Err(format!("the range {}-{} is empty", a, b));
            }
            v.push(Item::Range(a, b));
        }
        self.i += 1;
        Ok(Node::Set(want, v))
    }

    fn repeat(&mut self, n: Node) -> Parsed<Node> {
        let (lo, hi) = match self.peek() {
            Some('*') => (0, usize::MAX),
            Some('+') => (1, usize::MAX),
            Some('?') => (0, 1),
            Some('{') => {
                let end = self.s[self.i..].iter().position(|c| *c == '}').map(|k| self.i + k);
                let Some(end) = end else { return Ok(n) };
                let t: String = self.s[self.i + 1..end].iter().collect();
                let (a, b) = t.split_once(',').unwrap_or((&t, &t));
                let num = |x: &str, usual| if x.is_empty() { Some(usual) } else { x.parse().ok() };
                let (Some(a), Some(b), true) = (num(a, 0), num(b, usize::MAX), !t.is_empty()) else { return Ok(n) }; // a literal {
                self.i = end;
                (a, b)
            }
            _ => return Ok(n),
        };
        self.i += 1;
        let greedy = !self.eat("?");
        if self.peek().is_some_and(|c| matches!(c, '*' | '+')) {
            return Err("two repeats in a row".into());
        }
        Ok(Node::Repeat(Box::new(n), lo, hi, greedy))
    }
}

type Caps = Vec<Option<(usize, usize)>>;
/// What must match after the part at hand.
type Then<'a> = dyn Fn(usize, &mut Caps) -> bool + 'a;

impl Pattern {
    pub fn new(text: &str) -> Result<Pattern, String> {
        let mut p = Pattern { alts: vec![], fold: false, multi: false, dotall: false, groups: 0 };
        let mut q = Parser { s: text.chars().collect(), i: 0, p: &mut p, names: vec![] };
        let r = q.alts().and_then(|a| if q.i < q.s.len() { Err("a ) too many".into()) } else { Ok(a) });
        p.alts = r.map_err(|e| format!("the pattern {:?}: {}", text, e))?;
        Ok(p)
    }

    /// Does it match somewhere in s?
    pub fn found(&self, s: &str) -> bool {
        let s: Vec<char> = s.chars().collect();
        (0..=s.len()).any(|i| self.any(&self.alts, &s, i, &mut vec![None; self.groups + 1], &|_, _| true))
    }

    fn any(&self, alts: &[Vec<Node>], s: &[char], i: usize, caps: &mut Caps, then: &Then) -> bool {
        alts.iter().any(|a| self.seq(a, s, i, caps, then))
    }

    fn seq(&self, ns: &[Node], s: &[char], i: usize, caps: &mut Caps, then: &Then) -> bool {
        match ns.split_first() {
            None => then(i, caps),
            Some((n, rest)) => self.node(n, s, i, caps, &|j, caps| self.seq(rest, s, j, caps, then)),
        }
    }

    fn same(&self, a: char, b: char) -> bool {
        a == b || self.fold && a.to_lowercase().eq(b.to_lowercase())
    }

    fn within(&self, v: &[Item], x: char) -> bool {
        let one = |x: char| {
            v.iter().any(|it| match it {
                Item::Range(a, b) => *a <= x && x <= *b,
                Item::Class(c) => class(*c, x),
            })
        };
        one(x) || self.fold && (x.to_lowercase().any(one) || x.to_uppercase().any(one))
    }

    fn node(&self, n: &Node, s: &[char], i: usize, caps: &mut Caps, then: &Then) -> bool {
        let one = |ok: bool, caps: &mut Caps| ok && then(i + 1, caps);
        let zero = |ok: bool, caps: &mut Caps| ok && then(i, caps);
        match n {
            Node::Char(c) => one(s.get(i).is_some_and(|x| self.same(*c, *x)), caps),
            Node::Any => one(s.get(i).is_some_and(|x| self.dotall || *x != '\n'), caps),
            Node::Set(want, v) => one(s.get(i).is_some_and(|x| self.within(v, *x) == *want), caps),
            Node::Start => zero(i == 0 || self.multi && s[i - 1] == '\n', caps),
            Node::End => zero(i == s.len() || s[i] == '\n' && (self.multi || i + 1 == s.len()), caps),
            Node::VeryEnd => zero(i == s.len(), caps),
            Node::Edge(want) => {
                let word = |k: Option<usize>| k.and_then(|k| s.get(k)).is_some_and(|c| class('w', *c));
                zero((word(i.checked_sub(1)) != word(Some(i))) == *want, caps)
            }
            Node::Group(a, k) => self.any(a, s, i, caps, &|j, caps| {
                let Some(k) = k else { return then(j, caps) };
                let old = caps[*k].replace((i, j));
                let ok = then(j, caps);
                if !ok {
                    caps[*k] = old;
                }
                ok
            }),
            Node::Look(true, want, a) => zero(self.any(a, s, i, caps, &|_, _| true) == *want, caps),
            Node::Look(false, want, a) => {
                let hit = (0..=i).any(|k| self.any(a, s, k, caps, &|j, _| j == i));
                zero(hit == *want, caps)
            }
            Node::Back(k) => {
                let Some((a, b)) = caps.get(*k).copied().flatten() else { return false };
                let same = i + b - a <= s.len() && (0..b - a).all(|x| self.same(s[a + x], s[i + x]));
                same && then(i + b - a, caps)
            }
            Node::Repeat(n, lo, hi, greedy) => self.repeat(n, (*lo, *hi, *greedy), 0, s, i, caps, then),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn repeat(&self, n: &Node, how: (usize, usize, bool), done: usize, s: &[char], i: usize, caps: &mut Caps, then: &Then) -> bool {
        let (lo, hi, greedy) = how;
        // one character at a time without a stack frame each, which is what almost every repeat is
        if done == 0 && matches!(n, Node::Char(_) | Node::Any | Node::Set(..)) {
            let mut most = 0;
            while most < hi && self.node(n, s, i + most, caps, &|_, _| true) {
                most += 1;
            }
            let mut try_ = |k: usize| then(i + k, caps);
            return if most < lo { false } else if greedy { (lo..=most).rev().any(&mut try_) } else { (lo..=most).any(&mut try_) };
        }
        let more = |caps: &mut Caps| {
            done < hi && self.node(n, s, i, caps, &|j, caps| (j > i || done < lo) && self.repeat(n, how, done + 1, s, j, caps, then))
        };
        if done < lo {
            return more(caps);
        }
        if greedy { more(caps) || then(i, caps) } else { then(i, caps) || more(caps) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn as_python_finds() {
        let hoist = r"^[ \t]*#[ \t]*include[ \t]*<(?!windows\.h>)[^>]+>[ \t]*$";
        for (p, s, w) in [
            (hoist, "#include <math.h>", true), (hoist, " # include <windows.h> ", false), (hoist, "#include \"a.h\"", false),
            (r"^#(?!include)", "#pragma x", true), (r"^#(?!include)", "#include", false),
            (r"^\s*$", " \t", true), (r"^\s*$", " x", false), (r"(?i)struct", "a STRUCT b", true), ("a|bc", "xbc", true),
            (r"\bint\b", "print(", false), (r"\bint\b", "(int)", true), (r"(\w)\1", "abba", true), (r"(\w)\1", "abab", false),
            (r"(?<=a)b", "ab", true), (r"(?<!a)b", "ab", false), (r"^(ab)*?c$", "ababc", true), (r"^a{2,3}$", "aaaa", false),
            (r"^a{2,3}$", "aaa", true), ("x{", "x{", true), (r"[]a]", "]", true), (r"[^\w-]", "a-b", false), (r"\A\Z", "", true),
            (r"\Aab\Z", "xab", false), (r"(?:%:|#)", "%:", true), (r"(a*)*b", "aaaaaaaaac", false), (r"(?P<q>.)x(?P=q)", "axa", true),
        ] {
            assert_eq!(Pattern::new(p).unwrap().found(s), w, "{} in {:?}", p, s);
        }
        for p in ["(", "a)", "[a", "*a", r"\q", "a(?i)b", "(?L)"] {
            assert!(Pattern::new(p).is_err(), "{}", p);
        }
    }
}
