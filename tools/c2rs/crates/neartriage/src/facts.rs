//! What one side's instructions say without any pairing: the types of its values, and its frame (a /GS cookie, an EH
//! frame, an aligned stack, x87 against SSE, the address-taken slots).
use crate::ins::{cond, is_cmp, is_frame, rx, Ins, Kind, Side};
use crate::listing::Listing;
use crate::slotwalk;
use crate::util::{pyint, Counter};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

fn type_facts(s: &Side) -> IndexMap<String, Vec<&Ins>> {
    let fr = s.frame_reg.is_some();
    let mut out: IndexMap<String, Vec<&Ins>> = IndexMap::new();
    let mut flags_int: Option<bool> = None;
    let mut stored: std::collections::HashMap<String, std::collections::HashSet<Option<i64>>> = Default::default();
    let mut narrow: IndexMap<String, &Ins> = IndexMap::new();
    for x in s.iter() {
        let c = cond(&x.mn);
        if let Some((_, c)) = c {
            let signed = matches!(c, "l" | "le" | "g" | "ge");
            if flags_int == Some(true) && (signed || matches!(c, "b" | "be" | "a" | "ae")) {
                out.entry(if signed { "signed branch" } else { "unsigned branch" }.into()).or_default().push(x);
            }
        }
        if matches!(x.mn.as_str(), "cmp" | "test" | "sub" | "add" | "and" | "or" | "xor" | "dec" | "inc" | "neg" | "sbb" | "adc" | "shl" | "shr" | "sar") {
            flags_int = Some(true);
        } else if is_cmp(&x.mn) || matches!(x.mn.as_str(), "sahf" | "call") {
            flags_int = Some(false);
        }
        let ws = x.ops.iter().filter_map(|o| o.width()).filter(|w| *w != 0).min();
        // a test with a mask is encoded as short as the mask allows, whatever the type
        if let Some(w) = ws {
            if matches!(x.mn.as_str(), "cmp" | "test") && !(x.mn == "test" && x.ops.last().is_some_and(|o| o.kind == Kind::Imm)) {
                out.entry(format!("{}-bit compare", w)).or_default().push(x);
            }
        }
        if matches!(x.mn.as_str(), "movsx" | "movzx" | "movsxd") && x.ops.len() == 2 {
            let w = x.ops[1].width().map_or("?".to_string(), |w| w.to_string());
            out.entry(format!("{} of {} bits", x.mn, w)).or_default().push(x);
        }
        if matches!(x.mn.as_str(), "sar" | "shr" | "idiv" | "div") {
            out.entry(x.mn.clone()).or_default().push(x);
        }
        for (q, o) in x.ops.iter().enumerate() {
            if o.kind == Kind::Mem && is_frame(o, fr) && !o.disp.is_empty() && o.regs.len() == 1 {
                let at = o.text.split('[').nth(1).unwrap_or("").to_string();
                if q == 0 && x.mn == "mov" {
                    stored.entry(at).or_default().insert(o.width());
                } else if o.width() == Some(8) && matches!(x.mn.as_str(), "cmp" | "mov" | "movsx" | "movzx" | "test") {
                    narrow.entry(at).or_insert(x);
                }
            }
        }
    }
    for (at, x) in narrow {
        if stored.get(&at).is_some_and(|w| w.len() == 1 && w.contains(&Some(32))) {
            out.entry("dword local read as a byte".into()).or_default().push(x);
        }
    }
    out
}

/// (fact, its opposite): evidence when one goes up where the other goes down.
const TYPE_PAIRS: [(&str, &str); 8] = [("8-bit compare", "32-bit compare"), ("16-bit compare", "32-bit compare"),
    ("8-bit compare", "16-bit compare"), ("signed branch", "unsigned branch"), ("sar", "shr"), ("idiv", "div"),
    ("movsx of 8 bits", "movzx of 8 bits"), ("movsx of 16 bits", "movzx of 16 bits")];

/// Texts for `value types:`.
pub fn type_evidence(a: &Side, b: &Side) -> Vec<String> {
    let (fa, fb) = (type_facts(a), type_facts(b));
    let n = |f: &str| (fa.get(f).map_or(0, Vec::len) as i64, fb.get(f).map_or(0, Vec::len) as i64);
    let place = |f: &str| -> String {
        let (x, y) = n(f);
        let (s, xs) = if x > y { ("original", &fa[f]) } else { ("draft", &fb[f]) };
        if xs.len() > 3 {
            return String::new();
        }
        let list = xs.iter().map(|x| {
            let va = x.va.filter(|_| s == "original").map_or(String::new(), |v| format!("{:x} ", v));
            format!("{}{} {}", va, x.mn, x.op_texts())
        }).collect::<Vec<_>>().join("; ");
        format!(" ({}: {})", s, list)
    };
    let mut out = vec![];
    for (f, g) in TYPE_PAIRS {
        let ((x, y), (p, q)) = (n(f), n(g));
        if (x - y) * (p - q) < 0 {
            let w = place(f);
            out.push(format!("{} {}/{}, {} {}/{}{}", f, x, y, g, p, q, if w.is_empty() { place(g) } else { w }));
        }
    }
    let alone = "dword local read as a byte";
    let (x, y) = n(alone);
    if (x != 0) != (y != 0) {
        out.push(format!("{} {}/{}{}", alone, x, y, place(alone)));
    }
    out
}

// ---- the frame as a whole ----

fn counts<S: serde::Serializer>(c: &Counter<String>, s: S) -> Result<S::Ok, S::Error> {
    s.collect_map(c.0.iter())
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Facts {
    pub gs: bool,
    pub eh: bool,
    pub align: i64,
    pub frame: Option<i64>,
    /// distinct local slots whose address is taken with lea, and the lea instructions that do it
    pub taken: Option<usize>,
    pub sites: usize,
    pub x87: i64,
    pub sse: i64,
    pub sse2: i64,
    pub x87ops: i64,
    pub sseops: i64,
    pub mulc: i64,
    #[serde(skip)]
    pub bstore: Counter<String>,
    #[serde(skip_deserializing, serialize_with = "counts")]
    pub mn: Counter<String>,
    #[serde(skip)]
    pub memsrc: Counter<String>,
    #[serde(skip)]
    pub member: Counter<i64>,
    pub stores: i64,
    pub loads: i64,
}

fn x87_float(mn: &str) -> bool {
    rx!(r"\Af(?:i?ld|i?stp?|i?add|i?mul|i?subr?|i?divr?|addp|mulp|subr?p|divr?p|sqrt|abs|chs|xch|u?comi?p?p?|ldz|ld1|sin|cos|patan|rndint)\z").is_match(mn)
}
fn x87_arith(mn: &str) -> bool {
    rx!(r"\Af(?:i?add|i?mul|i?subr?|i?divr?|addp|mulp|subr?p|divr?p|sqrt)\z").is_match(mn)
}
fn sse_scalar(mn: &str) -> bool {
    rx!(r"\A(?:(?:mov|add|sub|mul|div|sqrt|min|max|u?comi|rsqrt|rcp)s[sd]\z|cvt\w+\z)").is_match(mn)
}
fn frame_move(mn: &str) -> bool {
    rx!(r"\A(?:mov|movs[sd]|mov[au]ps|movq|movdq[au]|fstp?|fld)\z").is_match(mn)
}
fn frame_slot(t: &str) -> bool {
    rx!(r"\[(?:[er]sp(?: \+ [^\]]+)?|[er]bp - [^\]]+)\]").is_match(t)
}
/// A memory operand at a fixed address (a float constant's), no register in it.
fn const_operand(t: &str) -> bool {
    rx!(r"\[\s*([\w@?$]+)(?:\s*[+-]\s*(?:0x[0-9a-f]+|\d+))?\s*\]").captures_iter(t)
        .any(|c| !rx!(r"\A(?:e[a-ds][xip]|e[sd]i|r[a-ds]x|r[sd]i|r[sb]p|r\d+)\b").is_match(&c[1]))
}

pub fn frame_facts(x64: bool, lst: &Listing) -> Facts {
    let mut f = Facts::default();
    let ct = lst.cs_text();
    let dec = lst.decoded.as_ref().filter(|d| d.len() == ct.len());
    let mut kreg: std::collections::HashSet<String> = Default::default();
    let mut setreg: Option<(String, usize)> = None;
    for (k, ((mn, ops), raw)) in ct.iter().zip(lst.rows.iter()).enumerate() {
        if dec.is_some_and(|d| d[k].0 == "db") || matches!(mn.to_lowercase().as_str(), "db" | "dd" | "dw" | ".byte") {
            continue; // data inside the procedure
        }
        let (mut mn, mut ops) = (mn.clone(), ops.clone());
        if matches!(mn.as_str(), "rep" | "repe" | "repne" | "repz" | "repnz" | "lock") && !ops.is_empty() {
            let t = ops.trim_start();
            let (w, rest) = t.split_once(char::is_whitespace).unwrap_or((t, ""));
            mn = format!("{} {}", mn, w);
            ops = rest.trim_start().to_string();
        }
        f.mn.add(mn.clone(), 1);
        if mn.starts_with("set") && mn.len() <= 5 {
            // setcc: its result stored as a byte
            setreg = (!ops.contains('[')).then(|| (ops.trim().to_string(), k));
            f.bstore.add("setcc".into(), ops.contains('[') as i64);
        } else if mn == "mov" && ops.starts_with("byte ptr [") {
            let src = ops.rsplit(", ").next().unwrap_or("");
            let mut kind = if rx!(r"\A-?(?:0x[0-9a-f]+|\d+)\z").is_match(src) { "imm" } else { "reg" };
            if kind == "reg" && setreg.as_ref().is_some_and(|s| s.0 == src && k - s.1 <= 6) {
                kind = "setcc";
                setreg = None;
            }
            f.bstore.add(kind.into(), 1);
        }
        let parts: Vec<&str> = ops.split(", ").collect();
        let tail = ops.split_once(", ").map(|x| x.1);
        if !frame_move(&mn) && !matches!(mn.as_str(), "lea" | "push" | "pop") && ops.contains(',') && tail.is_some_and(frame_slot) {
            f.memsrc.add(mn.clone(), 1); // an operation that reads a frame slot as its operand
        }
        if frame_move(&mn) {
            // a value put into a frame slot / read back from one
            f.stores += (frame_slot(parts[0]) && (parts.len() > 1 || mn.starts_with("fst"))) as i64;
            f.loads += (parts.len() > 1 && frame_slot(parts[1]) || mn == "fld" && frame_slot(parts[0])) as i64;
        }
        let part = tail.unwrap_or(if matches!(mn.as_str(), "push" | "fld") { &ops } else { "" });
        if let Some(m) = rx!(r"\[(e[a-ds][xi]|e[sd]i|ebp|r[a-ds]x|r[sd]i|rbp|r\d+)(?: \+ (0x[0-9a-f]+|\d+))?\]").captures(part) {
            if mn != "lea" && !frame_slot(&m[0]) {
                f.member.add(pyint(m.get(2).map_or("0", |g| g.as_str())).unwrap_or(0), 1); // a read through a pointer
            }
        }
        if x87_float(&mn) {
            f.x87 += 1;
            f.x87ops += x87_arith(&mn) as i64;
        } else if sse_scalar(&mn) && ops.contains("xmm") {
            f.sse += 1;
            f.sse2 += (mn.ends_with("sd") || mn.contains("sd2")) as i64;
            f.sseops += rx!(r"\A(?:add|sub|mul|div|sqrt)s[sd]\z").is_match(&mn) as i64;
            let o2 = tail.unwrap_or(&ops);
            f.mulc += (matches!(mn.as_str(), "mulss" | "mulsd") && (const_operand(o2) || kreg.contains(o2))) as i64;
        }
        if ops.contains("xmm") {
            // which xmm registers hold a constant loaded from a fixed address
            let o0 = ops.split(", ").next().unwrap_or("");
            if matches!(mn.as_str(), "movss" | "movsd") && tail.is_some_and(const_operand) {
                kreg.insert(o0.to_string());
            } else if !(mn.starts_with("comis") || mn.starts_with("ucomis")) {
                kreg.remove(o0);
            }
        }
        if mn == "call" || mn.starts_with('j') || mn.starts_with("ret") {
            kreg.clear();
        }
        let text = format!("{} {} {}", ops, raw.0, raw.1);
        if text.contains("security_check_cookie") || text.contains("security_cookie")
            || mn == "xor" && (rx!(r"\A[er]ax, [er]sp\z").is_match(&ops) || k < 16 && ops == "eax, ebp")
        {
            f.gs = true;
        }
        if rx!(r"fs:\[?(?:0x)?0\]?(?:[^0-9a-fx]|\z)").is_match(&ops) || text.contains("__EH_prolog") || text.contains("CxxFrameHandler") {
            f.eh = true;
        }
        let m = if matches!(mn.as_str(), "and" | "sub") && k < 20 {
            rx!(r"\A[er]sp, (-?(?:0x[0-9a-f]+|\d+))\z").captures(&ops).and_then(|c| pyint(&c[1]))
        } else {
            None
        };
        match m {
            Some(v) if mn == "and" => {
                let v = if v > 0 && (x64 || v & 0x8000_0000 != 0) { v | !0xffff_ffffi64 } else { v };
                f.align = if v < 0 { -v } else { 0 };
            }
            Some(v) if f.frame.is_none() => f.frame = Some(v),
            _ => {}
        }
        if mn == "call" && 0 < k && k < 20 && f.frame.is_none() && ct[k - 1].0 == "mov" {
            // mov eax, N; call __chkstk
            if let Some(c) = rx!(r"\Aeax, (0x[0-9a-f]+|\d+)\z").captures(&ct[k - 1].1) {
                f.frame = pyint(&c[1]);
            }
        }
    }
    if !x64 && !ct.is_empty() {
        if let Some(addrs) = &lst.addrs {
            let ins: Vec<(i64, &str, &str)> = addrs.iter().zip(&ct).map(|(a, x)| (*a, x.0.as_str(), x.1.as_str())).collect();
            if let Some((got, reached, total)) = slotwalk::orig_slots(&ins) {
                if reached as f64 >= 0.9 * total as f64 {
                    let keys: Vec<i64> = got.iter().filter(|g| ins[g.0].1 == "lea").flat_map(|g| g.1.iter().copied()).filter(|q| *q < 0).collect();
                    f.taken = Some(keys.iter().collect::<std::collections::HashSet<_>>().len());
                    f.sites = keys.len();
                }
            }
        }
    }
    f
}

/// A frame line with its tag: `counts:` for the opcode counts, `frame:` for the rest.
pub fn first_tag(d: &str) -> String {
    let tag = if d.starts_with("opcode counts") || d.starts_with("operations that read a frame slot") || d.contains(" more store(s) to frame slots") {
        "counts: "
    } else if d.contains(" reads memory through a pointer ") {
        "values: "
    } else if d.starts_with("multiplies: ") || d.starts_with("byte stores, ") {
        "counts: "
    } else if d.starts_with("case bodies in another order:") || d.starts_with("switch: ") {
        ""
    } else {
        "frame: "
    };
    format!("{}{}", tag, d)
}

/// One side reads members through the object pointer again and again where the other keeps them in locals.
fn member_line(fa: &Facts, fb: &Facts) -> Option<String> {
    let (ta, tb) = (fa.member.total(), fb.member.total());
    if (ta - tb).abs() < 6 || 5 * (ta - tb).abs() < ta.max(tb) {
        return None;
    }
    let (more, less, m, l) = if ta > tb {
        ("the original", "the draft", &fa.member, &fb.member)
    } else {
        ("the draft", "the original", &fb.member, &fa.member)
    };
    let mut d: Vec<(i64, i64)> = m.0.keys().filter(|k| m.get(k) - l.get(k) >= 2).map(|k| (m.get(k) - l.get(k), *k)).collect();
    d.sort_by(|a, b| b.cmp(a));
    if d.iter().map(|x| x.0).sum::<i64>() < 6 {
        return None;
    }
    let list = d.iter().take(6).map(|(_, k)| format!("+0x{:x} {} vs {}", k, fa.member.get(k), fb.member.get(k))).collect::<Vec<_>>().join(", ");
    Some(format!("{more} reads memory through a pointer {} times and {less} {}: it reads the same members again where {less} keeps them \
        in registers. Displacements read more often in {more} (original vs draft): {list}. In the source of {more} the member is read \
        at each use (`p->n` written out, an accessor called each time, or a store or call between two reads that may change it), in \
        {less}'s it is copied to a local once; write the draft the way the original reads: docs/c2/loadcse.md (which reads c2 reuses \
        and which it reloads; `loadcse.py SRC --func F`)", ta.max(tb), ta.min(tb)))
}

/// The largest per-opcode count differences, and what they say when it is plain.
fn count_lines(fa: &Facts, fb: &Facts) -> Vec<String> {
    let (ca, cb) = (&fa.mn, &fb.mn);
    let differ = |x: &Counter<String>, y: &Counter<String>, least: i64, part: i64, skip: bool| -> Vec<(i64, String)> {
        let keys: std::collections::BTreeSet<&String> = x.0.keys().chain(y.0.keys()).collect();
        let mut d: Vec<(i64, String)> = keys.into_iter().filter(|m| {
            let (p, q) = (x.get(m), y.get(m));
            (p - q).abs() >= least && part * (p - q).abs() >= p.max(q) && !(skip && matches!(m.as_str(), "nop" | "int3" | "npad"))
        }).map(|m| ((x.get(m) - y.get(m)).abs(), m.clone())).collect();
        d.sort_by(|a, b| b.cmp(a));
        d
    };
    let mut out = vec![];
    let d = differ(ca, cb, 3, 10, true);
    if !d.is_empty() {
        out.push(format!("opcode counts, original vs draft (the largest differences): {}",
            d.iter().take(8).map(|(_, m)| format!("{} {} vs {}", m, ca.get(m), cb.get(m))).collect::<Vec<_>>().join(", ")));
    }
    let md = differ(&fa.memsrc, &fb.memsrc, 4, 5, false);
    if !md.is_empty() {
        out.push(format!("operations that read a frame slot as their operand (the rest take a register), original vs draft: {}. The \
            side with more keeps those values in memory (an object on the frame: a struct or array local, a by-value argument, a \
            temporary whose address is taken) and c2 folds each load into its one use; the other side has them in registers \
            (scalars or locals it could enregister)",
            md.iter().take(6).map(|(_, m)| format!("{} {} of {} vs {} of {}", m, fa.memsrc.get(m), ca.get(m), fb.memsrc.get(m), cb.get(m)))
                .collect::<Vec<_>>().join(", ")));
    }
    out.extend(member_line(fa, fb));
    let (sa, sb) = (&fa.bstore, &fb.bstore);
    let g = |c: &Counter<String>, k: &str| c.get(&k.to_string());
    if ["imm", "reg", "setcc"].iter().any(|k| g(sa, k) != g(sb, k)) {
        out.push(format!("byte stores, original vs draft: of an immediate {} vs {}, of a register {} vs {}, of a setcc result {} vs \
            {}. `*p = a && b;` builds the value in a register and stores it once (setcc for one comparison; for two conditions `mov \
            r, 1` on one path and `xor r, r` on the other, then `mov [p], r8`); `if (a && b) *p = 1; else *p = 0;` stores an \
            immediate on each path. One comparison alone (`if (c > d) *p = 1; else *p = 0;`) is a setcc store either way (compiled: \
            cl 14.00 /O2)", g(sa, "imm"), g(sb, "imm"), g(sa, "reg"), g(sb, "reg"), g(sa, "setcc"), g(sb, "setcc")));
    }
    let (ds, dl) = (fb.stores - fa.stores, fb.loads - fa.loads);
    if ds.abs() >= 3 && 10 * ds.abs() >= fa.stores.max(fb.stores) && (ds > 0) == (dl >= 0)
        || dl.abs() >= 3 && 10 * dl.abs() >= fa.loads.max(fb.loads) && (dl > 0) == (ds >= 0)
    {
        let more = if ds + dl > 0 { "the draft" } else { "the original" };
        out.push(format!("{} has {} more store(s) to frame slots and {} more load(s) from them (stores {} vs {}, loads {} vs {}, \
            original vs draft): temporaries it keeps in memory. A value stored and read back is an object on that side (a class \
            temporary, a by-value argument or result, a local whose address is taken) where the other side has a scalar in a \
            register: `--regions` shows where", more, ds.abs(), dl.abs(), fa.stores, fb.stores, fa.loads, fb.loads));
    }
    out
}

/// One side's float code is x87 and the other's SSE scalar, or one side does more arithmetic on x87 inside SSE code.
fn float_line(fa: &Facts, fb: &Facts) -> Option<String> {
    let share = |f: &Facts| {
        let n = f.x87 + f.sse;
        if n != 0 { (f.x87 as f64 / n as f64, n) } else { (0.0, 0) }
    };
    let ((xa, na), (xb, nb)) = (share(fa), share(fb));
    if na.min(nb) >= 6 && (xa - xb).abs() >= 0.5 && xa.max(xb) >= 0.7 && xa.min(xb) <= 0.3 && !(fa.sse != 0 && fb.sse != 0) {
        let ((xn, x), (sn, s)) = if xa > xb { (("the original", fa), ("the draft", fb)) } else { (("the draft", fb), ("the original", fa)) };
        let arch = if s.sse2 != 0 { "/arch:SSE2" } else { "/arch:SSE" };
        let fix = if xn == "the draft" {
            format!("compile the draft with {} and /fp:fast (cl 15.00 computes on x87 under /fp:precise even with /arch:SSE)", arch)
        } else {
            format!("compile the draft without {} (or the original's unit was /fp:precise: cl 15.00 then computes on x87 even with \
                /arch:SSE)", arch)
        };
        return Some(format!("{xn}'s float code is x87 ({} of its {} float instructions: fld, fmul, fstp ..) and {sn}'s is SSE scalar \
            ({} of {}: movss, mulss ..): {fix}. With the flag already there, the expressions are double on the x87 side: under \
            /arch:SSE only float arithmetic is SSE (docs/c2/x87.md 10; a `1.0` literal, sqrt(), a double local). What the code says \
            about its flags: docs/c2/lift2il.md \"Flags the code shows\" (tools/flagfix.py)",
            x.x87, x.x87 + x.sse, s.sse, s.x87 + s.sse));
    }
    if fa.sse != 0 && fb.sse != 0 && (fa.x87ops - fb.x87ops).abs() >= 2 && fa.x87ops.max(fb.x87ops) >= 2 * fa.x87ops.min(fb.x87ops).max(1) {
        let ((mn, m), (ln, l)) = if fb.x87ops > fa.x87ops { (("the draft", fb), ("the original", fa)) } else { (("the original", fa), ("the draft", fb)) };
        return Some(format!("both sides have SSE scalar code (both built with /arch:SSE), but {mn} does {} arithmetic operations on x87 \
            (fmul, fdiv, fsqrt ..) and {ln} {}: under /arch:SSE a float expression is SSE and anything that touches a double is x87 \
            (docs/c2/x87.md 10, rule 6; crit1500-values.md T4): a `1.0` literal, sqrt() or another double function, a double local \
            or parameter in the expression on {mn}'s side (`1.0f`, sqrtf, a float temporary keep it in SSE). Also x87 inside SSE \
            code: a 32-bit unsigned converted to float (fild; the chain after it stays x87, and two constants in it fold into one \
            fmul under /fp:fast: x87.md 13 rule 5)", m.x87ops, l.x87ops));
    }
    None
}

/// One side's frame is much larger with a slot per place that takes one's address (docs/c2/slots.md 1a).
fn sharing_line(fa: &Facts, fb: &Facts) -> Option<String> {
    for (big, small, who) in [(fa, fb, "the original"), (fb, fa, "the draft")] {
        let (Some(bf), Some(sf), Some(bt), Some(st)) = (big.frame.filter(|v| *v != 0), small.frame.filter(|v| *v != 0),
            big.taken.filter(|v| *v != 0), small.taken.filter(|v| *v != 0)) else { continue };
        if bf >= sf + 64 && 2 * bf >= 3 * sf && bt >= st + 3 && 2 * bt >= 3 * st {
            return Some(format!("slot sharing is off in {who}: frame 0x{:x} against 0x{:x}, {} address-taken local slots ({} places \
                take one) against {} ({} places). c2 has no per-function switch for this; three causes are known (docs/c2/slots.md \
                1a): (1) class temporaries written in the function's own body get one slot each, the same expressions inside inline \
                helpers or as named block locals share: write them where {who} has them; (2) cl 14.00 / 15.00: one access to a \
                volatile object anywhere in the function (a volatile global or member, also inside an inlined helper such as a \
                reference count) gives every address-taken local its own slot; (3) reported, not probed: several inlined copies of \
                one helper each bring their own address-taken temporaries and locals; copies that write one object the caller owns \
                (the helper takes a reference) have one element between them", bf, sf, bt, big.sites, st, small.sites));
        }
    }
    None
}

/// The lines to print before any class: what one side's frame has and the other's lacks.
pub fn frame_lines(fa: &Facts, fb: &Facts) -> Vec<String> {
    let mut out = vec![];
    let who = |a: bool| if a { ("the original", "the draft") } else { ("the draft", "the original") };
    if fa.gs != fb.gs {
        let (has, lacks) = who(fa.gs);
        out.push(format!("{has} has a /GS cookie (__security_check_cookie) and {lacks} does not: {}. Trigger when both are built with \
            /GS: a local array of 1- or 2-byte elements larger than 4 bytes (char b[5], wchar_t b[3]), or a local struct holding one, \
            that only {has} has (docs/c2/frame.md 2.1)",
            if fb.gs { "compile the draft with /GS-" } else { "compile the draft with /GS (the default from cl 14.00 on)" }));
    }
    if fa.eh != fb.eh {
        let (has, lacks) = who(fa.eh);
        out.push(format!("{has} has an EH frame (fs:[0] registration) and {lacks} does not: {}",
            if fb.eh {
                "compile the draft without /EHsc / /EHa, or it has an object with a destructor, a try or a __try that the original lacks"
            } else {
                "compile the draft with the original's /EH flag; the original has a try, a __try or an object with a destructor live \
                 across a call that can throw"
            }));
    }
    if fa.align != fb.align {
        let big = fa.align.max(fb.align);
        let (has, lacks) = who(fa.align > fb.align);
        let other = fa.align.min(fb.align);
        let second = if other != 0 { format!("aligns to {}", other) } else { "does not".to_string() };
        let why = if big >= 16 {
            format!("a local or temporary of a {big}-byte-aligned type (__m128, __declspec(align({big})), a by-value copy of such a \
                struct) that only {has} has; the other side works through pointers or unaligned loads")
        } else {
            "8-byte data on the frame (two doubles or __int64 locals whose address is taken in a loop; frame.md 4.4), or a \
             whole-program build's alignment decision (c2force `frame FUNC align on|off|pad`)".to_string()
        };
        out.push(format!("{has} aligns its stack (`and esp, -{big}`) and {lacks} {second}: {why}"));
    }
    let fl = float_line(fa, fb);
    if let Some(f) = fl.as_ref().filter(|f| f.contains("/arch")) {
        out.push(f.clone());
    }
    if let Some(l) = out.last_mut() {
        l.push_str(". Fix this first: every later class is measured through it");
    }
    if let Some(f) = fl.filter(|f| !f.contains("/arch")) {
        out.push(f);
    }
    let (ma, mb) = (fa.mulc, fb.mulc);
    if fa.sse != 0 && fb.sse != 0 && ma != mb {
        out.push(format!("multiplies: {ma} mulss / mulsd by a constant in the original, {mb} in the draft. Under /fp:fast two float \
            constants in one expression fold into one multiply (`x * (1/255.f) * 2.0f` is one mulss by 2/255); one statement per \
            step (`t = x * (1/255.f); t = t * 2.0f;`) keeps two. {} (docs/c2/x87.md 13 rule 5; a multiply by zero never folds: rule 4)",
            if ma > mb { "The original has more: write its steps as separate statements" } else {
                "The draft has more: the original had the constants in one expression" }));
    }
    let share = sharing_line(fa, fb);
    if let (Some(a), Some(b)) = (fa.frame, fb.frame) {
        if a != b {
            let d = b - a;
            out.push(format!("the frame is {a} bytes in the original and {b} in the draft (sub esp; {} {} in the draft). The \
                original's slots by offset and size beside ours: `c2trace.py slots SRC --func F --orig ORIG.s`; one aggregate's \
                fields: `framefields.py SRC --func F --orig ORIG.s`; the edit that gives a layout: `slotwant.py`",
                d.abs(), if d > 0 { "more" } else { "fewer" }));
        }
    }
    out.extend(share);
    out.extend(count_lines(fa, fb));
    out
}
