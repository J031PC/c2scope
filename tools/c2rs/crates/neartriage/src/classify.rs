//! The alignment of two sides and the class of what differs (neartriage.classify).
use crate::ins::{self, cc_inv, cc_mirror, cc_words, cond, dnum, fam, is_cmp, is_frame, is_jcc, is_jump, is_load, is_ret, rekey,
    rx, same_form, width, x87_rev, commutative, Form, Ins, Kind, Op, Side};
use crate::result::{Class, Components, Res, ORDER};
use crate::util::{matched, opcodes, pyint, signed, Counter, Tag};
use indexmap::IndexMap;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// A coarse shape with register widths and operand sizes masked (`and ecx, 7` / `and al, 7`: a type).
fn loose(c: &[String]) -> Vec<String> {
    c.iter().map(|x| rx!(r"\w+ ptr ").replace_all(&rx!(r"R(?:8|16|32|64)\b").replace_all(x, "R"), "").into_owned()).collect()
}

pub type Pairs = Vec<(usize, usize)>;

/// (pairs, missing [original only], extra [draft only]) over the mid shapes, replace runs paired by their coarse shapes.
pub fn align(a: &Side, b: &Side, coarse: bool) -> (Pairs, Vec<usize>, Vec<usize>) {
    let shape = |s: &Side| -> Vec<Vec<String>> { s.iter().map(|x| if coarse { x.coarse.clone() } else { x.mid.clone() }).collect() };
    let (sa, sb) = (shape(a), shape(b));
    let na = Counter::of(a.iter().map(|x| x.mid.clone()));
    let nb = Counter::of(b.iter().map(|x| x.mid.clone()));
    // each shape as often on both sides: two instructions that moved, not one that changed
    let both_there = |x: &Ins, y: &Ins| x.mid != y.mid && na.get(&x.mid) == nb.get(&x.mid) && na.get(&y.mid) == nb.get(&y.mid);
    let (mut pairs, mut miss, mut extra) = (vec![], vec![], vec![]);
    for (op, i1, i2, j1, j2) in opcodes(&sa, &sb) {
        if matches!(op, Tag::Equal) {
            pairs.extend((i1..i2).zip(j1..j2));
            continue;
        }
        let ca: Vec<&Vec<String>> = (i1..i2).map(|i| &a[i].coarse).collect();
        let cb: Vec<&Vec<String>> = (j1..j2).map(|j| &b[j].coarse).collect();
        for (o2, a1, a2, b1, b2) in opcodes(&ca, &cb) {
            let same = matches!(o2, Tag::Equal)
                || matches!(o2, Tag::Replace) && a2 - a1 == b2 - b1 && (0..a2 - a1).all(|k| {
                    let (x, y) = (&a[i1 + a1 + k], &b[j1 + b1 + k]);
                    loose(&x.coarse[1..]) == loose(&y.coarse[1..]) && !both_there(x, y)
                        && (x.mn == y.mn || same_form(&x.mn, &y.mn) || x87_rev(&x.mn) == Some(y.mn.as_str()))
                });
            if same {
                pairs.extend((i1 + a1..i1 + a2).zip(j1 + b1..j1 + b2));
            } else {
                miss.extend(i1 + a1..i1 + a2);
                extra.extend(j1 + b1..j1 + b2);
            }
        }
    }
    if !pairs.is_empty() && b.listing {
        let lastj = pairs.iter().map(|p| p.1).max().unwrap_or(0);
        extra.retain(|&j| j < lastj || (b.len() - lastj) as f64 > 0.5 * b.len() as f64);
    }
    (pairs, miss, extra)
}

/// The values of the EH state stores of a function with an EH frame: [(index, value)].
pub fn eh_states(s: &Side) -> Option<Vec<(usize, i64)>> {
    if !s.iter().take(6).any(|x| x.mn == "push" && x.ops.len() == 1 && matches!(x.ops[0].text.as_str(), "-1" | "0xffffffff")) {
        return None;
    }
    let st = |x: &Ins| -> Option<(String, i64, String, i64)> {
        if x.mn != "mov" || x.ops.len() != 2 || x.ops[0].kind != Kind::Mem || x.ops[1].kind != Kind::Imm || x.ops[0].regs.len() != 1
            || x.ops[0].regs[0].contains('*')
        {
            return None;
        }
        let (mut v, d) = (dnum(&x.ops[1].text)?, dnum(&x.ops[0].disp)?);
        if v >= 0x8000_0000 {
            v -= 1i64 << 32;
        }
        let size = x.ops[0].size.split_whitespace().next().unwrap_or("").to_string();
        Some((fam(&x.ops[0].regs[0]).to_string(), d, size, v))
    };
    let rows: Vec<(usize, (String, i64, String, i64))> =
        s.iter().enumerate().filter_map(|(k, x)| st(x).map(|r| (k, r))).filter(|r| (-1..=0xffff).contains(&r.1 .3)).collect();
    if s.frame_reg.is_some() {
        return Some(rows.iter().filter(|r| r.1 .0 == "bp" && r.1 .1 == -4).map(|r| (r.0, r.1 .3)).collect());
    }
    let mut disps: HashSet<i64> = rows.iter().filter(|r| r.1 .0 == "sp" && r.1 .2 == "byte").map(|r| r.1 .1).collect();
    if disps.is_empty() {
        disps = rows.iter().filter(|r| r.1 .0 == "sp" && r.1 .3 == -1).map(|r| r.1 .1).collect();
    }
    Some(rows.iter().filter(|r| r.1 .0 == "sp" && disps.contains(&r.1 .1)).map(|r| (r.0, r.1 .3)).collect())
}

fn eh_line(a: &Side, b: &Side) -> Option<String> {
    let (sa, sb) = (eh_states(a)?, eh_states(b)?);
    let va: Vec<i64> = sa.iter().map(|x| x.1).collect();
    let vb: Vec<i64> = sb.iter().map(|x| x.1).collect();
    if va == vb {
        return None;
    }
    let p = (0..va.len().min(vb.len())).find(|&q| va[q] != vb[q]).unwrap_or(va.len().min(vb.len()));
    let at = |s: &Side, st: &[(usize, i64)], q: usize| match st.get(q) {
        None => "none (the sequence ends)".to_string(),
        Some((k, v)) => match s[*k].va {
            Some(x) => format!("{} at 0x{:x}", v, x),
            None => v.to_string(),
        },
    };
    let show = |v: &[i64]| {
        let t = v.iter().take(24).map(i64::to_string).collect::<Vec<_>>().join(", ");
        if v.len() > 24 { format!("{}, .. ({} more)", t, v.len() - 24) } else { t }
    };
    let ma = va.iter().copied().chain([-1]).max().unwrap_or(-1);
    let mb = vb.iter().copied().chain([-1]).max().unwrap_or(-1);
    let hint = if ma != mb {
        let (more, n) = if ma > mb { ("original", ma - mb) } else { ("draft", mb - ma) };
        format!(" The {more} has {n} more state(s) (highest {ma} against {mb}): each state is one more object with a destructor \
            alive at some point, so the {more} constructs {n} more such object(s) (a temporary, e.g. the argument of a call built \
            as a temporary where the other side passes an existing object, or a helper expanded inline with its own local).")
    } else {
        " The same number of states in another order: objects constructed or destroyed in another order, or the blocks in \
         another order.".to_string()
    };
    Some(format!("frame (EH states): the stores to the EH state field, in listing order: original {} ({}); draft {} ({}). First \
        difference at store {}: original {}, draft {}.{}", va.len(), show(&va), vb.len(), show(&vb), p + 1, at(a, &sa, p),
        at(b, &sb, p), hint))
}

/// True when the calls a[i] and b[j] are one call site.
fn same_call(a: &Side, b: &Side, i: usize, j: usize, pos: &HashMap<usize, usize>) -> bool {
    if pos.get(&i) != Some(&j) {
        return false;
    }
    if let (Some(x), Some(y)) = (a.callee.get(&i), b.callee.get(&j)) {
        if x != y {
            return false;
        }
    }
    // the instruction before the call's own argument set-up
    let before = |s: &Side, q: usize| -> i64 {
        let mut q = q as i64 - 1;
        let mut n = 0;
        while q >= 0 && n < 12 {
            let x = &s[q as usize];
            if !(matches!(x.mn.as_str(), "push" | "lea") || x.mn == "mov" && x.ops.first().is_some_and(|o| o.kind == Kind::Reg)) {
                break;
            }
            q -= 1;
            n += 1;
        }
        q
    };
    let (ia, jb) = (before(a, i), before(b, j));
    let at = |k: i64| if k < 0 { None } else { pos.get(&(k as usize)).map(|v| *v as i64) };
    ia < 0 && jb < 0 || at(ia) == Some(jb) || i >= 1 && j >= 1 && pos.get(&(i - 1)) == Some(&(j - 1))
}

/// True when a[i] (an `add esp, K`) is the frame's release: only the epilogue follows it.
fn epilogue_follows(s: &Side, i: usize) -> bool {
    if s.frame.is_none() && !s.iter().take(24).any(|x| !x.ops.is_empty()
        && (x.mn == "sub" && x.reg_name(0) == "esp" || x.mn == "push" && matches!(x.ops[0].text.as_str(), "-1" | "0xffffffff")))
    {
        return false;
    }
    for x in s.iter().skip(i + 1).take(9) {
        if is_ret(&x.mn) || x.mn == "leave" {
            return true;
        }
        if !matches!(x.mn.as_str(), "pop" | "mov") {
            return false;
        }
    }
    false
}


/// What differs between two paired instructions.
#[derive(Clone, Debug)]
enum Diff {
    JccInvert(String),
    JccMirror(String),
    JccOther(String),
    Value(String),
    X87Reverse(String),
    Choice(String),
    Member(String, String),
    /// two register operands the other way round: (mnemonic, the first, the second)
    Reverse(String, String, String),
    CmpReverse(String),
    Commute(String),
    Reg(String, String),
    /// the address's two registers the other way round: (mnemonic, first, second)
    Sib(String, String, String),
    SibSwapped(String),
    Slot(String, String),
    Frame(String, String),
    Args(String, String),
    Moved,
}

/// Another member at a paired site: the same instruction through one non-frame register with another displacement.
fn member_tag(a: &Ins, b: &Ins, fa: bool, fb: bool) -> Option<(String, String)> {
    if a.ops.len() != b.ops.len() {
        return None;
    }
    for (x, y) in a.ops.iter().zip(&b.ops) {
        let scales = |o: &Op| o.regs.iter().map(|r| r.split_once('*').map(|s| s.1.to_string())).collect::<Vec<_>>();
        if x.kind == Kind::Mem && y.kind == Kind::Mem && x.disp != y.disp && x.regs.len() == y.regs.len() && !x.regs.is_empty()
            && scales(x) == scales(y) && !is_frame(x, fa) && !is_frame(y, fb)
            && x.regs.iter().chain(&y.regs).all(|r| fam(r.split('*').next().unwrap_or("")) != "sp")
        {
            return Some((x.text.clone(), y.text.clone()));
        }
    }
    None
}

pub fn mem_op(x: &Ins, fr: bool) -> Option<&Op> {
    x.ops.iter().find(|o| o.kind == Kind::Mem && !o.regs.is_empty() && !is_frame(o, fr))
}

/// The last instruction before s[i] that writes the base register of its memory operand: Some(Some(k)) moves the
/// pointer by a constant, Some(None) by an unknown one, Other any other write.
#[derive(PartialEq)]
enum BaseDef {
    Move(Option<i64>),
    Other,
}

fn base_def(s: &Side, i: usize, fr: bool) -> Option<BaseDef> {
    let o = mem_op(&s[i], fr)?;
    let base = fam(o.regs[0].split('*').next().unwrap_or(""));
    for q in (i.saturating_sub(79)..i).rev() {
        let x = &s[q];
        if x.reg_is(0, base) && !matches!(x.mn.as_str(), "cmp" | "test" | "push") {
            if x.mn == "lea" && x.ops.len() == 2 && x.ops[1].kind == Kind::Mem {
                return Some(BaseDef::Move(dnum(&x.ops[1].disp)));
            }
            if matches!(x.mn.as_str(), "add" | "sub") && x.ops.len() == 2 && x.ops[1].kind == Kind::Imm {
                let k = dnum(&x.ops[1].text);
                return Some(BaseDef::Move(if x.mn == "sub" { k.map(|k| -k) } else { k }));
            }
            if matches!(x.mn.as_str(), "inc" | "dec") {
                return Some(BaseDef::Move(Some(if x.mn == "inc" { 1 } else { -1 })));
            }
            return Some(BaseDef::Other);
        }
    }
    None
}

fn disp_counts(s: &Side) -> Counter<Option<i64>> {
    let fr = s.frame_reg.is_some();
    Counter::of(s.iter().filter(|x| x.mn != "lea").flat_map(|x| x.ops.iter())
        .filter(|o| o.kind == Kind::Mem && !o.regs.is_empty() && !is_frame(o, fr)).map(|o| dnum(&o.disp)))
}

struct Member {
    k: i64,
    i: usize,
    j: usize,
    d: (String, String),
}

/// False for a `member` site that another finding explains.
#[allow(clippy::too_many_arguments)]
fn member_real(m: &Member, a: &Side, b: &Side, pos: &HashMap<usize, usize>, shifts: &HashSet<i64>,
    recur: &HashMap<(Option<i64>, Option<i64>), i64>, ca: &Counter<Option<i64>>, cb: &Counter<Option<i64>>) -> bool {
    let (i, j) = (m.i, m.j);
    let (fa, fb) = (a.frame_reg.is_some(), b.frame_reg.is_some());
    let (x, y) = (&a[i], &b[j]);
    let (Some(oa), Some(ob)) = (mem_op(x, fa), mem_op(y, fb)) else { return false };
    if x.mn == "lea" || y.mn == "lea" {
        return false;
    }
    let (Some(da), Some(db)) = (dnum(&oa.disp), dnum(&ob.disp)) else { return false };
    if shifts.contains(&(da - db).abs()) {
        return false;
    }
    let (p, q) = (base_def(a, i, fa), base_def(b, j, fb));
    if p != q && (matches!(p, Some(BaseDef::Move(_))) || matches!(q, Some(BaseDef::Move(_)))) {
        return false;
    }
    let (ka, kb) = (Some(da), Some(db));
    if ca.get(&ka) == cb.get(&ka) && ca.get(&kb) == cb.get(&kb) {
        return false;
    }
    let in_place = (i == 0 || j >= 1 && pos.get(&(i - 1)) == Some(&(j - 1))) && (i + 1 >= a.len() || pos.get(&(i + 1)) == Some(&(j + 1)));
    recur.get(&(ka, kb)).copied().unwrap_or(0) > 1 || in_place
}

/// member_real of one paired site alone (for the tests).
pub fn member_real_at(a: &Side, b: &Side, i: usize, j: usize, pos: &HashMap<usize, usize>, shifts: &HashSet<i64>) -> bool {
    let (Some(p), Some(q)) = (mem_op(&a[i], a.frame_reg.is_some()), mem_op(&b[j], b.frame_reg.is_some())) else { return false };
    let recur = HashMap::from([((dnum(&p.disp), dnum(&q.disp)), 1)]);
    let m = Member { k: 0, i, j, d: Default::default() };
    member_real(&m, a, b, pos, shifts, &recur, &disp_counts(a), &disp_counts(b))
}

/// What differs between the two instructions of one aligned pair.
fn pair_diff(a: &Ins, b: &Ins, sa: &Side, sb: &Side) -> Vec<Diff> {
    if a.key == b.key {
        return vec![];
    }
    let (fr_a, fr_b) = (sa.frame_reg.is_some(), sb.frame_reg.is_some());
    let member = || member_tag(a, b, fr_a, fr_b).map(|d| Diff::Member(d.0, d.1));
    let mut out = vec![];
    if a.mn != b.mn {
        if same_form(&a.mn, &b.mn) {
            let (Some((form, x)), Some((_, y))) = (cond(&a.mn), cond(&b.mn)) else { return out };
            let both = format!("{}/{}", a.mn, b.mn);
            out.push(if cc_inv(x) == Some(y) {
                Diff::JccInvert(both)
            } else if cc_mirror(x) == Some(y) {
                Diff::JccMirror(both)
            } else {
                Diff::Value(format!("{} ({})", both, cond_diff(x, y)))
            });
            if form == Form::J {
                return out;
            }
        } else if x87_rev(&a.mn) == Some(b.mn.as_str()) {
            return vec![Diff::X87Reverse(format!("{}/{}", a.mn, b.mn))];
        } else {
            let mut v = vec![Diff::Choice(format!("{}/{}", a.mn, b.mn))];
            v.extend(member());
            return v;
        }
    }
    let (oa, mut ob): (&[Op], Vec<&Op>) = (&a.ops, b.ops.iter().collect());
    if oa.len() != ob.len() {
        return vec![Diff::Choice(format!("{} operands", a.mn))];
    }
    if oa.len() == 2 && oa[0].text != oa[1].text && oa[0].text == ob[1].text && oa[1].text == ob[0].text {
        if oa[0].kind == Kind::Reg && oa[1].kind == Kind::Reg {
            // renamed or reversed: decided with the others
            return vec![Diff::Reverse(a.mn.clone(), oa[0].reg.clone(), oa[1].reg.clone())];
        }
        return vec![if is_cmp(&a.mn) {
            Diff::CmpReverse(a.mn.clone())
        } else if commutative(&a.mn) {
            Diff::Commute(a.mn.clone())
        } else {
            Diff::Choice(a.mn.clone())
        }];
    }
    if oa.len() == 2 && is_cmp(&a.mn) && matches!((oa[0].kind, oa[1].kind), (Kind::Reg, Kind::Mem) | (Kind::Mem, Kind::Reg))
        && (oa[0].kind, oa[1].kind) == (ob[1].kind, ob[0].kind)
    {
        out.push(Diff::CmpReverse(a.mn.clone())); // reversed, with registers renamed as well
        ob.reverse();
    }
    for (x, y) in oa.iter().zip(ob) {
        if x.text == y.text {
            continue;
        }
        match (x.kind, y.kind) {
            (Kind::Reg, Kind::Reg) => {
                if width(&x.reg) != width(&y.reg) && !x.reg.starts_with("st") && !x.reg.starts_with("xmm") {
                    out.push(Diff::Value(format!("{}/{} (operand width: a type)", x.reg, y.reg)));
                } else if fam(&x.reg) != fam(&y.reg) || x.reg != y.reg {
                    out.push(Diff::Reg(x.reg.clone(), y.reg.clone()));
                }
            }
            (Kind::Mem, Kind::Mem) => {
                if x.regs != y.regs {
                    let split = |o: &Op| o.regs.iter().map(|r| r.split('*').map(str::to_string).collect::<Vec<_>>()).collect::<Vec<_>>();
                    let (xs, ys) = (split(x), split(y));
                    let rev: Vec<&String> = y.regs.iter().rev().collect();
                    if x.regs.len() == 2 && y.regs.len() == 2 && x.regs.iter().eq(rev) {
                        out.push(Diff::Sib(a.mn.clone(), xs[0][0].clone(), xs[1][0].clone()));
                    } else if xs.len() == ys.len() {
                        for (p, q) in xs.iter().zip(&ys) {
                            if p[0] != q[0] {
                                out.push(Diff::Reg(p[0].clone(), q[0].clone()));
                            }
                            if p[1..] != q[1..] {
                                out.push(Diff::Value("scale".into()));
                            }
                        }
                    } else {
                        out.push(Diff::Choice("address form".into()));
                    }
                }
                if x.disp != y.disp {
                    if is_frame(x, fr_a) && is_frame(y, fr_b) {
                        out.push(Diff::Slot(x.disp.clone(), y.disp.clone()));
                    } else {
                        let z = |d: &str| if d.is_empty() { "0".to_string() } else { d.to_string() };
                        out.push(Diff::Value(format!("{}/{}", z(&x.disp), z(&y.disp))));
                        out.extend(member());
                    }
                }
                if x.size != y.size {
                    out.push(Diff::Value("operand size".into()));
                }
            }
            (Kind::Imm, Kind::Imm) => {
                if matches!(a.mn.as_str(), "sub" | "add") && oa[0].kind == Kind::Reg && fam(&oa[0].reg) == "sp" {
                    // the frame's size is the prologue's `sub esp, N` and the epilogue's `add esp, N` of that N; any
                    // other `add esp, K` pops a call's arguments
                    if a.mn == "sub" || Some(&x.text) == sa.frame.as_ref() && Some(&y.text) == sb.frame.as_ref() {
                        out.push(Diff::Frame(x.text.clone(), y.text.clone()));
                    } else {
                        out.push(Diff::Args(x.text.clone(), y.text.clone()));
                    }
                } else {
                    out.push(Diff::Value(format!("{}/{}", x.text, y.text)));
                }
            }
            _ => out.push(Diff::Choice(format!("{}/{}", x.text, y.text))),
        }
    }
    out
}

/// How condition y differs from x when it is neither inverted nor mirrored, in the source's terms.
fn cond_diff(x: &str, y: &str) -> String {
    let signed = |c: &str| matches!(c, "l" | "le" | "g" | "ge");
    let mut kind = if signed(x) != signed(y) { "a type" } else { "another condition" };
    let flags = |c: &str| matches!(c, "e" | "ne" | "s" | "ns" | "p" | "np" | "o" | "no");
    if kind == "a type" && (flags(x) || flags(y)) {
        kind = "another condition";
    }
    format!("{} against {}: {}", cc_words(x), cc_words(y), if kind == "a type" { "signed / unsigned compare, a type" } else { kind })
}

/// Indices into pairs of the load / op pairs whose two sources trade places.
fn load_swaps(pairs: &Pairs, a: &Side, b: &Side) -> BTreeMap<usize, &'static str> {
    let mut hit = BTreeMap::new();
    for k in 0..pairs.len().saturating_sub(1) {
        let ((i, j), (i2, j2)) = (pairs[k], pairs[k + 1]);
        let (x1, y1, x2, y2) = (&a[i], &b[j], &a[i2], &b[j2]);
        if !is_load(&x1.mn) || x1.mn != y1.mn || x2.mn != y2.mn || i2 != i + 1 || j2 != j + 1 {
            continue;
        }
        if !commutative(&x2.mn) && !is_cmp(&x2.mn) {
            continue;
        }
        let (Some(x), Some(y), Some(xb), Some(yb)) = (x1.ops.last(), x2.ops.last(), y1.ops.last(), y2.ops.last()) else { continue };
        if x1.ops.len() == 2 {
            // `mov r, X; op r, Y`: the load's destination is the op's first operand
            if x1.ops[0].kind != Kind::Reg || x2.ops.len() != 2 || x2.ops[0].text != x1.ops[0].text || y1.ops.len() != 2
                || y2.ops.len() != 2 || y2.ops[0].text != y1.ops[0].text
            {
                continue;
            }
        } else if x1.ops.len() != 1 || x2.ops.len() != 1 {
            continue;
        }
        if x.text == yb.text && y.text == xb.text && x.text != y.text {
            let s = if is_cmp(&x2.mn) { "cmp-loads" } else { "commute-loads" };
            hit.insert(k, s);
            hit.insert(k + 1, s);
        }
    }
    hit
}

/// A number in 0x4000000 .. 0xfffffff the other side never uses, where the other side has more masked fields under the
/// same mnemonic, is masked here too.
pub fn far_addresses(a: &mut Side, b: &mut Side) {
    fn far(s: &Side) -> IndexMap<i64, Vec<(usize, usize, bool)>> {
        let mut out: IndexMap<i64, Vec<(usize, usize, bool)>> = IndexMap::new();
        for (k, x) in s.iter().enumerate() {
            for (q, o) in x.ops.iter().enumerate() {
                let t = match o.kind {
                    Kind::Imm => o.text.as_str(),
                    Kind::Mem => o.disp.as_str(),
                    _ => "A",
                };
                if let Some(v) = signed(t).filter(|v| (0x400_0000..0x1000_0000).contains(v)) {
                    out.entry(v).or_default().push((k, q, o.kind == Kind::Mem));
                }
            }
        }
        out
    }
    fn masked(s: &Side) -> Counter<String> {
        Counter::of(s.iter().flat_map(|x| x.ops.iter().filter(|o| o.text == "A" || o.kind == Kind::Mem && o.disp.ends_with('A')).map(|_| x.mn.clone())))
    }
    let (fa, fb) = (far(a), far(b));
    for turn in 0..2 {
        let (mine, other) = if turn == 0 { (&fa, &fb) } else { (&fb, &fa) };
        for (v, at) in mine {
            if other.contains_key(v) {
                continue;
            }
            let (s, t): (&mut Side, &Side) = if turn == 0 { (&mut *a, &*b) } else { (&mut *b, &*a) };
            let (here, there) = (masked(s), masked(t));
            if at.iter().any(|&(k, _, _)| there.get(&s[k].mn) > here.get(&s[k].mn)) {
                for &(k, q, mem) in at {
                    let o = &s[k].ops[q];
                    let text = if !mem {
                        "A".to_string()
                    } else if o.regs.is_empty() {
                        format!("{}[A]", o.size)
                    } else {
                        format!("{}[{}+A]", o.size, o.regs.join("+"))
                    };
                    rekey(s, k, q, &text, None);
                }
            }
        }
    }
}

// ---- a pointer that starts N bytes further along (biased) ----

const CALL_KILLS32: &[&str] = &["a", "c", "d"];
const CALL_KILLS64: &[&str] = &["a", "c", "d", "r8", "r9", "r10", "r11"];

/// (family, amount) of an instruction that moves a pointer by a constant.
fn step_of(x: &Ins) -> Option<(String, i64)> {
    if x.ops.first().is_none_or(|o| o.kind != Kind::Reg) {
        return None;
    }
    let f = fam(&x.ops[0].reg).to_string();
    if matches!(x.mn.as_str(), "inc" | "dec") && x.ops.len() == 1 {
        return Some((f, if x.mn == "inc" { 1 } else { -1 }));
    }
    if matches!(x.mn.as_str(), "add" | "sub") && x.ops.len() == 2 && x.ops[1].kind == Kind::Imm {
        return Some((f, signed(&x.ops[1].text)? * if x.mn == "add" { 1 } else { -1 }));
    }
    if x.mn == "lea" && x.ops.len() == 2 && x.ops[1].regs.len() == 1 && x.ops[1].regs[0] == x.ops[0].reg {
        return signed(&x.ops[1].disp).map(|d| (f, d));
    }
    None
}

/// The register families an instruction gives a new value (a constant step is not one).
fn writes(x64: bool, x: &Ins) -> Vec<String> {
    let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect();
    if x.mn == "call" {
        return v(if x64 { CALL_KILLS64 } else { CALL_KILLS32 });
    }
    if x.mn.starts_with("rep") || rx!(r"\A(?:movs|stos|lods|scas|cmps)[bwd]\z").is_match(&x.mn) && x.ops.is_empty() {
        return v(&["si", "di", "c", "a"]);
    }
    if matches!(x.mn.as_str(), "cdq" | "cqo" | "cwde" | "mul" | "div" | "idiv") || x.mn == "imul" && x.ops.len() == 1 {
        return v(&["a", "d"]);
    }
    if x.mn == "xchg" {
        return x.ops.iter().filter(|o| o.kind == Kind::Reg).map(|o| fam(&o.reg).to_string()).collect();
    }
    if matches!(x.mn.as_str(), "cmp" | "test" | "push" | "call" | "ret" | "retn" | "npad" | "nop" | "bt") || is_jump(&x.mn)
        || x.ops.first().is_none_or(|o| o.kind != Kind::Reg)
    {
        return vec![];
    }
    vec![fam(&x.ops[0].reg).to_string()]
}

/// A register from one definition to the next, in listing order: `at` the defining instruction (-1: the entry).
struct Stretch {
    fam: String,
    at: i64,
    steps: Vec<(usize, i64)>,
}

impl Stretch {
    /// (kind, offset) of the pointer at instruction `until`: what it was made from, and the constant added.
    fn start(&self, s: &Side, until: usize) -> (String, Option<i64>) {
        let (mut kind, mut off) = ("entry".to_string(), Some(0i64));
        if self.at >= 0 {
            let x = &s[self.at as usize];
            kind = x.mn.clone();
            if x.mn == "lea" && x.ops.len() > 1 {
                let o = &x.ops[1];
                kind = if is_frame(o, s.frame_reg.is_some()) {
                    "frame".into()
                } else if o.regs.len() == 1 && !o.regs[0].contains('*') {
                    "ptr".into()
                } else {
                    "sum".into()
                };
                off = signed(&o.disp);
                if off.is_none() {
                    kind = "addr".into();
                }
            } else if x.mn == "mov" && x.ops.len() == 2 {
                let o = &x.ops[1];
                if o.kind == Kind::Reg {
                    kind = "ptr".into();
                } else if matches!(o.kind, Kind::Masked | Kind::Imm) {
                    kind = "addr".into();
                    off = None;
                } else if is_frame(o, s.frame_reg.is_some()) {
                    kind = "home".into();
                }
            } else if x.mn == "add" {
                kind = "sum".into();
            }
        }
        (kind, off.map(|o| o + self.steps.iter().filter(|x| x.0 < until).map(|x| x.1).sum::<i64>()))
    }
}

type Uses = IndexMap<(usize, usize), usize>;

/// (uses of memory operands with one unscaled base register that is not the frame's, register operands read by cmp
/// and mov, every Stretch).
fn stretches(x64: bool, s: &Side) -> (Uses, Uses, Vec<Stretch>) {
    fn new(every: &mut Vec<Stretch>, cur: &mut HashMap<String, usize>, f: &str, at: i64) -> usize {
        cur.insert(f.to_string(), every.len());
        every.push(Stretch { fam: f.to_string(), at, steps: vec![] });
        every.len() - 1
    }
    let (mut cur, mut uses, mut regs, mut every) = (HashMap::new(), Uses::new(), Uses::new(), vec![]);
    for (k, x) in s.iter().enumerate() {
        let st = step_of(x);
        for (q, o) in x.ops.iter().enumerate() {
            if o.kind == Kind::Mem && !(x.mn == "lea" && st.is_some()) {
                let base: Vec<&String> = o.regs.iter().filter(|r| !r.contains('*')).collect();
                if base.len() == 1 && !is_frame(o, s.frame_reg.is_some()) && signed(&o.disp).is_some() {
                    let f = fam(base[0]);
                    let id = cur.get(f).copied().unwrap_or_else(|| new(&mut every, &mut cur, f, -1));
                    uses.insert((k, q), id);
                }
            } else if o.kind == Kind::Reg && (x.mn == "cmp" || x.mn == "mov" && q == 1) {
                let f = fam(&o.reg);
                let id = cur.get(f).copied().unwrap_or_else(|| new(&mut every, &mut cur, f, -1));
                regs.insert((k, q), id);
            }
        }
        if let Some((f, n)) = st {
            let id = cur.get(&f).copied().unwrap_or_else(|| new(&mut every, &mut cur, &f, -1));
            every[id].steps.push((k, n));
        } else {
            for f in writes(x64, x) {
                new(&mut every, &mut cur, &f, k as i64);
            }
        }
    }
    (uses, regs, every)
}

fn with_disp(o: &Op, n: i64) -> String {
    let d = if n != 0 { format!("{:+}", n) } else { String::new() };
    format!("{}[{}{}]", o.size, o.regs.join("+"), d)
}

struct Unbias {
    b: Side,
    notes: Vec<(i64, String)>,
    gone_a: HashSet<usize>,
    gone_b: HashSet<usize>,
}

struct Group {
    sa: usize,
    sb: usize,
    us: Vec<(usize, usize, usize)>,
}

struct Found {
    g: usize,
    n: i64,
    prea: Vec<usize>,
    preb: Vec<usize>,
    loopa: Vec<i64>,
}

/// The draft with every biased pointer's displacements and start rewritten to the original's.
fn unbias(x64: bool, a: &Side, b: &Side) -> Unbias {
    let none = |b: &Side| Unbias { b: b.clone(), notes: vec![], gone_a: HashSet::new(), gone_b: HashSet::new() };
    let disps = |s: &Side| {
        let fr = s.frame_reg.is_some();
        Counter::of(s.iter().flat_map(|x| x.ops.iter()).filter(|o| o.kind == Kind::Mem && !is_frame(o, fr)).map(|o| o.disp.clone()))
    };
    if disps(a).same(&disps(b)) {
        return none(b);
    }
    let ((ua, ra, alla), (ub, rb, allb)) = (stretches(x64, a), stretches(x64, b));
    let ca: Vec<&Vec<String>> = a.iter().map(|x| &x.coarse).collect();
    let cb: Vec<&Vec<String>> = b.iter().map(|x| &x.coarse).collect();
    let pairs = matched(&ca, &cb);
    let amap: HashMap<usize, usize> = pairs.iter().copied().collect();
    let mut groups: IndexMap<(usize, usize), Group> = IndexMap::new();
    for &(i, j) in &pairs {
        for q in 0..a[i].ops.len() {
            if let (Some(&sa), Some(&sb)) = (ua.get(&(i, q)), ub.get(&(j, q))) {
                groups.entry((sa, sb)).or_insert_with(|| Group { sa, sb, us: vec![] }).us.push((i, j, q));
            }
        }
    }
    let groups: Vec<Group> = groups.into_values().collect();
    let mut found: Vec<(Found, Option<bool>)> = vec![];
    let mut late: Vec<Found> = vec![];
    // its steps in front of the first use (the start), and the loop's own after it
    let split = |st: &Stretch, first: usize| {
        let pre: Vec<usize> = st.steps.iter().filter(|x| x.0 < first).map(|x| x.0).collect();
        let mut lp: Vec<i64> = st.steps.iter().filter(|x| x.0 >= first).map(|x| x.1).collect();
        lp.sort();
        (pre, lp)
    };
    for (gi, g) in groups.iter().enumerate() {
        let ds: HashSet<i64> = g.us.iter()
            .map(|&(i, j, q)| signed(&a[i].ops[q].disp).unwrap_or(0) - signed(&b[j].ops[q].disp).unwrap_or(0)).collect();
        if ds.len() != 1 || ds.contains(&0) {
            continue;
        }
        let n = ds.into_iter().next().unwrap_or(0);
        let fa = g.us.iter().map(|u| u.0).min().unwrap_or(0);
        let fb = g.us.iter().map(|u| u.1).min().unwrap_or(0);
        let (sta, stb) = (&alla[g.sa], &allb[g.sb]);
        let ((prea, loopa), (preb, loopb)) = (split(sta, fa), split(stb, fb));
        if loopa != loopb {
            continue;
        }
        let ((ka, oa), (kb, ob)) = (sta.start(a, fa), stb.start(b, fb));
        let seen = g.us.iter().map(|&(i, _, q)| &a[i].ops[q].disp).collect::<HashSet<_>>().len();
        let shown = ka == kb && oa.zip(ob).is_some_and(|(o, p)| p - o == n);
        let lp = !loopa.is_empty() && seen > 1;
        let f = Found { g: gi, n, prea, preb, loopa };
        if ka == kb && (shown && (ka != "frame" || lp || seen > 1) || (ka == "frame" || ka == "addr") && lp) {
            found.push((f, Some(shown)));
        } else if ka == kb && (ka == "home" || ka == "ptr") {
            late.push(f);
        }
    }
    // a biased pointer reloaded from its home, or copied: the same shift, no start of its own to see
    for f in late {
        let g = &groups[f.g];
        let (sta, stb) = (&alla[g.sa], &allb[g.sb]);
        if sta.at < 0 || stb.at < 0 {
            continue;
        }
        let (x, y) = (&a[sta.at as usize], &b[stb.at as usize]);
        let mut hit = false;
        for (h, _) in &found {
            let hg = &groups[h.g];
            let mine = (alla[hg.sa].fam.clone(), allb[hg.sb].fam.clone());
            let want = if x.ops.get(1).is_some_and(|o| o.kind == Kind::Mem) {
                (sta.fam.clone(), stb.fam.clone())
            } else {
                let src = |z: &Ins| z.ops.get(1).map_or(String::new(), |o| o.regs.first().map_or_else(|| fam(&o.reg).to_string(), |r| fam(r).to_string()));
                (src(x), src(y))
            };
            if h.n == f.n && mine == want && sta.start(a, sta.at as usize).1 == stb.start(b, stb.at as usize).1 {
                hit = true;
                break;
            }
        }
        if hit {
            found.push((f, None));
        }
    }
    if found.is_empty() {
        return none(b);
    }
    let mut out = b.clone();
    out.walked = false;
    out.callee = HashMap::new();
    let (mut notes, mut gone_a, mut gone_b): (Vec<(i64, String, (String, String))>, HashSet<usize>, HashSet<usize>) = Default::default();
    let same_start = |out: &mut Side, sa: &Stretch, sb: &Stretch, prea: &[usize], preb: &[usize], gone_a: &mut HashSet<usize>, gone_b: &mut HashSet<usize>| {
        if sa.at >= 0 && sb.at >= 0 {
            let x = a[sa.at as usize].clone();
            let y = out[sb.at as usize].clone();
            let sat = sb.at as usize;
            if x.mn == "lea" && y.mn == "lea" && x.ops.len() > 1 && y.ops.len() > 1 && signed(&x.ops[1].disp).is_some() && signed(&y.ops[1].disp).is_some() {
                rekey(out, sat, 1, &with_disp(&y.ops[1], signed(&x.ops[1].disp).unwrap_or(0)), None);
            } else if x.mn == "mov" && y.mn == "lea" && x.ops.len() > 1 && y.ops.len() > 1 && x.ops[1].kind == Kind::Reg && !y.ops[1].regs.is_empty() {
                rekey(out, sat, 1, &y.ops[1].regs[0], Some("mov"));
            } else if x.mn == "lea" && y.mn == "mov" && x.ops.len() > 1 && y.ops.len() > 1 && y.ops[1].kind == Kind::Reg {
                rekey(out, sat, 1, &format!("[{}{:+}]", y.ops[1].reg, signed(&x.ops[1].disp).unwrap_or(0)), Some("lea"));
            }
        }
        let mut rest: BTreeSet<usize> = preb.iter().copied().collect();
        for &k in prea {
            match amap.get(&k) {
                Some(&j) if rest.contains(&j) => {
                    rest.remove(&j);
                    if a[k].ops.len() == 2 && out[j].ops.len() == 2 && out[j].ops[1].kind == Kind::Imm {
                        let t = a[k].ops[1].text.clone();
                        rekey(out, j, 1, &t, None);
                    }
                }
                _ => {
                    gone_a.insert(k);
                }
            }
        }
        gone_b.extend(rest);
    };
    let at = |s: &Side, k: usize| s[k].va.map_or_else(|| format!("instruction {}", k), |v| format!("0x{:x}", v));
    for (f, shown) in &found {
        let g = &groups[f.g];
        for &(i, j, q) in &g.us {
            let t = with_disp(&out[j].ops[q], signed(&a[i].ops[q].disp).unwrap_or(0));
            rekey(&mut out, j, q, &t, None);
        }
        let (sta, stb) = (&alla[g.sa], &allb[g.sb]);
        if shown.is_some() {
            same_start(&mut out, sta, stb, &f.prea, &f.preb, &mut gone_a, &mut gone_b);
        }
        let first = g.us[0];
        let base = |s: &Side, k: usize, q: usize| s[k].ops[q].regs.iter().find(|r| !r.contains('*')).cloned().unwrap_or_default();
        let reg = [base(a, first.0, first.2), base(b, first.1, first.2)];
        let mut lp = f.loopa.clone();
        if lp.is_empty() {
            // a loop pointer reloaded from its home before the step
            lp = alla.iter().filter(|st| st.fam == sta.fam && st.at > sta.at && !st.steps.is_empty() && st.at >= 0
                && st.start(a, st.at as usize).0 == "home").flat_map(|st| st.steps.iter().map(|x| x.1)).take(1).collect();
        }
        let z = |d: &str| if d.is_empty() { "0".to_string() } else { d.to_string() };
        let mut ex: Vec<String> = vec![];
        for &(i, j, q) in &g.us {
            let t = format!("{}/{}", z(&a[i].ops[q].disp), z(&b[j].ops[q].disp));
            if !ex.contains(&t) {
                ex.push(t);
            }
        }
        let text = format!("biased pointer: {} in the original, {} in the draft, starts {} byte(s) further {} in the draft; every \
            displacement off it shifts with it ({}){}{}", reg[0], reg[1], f.n.abs(), if f.n > 0 { "along" } else { "back" },
            ex.iter().take(4).cloned().collect::<Vec<_>>().join(", "),
            lp.first().map_or(String::new(), |s| format!("; a loop pointer, step {}", s)),
            if *shown != Some(false) { "" } else { "; its start is masked or a frame slot: not compared" });
        notes.push((g.us.len() as i64, text, (at(a, first.0), at(b, first.1))));
    }
    // the loop's end pointer moves with it
    let byid: HashMap<(usize, usize), i64> = found.iter().map(|(f, _)| ((groups[f.g].sa, groups[f.g].sb), f.n)).collect();
    for &(i, j) in &pairs {
        if a[i].mn != "cmp" || ![0, 1].iter().all(|&q| ra.contains_key(&(i, q)) && rb.contains_key(&(j, q))) {
            continue;
        }
        for q in 0..2 {
            let n = byid.get(&(ra[&(i, q)], rb[&(j, q)])).copied().filter(|n| *n != 0);
            let (sa, sb) = (&alla[ra[&(i, 1 - q)]], &allb[rb[&(j, 1 - q)]]);
            let ((ka, oa), (kb, ob)) = (sa.start(a, i), sb.start(b, j));
            if let (Some(n), Some(o), Some(p)) = (n, oa, ob) {
                if ka == kb && p - o == n {
                    let prea: Vec<usize> = sa.steps.iter().filter(|x| x.0 < i).map(|x| x.0).collect();
                    let preb: Vec<usize> = sb.steps.iter().filter(|x| x.0 < j).map(|x| x.0).collect();
                    same_start(&mut out, sa, sb, &prea, &preb, &mut gone_a, &mut gone_b);
                }
            }
        }
    }
    // one line per finding
    let mut merged: IndexMap<String, (i64, Vec<(String, String)>)> = IndexMap::new();
    for (n, text, place) in notes {
        let m = merged.entry(text).or_default();
        m.0 += n;
        m.1.push(place);
    }
    let notes = merged.into_iter().map(|(text, (n, ws))| {
        let places = ws.iter().take(4).map(|w| format!("{} (original) / {} (draft)", w.0, w.1)).collect::<Vec<_>>().join(", ");
        let more = if ws.len() > 4 { format!(" and {} more stretch(es)", ws.len() - 4) } else { String::new() };
        (n, format!("{}; first use at {}{}", text, places, more))
    }).collect();
    Unbias { b: out, notes, gone_a, gone_b }
}

// ---- the census and the extra / missing instructions ----

fn call_form(x: &Ins) -> String {
    let Some(o) = x.ops.first() else { return "call".into() };
    match o.kind {
        Kind::Masked => if o.text == "T" { "direct".into() } else { "[global]".into() },
        Kind::Reg => "call reg".into(),
        Kind::Mem if o.regs.is_empty() => "[global]".into(),
        Kind::Mem => format!("[reg+{}]", if o.disp.is_empty() { "0" } else { &o.disp }),
        _ => "other".into(),
    }
}

fn census(s: &Side, skip: &BTreeSet<usize>) -> BTreeMap<String, i64> {
    let mut m = BTreeMap::new();
    for (k, x) in s.iter().enumerate() {
        if x.mn == "call" && !skip.contains(&k) {
            *m.entry(call_form(x)).or_insert(0) += 1;
        }
    }
    m
}

/// The indices of idx (sorted) that are a copy of a tail found elsewhere on side s.
fn dup_tail(s: &Side, idx: &[usize]) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    let mut runs: Vec<Vec<usize>> = vec![];
    for &k in idx {
        match runs.last_mut() {
            Some(r) if r.last() == Some(&(k.wrapping_sub(1))) => r.push(k),
            _ => runs.push(vec![k]),
        }
    }
    let mids: Vec<&Vec<String>> = s.iter().map(|x| &x.mid).collect();
    for r in runs {
        let Some(&e) = r.iter().filter(|&&k| is_ret(&s[k].mn) || s[k].mn == "jmp").next_back() else { continue };
        for &st in &r {
            if (e as i64) - (st as i64) + 1 < 2 {
                break;
            }
            let seq = &mids[st..=e];
            let n = seq.len();
            if (0..(mids.len() + 1).saturating_sub(n)).any(|p| !(st..=e).contains(&p) && &mids[p..p + n] == seq) {
                out.extend(st..=e);
                break;
            }
        }
    }
    out
}

struct Acc {
    comp: Counter<Class>,
    det: HashMap<Class, Vec<String>>,
}

impl Acc {
    fn add(&mut self, c: Class, n: i64) {
        self.comp.add(c, n);
    }
    fn say(&mut self, c: Class, t: impl Into<String>) {
        self.det.entry(c).or_default().push(t.into());
    }
    /// One more instance, with a detail line for the first four.
    fn one(&mut self, c: Class, t: impl FnOnce() -> String) {
        self.add(c, 1);
        let d = self.det.entry(c).or_default();
        if d.len() < 4 {
            d.push(t());
        }
    }
    fn pop(&mut self, c: Class) -> i64 {
        self.det.remove(&c);
        self.comp.pop(&c)
    }
}

fn mn_list(c: &BTreeMap<String, i64>) -> String {
    let t = c.iter().map(|(m, n)| if *n == 1 { m.clone() } else { format!("{}x{}", m, n) }).collect::<Vec<_>>().join(" ");
    if t.is_empty() { "-".into() } else { t }
}


pub fn classify(x64: bool, a: &Side, b0: &Side) -> Res {
    let mut res = Res { n: [a.len(), b0.len()], ..Res::default() };
    if a.iter().map(|x| &x.key).eq(b0.iter().map(|x| &x.key)) && a.iter().map(|x| x.target).eq(b0.iter().map(|x| x.target)) {
        res.class = Some(Class::Match);
        return res;
    }
    let Unbias { b: bb, notes: mut biased, gone_a, gone_b } = unbias(x64, a, b0);
    let b = &bb;
    let (mut pairs, mut miss, mut extra) = align(a, b, false);
    let mids = |m: &[usize], e: &[usize]| {
        Counter::of(m.iter().map(|&i| a[i].mid.clone())).same(&Counter::of(e.iter().map(|&j| b[j].mid.clone())))
    };
    if !miss.is_empty() && !mids(&miss, &extra)
        && Counter::of(miss.iter().map(|&i| a[i].coarse.clone())).same(&Counter::of(extra.iter().map(|&j| b[j].coarse.clone())))
    {
        // nothing is on one side only: aligned without the displacements, when that leaves nothing but moved ones
        let (p2, m2, e2) = align(a, b, true);
        if mids(&m2, &e2) {
            (pairs, miss, extra) = (p2, m2, e2);
        }
    }
    let mut acc = Acc { comp: Counter::default(), det: HashMap::new() };
    // `mov r, X; add r, Y` here and `mov r, Y; add r, X` there: the two loads of a commutative op
    let mut loadswap = 0;
    {
        let mut ms: BTreeSet<usize> = miss.iter().copied().collect();
        let mut es: BTreeSet<usize> = extra.iter().copied().collect();
        let mut sm = miss.clone();
        sm.sort();
        let last = |x: &Ins| x.omid.last().cloned();
        for i in sm {
            if !ms.contains(&(i + 1)) || !is_load(&a[i].mn) || !(commutative(&a[i + 1].mn) || is_cmp(&a[i + 1].mn)) {
                continue;
            }
            let (x, x2) = (&a[i], &a[i + 1]);
            if x.omid.len() == 2 && (x2.omid.len() != 2 || x2.omid[0] != x.omid[0]) {
                continue;
            }
            let hit = es.iter().copied().find(|&j| es.contains(&(j + 1)) && b[j].mn == x.mn && b[j + 1].mn == x2.mn
                && last(&b[j]) == last(x2) && last(&b[j + 1]) == last(x) && last(x) != last(x2));
            if let Some(j) = hit {
                ms.remove(&i);
                ms.remove(&(i + 1));
                es.remove(&j);
                es.remove(&(j + 1));
                loadswap += 2;
            }
        }
        if loadswap > 0 {
            miss = ms.into_iter().collect();
            extra = es.into_iter().collect();
        }
    }
    // moved: the same mid shape extra on one side and missing on the other
    let mut left: IndexMap<Vec<String>, Vec<usize>> = IndexMap::new();
    for &i in &miss {
        left.entry(a[i].mid.clone()).or_default().push(i);
    }
    let (mut moved, mut rest_extra): (Vec<(usize, usize)>, Vec<usize>) = (vec![], vec![]);
    for &j in &extra {
        match left.get_mut(&b[j].mid).filter(|v| !v.is_empty()) {
            Some(v) => moved.push((v.remove(0), j)),
            None => rest_extra.push(j),
        }
    }
    let mut rest_miss: Vec<usize> = left.values().flatten().copied().filter(|i| !gone_a.contains(i)).collect();
    rest_miss.sort();
    rest_extra.retain(|j| !gone_b.contains(j));
    let unmatched = rest_miss.len() + rest_extra.len();
    let big = a.len().max(b.len()).max(1);
    let small = a.len().min(b.len());
    if unmatched as f64 > 0.4 * big as f64 || (pairs.len() as f64) < 0.5 * small as f64 {
        res.class = Some(Class::Structure);
        if unmatched as f64 > 0.4 * big as f64 {
            res.detail.push(format!("{} instructions on one side only, {:.0}% of the longer side's {} (over 40%; original {}, draft {})",
                unmatched, 100.0 * unmatched as f64 / big as f64, big, a.len(), b.len()));
        } else {
            let sw = if [a, b].iter().any(|s| ins::is_table_jump(x64, s)) { ": --by-case compares a switch case by case" } else { "" };
            res.detail.push(format!("only {} instructions paired in order, {:.0}% of the shorter side's {} (under half; original {}, \
                draft {}): {} stand elsewhere on the other side, {} are on one side only. Blocks in another order do this too{}",
                pairs.len(), 100.0 * pairs.len() as f64 / small as f64, small, a.len(), b.len(), moved.len(), unmatched, sw));
        }
        res.components = Components(vec![(Class::Structure, unmatched as i64)]);
        return res;
    }
    // every biased pointer counts; the lines name at most three
    biased.sort_by_key(|t| -t.0);
    let first_n = biased.first().map_or(0, |t| t.0);
    let named: Vec<usize> = (0..biased.len()).filter(|&k| biased[k].0 >= 2 || first_n < 2).take(3).collect();
    for (n, _) in &biased {
        acc.add(Class::Values, *n);
    }
    for &k in &named {
        acc.say(Class::Values, format!("{} [{} displacement site(s)]", biased[k].1, biased[k].0));
    }
    if biased.len() > named.len() {
        let others = (0..biased.len()).filter(|k| !named.contains(k)).map(|k| biased[k].0.to_string()).collect::<Vec<_>>().join(", ");
        acc.say(Class::Values, format!("{} more biased-pointer candidate(s) with fewer sites ({}) not listed", biased.len() - named.len(), others));
    }
    let bias_n = acc.comp.get(&Class::Values);
    // where the code around a jump target lies: the number of aligned pairs in front of it
    let mut pi: Vec<usize> = pairs.iter().map(|p| p.0).collect();
    let mut pj: Vec<usize> = pairs.iter().map(|p| p.1).collect();
    pi.sort();
    pj.sort();
    let same_place = |ta: usize, tb: usize| pi.partition_point(|&x| x < ta) == pj.partition_point(|&x| x < tb);
    // instruction count: what the extra / missing instructions are
    if !rest_miss.is_empty() || !rest_extra.is_empty() {
        let (tm_a, tm_b) = (dup_tail(a, &rest_miss), dup_tail(b, &rest_extra));
        let mut lone_a: Vec<usize> = rest_miss.iter().copied().filter(|i| !tm_a.contains(i)).collect();
        let mut lone_b: Vec<usize> = rest_extra.iter().copied().filter(|j| !tm_b.contains(j)).collect();
        if !tm_a.is_empty() || !tm_b.is_empty() {
            // the other side's jmp to the shared tail
            let ja = lone_a.iter().copied().find(|&i| a[i].mn == "jmp");
            let jb = lone_b.iter().copied().find(|&j| b[j].mn == "jmp");
            acc.add(Class::TailMerge, (tm_a.len() + tm_b.len()) as i64);
            acc.say(Class::TailMerge, format!("a tail of {} instruction(s) copied in the {}",
                if tm_a.is_empty() { tm_b.len() } else { tm_a.len() }, if tm_a.is_empty() { "draft" } else { "original" }));
            lone_a.retain(|&i| Some(i) != ja);
            lone_b.retain(|&j| Some(j) != jb);
        }
        let (ca, cb) = (census(a, &tm_a), census(b, &tm_b));
        if ca != cb {
            let keys: BTreeSet<&String> = ca.keys().chain(cb.keys()).collect();
            let d: Vec<(&String, i64)> = keys.into_iter()
                .map(|f| (f, cb.get(f).copied().unwrap_or(0) - ca.get(f).copied().unwrap_or(0))).filter(|x| x.1 != 0).collect();
            acc.add(Class::Calls, d.iter().map(|x| x.1.abs()).sum());
            acc.say(Class::Calls, format!("call forms (draft minus original): {}",
                d.iter().map(|x| format!("{} {:+}", x.0, x.1)).collect::<Vec<_>>().join(", ")));
        }
        if a.walked && b.walked {
            let met = |s: &Side, l: &[usize]| -> Vec<usize> {
                l.iter().copied().filter(|&k| s[k].mn == "jmp" && s[k].ops.first().is_some_and(|o| o.kind == Kind::Masked)).collect()
            };
            let (m0, m1) = (met(a, &lone_a), met(b, &lone_b));
            if !m0.is_empty() || !m1.is_empty() {
                acc.add(Class::BlockOrder, (m0.len() + m1.len()) as i64);
                acc.say(Class::BlockOrder, format!("code reached from two places in another order: {} / {}", m0.len(), m1.len()));
                lone_a.retain(|k| !m0.contains(k));
                lone_b.retain(|k| !m1.contains(k));
            }
        }
        let count = |s: &Side, l: &[usize]| {
            let mut m: BTreeMap<String, i64> = BTreeMap::new();
            for &i in l {
                *m.entry(s[i].mn.clone()).or_insert(0) += 1;
            }
            m
        };
        let (mut mm, mut me) = (count(a, &lone_a), count(b, &lone_b));
        let allm: BTreeSet<String> = mm.keys().chain(me.keys()).cloned().collect();
        if !allm.is_empty() {
            let saved_pp = |s: &Side, l: &[usize]| {
                l.iter().all(|&k| {
                    matches!(s[k].mn.as_str(), "push" | "pop")
                        && s[k].ops.first().is_some_and(|o| o.kind == Kind::Reg && ins::is_saved(x64, fam(&o.reg)))
                })
            };
            let total = |m: &BTreeMap<String, i64>| m.values().sum::<i64>();
            let get = |m: &BTreeMap<String, i64>, k: &str| m.get(k).copied().unwrap_or(0);
            if allm.len() == 1 && allm.contains("npad") {
                acc.add(Class::Pad, total(&mm) + total(&me));
                acc.say(Class::Pad, format!("alignment pad: original {}, draft {}", get(&mm, "npad"), get(&me, "npad")));
            } else if allm.len() == 1 && allm.contains("fxch") {
                acc.add(Class::X87Fxch, total(&mm) + total(&me));
                acc.say(Class::X87Fxch, format!("fxch: original {}, draft {}", get(&mm, "fxch"), get(&me, "fxch")));
            } else if saved_pp(a, &lone_a) && saved_pp(b, &lone_b) {
                acc.add(Class::SavedSet, (lone_a.len() + lone_b.len()) as i64);
                let regs: BTreeSet<&str> = lone_a.iter().map(|&k| a[k].reg_name(0)).chain(lone_b.iter().map(|&k| b[k].reg_name(0))).collect();
                acc.say(Class::SavedSet, format!("push/pop of {} on one side only", regs.into_iter().collect::<Vec<_>>().join(", ")));
            } else {
                let npad = mm.remove("npad").unwrap_or(0) + me.remove("npad").unwrap_or(0);
                if npad > 0 {
                    acc.add(Class::Pad, npad);
                }
                // two shapes with a declaration behind them, not an edit of the function's body
                for (s, o, lone, who, other) in [(a, b, &lone_a, "the original", "the draft"), (b, a, &lone_b, "the draft", "the original")] {
                    for &k in lone {
                        let nx = &s[(k + 1).min(s.len())..(k + 6).min(s.len())];
                        if s[k].mn == "mov" && s[k].reg_is(0, "c") && s[k].ops.len() == 2 && s[k].ops[1].kind == Kind::Reg {
                            // only pushes between it and a DIRECT call, and the other side calls as often without it
                            for (q, x) in nx.iter().enumerate() {
                                if x.mn == "call" {
                                    let calls = |t: &Side| t.iter().enumerate().filter(|y| y.1.mn == "call").map(|y| y.0).collect::<Vec<_>>();
                                    let (cs, co) = (calls(s), calls(o));
                                    let mut early = false;
                                    if cs.len() == co.len() {
                                        if let Some(p) = cs.iter().position(|&z| z == k + 1 + q).map(|z| co[z]) {
                                            let mut z = p as i64 - 1;
                                            while z >= 0 && o[z as usize].mn != "call" {
                                                let y = &o[z as usize];
                                                early = early || matches!(y.mn.as_str(), "mov" | "lea" | "pop" | "xor") && y.reg_is(0, "c");
                                                z -= 1;
                                            }
                                        }
                                    }
                                    if x.ops.first().is_some_and(|op| op.kind == Kind::Masked) && cs.len() == co.len() && !early {
                                        let at = s[k + 1 + q].va.filter(|v| *v != 0).map_or(String::new(), |v| format!(" at 0x{:x}", v));
                                        acc.say(Class::Count, format!("only {} loads ecx (`mov ecx, {}`) right before the direct call{}: there \
                                            the callee is a member function (thiscall, also one that never reads `this`); {} declares it \
                                            without `this`. Check the callee; a declaration fix (it changes the callee's symbol)",
                                            who, s[k].ops[1].text, at, other));
                                    }
                                    break;
                                }
                                if x.mn != "push" {
                                    break;
                                }
                            }
                        }
                        if s[k].mn == "xor" && s[k].ops.len() == 2 && s[k].reg_is(0, "d") && s[k].reg_is(1, "d")
                            && nx.iter().take(2).any(|x| x.mn == "or" && x.ops.len() == 2 && x.reg_is(1, "d"))
                        {
                            acc.say(Class::Count, format!("only {} has `xor edx, edx` + `or REG, edx` after a mask: a test of a 64-bit \
                                value (the high half is zero after the mask); {} reads that field as 32 bits", who, other));
                        }
                    }
                }
                acc.add(Class::Count, total(&mm) + total(&me));
                acc.say(Class::Count, format!("original only: {}; draft only: {}", mn_list(&mm), mn_list(&me)));
            }
        }
    }
    // moved instructions: inside their block, or across a block boundary
    if !moved.is_empty() {
        let mut sp = pairs.clone();
        sp.sort_by_key(|p| p.1);
        let js: Vec<usize> = sp.iter().map(|p| p.1).collect();
        for &(i, j) in &moved {
            let k = js.partition_point(|&x| x < j);
            let near: Vec<usize> = [k as i64 - 1, k as i64].iter().filter(|&&q| q >= 0 && (q as usize) < sp.len())
                .map(|&q| sp[q as usize].0).collect();
            // a jcc to the same place that only crossed one or two plain instructions stayed, they moved
            let over: Vec<(usize, usize)> = pairs.iter().copied().filter(|p| (p.0 < i) != (p.1 < j)).collect();
            let text = |x: &Ins| format!("{} {}", x.mn, x.op_texts());
            if is_jcc(&a[i].mn) && a[i].mn == b[j].mn && !over.is_empty() && over.len() <= 2
                && a[i].target.zip(b[j].target).is_some_and(|(p, q)| same_place(p, q))
                && !over.iter().any(|p| {
                    let m = a[p.0].mn.as_str();
                    is_jump(m) || is_ret(m) || matches!(m, "call" | "cmp" | "test")
                })
            {
                acc.add(Class::Motion, over.len() as i64);
                for p in &over {
                    acc.say(Class::Motion, text(&a[p.0]));
                }
            } else if is_jump(&a[i].mn) || is_ret(&a[i].mn) {
                acc.add(Class::BlockOrder, 1);
                acc.say(Class::BlockOrder, format!("{} moved", a[i].mn));
            } else if near.iter().any(|&n| a[n].block == a[i].block) {
                acc.one(Class::IssueOrder, || text(&a[i]));
            } else {
                acc.one(Class::Motion, || text(&a[i]));
            }
        }
    }
    if loadswap > 0 {
        acc.add(Class::OperandOrder, loadswap);
        acc.say(Class::OperandOrder, "commute-loads: a register and a memory operand loaded the other way round");
    }
    // the aligned pairs
    let mut swaps = load_swaps(&pairs, a, b);
    let mut subs: Counter<(String, String)> = Counter::default();
    let mut tags: Vec<Vec<Diff>> = pairs.iter().map(|&(i, j)| pair_diff(&a[i], &b[j], a, b)).collect();
    // two instructions of one shape exchanged inside a block pair up position by position
    let mut vpairs: Vec<(usize, String, String)> = vec![];
    let mut members: Vec<Member> = vec![];
    let mut crossed: HashSet<usize> = HashSet::new();
    let mut argdiff: Vec<(Option<i64>, Option<i64>, String, String, String)> = vec![];
    let mut cross_slots: Vec<Vec<String>> = vec![];
    let mut cross_values: Vec<Vec<String>> = vec![];
    let pos_of: HashMap<usize, usize> = pairs.iter().copied().collect();
    let regs_of = |t: &[Diff]| -> Vec<(String, String)> {
        t.iter().filter_map(|d| if let Diff::Reg(x, y) = d { Some((x.clone(), y.clone())) } else { None }).collect()
    };
    let allsubs = Counter::of(tags.iter().flat_map(|t| regs_of(t)));
    let mut k = 0;
    while k < pairs.len() {
        if tags[k].is_empty() {
            k += 1;
            continue;
        }
        let mut e = k;
        while e + 1 < pairs.len() && !tags[e + 1].is_empty() && a[pairs[e + 1].0].block == a[pairs[k].0].block
            && pairs[e + 1].0 == pairs[e].0 + 1 && pairs[e + 1].1 == pairs[e].1 + 1 && e + 1 - k < 8
        {
            e += 1;
        }
        for s0 in k..e {
            for s1 in (s0 + 1..=e).rev() {
                let mut ka: Vec<&Vec<String>> = (s0..=s1).map(|q| &a[pairs[q].0].key).collect();
                let mut kb: Vec<&Vec<String>> = (s0..=s1).map(|q| &b[pairs[q].1].key).collect();
                ka.sort();
                kb.sort();
                let own = Counter::of((s0..=s1).flat_map(|q| regs_of(&tags[q])));
                let plain = (s0..=s1).all(|q| tags[q].iter().all(|t| matches!(t, Diff::Reg(..))));
                if plain && !own.0.is_empty() && own.0.iter().all(|(d, n)| allsubs.get(d) > *n) {
                    continue; // the registers of two values exchanged, as elsewhere: a rename
                }
                if ka == kb && !(s0..=s1).any(|q| is_jump(&a[pairs[q].0].mn)) {
                    for q in s0..=s1 {
                        tags[q] = if a[pairs[q].0].key != b[pairs[q].1].key { vec![Diff::Moved] } else { vec![] };
                    }
                    break;
                }
            }
        }
        k = e + 1;
    }
    for t in &tags {
        for d in regs_of(t) {
            subs.add(d, 1);
        }
    }
    // two loads that trade places only through registers other instructions rename the same way are a rename
    for k in swaps.keys().copied().collect::<Vec<_>>() {
        let own = Counter::of(regs_of(&tags[k]));
        if !own.0.is_empty() && own.0.iter().all(|(d, n)| subs.get(d) > *n) {
            swaps.remove(&k);
        }
    }
    // two register operands the other way round: a reversed operand order, or the two values' registers exchanged
    fn renamed_before(tags: &[Vec<Diff>], k: usize, x: &str, y: &str) -> bool {
        (k.saturating_sub(12)..k).any(|kk| {
            tags.get(kk).is_some_and(|t| t.iter().any(|d| matches!(d, Diff::Reg(p, q) if p == x && q == y || p == y && q == x)))
        })
    }
    for k in swaps.keys().copied().collect::<Vec<_>>() {
        let nx = if k + 1 < pairs.len() { k + 1 } else { k };
        let (p, q) = (a[pairs[k].0].ops.last(), a[pairs[nx].0].ops.last());
        if swaps.contains_key(&k) && p.is_some_and(|o| o.kind == Kind::Reg) && q.is_some_and(|o| o.kind == Kind::Reg) && k + 1 < pairs.len() {
            let x = p.map_or("", |o| o.reg.as_str());
            let y = a[pairs[k + 1].0].ops.last().map_or("", |o| o.reg.as_str());
            if renamed_before(&tags, k, x, y) {
                swaps.remove(&k);
                swaps.remove(&(k + 1));
            }
        }
    }
    // the pairs behind compare k that read its flags
    let readers = |k: usize| -> Vec<usize> {
        let mut out = vec![];
        for kk in k + 1..(k + 9).min(pairs.len()) {
            if is_cmp(&a[pairs[kk].0].mn) {
                break;
            }
            if cond(&a[pairs[kk].0].mn).is_some() {
                out.push(kk);
            }
        }
        out
    };
    // the pair of the compare whose flags pair k reads
    let compare_of = |k: usize| (k.saturating_sub(8)..k).rev().find(|&kk| is_cmp(&a[pairs[kk].0].mn));
    for k in 0..pairs.len() {
        let mut q = 0;
        while q < tags[k].len() {
            match tags[k][q].clone() {
                Diff::Sib(mn, x, y) => {
                    if renamed_before(&tags, k, &x, &y)
                        || renamed_before(&tags, pairs.len(), &x, &y) && subs.get(&(x.clone(), y.clone())) + subs.get(&(y.clone(), x.clone())) >= 4
                    {
                        tags[k][q] = Diff::Reg(x.clone(), y.clone());
                        tags[k].push(Diff::Reg(y.clone(), x.clone()));
                        subs.add((x.clone(), y.clone()), 1);
                        subs.add((y, x), 1);
                    } else {
                        tags[k][q] = Diff::SibSwapped(mn);
                    }
                }
                Diff::Reverse(mn, x, y) => {
                    let mirrored = readers(k).iter().any(|&kk| tags[kk].iter().any(|t| matches!(t, Diff::JccMirror(_))));
                    if is_cmp(&mn) && mirrored {
                        tags[k][q] = Diff::CmpReverse(mn);
                    } else if (is_cmp(&mn) || commutative(&mn)) && !renamed_before(&tags, k, &x, &y) {
                        tags[k][q] = if is_cmp(&mn) { Diff::CmpReverse(mn) } else { Diff::Commute(mn) };
                    } else {
                        tags[k][q] = Diff::Reg(x.clone(), y.clone());
                        tags[k].push(Diff::Reg(y.clone(), x.clone()));
                        subs.add((x.clone(), y.clone()), 1);
                        subs.add((y, x), 1);
                    }
                }
                _ => {}
            }
            q += 1;
        }
    }
    for k in 0..pairs.len() {
        for q in 0..tags[k].len() {
            if let Diff::JccMirror(d) = tags[k][q].clone() {
                let c = compare_of(k);
                let reversed = c.is_some_and(|c| tags[c].iter().any(|t| matches!(t, Diff::CmpReverse(_))));
                let loads = c.is_some_and(|c| {
                    swaps.get(&c) == Some(&"cmp-loads") || c >= 1 && swaps.get(&(c - 1)) == Some(&"cmp-loads")
                });
                if !(reversed || loads) {
                    tags[k][q] = Diff::JccOther(d);
                }
            }
        }
    }
    let mut inverted: Vec<(String, String, usize)> = vec![];
    let second = |d: &str| d.split_whitespace().next().unwrap_or("").split('/').map(str::to_string).collect::<Vec<_>>();
    for (k, &(i, j)) in pairs.iter().enumerate() {
        let (x, y) = (&a[i], &b[j]);
        if let Some(s) = swaps.get(&k) {
            acc.add(Class::OperandOrder, 1);
            acc.say(Class::OperandOrder, format!("{}: the two operands loaded the other way round", s));
            continue;
        }
        for t in &tags[k] {
            match t {
                Diff::Reg(..) | Diff::Reverse(..) | Diff::Sib(..) => {}
                Diff::Moved => acc.one(Class::IssueOrder, || format!("{} {}", x.mn, x.op_texts())),
                Diff::Slot(p, q) => {
                    cross_slots.push(vec![p.clone(), q.clone()]);
                    acc.one(Class::Slots, || format!("{} -> {}", p, q));
                }
                Diff::Frame(p, q) => {
                    acc.add(Class::FrameSize, 1);
                    acc.say(Class::FrameSize, format!("{} -> {}", p, q));
                }
                Diff::Value(d) if x.mn == "mov" && i < 20 && i + 1 < a.len() && a[i + 1].mn == "call" && x.ops.len() == 2
                    && x.reg_name(0) == "eax" && x.ops[1].kind == Kind::Imm && Some(&x.ops[1].text) == a.frame.as_ref()
                    && y.ops.get(1).map(|o| &o.text) == b.frame.as_ref() =>
                {
                    let _ = d;
                    acc.add(Class::FrameSize, 1); // mov eax, N; call __chkstk: the prologue's frame size
                    acc.say(Class::FrameSize, format!("{} -> {} (through the stack probe, `mov eax, N; call __chkstk`)",
                        a.frame.clone().unwrap_or_default(), b.frame.clone().unwrap_or_default()));
                }
                Diff::Value(d) => {
                    let v = second(d);
                    if v.len() == 2 {
                        vpairs.push((k, v[0].clone(), v[1].clone()));
                    }
                    cross_values.push(v);
                    acc.one(Class::Values, || format!("{} {}", x.mn, d));
                }
                Diff::Args(p, q) => {
                    // an argument pop is the instruction after its call; one in front of the epilogue is the frame's
                    let after_call = i > 0 && j > 0 && a[i - 1].mn == "call" && b[j - 1].mn == "call";
                    let ep = epilogue_follows(a, i) || epilogue_follows(b, j);
                    let h = |v: Option<i64>| v.map_or("?".to_string(), |v| format!("0x{:x}", v));
                    if after_call && !ep && same_call(a, b, i - 1, j - 1, &pos_of) {
                        argdiff.push((x.va, y.va, p.clone(), q.clone(), h(a[i - 1].va)));
                    } else if after_call && !ep {
                        acc.add(Class::Calls, 1); // two different call sites paired
                        let d = acc.det.entry(Class::Calls).or_default();
                        if !d.iter().any(|t| t.starts_with("the pops after")) {
                            d.push(format!("the pops after two different calls were paired ({} / {}): not compared", h(x.va), h(y.va)));
                        }
                    } else if ep {
                        acc.add(Class::FrameSize, 1);
                        acc.say(Class::FrameSize, format!("{} -> {} (the epilogue's release)", p, q));
                    } else {
                        acc.one(Class::Values, || format!("{} esp {}/{}", x.mn, p, q));
                    }
                }
                Diff::Member(p, q) => members.push(Member { k: k as i64, i, j, d: (p.clone(), q.clone()) }),
                Diff::Choice(d) => {
                    acc.add(Class::Count, 1);
                    acc.say(Class::Count, format!("instruction choice {}", d));
                }
                Diff::Commute(d) => {
                    acc.add(Class::OperandOrder, 1);
                    acc.say(Class::OperandOrder, format!("commute {}", d));
                }
                Diff::CmpReverse(d) => {
                    acc.add(Class::OperandOrder, 1);
                    acc.say(Class::OperandOrder, format!("cmp-reverse {}", d));
                }
                Diff::SibSwapped(d) => {
                    acc.add(Class::OperandOrder, 1);
                    acc.say(Class::OperandOrder, format!("sib {}", d));
                }
                Diff::X87Reverse(d) => {
                    acc.add(Class::OperandOrder, 1);
                    acc.say(Class::OperandOrder, format!("x87-reverse {}", d));
                }
                Diff::JccInvert(d) => {
                    acc.add(Class::BlockOrder, 1);
                    acc.say(Class::BlockOrder, format!("inverted {} {}", if x.mn.starts_with('j') { "branch" } else { "condition" }, d));
                    inverted.push((x.mn.clone(), y.mn.clone(), i));
                }
                Diff::JccMirror(d) => {
                    acc.add(Class::OperandOrder, 1);
                    acc.say(Class::OperandOrder, format!("compare reversed, {} mirrored {}", if x.mn.starts_with('j') { "jcc" } else { "condition" }, d));
                }
                Diff::JccOther(d) if !x.mn.starts_with('j') => {
                    let c = |m: &str| cond(m).map_or("", |c| c.1).to_string();
                    acc.add(Class::Values, 1);
                    acc.say(Class::Values, format!("{} ({}, no compare reversed)", d, cond_diff(&c(&x.mn), &c(&y.mn))));
                }
                Diff::JccOther(d) => {
                    acc.add(Class::BlockOrder, 1);
                    acc.say(Class::BlockOrder, format!("mirrored branch {} with no compare reversed before it", d));
                }
            }
        }
        if let (Some(p), Some(q)) = (x.target, y.target) {
            if x.mn == y.mn && !same_place(p, q) {
                acc.add(Class::BlockOrder, 1);
                acc.say(Class::BlockOrder, format!("{} to another place", x.mn));
            }
        }
    }
    // two aligned pairs of one block whose values cross
    let has_inverted = |acc: &Acc| acc.det.get(&Class::BlockOrder).is_some_and(|d| d.iter().any(|x| x.contains("inverted")));
    if !vpairs.is_empty() && !has_inverted(&acc) {
        let mut byv: HashMap<(&str, &str), Vec<usize>> = HashMap::new();
        for (k, u, v) in &vpairs {
            byv.entry((u, v)).or_default().push(*k);
        }
        let mut done: HashSet<usize> = HashSet::new();
        for (k, u, v) in &vpairs {
            let k = *k;
            if done.contains(&k) {
                continue;
            }
            let mate = byv.get(&(v.as_str(), u.as_str())).and_then(|l| {
                l.iter().copied().find(|&q| !done.contains(&q) && q != k && a[pairs[q].0].block == a[pairs[k].0].block)
            });
            let Some(mate) = mate else { continue };
            done.extend([k, mate]);
            crossed.extend([k, mate]);
            let mns = [a[pairs[k].0].mn.as_str(), a[pairs[mate].0].mn.as_str()];
            let c = if mns.iter().any(|m| commutative(m) || matches!(*m, "fld" | "fild")) { Class::OperandOrder } else { Class::IssueOrder };
            acc.add(Class::Values, -2);
            acc.add(c, 2);
            acc.say(c, format!("{} / {} exchanged ({})", u, v, if c == Class::OperandOrder { "commute-loads" } else { "moved" }));
        }
        if acc.comp.get(&Class::Values) <= 0 {
            acc.pop(Class::Values);
        }
    }
    // another member at a paired site: usually a wrong field in the source
    members.retain(|m| m.k < 0 || !crossed.contains(&(m.k as usize)));
    {
        // one unmatched instruction on each side of the same gap (movsx / movzx)
        let b_of = &pos_of;
        let mut gap: IndexMap<i64, (Vec<usize>, Vec<usize>)> = IndexMap::new();
        for &i in &miss {
            let q = pi.partition_point(|&x| x < i);
            let key = if q < pi.len() { b_of[&pi[q]] as i64 } else { -1 };
            gap.entry(key).or_default().0.push(i);
        }
        for &j in &extra {
            let q = pj.partition_point(|&x| x < j);
            gap.entry(if q < pj.len() { pj[q] as i64 } else { -1 }).or_default().1.push(j);
        }
        for (ia, jb) in gap.values() {
            if ia.len() == 1 && jb.len() == 1 {
                let (x, y) = (&a[ia[0]], &b[jb[0]]);
                let pre = |s: &str| s.chars().take(3).collect::<String>();
                if pre(&x.mn) == pre(&y.mn) {
                    if let Some(d) = member_tag(x, y, a.frame_reg.is_some(), b.frame_reg.is_some()) {
                        members.push(Member { k: -1, i: ia[0], j: jb[0], d });
                    }
                }
            }
        }
    }
    // only what no other finding explains: a false line here costs the reader the most
    let shifts: HashSet<i64> = biased.iter()
        .flat_map(|(_, t)| rx!(r"starts (\d+) byte").captures_iter(t).filter_map(|c| c[1].parse().ok()).collect::<Vec<i64>>()).collect();
    let mut recur: HashMap<(Option<i64>, Option<i64>), i64> = HashMap::new();
    for m in &members {
        if let (Some(p), Some(q)) = (mem_op(&a[m.i], a.frame_reg.is_some()), mem_op(&b[m.j], b.frame_reg.is_some())) {
            *recur.entry((dnum(&p.disp), dnum(&q.disp))).or_insert(0) += 1;
        }
    }
    let mut pos = pos_of.clone();
    for m in &members {
        if m.k < 0 {
            pos.insert(m.i, m.j);
        }
    }
    let (ca, cb) = (disp_counts(a), disp_counts(b));
    let mut members: Vec<Member> = members.into_iter().filter(|m| member_real(m, a, b, &pos, &shifts, &recur, &ca, &cb)).collect();
    members.sort_by_key(|m| (a[m.i].va.is_none(), a[m.i].va.unwrap_or(0)));
    let mut member_line = None;
    if !members.is_empty() {
        let h = |v: Option<i64>| v.map_or("?".to_string(), |v| format!("0x{:x}", v));
        let hx = |t: &str| {
            rx!(r"[\w.]+").replace_all(t, |c: &regex::Captures| {
                let w = &c[0];
                if w.len() >= 2 && w.bytes().all(|b| b.is_ascii_digit()) {
                    w.parse::<u64>().map_or(w.to_string(), |v| format!("{:#x}", v))
                } else {
                    w.to_string()
                }
            }).into_owned()
        };
        let other = members.iter().filter(|m| a[m.i].mn != b[m.j].mn && m.k >= 0).count() as i64;
        acc.add(Class::Values, other);
        let sites = members.iter().take(6).map(|m| {
            let (x, y) = (&a[m.i], &b[m.j]);
            let pre = |s: &str| if x.mn != y.mn { format!("{} ", s) } else { String::new() };
            format!("{} `{}{}` / {} `{}{}`", h(x.va), pre(&x.mn), hx(&m.d.0), h(y.va), pre(&y.mn), hx(&m.d.1))
        }).collect::<Vec<_>>().join("; ");
        let more = if members.len() > 6 { format!("; .. ({} more)", members.len() - 6) } else { String::new() };
        member_line = Some(format!("another member at {} paired site(s), original / draft: {}{}. The same instruction through the \
            same pointer with another displacement is usually a wrong field in the source (the neighbouring member, a struct laid \
            out 4 or 8 bytes off from there on); check these before any motion or register difference", members.len(), sites, more));
    }
    // a frame size difference moves every slot above it: one cause
    if acc.comp.get(&Class::FrameSize) != 0 && acc.comp.get(&Class::Slots) != 0 {
        let n = acc.comp.pop(&Class::Slots);
        acc.det.remove(&Class::Slots);
        acc.say(Class::FrameSize, format!("{} slot displacement(s) differ with it", n));
    }
    // an inverted branch reorders blocks: the moved instructions are its consequence
    if acc.comp.get(&Class::BlockOrder) != 0 && has_inverted(&acc) {
        for (c, cross) in [(Class::Values, &cross_values), (Class::Slots, &cross_slots)] {
            let vs: HashSet<&Vec<String>> = cross.iter().collect();
            let counts = Counter::of(cross.iter().cloned());
            if acc.comp.get(&c) != 0 && !vs.is_empty()
                && vs.iter().filter(|q| q.len() == 2).all(|q| counts.get(&vec![q[1].clone(), q[0].clone()]) != 0)
            {
                let n = acc.pop(c);
                acc.say(Class::BlockOrder, format!("{} {} pair(s) of the exchanged arms", n, c.name()));
            }
        }
        for c in [Class::IssueOrder, Class::Motion] {
            if acc.comp.get(&c) != 0 {
                let n = acc.pop(c);
                acc.say(Class::BlockOrder, format!("{} moved instruction(s) ({}) with it", n, c.name()));
            }
        }
    }
    // an inverted branch and nothing else: the draft does the opposite thing, unless two arms have one shape
    let arms_alike = |s: &Side, k: usize| {
        let arm = |q: Option<usize>| -> Vec<Vec<String>> {
            match q {
                Some(q) if q < s.len() => s[q..].iter().filter(|x| x.block == s[q].block && !is_jump(&x.mn)).map(|x| x.mid.clone()).collect(),
                _ => vec![],
            }
        };
        s[k].mn.starts_with('j') && !arm(Some(k + 1)).is_empty() && arm(Some(k + 1)) == arm(s[k].target)
    };
    let only_block = acc.comp.0.len() == 1 && acc.comp.0.contains_key(&Class::BlockOrder);
    if !inverted.is_empty() && !inverted.iter().any(|x| arms_alike(a, x.2))
        && !(!moved.is_empty() || !rest_miss.is_empty() || !rest_extra.is_empty() || loadswap > 0)
        && only_block && acc.comp.get(&Class::BlockOrder) == inverted.len() as i64
        && !(!subs.0.is_empty() && inverted.iter().any(|x| !x.0.starts_with('j')))
    {
        let n = acc.pop(Class::BlockOrder);
        acc.add(Class::Values, n);
        let w = |m: &str| cc_words(cond(m).map_or("", |c| c.1)).to_string();
        acc.det.insert(Class::Values, inverted.iter().take(4).map(|x| {
            format!("{}/{} (the opposite condition with the same blocks: {} against {})", x.0, x.1, w(&x.0), w(&x.1))
        }).collect());
    }
    // registers
    if !subs.0.is_empty() {
        let fd: HashSet<&str> = subs.0.keys().filter(|p| fam(&p.0) != fam(&p.1)).flat_map(|p| [fam(&p.0), fam(&p.1)]).collect();
        let sub = if fd.is_empty() {
            "mixed"
        } else if fd.iter().all(|f| f.starts_with("st(")) {
            "x87"
        } else if fd.iter().all(|f| f.starts_with("xmm")) {
            "xmm"
        } else if fd.iter().all(|f| ins::is_saved(x64, f)) {
            "callee-saved"
        } else if fd.iter().all(|f| ins::is_scratch(x64, f)) {
            "scratch"
        } else {
            "mixed"
        };
        acc.add(Class::Registers, subs.total());
        res.regs = Some(sub.into());
        let pairs_text: Vec<String> = subs.most_common().into_iter().take(6).map(|(p, n)| format!("{}->{} x{}", p.0, p.1, n)).collect();
        acc.say(Class::Registers, format!("{}: {}", sub, pairs_text.join(", ")));
        res.reg_pairs = Some(pairs_text);
    }
    if acc.comp.0.is_empty() {
        acc.add(Class::BlockOrder, 1);
        acc.say(Class::BlockOrder, "only jump targets or encodings differ");
    }
    res.components = Components(ORDER.iter().filter(|c| acc.comp.get(c) != 0).map(|c| (*c, acc.comp.get(c))).collect());
    let cls = ORDER.iter().copied().find(|c| acc.comp.get(c) != 0).unwrap_or(Class::BlockOrder);
    res.class = Some(cls);
    if cls == Class::Registers {
        res.sub = res.regs.clone();
    } else if cls == Class::OperandOrder {
        res.sub = Some(operand_sub(acc.det.get(&cls).map_or(&[][..], Vec::as_slice)).into());
    } else if cls == Class::Values && bias_n != 0 && acc.comp.get(&Class::Values) == bias_n {
        res.sub = Some("biased-pointer".into());
    }
    res.detail = ORDER.iter().filter(|c| acc.comp.get(c) != 0).filter_map(|c| {
        let d = acc.det.get(c).filter(|d| !d.is_empty())?;
        Some(format!("{}: {}", c.name(), d.iter().take(4).cloned().collect::<Vec<_>>().join("; ")))
    }).collect();
    if let Some(e) = eh_line(a, b) {
        res.detail.insert(0, e);
    }
    if !argdiff.is_empty() {
        // another number of pushed argument bytes at a call: a calling convention
        let num = |t: &str| pyint(t).unwrap_or(0);
        let h = |v: Option<i64>| v.map_or("?".to_string(), |v| format!("0x{:x}", v));
        let more = argdiff.iter().filter(|m| num(&m.3) > num(&m.2)).count();
        let who = if more * 2 >= argdiff.len() { "the draft pushes more" } else { "the original pushes more" };
        let sites = argdiff.iter().take(4)
            .map(|m| format!("after the call at {}: add esp, {} at {} / add esp, {} at {}", m.4, m.2, h(m.0), m.3, h(m.1)))
            .collect::<Vec<_>>().join("; ");
        res.detail.insert(0, format!("calls (arguments): {} call(s) pop another number of argument bytes ({}; this is not the \
            frame's size, which is the prologue's): {}. One argument more or fewer on the stack at a call to the same function means \
            the other side passes it in a register: a custom calling convention, which only a whole-program build makes (/GL + \
            /LTCG: a callee with its first argument in eax, a dead parameter dropped). Derive under it: `c2ltcg.py`, `c2force.py \
            SRC --func F --asm-vs ORIG.s --ltcg -- FLAGS`; each callee's convention read from the original: `ltcgstub.py callees \
            EXE VA`", argdiff.len(), who, sites));
    }
    if let Some(m) = member_line {
        res.detail.insert(0, format!("values (member): {}", m));
    }
    res
}

fn operand_sub(d: &[String]) -> &'static str {
    let t = d.join(" ");
    if t.contains("sib") {
        "sib"
    } else if t.contains("x87-reverse") || t.contains("fadd") || t.contains("fmul") {
        "x87"
    } else if t.contains("cmp") || t.contains("jcc") {
        "compare"
    } else {
        "commutative"
    }
}
