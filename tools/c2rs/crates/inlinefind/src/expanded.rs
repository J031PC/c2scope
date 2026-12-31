//! `expanded`, the other way round from a scan: helpers the original CALLS and the draft expands. From the original's
//! direct calls, the draft's object, and its /Ob0 object, which still calls everything the source names; a helper reached
//! only through another one the draft expands is said so.
use crate::cli::undecorate;
use crate::code::{decode, Obj, Op};
use crate::expr::Arena;
use crate::image::Img;
use crate::index::read_rows;
use crate::out::DraftOf;
use crate::sym::{s, Sym};
use std::collections::{HashMap, HashSet, VecDeque};

/// {function: (callee, how often) in the order of the code} of an object.
type Calls = HashMap<Sym, Vec<(Sym, usize)>>;

fn object_calls(path: &str) -> Result<Calls, String> {
    let o = Obj::open(path)?;
    Ok(o.fns.iter().map(|f| (f.0, o.called(f.0))).collect())
}

fn count(c: &[(Sym, usize)], n: Sym) -> usize {
    c.iter().find(|x| x.0 == n).map_or(0, |x| x.1)
}

struct Found {
    row: String,
    function: String,
    helper: String,
    at: String,
    size: u32,
    calls: usize,
    draft: usize,
    source: usize,
    through: String,
    all: usize,
    unit: String,
}

/// Write the list to `out`; the exit status: 3 when a row was not compared.
pub fn run(image: &str, functions: &str, drafts: &str, out: &str) -> Result<i32, String> {
    let img = Img::open(image)?;
    let read = |p: &str| std::fs::read(p).map(|b| String::from_utf8_lossy(&b).into_owned()).map_err(|e| format!("{p}: {e}"));
    let rows = read_rows(&read(functions)?).map_err(|e| format!("{functions}: {e}"))?;
    let name: HashMap<u32, &str> = rows.iter().filter(|r| !r.2.is_empty()).map(|r| (r.0 as u32, r.2.as_str())).collect();
    let size: HashMap<u32, u32> = rows.iter().map(|r| (r.0 as u32, r.1)).collect();
    // direct calls and jumps out of a function to another of the list, in the order of the code
    let calls = |lo: u32| -> Vec<(u32, usize)> {
        let Some(n) = size.get(&lo).copied() else { return vec![] };
        let mut c: Vec<(u32, usize)> = vec![];
        let mut ar = Arena::new();
        let code = img.read(lo, n as usize);
        for i in decode(&mut ar, &code, lo, img.arch, &HashMap::new()).iter() {
            let (s::CALL | s::JMP, Some(Op::I(Some(t)))) = (i.mn, i.ops.first()) else { continue };
            let Some(t) = ar.as_c(*t) else { continue };
            if !(lo..lo.saturating_add(n)).contains(&t) && size.contains_key(&t) {
                match c.iter_mut().find(|x| x.0 == t) {
                    Some(x) => x.1 += 1,
                    None => c.push((t, 1)),
                }
            }
        }
        c
    };
    let mut every: HashMap<u32, usize> = HashMap::new();
    for va in size.keys() {
        for (t, n) in calls(*va) {
            *every.entry(t).or_default() += n;
        }
    }
    let mut objects: HashMap<String, Calls> = HashMap::new();
    let (mut found, mut left) = (vec![], vec![]);
    let mut total = 0;
    for (line, ln) in read(drafts)?.lines().enumerate().filter(|l| !l.1.trim().is_empty()) {
        let d: DraftOf = serde_json::from_str(ln).map_err(|e| format!("{drafts}: line {}: {e}", line + 1))?;
        total += 1;
        let va = u64::from_str_radix(d.va.trim_start_matches("0x"), 16).map_err(|_| format!("{drafts}: line {}: {} is not an address", line + 1, d.va))? as u32;
        let func = d.func.as_deref().map(Sym::new);
        let mut got = |path: &Option<String>| -> Result<(String, Sym), String> {
            let p = path.clone().ok_or("no object")?;
            if !objects.contains_key(&p) {
                objects.insert(p.clone(), object_calls(&p)?);
            }
            let f = func.ok_or("no function")?;
            if !objects[&p].contains_key(&f) {
                return Err(format!("{p} has no {}", f.as_str()));
            }
            Ok((p, f))
        };
        let (o2, ob0) = match got(&d.obj).and_then(|a| Ok((a, got(&d.ob0)?))) {
            Ok(x) => x,
            Err(e) => {
                left.push((d.va.clone(), d.unit.clone().unwrap_or_default(), d.error.clone().filter(|e| !e.is_empty()).unwrap_or(e)));
                continue;
            }
        };
        let func = o2.1;
        let (o2, ob0) = (&objects[&o2.0], &objects[&ob0.0]);
        let (own, src) = (&o2[&func], &ob0[&func]);
        for (t, n) in calls(va) {
            let Some(x) = name.get(&t).map(|x| Sym::new(x)) else { continue };
            let (have, named) = (count(own, x), count(src, x));
            // every call the source has is a call: it has fewer, nothing was expanded
            if have >= n || named <= have && named > 0 {
                continue;
            }
            let (mut seen, mut todo) = (HashSet::from([func]), VecDeque::from([(func, None::<Sym>)]));
            let mut via = None;
            while let (None, Some((f, first))) = (via, todo.pop_front()) {
                // through helpers the draft expands as well
                for (y, _) in ob0.get(&f).into_iter().flatten() {
                    if *y == x {
                        via = Some(first);
                        break;
                    }
                    if !seen.contains(y) && count(own, *y) == 0 && ob0.contains_key(y) {
                        seen.insert(*y);
                        todo.push_back((*y, first.or(Some(*y))));
                    }
                }
            }
            if let Some(via) = via {
                found.push(Found {
                    row: d.va.clone(),
                    function: undecorate(func.as_str()),
                    helper: undecorate(x.as_str()),
                    at: format!("{t:x}"),
                    size: size[&t],
                    calls: n,
                    draft: have,
                    source: named,
                    through: via.map_or(String::new(), |v| undecorate(v.as_str())),
                    all: every.get(&t).copied().unwrap_or(0),
                    unit: d.unit.clone().unwrap_or_default(),
                });
            }
        }
    }
    let mut by: HashMap<String, usize> = HashMap::new();
    found.iter().for_each(|r| *by.entry(r.at.clone()).or_default() += 1);
    found.sort_by(|a, b| by[&b.at].cmp(&by[&a.at]).then_with(|| (&a.at, &a.row).cmp(&(&b.at, &b.row))));
    let places: HashSet<&str> = found.iter().map(|r| r.row.as_str()).collect();
    let mut t = format!(
        "# Helpers the original calls and the draft expands\n\nMade by c2scope `inlinefind.py expanded`: {} places in {} of {total} rows, {} helpers. Ordered by \
         how many rows the helper stands in: one that is a call everywhere in the original was not visible there, or not inline.\n\n",
        found.len(),
        places.len(),
        by.len()
    );
    for x in &left {
        t += &format!("- not compared: {} {}: {}\n", x.0, x.1, x.2);
    }
    t += &format!("\n| helper | bytes | calls in the whole image | row | function | original calls it | draft calls it | the source names it | through | unit |\n|{}\n", "---|".repeat(10));
    for r in &found {
        t += &format!(
            "| {} (0x{}) | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            r.helper, r.at, r.size, r.all, r.row, r.function, r.calls, r.draft, r.source, r.through, r.unit
        );
    }
    std::fs::write(out, t).map_err(|e| format!("{out}: {e}"))?;
    println!("{out}: {} places in {} rows, {} helpers; {} rows not compared", found.len(), places.len(), by.len(), left.len());
    Ok(if left.is_empty() { 0 } else { 3 })
}
