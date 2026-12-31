//! The command line of tools/neartriage.py.
use crate::cases;
use crate::facts::{first_tag, frame_facts, frame_lines};
use crate::ins::{is_table_jump, rx};
use crate::listing::Listing;
use crate::next::{with_build, Ctx, Target};
use crate::read::{self, Image, Want};
use crate::regions::{self, Cut};
use crate::result::{CaseOrder, Class, Components, Res, Truth};
use crate::{show, sides, summary, triage};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// How a run ends: a usage error (exit 2), or a message (exit 1).
pub enum Fail {
    Usage(String),
    Error(String),
}

impl From<String> for Fail {
    fn from(s: String) -> Fail {
        Fail::Error(s)
    }
}

const USAGE: &str = "usage: neartriage.py ORIG DRAFT [--func F] [--src SRC] [--json OUT] [-v] [-- FLAGS]
       neartriage.py --image EXE --va VA --size N [--cold VA:SIZE,..] DRAFT [--func F] [...]
       neartriage.py ORIG DRAFT --by-case [--image EXE] [...]          one row per switch case (big switch functions)
       neartriage.py ORIG DRAFT --regions [--min-lines N] [--top K] [--cut calls|branches|all] [--every K]
                                                                       region by region: counts, opcodes, differing blocks
       neartriage.py ORIG DRAFT --regions --region K                   one region in full, side by side, masked compare
       neartriage.py listing OBJ [--func F] [-o OUT.s]                 an object's function as `VA mnemonic operands`,
                                                                       relocation names in place
       neartriage.py listing SNIPPET.cpp --func F [--c2 BUILD] -- FLAGS   the same after compiling it: try a shape
       neartriage.py batch DIR|MANIFEST.jsonl [--json OUT] [--rows] [-v]
       neartriage.py perturb ORIG.s KIND [--seed S] [-o OUT.s]       a synthetic near miss of a known class
       (any form: --c2 BUILD; x64 is --c2 17.00)";

#[derive(Default)]
struct Args {
    pos: Vec<String>,
    opts: std::collections::HashMap<&'static str, String>,
    flags: HashSet<&'static str>,
}

impl Args {
    /// valued: options that take a value; switches: those that do not. A unique prefix of a long option names it.
    fn parse(argv: &[String], valued: &[&'static str], switches: &[&'static str]) -> Result<Args, Fail> {
        let mut a = Args::default();
        let mut it = argv.iter();
        let mut only_pos = false;
        while let Some(x) = it.next() {
            if only_pos || !x.starts_with('-') || x.len() < 2 || crate::util::is_num(x) {
                a.pos.push(x.clone());
                continue;
            }
            if x == "--" {
                only_pos = true;
                continue;
            }
            if x == "-h" || x == "--help" {
                println!("{}\n\ndocs/c2/neartriage.md", USAGE);
                std::process::exit(0);
            }
            let (name, mut value) = match x.split_once('=') {
                Some((n, v)) if x.starts_with("--") => (n, Some(v.to_string())),
                _ if x.starts_with("-o") && !x.starts_with("--") && x.len() > 2 => ("-o", Some(x[2..].to_string())),
                _ => (x.as_str(), None),
            };
            let all: Vec<&'static str> = valued.iter().chain(switches).copied().collect();
            let found = all.iter().copied().find(|o| *o == name).or_else(|| {
                let m: Vec<&'static str> = all.iter().copied().filter(|o| name.starts_with("--") && o.starts_with(name)).collect();
                (m.len() == 1).then(|| m[0])
            });
            let Some(o) = found else { return Err(Fail::Usage(format!("unrecognized arguments: {}", x))) };
            if valued.contains(&o) {
                if value.is_none() {
                    value = it.next().cloned();
                }
                let v = value.ok_or_else(|| Fail::Usage(format!("argument {}: expected one argument", o)))?;
                a.opts.insert(o, v);
            } else {
                a.flags.insert(o);
            }
        }
        Ok(a)
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.opts.get(k).map(String::as_str)
    }
    fn int(&self, k: &str, default: i64) -> Result<i64, Fail> {
        match self.get(k) {
            None => Ok(default),
            Some(v) => v.trim().parse().map_err(|_| Fail::Usage(format!("argument {}: invalid int value: {}", k, v))),
        }
    }
}

/// shlex.join: every flag of the `next:` commands, quoted where the shell needs it.
fn shlex_quote(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c)) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }
}

fn parse_hex(t: &str) -> Result<i64, Fail> {
    let t = t.trim();
    let b = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    u64::from_str_radix(b, 16).map(|v| v as i64).map_err(|_| Fail::Error(format!("neartriage: {} is not a hex address", t)))
}

fn parse_size(t: &str) -> Result<usize, Fail> {
    crate::util::pyint(t).filter(|v| *v >= 0 && !t.trim().is_empty()).map(|v| v as usize)
        .ok_or_else(|| Fail::Error(format!("neartriage: {} is not a size", t)))
}

/// [(va, size)] of `VA:SIZE[,VA:SIZE ..]`.
pub fn parse_cold(text: &str) -> Result<Vec<(i64, usize)>, String> {
    text.replace(',', " ").split_whitespace().map(|x| {
        let m = rx!(r"\A(?:0x)?([0-9a-fA-F]+):(0x[0-9a-fA-F]+|\d+)\z").captures(x)
            .ok_or_else(|| format!("neartriage: --cold wants VA:SIZE[,VA:SIZE ..], not {}", x))?;
        let va = u64::from_str_radix(&m[1], 16).map_err(|e| e.to_string())? as i64;
        Ok((va, crate::util::pyint(&m[2]).unwrap_or(0) as usize))
    }).collect()
}

fn base_name(p: &str) -> String {
    std::path::Path::new(p).file_name().map_or(String::new(), |n| n.to_string_lossy().into_owned())
}

/// json.dump(v, indent=1, sort_keys=True).
fn write_json<T: Serialize>(path: &str, v: &T) -> Result<(), Fail> {
    let v = serde_json::to_value(v).map_err(|e| e.to_string())?;
    let mut out = vec![];
    let mut ser = serde_json::Serializer::with_formatter(&mut out, serde_json::ser::PrettyFormatter::with_indent(b" "));
    v.serialize(&mut ser).map_err(|e| e.to_string())?;
    std::fs::write(path, out).map_err(|e| Fail::Error(format!("{}: {}", path, e)))
}

fn python() -> String {
    std::env::var("C2SCOPE_PYTHON").unwrap_or_else(|_| if cfg!(windows) { "python".into() } else { "python3".into() })
}

fn tools_dir() -> std::path::PathBuf {
    c2core::repo_root().unwrap_or_default().join("tools")
}

/// What the original's callers do with eax against the draft's declaration (tools/rettype.py).
fn rettype_hint(image: &str, va: i64, size: usize, func: &str) -> Option<String> {
    let code = "import sys; sys.path.insert(0, sys.argv[1]); import rettype; \
                print(rettype.hint(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5] or None) or '')";
    let r = std::process::Command::new(python()).arg("-c").arg(code).arg(tools_dir()).arg(image).arg(va.to_string()).arg(size.to_string())
        .arg(func).output().ok()?;
    let t = String::from_utf8_lossy(&r.stdout).trim().to_string();
    (r.status.success() && !t.is_empty()).then_some(t)
}

/// What the by-case walk says about a function with a jump table.
pub struct CaseCheck {
    pub order: CaseOrder,
    /// the case head addresses of the original and of the draft
    pub heads: (HashSet<i64>, HashSet<i64>),
}

pub fn case_check(x64: bool, orig: &Listing, draft: &Listing, read: Option<cases::Read>) -> Option<CaseCheck> {
    let (a, b) = sides(x64, orig, draft);
    if !(is_table_jump(x64, &a) || is_table_jump(x64, &b)) {
        return None;
    }
    let got = cases::rows(x64, orig, draft, read);
    let mut o = CaseOrder { order: None, draft_order: None, unread: None };
    for x in &got.notes {
        if let Some(m) = rx!(r"(?s)laid out in another order.*\n    original: (.*)\n    draft:    (.*)\n").captures(x) {
            if o.order.is_none() {
                o.order = Some(m[1].to_string());
                o.draft_order = Some(m[2].to_string());
            }
        }
        if x.contains("layout per instance") && x.contains("instance(s) differ") && o.order.is_none() {
            for c in rx!(r"(?m)^    switch (\d+): (.*) / (.*)$").captures_iter(x) {
                if c[2] != c[3] {
                    // one source switch several times: the first instance that differs
                    o.order = Some(format!("{} in switch {} (one source switch instantiated several times, each with its own layout in \
                        the original: not the order of the labels)", &c[2], &c[1]));
                    o.draft_order = Some(c[3].to_string());
                    break;
                }
            }
        }
    }
    if o.order.is_none() {
        let why: Vec<&str> = got.notes.iter()
            .filter(|x| x.contains("is not known") || x.contains("outside the listing") || x.contains("no counterpart")).map(String::as_str).collect();
        if !why.is_empty() || got.switches == 0 {
            o.unread = Some(if why.is_empty() { "no switch was found on both sides".to_string() } else { why.join("; ") });
        }
    }
    let heads = (cases::head_addrs(x64, orig, read), cases::head_addrs(x64, draft, None));
    Some(CaseCheck { order: o, heads })
}

const PAIRED_SITE: [&str; 2] = ["calls (arguments)", "values (member)"];

struct Where<'a> {
    orig: &'a str,
    draft: &'a str,
    image: Option<&'a str>,
    build: Option<String>,
}

/// The verdict of a function whose case bodies lie in another order (or whose instructions pair in place under 75%):
/// the order first, the findings that pair single sites left out, the next step the by-case comparison.
fn distrust_sites(r: &mut Res, cc: Option<&CaseOrder>, share: f64, ctx: &Where) {
    let low = share < 0.75;
    let order = cc.and_then(|c| c.order.as_deref());
    if let (Some(unread), None) = (cc.and_then(|c| c.unread.as_deref()), order) {
        let tail = if ctx.image.is_some() {
            ""
        } else {
            ", and every line below may be unreliable: give `--image EXE` next to ORIG (the tables are read from it), or `#table` lines"
        };
        r.frame.get_or_insert_with(Vec::new).insert(0, format!("switch: the function has a jump table and the order of its case bodies \
            was not checked: {}. Until it is, findings that pair single sites may pair two different cases{}", unread, tail));
    }
    if order.is_none() && !low {
        return;
    }
    if let Some(order) = order {
        let image = ctx.image.map_or(String::new(), |i| format!(" --image {}", shlex_quote(i)));
        let mut cmd = format!("uv run tools/neartriage.py {} {} --by-case{} -v", shlex_quote(ctx.orig), shlex_quote(ctx.draft), image);
        if let Some(b) = &ctx.build {
            cmd = with_build(&cmd, b);
        }
        let draft_order = cc.and_then(|c| c.draft_order.as_deref()).unwrap_or("None");
        let advice = if order.contains("instantiated several times") {
            "Reordering the `case` labels does not give it (the other instances have the labels' order): look at what differs around \
             that instance, the code inlined there and the constants its caller passes"
        } else {
            "The compiler emits the bodies in the order of the `case` labels in the source: reorder them first"
        };
        r.frame.get_or_insert_with(Vec::new).insert(0, format!("case bodies in another order: the original's order is {} (the draft's: \
            {}). {}; every whole-function figure below pairs code of different cases until then. next: {}", order, draft_order, advice, cmd));
        r.next = Some(cmd + "   (one row per case, paired by value; then `--regions` for what is left)");
    }
    let gone: Vec<String> = r.detail.iter().filter(|d| PAIRED_SITE.iter().any(|p| d.starts_with(p))).cloned().collect();
    if !gone.is_empty() {
        r.detail.retain(|d| !PAIRED_SITE.iter().any(|p| d.starts_with(p)));
        let names = gone.iter().map(|d| format!("`{}`", d.split(':').next().unwrap_or(""))).collect::<Vec<_>>().join(", ");
        let until = if order.is_some() {
            "until the case order agrees".to_string()
        } else {
            format!("while only {:.0}% of the original's instructions pair in place (`--regions`)", 100.0 * share)
        };
        r.detail.insert(0, format!("left out: {}: findings that pair single sites are unreliable {}", names, until));
    }
}

// ---- batch ----

#[derive(Deserialize, Default)]
#[serde(default)]
struct Manifest {
    name: Option<String>,
    orig: Option<String>,
    draft: Option<String>,
    func: Option<String>,
    src: Option<String>,
    flags: Option<String>,
    truth: Option<Truth>,
    image: Option<String>,
    va: Option<serde_json::Value>,
    size: Option<serde_json::Value>,
    cold: Option<String>,
}

fn manifest_rows(path: &str) -> Result<Vec<Result<Manifest, String>>, String> {
    let exts = [".s", ".asm", ".cod", ".obj"];
    let p = std::path::Path::new(path);
    if !p.is_dir() {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path, e))?;
        return text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty() && !l.starts_with('#'))
            .map(|(n, l)| serde_json::from_str(l).map(Ok).map_err(|e| format!("{}: line {}: {}", path, n + 1, e))).collect();
    }
    let mut names: Vec<String> = std::fs::read_dir(p).map_err(|e| format!("{}: {}", path, e))?
        .filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    let join = |a: &std::path::Path, b: &str| a.join(b).to_string_lossy().into_owned();
    let mut rows = vec![];
    let mut seen = HashSet::new();
    for f in names {
        let q = p.join(&f);
        if q.is_dir() && q.join("orig.s").exists() {
            if let Some(d) = exts.iter().map(|e| join(&q, &format!("draft{}", e))).find(|d| std::path::Path::new(d).exists()) {
                rows.push(Ok(Manifest { name: Some(f.clone()), orig: Some(join(&q, "orig.s")), draft: Some(d), ..Manifest::default() }));
            }
        }
        if let Some(stem) = f.strip_suffix(".orig.s").filter(|s| !s.is_empty() && !seen.contains(*s)) {
            if let Some(d) = exts.iter().map(|e| join(p, &format!("{}.draft{}", stem, e))).find(|d| std::path::Path::new(d).exists()) {
                seen.insert(stem.to_string());
                rows.push(Ok(Manifest { name: Some(stem.to_string()), orig: Some(q.to_string_lossy().into_owned()), draft: Some(d), ..Manifest::default() }));
            }
        }
    }
    Ok(rows)
}

fn try_row(t: &Target, row: &Manifest, flags: Option<&str>) -> Result<Res, Fail> {
    let draft_path = row.draft.as_deref().ok_or_else(|| Fail::Error("the row has no draft".into()))?;
    let text = |v: &Option<serde_json::Value>| v.as_ref().map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string));
    let orig = match &row.image {
        Some(image) => {
            let va = parse_hex(&text(&row.va).unwrap_or_default())?;
            let size = parse_size(&text(&row.size).unwrap_or_default())?;
            read::read_image(t.x64, image, va, size, &parse_cold(row.cold.as_deref().unwrap_or(""))?)?
        }
        None => read::read_orig(t.x64, row.orig.as_deref().ok_or_else(|| Fail::Error("the row has no orig".into()))?, row.func.as_deref())?,
    };
    let (draft, f) = read::read_draft(t.x64, draft_path, &Want { func: row.func.as_deref(), va: orig.va0, osize: None, strict: false })?;
    let ctx = Ctx {
        src: row.src.clone(),
        func: row.func.clone().or(f),
        orig: row.orig.clone(),
        draft: Some(draft_path.to_string()),
        flags: row.flags.clone().filter(|f| !f.is_empty()).or_else(|| flags.map(str::to_string)),
    };
    Ok(triage(t, &orig, &draft, &ctx))
}

fn batch(t: &Target, argv: &[String], flags: Option<&str>) -> Result<i32, Fail> {
    let a = Args::parse(argv, &["--json"], &["--rows", "-v"])?;
    let [what] = a.pos.as_slice() else { return Err(Fail::Usage("batch: give DIR or MANIFEST.jsonl".into())) };
    let mut rows: Vec<Res> = manifest_rows(what)?.into_iter().map(|row| {
        let row = match row {
            Ok(r) => r,
            Err(e) => return Err(Fail::Error(e)),
        };
        // one unreadable row never stops a batch
        let mut r = try_row(t, &row, flags).unwrap_or_else(|e| {
            let msg = match e {
                Fail::Usage(m) | Fail::Error(m) => m,
            };
            Res { class: Some(Class::Error), components: Components::default(), detail: vec![msg], next: Some(String::new()), ..Res::default() }
        });
        r.name = Some(row.name.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| base_name(row.draft.as_deref().unwrap_or("?"))));
        r.truth = row.truth.clone();
        Ok(r)
    }).collect::<Result<_, _>>()?;
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    if a.flags.contains("--rows") || a.flags.contains("-v") {
        for r in &rows {
            show(r.name.as_deref().unwrap_or(""), r, a.flags.contains("-v"));
        }
    }
    summary(&rows);
    if let Some(j) = a.get("--json") {
        write_json(j, &rows)?;
    }
    Ok(0)
}

fn perturb_cmd(argv: &[String]) -> Result<i32, Fail> {
    let a = Args::parse(argv, &["--seed", "-o"], &[])?;
    let [orig, kind] = a.pos.as_slice() else { return Err(Fail::Usage("perturb: give ORIG.s KIND".into())) };
    let text = std::fs::read(orig).map_err(|e| format!("{}: {}", orig, e))?;
    let rows = crate::perturb::parse_s(&String::from_utf8_lossy(&text));
    let mut rng = crate::perturb::Rng(a.int("--seed", 0)? as u64);
    let got = crate::perturb::perturb(&rows, kind, &mut rng).map_err(Fail::Usage)?;
    let Some(text) = got else {
        eprintln!("perturb: {} has no site for {}", orig, kind);
        return Ok(2);
    };
    match a.get("-o") {
        Some(o) => std::fs::write(o, text).map_err(|e| format!("{}: {}", o, e))?,
        None => print!("{}", text),
    }
    Ok(0)
}

fn listing_cmd(t: &Target, argv: &[String], flags: &[String]) -> Result<i32, Fail> {
    let a = Args::parse(argv, &["--func", "-o"], &[])?;
    let [obj] = a.pos.as_slice() else { return Err(Fail::Usage("listing: give OBJ or SOURCE".into())) };
    let mut obj = obj.clone();
    let low = obj.to_lowercase();
    if [".c", ".cpp", ".cc", ".cxx"].iter().any(|e| low.ends_with(e)) {
        let dir = std::env::temp_dir().join(format!("ntlist_{}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let stem = std::path::Path::new(&obj).file_stem().map_or(String::new(), |s| s.to_string_lossy().into_owned());
        let out = dir.join(format!("{}.obj", stem)).to_string_lossy().into_owned();
        let src = std::path::absolute(&obj).map_err(|e| e.to_string())?;
        let used: Vec<String> = if flags.is_empty() { vec!["/O2".into()] } else { flags.to_vec() };
        let mut cmd = std::process::Command::new(python());
        cmd.arg(tools_dir().join("msvc.py")).args(["cl", "/nologo", "/c"]).args(&used).arg(format!("/Fo{}", out)).arg(src);
        if t.table {
            cmd.env("C2_BUILD", &t.name);
        }
        let r = cmd.output().map_err(|e| format!("cannot run msvc.py: {}", e))?;
        if !std::path::Path::new(&out).exists() {
            let tail = |b: &[u8], n: usize| {
                let s = String::from_utf8_lossy(b).into_owned();
                let skip = s.chars().count().saturating_sub(n);
                s.chars().skip(skip).collect::<String>()
            };
            eprint!("{}{}", tail(&r.stdout, 3000), tail(&r.stderr, 1000));
            eprintln!("neartriage listing: the compile failed (cl {}; flags {})",
                if t.table { t.name.clone() } else { "14.00, the default: --c2 BUILD for another".to_string() }, used.join(" "));
            return Ok(2);
        }
        obj = out;
    }
    let func = a.get("--func");
    let multi = func.is_some_and(|f| f == "all" || f.contains(['|', '*', '^', '(', '[', '\\']));
    let (text, what) = if multi {
        let f = func.unwrap_or("");
        let pat = regex::Regex::new(if f == "all" { "" } else { f }).map_err(|e| Fail::Usage(format!("--func {}: not a regular expression ({})", f, e)))?;
        let names: Vec<String> = crate::coff::Object::open(&obj)?.functions.iter().filter(|x| pat.is_match(&x.name)).map(|x| x.name.clone()).collect();
        if names.is_empty() {
            eprintln!("neartriage listing: no function of {} matches {}", obj, f);
            return Ok(2);
        }
        let mut parts = vec![];
        for n in &names {
            let (lines, name) = read::obj_listing(t.x64, &obj, Some(n))?;
            parts.push(format!("; {}\n{}", name, lines.iter().map(|x| format!("{}\n", x)).collect::<String>()));
        }
        (parts.join("\n"), format!("{} function(s)", names.len()))
    } else {
        let (lines, name) = read::obj_listing(t.x64, &obj, func)?;
        (lines.iter().map(|x| format!("{}\n", x)).collect(), format!("{}, {} instruction(s)", name, lines.len()))
    };
    match a.get("-o") {
        Some(o) => {
            std::fs::write(o, text).map_err(|e| format!("{}: {}", o, e))?;
            eprintln!("neartriage: {} -> {}", what, o);
        }
        None => print!("{}", text),
    }
    Ok(0)
}

fn run_main(argv: &[String]) -> Result<i32, Fail> {
    let mut argv = argv.to_vec();
    let mut flag_args = vec![];
    let mut flags = None;
    if let Some(k) = argv.iter().position(|x| x == "--") {
        flag_args = argv.split_off(k)[1..].to_vec();
        flags = Some(flag_args.iter().map(|x| shlex_quote(x)).collect::<Vec<_>>().join(" "));
    }
    let mut build = None;
    let mut k = 0;
    while k < argv.len() {
        if argv[k] == "--c2" && k + 1 < argv.len() {
            build = Some(argv.remove(k + 1));
            argv.remove(k);
        } else if let Some(v) = argv[k].strip_prefix("--c2=") {
            build = Some(v.to_string());
            argv.remove(k);
        } else {
            k += 1;
        }
    }
    argv.retain(|x| x != "--allow-local");
    let t = Target::select(build.as_deref());
    let flags = flags.as_deref().filter(|f| !f.is_empty());
    match argv.first().map(String::as_str) {
        Some("batch") => return batch(&t, &argv[1..], flags),
        Some("perturb") => return perturb_cmd(&argv[1..]),
        Some("listing") => return listing_cmd(&t, &argv[1..], &flag_args),
        Some("api") => return crate::api::run(),
        _ => {}
    }
    let x64 = t.x64;
    let a = Args::parse(&argv, &["--image", "--cold", "--cut", "--every", "--region", "--min-lines", "--top", "--va", "--size", "--func",
        "--src", "--json"], &["--by-case", "--regions", "-v"])?;
    if a.pos.is_empty() {
        return Err(Fail::Usage("the following arguments are required: files".into()));
    }
    let cut = match a.get("--cut") {
        None | Some("all") => Cut::All,
        Some("calls") => Cut::Calls,
        Some("branches") => Cut::Branches,
        Some(v) => return Err(Fail::Usage(format!("argument --cut: invalid choice: {}", v))),
    };
    let every = a.int("--every", 1)?;
    let region = a.get("--region").map(|_| a.int("--region", 0)).transpose()?;
    let min_lines = a.int("--min-lines", 3)?.max(0) as usize;
    let top = a.int("--top", 30)?;
    let (image, va, size) = (a.get("--image"), a.get("--va"), a.get("--size"));
    let func = a.get("--func");
    let (orig_path, draft, orig) = if image.is_some() && a.pos.len() == 1 {
        let (Some(va), Some(size)) = (va, size) else { return Err(Fail::Usage("--image needs --va, --size and one DRAFT".into())) };
        let o = read::read_image(x64, image.unwrap_or(""), parse_hex(va)?, parse_size(size)?, &parse_cold(a.get("--cold").unwrap_or(""))?)?;
        (None, a.pos[0].clone(), o)
    } else {
        if a.pos.len() != 2 {
            return Err(Fail::Usage("give ORIG DRAFT".into()));
        }
        if a.get("--cold").is_some() {
            return Err(Fail::Usage("--cold goes with --image, one DRAFT, --va and --size".into()));
        }
        let o = read::read_orig(x64, &a.pos[0], func)?;
        (Some(a.pos[0].clone()), a.pos[1].clone(), o)
    };
    let osize = orig.addrs.as_ref().filter(|v| v.len() > 1).map(|v| v[v.len() - 1] - v[0] + 1);
    let (lst, f) = read::read_draft(x64, &draft, &Want { func, va: orig.va0, osize, strict: true })?;
    let dname = base_name(&draft);
    if let Some(f) = f.as_ref().filter(|f| !f.is_empty()) {
        let line = format!("{:<24} draft function: {}", dname, f);
        if func.is_none_or(str::is_empty) {
            println!("{}", line);
        } else {
            eprintln!("{}", line);
        }
        for n in lst.notes.iter().filter(|x| x.starts_with("draft function ")) {
            println!("{:<24} note: {}", dname, n);
        }
    }
    let ctx = Ctx {
        src: a.get("--src").map(str::to_string),
        func: func.map(str::to_string).or(f.clone()),
        orig: Some(orig_path.clone().unwrap_or_else(|| "orig.s".into())),
        draft: Some(draft.clone()),
        flags: flags.map(str::to_string),
    };
    // the image for tables and constants next to ORIG, when it can be read
    let img = image.map(Image::open);
    let need_image = |img: &Option<Result<Image, String>>| -> Result<(), Fail> {
        match img {
            Some(Err(e)) => Err(Fail::Error(e.clone())),
            _ => Ok(()),
        }
    };
    let image_read = img.as_ref().and_then(|r| r.as_ref().ok()).map(|i| move |v: i64, n: usize| i.read(v, n));
    let read: Option<cases::Read> = image_read.as_ref().map(|r| r as cases::Read);
    if a.flags.contains("--by-case") {
        need_image(&img)?;
        let (rows, notes, n) = cases::run(&t, &orig, &lst, &ctx, read);
        let mut all: Vec<String> = frame_lines(&frame_facts(x64, &orig), &frame_facts(x64, &lst)).iter().map(|x| first_tag(x)).collect();
        all.extend([&orig, &lst].iter().flat_map(|y| y.dropped.iter().chain(y.notes.iter())).filter(|x| !x.is_empty()).cloned());
        all.extend(notes);
        if n == 0 {
            all.push("no switch found on both sides: the row is the function in walk order".into());
        }
        cases::show(&rows, &all, a.flags.contains("-v"));
        if let Some(j) = a.get("--json") {
            #[derive(Serialize)]
            struct Out<'a> {
                rows: &'a [Res],
                notes: &'a [String],
            }
            write_json(j, &Out { rows: &rows, notes: &all })?;
        }
        return Ok(0);
    }
    if a.flags.contains("--regions") || region.is_some() {
        let (sa, sb) = sides(x64, &orig, &lst);
        if region.is_none() {
            for d in frame_lines(&frame_facts(x64, &orig), &frame_facts(x64, &lst)) {
                println!("{:<24} {}", dname, first_tag(&d));
            }
        }
        let mut rr = regions::regions(&sa, &sb, min_lines, cut, every);
        let cc = if img.as_ref().is_some_and(Result::is_err) { None } else { case_check(x64, &orig, &lst, read) };
        rr.cases = Some(cc.as_ref().map(|c| c.order.clone()));
        if let Some(cc) = &cc {
            let (ho, hd) = &cc.heads;
            for m in &mut rr.moved {
                let inside = |sp: &[Option<i64>; 2], hs: &HashSet<i64>| match sp {
                    [Some(lo), Some(hi)] => hs.iter().any(|h| lo <= h && h <= hi),
                    _ => false,
                };
                m.case_body = Some(cc.order.order.is_some() || inside(&m.orig_span, ho) || inside(&m.draft_span, hd));
            }
            if let Some(o) = &cc.order.order {
                println!("{:<24} case bodies in another order: the original's order is {} (the draft's: {}): `--by-case` pairs the cases \
                    by value", dname, o, cc.order.draft_order.as_deref().unwrap_or("None"));
            } else if let Some(u) = &cc.order.unread {
                println!("{:<24} switch: the order of the case bodies was not checked: {}", dname, u);
            }
        }
        if let Some(k) = region {
            let mut lines = regions::region_full(&sa, &sb, &rr, k);
            if let Some(read) = read.filter(|_| !x64) {
                let co = regions::const_values(&orig, read);
                let diffs = regions::const_diffs(&sa, &sb, &rr.pairs, &co, &regions::draft_const_values(&lst));
                lines = regions::annotate_consts(lines, &co, &diffs);
            }
            println!("{}", lines.join("\n"));
            return Ok(0);
        }
        regions::show_regions(&rr, top, min_lines);
        println!("\none region in full, side by side: --regions --region K");
        if let Some(j) = a.get("--json") {
            write_json(j, &rr)?;
        }
        return Ok(0);
    }
    let mut r = triage(&t, &orig, &lst, &ctx);
    r.name = Some(dname.clone());
    if r.cls() != Class::Match && !x64 {
        // a switch: the case order first; paired-site findings only when sound
        match &img {
            Some(Err(e)) => r.note(None, format!("the case-order / in-place check failed ({})", e)),
            _ => {
                let cc = case_check(x64, &orig, &lst, read);
                let (sa, sb) = sides(x64, &orig, &lst);
                let share = regions::regions(&sa, &sb, min_lines, cut, every).in_place_share;
                let order = cc.map(|c| c.order);
                distrust_sites(&mut r, order.as_ref(), share, &Where {
                    orig: ctx.orig.as_deref().unwrap_or("orig.s"),
                    draft: &draft,
                    image,
                    build: t.table.then(|| t.cli_name()),
                });
                r.case_order = Some(order);
                r.in_place_share = Some(share);
            }
        }
    }
    if let Some(read) = read.filter(|_| !x64) {
        // paired float constants that are another number in the draft: the keys mask both as `[A]`
        let (sa, sb) = sides(x64, &orig, &lst);
        let pairs = regions::regions(&sa, &sb, min_lines, cut, every).pairs;
        let cdf = regions::const_diffs(&sa, &sb, &pairs, &regions::const_values(&orig, read), &regions::draft_const_values(&lst));
        if !cdf.is_empty() {
            let list = cdf.iter().take(6).map(|d| format!("0x{:x} {} / {} {}", d.0.unwrap_or(0), crate::util::fmt_g(d.2, 9),
                d.1.map_or("?".to_string(), |v| format!("0x{:x}", v)), crate::util::fmt_g(d.3, 9))).collect::<Vec<_>>().join("; ");
            r.note(Some(0), format!("values: {} paired instruction(s) read another float constant than the original's (original / draft): {}",
                cdf.len(), list));
            r.const_diffs = Some(cdf);
        }
    }
    if let (Some(image), Some(va), Some(size)) = (image, va, size) {
        if !x64 && r.cls() != Class::Match {
            need_image(&img)?;
            if let Some(h) = rettype_hint(image, parse_hex(va)?, parse_size(size)?, f.as_deref().unwrap_or("")) {
                r.note(None, h);
            }
        }
    }
    show(&dname, &r, true);
    if let Some(j) = a.get("--json") {
        write_json(j, &r)?;
    }
    Ok(0)
}

pub fn run(argv: Vec<String>) -> i32 {
    match run_main(&argv) {
        Ok(rc) => rc,
        Err(Fail::Usage(m)) => {
            eprintln!("{}\nneartriage.py: error: {}", USAGE, m);
            2
        }
        Err(Fail::Error(m)) => {
            eprintln!("{}", m);
            1
        }
    }
}
