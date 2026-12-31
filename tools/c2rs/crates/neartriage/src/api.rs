//! `neartriage api`: one typed request on stdin, its answer as JSON on stdout. What the Python tools that import from
//! tools/neartriage.py and neartriage_cases.py are given (their thin wrappers).
use crate::cases;
use crate::cli::{parse_cold, Fail};
use crate::facts::frame_facts;
use crate::ins::{set_shapes, side, Side};
use crate::listing::{Listing, Range};
use crate::next::{next_step, Ctx, Target};
use crate::read::{self, Image, Want};
use crate::regions::{self, Cut};
use crate::result::Res;
use serde::{Deserialize, Serialize};
use std::io::Read as _;

/// A side of a listing as a caller describes it: the listing, and how its Side is made.
#[derive(Deserialize)]
pub struct SideSpec {
    listing: Listing,
    va0: Option<i64>,
    range: Option<Range>,
    /// set_shapes' frame register, when the caller set one
    #[serde(default)]
    reshape: Option<Option<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Request {
    ReadOrig { path: Option<String>, image: Option<String>, va: Option<i64>, size: Option<usize>, func: Option<String>, #[serde(default)] cold: String },
    ReadDraft { path: String, func: Option<String>, va: Option<i64>, osize: Option<i64>, #[serde(default)] strict: bool },
    Side(Box<SideSpec>),
    Align { a: Box<SideSpec>, b: Box<SideSpec> },
    Sides { orig: Box<Listing>, draft: Box<Listing> },
    Regions { a: Box<SideSpec>, b: Box<SideSpec>, min_lines: usize, cut: String, every: i64 },
    Facts { listing: Box<Listing> },
    Triage { orig: Box<Listing>, draft: Box<Listing>, ctx: Ctx },
    Cases { orig: Box<Listing>, draft: Box<Listing>, ctx: Ctx, image: Option<String> },
    Next { res: Box<Res>, ctx: Ctx, target: Target },
    StructureNext { text: String, ctx: Ctx },
    Perturb { rows: Vec<(i64, String, String)>, kind: String, seed: u64 },
    // single steps of the verdict, for the tests that check them
    WithBuild { text: String, build: String },
    Headline { res: Box<Res> },
    PairRegions { a: Vec<Vec<String>>, b: Vec<Vec<String>> },
    EhStates(Box<SideSpec>),
    MemberReal { a: Box<SideSpec>, b: Box<SideSpec>, i: usize, j: usize, pos: Vec<(usize, usize)>, shifts: Vec<i64> },
    FloatConsts { orig: Box<Listing>, memory: Vec<(i64, Vec<u8>)> },
    AnnotateConsts { lines: Vec<String>, consts: Vec<(i64, String)> },
}

#[derive(Serialize)]
struct InsOut {
    mn: String,
    va: Option<i64>,
    key: Vec<String>,
    mid: Vec<String>,
    coarse: Vec<String>,
    /// the displacement of the memory operand off a register that is no frame slot
    mem: Option<String>,
}

#[derive(Serialize)]
struct SideOut {
    x: Vec<InsOut>,
    frame_reg: Option<String>,
    frame: Option<String>,
}

fn out(s: &Side) -> SideOut {
    SideOut {
        x: s.iter().map(|x| InsOut {
            mn: x.mn.clone(),
            va: x.va,
            key: x.key.clone(),
            mid: x.mid.clone(),
            coarse: x.coarse.clone(),
            mem: crate::classify::mem_op(x, s.frame_reg.is_some()).map(|o| o.disp.clone()),
        }).collect(),
        frame_reg: s.frame_reg.clone(),
        frame: s.frame.clone(),
    }
}

fn make(x64: bool, s: &SideSpec) -> Side {
    let mut v = side(x64, &s.listing, s.va0, s.range.as_ref());
    if let Some(fr) = &s.reshape {
        set_shapes(&mut v, fr.as_deref());
    }
    v
}

fn json<T: Serialize>(v: &T) -> Result<String, String> {
    serde_json::to_string(v).map_err(|e| e.to_string())
}

fn answer(q: Request) -> Result<String, String> {
    let t = Target::select(None);
    match q {
        Request::ReadOrig { path, image, va, size, func, cold } => json(&match image {
            Some(i) => read::read_image(t.x64, &i, va.ok_or("no va")?, size.ok_or("no size")?, &parse_cold(&cold)?)?,
            None => read::read_orig(t.x64, &path.ok_or("no path")?, func.as_deref())?,
        }),
        Request::ReadDraft { path, func, va, osize, strict } => {
            json(&read::read_draft(t.x64, &path, &Want { func: func.as_deref(), va, osize, strict })?)
        }
        Request::Side(s) => json(&out(&make(t.x64, &s))),
        Request::Align { a, b } => {
            let (a, b) = (make(t.x64, &a), make(t.x64, &b));
            json(&crate::classify::align(&a, &b, false))
        }
        Request::Sides { orig, draft } => {
            let (a, b) = crate::sides(t.x64, &orig, &draft);
            json(&(out(&a), out(&b)))
        }
        Request::Regions { a, b, min_lines, cut, every } => {
            let (mut a, mut b) = (make(t.x64, &a), make(t.x64, &b));
            if !t.x64 {
                crate::classify::far_addresses(&mut a, &mut b);
            }
            let cut = match cut.as_str() {
                "calls" => Cut::Calls,
                "branches" => Cut::Branches,
                _ => Cut::All,
            };
            json(&regions::regions(&a, &b, min_lines, cut, every))
        }
        Request::Facts { listing } => json(&frame_facts(t.x64, &listing)),
        Request::Triage { orig, draft, ctx } => json(&crate::triage(&t, &orig, &draft, &ctx)),
        Request::Cases { orig, draft, ctx, image } => {
            let img = image.map(|i| Image::open(&i)).transpose()?;
            let rd = img.as_ref().map(|i| move |v: i64, n: usize| i.read(v, n));
            let (rows, notes, n) = cases::run(&t, &orig, &draft, &ctx, rd.as_ref().map(|r| r as cases::Read));
            json(&(rows, notes, n))
        }
        Request::Next { res, ctx, target } => json(&next_step(&target, &res, &ctx)),
        Request::StructureNext { text, ctx } => json(&cases::structure_next(&text, &ctx)),
        Request::Perturb { rows, kind, seed } => {
            let rows: Vec<crate::perturb::Row> = rows.into_iter().map(|(va, mn, ops)| crate::perturb::Row { va, mn, ops }).collect();
            json(&crate::perturb::perturb(&rows, &kind, &mut crate::perturb::Rng(seed))?)
        }
        Request::WithBuild { text, build } => json(&crate::next::with_build(&text, &build)),
        Request::Headline { mut res } => {
            crate::headline_share(&mut res);
            json(&res)
        }
        Request::PairRegions { a, b } => json(&regions::pair_regions(&a, &b)),
        Request::EhStates(s) => json(&crate::classify::eh_states(&make(t.x64, &s))),
        Request::MemberReal { a, b, i, j, pos, shifts } => {
            let (a, b) = (make(t.x64, &a), make(t.x64, &b));
            if i >= a.len() || j >= b.len() {
                return Err("member_real: no such instruction".into());
            }
            json(&crate::classify::member_real_at(&a, &b, i, j, &pos.into_iter().collect(), &shifts.into_iter().collect()))
        }
        Request::FloatConsts { orig, memory } => {
            let memory: std::collections::HashMap<i64, Vec<u8>> = memory.into_iter().collect();
            let read = |v: i64, n: usize| memory.get(&v).map_or_else(Vec::new, |b| b[..b.len().min(n)].to_vec());
            let got: Vec<(i64, String)> = regions::const_values(&orig, &read).iter().map(|c| (c.0, regions::const_note(c))).collect();
            json(&got)
        }
        Request::AnnotateConsts { lines, consts } => json(&regions::annotate(lines, &consts.into_iter().collect(), &[])),
    }
}

pub fn run() -> Result<i32, Fail> {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).map_err(|e| e.to_string())?;
    let q: Request = serde_json::from_str(&text).map_err(|e| format!("neartriage api: {}", e))?;
    println!("{}", answer(q)?);
    Ok(0)
}
