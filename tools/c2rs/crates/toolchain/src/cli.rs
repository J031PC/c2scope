//! The commands `c2scope c2trace | msvc | ccache | unitcompose` (tools/NAME.py starts them).
use crate::ccache::Cache;
use crate::config::FuncFilter;
use crate::decode::{decode, Named};
use crate::error::{refused, Error, Notes, Result};
use crate::msvc::Msvc;
use crate::names::split_cl;
use crate::run::{tool_of, Runners, TraceRequest, Tracer};
use crate::unit::{self, Spec};
use crate::workspace::Workspace;
use std::io::Write;

const TRACE_USAGE: &str = "c2trace.py [-H HOOK].. [--exit] [--max N] [--raw] [--keep DIR] [--func F] SRC [-- CL_ARG..]";

fn say(out: &mut dyn Write, b: &[u8]) -> Result<()> {
    out.write_all(b).and_then(|_| out.flush()).map_err(|e| Error::Refused(e.to_string()))
}

/// `--c2 BUILD` and `--allow-local` (before any `--`), as every tool takes them, moved into the environment.
pub fn common_args(ws: &mut Workspace, args: &mut Vec<String>) {
    let end = |a: &[String]| a.iter().position(|x| x == "--").unwrap_or(a.len());
    if let Some(k) = args[..end(args)].iter().position(|a| a == "--allow-local") {
        ws.env.set("EFFECTMINE_ALLOW_LOCAL", "1");
        args.remove(k);
    }
    let n = end(args);
    for k in 0..n {
        if args[k] == "--c2" && k + 1 < n {
            ws.env.set("C2_BUILD", args[k + 1].clone());
            args.drain(k..k + 2);
            return;
        }
        if let Some(b) = args[k].strip_prefix("--c2=") {
            ws.env.set("C2_BUILD", b.to_string());
            args.remove(k);
            return;
        }
    }
}

/// A raw trace: compile SRC with these hooks and print the log.
pub fn trace(ws: &Workspace, args: &[String], runners: Runners, notes: &Notes, out: &mut dyn Write) -> Result<i32> {
    let (own, cl) = split_cl(args);
    let (mut req, mut raw, mut free) = (TraceRequest::default(), false, vec![]);
    let mut it = own.iter();
    while let Some(a) = it.next() {
        let (opt, given) = match a.split_once('=') {
            Some((o, v)) if a.starts_with("--") => (o, Some(v.to_string())),
            _ => (&a[..], None),
        };
        let mut value = || given.clone().or_else(|| it.next().cloned()).ok_or_else(|| Error::Refused(format!("{} needs a value\nusage: {}", a, TRACE_USAGE)));
        match opt {
            "-H" | "--hook" => req.hooks.push(value()?),
            "--max" => req.max = Some(value()?.parse().map_err(|_| Error::Refused(format!("--max: not a number\nusage: {}", TRACE_USAGE)))?),
            "--keep" => req.keep = Some(value()?),
            "--func" => req.func = FuncFilter::Named(value()?),
            "--exit" => req.exit_all = true,
            "--raw" => raw = true,
            "-h" | "--help" => {
                say(out, format!("usage: {}\n", TRACE_USAGE).as_bytes())?;
                return Ok(0);
            }
            o if o.starts_with('-') => return refused(format!("unknown option {}\nusage: {}", o, TRACE_USAGE)),
            _ => free.push(a.clone()),
        }
    }
    if free.is_empty() {
        return refused(format!("no source file\nusage: {}", TRACE_USAGE));
    }
    req.src = free.remove(0);
    req.cl = free.into_iter().chain(cl.iter().cloned()).collect(); // (cl's arguments may also stand without `--`)
    let t = Tracer::new(ws, runners, notes)?;
    if req.hooks.is_empty() {
        req.hooks = t.build.default_hooks()?;
    }
    let r = t.run(&req)?;
    if let Some(d) = &r.kept {
        say(out, format!("# kept {}\n", d).as_bytes())?;
    }
    say(out, r.output.as_bytes())?;
    let named: Vec<Named> = r.hooks.into_iter().map(|h| Named { name: h.name, on_entry: h.on_entry, on_exit: h.on_exit }).collect();
    say(out, if raw { r.log } else { decode(&r.log, &named)? }.as_bytes())?;
    Ok(r.status)
}

/// `[--tool NAME | NAME] ARG..`: one of Microsoft's tools.
pub fn msvc(ws: &Workspace, args: &[String], notes: &Notes, out: &mut dyn Write) -> Result<i32> {
    let (tool, args) = tool_of(args);
    let r = Msvc::selected(ws)?.run(&tool, args, None, notes)?;
    say(out, r.ran.text.as_bytes())?;
    Ok(r.ran.status)
}

pub fn ccache(ws: &Workspace, args: &[String], out: &mut dyn Write) -> Result<i32> {
    let c = Cache::new(ws);
    let gb = |n: f64| n / 1e9;
    let text = match args.first().map_or("stats", |a| a) {
        "stats" => {
            let all = c.entries();
            format!("{} entries, {:.1} MB in {}\n", all.len(), all.iter().map(|e| e.size).sum::<u64>() as f64 / 1e6, c.dir)
        }
        "prune" => {
            let (b, a) = c.prune(None);
            format!("{:.1} GB -> {:.1} GB (cap {:.0} GB)\n", gb(b as f64), gb(a as f64), gb(c.cap()))
        }
        "clear" => {
            c.clear()?;
            format!("cleared {}\n", c.dir)
        }
        o => return refused(format!("ccache.py stats|clear|prune, not {}", o)),
    };
    say(out, text.as_bytes())?;
    Ok(0)
}

pub fn unitcompose(args: &[String], out: &mut dyn Write) -> Result<i32> {
    say(out, &unit::command(args, &Spec::load)?)?;
    Ok(0)
}

/// A command of the c2scope program: its exit status.
pub fn main(name: &str, mut args: Vec<String>) -> i32 {
    let notes = Notes::default();
    let mut stdout = std::io::stdout().lock();
    let r = Workspace::here().and_then(|mut ws| {
        common_args(&mut ws, &mut args);
        match name {
            "msvc" => return msvc(&ws, &args, &notes, &mut stdout),
            "ccache" => return ccache(&ws, &args, &mut stdout),
            "unitcompose" => return unitcompose(&args, &mut stdout),
            _ => {}
        }
        let argv: Vec<String> = std::iter::once(name.to_string()).chain(args.iter().cloned()).collect();
        if let Some(t) = unit::take_argv(&ws, &argv, &[], &Spec::load)? {
            notes.err(t.said);
            args = t.argv[1..].to_vec();
        }
        trace(&ws, &args, Runners::default(), &notes, &mut stdout)
    });
    drop(stdout);
    notes.print();
    match r {
        Ok(n) => n,
        Err(e) => {
            match &e {
                Error::DiskFull(_) | Error::Truncated(_) => {} // (said through the notes)
                Error::NoLog { output, why } => {
                    print!("{}", output);
                    eprintln!("{}", why);
                }
                Error::Refused(_) | Error::Timeout { .. } | Error::Stopped => eprintln!("{}", e),
            }
            e.exit_code()
        }
    }
}
