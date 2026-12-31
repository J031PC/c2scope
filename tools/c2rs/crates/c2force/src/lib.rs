//! c2force: the parts of tools/c2force.py that run in Rust (docs/c2/c2force.md "What runs in Rust"). Python drives
//! the compiles and hands each analysis its inputs; the Python code stays as `*_py` (the fallback without the binary
//! and the reference tests/c2force_rs_diff.py holds this against).
//!
//!   c2scope c2force review IN.json|-     the return-value and register-argument reviews (review.rs)
//!   c2scope c2force log LOG|-            every `# c2force` line of a trace log, as the *_log tables (log.rs)
//!   c2scope c2force frame IN.json|-      the slot, colour and colour-membership derives from a slots snapshot (frame.rs)
//!   c2scope c2force regs IN.json|-       what the derive reads off a regs report: rows of a name, the DLL's ordinals,
//!                                        a prio line's number, the holder of a register, fpreg candidates (regs.rs)
//!   c2scope c2force sched IN.json|-      the order derive's chains: what a chain waits on, the order closed over our
//!                                        DAG, the hold lines worth a trial (sched.rs)
//!   c2scope c2force flow IN.json|-       the flow derive's candidate flips from the sites c2 met (flow.rs)
//!   c2scope c2force text IN.json|-       directive lines as the DLLs read them, a --target's limits, the call
//!                                        census of two listings, a schedwant lever in words (text.rs)
//!
//! The same through `call` in process: the extension module's `c2force(cmd, text)` (crates/pyext), which
//! tools/c2force.py prefers (no process per question).

pub mod flow;
pub mod frame;
pub mod log;
pub mod regs;
pub mod report;
pub mod review;
pub mod sched;
pub mod search;
pub mod text;

/// One question: `cmd` and its input text (JSON; for `log` the log itself) -> the answer as JSON text.
pub fn call(cmd: &str, text: &str) -> Result<String, String> {
    if cmd == "log" {
        return Ok(log::parse(text).to_string());
    }
    let inp: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("bad JSON: {}", e))?;
    match cmd {
        "review" => Ok(review::answer(&inp).to_string()),
        "frame" => frame::answer(&inp).map(|v| v.to_string()),
        "regs" => regs::answer(&inp).map(|v| v.to_string()),
        "sched" => sched::answer(&inp).map(|v| v.to_string()),
        "flow" => flow::answer(&inp).map(|v| v.to_string()),
        "text" => text::answer(&inp).map(|v| v.to_string()),
        "report" => report::answer(&inp).map(|v| v.to_string()),
        _ => Err(format!("unknown command {}", cmd)),
    }
}

pub fn run(argv: Vec<String>) -> i32 {
    let (Some(cmd), Some(path)) = (argv.first(), argv.get(1)) else {
        eprintln!("usage: c2scope c2force review|frame|regs|sched|flow|text|report IN.json|-\n       c2scope c2force log LOG|-");
        return 2;
    };
    let bytes = if path == "-" {
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut b).unwrap_or(0);
        b
    } else {
        std::fs::read(path).unwrap_or_else(|e| c2core::die(&format!("c2scope c2force {}: {}: {}", cmd, path, e)))
    };
    match call(cmd, &String::from_utf8_lossy(&bytes)) {
        Ok(s) => {
            println!("{}", s);
            0
        }
        Err(e) => {
            eprintln!("c2scope c2force {}: {}", cmd, e);
            2
        }
    }
}

/// Python's truth of a JSON value.
pub(crate) fn flow_truthy(v: &serde_json::Value) -> bool {
    use serde_json::Value::*;
    match v {
        Null => false,
        Bool(b) => *b,
        Number(n) => n.as_f64().map_or(true, |x| x != 0.0),
        String(s) => !s.is_empty(),
        Array(a) => !a.is_empty(),
        Object(o) => !o.is_empty(),
    }
}
