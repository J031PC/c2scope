//! Searches of tools/c2force.py that ask for forced compiles: the loop runs here, each compile is the caller's
//! (a closure; from Python through c2scope_py.c2force_minimize, whose callbacks are Python functions). An error
//! of a callback (Python: an exception, such as the --budget stop) ends the search and is handed back.

use regex::Regex;
use std::sync::OnceLock;

/// --minimize (c2force.py _minimize): the line pass and the chain pass, repeated until neither changes anything,
/// at most `passes` times. ok(trial): the trial still gives the match (one forced compile). kept(lines): a state
/// that gives ok() (what a budget stop returns). log(text): the report's lines.
pub fn minimize<E>(
    lines: Vec<String>, passes: usize, ok: &mut dyn FnMut(&[String]) -> Result<bool, E>, log: &mut dyn FnMut(&str) -> Result<(), E>,
    kept: &mut dyn FnMut(&[String]) -> Result<(), E>,
) -> Result<Vec<String>, E> {
    static CH: OnceLock<Regex> = OnceLock::new();
    let ch = CH.get_or_init(|| Regex::new(r"^(order|hold) (\S+) (\d+) (.*)").unwrap());
    let mut lines = lines;
    kept(&lines)?;
    for p in 1..=passes {
        let before = lines.clone();
        // the line pass
        let mut i = 0;
        while i < lines.len() {
            let mut trial = lines.clone();
            let gone = trial.remove(i);
            if ok(&trial)? {
                kept(&trial)?;
                log(&format!("#   not needed: {}", gone))?;
                lines = trial;
            } else {
                i += 1;
            }
        }
        // the chain pass
        for i in 0..lines.len() {
            let x = lines[i].clone();
            let Some(m) = ch.captures(&x) else { continue };
            let mut nodes: Vec<String> = m[4].split('<').map(|y| y.trim().to_string()).collect();
            let mut j = 0;
            while j < nodes.len() && nodes.len() > 2 {
                let mut cut = nodes.clone();
                cut.remove(j);
                let mut trial = lines.clone();
                trial[i] = format!("{} {} {} {}", &m[1], &m[2], &m[3], cut.join(" < "));
                if ok(&trial)? {
                    kept(&trial)?;
                    nodes = cut;
                    lines = trial;
                } else {
                    j += 1;
                }
            }
            if lines[i] != x {
                log(&format!("#   shortened: {} -> {}", x, lines[i]))?;
            }
        }
        if lines == before {
            log(&format!("#   minimize: {} pass(es), the last changed nothing (a fixed point)", p))?;
            return Ok(lines);
        }
    }
    log(&format!("#   minimize: stopped at the cap of {} passes; the last one still changed the set", passes))?;
    Ok(lines)
}
