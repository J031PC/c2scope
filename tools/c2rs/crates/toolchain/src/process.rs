//! Starting programs and ending them.
use crate::error::{Error, Result};
use crate::workspace::Env;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// What a program gave back: its exit status (negative: ended by that signal) and what it printed.
#[derive(Clone, Debug, PartialEq)]
pub struct Ran {
    pub status: i32,
    pub text: String,
}

pub fn status(s: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    if let Some(n) = std::os::unix::process::ExitStatusExt::signal(&s) {
        return -n;
    }
    s.code().unwrap_or(-1)
}

pub fn command(cmd: &[String], env: &Env) -> Command {
    let mut c = Command::new(&cmd[0]);
    c.args(&cmd[1..]).stdin(Stdio::null());
    env.apply(&mut c);
    c
}

/// Wait for p; None: it is still running after `limit`.
pub fn wait(p: &mut Child, limit: Option<Duration>) -> std::io::Result<Option<i32>> {
    let Some(limit) = limit else { return p.wait().map(|s| Some(status(s))) };
    let (t0, mut nap) = (Instant::now(), Duration::from_micros(500));
    loop {
        if let Some(s) = p.try_wait()? {
            return Ok(Some(status(s)));
        }
        let left = limit.saturating_sub(t0.elapsed());
        if left.is_zero() {
            return Ok(None);
        }
        std::thread::sleep(nap.min(left));
        nap = (nap * 2).min(Duration::from_millis(20));
    }
}

/// End p and everything it started. A `wine` that is a script has cl as its child: ending the script alone left cl
/// running (13.10 under Wine loops for ever on a missing #include).
pub fn kill_tree(p: &mut Child) {
    #[cfg(unix)]
    {
        let rows: Vec<(u32, u32)> = Command::new("ps").args(["-axo", "pid=,ppid="]).output().map_or(vec![], |o| {
            let pair = |l: &str| l.split_once(' ').and_then(|(a, b)| Some((a.parse().ok()?, b.trim().parse().ok()?)));
            String::from_utf8_lossy(&o.stdout).lines().filter_map(|l| pair(l.trim())).collect()
        });
        let (mut tree, mut k) = (vec![p.id()], 0);
        while k < tree.len() {
            let more: Vec<u32> = rows.iter().filter(|(a, b)| *b == tree[k] && !tree.contains(a)).map(|r| r.0).collect();
            tree.extend(more);
            k += 1;
        }
        for q in tree {
            // SAFETY: kill has no memory effects; the pids are p's (not waited for yet) and its descendants'
            unsafe { libc::kill(q as i32, libc::SIGKILL) };
        }
    }
    let _ = p.kill();
    let _ = p.wait();
}

/// Run a program quietly in a session of its own; true when it ends with status 0 within `limit`.
#[cfg(unix)]
pub fn succeeds(cmd: &[&str], env: &Env, limit: Option<Duration>) -> bool {
    let Ok(mut p) = detached(cmd, env) else { return false };
    match wait(&mut p, limit) {
        Ok(Some(s)) => s == 0,
        _ => {
            let _ = p.kill();
            let _ = p.wait();
            false
        }
    }
}

/// Start a program quietly in a session of its own.
#[cfg(unix)]
pub fn detached(cmd: &[&str], env: &Env) -> std::io::Result<Child> {
    use std::os::unix::process::CommandExt;
    let cmd: Vec<String> = cmd.iter().map(|s| s.to_string()).collect();
    let mut c = command(&cmd, env);
    c.stdout(Stdio::null()).stderr(Stdio::null());
    // SAFETY: setsid is async-signal-safe and touches no memory of ours
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    c.spawn()
}

/// Run a program and take what it prints, stdout first.
pub fn capture(cmd: &[String], env: &Env) -> Result<(i32, String, String)> {
    let o = command(cmd, env).output().map_err(|e| Error::Refused(format!("{}: {}", cmd[0], e)))?;
    let text = |b: Vec<u8>| crate::paths::newlines(crate::paths::lossy(b));
    Ok((status(o.status), text(o.stdout), text(o.stderr)))
}
