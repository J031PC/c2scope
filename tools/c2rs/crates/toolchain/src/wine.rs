//! The project's own Wine prefix: its server is started once and held up between compiles.
use crate::error::{io, Result};
use crate::paths::{dirname, exists, is_dir, join, resolve, touch};
use crate::process::{detached, succeeds};
use crate::workspace::Env;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::time::Duration;

const START: Duration = Duration::from_secs(120);

pub struct Prefix<'a> {
    pub dir: &'a str,
    pub env: &'a Env,
}

fn uid() -> u32 {
    // SAFETY: getuid cannot fail
    unsafe { libc::getuid() }
}

impl Prefix<'_> {
    /// Where the prefix's wineserver may have its socket, <dir>/server-<dev>-<ino>/socket, by build of Wine.
    ///
    /// Upstream: <dir> is /tmp/.wine-<uid>. Debian and Ubuntu (their patch fixes/temporary-directory.patch):
    /// /run/user/<uid>/wine when /run/user/<uid> can be opened, else a random name under $TMPDIR or /tmp, which Wine
    /// keeps in the file <prefix>/wineserver.
    pub fn sockets(&self) -> Vec<String> {
        let Ok(st) = std::fs::metadata(self.dir) else { return vec![] };
        let mut dirs = vec![format!("/tmp/.wine-{}", uid()), format!("/run/user/{}/wine", uid())];
        if let Ok(name) = std::fs::read_to_string(join(self.dir, "wineserver")) {
            dirs.push(join(self.env.some("TMPDIR").unwrap_or("/tmp"), name.trim()));
        }
        dirs.iter().map(|d| format!("{}/server-{:x}-{:x}/socket", d, st.dev(), st.ino())).collect()
    }

    /// Does the wineserver accept connections?
    pub fn alive(&self) -> bool {
        self.sockets().iter().any(|p| UnixStream::connect(p).is_ok())
    }

    /// Does a Wine client run in the prefix now? (A wedged server can still accept a connect.)
    pub fn answers(&self) -> bool {
        succeeds(&["wine", "cmd", "/c", "exit"], self.env, Some(START))
    }

    /// Give the server's socket and lock files today's date. macOS deletes files in /tmp untouched for 3 days (every
    /// night), and a server whose files are gone cannot be reached while it still holds the prefix's name: every later
    /// client fails (`Can't check in server_mach_port`) until that server is ended.
    fn touch_server(&self) {
        for p in self.sockets() {
            let _ = touch(&p);
            let _ = touch(&join(dirname(&p), "lock"));
        }
    }

    /// End this prefix's wineservers that no client can reach: `wineserver -k` finds a server by the same files. A
    /// wineserver's working directory is its prefix's server directory, so another prefix's server is never touched.
    fn end_lost_servers(&self) {
        let dirs: Vec<String> = self.sockets().iter().map(|p| resolve(dirname(p))).collect();
        for pid in self.lines("pgrep", &["-U", &uid().to_string(), "wineserver"]) {
            let proc = format!("/proc/{}", pid);
            let cwd = if is_dir(&proc) {
                std::fs::read_link(join(&proc, "cwd")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()
            } else {
                let out = self.lines("lsof", &["-a", "-p", &pid, "-d", "cwd", "-Fn"]);
                out.iter().find_map(|l| l.strip_prefix('n')).unwrap_or("").to_string()
            };
            if !cwd.is_empty() && dirs.contains(&resolve(&cwd)) {
                self.end(&pid);
            }
        }
    }

    fn lines(&self, tool: &str, args: &[&str]) -> Vec<String> {
        let mut c = Command::new(tool);
        self.env.apply(&mut c);
        c.args(args).output().map_or(vec![], |o| String::from_utf8_lossy(&o.stdout).lines().map(|l| l.trim().to_string()).collect())
    }

    fn end(&self, pid: &str) {
        if let Ok(p) = pid.parse::<i32>() {
            // SAFETY: kill has no memory effects; the caller has checked what the process is
            unsafe { libc::kill(p, libc::SIGTERM) };
        }
    }

    fn keeper_file(&self) -> String {
        format!("{}.keeper", self.dir)
    }

    /// The prefix's keeper, if it is still running.
    pub fn keeper(&self) -> Option<i32> {
        let pid: i32 = std::fs::read_to_string(self.keeper_file()).ok()?.trim().parse().ok()?;
        // SAFETY: signal 0 only asks whether the process is there
        (pid > 0 && unsafe { libc::kill(pid, 0) } == 0).then_some(pid)
    }

    /// WINE_KEEP: 0 starts no keeper; N > 1: its life in seconds.
    fn keep_seconds(&self) -> Option<u64> {
        match self.env.get("WINE_KEEP") {
            Some("0") => None,
            v => Some(v.and_then(|v| v.parse().ok()).filter(|n| *n > 1).unwrap_or(900)),
        }
    }

    /// Is the keeper past a third of its life? The next compile then starts its successor, and it ends by itself.
    fn keeper_old(&self, life: u64) -> bool {
        let made = std::fs::metadata(self.keeper_file()).and_then(|m| m.modified());
        made.map_or(true, |t| t.elapsed().is_ok_and(|a| a.as_secs_f64() > life as f64 / 3.0))
    }

    /// Hold a resident Wine process in the prefix so the wineserver does not exit between compiles.
    ///
    /// A wineserver with no attached client exits about 3 s after its last process ends; every later compile then pays
    /// a full cold start (an M1 Pro, wine-11.16: `cl /c` 2.37 s with a cold server, 0.74 s with it resident).
    /// `wineserver -p` does not help: it cannot start directly on some installs ("failed to load l_intl.nls"), and
    /// started through wine it still exits with the last client. A resident `cmd /c ping` has no visible window and is
    /// enough. `regedit /dev/null` was used before, but some Wine builds (Wine Stable 11.0 on macOS) show a modal
    /// dialog for it.
    ///
    /// The keeper is detached and writes its pid file. It ends by itself after its life (one ping a second), and the
    /// prefix's other Wine processes with it; a compile renews it, so it lasts while the prefix is in use.
    fn start_keeper(&self) -> Result<()> {
        let Some(life) = self.keep_seconds() else { return Ok(()) };
        let p = io("wine", detached(&["wine", "cmd", "/c", "ping", "-n", &life.to_string(), "127.0.0.1"], self.env))?;
        io(self.keeper_file(), std::fs::write(self.keeper_file(), p.id().to_string()))?;
        // the keeper outlives the compile; a thread waits for it, so that a long-running caller has no zombie
        std::thread::spawn(move || {
            let mut p = p;
            let _ = p.wait();
        });
        Ok(())
    }

    /// End the prefix's keeper and drop its pid file. A keeper can outlive its wineserver: it then holds no server, and
    /// a new one would be started beside it. It is only signalled when it still looks like one (a pid is reused).
    fn stop_keeper(&self) {
        if let Some(pid) = self.keeper() {
            let cmd = if is_dir("/proc") {
                std::fs::read(format!("/proc/{}/cmdline", pid)).map(|b| String::from_utf8_lossy(&b).replace('\0', " ")).unwrap_or_default()
            } else {
                self.lines("ps", &["-p", &pid.to_string(), "-o", "command="]).join(" ")
            };
            let cmd = cmd.to_lowercase();
            if ["wine", "ping", "cmd"].iter().any(|w| cmd.contains(w)) {
                self.end(&pid.to_string());
            }
        }
        let _ = std::fs::remove_file(self.keeper_file());
    }

    /// Reset a prefix whose wineserver is gone or wedged, then start a fresh one through wine.
    ///
    /// The keeper may still be running with no server under it, and a stale server socket makes `wine` fail with
    /// `cannot find the server port` instead of starting one. `wineserver -k` runs only after the first start failed,
    /// so an ordinary cold start does not end a server another compile has just started. The caller holds the lock.
    fn recover(&self) {
        self.stop_keeper();
        // (each start is bounded: one that hangs would hold the lock for every later compile)
        if self.answers() {
            return;
        }
        succeeds(&["wineserver", "-k"], self.env, Some(Duration::from_secs(30)));
        self.end_lost_servers();
        self.answers();
    }

    /// Start the prefix's wineserver if it is not running, under a lock file, and keep it resident.
    ///
    /// Without this, parallel runs from a cold start each made wine start its own server, and one of them could exit
    /// with status 0 and no output at all. A bare `wineserver` cannot start on some installs, so the server is started
    /// through wine itself.
    ///
    /// reset: the server answered a connect but a Wine client failed on it: end the server and the keeper and start
    /// both again. If the server cannot be seen although a client runs in the prefix, its socket is in a place
    /// `sockets` does not know: a keeper that is running is left alone then. Started again per compile it took the
    /// server from under the others.
    pub fn ensure(&self, reset: bool) -> Result<()> {
        if self.env.is("MSVC_ENSURE_WINE", "0") {
            // (a wine wrapper gives each call its own prefix from a pool: a start here would wait for a busy slot
            // while holding this lock)
            return Ok(());
        }
        io(dirname(self.dir), std::fs::create_dir_all(dirname(self.dir)))?;
        let name = format!("{}.lock", self.dir);
        let lock = io(&name, std::fs::File::create(&name))?;
        io(&name, lock.lock())?;
        if !exists(self.dir) {
            io(self.dir, std::fs::create_dir_all(self.dir))?;
            succeeds(&["wineboot", "-i"], self.env, None);
        }
        if reset || !self.alive() {
            if !reset && self.keeper().is_some() && self.answers() && !self.alive() {
                return Ok(());
            }
            self.recover();
            return self.start_keeper();
        }
        self.touch_server();
        match self.keep_seconds() {
            Some(life) if self.keeper().is_none() || self.keeper_old(life) => self.start_keeper(),
            _ => Ok(()),
        }
    }
}
