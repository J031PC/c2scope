"""tools/msvc.py (the Rust engine's msvc.rs and wine.rs): where a toolchain's programs are, the environment they run in, and
how the Wine prefix's server is started, kept, reset and ended. A `wine` of the test's own on PATH stands for Wine, and a
socket for its server, so nothing here touches the project's prefix."""
import contextlib
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import msvc


class MsvcPortabilityTests(unittest.TestCase):
    def test_tool_path_dirs_finds_companion_dll_dirs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "VC" / "Bin").mkdir(parents=True)
            (root / "Common7" / "IDE").mkdir(parents=True)
            (root / "COMMON" / "MSDEV98" / "BIN").mkdir(parents=True)
            with mock.patch.object(msvc, "TC", root):
                dirs = msvc.tool_path_dirs()
            self.assertEqual(
                dirs,
                [
                    msvc.winpath(root / "VC" / "Bin"),
                    msvc.winpath(root / "Common7" / "IDE"),
                    msvc.winpath(root / "COMMON" / "MSDEV98" / "BIN"),
                ],
            )

    def test_tool_path_dirs_falls_back_to_vc_bin(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with mock.patch.object(msvc, "TC", root):
                dirs = msvc.tool_path_dirs()
            self.assertEqual(dirs, [msvc.winpath(root / "VC" / "Bin")])

    def test_env_uses_tool_path_dirs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "VC" / "Bin").mkdir(parents=True)
            (root / "Common7" / "IDE").mkdir(parents=True)
            expected = [msvc.winpath(root / "VC" / "Bin"), msvc.winpath(root / "Common7" / "IDE")]
            with mock.patch.object(msvc, "TC", root):
                e = msvc.env()
            if msvc.NATIVE:
                self.assertTrue(e["PATH"].startswith(os.pathsep.join(expected) + os.pathsep))
            else:
                self.assertEqual(e["WINEPATH"], ";".join(expected))

    def test_the_dll_finds_the_fault_handler_at_run_time(self):
        src_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "c2trace_dll.c")
        with open(src_path, "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn('GetProcAddress(GetModuleHandleA("kernel32.dll"), "AddVectoredExceptionHandler")', txt)
        self.assertNotIn("AddVectoredExceptionHandler(1, fault_log)", txt)

    @unittest.skipUnless(os.name == "nt", "the start without file virtualisation is Windows' own")
    def test_run_gives_the_status_and_the_output_on_windows(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "VC" / "Bin").mkdir(parents=True)
            shutil.copy(os.path.join(os.environ["SystemRoot"], "System32", "where.exe"), Path(td) / "VC" / "Bin" / "cl.exe")
            with mock.patch.object(msvc, "TC", Path(td)), mock.patch.dict(os.environ, {"MSVC_REMOTE": "0"}):
                rc, text = msvc.run("cl", ["cmd.exe"], capture=True)
            self.assertEqual((rc, "cmd.exe" in text.lower()), (0, True))


# wine, wineserver and wineboot of a FakeWine: each call is a line in `calls`. `wine cmd /c exit` (the health check) and
# `wine TOOL.exe ..` take their answers from files; `wine cmd /c ping` (the keeper) stays a while, as the real one does.
FAKE = r"""#!/bin/sh
D="%s"
case "$(basename "$0") $*" in
"wine cmd /c exit"*)
    echo health >> "$D/calls"
    [ -f "$D/appears" ] && cp "$D/appears" "$WINEPREFIX/wineserver"
    exit "$(cat "$D/health")" ;;
"wine cmd /c ping"*)
    echo "keeper $$ $5" >> "$D/calls"
    exec sleep 20 ;;
"wineserver"*|"wineboot"*)
    echo "$(basename "$0") $*" >> "$D/calls" ;;
"pgrep"*)
    cat "$D/pgrep" 2>/dev/null ;;
*)
    echo "run" >> "$D/calls"
    n=$(grep -c '^run$' "$D/calls")
    cat "$D/out$n"
    st=$(cat "$D/rc$n")
    [ "$st" -lt 0 ] && kill -9 $$
    exit "$st" ;;
esac
"""


class FakeWine:
    def __init__(self, td):
        self.d, self.prefix, self.keeper = Path(td), Path(td) / "p", Path(td) / "p.keeper"
        self.prefix.mkdir()
        (self.d / "tc" / "VC" / "Bin").mkdir(parents=True)
        (self.d / "bin").mkdir()
        for n in ("wine", "wineserver", "wineboot", "pgrep"):
            f = self.d / "bin" / n
            f.write_text(FAKE % td)
            f.chmod(0o755)
        self.health(0)
        st = self.prefix.stat()
        self.server = "server-%x-%x" % (st.st_dev, st.st_ino)

    def health(self, rc):
        (self.d / "health").write_text(str(rc))

    def calls(self, keepers=None):
        """The words of each call. keepers: how many keepers are expected (a keeper is not waited for: it can log late)."""
        end = time.time() + 10
        while True:
            f = self.d / "calls"
            got = [ln.split() for ln in f.read_text().splitlines()] if f.exists() else []
            if keepers is None or sum(c[0] == "keeper" for c in got) >= keepers > 0 or time.time() > end:
                return got
            if not keepers:                    # (none expected: a while for one that should not come)
                end = min(end, time.time() + 0.3)
            time.sleep(0.02)

    @contextlib.contextmanager
    def listening(self, visible=True):
        """A server that accepts. visible: Wine has written its place into the prefix; else a health check does that."""
        (self.d / "wine-AbC" / self.server).mkdir(parents=True)
        (self.prefix / "wineserver" if visible else self.d / "appears").write_text("wine-AbC")
        with socket.socket(socket.AF_UNIX) as s:
            s.bind(str(self.d / "wine-AbC" / self.server / "socket"))
            s.listen(16)
            yield

    def end(self):
        for c in self.calls():
            if c[0] == "keeper":
                with contextlib.suppress(OSError):
                    os.kill(int(c[1]), signal.SIGKILL)


@unittest.skipIf(os.name == "nt", "no wineserver on Windows")
class WineTests(unittest.TestCase):
    @contextlib.contextmanager
    def wine(self, **env):
        with tempfile.TemporaryDirectory(dir="/tmp") as td:      # (a socket's path is limited to about 100 characters)
            td = os.path.realpath(td)
            w = FakeWine(td)
            env = {"PATH": "%s/bin:%s" % (td, os.environ["PATH"]), "TMPDIR": td, "VS8_PREFIX": str(w.prefix), "WINEPREFIX": str(w.prefix),
                   "MSVC_ENSURE_WINE": "1", "MSVC_REMOTE": "0", "WINE_KEEP": "1", "C2_NO_LOCAL": "0", **env}
            with mock.patch.dict(os.environ, env), mock.patch.object(msvc, "TC", w.d / "tc"):
                try:
                    yield w
                finally:
                    w.end()

    def test_server_is_found_at_the_socket_of_each_wine_build(self):
        with self.wine(WINE_KEEP="0") as w:
            msvc.ensure_wine(msvc.env())                          # no server: it is started
            self.assertEqual(w.calls(), [["health"]])
            with w.listening():
                msvc.ensure_wine(msvc.env())
                self.assertEqual(w.calls(), [["health"]])         # there: nothing to do
            msvc.ensure_wine(msvc.env())                          # the file is there, nobody listens
            self.assertEqual(w.calls(), [["health"]] * 2)

    def test_upstream_wine_has_its_socket_in_tmp(self):
        with self.wine(WINE_KEEP="0") as w:
            base = Path("/tmp/.wine-%d" % os.getuid())
            made = not base.exists()
            d = base / w.server
            d.mkdir(parents=True)
            try:
                with socket.socket(socket.AF_UNIX) as s:
                    s.bind(str(d / "socket"))
                    s.listen(4)
                    msvc.ensure_wine(msvc.env())
                self.assertEqual(w.calls(), [])
            finally:
                shutil.rmtree(d)
                if made:
                    base.rmdir()

    def test_ensure_wine_starts_no_second_keeper(self):
        # (server alive before the start, after it, keeper running) -> keepers started
        for before, after, keeper, want in ((False, True, 0, 1), (False, True, 7, 1), (False, False, 0, 1),
                                            (False, False, 7, 0), (True, True, 0, 1), (True, True, 7, 0)):
            with self.subTest(before=before, after=after, keeper=keeper), self.wine() as w:
                old = subprocess.Popen(["sleep", "20"]) if keeper else None
                try:
                    if old:
                        w.keeper.write_text(str(old.pid))
                    with w.listening(visible=before) if after else contextlib.nullcontext():
                        msvc.ensure_wine(msvc.env())
                    self.assertEqual(sum(c[0] == "keeper" for c in w.calls(want)), want)
                    self.assertTrue(old is None or old.poll() is None)      # (a pid that is no keeper's is not signalled)
                finally:
                    if old:
                        old.kill()
                        old.wait()

    def test_keeper_ends_by_itself_and_a_compile_renews_an_old_one(self):
        with self.wine() as w, w.listening():
            msvc.ensure_wine(msvc.env())
            life = int(w.calls(1)[0][2])
            self.assertLessEqual(life, 3600)
            msvc.ensure_wine(msvc.env())                          # a young keeper stays
            self.assertEqual(len(w.calls(0)), 1)
            old = os.stat(w.keeper).st_mtime - life / 2
            os.utime(w.keeper, (old, old))
            msvc.ensure_wine(msvc.env())
            self.assertEqual(len(w.calls(2)), 2)

    def test_end_lost_servers_ends_only_this_prefix_server(self):
        with self.wine(WINE_KEEP="0") as w:
            mine, other = w.d / "wine-AbC" / w.server, w.d / "wine-AbC" / "server-other"
            mine.mkdir(parents=True), other.mkdir()
            (w.prefix / "wineserver").write_text("wine-AbC")
            ps = [subprocess.Popen(["sleep", "60"], cwd=d) for d in (mine, other)]
            try:
                (w.d / "pgrep").write_text("%d\n%d\n" % (ps[0].pid, ps[1].pid))
                w.health(1)                                       # no client reaches the server
                msvc.ensure_wine(msvc.env())
                self.assertEqual(ps[0].wait(10), -15)
                self.assertIsNone(ps[1].poll())
                self.assertEqual(w.calls(), [["health"], ["wineserver", "-k"], ["health"]])
            finally:
                for p in ps:
                    p.kill()
                    p.wait()

    def test_ensure_wine_recovers_a_prefix_whose_server_is_gone(self):
        with self.wine() as w:
            keeper = subprocess.Popen(["bash", "-c", "exec -a 'wine cmd /c ping' sleep 20"])
            try:
                w.keeper.write_text(str(keeper.pid))
                w.health(1)                                       # a keeper without a server under it
                msvc.ensure_wine(msvc.env())
                self.assertEqual([c[0] for c in w.calls(1)], ["health", "health", "wineserver", "health", "keeper"])
                self.assertEqual(keeper.wait(10), -15)
            finally:
                keeper.kill()
                keeper.wait()

    def _run_with(self, results, answers=True, tool="cl", **more):
        """msvc.run with a tool giving `results` ((status, output) per run) in turn, and the health check `answers`
        -> (msvc.run's answer, the calls made)."""
        with self.wine(WINE_KEEP="0") as w, w.listening():
            w.health(0 if answers else 1)
            for k, (rc, text) in enumerate(results, 1):
                (w.d / ("rc%d" % k)).write_text(str(rc))
                (w.d / ("out%d" % k)).write_bytes(text)
            r = msvc.run(tool, ["/c", "x.c"], capture=True, **more)
            return r, [c[0] for c in w.calls()]

    RESET = ["health", "wineserver", "health"]                    # (the prefix started again, when a client fails in it)

    def test_run_retries_once_after_a_stale_server_port(self):
        self.assertEqual(self._run_with([(1, b"wine: cannot find the server port: 0x0000044e\n"), (0, b"ok\n")], answers=False),
                         ((0, "ok\n"), ["run"] + self.RESET + ["run"]))

    def test_run_retries_a_silent_failure_without_a_reset_when_the_server_answers(self):
        self.assertEqual(self._run_with([(2, b""), (0, b"x.c\n")]), ((0, "x.c\n"), ["run", "health", "run"]))

    def test_run_resets_the_server_only_when_it_does_not_answer(self):
        self.assertEqual(self._run_with([(2, b"\r\n"), (0, b"x.c\n")], answers=False),
                         ((0, "x.c\n"), ["run", "health"] + self.RESET + ["run"]))

    def test_run_retries_a_silent_failure_once_only(self):
        self.assertEqual(self._run_with([(2, b""), (2, b"")]), ((2, ""), ["run", "health", "run"]))

    def test_run_shows_the_error_the_retry_prints(self):
        err = b"x.c(1) : error C2059: syntax error\n"
        self.assertEqual(self._run_with([(2, b""), (2, err)]), ((2, err.decode()), ["run", "health", "run"]))

    def test_run_never_retries_a_real_error_a_signal_or_another_tool(self):
        for rc, text, tool in ((2, b"x.c(1) : error C2059: syntax error\n", "cl"),
                               (2, b"x.c(1) : fatal error C1083: Cannot open include file: 'a.h': No such file or "
                                   b"directory\n", "cl"),
                               (-9, b"", "cl"), (0, b"", "cl"), (1, b"", "undname")):
            self.assertEqual(self._run_with([(rc, text)], tool=tool), ((rc, text.decode()), ["run"]))

    def test_a_run_over_its_limit_ends_with_everything_it_started(self):
        with self.wine(WINE_KEEP="0", MSVC_ENSURE_WINE="0") as w:
            (w.d / "bin" / "wine").write_text("#!/bin/sh\necho so far\nsleep 987 &\necho $! > %s/pid\nwait\n" % w.d)
            rc, text = msvc.run("cl", ["/c", "x.c"], capture=True, timeout=1)
            self.assertEqual((rc, text), (-9, "so far\n\nTIMEOUT: cl ran over 1 s\n"))
            pid = (w.d / "pid").read_text().strip()
            stat = "?"
            for _ in range(100):
                stat = subprocess.run(["ps", "-o", "stat=", "-p", pid], capture_output=True, text=True).stdout.strip()[:1]
                if stat in ("", "Z"):
                    break
                time.sleep(0.05)
            self.assertIn(stat, ("", "Z"))

    def test_no_local_starts_nothing(self):
        with self.wine(C2_NO_LOCAL="1") as w:
            self.assertEqual(msvc.run("cl", ["/c", "x.c"], capture=True)[0], 97)
            self.assertEqual(w.calls(), [])


if __name__ == "__main__":
    unittest.main()
