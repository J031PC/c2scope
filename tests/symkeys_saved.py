#!/usr/bin/env python3
"""`c2scope symkeys` (keys, sites, events, tmps, whatif, levers, compare) against saved answers, no compile.

usage: uv run python tests/symkeys_saved.py [--record] [-v]

tests/data/symkeys17_levers/saved.json.gz: a list of {name, build, args, stdin, batch, out, err, rc}. The exports are the
fixtures under tests/data/symkeys*; `batch` is the text of the file that `--batch FILE` reads; times are masked.
--record writes the present answers into it: only after reading what changed (-v prints the differences).
Prints `symkeys_saved: N of N the same`; exit 1 on a difference."""
import difflib, gzip, json, os, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
SAVED = os.path.join(HERE, "tests", "data", "symkeys17_levers", "saved.json.gz")
TIME = re.compile(r"\b\d+\.\d s\b|^# \d+\.\d s$", re.M)


def answer(exe, c):
    """(stdout, stderr, exit status) of one case."""
    args, tmp = list(c["args"]), None
    if c.get("batch") is not None:
        fd, tmp = tempfile.mkstemp(suffix=".txt", prefix="symkeys_saved_")
        with os.fdopen(fd, "w") as fp:
            fp.write(c["batch"])
        args[args.index("--batch") + 1] = tmp
    try:
        r = subprocess.run([exe, "symkeys"] + args, capture_output=True, text=True, input=c.get("stdin") or "", cwd=HERE,
                           env=dict(os.environ, C2_BUILD=c["build"]))
    finally:
        if tmp:
            os.unlink(tmp)
    return TIME.sub("T", r.stdout), TIME.sub("T", r.stderr), r.returncode


def main():
    import c2trace
    exe = c2trace.engine_exe()
    with gzip.open(SAVED, "rt") as fp:
        cases = json.load(fp)
    with ThreadPoolExecutor(max(1, (os.cpu_count() or 2) // 2)) as ex:
        got = list(ex.map(lambda c: answer(exe, c), cases))
    ok = 0
    for c, g in zip(cases, got):
        want = (c["out"], c["err"], c["rc"])
        ok += g == want
        if g != want:
            print("  DIFF " + c["name"])
            if "-v" in sys.argv:
                for a, b in zip(want[:2], g[:2]):
                    print("\n".join(list(difflib.unified_diff(a.splitlines(), b.splitlines(), "saved", "now", lineterm="", n=1))[:40]))
        if "--record" in sys.argv:
            c["out"], c["err"], c["rc"] = g
    print("symkeys_saved: %d of %d the same" % (ok, len(cases)))
    if "--record" in sys.argv:
        with open(SAVED, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as fp:
            fp.write(json.dumps(cases).encode())
        return 0
    return 0 if ok == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
