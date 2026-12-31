#!/usr/bin/env python3
"""`neartriage.py` (verdicts, regions, by-case, batch, listing) against saved answers, no compile.

usage: uv run python tests/neartriage_saved.py [--record] [-v]

tests/data/neartriage_saved/saved.json.gz: a list of {name, build, files {path: text | {"b64": ..}}, args, rc, out,
json}. The inputs are synthetic functions, the listings under tests/data/neartriage_* and compiles of those
directories' own sources (no game or Microsoft bytes). Compared: the exit status, every JSON field that is not prose,
and for the verdict rows the class, bdiff, counts and `also:` (stdout is compared whole for `listing`).
--record writes the present answers into it: only after reading what changed (-v prints the differences, the whole
stdout's too). Prints `neartriage_saved: N of N the same`; exit 1 on a difference."""
import base64, difflib, gzip, json, os, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAVED = os.path.join(HERE, "tests", "data", "neartriage_saved", "saved.json.gz")
PROSE = {"detail", "next", "notes", "frame", "types", "addend_text", "unread", "note", "addends_order_only"}


def answer(c):
    with tempfile.TemporaryDirectory(prefix="nt_saved_") as d:
        for name, body in c["files"].items():
            p = os.path.join(d, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(base64.b64decode(body["b64"]) if isinstance(body, dict) else body.encode())
        env = dict(os.environ, C2_BUILD=c["build"])
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py")] + c["args"], cwd=d,
                           capture_output=True, text=True, env=env)
        js = None
        if "--json" in c["args"]:
            p = os.path.join(d, c["args"][c["args"].index("--json") + 1])
            if os.path.exists(p):
                js = json.load(open(p))
        return r.returncode, r.stdout.replace(d, "."), js


def facts(x):
    """The JSON without its prose."""
    if isinstance(x, dict):
        return {k: facts(v) for k, v in x.items() if k not in PROSE}
    if isinstance(x, list):
        return [facts(v) for v in x]
    return x


ROW = re.compile(r"^(\S+ +[a-z0-9-]+(?:/[a-z0-9-]+)? +bdiff .*)$|^(\S+ +draft function: .*)$", re.M)


def rows(text, args):
    return text if args and args[0] == "listing" else [a or b for a, b in ROW.findall(text)]


def main():
    with gzip.open(SAVED, "rt") as fp:
        cases = json.load(fp)
    with ThreadPoolExecutor(max(1, min(4, (os.cpu_count() or 2) // 2))) as ex:
        got = list(ex.map(answer, cases))
    ok = 0
    for c, (rc, out, js) in zip(cases, got):
        same = rc == c["rc"] and facts(js) == facts(c["json"]) and rows(out, c["args"]) == rows(c["out"], c["args"])
        ok += same
        if not same:
            print("  DIFF " + c["name"])
        if "-v" in sys.argv and (not same or out != c["out"]):
            if same:
                print("  text " + c["name"])
            a = c["out"].splitlines() + ["rc %d" % c["rc"]] + json.dumps(c["json"], indent=1, sort_keys=True).splitlines()
            b = out.splitlines() + ["rc %d" % rc] + json.dumps(js, indent=1, sort_keys=True).splitlines()
            print("\n".join(list(difflib.unified_diff(a, b, "saved", "now", lineterm="", n=0))[:int(os.environ.get("NT_LINES", 12))]))
        if "--record" in sys.argv:
            c["rc"], c["out"], c["json"] = rc, out, js
    print("neartriage_saved: %d of %d the same" % (ok, len(cases)))
    if "--record" in sys.argv:
        with open(SAVED, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as fp:
            fp.write(json.dumps(cases).encode())
        return 0
    return 0 if ok == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
