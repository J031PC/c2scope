#!/usr/bin/env python3
"""Differential test: the trace parser of tools/symkeys.py (parse_py + to_json) against `c2scope symkeys parse`
(tools/c2rs/crates/symkeys/src/parse.rs) on raw trace logs; the two exports must be equal.

usage: C2_BUILD=BUILD uv run python tests/symkeys_parse_diff.py [LOG|KEEPDIR..] [--func PAT] [-v]

Without a LOG: the saved logs of this build, tests/data/symkeys/parse/BUILD__NAME[_imm].log.gz (`0/0 cases agree` when
there is none).

LOG: a c2trace.log of a symkeys / opsites trace of that build (a keep directory's; `symkeys.py` roles without --imm,
or with --imm when the log's header counts more hooks). Each log is parsed whole and, per function name, with that
name as --func (the selection path). Needs the build's compiler installed (the image names the creators).
Prints `N/N cases agree`; exit 1 on a difference."""
import json, os, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
import c2trace, symkeys as S


def first_diff(a, b, path=""):
    if type(a) != type(b):
        return "%s: %r != %r" % (path, a, b)
    if isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                return "%s.%s: only in %s (%r)" % (path, k, "python" if k in a else "rust", (a.get(k), b.get(k)))
            d = first_diff(a[k], b[k], path + "." + k)
            if d:
                return d
    elif isinstance(a, list):
        if len(a) != len(b):
            return "%s: %d != %d items" % (path, len(a), len(b))
        for i, (x, y) in enumerate(zip(a, b)):
            d = first_diff(x, y, "%s[%d]" % (path, i))
            if d:
                return d
    elif a != b:
        return "%s: %r != %r" % (path, a, b)
    return None


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    pat = sys.argv[sys.argv.index("--func") + 1] if "--func" in sys.argv else None
    if pat:
        args.remove(pat)
    if not S.rust_engine():
        print("0/0 cases agree (tools/c2rs is not built)")
        return 0
    img = c2trace.Image("c2")
    n = ok = 0
    if not args:
        import glob
        args = sorted(glob.glob(os.path.join(HERE, "tests", "data", "symkeys", "parse",
                                             glob.escape(c2trace.c2build.name()) + "__*.log.gz")))
    for p in args:
        p = os.path.join(p, "c2trace.log") if os.path.isdir(p) else p
        if p.endswith(".gz"):
            import gzip
            text = gzip.open(p, "rt", errors="replace").read()
        else:
            text = open(p, errors="replace").read()
        nh = int(text.split("\n", 1)[0].split()[-1]) if text.startswith("# c2trace base") else 0
        roles = [r for r in S.HOOKS if r not in S.IMM_ROLES]
        if "_imm" in os.path.basename(os.path.dirname(p)) or "_imm." in os.path.basename(p) or "--imm" in sys.argv or \
                nh == len(S.HOOKS) and len(roles) != nh:
            roles = list(S.HOOKS)
        if nh and nh < len(roles):                 # (more: an opsites trace, its own hooks after symkeys')
            print("SKIP %s: %d hooks in the log, %d roles (a log of another build or tool?)" % (p, nh, len(roles)))
            continue
        S.ROLE.clear()
        S.ROLE.update(enumerate(roles))
        whole = S.parse_py(text, None, img)
        names = [f.name for f in whole if f.name]
        for fn in [None] + ([pat] if pat else names[:6]):
            want = (lambda nm, fn=fn: c2trace.func_match(fn, nm)) if fn else None
            fs = S.parse_py(text, None, img, want)
            py = dict(funcs=json.loads(json.dumps(S.to_json(fs))), seen=list(S.SEEN_NAMES), order=[f.order for f in fs])
            rs = S.parse_rust(text, img, fn)
            d = first_diff(py, rs) if rs is not None else "the Rust parser failed"
            n += 1
            ok += d is None
            if d or "-v" in sys.argv:
                print("  %-4s %s %s%s" % ("DIFF" if d else "ok", os.path.basename(os.path.dirname(p)) or p, fn or "(all)",
                                          ": " + d[:400] if d else ""), flush=True)
    print("%d/%d cases agree" % (ok, n))
    return 0 if ok == n else 1


if __name__ == "__main__":
    sys.exit(main())
