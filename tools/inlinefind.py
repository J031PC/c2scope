#!/usr/bin/env python3
"""inlinefind: which small known functions are inlined in a function of an original binary, and where.
Doc: docs/c2/inlinefind.md.  Asked for by the Mount & Blade decompilation.

usage: inlinefind.py --image EXE --functions LIST --va VA [--size N] [--lib LIB ..] [--draft OBJ|ASM --func F] [--json]
       inlinefind.py lib UNIT.cpp|UNIT.obj .. --out LIB [--jobs N] -- FLAGS       the project's own inline functions
       inlinefind.py scan --image EXE --functions LIST [--lib LIB ..] [--vas FILE] [--drafts FILE] [--df] --out HITS.jsonl
       inlinefind.py leads HITS.jsonl --out LEADS.md [--against OLD.jsonl] [--title TEXT] [--note TEXT ..]
                           [--image EXE --drafts FILE [--source DIR]]           a scan with --drafts as a list to read
       inlinefind.py expanded --image EXE --functions LIST --drafts FILE --out FILE   helpers the original calls, the draft expands
       inlinefind.py index --image EXE --functions LIST                           (made on the first use, cached)
       (--c2 BUILD picks the compiler `lib` uses)

options of find and scan: --names FILE (`VA NAME` lines: more names of the image), --max-size BYTES (300),
--no-image-helpers, --min-evidence BITS (14), --min-ratio R (0.95), --only TEXT, --jobs N, --allow-missing

LIST names the image's functions: `VA SIZE [NAME]` lines, a CSV with a header (address / va, size / size_bytes, name /
symbol) or JSONL with the same keys (a tools/corpus.py corpus works). The candidates are its functions of up to
--max-size bytes and the functions of each LIB; either is enough (--no-image-helpers leaves the first out).
--drafts: a JSON line per address, {va, obj, func}, and for `leads` also ob0 (the unit's /Ob0 object: what the source calls)
and unit (its source); {va, unit, error} for a draft that does not compile.
A unit that did not compile (`lib`) and a row that could not be compared with its draft (`scan`) are named on stderr and in
the output, and the exit status is 3; --allow-missing accepts them (they are still named).
A LIB holds the functions of the project's units compiled with /Ob0, so every inline function a unit uses has a body.

Per hit: the candidate, where its code lies in the caller, what each parameter is there, where the result goes, how
much of the candidate matched and what did not, and a confidence. A match says the code is there. Whether the original's
source called the function or wrote its statements out is not known: in byte-exact functions it calls it at one of three such
places (docs/c2/inlinefind.md 5), and the report prints the share.

The tool is Rust (tools/c2rs/crates/inlinefind: `c2scope inlinefind`). This program starts it and compiles the units of `lib`.
"""
import argparse, os, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import c2build                                             # takes --c2 out of the command line
import c2trace

WORK = os.path.join(os.path.dirname(HERE), "work", "inlinefind")


def engine(args):
    return subprocess.run([c2trace.engine_exe(), "inlinefind"] + [str(x) for x in args]).returncode


# ------------------------------------------------------------------------------------- lib: the units' objects

def compile_unit(src, flags, out, keep_ob=False):
    """The object of one unit with /Ob0 behind the project's own flags (from the compile cache when it was built)."""
    import ccache, msvc
    args = ["/nologo", "/c"] + list(flags) + ([] if keep_ob else ["/Ob0"])
    k = ccache.key(src, args, ("inlinefind", c2build.name()))
    d = ccache.get(k)
    if d and os.path.exists(os.path.join(d, "o.obj")):
        return os.path.join(d, "o.obj"), ""
    os.makedirs(out, exist_ok=True)
    obj = os.path.join(out, "%s_%s.obj" % (os.path.splitext(os.path.basename(src))[0], k[:8]))
    rc, text = msvc.run("cl", args + ["/Fo" + obj, os.path.abspath(src)], capture=True, timeout=600)
    if rc or not os.path.exists(obj):
        import tsweep
        return None, tsweep.cl_errors(text)
    d = ccache.put(k, {"o.obj": obj}, {"out": text[-2000:]})
    if d:
        os.remove(obj)
        return os.path.join(d, "o.obj"), ""
    return obj, ""


def lib_main(own, cl):
    ap = argparse.ArgumentParser(prog="inlinefind.py lib")
    ap.add_argument("units", nargs="+", help="sources (compiled with /Ob0), objects, or @FILE: `SRC [FLAGS]` per line")
    ap.add_argument("--out", required=True)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--allow-missing", action="store_true", help="exit 0 although units did not compile")
    ap.add_argument("--max-size", type=int, default=300)
    a = ap.parse_args(own)
    jobs = []
    for u in a.units:
        if u.startswith("@"):
            for ln in open(u[1:]):
                if ln.strip() and not ln.startswith("#"):
                    s, _, fl = ln.strip().partition("\t") if "\t" in ln else ln.strip().partition(" ")
                    jobs.append((s, fl.split() + cl))
        else:
            jobs.append((u, cl))
    import concurrent.futures as cf
    objs, bad = [], []
    with cf.ThreadPoolExecutor(max(1, a.jobs)) as ex:
        fut = [(s, ex.submit(compile_unit, s, fl, os.path.join(WORK, "obj")) if not s.lower().endswith((".obj", ".o")) else None)
               for s, fl in jobs]
        for s, x in fut:
            o, err = x.result() if x else (s, "")
            if o:
                objs.append(o)
            else:
                bad.append(s)
                print("inlinefind: %s does not compile, left out: %s" % (s, err), file=sys.stderr)
    with tempfile.NamedTemporaryFile("w", suffix=".txt") as lst:
        lst.write("".join(os.path.abspath(o) + "\n" for o in objs))
        lst.flush()
        rc = engine(["lib", "@" + lst.name, "--out", a.out, "--max-size", a.max_size] + [x for s in bad for x in ("--missing", s)] +
                    ["--allow-missing"] * a.allow_missing)
    return rc if objs else 1


# -------------------------------------------------------------------------- leads: where draft and original differ

def main(argv):
    own, cl = (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, [])
    if "-h" in own or "--help" in own:
        print(__doc__)
        return 0
    if own[:1] == ["lib"]:
        return lib_main(own[1:], cl)
    return engine(own)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
