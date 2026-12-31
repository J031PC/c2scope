#!/usr/bin/env python3
"""Saved answers of opsites.py's analysis (`c2scope opsites`, tools/c2rs/crates/opsites), no compile.

usage: uv run python tests/opsites_saved.py [--update]

Every function with a listing of every saved bundle (tests/data/opsites/*.bundle.json.gz: cl 17.00 x64 and 14.00;
tests/data/opsites/rs/NAME__VARIANT__BUILD.json.gz: cl 13.10, 14.00, 15.00 x86, x87 and sums of three and more) is
analysed against its own listing, the listing of every other variant of that name and build (real swaps), and the
ORIG.s files beside it. tests/data/opsites/saved.json holds per case the tally, the swaps, and a digest of the whole
answer (records, specs, report texts). `--update` takes the present answers after a wanted change: read the tallies and
swaps it prints before committing. A bundle runs under its own build (C2_BUILD)."""
import concurrent.futures, glob, gzip, hashlib, json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
D = os.path.join(HERE, "tests", "data", "opsites")
SAVED = os.path.join(D, "saved.json")


def one(path, extra):
    """Run inside the bundle's build: {function | original: its answer} as JSON."""
    import opsites, symkeys, tsweep
    b = opsites.load_json(path)
    others = [(p, opsites.load_json(p)) for p in extra if not p.endswith(".s")]
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        for f, ef in zip(symkeys.from_json(b["export"]), b["export"]):
            bf = b["funcs"].get(f.name) if f.name else None
            if not bf or not bf.get("listing"):
                continue
            cands = []
            for tag, src in [("itself", bf)] + [(os.path.basename(p), o["funcs"].get(f.name)) for p, o in others]:
                if src and src.get("listing"):
                    p = os.path.join(tmp, "o.s")
                    opsites.write_orig(src["listing"], p, f.name)
                    cands.append((tag, tsweep._orig_instrs(p)))
            cands += [(os.path.basename(p), tsweep._orig_instrs(p)) for p in extra if p.endswith(".s")]
            for tag, orig in cands:
                r = opsites.rust_run(opsites.rust_payload(ef, bf, orig))
                out["%s | %s" % (f.name, tag)] = {
                    "tally": r["tally"], "swaps": r["swaps"],
                    "digest": hashlib.sha256(json.dumps(r, sort_keys=True).encode()).hexdigest()[:16]}
    print(json.dumps(out))


def groups():
    for p in sorted(glob.glob(os.path.join(D, "*.bundle.json.gz"))):
        tag = os.path.basename(p).split(".")[0]
        yield p, sorted(glob.glob(os.path.join(D, tag + "_*.s"))) + sorted(glob.glob(os.path.join(D, tag + ".s")))
    for p in sorted(glob.glob(os.path.join(D, "rs", "*__*__*.json.gz"))):
        nm, _v, bld = os.path.basename(p)[:-8].split("__")
        yield p, [q for q in sorted(glob.glob(os.path.join(D, "rs", "%s__*__%s.json.gz" % (nm, bld)))) if q != p]


def run(g):
    p, extra = g
    with gzip.open(p, "rt") as f:
        build = json.load(f)["build"]
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "--one", p] + extra, capture_output=True, text=True,
                       cwd=HERE, env=dict(os.environ, C2_BUILD=build, C2SCOPE_NO_UPDATE_CHECK="1"))
    if r.returncode:
        sys.exit("opsites_saved: %s (%s): %s" % (os.path.basename(p), build, r.stderr[-1500:]))
    return {"%s | %s" % (os.path.basename(p), k): v for k, v in json.loads(r.stdout).items()}


def main():
    if "--one" in sys.argv:
        k = sys.argv.index("--one")
        return one(sys.argv[k + 1], sys.argv[k + 2:])
    got = {}
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        for d in ex.map(run, groups()):
            got.update(d)
    saved = json.load(open(SAVED)) if os.path.exists(SAVED) else {}
    bad = [k for k in sorted(set(got) | set(saved)) if got.get(k) != saved.get(k)]
    for k in bad[:20]:
        print("CHANGED %s\n  saved %s\n  now   %s" % (k, saved.get(k), got.get(k)))
    print("opsites_saved: %d of %d the same" % (len(got) - len([k for k in bad if k in got]), len(got)))
    if "--update" in sys.argv:
        with open(SAVED, "w") as f:
            f.write("{\n" + ",\n".join("%s: %s" % (json.dumps(k), json.dumps(got[k])) for k in sorted(got)) + "\n}\n")
        return 0
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
