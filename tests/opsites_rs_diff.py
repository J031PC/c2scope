#!/usr/bin/env python3
"""Differential test: tools/opsites.py's analysis (Python) against `c2scope opsites` (tools/c2rs/crates/opsites).

usage: uv run python tests/opsites_rs_diff.py [BUNDLE.json[.gz] [ORIG.s | OTHER_BUNDLE ..]] [--corpus DIR] [-v]

Every function with a listing of every saved bundle (tests/data/opsites/*.bundle.json.gz: cl 17.00 x64 and 14.00;
tests/data/opsites/rs/NAME__VARIANT__BUILD.json.gz: cl 13.10, 14.00, 15.00 x86, x87 and sums of three and more; or
the bundle given; --corpus DIR: NAME__VARIANT__BUILD.json files) is analysed against originals: its own listing
written as an ORIG.s (opsites.write_orig), the listing of every other variant of that name and build (real swaps),
and the ORIG.s files beside it or given. Compared: every record (status, why, want, order, loose, chain, inner, both sites with their value
ids), the --site specs, the tally and the report's text. A bundle is run under its own build (C2_BUILD).
Prints one line per bundle and `N/N cases agree`; exit 1 on any difference."""
import glob, json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
D = os.path.join(HERE, "tests", "data", "opsites")
VERBOSE = "-v" in sys.argv


def site(s):
    if s is None:
        return None
    return dict(k=s["k"], kind=s["kind"], fam=s["fam"], w=s["w"], ops=list(s["ops"]), mem=bool(s["mem"]), text=s["text"],
                res=s.get("res"), form=list(s["form"]) if s.get("form") else None, hide=s.get("hide"), j=s.get("j"))


def rec(r):
    return dict(idx=r["idx"], ptr=r["ptr"], status=r["status"], why=r["why"], want=r["want"], order=r.get("order"),
                loose=r.get("loose"), chain=r.get("chain"), inner=r.get("inner"), ours=site(r["ours"]),
                theirs=site(r["theirs"]))


def one(path, extra):
    """Run inside the bundle's build: compare every function; prints `cases ok` and the differences."""
    import io
    import opsites, symkeys, tsweep, c2force
    b = opsites.load_json(path)
    funcs = symkeys.from_json(b["export"])
    others = [o for o in (opsites.load_json(p) for p in extra if p.endswith((".json", ".json.gz"))) if isinstance(o, dict) and "funcs" in o]
    origs_s = [p for p in extra if p.endswith(".s")]
    tmp = tempfile.mkdtemp(prefix="opsites_diff_")
    n = ok = 0
    for f, ef in zip(funcs, b["export"]):
        bf = b["funcs"].get(f.name) if f.name else None
        if not bf or not bf.get("listing"):
            continue
        cands = []
        for tag, src in [("self", bf)] + [("var%d" % i, o["funcs"].get(f.name)) for i, o in enumerate(others)]:
            if src and src.get("listing"):
                p = os.path.join(tmp, "o.s")
                opsites.write_orig(src["listing"], p, f.name)
                cands.append((tag, tsweep._orig_instrs(p)))
        cands += [(os.path.basename(p), tsweep._orig_instrs(p)) for p in origs_s]
        for tag, orig in cands:
            for show_all in (True,):
                n += 1
                try:
                    recs = opsites.analyse_py(f, bf, orig, symkeys)
                    specs = opsites.site_specs(f, recs, symkeys)
                    out, out2 = io.StringIO(), io.StringIO()
                    opsites.report(f, recs, specs, bf["listing"], orig, symkeys, out=out, show_all=True)
                    opsites.report(f, recs, specs, bf["listing"], orig, symkeys, out=out2, show_all=False)
                    sw, sc = c2force.swap_lines_py("F", f, recs, symkeys)
                    py = dict(name=f.name, report=out.getvalue(), report_wrong=out2.getvalue(), recs=[rec(r) for r in recs],
                              swaps=[[k, t] for _f, k, t in sw], swap_counts=[[k, n] for k, n in sc.items()],
                              specs=[[sp, [r["idx"] for r in rs]] for sp, rs in specs], tally=list(opsites.tally(f, recs)))
                except SystemExit as e:
                    py = dict(error=str(e))
                try:
                    rs = opsites.rust_run(opsites.rust_payload(ef, bf, orig))
                except SystemExit as e:
                    rs = dict(error=str(e))
                if rs is None:
                    sys.exit("opsites_rs_diff: tools/c2rs/target/release/c2scope is not built")
                if "error" in py or "error" in rs:
                    same = ("error" in py) == ("error" in rs)
                else:
                    same = json.loads(json.dumps(py)) == rs
                ok += same
                if not same:
                    keys = [k for k in py if py.get(k) != rs.get(k)] if "error" not in py and "error" not in rs else ["error"]
                    print("    DIFF %s vs %s (show_all=%s): %s" % (f.name, tag, show_all, ", ".join(keys)))
                    if VERBOSE:
                        for k in keys:
                            if k == "recs":
                                for x, y in zip(py[k], rs[k]):
                                    if x != y:
                                        print("      py %s\n      rs %s" % (json.dumps(x)[:1500], json.dumps(y)[:1500]))
                                        break
                                if len(py[k]) != len(rs[k]):
                                    print("      %d recs / %d" % (len(py[k]), len(rs[k])))
                            elif k == "report":
                                import difflib
                                d = list(difflib.unified_diff(py[k].splitlines(), rs[k].splitlines(), "python", "rust", lineterm="", n=0))
                                print("\n".join("      " + x[:300] for x in d[:12]))
                            else:
                                print("      py %s\n      rs %s" % (str(py.get(k))[:600], str(rs.get(k))[:600]))
    print("%d %d" % (n, ok))


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    if "--one" in sys.argv:
        return one(args[0], args[1:])
    import gzip
    groups = []
    if "--corpus" in sys.argv:          # NAME__VARIANT__BUILD.json files: each against itself and its other variants
        cd = args[0]
        for p in sorted(glob.glob(os.path.join(cd, "*__*__*.json"))):
            nm, _v, bld = os.path.basename(p)[:-5].split("__")
            groups.append((p, [q for q in sorted(glob.glob(os.path.join(cd, "%s__*__%s.json" % (nm, bld)))) if q != p]))
    elif not args:                      # the fixtures: the x64 bundles with their ORIG.s files, the x86 ones by variant
        for p in sorted(glob.glob(os.path.join(D, "*.bundle.json.gz"))):
            tag = os.path.basename(p).split(".")[0]
            groups.append((p, sorted(glob.glob(os.path.join(D, tag + "_*.s"))) + sorted(glob.glob(os.path.join(D, tag + ".s")))))
        for p in sorted(glob.glob(os.path.join(D, "rs", "*__*__*.json.gz"))):
            nm, _v, bld = os.path.basename(p)[:-8].split("__")
            groups.append((p, [q for q in sorted(glob.glob(os.path.join(D, "rs", "%s__*__%s.json.gz" % (nm, bld)))) if q != p]))
    elif args:
        groups.append((args[0], args[1:]))
    n = ok = 0
    for p, extra in groups:
        with (gzip.open(p, "rt") if p.endswith(".gz") else open(p)) as fp:
            build = json.load(fp).get("build")
        r = subprocess.run([sys.executable, os.path.abspath(__file__), "--one", p] + extra + (["-v"] if VERBOSE else []),
                           capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2_BUILD=build, C2SCOPE_NO_UPDATE_CHECK="1"))
        last = r.stdout.strip().splitlines()[-1].split() if r.stdout.strip() else []
        if r.returncode or len(last) != 2 or not all(x.isdigit() for x in last):
            print("  FAIL   %s (%s): %s" % (os.path.basename(p), build, (r.stderr or r.stdout)[-1500:]))
            n += 1
            continue
        a, b = int(last[0]), int(last[1])
        n, ok = n + a, ok + b
        print("  %-6s %-40s %-14s %d of %d" % ("ok" if a == b else "DIFF", os.path.basename(p), build, b, a))
        if a != b:
            print("\n".join(r.stdout.strip().splitlines()[:-1][:60]))
    print("%d/%d cases agree" % (ok, n))
    return 0 if ok == n and n else 1


if __name__ == "__main__":
    sys.exit(main())
