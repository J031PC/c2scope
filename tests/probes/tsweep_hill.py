# tsweep.py --metric inplace, --search hill, and its two guards (a grid over --max; a first variant that does not
# compile). tests/data/tsweep_cols/hill.cpp: four spots, 54 combinations; the original is orig.cpp there.


def tsweep_hill_tests():
    what = "tsweep"
    if X64 or ARCH or lacking("rules") or lacking("regs"):
        skip(what + " --search hill", "x86 builds with the regs / scratch hooks")
        return
    d = tempfile.mkdtemp(prefix="tshill_")
    D = os.path.join(HERE, "tests", "data", "tsweep_cols")
    asm = os.path.join(d, "o.asm")
    subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/TP", "/GS-",
                    "/FAsc", "/Fa" + asm, "/Fo" + os.path.join(d, "o.obj"), os.path.join(D, "orig.cpp")],
                   capture_output=True, cwd=HERE)
    o = orig_from_listing(asm, "?tf@@", os.path.join(d, "orig.s"))
    run = lambda src, *a: subprocess.run([sys.executable, os.path.join(HERE, "tools", "tsweep.py"), os.path.join(D, src),
                                          "--func", "?tf@@", "--asm-vs", o, "--jobs", "2"] + list(a) + ["--", "/TP", "/GS-"],
                                         capture_output=True, text=True, cwd=HERE)
    r = run("hill.cpp", "--search", "hill", "--metric", "inplace")
    if VERBOSE:
        print(r.stdout[-2500:], r.stderr[-600:])
    m = re.search(r"hill search: (\d+) round\(s\), (\d+) of 54 combinations compiled", r.stdout)
    check(what + " --search hill --metric inplace: the byte-exact combination is found with a part of the grid "
          "compiled; the table has the inplace column; the report names the alternatives that mattered",
          (bool(m) and int(m.group(2)) < 30, "metric inplace = (notinplace, bdiff)  | inplace  | rdiff  | bdiff  | ninstr  | frame"
           in r.stdout, bool(re.search(r"^\s+\(0, 0\)\s+\| (\d+)\s+\| 0\s+\| 0\s+\| \1\s+\| \d+\s+v\d+\.cpp", r.stdout, re.M)),
           "best: (0, 0)  (start 0,0,0,0: (" in r.stdout, "  spot 0: 4 -> 12 " in r.stdout and "  spot 2: p[2] -> p[1] "
           in r.stdout, "METRIC 0:" in r.stdout), (True, True, True, True, True, True))
    strip = lambda t: re.sub(r"in [\d.]+ s", "", t)
    r2 = run("hill.cpp", "--search", "hill", "--metric", "inplace")
    check(what + " --search hill: the same run again prints the same report", strip(r2.stdout) == strip(r.stdout), True)
    r3 = run("hill.cpp", "--search", "hill", "--start", "0,2,0,2", "--trials", "4")
    check(what + " --search hill --start --trials: at most N variants, and the report says the budget ended it",
          (bool(re.search(r"hill search: \d+ round\(s\), [1-4] of 54 combinations compiled", r3.stdout)),
           "stopped: the budget" in r3.stdout, "(start 0,2,0,2: (" in r3.stdout), (True, True, True))
    out = re.search(r"source: (\S+)[/\\]v\d+[/\\]v\d+\.cpp", r.stdout)
    vdir = out.group(1) if out else None
    run("hill.cpp", "--search", "hill", "--trials", "2")           # leaves a variant directory
    had = bool(vdir) and os.path.isdir(vdir)
    r4 = run("hill.cpp", "--max", "10")
    check(what + ": a grid over --max is refused, the earlier run's variant directory is gone, and the message "
          "names --search hill",
          (had, r4.returncode != 0, bool(vdir) and os.path.exists(vdir), "`--search hill`" in r4.stderr and
           "54 combinations (> --max 10)" in r4.stderr), (True, True, False, True))
    r5 = run("bad.cpp")
    check(what + ": a first variant that does not compile stops the run before the others, with the compiler's "
          "error, and the --c2 / C2_BUILD hint when the compiler was the default",
          (r5.returncode != 0, "the first variant" in r5.stderr and "does not compile, so no variant was run" in r5.stderr,
           ("--c2" in r5.stderr and "C2_BUILD" in r5.stderr) == (_c2b.table() is None), "[2/2" in r5.stderr),
          (True, True, True, False))


tsweep_hill_tests()
