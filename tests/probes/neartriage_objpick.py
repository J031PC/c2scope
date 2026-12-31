# neartriage ORIG.s OBJ without --func: an object with several functions (tests/data/neartriage_obj/m.cpp: two small
# twins and a big one). The draft's function is named; picked by size only when clearly nearest; else refused with
# the list. One untraced compile.
import shutil as _sh


def neartriage_objpick_tests():
    what = "neartriage: an object with several functions and no --func"
    if X64 or ARCH:
        skip(what, "x86 builds")
        return
    d = tempfile.mkdtemp(prefix="ntobj_")
    _sh.copy(os.path.join(HERE, "tests", "data", "neartriage_obj", "m.cpp"), d)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/TP",
                        "/Fom.obj", "m.cpp"], capture_output=True, text=True, cwd=d)
    obj = os.path.join(d, "m.obj")
    if not os.path.exists(obj):
        check(what + ": the probe compiles", (r.stdout + r.stderr)[-300:], "an object")
        return
    nt = os.path.join(HERE, "tools", "neartriage.py")

    def run(*a):
        p = subprocess.run([sys.executable, nt] + list(a), capture_output=True, text=True, cwd=HERE)
        return p.stdout, p.stderr, p.returncode
    for fn, out in (("?big@@", "big.s"), ("?small1@@", "s1.s")):
        run("listing", obj, "--func", fn, "-o", os.path.join(d, out))
    o, e, rc = run(os.path.join(d, "big.s"), obj, "--regions")
    check(what + ": the one clearly nearest the original's size is taken and named on line one, with a note",
          (o.splitlines()[0].split()[1:] if o else None, "picked from the 3 functions of m.obj: the nearest to the "
           "original's size" in o, bool(re.search(r"in place: (\d+) of \1 original", o))),
          (["draft", "function:", "?big@@YAHHPAH@Z"], True, True))
    o, e, rc = run(os.path.join(d, "s1.s"), obj, "--regions")
    check(what + ": two functions of the original's size: refused, with every function and its size",
          (rc != 0, "defines 3 functions and none is clearly the original's" in e, "bytes  ?small2@@YAHH@Z" in e,
           "give --func NAME" in e, "in place" in o), (True, True, True, True, False))
    o, e, rc = run(os.path.join(d, "s1.s"), obj, "--func", "small2")
    check(what + ": with --func the verdict is line one and the name goes to stderr",
          (rc, "draft function: ?small2@@YAHH@Z" in e, "draft function" in o), (0, True, False))

    o, e, rc = run("listing", obj, "--func", "all")
    o2, e2, rc2 = run("listing", obj, "--func", r"small1|small2")
    check("neartriage listing --func all / a regular expression: every matching function under a `; NAME` line",
          (rc, len(re.findall(r"^; \?", o, re.M)), rc2, re.findall(r"^; \?(\w+)@@", o2, re.M)),
          (0, 3, 0, ["small1", "small2"]))


neartriage_objpick_tests()
