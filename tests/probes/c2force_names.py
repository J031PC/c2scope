# c2force: frame element names that survive an edit before the function (docs/c2/c2force.md "Names that survive an
# edit"). tests/data/c2force_names/two.cpp has two block locals named `it` whose addresses are taken: two frame
# elements `_it$N`, `_it$M`. before.h in front of it (declarations with scopes of their own) shifts both numbers.
import shutil as _sh


def c2force_names_tests():
    what = "c2force names"
    import c2trace as _ct
    _fs = _ct.force_point("slot")
    if X64 or ARCH or not (isinstance(_fs, dict) and _fs.get("colour") and _fs.get("elem")):
        skip(what + ": STEM#k, renumbered stem$N, the candidates message, --stable-names, the derive's file",
             "x86 builds with the colour directives (csplit)")
        return
    import tsweep
    F = "?two@@YAHPAUC@@H@Z"
    D = os.path.join(HERE, "tests", "data", "c2force_names")
    d = tempfile.mkdtemp(prefix="c2fnames_")
    a_, b_ = os.path.join(d, "a", "two.cpp"), os.path.join(d, "b", "two.cpp")
    os.makedirs(os.path.dirname(a_))
    os.makedirs(os.path.dirname(b_))
    _sh.copy(os.path.join(D, "two.cpp"), a_)
    open(b_, "w").write(open(os.path.join(D, "before.h")).read() + open(a_).read())
    tool_ = os.path.join(HERE, "tools", "c2force.py")

    def run(src, keep, *args):
        r = subprocess.run([sys.executable, tool_, src, "--func", F, "--keep", os.path.join(d, keep)] + list(args) +
                           ["--", "/O2", "/TP"], capture_output=True, text=True, cwd=HERE)
        asm = os.path.join(d, keep, "forced", "two.asm")
        code = [x[:2] for x in tsweep.listing_instrs(asm, F).decoded] if os.path.exists(asm) else None
        if VERBOSE:
            print(r.stdout[-1500:], r.stderr[-600:])
        return r.stdout + r.stderr, code

    def its(src, keep):                  # the two elements' names in this unit, by scope number
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "slots", src, "--func", "two",
                            "--keep", os.path.join(d, keep), "--", "/O2", "/TP"], capture_output=True, text=True, cwd=HERE)
        return sorted(set(re.findall(r"_it\$\d+", r.stdout)), key=lambda v: int(v.split("$")[1]))
    na, nb = its(a_, "sa"), its(b_, "sb")
    check(what + ": the probe has two `_it$N` elements and the declarations in front shift both numbers",
          (len(na), len(nb), bool(set(na) & set(nb))), (2, 2, False))
    if len(na) != 2 or len(nb) != 2:
        return
    old = os.path.join(d, "old.c2force")                 # named on unit a
    open(old, "w").write("csplit %s %s\ncwidth %s %s 4   # kept\n" % (F, na[1], F, na[0]))
    stab = os.path.join(d, "k.c2force")
    open(stab, "w").write("csplit %s _it#2\ncwidth %s it#1 4\n" % (F, F))
    one = os.path.join(d, "one.c2force")
    open(one, "w").write("csplit %s %s\n" % (F, na[1]))
    o0, c0 = run(a_, "a_old", "--directives", old)
    o1, c1 = run(b_, "b_old", "--directives", old)
    check(what + ": a file naming both old `_it$N` on the renumbered unit: paired by order, said, and the forced code "
          "is the same as on the unit it was named on (which differs from the unforced code)",
          ("# renumbered %s -> %s (by order among the 2 _it elements" % (na[0], nb[0]) in o1,
           "# renumbered %s -> %s (by order among the 2 _it elements" % (na[1], nb[1]) in o1,
           "# 2 applied" in o0, "# 2 applied" in o1, c0 is not None and c0 == c1, "bdiff 0 " in o0),
          (True, True, True, True, True, False))
    o2, c2 = run(a_, "a_k", "--directives", stab)
    o3, c3 = run(b_, "b_k", "--directives", stab)
    check(what + ": `_it#2` / `it#1` are the elements by scope-number order on both units, with the same forced code",
          ("# _it#2 -> %s (the 2nd of the 2 _it element(s) by scope number)" % na[1] in o2,
           "# it#1 -> %s (the 1st of the 2 _it element(s)" % nb[0] in o3, "# 2 applied" in o2, "# 2 applied" in o3,
           c2 == c0, c3 == c0), (True,) * 6)
    o4, _c = run(b_, "b_one", "--directives", one)
    check(what + ": one old name of a stem two elements share is not guessed: the candidates and the spelling to write",
          "# no frame element %s; the function's _it elements: %s (#1), %s (#2): write _it#1 / _it#2" % (
              na[1], nb[0], nb[1]) in o4 and "renumbered" not in o4, True)
    bad = os.path.join(d, "bad.c2force")
    open(bad, "w").write("csplit %s _it#3\n" % F)
    o5, _c = run(b_, "b_bad", "--directives", bad)
    check(what + ": `_it#3` where there are two: an error with the candidates",
          "c2force: no frame element _it#3; the function's _it elements: %s (#1), %s (#2)" % (nb[0], nb[1]) in o5, True)
    new = os.path.join(d, "new.c2force")
    o6, c6 = run(b_, "b_st", "--directives", old, "--stable-names", new)
    check(what + ": --stable-names writes the old file with `_it#k`, comments kept, and the run is the replay",
          (open(new).read() if os.path.exists(new) else None, c6 == c0),
          ("csplit %s _it#2\ncwidth %s _it#1 4   # kept\n" % (F, F), True))
    orig = orig_from_listing(os.path.join(d, "a_old", "forced", "two.asm"), F, os.path.join(d, "orig.s"))
    wf = os.path.join(d, "derived.c2force")
    o7, _c = run(a_, "a_der", "--asm-vs", orig, "--write-directives", wf, "--derive", "slot,colour")
    txt = open(wf).read() if os.path.exists(wf) else ""
    o8, c8 = run(b_, "b_der", "--directives", wf) if txt else ("", None)
    check(what + ": the derive's file names the shared stem's elements `_it#k` (no `_it$N`), and replays on the "
          "renumbered unit to the same code",
          (bool(re.search(r"^(csplit|cjoin|slot|corder|cwidth) \S+ .*_it#\d", txt, re.M)),
           bool(re.search(r"^[a-z]+ \S+ .*_it\$\d", txt, re.M)), "written as STEM#k" in o7, c8 == c0),
          (True, False, True, True))


c2force_names_tests()
