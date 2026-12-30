"""Probe checks of tools/regback.py; run by tests/run_tests.py in its namespace."""


def regback_tests():
    """tools/regback.py (docs/c2/regback.md): the inverse of ChoosePhysReg against every small state, the forward step on
    traced states, one function whose draft keeps a variable the original did not have, and XMM values (Color
    class 6): the same inverse and forward checks plus a draft whose two XMM locals swap registers."""
    import itertools, regback as B
    A = os.path.join(HERE, "tests", "data", "regback.cpp")
    bad = 0
    for n in (1, 2, 3):
        for av in itertools.combinations(B.ORDER, n):
            for ws in itertools.product((-1, 0, 1), repeat=n):
                w = dict(zip(av, ws)); got = B.choose(set(av), w)
                for r in av:
                    bad += (got == r) != all(s >= 0 for _, s in B.condition(set(av), w, r))
    check("regback: chosen if and only if the condition holds (every set of 1-3 registers, weights -1..1)", bad, 0)
    bad = 0
    for n in (1, 2, 3):
        for av in itertools.combinations(B.XMM_ORDER, n):
            for ws in itertools.product((-1, 0, 1), repeat=n):
                w = dict(zip(av, ws)); got = B.choose(set(av), w)
                for r in av:
                    bad += (got == r) != all(s >= 0 for _, s in B.condition(set(av), w, r))
    check("regback: chosen if and only if the condition holds for XMM (class 6, xmm0..xmm7)", bad, 0)
    if os.environ.get("C2_BUILD", "").startswith("17"):
        return skip("regback: a draft with a variable too many", "cl 17.00 has NColor, not Color and ChoosePhysReg")
    d = tempfile.mkdtemp()
    tool("regs", A, "--func", "f", "--keep", d, "--", "/O2", "/DAGAIN")
    orig = orig_from_listing(os.path.join(d, "regback.asm"), "?f@@YAHPAUObj@@0@Z", os.path.join(d, "f.s"))
    out = script("regback.py", A, "--func", "f", "--asm-vs", orig, "--keep", os.path.join(d, "k"), "--", "/O2")
    webs = B.webs_of(json.load(open(os.path.join(d, "k", "regs.json"))))
    check("regback: choose gives c2's register for every value of the draft",
          (len(webs) > 0, [w.name for w in webs if B.choose(w.avail, w.weights()) != w.ours]), (True, []))
    check("regback: the variable the original did not have is named",
          re.findall(r"^  (\w+): .*FITS: read the memory again", out, re.M), ["a"])
    if lacking("sse2"):
        return skip("regback: XMM values (Color class 6)", lacking("sse2"))

    # Forward ChoosePhysReg on a traced XMM function with preferences and uncoloured neighbours (fpclasses f).
    fp = os.path.join(HERE, "tests", "data", "fpclasses.c")
    d = tempfile.mkdtemp()
    sp = os.path.join(d, "fp.json")
    tool("regs", fp, "--func", "f", "--all-classes", "--export", sp, "--", "/arch:SSE2", "/O2")
    xm = [w for w in B.webs_of(json.load(open(sp))) if w.cls == 6]
    bad = []
    for w in xm:
        got = B.choose(w.avail, w.weights())
        if got != w.ours:
            bad.append((w.name, w.ours, got))
        for reg in w.avail:
            if (got == reg) != all(s >= 0 for _, s in B.condition(w.avail, w.weights(), reg)):
                bad.append((w.name, "condition", reg))
    check("regback: XMM values use ChoosePhysReg's XMM order and weights (fpclasses f)",
          (len(xm) >= 4, any(w.prefs for w in xm), any(any(n["prefs"] for n in w.nbrs) for w in xm), bad),
          (True, True, True, []))

    # The same listing from two sources: the two XMM locals a and b swap xmm0/xmm1.
    RX = os.path.join(HERE, "tests", "data", "regback_xmm.c")
    d = tempfile.mkdtemp()
    tool("regs", RX, "--func", "f", "--all-classes", "--keep", d, "--", "/arch:SSE2", "/O2", "/DAGAIN")
    orig = orig_from_listing(os.path.join(d, "regback_xmm.asm"), "_f", os.path.join(d, "f.s"))
    out = script("regback.py", RX, "--func", "f", "--asm-vs", orig, "--keep", os.path.join(d, "k"),
                 "--", "/arch:SSE2", "/O2")
    webs = B.webs_of(json.load(open(os.path.join(d, "k", "regs.json"))))
    xm = [w for w in webs if w.cls == 6]
    check("regback: choose gives c2's XMM register for every XMM value of the draft",
          (len(xm), [w.name for w in xm if B.choose(w.avail, w.weights()) != w.ours]), (2, []))
    check("regback: the original's XMM registers are read from regmap and reported",
          (re.search(r"^b: ours xmm0, the original's xmm1\b", out, re.M) is not None,
           re.search(r"^a: ours xmm1, the original's xmm0\b", out, re.M) is not None,
           "must not hold" not in out), (True, True, True))
    check("regback: XMM weights and the order the swapped registers imply",
          (re.search(r"^    xmm0  FAILS   weight 0 against 0, 1 short$", out, re.M) is not None,
           re.search(r"^         way: colour a \(the original's xmm0\) first: priority 16 against 20, 4 short$",
                     out, re.M) is not None,
           re.search(r"^  a > b   rasim need SNAP 'a>b'$", out, re.M) is not None), (True, True, True))


regback_tests()
