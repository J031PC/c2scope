# slotwant.py (docs/c2/slotwant.md): the frame-colouring inverse. Run by run_tests.py's probe_modules() in its namespace
# (check, orig_from_listing, HERE, VERBOSE). Offline: the source model and the levers' text on fixtures; compiled:
# our own compile of a variant is "the original" and the tool must name the edit that undoes the perturbation.
import os, re, subprocess, sys, tempfile


def slotwant_offline_tests():
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import slotwant as SW
    D = os.path.join(HERE, "tests", "data", "slotwant")
    src = SW.Source(os.path.join(D, "scope.cpp"))
    body = src.body(5)
    sts = [src.text[a:b].strip().split("\n")[0] for a, b in src.statements(*body)]
    check("slotwant source: the body's statements (an if with its block is one)",
          sts, ["char a[64];", "ext(a);", "g = a[0];", "if (n) {", "g += n;"])
    da, db = SW.find_decl(src, body, "a", 8), SW.find_decl(src, body, "b", 12)
    check("slotwant source: declarations found by name and line (type, dims, initializer)",
          (da.type, da.dims, da.init, db.type, src.line_of(db.st)), ("char", "[64]", False, "char", 11))
    n = SW.lever_narrow(src, da)
    out = n.apply(src.text).split("\n")
    check("slotwant lever narrow: `{` on the declaration's line, `}` after the last use; no line moves",
          (out[6].strip(), out[8].strip(), len(out) == len(src.text.split("\n"))),
          ("{ char a[64];", "g = a[0]; }", True))
    w = SW.lever_widen(src, body, db)
    out = w.apply(src.text).split("\n")
    check("slotwant lever widen: the block's declaration moved to the function body's first line",
          (out[5].strip(), out[10].strip()), ("{ char b[64];", ""))
    sh = SW.lever_share(src, body, da, db)
    out = sh.apply(src.text)
    check("slotwant lever share: b's declaration gone, its uses renamed to a (a already in the enclosing block)",
          (out.count("char b[64]"), "ext(a);\n        g += a[1];" in out, out.split("\n")[6].strip()),
          (0, True, "char a[64];"))
    src3 = SW.Source(os.path.join(D, "samename.cpp"))
    b3 = src3.body(5)
    d1, d2 = SW.find_decl(src3, b3, "q", 9), SW.find_decl(src3, b3, "q", 12)
    out = SW.lever_share(src3, b3, d1, d2).apply(src3.text)
    check("slotwant lever share: the enclosing block already declares that name and type: it is reused, no second "
          "declaration is written (C2086)", (src3.line_of(d1.st), src3.line_of(d2.st), out.count("char q[16];"),
                                             out.split("\n")[5].strip()), (8, 11, 1, "char q[16];"))
    import c2slots as CS
    sy = lambda off: dict(off=off, size=16, refs=1, line=1)
    got = CS.attach_listing(dict(cols=[dict(c=0, members=[(1, -140), (2, -140), (3, -112)])], params=[], elems={
        1: dict(name="_q", key=5, tnum=300), 2: dict(name="_q", key=6, tnum=100), 3: dict(name="_q", key=7, tnum=200)}),
        {"_q$100": sy(-140), "_q$200": sy(-112), "_q$300": sy(-140)})
    check("c2slots: several locals of one name are paired with the listing's names by number (the element's tnum), "
          "not by order", {i: L["lname"] for i, L in got.items()}, {1: "_q$300", 2: "_q$100", 3: "_q$200"})
    fs = dict(elems={i: dict(size=4, param=False) for i in (1, 2, 3, 4)})
    fo = {1: (20, 3, 3), 2: (20, 2, 2), 3: (16, 2, 2), 4: (16, 2, 2)}
    check("slotwant: no 8-byte element paired differently: the 4-byte ones' pairs are derived instead (min size 1)",
          SW.derive_auto(fs, dict(offs={1: 16, 2: 24, 3: 24, 4: 16}), fo, 8),
          ([("with", 1, 2, 4), ("apart", 1, 4, 4), ("apart", 2, 3, 4), ("with", 3, 4, 4)], 1))
    src2 = SW.Source(os.path.join(D, "size.cpp"))
    b2 = src2.body(9)
    dh = SW.find_decl(src2, b2, "h", 13)
    z = SW.lever_size(src2, dh, 64, 256)
    check("slotwant lever size: an array's dimension from the element's byte size", (z.name, z.what),
          ("size:h@L12=64", "`h[256]` -> `h[64]`"))


slotwant_offline_tests()


def slotwant_compile_tests():
    """Perturbation round trips (13.10 and 14.00 alike): the original is our compile of X_orig, ours the perturbed
    source; the top verified lever must give the original's packing (verdict WANT)."""
    D = os.path.join(HERE, "tests", "data", "slotwant")
    d = tempfile.mkdtemp()
    sw = [sys.executable, os.path.join(HERE, "tools", "slotwant.py")]
    for ours, orig, func, lever in (("scope.cpp", "scope_orig.cpp", "f", "narrow:a@L7"),
                                    ("size.cpp", "size64.cpp", "f", "size:h@L12=64")):
        kd = os.path.join(d, orig)
        # the original's listing: a plain traced compile of the variant (slotwant's base compile keeps it)
        subprocess.run(sw + [os.path.join(D, orig), "--func", func, "--diag", "--keep", kd,
                             "--", "/O2"], capture_output=True, text=True, cwd=HERE)
        asm = os.path.join(kd, "base", os.path.splitext(orig)[0] + ".asm")
        if not os.path.exists(asm):
            check("slotwant %s: the original's compile" % ours, False, True)
            continue
        o = orig_from_listing(asm, func, os.path.join(d, orig + ".s"))
        r = subprocess.run(sw + [os.path.join(D, ours), "--func", func, "--asm-vs", o, "--keep", os.path.join(d, ours),
                                 "--jobs", "4", "--", "/O2"], capture_output=True, text=True, cwd=HERE)
        pr = re.findall(r"^slotwant: \[[\d.]+ s\] (base compile|original|wants|model search|levers)", r.stderr, re.M)
        check("slotwant %s: a progress line on stderr per phase (base compile, original, wants, model search, levers), "
              "none on stdout" % ours, (sorted(set(pr)), "slotwant: [" in r.stdout),
              (["base compile", "levers", "model search", "original", "wants"], False))
        r = r.stdout
        if VERBOSE:
            print(r[-4000:])
        top = re.findall(r"^  \[\d+\] (\S+)\s+(WANT|better|no|worse)", r, re.M)
        check("slotwant %s: the original's frame wanted; top verified lever %s, every want met" % (ours, lever),
              (top[0] if top else None), (lever, "WANT"))
        nrow = len(re.findall(r"^  \[\d+\] \S+\s+(?:WANT|better|no|worse)", r, re.M))
        check("slotwant %s: the levers section says its lines are predictions the table below compiles; each "
              "verified row says what the compile did to the frame" % ours,
              ("candidates: the model's predictions" in r and "None is compiled at this point" in r,
               nrow > 0 and len(re.findall(r"\[compiled: (?:the frame is unchanged, \d+|frame \d+ -> \d+)\]", r)) == nrow),
              (True, True))


slotwant_compile_tests()


def slotwant_init_tests():
    """init.cpp / init_orig.cpp (/O2 /EHsc, a class with a destructor): `V v; .. v = mk(V(..));` against
    `V v = mk(V(..));`. The original keeps the two calls' argument temporaries apart; the lever init: gives that."""
    D = os.path.join(HERE, "tests", "data", "slotwant")
    d = tempfile.mkdtemp()
    sw = [sys.executable, os.path.join(HERE, "tools", "slotwant.py")]
    kd = os.path.join(d, "o")
    subprocess.run(sw + [os.path.join(D, "init_orig.cpp"), "--func", "f", "--diag", "--keep", kd, "--", "/O2", "/EHsc"],
                   capture_output=True, text=True, cwd=HERE)
    asm = os.path.join(kd, "base", "init_orig.asm")
    if not os.path.exists(asm):
        check("slotwant init.cpp: the original's compile", False, True)
        return
    o = orig_from_listing(asm, "?f@@YAXH@Z", os.path.join(d, "orig.s"))
    r = subprocess.run(sw + [os.path.join(D, "init.cpp"), "--func", "f", "--orig", o, "--keep", os.path.join(d, "k"),
                             "--jobs", "2", "--", "/O2", "/EHsc"], capture_output=True, text=True, cwd=HERE).stdout
    if VERBOSE:
        print(r[-3000:])
    top = re.findall(r"^  \[\d+\] (\S+)\s+(WANT|better|no|worse)", r, re.M)
    check("slotwant init.cpp: the want `apart:` of two argument temporaries is derived; the lever init:v (declaration "
          "and assignment as one statement) is compiled and gives the original's packing",
          (bool(re.search(r"from apart:\$T\d+,\$T\d+", r)), top[0] if top else None,
           "-> V v = mk(V(src(n + 2), u.y, u.z, 3));" in r), (True, ("init:v@L10", "WANT"), True))


slotwant_init_tests()
