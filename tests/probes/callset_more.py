# tools/callset.py (docs/c2/callset.md): --names-file, several draft names at one address of the original, compiler
# helpers apart from inlining differences, the "probably one function" suggestion, --sequence.
# tests/data/callset/alias_orig.s / alias_draft.s (written by hand, no compile) and alias_names.txt.


COOKIE = "@__security_check" + "_cookie@4"      # (in two parts: c2build's table check reads decorated names in tests)


def callset_more_tests():
    D = os.path.join(HERE, "tests", "data", "callset")

    def run(*args):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "callset.py"), os.path.join(D, "alias_orig.s"),
                            os.path.join(D, "alias_draft.s")] + list(args), capture_output=True, text=True, cwd=HERE)
        if VERBOSE:
            print(r.stdout[-2500:], r.stderr[-500:])
        return r.stdout
    out = run()
    check("callset: two draft names aligned with one address of the original are one row with the calls summed",
          (bool(re.search(r"\?one@@YAXH@Z / \?uno@@YAXH@Z = 0x500100\s+2\s+2\s+0x500100: \?one@@YAXH@Z 1 \+ "
                          r"\?uno@@YAXH@Z 1 in the draft, 2 in the original; 2 draft names at one address", out)),
           "?uno@@YAXH@Z (never aligned)" in out), (True, False))
    hp = out.split("compiler-inserted helpers")[-1] if "compiler-inserted helpers" in out else ""
    check("callset: __security_check_cookie on the draft's side only is a flag / frame line in its own section, not `the "
          "original expands these sites`, and is not paired with a call of the original by position",
          (bool(re.search(COOKIE + r" \(never aligned\)\s+0\s+1\s+a /GS cookie", hp)),
           "__security_check_cookie@4 =" in out, "3 callee(s) with another count" in out), (True, False, True))
    out = run("--names-file", os.path.join(D, "alias_names.txt"), "--names", "4098a0=Vector3")
    check("callset --names-file: `ADDR NAME` rows (0x or not, comments, rows for addresses not called here) label the "
          "original's addresses and pair them with the draft's names; --names is merged with it",
          ("0x500400 [?four@@YAXXZ] (never aligned with a draft call)" in out,
           bool(re.search(r"\?\?0Vector3@@QAE@ABU0@@Z = 0x4098a0\s+2\s+2\s+paired by --names", out)),
           bool(re.search(r"\?one@@YAXH@Z / \?uno@@YAXH@Z = 0x500100 \[\?one@@YAXH@Z\]\s+2\s+2 .*paired by the names file", out)),
           "unrelated" in out), (True, True, True, False))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "callset.py"), os.path.join(D, "fold_orig.s"),
                        os.path.join(D, "fold_draft.s")], capture_output=True, text=True, cwd=HERE).stdout
    check("callset: two draft names merged at one address of the original keep their own counts in the row (a "
          "constructor the original expands is not hidden in the sum)",
          bool(re.search(r"\?\?0Entry@@QAE@XZ / \?DoInsertValue@@QAEXH@Z = 0x476fe0\s+3\s+4\s+0x476fe0: "
                         r"\?\?0Entry@@QAE@XZ 2 \+ \?DoInsertValue@@QAEXH@Z 2 in the draft, 3 in the original; draft \+1", r)),
          True)
    out = run("--sequence")
    sq = out.split("call sequence:")[-1]
    check("callset --sequence: the ordered call lists aligned; a call that moved is one - and one +, each with its address",
          ("original 7 calls, draft 7, 5 in the same order" in sq,
           bool(re.search(r"\+ \?three@@YAXXZ\s+draft only, at \+0x28", sq)),
           bool(re.search(r"- 0x500300\s+original only, at 0x401029", sq)),
           bool(re.search(r"\+ " + COOKIE + r"\s+draft only", sq))), (True,) * 4)
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import callset as CS
    so = [(k,) for k in ("a", "o1", "b", "o1", "c", "o2")]
    sd = [(k,) for k in ("a", "d1", "b", "d1", "d2", "c")]
    check("callset: two callees without a partner, the same number of calls at the same places of the call sequences, are "
          "suggested as one function; one that stands elsewhere is not",
          CS.suggestions(so, sd, [("o1", "0x4098a0"), ("o2", "0x500300")], [("d1", "??0V@@"), ("d2", "?three@@")]),
          [("0x4098a0", "??0V@@")])
    check("callset: helper names (cookie, chkstk, _ftol2_sse, __EH_prolog3, ___CxxFrameHandler3) are told from callees",
          [bool(CS.helper_note(n)) for n in (COOKIE, "__chkstk", "__alloca_probe_16", "__ftol2_sse",
                                             "__EH_prolog3", "___CxxFrameHandler3", "?ftol@@YAHM@Z", "_memcpy")],
          [True] * 6 + [False] * 2)
    check("callset: read_names_file reads `ADDR NAME`, `0xADDR NAME`, `ADDR=NAME`, skips comments, keeps two names of one "
          "address", dict(CS.read_names_file(os.path.join(D, "alias_names.txt"))),
          {0x400000: ["?unrelated@@YAXXZ"], 0x500400: ["?four@@YAXXZ"], 0x500100: ["?one@@YAXH@Z", "?uno@@YAXH@Z"]})


callset_more_tests()


def callset_decoration_tests():
    # a names-file row pairs an original address with a draft name of any decoration (deco_*.s, written by hand)
    D = os.path.join(HERE, "tests", "data", "callset")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "callset.py"), os.path.join(D, "deco_orig.s"),
                        os.path.join(D, "deco_draft.s"), "--names-file", os.path.join(D, "deco_names.txt")],
                       capture_output=True, text=True, cwd=HERE)
    out = r.stdout
    check("callset --names-file: a row's name and the draft's name may be decorated differently: a C++ name against "
          "an extern \"C\" `_name`, `_name` against a __fastcall `@name@8`, `Class::method` against its decorated name",
          (bool(re.search(r"_Normalize3 = 0x6e6df0 \[\?Normalize3@@YAXPAM@Z\]\s+1\s+1\s+paired by the names file", out)),
           bool(re.search(r"@fastOne@8 = 0x6e7000 \[_fastOne\]\s+1\s+1\s+paired by the names file", out)),
           bool(re.search(r"\?getLen@Vec@@QBEMXZ = 0x6e8000 \[Vec::getLen\]\s+1\s+1\s+paired by the names file", out)),
           "the call sets are equal" in out), (True, True, True, True))
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import callset as CSX
    check("callset.bare: decorations removed",
          [CSX.bare(x) for x in ("_Normalize3", "_Normalize3@4", "@Normalize3@4", "?Normalize3@@YAXPAM@Z", "Normalize3",
                                 "?get@Box@@QAEHXZ", "Box::get", "__imp__Sleep@4")],
          ["Normalize3"] * 5 + ["Box::get", "Box::get", "Sleep"])


callset_decoration_tests()


def callset_external_tests():
    # a callee with fewer sites on one side: "expands" only when the draft's unit has its body (tests/data/callset/ext.cpp)
    if X64 or ARCH or lacking("rules"):
        return
    d = tempfile.mkdtemp(prefix="csext_")
    obj, asm = os.path.join(d, "ext.obj"), os.path.join(d, "ext.asm")
    subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/TP", "/GS-",
                    "/FAsc", "/Fa" + asm, "/Fo" + obj, os.path.join(HERE, "tests", "data", "callset", "ext.cpp")],
                   capture_output=True, cwd=HERE)
    nt = os.path.join(HERE, "tools", "neartriage.py")
    mine = os.path.join(d, "my.s")
    subprocess.run([sys.executable, nt, "listing", obj, "--func", "?f@@", "-o", mine], capture_output=True, cwd=HERE)
    text = open(mine).read() if os.path.exists(mine) else ""
    o = text.replace("call _realloc", "call 0x500100").replace("call ?loc@@YAHH@Z", "call 0x500200")
    o += "00000100 call 0x500100\n00000105 call 0x500200\n0000010a ret\n"       # one more site of each in the original
    orig = os.path.join(d, "orig.s")
    open(orig, "w").write(o)
    got = []
    for dr in (obj, asm, mine):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "callset.py"), orig, dr, "--func", "?f@@"],
                           capture_output=True, text=True, cwd=HERE)
        ln = {k: next((x for x in r.stdout.splitlines() if k in x and " = 0x" in x), "") for k in ("_realloc", "?loc@@")}
        got.append(("merged or missing in the draft (the callee is external: no body to expand)" in ln["_realloc"],
                    "expands" in ln["_realloc"], "draft -1: ours expands 1 site(s) the original calls" in ln["?loc@@"],
                    "or they are merged / missing in the draft" in ln["?loc@@"]))
    check("callset: a callee with fewer sites in the draft: external (no body in the draft's object or /FAsc listing) "
          "is `merged or missing`, never `expands`; one with a body is `expands`; two bare listings say both",
          got, [(True, False, True, False)] * 2 + [(False, True, True, True)])


callset_external_tests()


def callset_import_tests():
    # an import: `call dword ptr [0xSLOT]` in the original, `__imp__NAME` in the draft (imp2_*.s, written by hand)
    D = os.path.join(HERE, "tests", "data", "callset")
    run = lambda *a: subprocess.run([sys.executable, os.path.join(HERE, "tools", "callset.py"),
                                     os.path.join(D, "imp2_orig.s"), os.path.join(D, "imp2_draft.s")] + list(a),
                                    capture_output=True, text=True, cwd=HERE).stdout
    out = run()
    check("callset: an import table slot and an `__imp_` symbol that the alignment does not pair: neither row says "
          "`expands`, and the two are suggested as one with the --names line",
          ("an import table slot, or a function pointer global): nothing to expand" in out,
           "an import: nothing to expand" in out,
           "dword ptr [0x13cc2bc] and __imp__HeapAlloc@12, 2 call(s) each: --names 13cc2bc=__imp__HeapAlloc@12" in out),
          (True, True, True))
    out = run("--names-file", os.path.join(D, "imp2_names.txt"))
    check("callset --names-file: a row for the import table slot's address pairs it with the draft's `__imp_` name",
          bool(re.search(r"__imp__HeapAlloc@12 = dword ptr \[0x13cc2bc\] \[HeapAlloc\]\s+2\s+2\s+paired by the names file",
                         out)), True)


callset_import_tests()


def callset_position_tests():
    # pos_orig.s / pos_draft.s (written by hand): five direct calls on both sides, addresses there and decorated names
    # here. With the instruction alignment switched off (it pairs nothing), the callees are paired by their position
    # in the two call sequences; a names file none of whose names is a draft callee says so in one line
    D = os.path.join(HERE, "tests", "data", "callset")
    code = ("import sys; sys.path.insert(0, %r); import callset, neartriage as NT; real = NT.align; "
            "NT.align = lambda A, B, *a, **k: ([],) + tuple(real(A, B, *a, **k)[1:]); "
            "sys.argv = ['callset.py'] + sys.argv[1:]; callset.main()" % os.path.join(HERE, "tools"))
    args = [os.path.join(D, "pos_orig.s"), os.path.join(D, "pos_draft.s"), "--names-file", os.path.join(D, "pos_nomatch.txt")]
    out = subprocess.run([sys.executable, "-c", code] + args, capture_output=True, text=True, cwd=HERE).stdout
    if VERBOSE:
        print(out)
    check("callset: callees the alignment never paired are paired by position in the two call sequences, and the row "
          "says so; none is `never aligned`",
          (len(re.findall(r" = 0x4021?[012]00 \[\w+(?:::\w+)?\]\s+\d\s+\d\s+paired by position", out)), "never aligned" in out,
           bool(re.search(r"\?log@@YAXH@Z = 0x402000 \[Logger::write\]\s+3\s+3", out))), (3, False, True))
    check("callset --names-file: no name of the file is a draft callee: one line says so, with a draft name as the "
          "example, and the pairing goes on without the file",
          out.startswith("names file: it names 3 of the original's callees, and none of its names matches a callee of "
                         "the draft (the draft's are spelled like `?log@@YAXH@Z`"), True)
    out = subprocess.run([sys.executable, os.path.join(HERE, "tools", "callset.py")] + args[:2], capture_output=True,
                         text=True, cwd=HERE).stdout
    check("callset: calls the instruction alignment pairs are not `paired by position`",
          ("paired by position" in out, len(re.findall(r" = 0x402", out))), (False, 3))


callset_position_tests()


def callset_stray_tests():
    # stray_orig.s / stray_draft.s (generated, no compile): the original calls 0x402000 four times and 0xd99ac0 once;
    # the draft calls ?Mul five times (once where the original calls 0xd99ac0: the code before the two calls is the
    # same) and ?ComputeBodyDistance once elsewhere. One stray alignment must not tie 0xd99ac0 to ?Mul's row
    D = os.path.join(HERE, "tests", "data", "callset")
    out = subprocess.run([sys.executable, os.path.join(HERE, "tools", "callset.py"), os.path.join(D, "stray_orig.s"),
                          os.path.join(D, "stray_draft.s")], capture_output=True, text=True, cwd=HERE).stdout
    if VERBOSE:
        print(out)
    check("callset: a callee aligned once with another callee's name (that name mostly another address's) is not "
          "merged into that row; it is paired with the draft's unpaired name of the same count, one row, marked",
          (bool(re.search(r"\?ComputeBodyDistance@Phys@@QAEMPAVBody@@@Z = 0xd99ac0\s+1\s+1\s+paired by position", out)),
           bool(re.search(r"\?Mul@Quat@@QBE\?AV1@ABV1@@Z = 0x402000\s+4\s+5\s+draft \+1", out)),
           "never aligned" in out, "2 addresses of the original" in out), (True, True, False, False))


callset_stray_tests()
