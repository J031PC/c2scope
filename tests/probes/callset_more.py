# tools/callset.py (docs/c2/callset.md): --names-file, several draft names at one address of the original, compiler
# helpers apart from inlining differences, the "probably one function" suggestion, --sequence.
# tests/data/callset/alias_orig.s / alias_draft.s (written by hand, no compile) and alias_names.txt.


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
          (bool(re.search(r"\?one@@YAXH@Z / \?uno@@YAXH@Z = 0x500100\s+2\s+2\s+2 draft names at one address", out)),
           "?uno@@YAXH@Z (never aligned)" in out), (True, False))
    hp = out.split("compiler-inserted helpers")[-1] if "compiler-inserted helpers" in out else ""
    check("callset: __security_check_cookie on the draft's side only is a flag / frame line in its own section, not `the "
          "original expands these sites`, and is not paired with a call of the original by position",
          (bool(re.search(r"@__security_check_cookie@4 \(never aligned\)\s+0\s+1\s+a /GS cookie", hp)),
           "__security_check_cookie@4 =" in out, "3 callee(s) with another count" in out), (True, False, True))
    out = run("--names-file", os.path.join(D, "alias_names.txt"), "--names", "4098a0=Vector3")
    check("callset --names-file: `ADDR NAME` rows (0x or not, comments, rows for addresses not called here) label the "
          "original's addresses and pair them with the draft's names; --names is merged with it",
          ("0x500400 [?four@@YAXXZ] (never aligned with a draft call)" in out,
           bool(re.search(r"\?\?0Vector3@@QAE@ABU0@@Z = 0x4098a0\s+2\s+2\s+paired by --names", out)),
           bool(re.search(r"\?one@@YAXH@Z / \?uno@@YAXH@Z = 0x500100 \[\?one@@YAXH@Z\]\s+2\s+2 .*paired by the names file", out)),
           "unrelated" in out), (True, True, True, False))
    out = run("--sequence")
    sq = out.split("call sequence:")[-1]
    check("callset --sequence: the ordered call lists aligned; a call that moved is one - and one +, each with its address",
          ("original 7 calls, draft 7, 5 in the same order" in sq,
           bool(re.search(r"\+ \?three@@YAXXZ\s+draft only, at \+0x28", sq)),
           bool(re.search(r"- 0x500300\s+original only, at 0x401029", sq)),
           bool(re.search(r"\+ @__security_check_cookie@4\s+draft only", sq))), (True,) * 4)
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import callset as CS
    so = [(k,) for k in ("a", "o1", "b", "o1", "c", "o2")]
    sd = [(k,) for k in ("a", "d1", "b", "d1", "d2", "c")]
    check("callset: two callees without a partner, the same number of calls at the same places of the call sequences, are "
          "suggested as one function; one that stands elsewhere is not",
          CS.suggestions(so, sd, [("o1", "0x4098a0"), ("o2", "0x500300")], [("d1", "??0V@@"), ("d2", "?three@@")]),
          [("0x4098a0", "??0V@@")])
    check("callset: helper names (cookie, chkstk, _ftol2_sse, __EH_prolog3, ___CxxFrameHandler3) are told from callees",
          [bool(CS.helper_note(n)) for n in ("@__security_check_cookie@4", "__chkstk", "__alloca_probe_16", "__ftol2_sse",
                                             "__EH_prolog3", "___CxxFrameHandler3", "?ftol@@YAHM@Z", "_memcpy")],
          [True] * 6 + [False] * 2)
    check("callset: read_names_file reads `ADDR NAME`, `0xADDR NAME`, `ADDR=NAME`, skips comments, keeps two names of one "
          "address", dict(CS.read_names_file(os.path.join(D, "alias_names.txt"))),
          {0x400000: ["?unrelated@@YAXXZ"], 0x500400: ["?four@@YAXXZ"], 0x500100: ["?one@@YAXH@Z", "?uno@@YAXH@Z"]})


callset_more_tests()
