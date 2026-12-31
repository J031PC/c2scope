# neartriage.py --regions (a big function region by region, registers / slots / targets masked) and `neartriage.py
# listing OBJ --func F` (an object's function in the orig.s form with relocation names). docs/c2/neartriage.md 1.3, 1.4.


def neartriage_regions_tests():
    if X64 or ARCH:
        return
    D = os.path.join(HERE, "tests", "data", "callset")
    nt = os.path.join(HERE, "tools", "neartriage.py")
    d = tempfile.mkdtemp(prefix="ntreg_")
    js = os.path.join(d, "r.json")
    r = subprocess.run([sys.executable, nt, os.path.join(D, "alias_orig.s"), os.path.join(D, "alias_draft.s"), "--regions",
                        "--min-lines", "2", "--json", js], capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-2500:], r.stderr[-500:])
    out = r.stdout
    j = json.load(open(js)) if os.path.exists(js) else {}
    row0 = next((x for x in j.get("rows", []) if x["region"] == 0), {})
    check("neartriage --regions: the original cut at calls, compares and branches; per region the two counts, the lines on "
          "one side only and the opcodes that differ",
          (j.get("n"), j.get("same"), (row0.get("orig"), row0.get("draft"), row0.get("missing"), row0.get("extra")),
           row0.get("draft_only"), row0.get("ends")), (9, 2, (3, 5, 0, 2), "lea sub", "call T"))
    check("neartriage --regions: the differing blocks of --min-lines or more lines, masked (registers, frame slots, "
          "targets), each line with its address; a frame line comes first",
          ("+ 0x3        sub esp, 0x10" in out and "+ 0x6        lea R32, [esp+S]" in out,
           "- 0x40101f   push 0x1" in out, out.splitlines()[0].count("frame: the draft has a /GS cookie"),
           len(j.get("hunks", []))), (True, True, 1, 3))
    r = subprocess.run([sys.executable, nt, os.path.join(D, "alias_orig.s"), os.path.join(D, "alias_orig.s"), "--regions"],
                       capture_output=True, text=True, cwd=HERE)
    check("neartriage --regions: two equal listings have no differing region and no block",
          ("9; 9 with nothing on one side only" in r.stdout, "0 block(s)" in r.stdout), (True, True))
    r = subprocess.run([sys.executable, nt, os.path.join(D, "alias_orig.s"), os.path.join(D, "alias_draft.s"), "--regions",
                        "--region", "0"], capture_output=True, text=True, cwd=HERE)
    r2 = subprocess.run([sys.executable, nt, os.path.join(D, "alias_orig.s"), os.path.join(D, "alias_draft.s"),
                         "--region", "44"], capture_output=True, text=True, cwd=HERE)
    check("neartriage --regions --region K: one region in full, side by side, each line = / ~ / - / + with both "
          "addresses; a region that does not exist says which there are",
          ("region 0: original 3 instruction(s), draft 5; 3 equal" in r.stdout,
           [x[:1] for x in r.stdout.splitlines() if x[:2] in ("= ", "+ ", "- ", "~ ")],
           "= 0x401003   0xa        call T" in r.stdout, "no region 44: the original has regions 0 .. 8" in r2.stdout),
          (True, ["=", "=", "+", "+", "="], True, True))
    if lacking("rules"):
        return
    # the first lines' opcode counts: value-returning operators against member-by-member code (x87.md 13 rule 3)
    obj = os.path.join(d, "c.obj")
    subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/TP", "/GS-",
                    "/arch:SSE", "/fp:fast", "/Fo" + obj, os.path.join(HERE, "tests", "data", "rules", "RX_ssecls.cpp")],
                   capture_output=True, cwd=HERE)
    for fn in ("w3", "w3b", "w1b", "w1d"):
        subprocess.run([sys.executable, nt, "listing", obj, "--func", "?%s@@" % fn, "-o", os.path.join(d, fn + ".s")],
                       capture_output=True, text=True, cwd=HERE)
    r = subprocess.run([sys.executable, nt, os.path.join(d, "w3b.s"), os.path.join(d, "w3.s")], capture_output=True,
                       text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[:1500])
    check("neartriage: the largest opcode count differences are a first line (`counts:`), and more stores to / loads "
          "from frame slots on one side is said as temporaries kept in memory",
          ("counts: opcode counts, original vs draft (the largest differences): mov 3 vs 9" in r.stdout,
           "counts: the draft has 3 more store(s) to frame slots and 3 more load(s) from them" in r.stdout,
           r.stdout.find("counts: ") < r.stdout.find("structure")), (True, True, True))
    src = os.path.join(HERE, "tests", "data", "neartriage_frame", "frame.cpp")
    obj, asm = os.path.join(d, "f.obj"), os.path.join(d, "f.asm")
    subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/TP", "/GS-",
                    "/arch:SSE", "/fp:fast", "/FAsc", "/Fa" + asm, "/Fo" + obj, src], capture_output=True, cwd=HERE)
    got = []
    for fn, want in (("sh_own", ("call ??0V@@QAE@H@Z", "call ?use@@YAXABUV@@@Z", "jmp dword ptr [eax*4 + $LN")),
                     ("fl", ("dword ptr [__real@3f000000]",))):
        s_ = os.path.join(d, fn + ".s")
        r = subprocess.run([sys.executable, nt, "listing", obj, "--func", "?%s@@" % fn, "-o", s_], capture_output=True,
                           text=True, cwd=HERE)
        text = open(s_).read() if os.path.exists(s_) else ""
        back = [subprocess.run([sys.executable, nt, s_, x, "--func", "?%s@@" % fn], capture_output=True, text=True,
                               cwd=HERE).stdout.split()[1:2] for x in (obj, asm)]
        got.append((all(w in text for w in want), bool(re.match(r"00000000 \w+", text)), back))
    check("neartriage listing: an object's function as `VA mnemonic operands` with the relocations' names (call targets, "
          "constants, the jump table), read back as a match against the object and the /FAsc listing",
          got, [(True, True, [["match"], ["match"]])] * 2)


neartriage_regions_tests()


def neartriage_listing_src_tests():
    # `listing SNIPPET.cpp --func F -- FLAGS`: compile and print (the "try a shape" command)
    if X64 or ARCH or lacking("rules"):
        return
    nt = os.path.join(HERE, "tools", "neartriage.py")
    src = os.path.join(HERE, "tests", "data", "rules", "RX_ssecls.cpp")
    r = subprocess.run([sys.executable, nt, "listing", src, "--func", "?w3b@@", "--", "/O2", "/TP", "/arch:SSE", "/fp:fast",
                        "/GS-"], capture_output=True, text=True, cwd=HERE)
    d = tempfile.mkdtemp(prefix="ntsrc_")
    bad = os.path.join(d, "bad.cpp")
    open(bad, "w").write("int f(int a) { return nowhere(a); }\n")
    r2 = subprocess.run([sys.executable, nt, "listing", bad, "--func", "f"], capture_output=True, text=True, cwd=HERE)
    check("neartriage listing SNIPPET.cpp --func F -- FLAGS: the snippet is compiled with the flags and the function "
          "printed; a compile error is shown with the compiler it ran under",
          (r.stdout.startswith("00000000 mov eax, dword ptr [esp + 8]"), r.stdout.count("addss"), r.stdout.count("ret"),
           r2.returncode, "C3861" in r2.stderr, "neartriage listing: the compile failed (cl " in r2.stderr),
          (True, 6, 1, 2, True, True))


neartriage_listing_src_tests()


def neartriage_fold_tests():
    # counts: operations that read a frame slot as their operand on one side only (hand-written listings)
    if X64 or ARCH:
        return
    D = os.path.join(HERE, "tests", "data", "neartriage_counts")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), os.path.join(D, "fold_orig.s"),
                        os.path.join(D, "fold_draft.s")], capture_output=True, text=True, cwd=HERE)
    check("neartriage: per opcode, how many instances read a frame slot as their operand against a register, when the "
          "sides differ (a `counts:` line)",
          ("counts: operations that read a frame slot as their operand (the rest take a register), original vs draft: "
           "shufps 4 of 4 vs 0 of 4, addps 4 of 4 vs 0 of 4" in r.stdout,), (True,))


neartriage_fold_tests()


def neartriage_region_pairing_tests():
    # 40 call blocks of four repeating bodies; the draft lacks blocks 10..12 and has four new ones after block 29
    # (tests/data/neartriage_counts/drift_*.s, generated, no compile). Paired in order the rows were drift.
    if X64 or ARCH:
        return
    D = os.path.join(HERE, "tests", "data", "neartriage_counts")
    nt = os.path.join(HERE, "tools", "neartriage.py")
    d = tempfile.mkdtemp(prefix="ntpair_")
    js = os.path.join(d, "r.json")
    r = subprocess.run([sys.executable, nt, os.path.join(D, "drift_orig.s"), os.path.join(D, "drift_draft.s"), "--regions",
                        "--json", js], capture_output=True, text=True, cwd=HERE)
    j = json.load(open(js)) if os.path.exists(js) else {}
    rows = sorted((x["region"], x["orig"], x["draft"], x["missing"], x["extra"]) for x in j.get("rows", []))
    check("neartriage --regions: the two sides' regions are paired by content: three blocks the draft lacks are three "
          "rows, the blocks after them pair with their counterparts again, four blocks only the draft has are one row",
          (j.get("n"), j.get("same"), j.get("unpaired"), rows),
          (41, 37, [3, 4], [(10, 23, 0, 23, 0), (11, 25, 0, 25, 0), (12, 19, 0, 19, 0), (29, 21, 109, 0, 88)]))
    r = subprocess.run([sys.executable, nt, os.path.join(D, "drift_orig.s"), os.path.join(D, "drift_draft.s"), "--regions",
                        "--cut", "calls", "--every", "4", "--json", js], capture_output=True, text=True, cwd=HERE)
    j = json.load(open(js)) if os.path.exists(js) else {}
    r2 = subprocess.run([sys.executable, nt, os.path.join(D, "drift_orig.s"), os.path.join(D, "drift_draft.s"), "--regions",
                         "--cut", "branches", "--json", js], capture_output=True, text=True, cwd=HERE)
    j2 = json.load(open(js)) if os.path.exists(js) else {}
    check("neartriage --regions --cut calls --every 4: a region ends at each fourth call (41 regions become 11); "
          "--cut branches: a function without a branch is one region",
          (j.get("n"), "cut: calls, every 4" in r.stdout, j2.get("n")), (11, True, 1))
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import neartriage as NTP
    a, b, c, x = ("mov R32, [R32+0x4]", "call T"), ("add R32, 0x1", "call T"), ("push R32", "push R32", "call T"), ("xor R32, R32",)
    check("neartriage.pair_regions: equal regions pair across a gap on either side; a region with half its instructions "
          "in common pairs, one with less does not",
          (NTP.pair_regions([a, b, c, a, b], [a, c, a, x, b]), NTP.pair_regions([c], [("push R32", "pop R32", "call T")]),
           NTP.pair_regions([a], [x])), ([(0, 0), (2, 1), (3, 2), (4, 4)], [(0, 0)], []))


neartriage_region_pairing_tests()


def neartriage_region_swap_tests():
    # [a+b] against [b+a]: equal under the mask, counted in one line (tests/data/neartriage_counts/swap_*.s, by hand)
    if X64 or ARCH:
        return
    D = os.path.join(HERE, "tests", "data", "neartriage_counts")
    d = tempfile.mkdtemp(prefix="ntswap_")
    js = os.path.join(d, "r.json")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), os.path.join(D, "swap_orig.s"),
                        os.path.join(D, "swap_draft.s"), "--regions", "--json", js], capture_output=True, text=True, cwd=HERE)
    j = json.load(open(js)) if os.path.exists(js) else {}
    check("neartriage --regions: addresses with base and index exchanged are paired as equal and counted in one line "
          "(two of three here: the third has them the same way round), with the operand-order tools named",
          (len(j.get("swaps", [])), j.get("missing"), j.get("extra"),
           "2 paired address(es) have base and index exchanged" in r.stdout, "addrwhy.py" in r.stdout),
          (2, 1, 0, True, True))


neartriage_region_swap_tests()


def neartriage_member_tests():
    # values: one side reads members through the pointer at each use, the other keeps locals (neartriage_counts/member.cpp)
    if X64 or ARCH or lacking("rules"):
        return
    d = tempfile.mkdtemp(prefix="ntmem_")
    nt, obj = os.path.join(HERE, "tools", "neartriage.py"), os.path.join(d, "m.obj")
    subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/TP", "/GS-",
                    "/Fo" + obj, os.path.join(HERE, "tests", "data", "neartriage_counts", "member.cpp")],
                   capture_output=True, cwd=HERE)
    for fn in ("reread", "cached"):
        subprocess.run([sys.executable, nt, "listing", obj, "--func", "?%s@@" % fn, "-o", os.path.join(d, fn + ".s")],
                       capture_output=True, cwd=HERE)
    run = lambda a, b: subprocess.run([sys.executable, nt, os.path.join(d, a + ".s"), os.path.join(d, b + ".s")],
                                      capture_output=True, text=True, cwd=HERE).stdout
    o1, o2, o3 = run("reread", "cached"), run("cached", "reread"), run("reread", "reread")
    check("neartriage: many more reads [reg + disp] of the same displacements on one side is a `values:` line (the "
          "members read again through the pointer against kept in locals), either way round, with loadcse.md named; "
          "none for equal listings",
          ("values: the original reads memory through a pointer" in o1 and "+0x4 " in o1 and "docs/c2/loadcse.md" in o1,
           "values: the draft reads memory through a pointer" in o2, "reads memory through a pointer" in o3),
          (True, True, False))


neartriage_member_tests()


def neartriage_region_moved_tests():
    # a block of three call blocks that the original has late and the draft early (neartriage_counts/moved_*.s, generated)
    if X64 or ARCH:
        return
    D = os.path.join(HERE, "tests", "data", "neartriage_counts")
    d = tempfile.mkdtemp(prefix="ntmov_")
    js = os.path.join(d, "r.json")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), os.path.join(D, "moved_orig.s"),
                        os.path.join(D, "moved_draft.s"), "--regions", "--json", js], capture_output=True, text=True, cwd=HERE)
    j = json.load(open(js)) if os.path.exists(js) else {}
    m = (j.get("moved") or [{}])[0]
    check("neartriage --regions: draft-only code that is original-only code elsewhere is one `moved:` line (draft region "
          "= original regions, the placement named as the lever), and its rows are marked",
          (len(j.get("moved", [])), m.get("draft_region"), m.get("orig_regions"), m.get("draft_n"), m.get("orig_n"),
           m.get("common"), "moved: draft region 4 (45 instructions only in the draft" in r.stdout and
           "= original regions 16-18" in r.stdout and "which arm of the branch is the fall-through" in r.stdout,
           r.stdout.count("of these moved: see `moved:`]"), sorted(x["moved"] for x in j.get("rows", []))),
          (1, 4, [16, 17, 18], 45, 45, 1.0, True, 4, [15, 15, 15, 45]))
    check("neartriage --regions: `in place: N of M original instructions paired in place after masking` in the header "
          "and the JSON; a moved block's instructions are not in place",
          ((j.get("in_place"), j.get("in_place_of"), j.get("in_place_share")),
           "in place: 301 of 346 original instructions paired in place after masking (87.0%" in r.stdout),
          ((301, 346, 0.8699), True))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), os.path.join(D, "moved_orig.s"),
                        os.path.join(D, "moved_orig.s"), "--regions", "--json", js], capture_output=True, text=True, cwd=HERE)
    j = json.load(open(js)) if os.path.exists(js) else {}
    check("neartriage --regions: a listing against itself is 100% in place", (j.get("in_place"), j.get("in_place_share")),
          (346, 1.0))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), os.path.join(D, "drift_orig.s"),
                        os.path.join(D, "drift_draft.s"), "--regions", "--json", js], capture_output=True, text=True, cwd=HERE)
    j = json.load(open(js)) if os.path.exists(js) else {}
    check("neartriage --regions: blocks one side lacks and other blocks the other side has are not `moved`",
          (j.get("moved"), "moved:" in r.stdout), ([], False))


neartriage_region_moved_tests()
