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
           row0.get("draft_only"), row0.get("ends")), (9, 3, (3, 5, 0, 2), "lea sub", "call T"))
    check("neartriage --regions: the differing blocks of --min-lines or more lines, masked (registers, frame slots, "
          "targets), each line with its address; a frame line comes first",
          ("+ 0x3        sub esp, 0x10" in out and "+ 0x6        lea R32, [esp+S]" in out,
           "- 0x401029   call T" in out, out.splitlines()[0].count("frame: the draft has a /GS cookie"),
           len(j.get("hunks", []))), (True, True, 1, 3))
    r = subprocess.run([sys.executable, nt, os.path.join(D, "alias_orig.s"), os.path.join(D, "alias_orig.s"), "--regions"],
                       capture_output=True, text=True, cwd=HERE)
    check("neartriage --regions: two equal listings have no differing region and no block",
          ("9; 9 with nothing on one side only" in r.stdout, "0 block(s)" in r.stdout), (True, True))
    if lacking("rules"):
        return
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
