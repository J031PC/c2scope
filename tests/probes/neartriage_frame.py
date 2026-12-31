# neartriage.py: the lines printed before any class when one side's frame has a /GS cookie, an EH frame or an aligned
# stack that the other lacks, and `slot sharing is off` under a frame several times larger (docs/c2/neartriage.md
# "The frame first", docs/c2/slots.md 1a). tests/data/neartriage_frame/frame.cpp, untraced compiles.


def neartriage_frame_tests():
    if X64 or ARCH or lacking("rules"):
        return
    d = tempfile.mkdtemp(prefix="ntframe_")
    src = os.path.join(HERE, "tests", "data", "neartriage_frame", "frame.cpp")

    def build(tag, *flags):
        asm = os.path.join(d, tag + ".asm")
        subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/TP", "/FAsc",
                        "/Fa" + asm, "/Fo" + os.path.join(d, tag + ".obj")] + list(flags) + [src],
                       capture_output=True, cwd=HERE)
        return asm

    def run(orig_asm, of, draft_asm, df):
        o = orig_from_listing(orig_asm, "?%s@@" % of, os.path.join(d, "o_%s.s" % of))
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), o, draft_asm, "--func",
                            "?%s@@" % df], capture_output=True, text=True, cwd=HERE)
        if VERBOSE:
            print(r.stdout[-1500:], r.stderr[-500:])
        return r.stdout
    plain, gs, eh = build("plain", "/GS-"), build("gs", "/GS"), build("eh", "/GS-", "/EHsc")
    first = lambda out: (out.splitlines() or [""])[0]
    a, b = run(plain, "gs", gs, "gs"), run(gs, "gs", plain, "gs")
    check("neartriage: a /GS cookie on one side only is the first line, with the flag and the trigger (either side; the "
          "original's by the `xor eax, esp` idiom, without names)",
          ("frame: the draft has a /GS cookie" in first(a), "/GS-" in first(a), "char b[5]" in first(a),
           "frame: the original has a /GS cookie" in first(b), "Fix this first" in first(a)), (True,) * 5)
    a, b = run(plain, "eh", eh, "eh"), run(eh, "eh", plain, "eh")
    check("neartriage: an EH frame on one side only is the first line (either side)",
          ("frame: the draft has an EH frame" in first(a), "/EHsc" in first(a),
           "frame: the original has an EH frame" in first(b)), (True,) * 3)
    a = run(plain, "al_p", plain, "al_a")
    check("neartriage: `and esp, -16` on one side only is the first line and names a 16-byte-aligned type",
          ("frame: the draft aligns its stack (`and esp, -16`)" in first(a), "__declspec(align(16))" in first(a)),
          (True, True))
    a, b = run(plain, "sh_own", plain, "sh_inl"), run(plain, "sh_inl", plain, "sh_own")
    check("neartriage: a frame several times larger with a slot per address-taken temporary: `slot sharing is off` "
          "names the side and both known causes",
          ("slot sharing is off in the original" in a, "slots.md 1a" in a, "volatile" in a and "inline helpers" in a,
           "slot sharing is off in the draft" in b), (True,) * 4)
    sse = build("sse", "/GS-", "/arch:SSE", "/fp:fast")
    a, b = run(sse, "fl", plain, "fl"), run(plain, "fl", sse, "fl")
    check("neartriage: x87 float code on one side and SSE scalar on the other is the first line and names the flag "
          "(either side)",
          ("frame: the draft's float code is x87" in first(a), "compile the draft with /arch:SSE and /fp:fast" in first(a),
           "frame: the original's float code is x87" in first(b), "without /arch:SSE" in first(b)), (True,) * 4)
    a = run(sse, "nrm_f", sse, "nrm_d")
    check("neartriage: both sides SSE, one with its arithmetic on x87: a line that names doubles in the expression",
          ("the draft does" in a and "arithmetic operations on x87" in a, "x87.md" in a, "/arch:SSE2" in first(a)),
          (True, True, False))
    a = run(plain, "gs", plain, "gs")
    check("neartriage: no frame line when the two sides agree", "frame:" in a, False)


neartriage_frame_tests()
