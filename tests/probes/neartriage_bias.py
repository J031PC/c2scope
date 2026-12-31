# neartriage.py values/biased-pointer: the same pointer biased the same way in two loops is one detail line (it was
# printed twice, identically), and the line gives the first use of each stretch on both sides.


def neartriage_bias_tests():
    if X64 or ARCH:
        return
    d = tempfile.mkdtemp(prefix="ntbias_")

    def loop(base, start, uses, va):
        rows = [("lea", "ebp, [esi + 0x%x]" % start)]
        rows += [("mov", "eax, dword ptr [ebp%s]" % (" %s %d" % ("-" if uses[0] < 0 else "+", abs(uses[0])) if uses[0] else "")),
                 ("add", "ebx, eax"),
                 ("mov", "ecx, dword ptr [ebp%s]" % (" %s %d" % ("-" if uses[1] < 0 else "+", abs(uses[1])) if uses[1] else "")),
                 ("add", "ebx, ecx"), ("add", "ebp, 0x20"), ("dec", "edi"), ("jne", "0x%x" % (base + va + 3))]
        return rows

    def write(path, base, start, uses):
        rows = [("push", "ebx"), ("push", "ebp"), ("push", "esi"), ("push", "edi"), ("mov", "esi, ecx"), ("xor", "ebx, ebx"),
                ("mov", "edi, 5")]
        va = 0
        text, at = [], base
        for part in (rows, None, [("mov", "edi, 7")], None, [("mov", "eax, ebx"), ("pop", "edi"), ("pop", "esi"), ("pop", "ebp"),
                                                          ("pop", "ebx"), ("ret", "")]):
            if part is None:
                part = loop(base, start, uses, at - base)
            for mn, ops in part:
                text.append("%08x %s %s\n" % (at, mn, ops))
                at += 3
        open(path, "w").write("".join(text))
        return path
    o = write(os.path.join(d, "o.s"), 0x401000, 0x20, (4, 0))
    m = write(os.path.join(d, "m.s"), 0, 0x28, (-4, -8))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), o, m], capture_output=True, text=True,
                       cwd=HERE)
    if VERBOSE:
        print(r.stdout[-1500:], r.stderr[-400:])
    out = r.stdout
    check("neartriage: a pointer biased the same way in two loops is one `biased pointer` note, with the first use of "
          "each stretch on both sides",
          ("values/biased-pointer" in out, out.count("biased pointer:"),
           "first use at 0x401018 (original) / 0x18 (draft), 0x401033 (original) / 0x33 (draft)" in out),
          (True, 1, True))


neartriage_bias_tests()


def neartriage_next_flags_tests():
    # the `next:` command carries every flag given after `--` (several /I, one with a space), quoted for the shell
    if X64 or ARCH:
        return
    D = os.path.join(HERE, "tests", "data", "neartriage_counts")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), os.path.join(D, "fold_orig.s"),
                        os.path.join(D, "fold_draft.s"), "--src", "x.cpp", "--", "/O2", "/I", "inc1", "/Iinc2", "/I",
                        "inc 3", "/DX=1"], capture_output=True, text=True, cwd=HERE)
    check("neartriage: the next command has every flag after `--`, each /I, an argument with a space quoted",
          "-- /O2 /I inc1 /Iinc2 /I 'inc 3' /DX=1 " in r.stdout, True)


neartriage_next_flags_tests()


def neartriage_next_build_tests():
    # every suggested command carries the build neartriage runs with
    if X64 or ARCH:
        return
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import neartriage as NB
    t = ("uv run tools/lift.py SRC --func F -- /O2   (then uv run tools/slotwant.py SRC --func F -- /O2; no source: "
         "uv run tools/il2c_lift.py lift BINARY VA --size N --c2 BUILD; uv run tools/c2trace.py slots SRC)")
    check("neartriage.with_build: --c2 after every `uv run tools/NAME.py`, the BUILD placeholder filled, none doubled",
          NB.with_build(t, "15.00"),
          "uv run tools/lift.py --c2 15.00 SRC --func F -- /O2   (then uv run tools/slotwant.py --c2 15.00 SRC --func F "
          "-- /O2; no source: uv run tools/il2c_lift.py lift BINARY VA --size N --c2 15.00; uv run tools/c2trace.py "
          "--c2 15.00 slots SRC)")
    D = os.path.join(HERE, "tests", "data", "neartriage_counts")
    run = lambda *a: subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"),
                                     os.path.join(D, "fold_orig.s"), os.path.join(D, "fold_draft.s")] + list(a),
                                    capture_output=True, text=True, cwd=HERE,
                                    env={k: v for k, v in os.environ.items() if k != "C2_BUILD"}).stdout
    a, b = run("--c2", "15.00"), run()
    nx = a[a.find("next: "):]
    check("neartriage --c2 15.00: each command of the next line has --c2 15.00 (lift.py and callset.py here) and the "
          "line ends with the compiler note; the default build adds nothing",
          (nx.count("uv run tools/"), nx.count(".py --c2 15.00 ") + nx.count("--size N --c2 15.00"),
           "[compiler: `--c2 15.00` on every tool named here, or C2_BUILD=15.00" in nx, "--c2" in b.replace("--c2 BUILD", "")),
          (3, 3, True, False))


neartriage_next_build_tests()


def neartriage_member_site_tests():
    # another member at paired sites (tests/data/neartriage_counts/member_*.s, written by hand)
    if X64 or ARCH:
        return
    D = os.path.join(HERE, "tests", "data", "neartriage_counts")
    nt = os.path.join(HERE, "tools", "neartriage.py")
    r = subprocess.run([sys.executable, nt, os.path.join(D, "member_orig.s"), os.path.join(D, "member_draft.s"), "-v"],
                       capture_output=True, text=True, cwd=HERE).stdout
    check("neartriage: paired instructions through one pointer with another displacement are a `values` line with both "
          "addresses and both operands, also when the opcode differs (movsx / movzx)",
          ("values (member): another member at 2 paired site(s), original / draft: 0x401003 `movsx word ptr [esi+0x2bc]` / 0x3 "
           "`movzx word ptr [esi+0x2b4]`; 0x401016 `dword ptr [esi+0x2c0]` / 0x16 `dword ptr [esi+0x2b8]`" in r,
           "usually a wrong field in the source" in r), (True, True))
    r2 = subprocess.run([sys.executable, nt, os.path.join(D, "swap_orig.s"), os.path.join(D, "swap_draft.s"), "-v"],
                        capture_output=True, text=True, cwd=HERE).stdout
    r3 = subprocess.run([sys.executable, nt, os.path.join(D, "fold_orig.s"), os.path.join(D, "fold_draft.s"), "-v"],
                        capture_output=True, text=True, cwd=HERE).stdout
    check("neartriage: no `another member` line for exchanged base / index, nor for frame slots against registers",
          ("another member" in r2, "another member" in r3), (False, False))


neartriage_member_site_tests()


def neartriage_args_tests():
    # `add esp, N` after a call is not the frame's size (tests/data/neartriage_counts/args_*.s, written by hand)
    if X64 or ARCH:
        return
    D = os.path.join(HERE, "tests", "data", "neartriage_counts")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), os.path.join(D, "args_orig.s"),
                        os.path.join(D, "args_draft.s"), "-v"], capture_output=True, text=True, cwd=HERE).stdout
    check("neartriage: both prologues `sub esp, 0x1c` and another `add esp, N` after a call: no frame-size, a `calls "
          "(arguments)` line with the call, both clean-ups, and the /GL + /LTCG tools",
          ("frame-size" in r, "calls (arguments): 1 call(s) pop another number of argument bytes (the draft pushes more"
           in r, "after the call at 0x40100d: add esp, 0x8 at 0x401012 / add esp, 0xc at 0x13" in r,
           all(w in r for w in ("/GL + /LTCG", "c2ltcg.py", "--ltcg", "ltcgstub.py"))), (False, True, True, True))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), os.path.join(D, "epi_orig.s"),
                        os.path.join(D, "epi_draft.s"), "-v"], capture_output=True, text=True, cwd=HERE).stdout
    check("neartriage: the epilogue's `add esp, K` of an EH frame (K = the locals and the EH record) is the frame's "
          "release, not an argument pop",
          ("calls (arguments)" in r, "frame-size: 0x1bc -> 0x148; 0x1c8 -> 0x154 (the epilogue's release)" in r),
          (False, True))

neartriage_args_tests()


def neartriage_member_filter_tests():
    # what the `values (member)` line must not list (tests/data/neartriage_counts/biasloop_*.s, biasadd_*.s; by hand)
    if X64 or ARCH:
        return
    import collections as _c
    import neartriage as N
    D = os.path.join(HERE, "tests", "data", "neartriage_counts")

    def sides(name):
        return N.side(N.read_orig(os.path.join(D, name + "_orig.s"))), N.side(N.read_orig(os.path.join(D, name + "_draft.s")))

    def real(A, B, i, j, shifts=()):
        oa, ob = N._mem_op(A[i], A.frame_reg), N._mem_op(B[j], B.frame_reg)
        rec = _c.Counter({(N._dnum(oa.disp), N._dnum(ob.disp)): 1})
        return N.member_real(dict(i=i, j=j, k=0), A, B, {q: q for q in range(len(A))}, set(shifts), rec)
    A, B = sides("biasloop")
    A2, B2 = sides("biasadd")
    A3, B3 = sides("member")
    check("neartriage member line: not a displacement off a pointer one side starts elsewhere (`lea r, [x+16]` against "
          "`[x+12]`: `[esi+2]` / `[edi+6]`), nor after an `add r, 4` only one side has, nor one a reported bias "
          "explains, nor two loads in another order; a plain other displacement in place stays",
          (real(A, B, 5, 5), real(A2, B2, 3, 4), real(A3, B3, 7, 7, shifts=(8,)), real(A, B, 10, 10),
           real(A3, B3, 7, 7)), (False, False, False, False, True))
    for nm in ("biasloop", "biasadd"):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), os.path.join(D, nm + "_orig.s"),
                            os.path.join(D, nm + "_draft.s"), "-v"], capture_output=True, text=True, cwd=HERE).stdout
        check("neartriage %s: a biased pointer and loads in another order give no `another member` line" % nm,
              ("another member" in r, "biased pointer" in r), (False, True))


neartriage_member_filter_tests()


def neartriage_eh_state_tests():
    # tests/data/neartriage_counts/eh_orig.s / eh_draft.s: `two` and `one` of eh.cpp there (cl 15.00 /O2 /EHsc): the
    # first passes a temporary to each push_back (two EH states per call), the second an existing object (one)
    if X64 or ARCH:
        return
    D = os.path.join(HERE, "tests", "data", "neartriage_counts")
    nt = os.path.join(HERE, "tools", "neartriage.py")
    r = subprocess.run([sys.executable, nt, os.path.join(D, "eh_orig.s"), os.path.join(D, "eh_draft.s"), "-v"],
                       capture_output=True, text=True, cwd=HERE).stdout
    check("neartriage: the EH state stores of both sides in order (an esp frame: byte stores and the dword stores at "
          "their displacements), the first difference, and what one more state means",
          ("frame (EH states): the stores to the EH state field, in listing order: original 8 (0, 1, 0, 2, 3, 2, 0, "
           "-1); draft 4 (0, 1, 0, -1). First difference at store 4: original 2 at 0x7c, draft -1 at" in r,
           "The original has 2 more state(s) (highest 3 against 1)" in r), (True, True))
    r = subprocess.run([sys.executable, nt, os.path.join(D, "eh_orig.s"), os.path.join(D, "eh_orig.s"), "-v"],
                       capture_output=True, text=True, cwd=HERE).stdout
    r2 = subprocess.run([sys.executable, nt, os.path.join(D, "epi_orig.s"), os.path.join(D, "epi_draft.s"), "-v"],
                        capture_output=True, text=True, cwd=HERE).stdout
    check("neartriage: no EH states line when the sequences are the same", ("EH states" in r, "EH states" in r2),
          (False, False))
    import neartriage as N
    S = N.side(N.read_orig(os.path.join(D, "eh_orig.s")))
    check("neartriage eh_states: None without an EH registration, the values in order with one",
          (N.eh_states(N.side(N.read_orig(os.path.join(D, "member_orig.s")))), [v for _k, v in N.eh_states(S)]),
          (None, [0, 1, 0, 2, 3, 2, 0, -1]))


neartriage_eh_state_tests()
