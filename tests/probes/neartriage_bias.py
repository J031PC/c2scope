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


def neartriage_site_guard_tests():
    # paired-site findings only where the sites are one site (args2_*.s, eff_*.s by hand; a switch built here)
    if X64 or ARCH:
        return
    D = os.path.join(HERE, "tests", "data", "neartriage_counts")
    nt = os.path.join(HERE, "tools", "neartriage.py")
    run = lambda *a: subprocess.run([sys.executable, nt] + list(a), capture_output=True, text=True, cwd=HERE).stdout
    r = run(os.path.join(D, "args2_orig.s"), os.path.join(D, "args2_draft.s"), "-v")
    check("neartriage: the pops after two different callees (by name) are not a `calls (arguments)` finding",
          ("calls (arguments)" in r, "the pops after two different calls were paired" in r), (False, True))
    r = run(os.path.join(D, "eff_orig.s"), os.path.join(D, "eff_draft.s"), "-v")
    import neartriage as N
    A, B = (N.side(N.read_orig(os.path.join(D, "eff_%s.s" % x))) for x in ("orig", "draft"))
    import collections as _c
    check("neartriage: `[ebx+0x50]` against `add eax, 0x48 .. [eax+8]` is one address: no `another member` line (and the "
          "site filter alone says so too)",
          ("another member" in r, N.member_real(dict(i=2, j=3, k=0), A, B, {0: 0, 1: 1, 2: 3, 3: 4}, set(),
                                                _c.Counter({(0x50, 8): 1}))), (False, False))
    d = tempfile.mkdtemp(prefix="ntsw_")

    def listing(name, order, table=True):
        body = dict(A=["mov eax, 1", "push eax", "call 0x403000", "add esp, 4", "mov edx, dword ptr [esi + 0x10]",
                       "add eax, edx", "mov dword ptr [esi + 0x14], eax", "mov ecx, dword ptr [esi + 0x18]",
                       "sub eax, ecx", "jmp @J"],
                    B=["mov ecx, dword ptr [esi + 4]", "push ecx", "push 2", "call 0x403100", "add esp, 8",
                       "mov edx, dword ptr [esi + 0x20]", "imul eax, edx", "mov dword ptr [esi + 0x24], eax",
                       "xor eax, 5", "jmp @J"],
                    C=["mov eax, 3", "mov edx, dword ptr [esi + 0x30]", "push edx", "push eax", "push 7",
                       "call 0x403200", "add esp, 0xc", "mov dword ptr [esi + 0x34], eax", "neg eax", "jmp @J"],
                    D=["xor eax, eax", "jmp @J"])
        b = [(None, "push esi"), (None, "mov esi, ecx"), (None, "mov eax, dword ptr [esi]"), (None, "cmp eax, 2"),
             (None, "ja @D"), (None, "jmp dword ptr [eax*4 + 0x402000]")]
        for k in order:
            b += [(k if q == 0 else None, t) for q, t in enumerate(body[k])]
        b += [("J", "mov dword ptr [esi + 8], eax"), (None, "pop esi"), (None, "ret")]
        lab = {l: 0x401000 + 4 * k for k, (l, _t) in enumerate(b) if l}
        text = "".join("%08x  %s\n" % (0x401000 + 4 * k, re.sub(r"@(\w+)", lambda m: "0x%x" % lab[m.group(1)], t))
                       for k, (_l, t) in enumerate(b))
        if table:
            text += "#table 00402000 %s\n" % " ".join("%08x" % lab[x] for x in "ABC")
        q = os.path.join(d, name)
        open(q, "w").write(text)
        return q
    o, m = listing("o.s", "ABCD"), listing("m.s", "CABD")
    r = run(o, m, "-v")
    l1 = r.splitlines()[0] if r else ""
    check("neartriage (default verdict) on a switch whose case bodies are in another order: line one is the original's "
          "order, the next step is --by-case (not icount), and no paired-site finding is printed",
          ("case bodies in another order: the original's order is 0, 1, 2, default (the draft's: 2, 0, 1, default)" in l1,
           bool(re.search(r"^    next: uv run tools/neartriage\.py .* --by-case", r, re.M)), "icount.py" in r,
           "calls (arguments)" in r or "values (member)" in r), (True, True, False, False))
    r = run(o, m, "--regions")
    check("neartriage --regions: a moved block that is a case body says so, without the branch-sense hint",
          ("A case body in another position" in r, "which arm of the branch is the fall-through" in r,
           "case bodies in another order: the original's order is 0, 1, 2, default" in r), (True, False, True))
    r = run(listing("o2.s", "ABCD", table=False), m)
    check("neartriage: a jump table that cannot be read: line one says the case order was not checked and what to give",
          "switch: the function has a jump table and the order of its case bodies was not checked" in
          (r.splitlines() or [""])[0] and "--image EXE" in r, True)
    r = run(o, listing("s.s", "ABCD"), "-v")
    check("neartriage: the same order: no case-order line", "case bodies" in r or "switch:" in r, False)


neartriage_site_guard_tests()


def neartriage_frame_pointer_tests():
    if X64 or ARCH:
        return
    D = os.path.join(HERE, "tests", "data", "neartriage_counts")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), os.path.join(D, "epi_orig.s"),
                        os.path.join(D, "epi_draft.s")], capture_output=True, text=True, cwd=HERE).stdout
    check("neartriage: another frame size is a first line that names the tools that list the original's slots",
          ("frame: the frame is 444 bytes in the original and 328 in the draft" in r, "c2trace.py slots SRC --func F --orig"
           in r, "framefields.py" in r), (True, True, True))


neartriage_frame_pointer_tests()


def neartriage_probe_frame_tests():
    # chk_*.s (a stack-probe prologue), row_*.s (three fields of one row read in a rotated order); by hand
    if X64 or ARCH:
        return
    D = os.path.join(HERE, "tests", "data", "neartriage_counts")
    nt = os.path.join(HERE, "tools", "neartriage.py")
    run = lambda *a: subprocess.run([sys.executable, nt] + list(a), capture_output=True, text=True, cwd=HERE).stdout
    r = run(os.path.join(D, "chk_orig.s"), os.path.join(D, "chk_draft.s"), "-v")
    check("neartriage: `mov eax, N; call __chkstk` is the frame size; another N and the epilogue's `add esp` after the "
          "last call are frame-size, not values and not `calls (arguments)`",
          (bool(re.search(r"^chk_draft\.s\s+frame-size\s", r, re.M)), "calls (arguments)" in r,
           "0x1a0c -> 0x19a0 (through the stack probe" in r, "0x1a10 -> 0x19a4 (the epilogue's release)" in r,
           "the frame is 6668 bytes in the original and 6560 in the draft" in r), (True, False, True, True, True))
    r = run(os.path.join(D, "row_orig.s"), os.path.join(D, "row_draft.s"), "-v")
    check("neartriage: the same three fields read in another order, 8 instructions apart, are no `another member` line",
          "another member" in r, False)
    a_ = (os.path.join(D, "chk_orig.s"), os.path.join(D, "chk_draft.s"))
    r0, r1 = run(*a_, "--regions"), run(*a_, "--regions", "--region", "0")
    check("neartriage --region K: the function-wide first lines (counts:, frame:) come only without --region",
          ("frame: the frame is" in r0, "counts:" in r1 or "frame:" in r1, len(r1) > 40), (True, False, True))


neartriage_probe_frame_tests()


def neartriage_mul_fold_tests():
    # mul_orig.s / mul_draft.s: `stores` and `store` of mul.cpp there (cl 15.00 /O2 /arch:SSE /fp:fast): the steps
    # in separate statements keep two mulss, one expression folds its two constants into one
    if X64 or ARCH:
        return
    D = os.path.join(HERE, "tests", "data", "neartriage_counts")
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), os.path.join(D, "mul_orig.s"),
                        os.path.join(D, "mul_draft.s")], capture_output=True, text=True, cwd=HERE).stdout
    check("neartriage: more mulss in the original than in the draft: a `counts: multiplies` first line with the "
          "/fp:fast folding rule and which way to write it",
          ("counts: multiplies: 4 mulss / mulsd by a constant in the original, 2 in the draft" in r,
           "The original has more: write its steps as separate statements" in r, "x87.md 13 rule 5" in r),
          (True, True, True))


neartriage_mul_fold_tests()


def neartriage_float_const_tests():
    if X64 or ARCH:
        return
    import struct as _st
    import neartriage as N

    class O:
        addrs = [0x401000, 0x401008, 0x401010, 0x401018]
        decoded = [("mulss", "xmm0, dword ptr [0x13f26dc]"), ("mulsd", "xmm1, qword ptr [0x13f26e0]"),
                   ("mov", "eax, dword ptr [0x13f26dc]"), ("fld", "dword ptr [0x99999999]")]
    mem = {0x13f26dc: _st.pack("<f", 1 / 255.0), 0x13f26e0: _st.pack("<d", 2.5)}
    c = N.float_consts(O, lambda va, n: mem.get(va, b"")[:n])
    out = N.annotate_consts(["region 0: ..", "~ 0x401000   0x0        mulss xmm0, dword ptr [A] | mulss xmm1, dword ptr [A]",
                             "- 0x401008              mulsd xmm1, qword ptr [A]", "+            0x8        nop"], c)
    check("neartriage --region with --image: the original's float constants by value (4 bytes a float, 8 a double); "
          "integer reads and addresses outside the image are left alone",
          (sorted(c), out[1].endswith("; [0x13f26dc] = 0.00392156886f"), out[2].endswith("; [0x13f26e0] = 2.5"),
           out[3]), ([0x401000, 0x401008], True, True, "+            0x8        nop"))


neartriage_float_const_tests()


def neartriage_round7_tests():
    # tests/data/neartriage_tab: p.cpp (cl 14.00 /O2 /TP) and listings made from its object: sw.s (`neartriage.py
    # listing`: tables left out, relocation names), lin.s (a linear disassembly at 0x401000 with the jump table's
    # bytes decoded as instructions), lin_off.s (the same in the offset form `+0xOFF`), st_and.s / st_if.s
    if X64 or ARCH:
        return
    import neartriage as NT
    D = os.path.join(HERE, "tests", "data", "neartriage_tab")
    nt = os.path.join(HERE, "tools", "neartriage.py")
    run = lambda *a: subprocess.run([sys.executable, nt] + list(a), capture_output=True, text=True, cwd=HERE)
    ff = {n: NT.frame_facts(NT.read_orig(os.path.join(D, n))) for n in ("sw.s", "lin.s", "lin_off.s")}
    check("neartriage counts: a jump table decoded as instructions is cut on every input (addresses, the offset form "
          "placed by position): the same opcode counts as the listing without the table",
          (sum(ff["sw.s"]["mn"].values()), ff["lin.s"]["mn"] == ff["sw.s"]["mn"], ff["lin_off.s"]["mn"] == ff["sw.s"]["mn"]),
          (81, True, True))
    a_ = NT.frame_facts([("rep", "movsd dword ptr es:[edi], dword ptr [esi]"), ("lock", "inc dword ptr [eax]")])["mn"]
    b_ = NT.frame_facts([("rep movsd", "dword ptr es:[edi], dword ptr [esi]"), ("lock inc", "dword ptr [eax]")])["mn"]
    check("neartriage counts: a prefix and its instruction are one mnemonic however the input splits them",
          (dict(a_), a_ == b_), ({"rep movsd": 1, "lock inc": 1}, True))
    lst = NT.tsweep.Instrs([("mov", "eax, 1"), ("DD", "$LN4@f"), ("ret", "")])
    lst.listing, lst.decoded = False, [("mov", "eax, 1", False, False), ("db", "00000000", False, False), ("ret", "", False, False)]
    check("neartriage counts: a data row of the draft (a table entry in a listing) is no instruction",
          dict(NT.frame_facts(lst)["mn"]), {"mov": 1, "ret": 1})
    r = run(os.path.join(D, "sw.s"), os.path.join(D, "lin.s"), "--regions", "--image", os.path.join(D, "no_such.exe"))
    check("neartriage ORIG DRAFT --regions --image EXE is accepted (no usage error)",
          (r.returncode, "usage:" in r.stderr, "in place: 81 of 81" in r.stdout), (0, False, True))
    r = run(os.path.join(D, "st_and.s"), os.path.join(D, "st_if.s")).stdout
    check("neartriage counts: byte stores by kind (immediate / register / setcc result) when they differ",
          "counts: byte stores, original vs draft: of an immediate 0 vs 4, of a register 3 vs 0, of a setcc result 1 vs 1"
          in r, True)
    check("neartriage counts: no byte-store line when the kinds are equal",
          "byte stores" in run(os.path.join(D, "st_if.s"), os.path.join(D, "st_if.s")).stdout, False)
    # multiplies by a constant only
    d = tempfile.mkdtemp(prefix="ntmul_")
    body = lambda n: ("00000000 movss xmm0, dword ptr [esi + 4]\n00000005 movss xmm1, dword ptr [esi + 8]\n" +
                      "".join("%08x mulss xmm0, xmm1\n" % (0x10 + 4 * k) for k in range(n)) +
                      "00000040 mulss xmm0, dword ptr [__real@3f000000]\n00000048 movss dword ptr [esi], xmm0\n00000050 ret\n")
    for n, k in (("o.s", 4), ("d.s", 1)):
        open(os.path.join(d, n), "w").write(body(k))
    check("neartriage: more mulss of two variables on one side is no `multiplies` (constant folding) line",
          "multiplies:" in run(os.path.join(d, "o.s"), os.path.join(d, "d.s")).stdout, False)
    # --regions: a region end one side lacks (a call the draft does not make): the code behind it pairs across the border
    regs, ops = ["eax", "ecx", "edx"], ["add", "sub", "xor", "and", "or", "imul"]

    def listing(skip):
        rows = ["push esi", "mov esi, ecx"]
        for q in range(6):
            rows += ["%s %s, dword ptr [esi + 0x%x]" % (ops[(q * 7 + k * 3) % 6], regs[(q + k) % 3], 4 * ((q * 5 + k) % 23))
                     for k in range(14)]
            rows += [] if skip and q == 2 else ["push eax", "call 0x40%d000" % (q + 2), "add esp, 4"]
        return "".join("%08x %s\n" % (0x401000 + 4 * k, x) for k, x in enumerate(rows + ["pop esi", "ret"]))
    open(os.path.join(d, "bo.s"), "w").write(listing(False))
    open(os.path.join(d, "bd.s"), "w").write(listing(True))
    r = run(os.path.join(d, "bo.s"), os.path.join(d, "bd.s"), "--regions").stdout
    check("neartriage --regions: code in region K of the original and K+1 of the draft is paired across the border, "
          "not `only in the original` plus `moved:`",
          (bool(re.search(r"103 instruction\(s\) paired, 3 only in the original, 0 only in the draft", r)),
           "paired across a region border" in r, "moved:" in r), (True, True, False))
    # listing: several functions in one run
    A, B = NT.read_orig(os.path.join(D, "sw.s")), NT.read_orig(os.path.join(D, "lin_off.s"))
    check("neartriage: the offset-form listing says where its table was cut",
          "are read as the function's jump table(s)" in (getattr(B, "dropped", None) or ""), True)


neartriage_round7_tests()


def neartriage_round9_tests():
    # tests/data/neartriage_tab/fc_*.s: fc.cpp (cl 14.00 /O2 /TP) as `neartriage.py listing` prints it (the draft,
    # `__real@` names) and the same at 0xd9a000 with its constants at absolute addresses (the original)
    if X64 or ARCH:
        return
    import struct
    import neartriage as NT
    D = os.path.join(HERE, "tests", "data", "neartriage_tab")
    d = tempfile.mkdtemp(prefix="ntfc_")

    def image(second):
        """A PE with the two constants at the addresses fc_orig.s reads (0x1470f20, 0x1470f28)."""
        data = struct.pack("<dd", 3.5, second)
        h = bytearray(0x200)
        h[:2], h[0x40:0x44] = b"MZ", b"PE\0\0"
        struct.pack_into("<I", h, 0x3c, 0x40)
        struct.pack_into("<HHIIIHH", h, 0x44, 0x14c, 1, 0, 0, 0, 224, 0x102)
        struct.pack_into("<H", h, 0x58, 0x10b)
        struct.pack_into("<III", h, 0x58 + 28, 0x1400000, 0x1000, 0x200)
        struct.pack_into("<I", h, 0x58 + 60, 0x200)
        body = bytes(0x1470f20 - 0x1401000) + data         # the section at 0x1401000, the constants at its end
        struct.pack_into("<8sIIII", h, 0x58 + 224, b".rdata", len(body), 0x1000, len(body), 0x200)
        q = os.path.join(d, "i%s.exe" % second)
        with open(q, "wb") as f:
            f.write(bytes(h) + body)
        return q
    run = lambda v, *a: subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"),
                                        os.path.join(D, "fc_orig.s"), os.path.join(D, "fc_draft.s"),
                                        "--image", image(float(v))] + list(a), capture_output=True, text=True, cwd=HERE).stdout
    same, other = run("0.25", "--region", "3"), run("0.5", "--region", "3")
    check("neartriage --region K --image: the same float constant (the original's value at its address, the draft's "
          "`__real@` hex) is an equal line, with the value after it",
          (bool(re.search(r"^= 0xd9a035\s+0x35\s+fmul qword ptr \[A\]\s+; \[0x1470f28\] = 0\.25$", same, re.M)),
           "0 only in the original (-), 0 only in the draft (+)" in same, "!" in same), (True, True, False))
    check("neartriage --region K --image: another constant in the draft is a `!` line with both values, counted in "
          "the region's first line",
          (bool(re.search(r"^! 0xd9a035\s+0x35\s+fmul qword ptr \[A\].*ANOTHER CONSTANT in the draft: 0\.25 \(original 0\.5\)$",
                          other, re.M)), "1 paired line(s) read another float constant (!)" in other), (True, True))
    check("neartriage --image: the verdict names a paired float constant that is another number, also on a byte match",
          ("values: 1 paired instruction(s) read another float constant than the original's (original / draft): "
           "0xd9a035 0.5 / 0x35 0.25" in run("0.5"), "another float constant" in run("0.25")), (True, False))
    r = dict(components={"calls": 4, "registers": 60, "slots": 10}, sub=None, regs="callee-saved")
    r["class"] = "calls"
    NT.headline_share(r)
    r2 = dict(components={"calls": 30, "registers": 40}, sub=None)
    r2["class"] = "calls"
    NT.headline_share(r2)
    check("neartriage: `calls` with under a fifth of the counted differences and a class three times as large: that "
          "class is the headline, with the shares; otherwise the headline stays and a note gives its share",
          (r["class"], r["sub"], r["notes"][0][:54], r2["class"], r2["notes"][0][:42]),
          ("registers", "callee-saved", "headline: registers explains 60 of the 74 counted diff", "calls",
           "headline: calls is the first class in the "))


neartriage_round9_tests()


def neartriage_instances_tests():
    # inst_orig.s / inst_draft.s (generated, `#table` lines): three switches over the same four case values; the
    # original lays the second out as 2, 0, 3, 1, the draft has all three in the labels' order
    if X64 or ARCH:
        return
    D = os.path.join(HERE, "tests", "data", "neartriage_tab")
    run = lambda *a: subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"),
                                     os.path.join(D, "inst_orig.s")] + list(a), capture_output=True, text=True, cwd=HERE).stdout
    r = run(os.path.join(D, "inst_draft.s"), "--by-case")
    check("neartriage --by-case: one source switch instantiated several times with different body orders in the "
          "original: one note, per instance, and no advice to reorder the labels",
          ("the same source switch appears 3 times (switches 1, 2, 3: the same 4 case values) with different body "
           "orders in the original: layout per instance, not the source's label order" in r,
           "    switch 2: 2, 0, 3, 1 / 0, 1, 2, 3" in r, "reorder the `case` labels in the source" in r), (True, True, False))
    r = run(os.path.join(D, "inst_draft.s"))
    check("neartriage: the verdict's first line names that instance and does not say `reorder them first`",
          (r.startswith("inst_draft.s") and "case bodies in another order: the original's order is 2, 0, 3, 1 in switch 2"
           in r.splitlines()[0], "reorder them first" in r), (True, False))
    check("neartriage --by-case: the draft in the original's order per instance: no order note",
          "source switch" in run(os.path.join(D, "inst_orig.s"), "--by-case"), False)


neartriage_instances_tests()


def neartriage_comments_tests():
    # fc_orig_comments.s: fc_orig.s with ` ; = 3.5` / ` ; g(float)` appended to four lines (another tool's notes)
    if X64 or ARCH:
        return
    import neartriage as NT
    D = os.path.join(HERE, "tests", "data", "neartriage_tab")
    run = lambda tool, *a: subprocess.run([sys.executable, os.path.join(HERE, "tools", tool)] + list(a),
                                          capture_output=True, text=True, cwd=HERE).stdout
    r = run("neartriage.py", os.path.join(D, "fc_orig_comments.s"), os.path.join(D, "fc_draft.s"), "--regions")
    check("neartriage: a trailing ` ; comment` on the original's lines is no operand text: every instruction pairs "
          "in place and no region is `same opcodes, other operands`",
          ("in place: 33 of 33" in r, "other operands" in r), (True, False))
    lst = NT.read_orig(os.path.join(D, "fc_orig_comments.s"))
    note = os.path.join(tempfile.mkdtemp(prefix="ntnote_"), "n.s")
    open(note, "w").write("00000010 call 0x20 ; -> ?f@@YAXXZ\n00000015 ret   ; done\n")
    check("neartriage: the comment is cut from the line, a `; -> SYMBOL` comment is kept",
          ([x for x in lst if ";" in x[1]], [tuple(x) for x in NT.read_orig(note)]),
          ([], [("call", "0x20 ; -> ?f@@YAXXZ"), ("ret", "")]))
    r = run("callset.py", os.path.join(D, "fc_orig_comments.s"), os.path.join(D, "fc_draft.s"))
    check("callset: a commented call line names its target alone",
          bool(re.search(r"\?g@@YAMM@Z = 0xd99ac0\s+2\s+2", r)), True)
    # a jump table that cannot be read and no --image: line one says so
    d = tempfile.mkdtemp(prefix="ntsw_")
    t = open(os.path.join(D, "lin.s")).read().replace("add esp, 4", "add esp, 8", 1)
    open(os.path.join(d, "o.s"), "w").write(t)
    r = run("neartriage.py", os.path.join(d, "o.s"), os.path.join(D, "sw.s"))
    check("neartriage: a jump table that could not be read and no --image: line one says the case order was not "
          "checked, that the lines below may be unreliable, and to give --image",
          ("switch: the function has a jump table and the order of its case bodies was not checked" in r.splitlines()[0],
           "every line below may be unreliable: give `--image EXE`" in r.splitlines()[0]), (True, True))


neartriage_comments_tests()
