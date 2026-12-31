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
