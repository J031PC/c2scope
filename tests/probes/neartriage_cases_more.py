# neartriage.py --by-case: the notes come above the rows; a nested switch's rows name the outer case they lie in;
# cases that share one body on one side only are told from bodies laid out in another order (neartriage.md 1.2).
# Hand-written listings with `#table` lines (x86), no compile.


def neartriage_cases_more_tests():
    if X64 or ARCH:
        return
    import io, contextlib
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import neartriage as N, neartriage_cases as NC
    d = tempfile.mkdtemp(prefix="ntcase_")

    def listing(name, order, tab, c_val=3, inner=True):
        """switch ([esi]) { 0: A  1: B { switch ([esi+4]) { 0: B0  1: B1 } }  2: C  default: D }; tab: the outer table"""
        body = dict(A=[("A", "mov eax, 1"), (None, "jmp @J")],
                    B=[("B", "mov ecx, dword ptr [esi + 4]"), (None, "cmp ecx, 1"), (None, "ja @D"),
                       (None, "jmp dword ptr [ecx*4 + 0x402020]"), ("B0", "mov eax, 0x10"), (None, "jmp @J"),
                       ("B1", "mov eax, 0x11"), (None, "jmp @J")],
                    C=[("C", "mov eax, %d" % c_val), (None, "jmp @J")],
                    D=[("D", "xor eax, eax"), (None, "jmp @J")])
        b = [(None, "push esi"), (None, "mov esi, ecx"), (None, "mov eax, dword ptr [esi]"), (None, "cmp eax, 2"),
             (None, "ja @D"), (None, "jmp dword ptr [eax*4 + 0x402000]")]
        for k in order:
            b += body[k]
        b += [("J", "mov dword ptr [esi + 8], eax"), (None, "pop esi"), (None, "ret")]
        lab = {l: 0x401000 + 4 * k for k, (l, _t) in enumerate(b) if l}
        text = "".join("%08x  %s\n" % (0x401000 + 4 * k, re.sub(r"@(\w+)", lambda m: "0x%x" % lab[m.group(1)], t))
                       for k, (_l, t) in enumerate(b))
        text += "#table 00402000 %s\n#table 00402020 %08x %08x\n" % (" ".join("%08x" % lab[x] for x in tab), lab["B0"], lab["B1"])
        q = os.path.join(d, name)
        open(q, "w").write(text)
        return q
    o = listing("o.s", "ABCD", "ABC")
    rs, notes, n = NC.run(N.read_orig(o), N.read_draft(listing("m.s", "ABCD", "ABC"))[0], {})
    names = [r["name"] for r in rs]
    check("neartriage --by-case: a nested switch's rows name the outer switch and the case they lie in",
          (n, [x for x in names if x.startswith("switch 2")], [x for x in names if x.startswith("switch 1")][:2]),
          (2, ["switch 2 (in switch 1 case 1) case 0", "switch 2 (in switch 1 case 1) case 1",
               "switch 2 (in switch 1 case 1) default"],
           ["switch 1 case 0", "switch 1 case 1"]))
    # the original has one body for cases 0 and 2 (table A B A), the draft a body each, the second with another value
    o2 = listing("o2.s", "ABD", "ABA")
    rs, notes, n = NC.run(N.read_orig(o2), N.read_draft(listing("m2.s", "ABCD", "ABC", c_val=4))[0], {})
    sh = [x for x in notes if "share one body" in x]
    check("neartriage --by-case: cases with one body in the original and two in the draft: a `share one body` note that "
          "says it is not a layout order and what to do; no `another order` note, no reorder advice",
          (len(sh), "switch 1: cases 0, 2 share one body in the original" in (sh or [""])[0],
           "have 2 bodies in the draft" in (sh or [""])[0], "c2trace.py merges" in (sh or [""])[0],
           [x for x in notes if "another order" in x]), (1, True, True, True, []))
    rs, notes, n = NC.run(N.read_orig(listing("o3.s", "ABCD", "ABC", c_val=4)), N.read_draft(listing("m3.s", "ABD", "ABA"))[0], {})
    sh = [x for x in notes if "share one body" in x]
    check("neartriage --by-case: the reverse (one body in the draft): the note names the draft",
          (len(sh), "share one body in the draft" in (sh or [""])[0]), (1, True))
    # bodies in another order and nothing shared: the order note alone, as before
    rs, notes, n = NC.run(N.read_orig(o), N.read_draft(listing("m4.s", "CBAD", "ABC"))[0], {})
    check("neartriage --by-case: bodies laid out in another order with none shared: the reorder note, no share note",
          (len([x for x in notes if "another order" in x and "reorder the `case` labels" in x]),
           len([x for x in notes if "share one body" in x])), (1, 0))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        N.main([o, os.path.join(d, "m4.s"), "--by-case"])
    out = buf.getvalue()
    check("neartriage --by-case: the notes are printed above the rows",
          (0 <= out.find("note: ") < out.find("another order") < out.find("\nrow ") < out.find("switch 1 case 0"),), (True,))


neartriage_cases_more_tests()
