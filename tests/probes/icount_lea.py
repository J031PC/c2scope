# icount: our two-address `add r, r2` (+ `mov r3, r`) against the original's one `lea r3, [a + b]` gets a pointer to
# the source spelling that gives the lea (docs/c2/c2force.md "Mount & Blade F17"; docs/c2/icount.md).


def icount_lea_tests():
    if X64 or ARCH:
        return
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import icount as IC
    ours = ["mov ecx, dword ptr [edi + eax*4]", "imul ecx, ecx, 0x508", "add ecx, esi", "mov edx, ecx",
            "test byte ptr [edx + 0x30], 0x10"]
    orig = ["mov ecx, dword ptr [edi + eax*4]", "imul ecx, ecx, 0x508", "lea edx, [ecx + esi]",
            "test byte ptr [edx + 0x30], 0x10"]
    check("icount.lea_vs_add: `add r, r2; mov r3, r` on our side against one `lea r3, [a + b]` in the original is "
          "found; not when both sides have the lea, not for a lea with a displacement or scale",
          (IC.lea_vs_add(ours, orig), IC.lea_vs_add(orig, orig), IC.lea_vs_add(ours, ["lea edx, [ecx + esi*4]"]),
           IC.lea_vs_add(ours, ["lea edx, [ecx + 8]"]), "Mount & Blade F17" in IC.ADDR_TWICE and
           "read it once more as an expression of its own" in IC.ADDR_TWICE),
          (("add ecx, esi", "lea edx, [ecx + esi]"), None, None, None, True))
    if not RKEY.startswith("13.10") or lacking("regs"):
        skip("icount: the lea pointer on a traced pair", "13.10 only (tests/data/c2force/addrfold.cpp: the two-address "
             "add is Riscify's there)")
        return
    d = tempfile.mkdtemp(prefix="iclea_")
    src = os.path.join(HERE, "tests", "data", "c2force", "addrfold.cpp")
    obj, o = os.path.join(d, "a.obj"), os.path.join(d, "lea.s")
    subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/TP", "/Fo" + obj,
                    src], capture_output=True, cwd=HERE)
    subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), "listing", obj, "--func", "?lea@@", "-o", o],
                   capture_output=True, cwd=HERE)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "icount.py"), src, "--func", "?fold@@", "--asm-vs", o,
                        "--", "/O2", "/TP"], capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-2500:], r.stderr[-500:])
    check("icount: every use through the pointer against the test read through the array: the run prints the pointer "
          "once, naming our add and the original's lea",
          (r.stdout.count("   pointer: ours `add esi, edx`, the original `lea esi, [eax + ecx]`: the address is used "
                          "twice"),), (1,))


icount_lea_tests()
