# c2trace.py slots --orig ORIG.s --diff (docs/c2/slots.md): only the elements whose offset differs from the original's
# where its votes agree, one line for the rest; --asm-vs is --orig's other spelling, and slotwant.py takes --orig.
# One traced compile (tests/data/slots.c, the function _small with two of its locals exchanged in a made-up original).
import shutil as _sh


def slots_diff_tests():
    what = "slots --diff"
    if X64 or ARCH or not BUILD.startswith(("14.00", "15.00", "13.10")):
        skip(what, "x86 builds 13.10 / 14.00 / 15.00")
        return
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import c2slots, tsweep
    src = os.path.join(HERE, "tests", "data", "slots.c")
    d = tempfile.mkdtemp(prefix="slotsdiff_")
    run = lambda *a: subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "slots", src] + list(a),
                                    capture_output=True, text=True, cwd=HERE)
    run("--func", "_small", "--quiet", "--keep", d, "--", "/GS")
    asm = os.path.join(d, "slots.asm")
    if not os.path.exists(asm):
        check(what + ": the traced compile kept its listing", False, True)
        return
    syms = c2slots.listing_slots(asm, "_small")
    lst = tsweep.listing_offsets(asm, "_small")
    off = {k: v["off"] for k, v in syms.items()}
    a_, b_ = [k for k in off if k.startswith(("_a$", "_b$"))][:2]
    off[a_], off[b_] = off[b_], off[a_]
    fake = os.path.join(d, "small_orig.s")

    def num(m):
        v = off[m.group(1)] + (int(m.group(3) or 0))
        return "[%s %s 0x%x]" % (m.group(2), "+" if v >= 0 else "-", abs(v))
    with open(fake, "w") as f:
        for o in sorted(lst):
            f.write("%08x %s\n" % (0x401000 + o, re.sub(r"([_$A-Za-z0-9?@]+)\[(esp|ebp)([+-]\d+)?\]", num, lst[o])))
    full = run("--func", "_small", "--orig", fake, "--", "/GS").stdout
    r = run("--func", "_small", "--asm-vs", fake, "--diff", "--", "/GS")
    out = r.stdout
    if VERBOSE:
        print(full[-1500:], out, r.stderr[-500:])
    rows = re.findall(r"^(_\w+)\S*\s+\d+\s+\d+\s+(-?\d+)\s+(-?\d+)\s+(\d+)/(\d+)$", out.split("## differences")[-1], re.M)
    marked = len(re.findall(r"<-$", full, re.M))
    check(what + ": --asm-vs is read as --orig; only the exchanged elements are listed, each with agreeing votes, "
          "and one line counts the rest",
          (r.returncode, "## differences from the original" in out, sorted(x[0] for x in rows) if marked == 2 else "full table marks %d" % marked,
           all(x[3] == x[4] and int(x[3]) >= 2 for x in rows),
           bool(re.search(r"^# \d+ element\(s\) at the original's offset, \d+ more differ on weak votes", out, re.M)),
           "## ours against the original" in out), (0, True, ["_a", "_b"], True, True, False))
    same = os.path.join(d, "small_same.s")          # our own listing as the original: nothing differs
    off0 = {k: v["off"] for k, v in syms.items()}
    with open(same, "w") as f:
        for o in sorted(lst):
            f.write("%08x %s\n" % (0x401000 + o, re.sub(r"([_$A-Za-z0-9?@]+)\[(esp|ebp)([+-]\d+)?\]", lambda m: "[%s %s 0x%x]" % (
                m.group(2), "+" if off0[m.group(1)] + int(m.group(3) or 0) >= 0 else "-",
                abs(off0[m.group(1)] + int(m.group(3) or 0))), lst[o])))
    out = run("--func", "_small", "--orig", same, "--diff", "--", "/GS").stdout
    check(what + ": nothing confident to list: one line says so and points to the full table, no empty table",
          (bool(re.search(r"^# nothing to list: no element is at another offset .* `slots --orig` without --diff$", out, re.M)),
           "element                       size" in out.split("## differences")[-1]), (True, False))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "slotwant.py"), src, "--func", "_small", "--diag",
                        "--orig", fake, "--", "/GS"], capture_output=True, text=True, cwd=HERE)
    check("slotwant: --orig is read as --asm-vs", ("unrecognized arguments" in r.stderr, r.returncode in (0, 1)),
          (False, True))
    _sh.rmtree(d, ignore_errors=True)


slots_diff_tests()


def slots_temps_tests():
    # tests/data/slots_temps/s.cpp, t2: a float argument of an inline helper that reads it with _mm_load_ps (16 bytes)
    what = "slots: compiler temporaries"
    if X64 or ARCH or not BUILD.startswith(("14.00", "15.00")):
        skip(what, "x86 builds 14.00 / 15.00")
        return
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "slots",
                        os.path.join(HERE, "tests", "data", "slots_temps", "s.cpp"), "--func", "t2", "--", "/O2", "/TP",
                        "/arch:SSE"], capture_output=True, text=True, cwd=HERE).stdout
    sec = r.split("## compiler temporaries")[-1] if "## compiler temporaries" in r else ""
    if VERBOSE:
        print(sec)
    check(what + ": each `$T` / `tv` with its first referencing instruction and the next call; a temporary the "
          "listing calls size = 4 and c2 reads 16 bytes wide says both sizes",
          (bool(re.search(r"^tv\d+\s+L8\s+size 4\s+first: fstp DWORD PTR tv\d+\[esp\+\d+\]; then call \?sink@@", sec, re.M)),
           bool(re.search(r"^\$T\d+\s+L8\s+size 16\s+\(the listing says size = 4: .*first: fstp DWORD PTR \$T", sec, re.M))),
          (True, True))


slots_temps_tests()
