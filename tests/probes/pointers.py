# Messages and tables agents are pointed to: the default-compiler line under a failed front end (c2trace.py, shared by
# lift.py, slotwant.py and every traced tool), lift.py's help naming il2c_lift.py, neartriage's `structure` advice, and
# tsweep's default table with --asm-vs (closeness, instruction count, frame size per variant).


def pointers_tests():
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import c2trace
    old = os.environ.get("C2_BUILD")
    try:
        os.environ.pop("C2_BUILD", None)
        h0 = c2trace.default_build_hint()
        os.environ["C2_BUILD"] = "15.00"
        h1 = c2trace.default_build_hint()
    finally:
        os.environ.pop("C2_BUILD", None)
        if old is not None:
            os.environ["C2_BUILD"] = old
    check("c2trace: a failed front end under the default compiler (no --c2, no C2_BUILD) says so and names --c2; nothing "
          "when a build was chosen",
          ("the compile failed under the default compiler (" in h0, "--c2 15.00" in h0 and "C2_BUILD" in h0, h1),
          (True, True, ""))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "lift.py"), "--help"], capture_output=True, text=True,
                       cwd=HERE)
    check("lift.py --help: it is the IL diff diagnostic, and il2c_lift.py lift is where a C++ draft comes from",
          ("IL diff diagnostic" in r.stdout, "il2c_lift.py lift BINARY VA --size N --c2 BUILD" in r.stdout), (True, True))
    import neartriage as N
    nx = N.next_step({"class": "structure", "sub": None, "components": {"structure": 9}, "detail": []}, {})
    check("neartriage: the `structure` next step names il2c_lift.py lift for a function without source",
          "il2c_lift.py lift BINARY VA --size N --c2 BUILD" in (nx or ""), True)
    if X64 or ARCH or lacking("rules") or lacking("regs"):
        return
    d = tempfile.mkdtemp(prefix="tscols_")
    D = os.path.join(HERE, "tests", "data", "tsweep_cols")
    asm = os.path.join(d, "o.asm")
    subprocess.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/TP", "/GS-",
                    "/FAsc", "/Fa" + asm, "/Fo" + os.path.join(d, "o.obj"), os.path.join(D, "orig.cpp")],
                   capture_output=True, cwd=HERE)
    o = orig_from_listing(asm, "?tf@@", os.path.join(d, "orig.s"))
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "tsweep.py"), os.path.join(D, "t.cpp"), "--func", "?tf@@",
                        "--asm-vs", o, "--jobs", "1", "--", "/TP", "/GS-"], capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-800:], r.stderr[-400:])
    rows = re.findall(r"^\s*\((\d+), (\d+)\)\s+\|\s+(\d+)\s+\|\s+(\d+)\s+v\d+\.cpp\s+0:(\d+)", r.stdout, re.M)
    check("tsweep --asm-vs without --show: one row per variant with (rdiff, bdiff), the instruction count and the frame "
          "size, the original's variant first",
          ("metric (rdiff, bdiff)  | ninstr  | frame" in r.stdout, rows[:1] and rows[0][:2] + rows[0][3:],
           sorted((x[3], x[4]) for x in rows)), (True, ("0", "0", "48", "12"), [("16", "4"), ("48", "12")]))


pointers_tests()
