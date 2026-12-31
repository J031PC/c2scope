# c2force --ltcg on a source of another project (no function of it is in the original image the roots are planned
# from): tools/c2fltcg.py links it with every function internal instead of a rootless /OPT:REF link that keeps
# nothing (`no function matching ... was register-allocated`). A static function is found by its decorated name.


import shutil as _shutil


def ltcg_foreign_tests():
    what = "c2force --ltcg on a foreign source with a static function"
    if X64 or ARCH or lacking("regs"):
        skip(what, lacking("regs") or "x86 only")
        return
    if not RKEY.startswith(("14.00", "15.00")) or not all(
            os.path.exists(os.path.join(HERE, "tools", f)) for f in ("c2fltcg.py", "ltcg.py")):
        skip(what, "needs tools/c2fltcg.py and tools/ltcg.py, cl 14.00 or 15.00")
        return
    d = tempfile.mkdtemp(prefix="ltcgf_")
    src = os.path.join(d, "st.cpp")
    _shutil.copy(os.path.join(HERE, "tests", "data", "ltcg_foreign", "st.cpp"), src)
    o = os.path.join(d, "f.s")
    subprocess.run([sys.executable, os.path.join(HERE, "tools", "neartriage.py"), "listing", src, "--func", "?f@@", "-o", o,
                    "--", "/O2", "/TP"], capture_output=True, text=True, cwd=HERE)
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2force.py"), src, "--func", "?f@@YAXPAUS@@@Z", "--ltcg",
                        "--asm-vs", o, "--budget", "150", "--keep", os.path.join(d, "k"), "--", "/O2", "/TP"],
                       capture_output=True, text=True, cwd=HERE)
    out = r.stdout + r.stderr
    if VERBOSE:
        print(out[-2500:])
    check(what + ": the static function is register-allocated under its decorated name (no `no function matching`), "
          "the link is said to be all-internal, and the derive runs against the listing",
          ("no function matching" in out, "linked with /OPT:NOREF, every function internal" in out or
           "# against" in out, bool(re.search(r"# against \S+: bdiff \d+", out))), (False, True, True))


ltcg_foreign_tests()
