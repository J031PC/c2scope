# c2force on cl 17.00.61030 (Visual C++ 2012), both compilers: every kind of line applied once (docs/c2/c2force.md
# "cl 17.00"), the code changed, and the forced program printing what the unforced one prints. tests/data/c2f17: f.cpp,
# t.cpp, s.cpp, p.c and their drivers; al.cpp, par.cpp, m.cpp, i.cpp, jp.cpp and sw.c have their own main. Runs once, whatever C2_BUILD
# is, when the two traced toolchains are set up.
import concurrent.futures as _cf, json as _json, re as _re, subprocess as _sp, sys as _sys, tempfile as _tf

# (source, function, --force lines, the status each must have, cl flags more, compilers: 86 / 64 / both[, False: the
# code must not change])
_F17 = [
    ("p.c", "classify", ["layout:0,2,4,6,7,3/1,5"], "applied", "", 0),
    # a layout ORDER over 255 characters is not a VAR: lyload reads it whole (8191; prove_layout's 127-block
    # functions). Here it names blocks the function has not, so it is refused at application, not `bad` at parse.
    ("p.c", "classify", ["layout:" + ",".join(str(i) for i in range(100))], "refused", "", 86, False),
    ("p.c", "classify", ["speed:off"], "applied", "", 0),
    ("p.c", "classify", ["speed:on"], "applied", "/O1", 0),
    # size or speed for NColor alone (x86): a load compared three times folded into its compares; four times, not (its
    # 3 bytes against 4); kept in a register in a function compiled for size
    ("nc.c", "in3", ["speed:on,ncolor=off"], "applied", "", 86),
    ("nc.c", "in3", ["speed:ncolor=on"], "applied", "/O1", 86),
    ("nc.c", "in3", ["speed:ncolor=on"], "same", "", 86, False),
    ("nc.c", "in4", ["speed:ncolor=off"], "applied", "", 86, False),
    ("nc.c", "in3", ["speed:on,ncolor=off"], "not reached", "/Od", 86, False),
    ("al.cpp", "tiny", ["frame:align=on"], "applied", "/O2 /Oy", 86),
    ("al.cpp", "tiny", ["frame:align=on"], "applied", "/O1", 86),
    ("al.cpp", "dbl", ["frame:align=off"], "applied", "/O2 /Oy", 86),
    ("al.cpp", "two", ["frame:align=pad"], "applied", "/O2 /Oy", 86),
    ("al.cpp", "one", ["frame:align=pad"], "applied", "/O1 /Oy-", 86),
    ("al.cpp", "one", ["frame:align=pad"], "applied", "/O2 /Oy", 86, False),
    # the node's "a callee relies on my alignment": set, the clean-ups of successive calls stay apart; clear, the frame
    # of a function without 8-byte data is not rounded (`two` gets a slot from plain `pad`)
    ("al.cpp", "pops", ["frame:align=pad+callee"], "applied", "/O2 /Oy", 86),
    ("al.cpp", "two", ["frame:align=pad+callee"], "applied", "/O2 /Oy", 86),
    ("al.cpp", "two", ["frame:align=pad-callee"], "applied", "/O2 /Oy", 86, False),
    # the callee is padded: the stack is 8-aligned at each call to it, also at one among another call's arguments
    ("al.cpp", "nest", ["conv:?g@@YAHPAH0@Z=align", "frame:align=pad"], "applied applied", "/O2 /Oy", 86),
    ("al.cpp", "nest", ["conv:?g@@YIHPAH0@Z=align", "frame:align=on"], "applied applied", "/O1 /Oy- /Gr", 86),
    ("f.cpp", "tm", ["layout:0,2,3,1"], "applied", "", 0),
    ("f.cpp", "tm", ["layout:*/1"], "applied", "", 0),
    ("f.cpp", "cm", ["layout:0,4,5,6,1,2,3,7,8,9"], "applied", "", 86),
    # `B~`: blocks 0 and 6 end `jcc T; jmp B+1` in this order (neither successor follows); `~` swaps the two
    ("f.cpp", "cm", ["layout:0~,4,5,6~,1,2,3,7,8,9"], "applied", "", 86),
    ("f.cpp", "cm", ["layout:0,4,5,6,1~,2,3,7,8,9"], "refused", "", 86, False),     # block 1 has no jcc
    ("f.cpp", "cm", ["layout:0,1,2~,3,4,5,6,7,8,9"], "refused", "", 86, False),     # block 3 follows block 2
    ("f.cpp", "cm", ["layout:0,3,4,5,1,2,6,7,8"], "applied", "", 64),
    # `B^`: a switch's `cmp; jg; je` with the two jumps the other way round (blocks 0 and 1); refused when block 1 does
    # not follow, when its target does (its jcc is then inverted), when it has other code, or when both can be taken
    ("jp.cpp", "sp", ["layout:0^,*"], "applied", "", 0),
    ("jp.cpp", "sp", ["layout:0^,1/*"], "applied", "", 0),
    ("jp.cpp", "sp", ["layout:0^,2,*"], "refused", "", 0, False),
    ("jp.cpp", "sp", ["layout:0^,1,8,*"], "refused", "", 0, False),
    ("jp.cpp", "sp", ["layout:2^,*"], "refused", "", 0, False),
    ("jp.cpp", "sp", ["layout:0,1,2^,*"], "refused", "", 0, False),
    ("jp.cpp", "fl", ["layout:0,1,2^,*"], "refused", "", 64, False),
    ("f.cpp", "cm", ["layout:*/4,7"], "applied", "", 0),
    ("t.cpp", "tj", ["layout:*/2,3,5"], "applied", "", 0),
    # blocks 1 and 3 end in a call that does not return: FgCodeMotion moves them to the end, except in a laid-out
    # function (a profile-use build never does)
    ("m.cpp", "nr", ["layout:0,1,2,3,4"], "applied", "", 86),
    # in this order FgCodeMotion pulls block 6 up behind block 4's jmp (pass 2); `blockmove off` at that jmp keeps it
    ("m.cpp", "fi", ["layout:0,1,2,3,4,7,5,6", "blockmove:L8#1=off"], "applied applied", "", 86),
    ("f.cpp", "tm", ["codemotion:L2=off"], "applied", "", 86),
    ("f.cpp", "tm", ["codemotion:L2=on"], "applied", "", 64),
    ("t.cpp", "tj", ["tailmerge:L3,L4=off"], "applied", "", 86),
    ("t.cpp", "tj", ["tailmerge:L5,L6=on"], "applied", "", 64),
    ("f.cpp", "in", ["inline:?sq@@YAHH@Z=no"], "applied", "", 0),
    ("f.cpp", "in", ["inline:?tw@@YAHH@Z=no"], "applied", "", 0),
    ("t.cpp", "ad", ["swap:3"], "applied", "", 0),
    ("f.cpp", "sw", ["order:0:13<11"], "applied", "", 64),
    ("f.cpp", "sw", ["hold:0:2<1"], "applied", "", 64),
    ("f.cpp", "sw", ["order:0:14<11"], "applied", "", 86),
    ("f.cpp", "sw", ["hold:0:11<9"], "applied", "", 86),
    ("f.cpp", "cm", ["spill:s"], "applied", "", 0),
    ("f.cpp", "cm", ["reg:s=ebp"], "applied", "", 0),
    ("f.cpp", "cm", ["reg:s=r12d"], "applied", "", 64),
    ("f.cpp", "cm", ["reg:t173=edx"], "applied", "", 86),
    ("f.cpp", "cm", ["reg:t220=edx"], "applied", "", 64),
    ("s.cpp", "cv", ["conv:two=dead=1"], "applied", "", 0),
    # an argument number of two digits (refused from 10 on before 2026-12-24)
    ("par.cpp", "manyc", ["conv:?many@@YAHHHHHHHHHHHHH@Z=dead=10,11"], "applied", "", 0),
    # the parameter order a whole-program link gives a padded function, in the function and in its caller
    ("par.cpp", "ordc", ["conv:?ord@@YAHUP@@H0H@Z=params"], "applied", "", 86),
    ("par.cpp", "?ord@@YAHUP@@H0H@Z", ["conv:?ord@@YAHUP@@H0H@Z=params"], "applied", "", 86),
    ("par.cpp", "loc", ["frame:align=pad+untrained"], "applied", "/O1 /Oy-", 86),
    ("s.cpp", "oc", ["cwidth:c1=4"], "applied", "", 86),
    ("f.cpp", "fp", ["fpreg:s=mem"], "applied", "/O2 /arch:IA32", 86),
    ("f.cpp", "fp", ["fpreg:b=st"], "applied", "/O2 /arch:IA32", 86),
    ("i.cpp", "cp", ["cse:L4#2=off"], "applied", "", 0),
    ("f.cpp", "cm", ["copyprop:L3#2=off"], "applied", "", 0),
    ("f.cpp", "cm", ["ftail:L9#1=off"], "applied", "", 0),
    ("i.cpp", "ca", ["inline:big=yes"], "applied", "", 0),
    ("i.cpp", "ca", ["unspill:b"], "applied", "", 86),
    ("t.cpp", "un", ["unspill:t140"], "applied", "", 64),
    ("m.cpp", "sk", ["headmerge:L3#1=off"], "applied", "", 0),
    ("m.cpp", "sk", ["crossjump:L13#1=off"], "applied", "", 64),
    ("m.cpp", "fi", ["blockmove:L0#1=off"], "applied", "", 86),
    ("f.cpp", "cm", ["prio:s=last"], "applied", "", 0),
    ("s.cpp", "fr", ["corder:v<u"], "applied", "", 0),
    ("s.cpp", "fr", ["sswap:u=v"], "applied applied", "", 0),
    # cyclic stack-slot permutations across singleton overlays and a parameter home (+8); sswap by @IDX
    ("cyc.c", "cyc5", ["slot:b=-4", "slot:c=-8", "slot:a=-12", "slot:e=-16", "slot:d=8"],
     "applied applied applied applied applied", "", 86),
    ("cyc.c", "cyc5", ["sswap:@3=@2"], "applied applied", "", 86),
    ("s.cpp", "sh", ["csplit:d"], "applied", "", 0),
    ("s.cpp", "sh", ["cjoin:d=a"], "applied", "", 0),
    # shrink-wrapping (x86): every save at the entry; one register at the entry; `on` a check: c2 shrink-wraps `early`,
    # and refuses to in a frame `pad` aligns (the `pad` line changes the code) or one c2 aligns itself
    ("sw.c", "early", ["shrinkwrap:off"], "applied", "", 86),
    ("sw.c", "early", ["shrinkwrap:esi=entry"], "applied", "", 86),
    ("sw.c", "early", ["shrinkwrap:on"], "same", "", 86, False),
    ("sw.c", "early", ["frame:align=pad", "shrinkwrap:on"], "applied refused", "", 86),
    ("al.cpp", "dbl", ["shrinkwrap:on"], "refused", "/O2 /Oy", 86, False),
    # constants (x86 NColor): a constant's lifetime named k<value>; `recalc` forces the size tests that keep it in a
    # register or rebuild it at each use (step 6, and step 7 where a call costs it reloads); spill a k-name
    ("k.c", "kc", ["recalc:k1357=on"], "applied", "/O1", 86),
    ("k.c", "kc", ["recalc:k0=off"], "applied", "/O1", 86),
    ("k.c", "kc", ["recalc:k1821=off"], "same", "/O1", 86, False),
    ("k.c", "kc", ["reg:k1357=ebx"], "applied", "/O1", 86),
    ("k.c", "kd", ["recalc:k1467=off"], "applied", "/O1", 86),
    ("k.c", "kz", ["spill:k0"], "applied", "/O1", 86),
    ("k.c", "kz", ["recalc:k0=on"], "refused", "/O1", 86, False),
    # a reload rebuilt from its source (NColLoadCanBeRecalcd): `off` reloads it, at every load, one (#k) or one point
    ("rl.c", "rl", ["recalcload:x=off"], "applied", "/O1", 86),
    ("rl.c", "rl", ["recalcload:x#2=off"], "applied", "/O1", 86),
    ("rl.c", "rl", ["recalcload:x@2a=off"], "applied", "/O1", 86),
    ("rl.c", "rl", ["recalcload:a=on"], "refused", "/O1", 86, False),
]


def _f17(job):
    c2, (src, fn, force, want, flags, only) = job[0], job[1][:6]
    D = os.path.join(HERE, "tests", "data", "c2f17")
    k = _tf.mkdtemp(prefix="c2f17_")
    drv = "-" if src in ("p.c", "i.cpp", "m.cpp", "al.cpp", "par.cpp", "sw.c", "k.c", "rl.c", "nc.c", "jp.cpp", "cyc.c") else os.path.join(D, "drv%s.cpp" % src[0])
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", c2, os.path.join(D, src), "--func",
                 fn] + [y for x in force for y in ("--force", x)] + ["--line", "blocks ."] +
                ["--run", drv, "--json", os.path.join(k, "j"), "--keep", k, "--", "/nologo", "/GS-"] +
                (flags or "/O2").split(), capture_output=True, text=True, cwd=HERE,
                env={x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")})
    j = _json.load(open(os.path.join(k, "j"))) if os.path.exists(os.path.join(k, "j")) else {}
    if not j.get("lines"):
        return "no result: " + (r.stdout + r.stderr)[-300:], 0, False
    return " ".join(x["status"] for x in j["lines"] if x["status"] != "list"), j["changed"], j["equal"]


def _shrink_hookchk():
    """Offline: shrink_shape passes the 17.00 x86 table's shrinkwrap points and reports each one moved to the next or the
    previous instruction -> (points, problems with the table's own, addresses tried, missed)."""
    import importlib
    sys_path = list(_sys.path)
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    old = os.environ.get("C2_BUILD")
    try:
        c2f = importlib.import_module("c2force")
        import capstone, pefile
        os.environ["C2_BUILD"] = "17.00-x86"
        sw0 = dict(c2f.c2trace.force_point("shrinkwrap"))
        path = c2f.c2trace.c2build.orig_c2()
    finally:
        _sys.path[:] = sys_path
        if old is None:
            os.environ.pop("C2_BUILD", None)
        else:
            os.environ["C2_BUILD"] = old
    pe = pefile.PE(path, fast_load=True)
    base, img = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    own = c2f.shrink_shape("17.00-x86", sw0)
    tried = missed = 0
    for k in ("prolog", "gate", "locs"):
        va = int(sw0[k], 16)
        nxt = va + next(md.disasm(img[va - base:va - base + 16], va)).size
        prv = next(va - n for n in range(1, 16) for i in [next(md.disasm(img[va - n - base:va - base], va - n), None)]
                   if i is not None and i.size == n)
        for w in (nxt, prv):
            tried += 1
            missed += not any(x.startswith("shrinkwrap_%s:" % k) for x in c2f.shrink_shape("17.00-x86",
                                                                                          dict(sw0, **{k: "%x" % w})))
    return 3, own, tried, missed


def _ncolor_fold():
    """in3's compares (memory, register) and small constants (`mov r, imm`, `push imm`) at /O2 without a line, with
    `speed on ncolor=off`, with `speed off`, and the x64 compiler's refusal of ncolor=."""
    out = []
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}
    src = os.path.join(HERE, "tests", "data", "c2f17", "nc.c")
    code = ("import sys, re; sys.path.insert(0, 'tools'); import c2force17\n"
            "for w in ('base', 'forced'):\n"
            "    t = [x for _, x in c2force17.functions(sys.argv[1] + '/' + w + '/nc.obj')['@in3@4']]\n"
            "    print(*[sum(bool(re.match(p, x)) for x in t) for p in (r'cmp dword ptr \\[', r'cmp e', r'mov e.., [39]$', "
            "r'push [39]$')])")
    for f in ("speed:on,ncolor=off", "speed:off"):
        k = _tf.mkdtemp(prefix="c2f17_")
        _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00-x86", src, "--func", "in3",
                 "--force", f, "--keep", k, "--", "/nologo", "/GS-", "/O2"], capture_output=True, cwd=HERE, env=env)
        r = _sp.run([_sys.executable, "-c", code, k], capture_output=True, text=True, cwd=HERE,
                    env=dict(env, C2_BUILD="17.00-x86"))
        out += r.stdout.split("\n")[:2]
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00", src, "--func", "in3",
                 "--force", "speed:ncolor=off", "--", "/nologo", "/O2"], capture_output=True, text=True, cwd=HERE, env=env)
    return out + [r.returncode != 0 and "ncolor= is not ported to c2 17.00" in r.stdout + r.stderr]


def _nest():
    """al.cpp's `nest` calls `g` while the 4 bytes of its call to `pick` are on the stack (/Gr: all but the third argument
    are in registers). -> its pushes, pops and calls, forced with `frame align pad` alone and with `conv g align` too"""
    src = os.path.join(HERE, "tests", "data", "c2f17", "al.cpp")
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}
    out = []
    for more in ([], ["--force", "conv:?g@@YIHPAH0@Z=align"]):
        k = _tf.mkdtemp(prefix="c2f17_")
        _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00-x86", src, "--func", "nest",
                 "--force", "frame:align=pad"] + more + ["--keep", k, "--", "/nologo", "/GS-", "/O1", "/Oy-", "/Gr"],
                capture_output=True, text=True, cwd=HERE, env=env)
        p = os.path.join(k, "forced", "al.asm")
        t = open(p, errors="replace").read() if os.path.exists(p) else ""
        m = _re.search(r"^\?nest@@\S+ PROC.*?ENDP", t, _re.M | _re.S)
        out.append([" ".join(x) for x in _re.findall(r"\b(push|pop|call)\s+(\??\w+)", m[0])] if m else None)
    return out


def _untrained():
    """par.cpp's `loc`, two 8-byte locals. -> its `sub esp` and the locals' distances from ebp: stock, with `pad` and with
    `pad+untrained`; and what `conv dead=31`, one past c2's own limit, says"""
    src = os.path.join(HERE, "tests", "data", "c2f17", "par.cpp")
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}
    out = []
    for f in ("blocks:", "frame:align=pad", "frame:align=pad+untrained", "conv:?many@@YAHHHHHHHHHHHHH@Z=dead=31"):
        k = _tf.mkdtemp(prefix="c2f17_")
        r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00-x86", src, "--func", "loc",
                     "--force", f, "--keep", k, "--", "/nologo", "/GS-", "/O1", "/Oy-"], capture_output=True, text=True,
                    cwd=HERE, env=env)
        if "dead" in f:
            out.append("c2 can drop arguments 0 to 30" in r.stdout + r.stderr)
            continue
        p = os.path.join(k, "forced", "par.asm")
        t = open(p, errors="replace").read() if os.path.exists(p) else ""
        m = _re.search(r"^\?loc@@\S+ PROC.*?ENDP", t, _re.M | _re.S)
        t = m[0] if m else ""
        at = {n: int(v) for n, v in _re.findall(r"^(_\w+\$) = (-\d+)", _re.sub(r"(?m)^\?.*", "", open(p, errors="replace").read()) if
                                               os.path.exists(p) else "", _re.M)}
        out.append((_re.findall(r"sub\s+esp, (\d+)", t), sorted(at.get(n, 0) for n in set(_re.findall(r"lea\s+\w+, DWORD PTR (_\w+\$)\[ebp\]", t)))))
    return out


def _pops():
    """al.cpp's `pops` makes two calls with 12 bytes of arguments. -> the bytes each `add esp` takes off, forced with
    `pad` and with `pad+callee`"""
    src = os.path.join(HERE, "tests", "data", "c2f17", "al.cpp")
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}
    out = []
    for mode in ("pad", "pad+callee"):
        k = _tf.mkdtemp(prefix="c2f17_")
        _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00-x86", src, "--func", "pops",
                 "--force", "frame:align=" + mode, "--keep", k, "--", "/nologo", "/GS-", "/O2", "/Oy"],
                capture_output=True, text=True, cwd=HERE, env=env)
        p = os.path.join(k, "forced", "al.asm")
        t = open(p, errors="replace").read() if os.path.exists(p) else ""
        m = _re.search(r"^\?pops@@\S+ PROC.*?ENDP", t, _re.M | _re.S)
        out.append([int(x) for x in _re.findall(r"add\s+esp, (\d+)", m[0])] if m else None)
    return out


def _many_lines():
    """The directive lines past the first 512 of a flow kind count (the old limit), and lines past the limit stop the run
    instead of being left out. -> [statuses of the last line at 1 and at 601 lines, stopped at 8193 lines, note]"""
    src = os.path.join(HERE, "tests", "data", "c2f17", "cse.cpp")
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}

    def run(*more):
        r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00-x86", src, "--func", "cs"] +
                    list(more) + ["--", "/nologo", "/O2"], capture_output=True, text=True, cwd=HERE, env=env)
        return r.stdout + r.stderr
    sites = run("--force", "flowlog:")
    m = _re.search(r"flow (\S+) cse (\S+) call 0   \(combined", sites)
    if not m:
        return "no cse site: " + sites[-300:]
    out = []
    for n in (0, 600, 8192):
        p = os.path.join(_tf.mkdtemp(prefix="c2f17_"), "d")
        open(p, "w").write("".join("cse %s L999#%d off\n" % (m[1], k + 1) for k in range(n)) + "cse %s %s off\n" % (m[1], m[2]))
        o = run("--directives", p)
        last = _re.search(r"^  (\w+) +cse \S+ %s off" % _re.escape(m[2]), o, _re.M)
        out.append(last[1] if last else "1 directive line(s) dropped" in o)
    return out


def _batch_logs():
    """Offline: which files of a batch log are taken: not one whose c2 failed, faulted or did not end, nor any after it."""
    import importlib
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    try:
        bl = importlib.import_module("c2force17").batch_logs
    finally:
        _sys.path.pop(0)

    def f(n, rc="0", more="", end=True):
        return "# file %d a.cpp\nx%d\n%s# end seq 0\n" % (n, n, more) + ("# file %d end rc %s\n" % (n, rc) if end else "")
    out = []
    for t in (f(2) + f(1), f(2) + f(1, "1") + f(3), f(2) + f(1, more="# exception c0000005 at 1\n") + f(3),
              f(2) + f(1, end=False), f(2) + f(2) + f(3), f(0) + f(1), ""):
        done, bad, seen, at = bl("# batch hook 3 reset 9\n" + t)
        out.append([sorted(done), sorted(bad), sorted(seen), at])
    return out


_R12 = [("eax", "_n0$1.6"), ("ebp", "_d$1.11"), ("ebx", "_s$1.10"), ("ecx", "_d0$1.7")]


def _steps():
    """ncolsteps.py on rl.c's rl: [the blocks' lines, the steps and values, x's rows, the one loss, the registers at a
    tuple before and after x's first step, a forced line's summary]."""
    k = _tf.mkdtemp(prefix="c2f17_")
    src, log = os.path.join(HERE, "tests", "data", "c2f17", "rl.c"), os.path.join(k, "forced", "c2trace.log")
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}

    def run(*a):
        r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "ncolsteps.py")] + list(a), capture_output=True,
                    text=True, cwd=HERE, env=env)
        return r.stdout + r.stderr
    o = run(src, "--func", "rl", "--keep", k, "--blocks", "--", "/nologo", "/O1")
    lines = [int(x) for x in _re.findall(r"^block .* line (\d+) ", o, _re.M)]
    if not os.path.exists(log):
        return o[-1500:]
    view = lambda *a: run("--log", log, "--func", "rl", *a)   # noqa: E731
    d = os.path.join(k, "d")
    open(d, "w").write("spill _rl _t$1\nreg _rl nosuch esi\n")
    f = run(src, "--func", "rl", "--directives", d, "--value", "_t$1", "--", "/nologo", "/O1")
    return [lines, _re.search(r"# (\d+) steps, (\d+) values", o).groups(),
            [x.split()[0] for x in view("--value", "_x$1").splitlines() if not x.startswith("#")],
            _re.findall(r"^(\S+) +loses (\w+)", view("--lost"), _re.M),
            [_re.findall(r"^(\w+) .*  (\S+)$", view("--at", "12", *b), _re.M) for b in (["--before", "_x$1@10"], [])],
            "# SUMMARY: 1 applied, 1 not reached" in f and "NOT REACHED: reg _rl nosuch esi" in f and
            "# NOTE: a value whose register `spill` took" in f and
            len(_re.findall(r"^step ", f, _re.M)) == 2]


def _names():
    """`names:` (c2force17.names): [cyc5's frame rows without a line (stems, offsets, sizes, indexes), the same under the
    five slot moves plus a reg line that names nothing and one for a register that does not exist; whether the probe
    compiles left every function's code as the stock compile's; cm (no frame element): its head line and note, its
    candidates under `reg s ebp` and `spill i`; the notes about the two lines that did not apply (none without them)]."""
    D = os.path.join(HERE, "tests", "data", "c2f17")
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}

    def run(src, fn, *force):
        k = _tf.mkdtemp(prefix="c2f17_")
        r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", "17.00-x86", os.path.join(D, src),
                     "--func", fn, "--force", "names:"] + [y for x in force for y in ("--force", x)] +
                    ["--keep", k, "--", "/nologo", "/GS-", "/O2"], capture_output=True, text=True, cwd=HERE, env=env)
        t = r.stdout + r.stderr
        fr = [(x[1].split("$")[0], int(x[2]), x[3], x[4]) for x in (y.split() for y in t.splitlines()) if x[:1] == ["frame"]]
        ca = [x.split()[1:] for x in t.splitlines() if x.startswith("cand ")]
        return k, t, fr, ca
    k, t0, f0, c0 = run("cyc.c", "cyc5")
    code = ("import sys; sys.path.insert(0, 'tools'); import c2force17\n"
            "a, b, c = [c2force17.functions(sys.argv[1] + '/' + w + '/cyc.obj') for w in ('base', 'names', 'names2')]\n"
            "print(a == b == c and len(a) > 2)")
    same = _sp.run([_sys.executable, "-c", code, k], capture_output=True, text=True, cwd=HERE,
                   env=dict(env, C2_BUILD="17.00-x86")).stdout.strip()
    _k, t1, f1, c1 = run("cyc.c", "cyc5", "slot:b=-4", "slot:c=-8", "slot:a=-12", "slot:e=-16", "slot:d=8",
                         "reg:nosuchvar=esi", "reg:n=nosuch")
    _k, t2, f2, c2 = run("f.cpp", "cm", "reg:s=ebp", "spill:i")
    return [sorted(f0), sorted(f1), same, len(c0) == len(c1) > 5 and all(len(x) == 6 for x in c0),
            "# SUMMARY: 5 applied, 1 refused, 1 not reached" in t1,
            [x for x in t2.splitlines() if x.startswith("# names ")],
            "# note: no frame list" in t2, [(x[0], x[4], x[5]) for x in c2 if x[0] in ("_s$1", "_i$1", "t173")],
            [x[1:4] for x in c2 if x[0] == "_s$1"],
            [x[8:].split("   (")[0] for x in t1.splitlines() if x.startswith("# note: ")], "did not apply" in t0 + t2]


def _numbers():
    """`numbers:` (c2force17.numbers) on cn.c's useh: [x86 without a line: the head line, the first and last block, the
    counters (of a countsmap compile, and the note that says so), each region's node count, region 0's issue order, the cse
    sites; whether the probe compiles left every function's code as it was; x86 with a profile, a helper's counts line,
    an order line c2 follows by itself and three stale lines: the head line, the helper copies' counters, the notes, the
    code again; x64 with a profile: the head line and the owners; `names:` under counts c2 drops: its two notes]."""
    D = os.path.join(HERE, "tests", "data", "c2f17")
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}

    def run(c2, what, force=(), line=()):
        k = _tf.mkdtemp(prefix="c2f17_")
        r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), "--c2", c2, os.path.join(D, "cn.c"),
                     "--func", "useh", "--force", what] + [y for x in force for y in ("--force", x)] +
                    [y for x in line for y in ("--line", x)] + ["--keep", k, "--", "/nologo", "/GS-", "/O2"],
                    capture_output=True, text=True, cwd=HERE, env=env)
        t = (r.stdout + r.stderr).splitlines()
        rows = {w: [x.split()[1:] for x in t if x.startswith(w + " ")] for w in ("block", "counter", "region", "site")}
        return k, [x for x in t if x.startswith("# numbers ")], rows, [x[8:].split("   (")[0] for x in t if x.startswith("# note: ")]

    def same(k, *dirs):
        code = ("import sys; sys.path.insert(0, 'tools'); import c2force17\n"
                "a = [c2force17.functions(sys.argv[1] + '/' + w + '/cn.obj') for w in sys.argv[2:]]\n"
                "print(all(x == a[0] for x in a) and len(a[0]) > 5)")
        return _sp.run([_sys.executable, "-c", code, k] + list(dirs), capture_output=True, text=True, cwd=HERE,
                       env=dict(env, C2_BUILD="17.00-x86")).stdout.strip()
    k0, h0, r0, n0 = run("17.00-x86", "numbers:")
    prof = ["counts:entry=1000 fill"]
    k1, h1, r1, n1 = run("17.00-x86", "numbers:", prof + ["prio:t999=last"],
                         ["counts _clampsum L10=1/99", "counts _nosuch entry=4", "order . 2 1 < 3", "order . 99 7 < 2", "layout . 0,99,*"])
    _k, h2, r2, _n = run("17.00", "numbers:", prof)
    _k, _h, _r, n3 = run("17.00-x86", "names:", ["counts:entry=1000 @1=7 @2=5"])
    return [h0, r0["block"][0], r0["block"][-1], r0["counter"], [x[1] for x in r0["region"]], r0["region"][0][4],
            [x[1] for x in r0["site"] if x[0] == "cse"], [x[:20] for x in n0], same(k0, "base", "numbers", "numbers_counts"),
            h1, [x for x in r1["counter"] if x[0] == "_clampsum"], n1, same(k1, "forced", "numbers"),
            h2, sorted(set((x[0], x[1]) for x in r2["counter"])), [x[:60] for x in n3[:1] + n3[2:3]]]


def _many():
    """tests/data/c2f17/many.py on every x86 row: a batch against single compiles."""
    k = os.path.join(_tf.mkdtemp(prefix="c2f17_"), "rows.json")
    with open(k, "w") as f:
        _json.dump([[t[0], t[1], t[2], t[4]] for t in _F17 if t[5] in (0, 86)], f)
    env = {x: v for x, v in os.environ.items() if x not in ("C2_BUILD", "C2FORCE", "C2FORCE_MORE")}
    r = _sp.run([_sys.executable, os.path.join(HERE, "tests", "data", "c2f17", "many.py"), k], capture_output=True, text=True,
                cwd=HERE, env=dict(env, C2_BUILD="17.00-x86"))
    m = _re.search(r"^MANY (.*)$", r.stdout, _re.M)
    return _json.loads(m[1]) if m else {"differ": "no result: " + (r.stdout + r.stderr)[-1500:]}


def c2force17_tests():
    need = [os.path.join(HERE, "work", "toolchain", "c2-17.00.61030-%s-trace" % x) for x in ("x86", "x64")]
    if not all(os.path.isdir(x) for x in need):
        skip("c2force17", "the traced 17.00 toolchains are not set up (c2build.py setup --c2 17.00-x86 / 17.00)")
        return
    n, own, tried, missed = _shrink_hookchk()
    check("c2force17 hookchk shrinkwrap points (17.00 x86): the table's pass, and each moved to the next or the previous "
          "instruction is reported (%d points)" % n, (own, tried, missed), ([], 2 * n, 0))
    check("c2force17 17.00-x86 speed ncolor=off: in3's load folded into its 3 compares and the constants still `mov`, both "
          "for size under `speed off`; ncolor= refused on x64", _ncolor_fold(),
          ["0 3 2 0", "3 0 2 0", "0 3 2 0", "3 0 0 2", True])
    check("c2force17 17.00-x86: a cse line behind 600 others is applied, one line past 8,192 stops the run; flowlog says "
          "that `cse .. call 0` was combined", _many_lines(), ["applied", "applied", True])
    check("c2force17 17.00-x86 frame align: with `pad` one `add esp` after two cdecl calls, with `pad+callee` one after "
          "each", _pops(), [[24], [12, 12]])
    entry, leave = ["push ecx", "push esi", "push edi", "push 5"], ["call ?pick", "pop edi", "pop esi", "pop ecx"]
    check("c2force17 17.00-x86 frame align: `pad` puts the unused slot above the locals, `pad+untrained` below them; "
          "`conv dead=31` is refused with c2's own limit", _untrained(),
          [(["16"], [-16, -8]), (["20"], [-20, -12]), (["20"], [-16, -8]), True])
    check("c2force17 17.00-x86 conv align: a call among another call's arguments gets `push ecx` / `pop ecx` around it, and "
          "no register more is saved", _nest(), [entry + ["call ?g"] + leave,
                                                 entry + ["push ecx", "call ?g", "pop ecx"] + leave])
    check("c2force17 17.00-x86 ncolsteps: rl's flow graph, its steps, who holds and who loses a register; the summary names "
          "a line that did nothing", _steps(),
          [[2, 0, 4, 0, 10, 11], ("21", "15"), ["step", "pieces", "now", "step", "now"], [("_a$1.13", "eax")],
           [_R12, _R12 + [("edx", "_x$1.12")]], True])
    check("c2force17 17.00-x86 names: every frame element (name, offset after the lines' slot moves, size, index) and every "
          "register candidate (web, tuples, register or spilled, #k), also with a refused and an unreached line and in a "
          "function without frame elements; the probe compiles change no code", _names(),
          [[("_a", -8, "4", "@3"), ("_b", 8, "4", "@0"), ("_c", -4, "4", "@4"), ("_d", -16, "4", "@1"), ("_e", -12, "4", "@2"),
            ("_n", 8, "4", "@5")],
           [("_a", -12, "4", "@3"), ("_b", -4, "4", "@0"), ("_c", -8, "4", "@4"), ("_d", 8, "4", "@1"), ("_e", -16, "4", "@2"),
            ("_n", 8, "4", "@5")],
           "True", True, True, ["# names _cm: 0 frame element(s), 7 register candidate(s); webs and tuples in hex"], True,
           [("_s$1", "ebp", "#1"), ("_i$1", "spilled", "#1"), ("_i$1", "esi", "#2"), ("t173", "eax", "#1")],
           [["1", "5", "3d"]],
           ["2 of 7 line(s) did not apply: these are the names of the build without them",
            "not reached: reg _cyc5 nosuchvar esi", "refused: reg _cyc5 n nosuch"], False])
    cs = [[h, c, "branch", "L9#1", "@1,@2", "L13", "L10"] for h, c in (("_clampsum", "c1"), ("_clampsum", "c2"))]
    check("c2force17 17.00 numbers: a function's blocks, profile counters (its own and each inlined helper copy's, with "
          "their L keys), scheduling regions (nodes, issue order) and flow sites, on both compilers; the notes for lines "
          "that did not apply (an order line c2 follows by itself is none; a layout line for a block that is not there gets "
          "the block count and what decides it) and for a dropped profile; the probe compiles "
          "change no code", _numbers(),
          [["# numbers _useh: 16 block(s), 4 counter(s), 10 scheduling region(s), 115 flow site(s)"],
           ["0", "2", "9", "jcc", "5"], ["15", "5", "6", "ends", "-"],
           [["_useh", "-", "probe:12", "L2", "@1", "-", "-"], ["_useh", "-", "branch", "L3#1", "@5,@6", "L4", "L3"],
            ["_useh", "-", "probe:12", "L3", "@9", "-", "-"], ["_useh", "-", "probe:12", "L4", "@13", "-", "-"]],
           ["9", "3", "3", "3", "7", "3", "3", "6", "7", "7"], "1,2,6,4,5,3,8,7,9",
           ["L2#1", "L2#2", "L2#3", "L3#1", "L3#2", "L3#3"], ["no counts line for _"], "True",
           ["# numbers _useh: 16 block(s), 10 counter(s), 10 scheduling region(s), 106 flow site(s)"],
           [["_clampsum", "c1", "probe:0", "L7", "@0", "-", "-"], cs[0], ["_clampsum", "c1", "branch", "L10#1", "@5,@6", "L11", "L10"],
            ["_clampsum", "c2", "probe:0", "L7", "@0", "-", "-"], cs[1], ["_clampsum", "c2", "branch", "L10#1", "@5,@6", "L11", "L10"]],
           ["4 of 7 line(s) did not apply: these are the numbers of the build without them",
            "refused: prio _useh t999 last", "not reached: counts _nosuch entry=4", "not reached: order _useh 99 7 < 2",
            "refused: layout _useh 0,99,*",
            "layout _useh: 16 block(s) where the layout is read, which is after the registers, the frame and the tail "
            "merges: every other line can change the count, and the layout changes no name. Another count than the build "
            "the line was written on: a reg / prio / spill / slot line took effect differently (a note above, or a name "
            "that now names another value): compare that build's cand and frame rows"],
           "True", ["# numbers useh: 17 block(s), 10 counter(s), 8 scheduling region(s), 107 flow site(s)"],
           [("clampsum", "c1"), ("clampsum", "c2"), ("useh", "-")],
           ["1 of 1 line(s) did not apply: these are the names of the bui", "PROFILE DROPPED: the counts do not fit the function's flow g"]])
    jobs = [(c, t) for c, b in (("17.00-x86", 86), ("17.00", 64)) for t in _F17 if t[5] in (0, b)]
    with _cf.ThreadPoolExecutor(int(os.environ.get("C2F17_JOBS", "4"))) as ex:
        for (c, t), (got, n, same) in zip(jobs, ex.map(_f17, jobs)):
            moves = t[6] if len(t) > 6 else True
            check("c2force17 %s %s %s: %s, code %s, same output" % (c, t[1], " ".join(t[2]), t[3],
                                                                  "changed" if moves else "unchanged"),
                  (got, n > 0, same), (t[3], moves, True))
    check("c2force17 several files in one process, the log: a file whose c2 failed, faulted or did not end is at fault, "
          "and nothing after it is taken", _batch_logs(),
          [[[1, 2], [], [1, 2], None], [[2], [1], [1, 2, 3], None], [[2], [1], [1, 2, 3], None], [[2], [1], [1, 2], 1],
           [[], [2], [2, 3], None], [[1], [], [0, 1], None], [[], [], [], None]])
    m = _many()
    ks = {x.split(":")[0] for t in _F17 if t[5] in (0, 86) for x in t[2]}
    ks = (ks - {"sswap"}) | {"slot", "blocks"}
    check("c2force17 17.00-x86 several files in one process: objects, relocations and logs as one by one, in two orders, "
          "every kind a batch takes (%s runs in %s processes)" % (m.get("runs"), m.get("processes")),
          (m["differ"], sorted(ks - set(m.get("kinds", []))), m.get("processes", 99) <= 40), ([], [], True))
    check("c2force17 17.00-x86 several files: one that does not compile in the middle fails alone",
          m.get("middle"), [True] * 6 + [None, True])
    check("c2force17 17.00-x86 several files: the process killed, each file compiled on its own", m.get("killed"), [True] * 6)
    check("c2force17 17.00-x86 several files: one keep directory for two jobs is refused", m.get("dirs"), "refused")
    check("c2trace.dll: no variable outside the sections reset for each file; an added one is reported", m.get("statics"),
          [[], ["forgotten", "late"]])


c2force17_tests()
