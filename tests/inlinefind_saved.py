#!/usr/bin/env python3
"""tools/inlinefind.py (c2scope inlinefind) against saved answers (tests/data/inlinefind/saved.json).

usage: uv run python tests/inlinefind_saved.py [--c2 BUILD] [--record] [-v] [--no-compile]

No compile:
  algebra   random constructor calls of the engine's expressions (`c2scope inlinefind-dump algebra`)
  floats    the engine's float texts are Python's repr
  opcodes   the decoder on every common opcode, x86 and x64
  cases     machine code once read wrongly, written by hand: what must hold of each, and the whole analysis
With the build's cl (C2_BUILD / --c2):
  fixtures  forms.cpp and twice.cpp, as objects and in an image made of each: the analysis, the index, a scan
  program   a generated program of tests/inlinefind_truth.py: every hit of a scan of its image
  drafts    drafts.cpp linked: scan with drafts (objects and /Ob0), a /FAsc listing as the draft, leads, expanded
Everything but the dumps goes through `tools/inlinefind.py`, with the arguments a user gives.

The file holds one digest per answer, per build; it was first recorded from the Python engine, and the Rust one gave the
same. --record writes the build's part anew: only after looking at what changed.
Prints `inlinefind_saved: N of N the same`; exit 1 on a difference."""
import hashlib, json, os, random, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(HERE, "tools"), os.path.join(HERE, "tests")]
import c2build                                             # takes --c2 out of the command line
import judge as J
import inlinefind_image as M
import inlinefind_truth as T

SAVED = os.path.join(HERE, "tests", "data", "inlinefind", "saved.json")
DATA = os.path.join(HERE, "tests", "data", "inlinefind")
VERBOSE = "-v" in sys.argv


def digest(x):
    b = x if isinstance(x, bytes) else json.dumps(x, sort_keys=True).encode()
    return hashlib.sha256(b).hexdigest()[:16]


def dump(*args):
    import c2trace
    r = subprocess.run([c2trace.engine_exe(), "inlinefind-dump"] + [str(x) for x in args], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("inlinefind-dump %s: %s" % (args[0], r.stderr[-500:]))
    return r.stdout


def tool(*args):
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "inlinefind.py")] + [str(x) for x in args],
                       capture_output=True, text=True, cwd=HERE)
    if VERBOSE and r.returncode:
        print(r.stderr[-1000:])
    return r


# ---------------------------------------------------------------------------------------------------- no compile

KS = (0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 24, 31, 32, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x10000, 0xff00, 0xffffff,
      0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff, 0xfffffff8, 0x12345678)
CCS = ("e", "ne", "l", "ge", "g", "le", "b", "ae", "a", "be", "s", "ns", "p", "np", "o", "no")


def program(r, n):
    """n random constructor calls; a call's operands are earlier results, the last ones preferred."""
    st = [["c", 0], ["c", 1], ["a", "init", "esp"], ["a", "init", "eax"], ["a", "init", "ecx"], ["a", "phi", "eax"], ["k", "0.5"]]
    e = lambda: r.randrange(len(st)) if r.random() < .4 else r.randrange(max(0, len(st) - 12), len(st))
    while len(st) < n:
        k, w = r.random(), r.choice((8, 8, 16))
        if k < .12:
            st.append(["c", r.choice(KS) if r.random() < .8 else r.getrandbits(32)])
        elif k < .16:
            st.append(r.choice((["a", "init", "e%sx" % r.choice("abcd")], ["slot", "init", 4 * r.randrange(-3, 6)], ["a", "ret", "x"],
                                ["a", "sym", "?f@@Y'\\\"A\u00e9"], ["k", "1.5"])))
        elif k < .24:
            st.append(["ld", r.choice((8, 16, 32, 32, 64)), e()])
        elif k < .36:
            st.append(["add", e(), e()])
        elif k < .40:
            st.append(["scale", e(), r.choice(KS)])
        elif k < .43:
            st.append(r.choice((["neg", e()], ["low", e(), r.randrange(1, 33)], ["narrow", e(), w])))
        elif k < .53:
            st.append(["cond", r.choice(CCS), e(), e()])
            if r.random() < .6:
                st.append(["op", "bool", [[len(st) - 1]]])
            elif r.random() < .5:
                st.append(["negate", len(st) - 1])
        elif k < .68:
            st.append(["op", r.choice(("zext", "sext", "trunc", "trunc")), [w, [e()]]])
        elif k < .74:
            st.append(["op", "merge", [w, r.choice(("lo", "lo", "lo", "hi")), [e()], [e()]]])
        elif k < .92:
            st.append(["op", r.choice(("and", "and", "or", "xor", "xor", "mul", "fadd", "fmul", "fsub")), [[e()] for _ in range(r.choice((2, 2, 2, 3)))]])
        else:
            st.append(["op", r.choice(("shl", "shr", "sar")), [[e()], [e()]]])
    return st


def run_algebra(steps):
    with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
        json.dump(steps, f)
        f.flush()
        return dump("algebra", f.name).splitlines()


def too_large(lines):
    """The first step whose expression is too large to go on with (its size: one and those of its parts)."""
    size = lambda e: sum(size(x) for x in e if isinstance(x, list)) + 1
    return next((n for n, ln in enumerate(lines) if size(json.loads(ln.split("\t")[0])) > 400), None)


def algebra(saved, record):
    """{seed: digest}; a too large step becomes a constant (which ones is saved, found again with --record)."""
    out = {}
    for seed in range(1, 13):
        steps = program(random.Random(seed), 400)
        cut = [] if record else saved.get("algebra cut %d" % seed, [])
        for n in cut:
            steps[n] = ["c", n]
        lines = run_algebra(steps)
        while record:
            n = too_large(lines)
            if n is None:
                break
            steps[n] = ["c", n]
            cut.append(n)
            lines = run_algebra(steps)
        out["algebra cut %d" % seed] = cut
        out["algebra %d" % seed] = digest(lines)
    return out


def floats():
    """The number of texts that are not Python's repr, of random floats and doubles, many with few digits."""
    bad = 0
    for seed in range(1, 13):
        r, n = random.Random(seed), 20000
        b = b"".join(struct.pack("<f", r.choice((r.randrange(-4000, 4000) / 8, r.random(), 10.0 ** r.randrange(-30, 30) * r.random())))
                     if r.random() < .7 else r.getrandbits(32).to_bytes(4, "little") for _ in range(n))
        with tempfile.NamedTemporaryFile(suffix=".bin") as f:
            f.write(b)
            f.flush()
            got = dump("floats", f.name).split()
        want = [repr(x) for x in struct.unpack("<%df" % n, b) + struct.unpack("<%dd" % (n // 2), b)]
        bad += sum(w != g for w, g in zip(want, got)) + abs(len(want) - len(got))
    return bad


MODRM = (0x00, 0x05, 0x08, 0x18, 0x28, 0x38, 0x44, 0x4c, 0x64, 0x6c, 0x74, 0x7c, 0xc0, 0xc1, 0xc8, 0xd9, 0xe1, 0xe8, 0xf0, 0xf9)
TAILS = (bytes([0x64, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde]), b"\x24" + b"\xfe" + b"\xff" * 7)
# left out: prefixes, VEX / EVEX, arpl / movsxd without REX, and two-byte opcodes no compiler of ours writes
SKIP1 = {0x0f, 0x26, 0x2e, 0x36, 0x3e, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0xc4, 0xc5, 0xf0, 0xf2, 0xf3}
TWO = [*range(0x10, 0x18), 0x1f, *range(0x28, 0x30), *range(0x40, 0x77), 0x7e, 0x7f, *range(0x80, 0xa0), 0xa2, 0xa3, 0xa4, 0xa5, 0xab,
       0xac, 0xad, 0xaf, 0xb0, 0xb1, 0xb3, 0xb6, 0xb7, 0xba, 0xbb, 0xbe, 0xbf, *range(0xc0, 0xc7), *range(0xc8, 0xd0), 0xd4, 0xd6,
       0xdb, 0xe6, 0xeb, 0xef, 0xfa, 0xfe]


def opcodes(arch):
    """digest of the decoder's answer on every common opcode with some operands."""
    prefixes = (b"", b"\x66", b"\xf2", b"\xf3") + ((b"\x48", b"\x41", b"\x4c") if arch == "x64" else ())
    code, slot = bytearray(), 32
    for p in prefixes:
        for esc, ops in ((b"", [o for o in range(256) if o not in SKIP1 and not (arch == "x64" and 0x40 <= o < 0x50)]), (b"\x0f", TWO)):
            for o in ops:
                if p[:1] in (b"\xf2", b"\xf3", b"\x66") and (not esc and (0x70 <= o < 0x80 or 0xc2 <= o < 0xcc or o in (0x86, 0x87) or o >= 0xe0) or
                                                             esc and 0x80 <= o < 0x90):
                    continue                               # (prefixed branches, HLE: only in data read as code)
                for m in MODRM:
                    for t in TAILS[o & 1:][:1]:
                        code += (p + esc + bytes([o, m]) + t)[:16].ljust(slot, b"\x90")
    with tempfile.NamedTemporaryFile(suffix=".bin") as f:
        f.write(code)
        f.flush()
        # (only the instructions that start a slot: what follows a shorter one is the padding)
        return digest([x for x in json.loads(dump("bytes", f.name, arch)) if x[0] % slot == 0])


# Code that an earlier version read wrongly, written by hand: {name: (machine, bytes, what must hold of its analysis)}.
S = lambda f: ("a", "init", ("s", f))
OUT0 = "b801000000c3" "33c0c3"                             # return 1; return 0
conds = lambda f: [b[2][1] for b in f.blocks if b[2][0] == "cond"]
stores = lambda f: [(e[1], e[2]) for b in f.blocks for e in b[0] if e[0] == "st"]
returned = lambda f: [b[2][1] for b in f.blocks if b[2][0] == "ret"]
CASES = {
    # mov eax, [esp+4]; neg eax; je: the flags of 0 - eax
    "neg_jump": ("x86", "8b442404" "f7d8" "7406" + OUT0, lambda f: conds(f) == [J.canon_cond("e", J.C(0), S(4))]),
    # neg eax; setl al: 0 < eax
    "neg_set": ("x86", "8b442404" "f7d8" "0f9cc0" "c3", lambda f: returned(f)[0][5] == ("op", "bool", J.canon_cond("l", J.C(0), S(4)))),
    # mov eax, 7; repz ret
    "repz_ret": ("x64", "b807000000" "f3c3", lambda f: returned(f) == [J.C(7)]),
    # test ecx, ecx; fld [esp+4]; fld [esp+8]; fcomip st, st(1); fstp st(0); ja: of the floats, and the stack is empty
    "fcomip": ("x86", "85c9" "d9442404" "d9442408" "dff1" "ddd8" "7706" + OUT0,
               lambda f: conds(f) == [("cond", "g", "fcmp", S(8), S(4))] and all(b[2][2] is None for b in f.blocks if b[2][0] == "ret")),
    "fucomip": ("x86", "85c9" "d9442404" "d9442408" "dfe9" "ddd8" "7706" + OUT0, lambda f: conds(f) == [("cond", "g", "fcmp", S(8), S(4))]),
    # mov esi, [esp+4]; mov edi, [esp+8]; movsd; movsd; lodsd; stosd; movsw; movsb: each a store of its own
    "elements": ("x86", "8b742404" "8b7c2408" "a5" "a5" "ad" "ab" "66a5" "a4" "c3",
                 lambda f: stores(f) == [(b, J.add(S(8), J.C(k))) for b, k in ((32, 0), (32, 4), (32, 8), (16, 12), (8, 14))]),
    # .. cmpsd; scasd; sete al: eax with the second dword of edi
    "compares": ("x86", "8b742404" "8b7c2408" "8b44240c" "a7" "af" "0f94c0" "c3",
                 lambda f: returned(f)[0][5] == ("op", "bool", J.canon_cond("e", S(12), ("ld", 32, J.add(S(8), J.C(4)))))),
    # comisd xmm0, [2.5]; seta al, and comiss with 0.75: the constants are read
    "comisd": ("x64", "660f2f05{2.5}" "0f97c0" "c3", lambda f: ("k", "2.5") in returned(f)[0][5][2]),
    "comiss": ("x64", "0f2f05{0.75}" "0f97c0" "c3", lambda f: ("k", "0.75") in returned(f)[0][5][2]),
    # xor eax, ecx; add eax, 5, sixty times: a chain through sums of one term has names ("big") for its parts
    "deep_sum": ("x86", "31c883c005" * 60 + "c3", lambda f: len(f.big) >= 2 and depth(returned(f)[0]) < 60),
}


def depth(e):
    return 1 + max([depth(x) for x in e if isinstance(x, tuple)] or [0])


def tup(x):
    return tuple(tup(y) for y in x) if isinstance(x, list) else x


class Analysed:
    """A dumped analysis: blocks as (events, values, terminator, predecessors, successors), big."""

    def __init__(self, text):
        d = json.loads(text)
        self.blocks = [tup(b[1:6]) for b in d["blocks"]]
        self.big = d["big"]


def cases():
    """({key: digest}, [names that are read wrongly])"""
    out, wrong = {}, []
    with tempfile.TemporaryDirectory() as d:
        for arch, base in (("x86", 0x400000), ("x64", 0x140000000)):
            text, ro, rows = bytearray(), struct.pack("<df", 2.5, 0.75).ljust(16, b"\0"), []
            for n, (a, code, _ok) in CASES.items():
                if a == arch:
                    at = 0x1000 + len(text)
                    for k, off in (("{2.5}", 0), ("{0.75}", 8)):
                        p = code.find(k)
                        if p >= 0:
                            code = code.replace(k, struct.pack("<i", 0x2000 + off - (at + p // 2 + 4)).hex())
                    b = bytes.fromhex(code)
                    rows.append((n, base + at, len(b)))
                    text += b.ljust(-(-len(b) // 16) * 16 + 16, b"\xcc")
            p = os.path.join(d, arch)
            M.write_image(p, arch == "x64", base, text, ro, 0x3000, 0)
            with open(p + ".txt", "w") as f:
                f.write("".join("0x%x %d %s\n" % (va, size, n) for n, va, size in rows))
            lines = dump("image", p + ".exe", p + ".txt", "--every", 1, "--ins").splitlines()
            out["cases " + arch] = digest(lines)
            for (n, _va, _size), ln in zip(rows, lines):
                slim = ln.split("\t")[1]
                try:
                    ok = slim != "-" and CASES[n][2](Analysed(slim))
                except Exception:
                    ok = False
                if not ok:
                    wrong.append(n)
    return out, wrong


# ---------------------------------------------------------------------------------------------------- with cl

def cl(src, obj, *flags):
    import msvc
    rc, text = msvc.run("cl", ["/nologo", "/c", "/TP", "/Gy"] + list(flags) + ["/Fo" + obj, src], capture=True)
    if rc or not os.path.exists(obj):
        raise SystemExit("inlinefind_saved: %s does not compile: %s" % (os.path.basename(src), text[-600:]))
    return obj


def hits(path, key, out):
    """Digest of each function's row of a scan, and of the last line."""
    with open(path) as f:
        for ln in f:
            r = json.loads(ln)
            out["%s %s" % (key, r.get("va", "(end)"))] = digest(r)


def found(r):
    """A `--va .. --json` answer: exit status and JSON (the va in its low 32 bits, as a scan names a function)."""
    if not r.stdout.startswith("{"):
        return [r.returncode, None]
    x = json.loads(r.stdout)
    x["va"] = "%08x" % (int(x["va"], 16) & 0xffffffff)
    return [r.returncode, x]


def scanned(d, key, exe, lst, lib, out, *args):
    path = os.path.join(d, "hits.jsonl")
    if os.path.exists(path):
        os.remove(path)
    r = tool("scan", "--image", exe, "--functions", lst, "--lib", lib, "--out", path, *args)
    out[key + " exit"] = r.returncode
    if os.path.exists(path):
        hits(path, key, out)


def fixtures(d, out):
    for f in ("forms", "twice"):
        for o in ("/O2", "/O1"):
            key = "%s %s" % (f, o)
            obj = cl(os.path.join(DATA, f + ".cpp"), os.path.join(d, "%s%s.obj" % (f, o[1:])), o, "/MT")
            lines = dump("object", obj).splitlines()
            out[key + " object"] = digest(sorted(lines))
            exe, lst = M.make_image(obj, os.path.join(d, "%s%s" % (f, o[1:])))
            out[key + " image"] = digest(dump("image", exe, lst, "--every", 1, "--ins").splitlines())
            out[key + " index"] = digest(dump("index", exe, lst, os.path.join(d, "ix")))
            lib = os.path.join(d, "%s%s.lib" % (f, o[1:]))
            out[key + " lib exit"] = tool("lib", obj, "--out", lib).returncode
            scanned(d, key + " scan", exe, lst, lib, out, "--df")


def generated(d, out):
    src, p0, p2 = T.program(1, 30, 40, "/TP /MT /Gy /O2".split(), d)
    exe, lst = M.make_image(p2, os.path.join(d, "gen"))
    lib = os.path.join(d, "gen.lib")
    out["program lib exit"] = tool("lib", p0, "--out", lib).returncode
    scanned(d, "program scan", exe, lst, lib, out)


def drafts(d, out, tmp):
    """drafts.cpp: MODE 0 linked is the original; each MODE a draft."""
    import msvc
    if c2build.name().startswith(("12.", "13.00.9044")):   # no __declspec(noinline)
        return
    src, obj = os.path.join(DATA, "drafts.cpp"), {}
    for m in (0, 1, 2, 3, "lib"):
        obj[m] = os.path.join(d, "m%s.obj" % m)
        cl(src, obj[m], "/O2", "/GS-", "/DMODE=%d" % (0 if m == "lib" else m), *(["/Ob0"] if m == "lib" else []),
           "/FAsc", "/Fa" + obj[m][:-3] + "asm")
    exe, mp = os.path.join(d, "x.exe"), os.path.join(d, "x.map")
    _rc, t = msvc.run("link", ["/nologo", "/NODEFAULTLIB", "/SUBSYSTEM:CONSOLE", "/OPT:NOREF", "/OPT:NOICF", "/FIXED",
                               "/ENTRY:?start@@YAHXZ", "/OUT:" + exe, "/MAP:" + mp, obj[0]], capture=True)
    if not os.path.exists(exe):
        raise SystemExit("inlinefind_saved: the test image does not link: " + t[-400:])
    import coff
    size = {n: z for n, _si, _off, z in coff.Object(obj[0]).functions}
    at = {}
    for ln in open(mp, errors="replace"):
        w = ln.split()
        if len(w) >= 3 and w[1] in size and ":" in w[0]:
            at[w[1]] = int(w[2], 16)
    lst = os.path.join(d, "list.txt")
    open(lst, "w").write("".join("%x %d %s\n" % (at[n], size[n], n) for n in at))
    use = {k: next(n for n in at if n.startswith("?use_%s@" % k)) for k in ("roll", "reach", "total", "band", "lap", "bag")}
    lib = os.path.join(d, "drafts.lib")
    out["drafts lib exit"] = tool("lib", obj["lib"], "--out", lib).returncode
    base = ["--image", exe, "--functions", lst]
    vas, one = os.path.join(d, "vas"), os.path.join(d, "d.jsonl")
    open(vas, "w").write("".join("%x\n" % at[n] for n in use.values()))
    scans = {}
    for m in (0, 1, 2, 3):
        open(one, "w").write("".join(json.dumps(dict(va="%x" % at[n], obj=obj[m], func=n, ob0=obj["lib"], unit="drafts.cpp")) + "\n"
                                     for n in use.values()))
        scanned(d, "drafts scan %d" % m, exe, lst, lib, out, "--no-image-helpers", "--vas", vas, "--drafts", one, "--min-evidence", 10)
        scans[m] = os.path.join(d, "scan%d.jsonl" % m)
        os.replace(os.path.join(d, "hits.jsonl"), scans[m])
        for k, n in use.items():
            r = tool(*base, "--lib", lib, "--no-image-helpers", "--va", "%x" % at[n], "--draft", obj[m][:-3] + "asm", "--func", n, "--json")
            out["drafts listing %d %s" % (m, k)] = digest(found(r))
        k, n = "lap", use["lap"]                           # image helpers too, and the object as the draft
        r = tool(*base, "--va", "%x" % at[n], "--draft", obj[m], "--func", n, "--json")
        out["drafts image %d %s" % (m, k)] = digest(found(r))
    md = os.path.join(d, "leads.md")
    src_dir = os.path.join(d, "src")
    os.makedirs(src_dir, exist_ok=True)
    with open(src) as f, open(os.path.join(src_dir, "drafts.cpp"), "w") as g:
        g.write(f.read())
    for m in (1, 2, 3):
        open(one, "w").write("".join(json.dumps(dict(va="%x" % at[n], obj=obj[m], func=n, ob0=obj["lib"], unit="drafts.cpp")) + "\n"
                                     for n in use.values()))
        for key, args in (("plain", []), ("against", ["--against", scans[0]]),
                          ("image", ["--image", exe, "--drafts", one]),
                          ("source", ["--image", exe, "--drafts", one, "--source", src_dir])):
            r = tool("leads", scans[m], "--out", md, *args)
            out["drafts leads %d %s" % (m, key)] = digest([r.returncode, open(md).read() if os.path.exists(md) else None])
            if os.path.exists(md):
                os.remove(md)
    for m in (1, 2, 3):
        open(one, "w").write("".join(json.dumps(dict(va="%x" % at[n], unit="drafts.cpp", func=n, obj=obj[m], ob0=obj["lib"])) + "\n"
                                     for n in use.values()))
        r = tool("expanded", "--image", exe, "--functions", lst, "--drafts", one, "--out", md)
        out["drafts expanded %d" % m] = digest([r.returncode, open(md).read() if os.path.exists(md) else None])
        if os.path.exists(md):
            os.remove(md)


def main():
    record = "--record" in sys.argv
    compile_ = "--no-compile" not in sys.argv
    saved = json.load(open(SAVED)) if os.path.exists(SAVED) else {}
    build = c2build.name()
    got = {}
    free = algebra(saved.get("no compile", {}), record)
    free["opcodes x86"], free["opcodes x64"] = opcodes("x86"), opcodes("x64")
    c, wrong = cases()
    free.update(c)
    bad = ["cases: %s is read wrongly" % n for n in wrong]
    n = floats()
    if n:
        bad.append("floats: %d texts are not Python's repr" % n)
    got["no compile"] = free
    if compile_:
        with tempfile.TemporaryDirectory(prefix="inlinefind_saved_") as d:
            out = {}
            fixtures(d, out)
            generated(d, out)
            drafts(d, out, d)
            got[build] = out
    if record:
        saved.update(got)
        with open(SAVED, "w") as f:
            json.dump(saved, f, indent=0, sort_keys=True)
            f.write("\n")
    n = same = 0
    for part, answers in got.items():
        want = saved.get(part)
        if want is None:
            print("inlinefind_saved: no saved answers for %s (--record)" % part)
            return 1
        for k in sorted(set(want) | set(answers)):
            n += 1
            if want.get(k) == answers.get(k):
                same += 1
            else:
                bad.append("%s: %s: saved %s, now %s" % (part, k, want.get(k), answers.get(k)))
    for b in bad[:30]:
        print(b)
    print("inlinefind_saved: %d of %d the same%s" % (same, n, "" if len(bad) == n - same else "; %d checks failed" % (len(bad) - (n - same))))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
