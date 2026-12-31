# tools/inlinefind.py (docs/c2/inlinefind.md): one predicate inlined twice in a function and compiled differently, a
# getter too generic to search, and what `lib`, `leads` and `expanded` say. `twice.cpp` compiled by cl 13.10.3052 is kept
# as bytes, so the first checks need no compile. (A probe module of run_tests.py: check, HERE, os, sys come from there.)
import contextlib as _cl, io as _io, json as _js, struct as _st, subprocess as _sp, tempfile as _tf
sys.path[:0] = [os.path.join(HERE, "tools"), os.path.join(HERE, "tests")]
import inlinefind as _if, inlinefind_image as _ii

_WET = bytes.fromhex("8b4c24048bc183e00f83f803720583f809720883f915740333c0c3b801000000c3")
_KIND = bytes.fromhex("8b4424048b4004c3")
_PAIR = bytes.fromhex(
    "55568b74240c33ed85f60f84a3000000538b5c2418578b7c24188d9b000000005356e8000000008b4e148bc183e00f83c40883f803720583f809720983f9"
    "15740433d2eb05ba010000008b4f148bc183e00f83f803720583f809720983f915740433c0eb05b80100000033c985c00f95c133c085d20f95c03bc1752a"
    "395e0474255557e80000000003e88b47148bcd6bc92581c1b104000083c4080d00240000894f188947148b761085f60f856fffffff5f5b5e8bc55dc3")
_d = _tf.mkdtemp()


def _tool(*a):
    return _sp.run([sys.executable, os.path.join(HERE, "tools", "inlinefind.py"), *map(str, a)], capture_output=True, text=True, cwd=HERE)


def _image(name, fns, calls=()):
    """An x86 image of functions given as bytes ([(name, bytes)]), their `calls` (name, offset) to one stub: (exe, list)."""
    text, rows, at = bytearray(), [], {}
    for n, b in fns:
        at[n] = len(text)
        rows.append((0x401000 + len(text), len(b), n))
        text += b.ljust(-(-len(b) // 16) * 16, b"\xcc")
    stub = len(text)
    text += b"\xc3".ljust(16, b"\xcc")
    for n, o in calls:
        p = at[n] + o
        text[p:p + 4] = _st.pack("<i", stub - (p + 4))
    out = os.path.join(_d, name)
    _ii.write_image(out, False, 0x400000, text, bytearray(16), 0x3000, 0)
    open(out + ".txt", "w").write("".join("%x %d %s\n" % r for r in rows))
    return out + ".exe", out + ".txt"


_PN = "?pair_up@@YAHPAUZone@@0H@Z"
_exe, _lst = _image("twice", [("?is_wet@@YAHI@Z", _WET), ("?kind_of@@YAHPAUZone@@@Z", _KIND), (_PN, _PAIR)], [(_PN, 35), (_PN, 132)])
# is_wet alone as a /FAsc listing: a draft that has one of the two copies
_asm = os.path.join(_d, "draft.asm")
open(_asm, "w").write("%s PROC\n  00000\t%s\t ret\n%s ENDP\n" % (_PN, " ".join("%02x" % b for b in _WET), _PN))
_r = _tool("--image", _exe, "--functions", _lst, "--va", "0x401040", "--draft", _asm, "--func", _PN, "--json")
_row = _js.loads(_r.stdout)
check("inlinefind: is_wet found twice in pair_up, its argument and its result named",
      [(r["helper"].split("@")[0], ["%x..%x" % (a - 0x401040, b - 0x401040) for a, b in r["ranges"]], r["args"],
        r["result"].replace("40108a", "4a").replace("4010aa", "6a")) for r in _row["hits"]],
      [("?is_wet", ["2c..41"], ["arg 0 = [esi+0x14]"], "in edx from 4a on"), ("?is_wet", ["4f..61"], ["arg 0 = [edi+0x14]"], "in eax from 6a on")])
check("inlinefind: a draft that has one of the two copies", [r["draft"] for r in _row["hits"]], ["the draft has 1 of the 2 copies"] * 2)
_o = os.path.join(_d, "scan.jsonl")
_tool("scan", "--image", _exe, "--functions", _lst, "--out", _o)
check("inlinefind: the getter is left out as too generic", _js.loads(open(_o).read().splitlines()[-1])["generic"], 1)
# a helper that reads p->x and p->y, and a caller that reads both again behind it for something else (own code, 13.10.3052):
#   float Slope::at(const Pt& p) const { return oz - ((p.y - oy) * ny + (p.x - ox) * nx) / nz; }
#   void put(Slope* s, Pt* p, Pt* out) { out[0].z = s->at(*p); out[1].x = p->x; out[1].y = p->y; ... }
_AT, _PUT = (bytes.fromhex(x) for x in (
    "8b442404d94004d86108d84914d900d86104d84910dec1d87118d8690cc20400",
    "8b442408d940048b4c2404d86108d84914d900d86104d84910dec1d87118d8690c8b4c240cd959088b1089510c8b50048951108b50088951148b108951188b500489511c8b50048951248b00894128c3"))
_AT, _PUT = (bytes.fromhex(x) for x in (
    "8b442404d94004d86108d84914d900d86104d84910dec1d87118d8690cc20400",
    "8b442408d940048b4c2404d86108d84914d900d86104d84910dec1d87118d8690c8b4c240cd959088b1089510c8b50048951108b50088951148b108951188b500489511c8b50048951248b00894128c3"))
_exe, _lst = _image("slope", [("?at@Slope@@QBEMABUPt@@@Z", _AT), ("?put@@YAXPAUSlope@@PAUPt@@1@Z", _PUT)])
_r = _tool("--image", _exe, "--functions", _lst, "--va", "0x401020", "--json")
# the first x87 store behind the copy: `fstp [ecx+8]` (d9 59 08)
_store = 0x401020 + _PUT.index(bytes.fromhex("d95908"))
check("inlinefind: a copy ends at its last instruction, not at a later read of the same place (Mount & Blade 0x4b2880)",
      [(len(r["ranges"]), r["ranges"][0][1] <= _store) for r in _js.loads(_r.stdout)["hits"]], [(1, True)])

# what was left out is named, and the exit status says so
_hit = lambda n, **k: dict(dict(helper=n, va=None, size=30, source="project", kind="first", ranges=[[16, 32]], args=[], result="", evidence=30.0, ratio=1.0, bits=30.0, missing=[], folded=0, spliced=[],
                                confidence="high", twin=False, also=[], draft_inlined=0, draft_calls=0, draft="", source_has=False,
                                original_calls=0, shown=n), **k)
_row = lambda va, *hits, **k: dict(dict(va=va, name="f" + va, size=9, blocks=1, limited=None, cut_short=0, hits=list(hits)), **k)


def _scan(name, rows, **last):
    with open(os.path.join(_d, name), "w") as f:
        f.write("".join(_js.dumps(r) + "\n" for r in rows + [dict(dict(searched=1, generic=0, missing_units=[], not_compared=[]), **last)]))
    return os.path.join(_d, name)


_old = _scan("old", [_row("01", _hit("a"), _hit("b")), _row("02", _hit("c")), _row("03", _hit("e"))])
_new = _scan("new", [_row("01", _hit("a"), _hit("d")), _row("02", _hit("c"), not_compared="it did not compile"), _row("03", _hit("e", source_has=True, draft_inlined=1))],
             not_compared=[dict(va="02", unit="u.cpp", why="it did not compile")])
_rc = _tool("leads", _new, "--against", _old, "--out", os.path.join(_d, "leads.md")).returncode
_t = open(os.path.join(_d, "leads.md")).read()
_part = lambda h: [l for l in _t.split("\n## " + h)[1].split("\n## ")[0].split("\n")[1:] if l.startswith("- ")]
check("inlinefind leads: rows left out head the file, and the exit status is 3", (_rc, _t.split("\n")[2], _t.split("\n")[4]),
      (3, "**INCOMPLETE: 1 rows were not compared, 0 units are not in the library.**", "- 1 rows skipped: u.cpp: it did not compile (02)"))
check("inlinefind leads: gone by the rules, gone because the draft has it, and not compared are three lists",
      [_part(h) for h in ("Gone: compared again", "Gone: the draft has it", "NOT KNOWN")],
      [["- 01 f01: b (30 bits before): not reported"], ["- 03 f03: e (30 bits before): the draft's source calls it now"],
       ["- 02 f02: c (30 bits before): it did not compile"]])


def _kind(hit):
    """The sections of a list in which a scan of this one hit has its row."""
    md = os.path.join(_d, "kind.md")
    _tool("leads", _scan("kind", [_row("1", hit)]), "--out", md)
    return [l.split(" (")[0][:2] for l in open(md).read().split("\n## ")[1:] if "\n| 1 |" in l]


check("inlinefind leads: the source calls it: nothing to report where its code is there, a lead where it is not or a call is left",
      [_kind(_hit("h")), _kind(_hit("h", draft_inlined=1)), _kind(_hit("h", source_has=True, draft_inlined=1)), _kind(_hit("h", source_has=True)),
       _kind(_hit("h", source_twin="t", draft_inlined=1)), _kind(_hit("h", source_has=True, draft_calls=2, original_calls=1))],
      [["1."], ["5."], [], ["4."], ["4."], ["3."]])
if ARCH != "ppc":
    _s = {n: os.path.join(_d, n) for n in ("ok.cpp", "bad.cpp")}
    open(_s["ok.cpp"], "w").write("inline int k(int a) { return (a * 37 + 11) ^ 0x51; } int f(int a) { return k(a) + k(a + 5); }\n")
    open(_s["bad.cpp"], "w").write("int f( { }\n")
    _run = lambda *a: _sp.run([sys.executable, os.path.join(HERE, "tools", "inlinefind.py"), "lib", *_s.values(), "--out", os.path.join(_d, "x.lib"), *a,
                               "--", "/O2", "/TP"], capture_output=True, text=True, cwd=HERE)
    _r = _run()
    check("inlinefind lib: a unit that does not compile is named, exit status 3; 0 with --allow-missing",
          (_r.returncode, "did not compile: " + _s["bad.cpp"] in _r.stderr, _run("--allow-missing").returncode), (3, True, 0))

if ARCH not in ("ppc", "x64"):           # the other way round: the original calls what the draft expands (Mount & Blade 0x4552c0)
    _src = os.path.join(_d, "exp.cpp")
    open(_src, "w").write("""int g(int); struct T { int a, b; int name() { return g(a) + g(b) * 3; } int id() { return a; } };
inline int wrap(T* t) { return t->name() + 5; }
int once(T* t) { return t->name() ^ 9; }
int through(T* t, int n) { return n ? wrap(t) : g(n); }
int plain(T* t) { return g(t->a); }
#pragma auto_inline(off)
int g(int x) { return x * 7; }
""")
    _obj = {}
    for _o in ("/O2", "/Ob0"):
        _obj[_o] = os.path.join(_d, "exp%s.obj" % _o[1:])
        _sp.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/Gy", "/TP", _o, "/Fo" + _obj[_o], _src], capture_output=True, cwd=HERE)
    _exe, _lst = _ii.make_image(_obj["/Ob0"], os.path.join(_d, "expimg"))
    _im = {r["name"]: int(r["address"], 16) for r in __import__("csv").DictReader(open(_lst))}
    with open(os.path.join(_d, "exp.jsonl"), "w") as f:
        for n, va in _im.items():
            if n.split("@")[0] in ("?once", "?through", "?plain"):
                f.write(_js.dumps(dict(va="%08x" % va, unit="exp.cpp", func=n, obj=_obj["/O2"], ob0=_obj["/Ob0"])) + "\n")
    _rc = _tool("expanded", "--image", _exe, "--functions", _lst, "--drafts", os.path.join(_d, "exp.jsonl"), "--out", os.path.join(_d, "exp.md")).returncode
    _t = [[c.strip() for c in l.split("|")[1:-1]] for l in open(os.path.join(_d, "exp.md")) if l.startswith("| ") and "(0x" in l]
    check("inlinefind expanded: a helper the original calls and the draft expands, direct or through another; plain calls are not listed",
          (_rc, sorted((r[0].split(" (")[0], r[4], r[8]) for r in _t)), (0, [("T::name", "once", ""), ("wrap", "through", "")]))
