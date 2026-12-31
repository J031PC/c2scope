# tools/inlinefind.py against a draft: one that has the helper (inlined, called or written out) must be reported as having it, one that
# lacks it as lacking it, for helpers that begin with a call, a load, a push and a compare, for objects and /FAsc listings.
# A real image: tests/data/inlinefind/drafts.cpp compiled and linked by this build. (A probe module of run_tests.py.)
# 2026-12-22: a helper that began with a call was never found in a draft, and nothing here noticed; nor was one that indexes a global.
import json as _js, subprocess as _sp, tempfile as _tf
sys.path[:0] = [os.path.join(HERE, "tools")]
import inlinefind as _if, coff as _coff, msvc as _ms

_OLD = _if.c2build.name().startswith(("12.", "13.00.9044"))                  # no __declspec(noinline)
if ARCH != "ppc" and not _OLD:
    _d, _src = _tf.mkdtemp(), os.path.join(HERE, "tests", "data", "inlinefind", "drafts.cpp")
    _obj = {}
    for _m in (0, 1, 2, 3, "lib"):
        _obj[_m] = os.path.join(_d, "m%s.obj" % _m)
        _rc, _t = _ms.run("cl", ["/nologo", "/c", "/TP", "/O2", "/Gy", "/GS-"][:6 if _m != "x" else 5] + ["/DMODE=%d" % (0 if _m == "lib" else _m)] +
                          (["/Ob0"] if _m == "lib" else []) + ["/FAsc", "/Fa" + _obj[_m][:-3] + "asm", "/Fo" + _obj[_m], _src], capture=True)
    _exe, _map = os.path.join(_d, "x.exe"), os.path.join(_d, "x.map")
    _rc, _t = _ms.run("link", ["/nologo", "/NODEFAULTLIB", "/SUBSYSTEM:CONSOLE", "/OPT:NOREF", "/OPT:NOICF", "/FIXED", "/ENTRY:" + (
        "?start@@YAHXZ"), "/OUT:" + _exe, "/MAP:" + _map, _obj[0]], capture=True)
    if not os.path.exists(_exe):
        check("inlinefind drafts: the test image links", _t[-400:], "")
    else:
        _size = {n: z for n, _si, _off, z in _coff.Object(_obj[0]).functions}
        _at = {}
        for _l in open(_map, errors="replace"):
            _w = _l.split()
            if len(_w) >= 3 and _w[1] in _size and ":" in _w[0]:
                _at[_w[1]] = int(_w[2], 16)
        _lst = os.path.join(_d, "list.txt")
        open(_lst, "w").write("".join("%x %d %s\n" % (_at[n], _size[n], n) for n in _at))
        _fn = {k: next(n for n in _at if n.startswith("?use_%s@" % k)) for k in ("roll", "reach", "total", "band")}

        def _tool(*a):
            r = _sp.run([sys.executable, os.path.join(HERE, "tools", "inlinefind.py"), *map(str, a)], capture_output=True, text=True, cwd=HERE)
            return r.stdout if r.returncode == 0 else "exit %d: %s" % (r.returncode, r.stderr[-600:])

        def _short(n):
            """The function's name of a decorated one (`?lap@@..`: lap; `??$add@..` / `?add@?$Bag..`: add)."""
            return n.lstrip("?$").split("@")[0]

        def _has(rows, k):
            """What is said about helper k: has / calls / lacks."""
            t = [h["draft"] for h in rows if _short(h["helper"]) == k]
            return "not found" if not t else "has" if "has the same code" in t[0] else "calls" if "CALLS" in t[0] else "lacks" if "no such code" in t[0] else t[0]
        _want = {0: "has", 1: "calls", 2: "has", 3: "lacks"}
        _lib = os.path.join(_d, "x.lib")
        _tool("lib", _obj["lib"], "--out", _lib)
        _base = ["--image", _exe, "--functions", _lst, "--lib", _lib, "--no-image-helpers"]
        _got, _lgot = {}, {}
        for _m in (0, 1, 2, 3):
            _j = os.path.join(_d, "d%d.jsonl" % _m)
            open(_j, "w").write("".join(_js.dumps(dict(va="%x" % _at[n], obj=_obj[_m], func=n)) + "\n" for n in _fn.values()))
            open(os.path.join(_d, "vas"), "w").write("".join("%x\n" % _at[n] for n in _fn.values()))
            _o = os.path.join(_d, "out.jsonl")
            _t = _tool("scan", *_base, "--vas", os.path.join(_d, "vas"), "--drafts", _j, "--out", _o)
            _rows = {int(r["va"], 16): r.get("hits", []) for r in map(_js.loads, open(_o)) if "va" in r} if os.path.exists(_o) else {}
            _got[_m] = {k: _has(_rows.get(_at[n] & 0xffffffff, []), k) if _rows else _t for k, n in _fn.items()}
            _lgot[_m] = {}
            for k, n in _fn.items():
                _t = _tool(*_base, "--va", "%x" % _at[n], "--draft", _obj[_m][:-3] + "asm", "--func", n, "--json")
                _lgot[_m][k] = _has(_js.loads(_t)["hits"], k) if _t.startswith("{") else _t
        _all = {m: {k: w for k in _fn} for m, w in _want.items()}
        # the twin: a library that has only Bag<int>::add against the draft that calls Bag<Node*>::add
        _n = next(n for n in _at if n.startswith("?use_bag@"))
        _j, _o = os.path.join(_d, "t.jsonl"), os.path.join(_d, "t.out")
        open(_j, "w").write(_js.dumps(dict(va="%x" % _at[_n], obj=_obj[1], func=_n, ob0=_obj["lib"])) + "\n")
        open(os.path.join(_d, "vas"), "w").write("%x\n" % _at[_n])
        _t = _tool("scan", *_base, "--vas", os.path.join(_d, "vas"), "--drafts", _j, "--out", _o, "--min-evidence", 10)
        _h = [h for h in _js.loads(open(_o).readline() or "{}").get("hits", []) if "add@?$Bag" in h["helper"] or "add@?$Bag" in h["shown"]]
        check("inlinefind drafts: the draft's call of a template's member, where the original has it inlined",
              [(h["shown"].split("@@")[0].replace("PEAU", "PAU"), h.get("twin_calls", h["draft_calls"]), h["original_calls"], _has([h], _short(h["helper"]))) for h in _h[:1]],
              [("?add@?$Bag@PAUNode", 1, 0, "calls")])
        # a helper of the image that reads globals: its addresses are constants there, symbols with offsets in the draft
        _n, _g = next(n for n in _at if n.startswith("?use_lap@")), []
        for _m in (0, 2, 3):
            _t = _tool("--image", _exe, "--functions", _lst, "--va", "%x" % _at[_n], "--draft", _obj[_m], "--func", _n, "--json")
            _g.append(_has(_js.loads(_t)["hits"], "lap") if _t.startswith("{") else _t)
        check("inlinefind drafts: a table at an index and a field of a global, an address there and a symbol here",
              _g, ["has", "has", "lacks"])
        check("inlinefind drafts: inlined, called, written out, lacking; objects", _got, _all)
        check("inlinefind drafts: the same from /FAsc listings", _lgot, _all)
