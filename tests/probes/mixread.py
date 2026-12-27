# docs/c2/loadcse.md 10: a second test of a known value, by how the two reads are spelled; and rwsweep's family `mix`
import capstone as _cs
sys.path.insert(0, os.path.join(HERE, "tools"))
import w8_score as _ws, lbench as _lb, coff as _co, rwsweep as _rw
_src = os.path.join(HERE, "tests", "data", "mixread.cpp")
if os.environ.get("C2_BUILD", "14.00")[:5] in ("13.10", "14.00", "15.00"):
    _o, _log = _ws.compile_one((_src, "/O2 /Gy /TP /GS-", "mixread_" + os.environ.get("C2_BUILD", "14.00")))
    _md, _got = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32), {}
    for _s in (_co.parse_coff(_o, sizes=True)[1] if _o else ()):
        if _s.startswith("?") and _s[2] == "_":
            _got[_s[1:5]] = sum(i.mnemonic in ("test", "cmp") for i in _md.disasm(bytes(_lb.obj_function(_o, _s)[0]), 0))
    check("mixread: tests left (both the member, both the local, one each; pointer, global, a call between)", _got or _log[-200:],
          dict(p_mm=4, p_ll=3, p_ml=4, p_lm=4, g_mm=3, g_ml=4, c_mm=4, c_ll=3, c_ml=4))

_t = open(_src).read()


def _mix(f, text=_t):
    b = _rw.Body(text, _rw.body_of(text, f), None)
    return [(v[1].split(" at body")[0], _rw.apply(text, v[2])) for v in _rw.gen_mix(b) if " kind" in " " + v[1] or ">kind" in v[1] or ".kind" in v[1]]


_v = _mix("p_mm")
check("rwsweep mix: a local is written before the first read, every mix once", [x[0].split(": ")[1] for x in _v], ["mL", "Lm", "LL"])
check("rwsweep mix: member first, then the local", "{ int mx_0 = p->kind; if (p->kind == 0 && p->a) one(); else if (mx_0 == 0 && p->b)" in _v[0][1], True)
_v = _mix("p_ll")
check("rwsweep mix: the local that is there is used", ("int k = p->kind; if (p->kind == 0 && p->a) one(); else if (k == 0" in
      dict((x[0].split(": ")[1], x[1]) for x in _v)["mL"], len(_v)), (True, 3))
_w = _t.replace("p->a) one(); else if (p->kind == 0 && p->b) two(); else three(); }",
                "p->a) { p->kind = 3; } else if (p->kind == 0 && p->b) two(); else three(); }", 1)
check("rwsweep mix: no read behind a write of the member", _mix("p_mm", _w), [])
_w = _t + "struct Q { int n; }; extern Q tab[]; void d1(int i) { Q* q = &tab[i]; if (q->n == 1) one(); if (q->n == 2) two(); }\n"
_b = _rw.Body(_w, _rw.body_of(_w, "d1"), None)
check("rwsweep mix: one read through the pointer's own path", any("if (q->n == 1) one(); if (tab[i].n == 2)" in _rw.apply(_w, v[2]) for v in _rw.gen_mix(_b)), True)
# a local that holds a pointer's member and is not read before the member is written (crashed: Mount & Blade 0x4465e0)
_w = _t + ("struct U { int n; }; extern U ut[]; void e1(int i) { U* q = &ut[i]; int k = q->n; q->n = 3; "
           "if (k == 1) one(); if (q->n == 2) two(); }\n")
try:
    _r = [v[1].split(" at body")[0] for v in _rw.gen_mix(_rw.Body(_w, _rw.body_of(_w, "e1"), None)) if " k: " in v[1]]
except IndexError as _e:
    _r = repr(_e)
check("rwsweep mix: a local with no read before the member is written: no variant of it", _r, [])
