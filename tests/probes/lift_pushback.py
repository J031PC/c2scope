# tools/pushback.py: a vector's inlined push_back() / empty() written as calls again (docs/c2/lift2il.md). Self-made
# source: the plain reading of the inlined code, rewritten; then the places it must leave alone.
sys.path.insert(0, os.path.join(HERE, "tools"))
import pushback as _pb

_HEAD = 'struct C_00402000 { void FUN_00402000(unsigned int, unsigned int); };\n\n'


def _fn(body, decls="    int t1;\n    int t2;\n"):
    return _HEAD + 'extern "C" void __fastcall FUN_00401000(char* self, int edx_unused, int a4)\n{\n%s%s}\n' % (decls, body)


_ELSE = """    t1 = (int)(*(int*)((char*)(self) + 36));
    if ((unsigned int)(t1) < (unsigned int)*(int*)((char*)(self) + 40)) {
        *(int*)((char*)(self) + 36) = (int)(t1 + (int)4);
        if (t1 != (int)0) {
            *(int*)((char*)(t1)) = (int)(a4);
        }
    } else {
        ((C_00402000*)((int)(self) + 32))->FUN_00402000((unsigned int)(t1), (unsigned int)((int)&a4));
    }
"""
_LEAVE = """    if (((int)(*(int*)((char*)(self) + 32))) != (int)*(int*)((char*)(self) + 36)) {
        return;
    }
    t1 = (int)(*(int*)((char*)(self) + 36));
    if ((unsigned int)(t1) < (unsigned int)*(int*)((char*)(self) + 40)) {
        *(int*)((char*)(self) + 36) = (int)(t1 + (int)4);
        if (t1 == (int)0) {
            return;
        }
        *(int*)((char*)(t1)) = (int)(a4);
        return;
    }
    ((C_00402000*)((int)(self) + 32))->FUN_00402000((unsigned int)(t1), (unsigned int)((int)&a4));
    return;
"""
_got = _pb.rewrite(_fn(_ELSE))
check("lift push_back: the two ways of an inlined push_back are one call",
      bool(_got) and _got[1:] == (1, 0) and "->push_back(a4);" in _got[0] and "FUN_00402000((unsigned int)(t1)" not in _got[0], True)
_got = _pb.rewrite(_fn(_LEAVE))
check("lift push_back: the way with room returning first, and empty()",
      bool(_got) and _got[1:] == (1, 1) and "if (!((il2c_vec0*)" in _got[0] and "->empty())" in _got[0], True)
_flt = _ELSE.replace("(int)(t1 + (int)4)", "(int)(t1 + (int)8)").replace(
    "*(int*)((char*)(t1)) = (int)(a4);",
    "*(float*)((char*)(t1)) = (float)(*(float*)((char*)(a4)));\n            "
    "*(float*)((char*)(t1) + 4) = (float)(*(float*)((char*)(a4) + 4));").replace("(int)&a4", "a4")
_got = _pb.rewrite(_fn(_flt))
check("lift push_back: an element of floats copies member by member",
      bool(_got) and "float w0; float w4; __forceinline il2c_el0(const il2c_el0& o) : w0(o.w0), w4(o.w4) {}" in _got[0], True)

for _what, _t in (
        ("another value than the one the grow call gets", _ELSE.replace("= (int)(a4);", "= (int)(a4 + (int)1);")),
        ("an end that is not the vector's", _ELSE.replace("*(int*)((char*)(self) + 36));", "*(int*)((char*)(self) + 44));")),
        ("another vector's grow call", _ELSE.replace("(int)(self) + 32)", "(int)(self) + 48)")),
        ("the vector's address taken from a parameter that is written before the push",
         "    t2 = (int)(a4);\n    *(int*)&(a4) = (int)7;\n" + _ELSE.replace("(int)(a4);", "(int)7;").replace("(self)", "(t2)")
         .replace("t2) + 32", "t2) + 32"))):
    _got = _pb.rewrite(_fn(_t))
    if "parameter" in _what:                                     # rewritten, but through the copy made before
        check("lift push_back: " + _what, not _got or "(t2) + 32" in _got[0], True)
    else:
        check("lift push_back: left alone: " + _what, _got, None)

# compiled: the member form gives the code of a real push_back (cl 15.00), and is not the plain reading's code
import tempfile as _tf
_REAL = _HEAD + """inline void* operator new(unsigned int, void* p) throw() { return p; }
template <class T> struct Vec {
    T *b, *e, *c;
    void push_back(const T& v) { if (e < c) { ::new((void*)e++) T(v); } else ((C_00402000*)this)->FUN_00402000((unsigned int)e, (unsigned int)&v); }
    bool empty() const { return b == e; }
};
struct Owner { int pad[8]; Vec<int> list; };
extern "C" void __fastcall FUN_00401000(Owner* self, int, int a4) { %s }
"""
_dir = _tf.mkdtemp(prefix="pushback_", dir=os.path.join(HERE, "work", "scratch"))
_ps = []
for _nm, _text in (("real", _REAL % "if (!self->list.empty()) return; self->list.push_back(a4);"), ("ours", _pb.rewrite(_fn(_LEAVE))[0])):
    with open(os.path.join(_dir, _nm + ".cpp"), "w") as _f:
        _f.write(_text)
    _ps.append(os.path.join(_dir, _nm + ".cpp"))
_r = subprocess.run([sys.executable, "-c", """import sys
sys.path.insert(0, 'tools')
import w8_score, lbench
for p in sys.argv[1:]:
    o, log = w8_score.compile_one((p, '/O2 /MD /Gy /TP /GS-', 'pushback_test_' + p[-8:-4]))
    print(bytes(lbench.obj_function(o, '@FUN_00401000@12')[0]).hex() if o else 'CL-ERR ' + log[-300:])
"""] + _ps, capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2_BUILD="15.00"))
_got = _r.stdout.split("\n")[:2]
check("lift push_back: the rewritten text compiles to a real push_back's code", len(_got[0]) > 60 and _got[0] == _got[1] or
      (_got, _r.stderr[-300:]), True)
import shutil as _sh
_sh.rmtree(_dir, ignore_errors=True)
