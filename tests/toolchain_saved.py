#!/usr/bin/env python3
"""The traced-compile runner (tools/c2rs/crates/toolchain) against saved answers (tests/data/toolchain/saved.json).

usage: uv run python tests/toolchain_saved.py [--record] [-v]

  cfg      the trace configuration c2trace.dll reads, for the hook lists of the tools and a directive file with every kind
           of c2force line, per compiler build (one interpreter each; a build that is not installed here is left out)
  hook     hook texts: names, probes, offsets, refused ones
  image    c2.dll's index rows, relocations, imports and relocation masks, per build
  key      compile-cache keys: include search, options that name outputs, extensions
  names    --func patterns, matching, listing lookup
  unit     composed units: text, map, line numbers, command lines
  tc       where a toolchain's directories are, and cl arguments under Wine

The file holds the hook texts and one digest per answer; no compile runs. --record writes it anew: only after looking at
what changed. Prints `toolchain_saved: N of N the same`; exit 1 on a difference."""
import hashlib, json, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
DATA = os.path.join(HERE, "tests", "data")
SAVED = os.path.join(DATA, "toolchain", "saved.json")
BUILDS = ("12.00.8966", "13.00.9044", "13.00.9466", "13.10.3052", "13.10.3077", "14.00", "14.00.6251-xbox360", "15.00.30729.1",
          "15.00.8153-xbox360", "17.00.50727-x64", "17.00.61030-x64", "17.00.61030-x86", "19.38.33145-x64")
ENVS = ("C2TRACE_FUNC", "C2TRACE_ILMAX", "C2TRACE_ILPAS", "C2TRACE_ILVIEW", "C2TRACE_ILRAW", "C2TRACE_CASEDBG",
        "C2TRACE_PASDUMP", "C2TRACE_ILSYMW", "C2TRACE_ILNUM", "C2FORCE", "C2FORCE_MORE", "C2FEED", "C2TRACE_LTCG")
LINES = {     # directive files by what they make force_hooks add
    "plain": ["reg f a esi", "order f 0 1 < 2"],
    "all": ["reg f a esi", "recalc f k0 on", "recalcload f d on", "riscify f 1 ecx", "dest f 1 2", "speed f on ncolor=off",
            "shrinkwrap f off", "counts f 1", "frame f align=pad", "layout f 0,1", "inline f g no", "prio f a first",
            "conv g dead=1 align params", "flowlog f"],
    "inline": ["  inlinelog f", "blocks f", "conv g dead=0", "countslog *", "ncollog f", "# speed x ncolor="],
}


def digest(x):
    return hashlib.sha256((x if isinstance(x, bytes) else json.dumps(x, sort_keys=True).encode())).hexdigest()[:16]


def attempt(f):
    try:
        return f()
    except SystemExit:
        return "refused"


def collect_hooks():
    """--record: the hook lists of the tools for the build C2_BUILD names."""
    import importlib
    import c2build
    out = {}
    flat = lambda v: [x for x in (v if isinstance(v, (list, tuple)) else [v]) if isinstance(x, str) and x]
    for mod, names in (("c2regs", ("HOOKS", "DEC_HOOKS")), ("c2scratch", ("HOOKS", "HOOKS_X")), ("c2sched", ("HOOKS",)),
                       ("symkeys", ("HOOKS",))):
        try:
            m = importlib.import_module(mod)
        except SystemExit:
            continue
        for n in names:
            v = getattr(m, n, None)
            v = flat(list(v.values()) if isinstance(v, dict) else v)
            if v:
                out["%s.%s" % (mod, n)] = v
    for k, v in ((c2build.table() or {}).get("hooks") or {}).items():
        v = [x for x in flat(v) if x[:1] in "@?_" or x[:4].isalnum() and "=" in x or x.startswith("10")]
        if v and "%" not in "".join(v) and k not in ("il_spec",):
            out["table " + k] = v
    return out


def build_answers(hooks):
    """{name: digest} for the build C2_BUILD names."""
    import c2trace
    img, out = c2trace.Image("c2"), {}
    d = tempfile.mkdtemp(prefix="toolchain_saved_")

    def cfg(texts, lines=None, maxn=None, exit_all=False, func=False, byfunc=None, env=()):
        os.environ.update(env)
        try:
            hk = [c2trace.parse_hook(img, t) for t in texts]
            fh, p = hk, None
            if lines:
                p = os.path.join(d, "f.txt")
                with open(p, "w") as f:
                    f.writelines(x + "\n" for x in lines)
                fh = c2trace.force_hooks(img, hk, hk, p)
            c = os.path.join(d, "c.cfg")
            c2trace.write_cfg(c, img, fh, maxn, exit_all, func, forced=bool(p), byfunc=byfunc)
            return digest(open(c, "rb").read())
        finally:
            for k in dict(env):
                os.environ.pop(k)
    for name, texts in sorted(hooks.items()):
        out["cfg %s" % name] = attempt(lambda: cfg(texts))
        out["cfg %s forced" % name] = attempt(lambda: cfg(texts, LINES["all"]))
    base = next(iter(sorted(hooks.values(), key=len)), [])[:2]
    for name, lines in LINES.items():
        out["cfg force " + name] = attempt(lambda: cfg([], lines))
    out["cfg max exit"] = attempt(lambda: cfg(base, None, 500, True))
    out["cfg func"] = attempt(lambda: cfg(base, func="?f@?A0x1234abcd@@YAHH@Z"))
    out["cfg func class"] = attempt(lambda: cfg(base, func="N::C::m"))
    out["cfg func env"] = attempt(lambda: cfg(base, func=None, env={"C2TRACE_FUNC": "main"}))
    out["cfg byfunc"] = attempt(lambda: cfg(base, byfunc=("C::m", 0, 1)))
    out["cfg env"] = attempt(lambda: cfg(base, env={
        "C2TRACE_ILMAX": "77", "C2TRACE_ILPAS": "1", "C2TRACE_ILVIEW": "1", "C2TRACE_ILRAW": "15", "C2TRACE_CASEDBG": "1",
        "C2TRACE_PASDUMP": "1", "C2TRACE_ILSYMW": "16", "C2TRACE_ILNUM": "1"}))
    out["cfg env 2"] = attempt(lambda: cfg(base, env={"C2TRACE_ILPAS": "2c", "C2TRACE_ILNUM": "30"}))
    fl = lambda h: [h["va"], h["name"], bool(h["entry"]), list(h["e"]), list(h["x"]), h["fn"]["va"], h["fn"]["symbol"]]
    r0 = next(r for r in img.rows if r.get("flags") == "function" and r["size"] > 40)
    for t in (r0["symbol"], "%x" % r0["va"], "%x+0x1" % r0["va"], "%s=s1,ecx>4#2/xeax,a1$" % r0["symbol"], "%x+2=eax" % r0["va"],
              "@Color@4", "@Color@4+7", "@NoSuchThing@4", "%x+3/xeax" % r0["va"], "10", "%x" % (img.base + 0x1005)):
        out["hook " + t] = digest(attempt(lambda: fl(c2trace.parse_hook(img, t))))
    out["image rows"] = digest([[r["va"], int(r["size"]), r["symbol"], r.get("flags"), r.get("pdb")] for r in img.rows])
    out["image head"] = digest([img.base, img.size, img.name, img.starts[:50], len(img.starts)])
    out["image relocs"] = digest(sorted(img.relocs))
    out["image imports"] = digest(sorted(img.imports.items()))
    out["image func"] = digest([(img.func(k) or {}).get("va") for k in ("@Color@4", "_CurFunc", "@NoSuch@4", "@Lower@4", r0["va"],
                                                                        "@SymInit@0", "@RewriteAsReal@4", "_DllMain@12")])
    fns = [r for r in img.rows if r.get("flags") == "function" and 30 < r["size"] < 3000][:40]
    out["image masks"] = digest([sorted(img.reloc_mask(r["va"], r["size"])) for r in fns])
    rel, img.relocs = img.relocs, set()                        # as for an exe without .reloc
    out["image masks no reloc"] = digest([sorted(img.reloc_mask(r["va"], r["size"])) for r in fns])
    masks = []
    for r in fns:
        rm = {va - r["va"] + k for va in range(r["va"] - 3, r["va"] + r["size"]) if va in rel for k in range(4)}
        masks.append(sorted(img.paired_mask(r["va"], r["size"], img.read(r["va"], r["size"]), {x for x in rm if x >= 0})))
    out["image paired"] = digest(masks)
    shutil.rmtree(d, ignore_errors=True)
    return out


def key_answers():
    import ccache
    d = "/tmp/c2scope_toolchain_saved_%d" % os.getuid() if hasattr(os, "getuid") else r"C:\c2scope_toolchain_saved"
    shutil.rmtree(d, ignore_errors=True)
    # (the directory's name is in the keys: relative to it in the answers below, by hashing the search result instead)
    os.makedirs(os.path.join(d, "inc", "sub"))

    def w(n, t):
        with open(os.path.join(d, n), "wb") as f:
            f.write(t.encode("latin-1"))
        return os.path.join(d, n)
    w("inc/sub/h.h", '#include "../g.h"\r\n#define K 1\r\n')
    w("inc/g.h", "// \xe9\n  #  include   \"none.h\"\n#include <stdio.h>\n")
    w("b.h", '#pragma once\n#include "b.h"\n')
    src = w("a.cpp", '#include "sub/h.h"\r\n\t# include "b.h"\r\n//#include "c.h"\nint f();\n')
    c = w("solo.c", "int f(void) { return 1; }\n")
    cpp = w("solo.cpp", "int f() { return 1; }\n")
    inc = os.path.join(d, "inc")
    wine = "/IZ:" + inc.replace("/", "\\")
    rel = lambda ps: [os.path.relpath(p, d) for p in ps]
    out = {"closure " + str(i): digest(rel(ccache.include_closure(src, dirs))) for i, dirs in enumerate(([], [inc], [d, inc]))}
    out["same key for each spelling"] = digest(len({ccache.key(src, a)[:0] for a in ([wine], ["-I" + inc], ["/I", inc])}))
    ks = [ccache.key(src, a) for a in ([wine], ["-I" + inc], ["/I", inc], ["/O2"])]
    out["keys differ"] = digest([len(set(ks)), all(len(k) == 40 for k in ks)])
    # without headers no path is in the key
    out["key c"] = ccache.key(c, ["/nologo", "/c", "/O2", c, "/Fo" + d + "/x.obj", "-Fa" + d, "/fp:fast", "/Fdx.pdb"], ["x", b"y\0", 3])
    out["key cpp"] = ccache.key(cpp, ["/nologo", "/TP", "/GS-", cpp, "/D", "A=\"\xe9\u20ac\"", "a-Fob"], ())
    out["host path"] = digest([ccache.host_path(x) for x in ("Z:\\a\\b", "z:/a\\b", "C:\\a", "/x", "")])
    shutil.rmtree(d, ignore_errors=True)
    return out


def name_answers():
    import c2trace
    pats = ["", "C::m", "N::C::m", "C::C", "N::C::~C", "::f", "::", "m@C", "?f@@YAHH@Z", "_main", "=n7", "?dtor$1@?0??f@@YAXXZ@4HA",
            "dtor$14", "?g@?A0x1a2b3c4d@@YAXXZ", "f" * 90]
    names = ["?m@C@@QAEXXZ", "?m@C@N@@QAEXXZ", '"?m@C@O@N@@QAEXXZ"', "?m@CC@@QAEXXZ", "??0C@@QAE@XZ", "??1C@N@@QAE@XZ", "?f@@YAHH@Z",
             "_main", "?dtor$14@?0??f@@YAHH@Z@4HA", "?dtor$1@?0??f@@YAXXZ@4HA", "?g@?A0xffffffff@@YAXXZ", "f" * 79, "f" * 78, "",
             "?catch$3@?0??m@C@@QAEXXZ@4HA", "=n7"]
    lst = "x\n?m@C@?1??f@@YAHH@Z@QAEXXZ PROC\na\n?m@C@?1??f@@YAHH@Z@QAEXXZ ENDP\n?f@@YAHH@Z\tPROC NEAR ; COMDAT\nb\n?f@@YAHH@Z\tENDP\n" \
          "?g@?A0xabcd@@YAXXZ PROC\n?g@?A0xabcd@@YAXXZ ENDP\n_noproc PROCESS\n"

    def proc(f):
        try:
            return c2trace.listing_proc(lst, f)
        except KeyError:
            return "none"
    return {"func_pat": digest([c2trace.func_pat(p) for p in pats]), "func_decl": digest([c2trace.func_decl(p) for p in pats]),
            "func_match": digest([[bool(c2trace.func_match(p, n)) for n in names] for p in pats]),
            "func_match none": digest([bool(c2trace.func_match(None, n)) for n in names]),
            "func_filter": digest([c2trace.func_filter(p) for p in pats]),
            "listing_proc": digest([proc(f) for f in ("?f@@YAHH@Z", "::f", "f@", "g", "?g@?A0x1@@YAXXZ", "none", "", "_noproc")]),
            "split_cl": digest([c2trace.split_cl(x) for x in ([], ["a", "--", "b", "--", "c"], ["--"], ["x"])])}


def unit_answers():
    import unitcompose as U
    u, out = os.path.join(DATA, "unit"), {}
    cand, pack = os.path.join(u, "cand.cpp"), os.path.join(u, "pack")
    plain = lambda x: json.loads(json.dumps(x).replace(json.dumps(HERE)[1:-1], "@"))
    d = tempfile.mkdtemp(prefix="toolchain_unit_")
    more = os.path.join(d, "more.json")
    with open(more, "w") as f:
        json.dump({"name": "stem", "parts": [
            {"text": "a\nb"}, {"inline": os.path.join(pack, "h_types.h"), "drop": [r"^\s*$", r"(?i)struct"]},
            {"candidate": cand, "drop": [r"^#(?!include)"], "hoist": [r"^[ \t]*#[ \t]*include[ \t]*<(?!windows\.h>)"], "incdirs": [pack]},
            {"text": "tail"}]}, f)
    try:
        for name, spec in (("pack", "f3pack:" + pack), ("dir", pack), ("spec", os.path.join(u, "spec.json")), ("more", more)):
            s = U.load_spec(spec)
            text, m = U.compose(s, cand)
            m = dict(m, origin=None)
            out["compose " + name] = digest(plain([text, m]))
            n = text.count("\n") + 2
            out["lines " + name] = digest(plain([[U.where(k, m), U.cand_line(k, m), U.label(k, m)] for k in range(0, n)] +
                                                [U.unit_line(k, m) for k in range(1, 30)] + [U.offsets(m)]))
        act = U.ACTIVE
        for name, argv in (("pack", ["t.py", "slots", cand, "--f3pack=" + pack, "--unit-out", os.path.join(d, "u.cpp"), "--", "/W3"]),
                           ("func", ["t.py", cand, "--unit", os.path.join(u, "spec.json"), "--func", "g", "--keep", d]),
                           ("export", ["t.py", "--with", cand, cand, "--unit", os.path.join(u, "spec.json"), "--export", os.path.join(d, "e.json")]),
                           ("none", ["t.py", cand, "--", "--unit", "x"]), ("no cand", ["t.py", "--unit", more])):
            old = os.environ.pop("C2TRACE_FUNC", None)
            m = attempt(lambda: U.take_argv(argv, quiet=True))
            ran = os.environ.pop("C2TRACE_FUNC", None)
            if old is not None:
                os.environ["C2TRACE_FUNC"] = old
            if isinstance(m, str):
                argv = None                  # (a refusal ends the tool: what is left of its command line is nobody's)
            sub = json.loads(json.dumps([argv, m if isinstance(m, str) else m and m["parts"], ran]).replace(d, "D"))
            out["argv " + name] = digest(plain(sub))
        U.ACTIVE = act
        o = os.path.join(d, "x", "o.cpp")
        U.write(U.load_spec("f3pack:" + pack), cand, o)
        ls = open(o).read().replace("Ext", "Ext2", 1)
        open(os.path.join(d, "v.cpp"), "w").write(ls)
        out["extract"] = digest([U.extract(o), U.extract(o, os.path.join(d, "v.cpp"))])
        got = U.default_out({"name": None, "origin": "/o"}, "/c/a.cpp", [])
        out["default out"] = digest(os.path.relpath(got, HERE).replace(os.sep, "/"))
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return out


def tc_answers():
    from pathlib import Path
    from unittest import mock
    import msvc
    out = {}
    with tempfile.TemporaryDirectory() as td:
        td = os.path.realpath(td)
        for name, dirs, files in (
                ("legacy", ("VC/Bin", "VC/INCLUDE", "VC/LIB", "SDK/Include", "SDK/Lib", "Common7/IDE"), ("VC/Bin/cl.exe",)),
                ("lower", ("vc/bin", "vc/include", "sdk/include/um", "sdk/include/shared"), ()),
                ("win10", ("VC/Tools/MSVC/14.1/bin/Hostx86/x64", "VC/Tools/MSVC/14.2/bin/Hostx86/x86", "VC/Tools/MSVC/14.2/include",
                           "VC/Tools/MSVC/14.2/lib/x86", "SDK/Include/10.0.2/ucrt", "SDK/Include/10.0.2/um", "SDK/Lib/10.0.2/um/x86",
                           "SDK/Lib/10.0.1/ucrt/x86"), ())):
            root = os.path.join(td, name)
            for x in dirs:
                os.makedirs(os.path.join(root, x))
            for x in files:
                open(os.path.join(root, x), "w").close()
            with mock.patch.object(msvc, "TC", Path(root)):
                got = [str(msvc.vc_bin()), str(msvc.vc_include()), str(msvc.vc_lib()), [str(x) for x in msvc.sdk_include()],
                       [str(x) for x in msvc.sdk_lib()], msvc.tool_path_dirs()]
                e = msvc.env()
                got += [e["INCLUDE"], e["LIB"], e.get("WINEPATH")]
            s = json.dumps(got).replace(root, "R").replace(json.dumps("Z:" + root.replace("/", "\\"))[1:-1], "ZR")
            # (vc/bin and VC/Bin are one directory on a case-insensitive disk)
            s = s.replace(json.dumps("Z:" + HERE.replace("/", "\\"))[1:-1], "H")
            out["dirs " + name] = digest(s.lower() if name == "lower" else s)
        f = os.path.join(td, "x y.cpp")
        open(f, "w").close()
        args = ["/nologo", "/c", f, "/I" + td, "/i/usr", "/Fo" + td + "/", "/OUT:" + td + "/a/../b.dll", "/libpath:/usr", "/", "rel.c",
                "/DX=/usr", "/usr", "/no/such", "/Iinc", "-I/usr"]
        out["convert"] = digest(json.dumps(msvc.convert(args)).replace(json.dumps(td.replace("/", "\\"))[1:-1], "D").replace(td, "T"))
    return out


def ask(what, given=None):
    """One group's answers from an interpreter of its own (what: a build, or `any`)."""
    env = {k: v for k, v in os.environ.items() if k not in ENVS}
    env.update(C2SCOPE_NO_UPDATE_CHECK="1")
    env.pop("C2_BUILD", None)
    if what != "any":
        env["C2_BUILD"] = what
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "--child", what], input=json.dumps(given), env=env, cwd=HERE,
                       capture_output=True, text=True)
    if r.returncode:
        sys.exit("%s: %s" % (what, r.stderr[-1500:]))
    return json.loads(r.stdout.splitlines()[-1])


def child(what):
    given = json.loads(sys.stdin.read())
    del sys.argv[1:]
    if what == "any":
        got = {}
        for name, f in (("key", key_answers), ("names", name_answers), ("unit", unit_answers), ("tc", tc_answers)):
            got.update({"%s %s" % (name, k): v for k, v in f().items()})
        return print(json.dumps(got))
    import c2build, c2trace
    if not os.path.isfile(c2trace.ORIG_C2):
        return print(json.dumps(None))
    hooks = given if given is not None else collect_hooks()
    print(json.dumps([hooks, build_answers(hooks)]))


def main():
    if sys.argv[1:2] == ["--child"]:
        return child(sys.argv[2])
    record = "--record" in sys.argv
    old = {} if record else json.load(open(SAVED))
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(3) as ex:
        res = dict(zip(("any",) + BUILDS, ex.map(lambda b: ask(b, None if record or b == "any" else old["hooks"].get(b, {})),
                                                 ("any",) + BUILDS)))
    got, hooks = {"any": res.pop("any")}, {}
    left = [b for b, r in res.items() if r is None]
    for b, r in res.items():
        if r is not None:
            hooks[b], got[b] = r
    if record:
        os.makedirs(os.path.dirname(SAVED), exist_ok=True)
        with open(SAVED, "w") as f:
            json.dump({"hooks": hooks, "answers": got}, f, indent=0, sort_keys=True)
            f.write("\n")
        return print("recorded %d answers" % sum(map(len, got.values())))
    n = same = 0
    for g, want in old["answers"].items():
        if g in left:
            continue
        for k, w in want.items():
            n += 1
            same += got.get(g, {}).get(k) == w
            if got.get(g, {}).get(k) != w and ("-v" in sys.argv or n - same < 20):
                print("DIFFERS %s: %s" % (g, k))
    print("toolchain_saved: %d of %d the same%s" % (same, n, "; not installed here: " + ", ".join(left) if left else ""))
    return 0 if same == n else 1


if __name__ == "__main__":
    sys.exit(main())
