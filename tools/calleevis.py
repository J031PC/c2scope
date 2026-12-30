#!/usr/bin/env python3
"""calleevis.py: does it matter that a callee has no body in this unit?

usage: calleevis.py SRC --func F --asm-vs ORIG.s [--only REGEX] [--pairs] [--jobs N] [--keep DIR] [-- <cl args>]

c2 compiles a function before its callers and keeps a summary of it: which memory it writes, which pointers it keeps,
which registers it leaves alone (docs/c2/callee.md, ipa.md). A callee that is only declared has none: a call to it
kills every global and every address-taken local. So whether the original's unit held a callee's body decides memory
edges of the scheduler, Globregs' webs (and with them the register pressure and the split mode), dead stores and
airlocks of the CALLER, far from the call. No listing difference names that cause.

This probe lists F's direct callees that have no body in SRC's unit, writes each a stand-in body that does nothing to
memory (`inline __declspec(noinline)`, returns a value made of its arguments: a clean summary), and compiles F with
  each stand-in alone, all of them at once, and (--pairs) every pair
scoring each against the original's listing (rdiff, bdiff as in tsweep.py) and counting the unit's other functions
whose code changes. A stand-in is a probe, not a source: a row that moves says "the original's unit knew this callee
(or did not: a row that gets worse)", and the body to write is the callee's own (tools/calleebody.py reads its memory
effects from the original; the project's own source of it when another unit has one). A callee's real body counts only
if everything it calls has a summary too: the stand-in calls nothing, so it shows the best a body can do.

Needs llvm-undname (the stand-ins' signatures come from the decorated names). Compiles go where tools/msvc.py sends
them (a compile server when one is configured).
"""
import argparse, os, re, shutil, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2build   # noqa: E402,F401  (--c2 is taken out of argv here)
import il2c, msvc, tsweep   # noqa: E402

SCALAR = re.compile(r"^(?:(?:unsigned |signed )?(?:int|char|short|long|__int64)|bool|float|double|wchar_t)$")


def stand_in(dec):
    """(C++ definition, None) of a clean stand-in for the decorated name, or (None, why not)."""
    try:
        f = il2c.parse_func(il2c.undname([dec])[dec])
    except il2c.Unsupported as e:
        return None, str(e)
    if not f:
        return None, "no C++ signature in its name"
    if "<" in f["name"] or "operator" in f["name"] or "`" in f["name"] or "~" in f["name"]:
        return None, "a template, operator, constructor helper or destructor"
    if f["cls"] and f["name"].rsplit("::", 1)[1] == f["cls"].rsplit("::", 1)[-1]:
        return None, "a constructor"
    ret = re.sub(r"\b(?:struct|class|union|enum) ", "", f["ret"])
    ps = [re.sub(r"\b(?:struct|class|union|enum) ", "", p) for p in f["params"]]
    if "..." in ps:
        return None, "variable arguments"
    args = ", ".join("%s a%d" % (p, n) if "(" not in p else p.replace("*)", "*a%d)" % n, 1) for n, p in enumerate(ps))
    ints = ["(int)a%d" % n for n, p in enumerate(ps) if SCALAR.match(p.replace("const ", "").strip()) and
            "float" not in p and "double" not in p]
    val = " ^ ".join(ints) or "0"
    if ret == "void":
        body = ""
    elif ret.rstrip().endswith("*"):
        body = "return (%s)(%s);" % (ret, val)
    elif SCALAR.match(ret.replace("const ", "").strip()):
        body = "return (%s)(%s);" % (ret, val) if ret != "bool" else "return (%s) != 0;" % val
    elif re.match(r"^[\w:]+$", ret):          # a class by value: a default-made one (does not compile if it has none)
        body = "%s r; return r;" % ret
    else:
        return None, "returns %s (no stand-in value for it)" % ret
    conv = "" if f["kind"] == "member" else f["conv"] + " "
    const = " const" if re.search(r"\)\s*const\b", il2c.undname([dec])[dec] or "") else ""
    return "inline __declspec(noinline) %s %s%s(%s)%s { %s }" % (ret, conv, f["name"], args, const, body), None


def kind_of(why):
    """a short class of a refusal, for scripts"""
    for k, t in (("template-or-operator", "a template"), ("constructor", "a constructor"), ("varargs", "variable arguments"),
                 ("return-type", "returns "), ("c-name", "no C++ signature"), ("undname", "llvm-undname")):
        if why.startswith(t):
            return k
    return "other"


def procs(asm):
    """{decorated name: its instruction lines, operands as written} of a /FAs listing."""
    out = {}
    for m in re.finditer(r"(?ms)^(\S+)\s+PROC\b.*?\n(.*?)^\1\s+ENDP", asm):
        ls = []
        for l in m.group(2).splitlines():           # `  00010<TAB>e8 00 00 00 00<TAB> call<TAB> ?f@@..` (/FAsc) or `<TAB>call ..`
            q = re.match(r"^(?:  [0-9a-f]{5}\t(?:[0-9a-f]{2} ?)+)?\t\s*([a-z]\w*\b.*)$", l)
            if q:
                # (label numbers move with every line inserted above: `$L71234`, `$LN5@f`, `__real@..` stay out)
                ls.append(re.sub(r"\$\w+(@\w+)?", "$L", re.sub(r"\s+", " ", q.group(1).split(";")[0]).strip()))
        out[m.group(1)] = ls
    return out


def main():
    argv = sys.argv[1:]
    cl = []
    if "--" in argv:
        k = argv.index("--")
        argv, cl = argv[:k], argv[k + 1:]
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("src")
    ap.add_argument("--func", required=True)
    ap.add_argument("--asm-vs", required=True)
    ap.add_argument("--only")
    ap.add_argument("--pairs", action="store_true")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--keep")
    ap.add_argument("--json", help="write the rows there (one object per row, the base first)")
    ap.add_argument("-v", dest="verbose", action="store_true", help="every pair, not only those better than both members")
    a = ap.parse_args(argv)
    text = open(a.src, errors="replace").read()
    orig = tsweep.orig_instrs(a.asm_vs)
    d = a.keep or tempfile.mkdtemp(prefix="calleevis_")
    os.makedirs(d, exist_ok=True)
    stem = os.path.splitext(os.path.basename(a.src))[0]

    def build(tag, src_text):
        """-> (rdiff, bdiff, {name: lines}) of one variant, or (None, cl's first error, {})."""
        vd = os.path.join(d, tag)
        os.makedirs(vd, exist_ok=True)
        p = os.path.join(vd, stem + ".cpp")
        open(p, "w").write(src_text)
        asm, obj = os.path.join(vd, stem + ".asm"), os.path.join(vd, stem + ".obj")
        rc, out = msvc.run("cl", ["/nologo", "/c", "/O2"] + cl + ["/I" + os.path.dirname(os.path.abspath(a.src)), "/FAsc",
                                                                   "/Fa" + asm, "/Fo" + obj, p], capture=True)
        if rc or not os.path.exists(asm):
            return None, tsweep.cl_errors(out, 160), {}
        ours = tsweep.listing_instrs(asm, a.func)
        return tsweep.rdiff(ours, orig), tsweep.bdiff(ours, orig), procs(open(asm, errors="replace").read())

    base = build("base", text)
    if base[0] is None:
        sys.exit("calleevis: the source does not compile: %s" % base[1])
    name = next((n for n in base[2] if a.func in n), None)
    if name is None:
        sys.exit("calleevis: no function matching %s in the listing" % a.func)
    called = []
    for l in base[2][name]:
        m = re.match(r"(?:call|jmp) (?:DWORD PTR )?(?:__imp_)?(\?[^\s,]+)$", l)
        if m and m.group(1) not in called and m.group(1) != name:
            called.append(m.group(1))
    und = {c: il2c.undname([c])[c] for c in called}      # (one at a time: llvm-undname's output pairs up by line)
    have = [c for c in called if c in base[2]]
    lack = [c for c in called if c not in base[2] and (not a.only or re.search(a.only, und.get(c) or c))]
    print("%s: rdiff %d, bdiff %d against the original; %d direct C++ callees, %d with a body in the unit" % (
        name, base[0], base[1], len(called), len(have)))
    stubs, no = {}, []
    for c in lack:
        s, why = stand_in(c)
        if s:
            stubs[c] = s
        else:
            no.append((c, why))
    # the stand-ins go right before the function's own definition: every type they name is complete there
    short = re.sub(r"^\?+", "", name).split("@")[0]
    cls = re.match(r"\?\w+@(\w+)@@", name)
    pat = r"(?m)^[^\n;{}()#]*\b%s%s\s*\([^;{]*\)[^;{]*\{" % (re.escape(cls.group(1)) + r"\s*::\s*" if cls else "", re.escape(short))
    cd = re.match(r"\?\?([01])(\w+)@@", name)            # F is a constructor / destructor: `C::C(`, `C::~C(`
    if cd:
        pat = r"(?m)^[^\n;{}()#]*\b%s\s*::\s*%s%s\s*\([^;{]*\)[^;{]*\{" % (cd.group(2), "~" if cd.group(1) == "1" else "", cd.group(2))
    m = re.search(pat, text)
    if m:
        at = m.start()
    else:
        # F has no `Class::name(` of its own in the source (a template's instance, an operator): before the first
        # member function defined outside its class (the classes above it are complete), else after the last #include
        m = re.search(r"(?m)^(?!\s|#|//|typedef\b|using\b|extern\b|struct\b|class\b|union\b|enum\b|namespace\b|template\b)"
                      r"[^\n;{}()#]*\b\w+\s*::\s*~?\w+\s*\([^;{]*\)[^;{]*\{", text)
        inc = [x.end() for x in re.finditer(r"(?m)^#\s*include[^\n]*\n", text)]
        at = m.start() if m else inc[-1] if inc else 0
        print("(%s has no definition of its own in the source: the stand-ins go at line %d)" % (name, text.count("\n", 0, at) + 1))

    def variant(cs):
        return text[:at] + "".join("%s\n" % stubs[c] for c in cs) + text[at:]
    todo = [((c,), "alone") for c in stubs]
    if len(stubs) > 1:
        todo.append((tuple(stubs), "all %d at once" % len(stubs)))
    if a.pairs:
        ks = list(stubs)
        todo += [((x, y), "pair") for i, x in enumerate(ks) for y in ks[i + 1:] if len(ks) > 2]
    with ThreadPoolExecutor(a.jobs) as ex:
        res = list(ex.map(lambda t: build("v%03d" % t[0], variant(t[1][0])), enumerate(todo)))
    # what any insertion at that place does to the neighbours (line numbers, an inline function more): taken out
    noop = build("noop", text[:at] + "inline __declspec(noinline) int calleevis_noop_(int a0) { return a0; }\n" + text[at:])[2]
    ref = noop or base[2]
    nm = lambda c: re.sub(r"^.*? (\S+\(.*)$", r"\1", und.get(c) or c)
    rows, failed, single = [], [], {}
    for (cs, what), (rd, bd, pr) in zip(todo, res):
        label = what if what.startswith("all ") else " + ".join(nm(c) for c in cs)
        if rd is None:
            failed.append((label, bd))
            continue
        oth = sum(1 for n, ls in ref.items() if n != name and n in pr and pr[n] != ls)
        if what == "alone":
            single[cs[0]] = (rd, bd)
        rows.append(dict(rdiff=rd, bdiff=bd, others=oth, callees=[und.get(c) or c for c in cs], kind=what, label=label,
                         better=(rd, bd) < base[:2], changes=(rd, bd) != base[:2], _cs=cs))
    shown = [r_ for r_ in rows if a.verbose or r_["kind"] != "pair" or all(
        (r_["rdiff"], r_["bdiff"]) < single.get(c, base[:2]) for c in r_["_cs"])]
    hidden = len(rows) - len(shown)
    print("\n  rdiff bdiff  others  stand-in body for")
    print("  %5d %5d       -  (none: the source as it is)" % base[:2])
    for r_ in sorted(shown, key=lambda r_: (r_["rdiff"], r_["bdiff"], len(r_["_cs"]))):
        print("  %5d %5d  %6d  %s%s" % (r_["rdiff"], r_["bdiff"], r_["others"], r_["label"],
                                      "  <- BETTER" if r_["better"] else "  <- worse" if r_["changes"] else ""))
    for label, err in failed:
        print("      -     -       -  %s   (did not compile: %s)" % (label, err))
    for c, why in no:
        print("      -     -       -  %s   (no stand-in: %s)" % (und.get(c) or c, why))
    if hidden:
        print("  (%d pairs no better than both of their members not shown: -v)" % hidden)
    if a.json:
        import json
        with open(a.json, "w") as f:
            json.dump(dict(func=name, base=dict(rdiff=base[0], bdiff=base[1]), callees=len(called), with_body=len(have),
                           rows=[{k: v for k, v in r_.items() if k[0] != "_"} for r_ in rows],
                           failed=[dict(label=l_, error=e_) for l_, e_ in failed],
                           no_stand_in=[dict(callee=und.get(c) or c, why=w_, kind=kind_of(w_)) for c, w_ in no]), f, indent=1)
    moved = [r_ for r_ in rows if r_["changes"]]
    better = sorted((r_ for r_ in rows if r_["better"]), key=lambda r_: (r_["rdiff"], r_["bdiff"], len(r_["_cs"])))
    print()
    if not stubs:
        print("nothing to try: every direct callee has a body in the unit, or none can be given a stand-in")
    elif not moved:
        print("no stand-in changes %s: callee bodies in the unit are not the difference (for these callees)" % short)
    else:
        print("callee bodies matter here: %d of %d rows change the function, %d for the better." % (
            len(moved), len(rows), len(better)))
        if better:
            b0 = better[0]
            print("best: %s -> rdiff %d bdiff %d (base %d / %d)%s. Its body must be visible in the unit, and so must "
                  "everything that body calls: a real body whose own callees are only declared has no clean summary "
                  "(the stand-in calls nothing and hides that)." % (
                      b0["label"], b0["rdiff"], b0["bdiff"], base[0], base[1],
                      ": the original's code" if (b0["rdiff"], b0["bdiff"]) == (0, 0) else ""))
        worse = [r_["label"] for r_ in rows if r_["changes"] and not r_["better"] and r_["kind"] == "alone"]
        if worse:
            print("worse alone (the original had no summary for them: leave them declared): %s" % ", ".join(worse[:8]))
        print("`others`: functions of the unit whose code changes with that stand-in (a no-op insertion taken out); "
              "they vote too.")
    if not a.keep:
        shutil.rmtree(d, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
