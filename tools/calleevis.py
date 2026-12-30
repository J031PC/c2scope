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
    else:
        return None, "returns %s (no stand-in value for it)" % ret
    conv = "" if f["kind"] == "member" else f["conv"] + " "
    const = " const" if re.search(r"\)\s*const\b", il2c.undname([dec])[dec] or "") else ""
    return "inline __declspec(noinline) %s %s%s(%s)%s { %s }" % (ret, conv, f["name"], args, const, body), None


def procs(asm):
    """{decorated name: its instruction lines, operands as written} of a /FAs listing."""
    out = {}
    for m in re.finditer(r"(?ms)^(\S+)\s+PROC\b.*?\n(.*?)^\1\s+ENDP", asm):
        ls = []
        for l in m.group(2).splitlines():           # `  00010<TAB>e8 00 00 00 00<TAB> call<TAB> ?f@@..` (/FAsc) or `<TAB>call ..`
            q = re.match(r"^(?:  [0-9a-f]{5}\t(?:[0-9a-f]{2} ?)+)?\t\s*([a-z]\w*\b.*)$", l)
            if q:
                ls.append(re.sub(r"\s+", " ", q.group(1).split(";")[0]).strip())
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
    m = re.search(pat, text)
    if not m:
        sys.exit("calleevis: cannot find %s's definition in the source (looked for `%s(`)" % (name, short))
    at = m.start()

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
    print("\n  rdiff bdiff  others  stand-in body for")
    rows = []
    for (cs, what), (rd, bd, pr) in zip(todo, res):
        label = " + ".join(re.sub(r"^.*? (\S+\(.*)$", r"\1", und.get(c) or c) for c in cs) if what != "all %d at once" % len(stubs) \
            else what
        if rd is None:
            print("      -     -       -  %s   (did not compile: %s)" % (label, bd))
            continue
        oth = sum(1 for n, ls in base[2].items() if n != name and pr.get(n) != ls)
        rows.append((rd, bd, cs, what))
        mark = "  <- changes F" if (rd, bd) != base[:2] else ""
        print("  %5d %5d  %6d  %s%s%s" % (rd, bd, oth, label, "" if len(cs) < 3 else "", mark))
    for c, why in no:
        print("      -     -       -  %s   (no stand-in: %s)" % (und.get(c) or c, why))
    moved = [r for r in rows if r[:2] != base[:2]]
    print()
    if not stubs:
        print("nothing to try: every direct callee has a body in the unit, or none can be given a stand-in")
    elif not moved:
        print("no stand-in changes %s: callee bodies in the unit are not the difference (for these callees)" % short)
    else:
        best = min(moved)
        print("callee bodies matter here: %d of %d rows change the function; best rdiff %d bdiff %d (base %d / %d)." % (
            len(moved), len(rows), best[0], best[1], base[0], base[1]))
        print("A row that gets closer: the original's unit had that callee's body (write it: its own source, or "
              "tools/calleebody.py for its memory effects). A row that gets worse: the original had no summary for it. "
              "`others`: functions of the unit whose code changes with the stand-in (they vote too).")
    if not a.keep:
        shutil.rmtree(d, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
