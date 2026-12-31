#!/usr/bin/env python3
"""calleevis.py: does it matter that a callee has no body in this unit?

usage: calleevis.py SRC --func F --asm-vs ORIG.s [--only REGEX] [--pairs] [--real DIR_OR_FILE ..] [--jobs N]
                    [--keep DIR] [-- <cl args>]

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

--real DIR_OR_FILE (repeatable): for each callee whose stand-in row is BETTER, the callee's real body is looked up in
those sources (`Class::name(..) {` outside its class), put in the unit as an inline function, and so is the real body of
everything it calls that the unit lacks, until nothing is left or a callee has no body anywhere. That row is what the
project's own source gives; the lines under it name the callees that stay declared (they end the summary there).
With --only REGEX every callee it selects is tried, better or not. A body that calls a free function the unit does not
declare gets that function's body too; one that names a member the unit's class lacks does not compile (said so).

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


def sources(paths):
    out = []
    for p in paths:
        if os.path.isdir(p):
            for r, ds, fs in os.walk(p):
                ds[:] = [x for x in ds if not x.startswith(".")]
                out += [os.path.join(r, f) for f in sorted(fs) if f.endswith((".cpp", ".cc", ".c", ".cxx", ".inl"))]
        else:
            out.append(p)
    return out


def _close(t, i, op, cl):
    """index after the bracket that closes t[i] (comments, strings and character literals skipped), or -1"""
    n, k = 0, i
    while k < len(t):
        c = t[k]
        if c == "/" and t[k + 1:k + 2] == "/":
            k = t.find("\n", k)
            if k < 0:
                return -1
            continue
        if c == "/" and t[k + 1:k + 2] == "*":
            k = t.find("*/", k + 2) + 2
            if k < 2:
                return -1
            continue
        if c in "\"'":
            k += 1
            while k < len(t) and t[k] != c:
                k += 2 if t[k] == "\\" else 1
        elif c == op:
            n += 1
        elif c == cl:
            n -= 1
            if not n:
                return k + 1
        k += 1
    return -1


_TEXT = {}


def find_real(files, qual, nparams):
    """the definitions of `qual` (Class::name or name) with nparams parameters in the files: [(text, file, line)]."""
    last = qual.rsplit("::", 1)[-1]
    pat = re.compile(r"(?m)^(?![ \t]*(?:return|else|case)\b)(?:[^\n;{}()#=]*?__declspec\s*\(\s*\w+\s*\))?[^\n;{}()#=]*?\b%s[ \t]*\(" % r"\s*::\s*".join(
        re.escape(x) for x in qual.split("::")))
    out = []
    for f in files:
        if f not in _TEXT:
            try:
                _TEXT[f] = open(f, errors="replace").read()
            except OSError:
                _TEXT[f] = ""
        t = _TEXT[f]
        if last not in t:
            continue
        for m in pat.finditer(t):
            if "::" not in qual and re.search(r"::\s*%s[ \t]*\($" % re.escape(last), m.group(0)):
                continue
            e = _close(t, m.end() - 1, "(", ")")
            if e < 0:
                continue
            q = re.match(r"\s*(?:const\b\s*)?\{", t[e:])
            if not q:
                continue
            b = _close(t, e + q.end() - 1, "{", "}")
            if b < 0:
                continue
            inner = re.sub(r"/\*.*?\*/|//[^\n]*", "", t[m.end():e - 1]).strip()
            depth, n = 0, 0 if inner in ("", "void") else 1
            for c in inner:
                depth += c in "(<[" 
                depth -= c in ")>]"
                n += c == "," and not depth
            if nparams is not None and n != nparams:
                continue
            body = re.sub(r"__declspec\s*\(\s*noinline\s*\)\s*", "", t[m.start():b])
            body = re.sub(r"^(\s*)(?:static\s+)?(?:inline\s+|__inline\s+|__forceinline\s+)?", r"\1", body, 1)
            out.append(("inline " + body.lstrip(), f, t.count("\n", 0, m.start()) + 1,
                        bool(re.search(r"\b(?:inline|__inline|__forceinline)\b", m.group(0)))))
    # the owner's definition first: one that is not inline (a copy kept in another unit usually is)
    return [d[:3] for d in sorted(out, key=lambda d: d[3])]


EXTRA_INC = []
INCDIRS = []        # the compile's /I directories: where a "..." header of a pulled body's file may live


def decl_of(f, name):
    """What makes `name` known to a unit that pulls a body from file f: (text, None), or (None, what was searched).
    A file-scope variable of f itself: `extern ..;`. Else the first header f includes by "..." (beside f or under
    an /I directory) whose text has the name: that `#include` line as f writes it."""
    def text(g):
        if g not in _TEXT:
            try:
                _TEXT[g] = open(g, errors="replace").read()
            except OSError:
                _TEXT[g] = ""
        return _TEXT[g]
    m = re.search(r"(?m)^(?:extern[ \t]+|static[ \t]+)?(?!typedef\b|return\b|using\b)([A-Za-z_][^\n;{}()=#]*?[\s*&])%s[ \t]*"
                  r"((?:\[[^\]\n]*\])*)[ \t]*(?:=[^;]*)?;" % re.escape(name), text(f))
    if m:
        return "extern %s%s%s;" % (m.group(1), name, m.group(2)), None
    hs = re.findall(r'(?m)^#[ \t]*include[ \t]*"([^"]+)"', text(f))
    for h in hs:
        for d in [os.path.dirname(f)] + INCDIRS:
            if re.search(r"\b%s\b" % re.escape(name), text(os.path.join(d, h))):
                if d not in INCDIRS and d not in EXTRA_INC:
                    EXTRA_INC.append(d)            # a header beside the body's file: its directory joins the compile's
                return '#include "%s"' % h, None
    return None, "no declaration of %s in %s or the %d headers it includes by \"...\"" % (name, os.path.basename(f), len(hs))


def qual_of(dec):
    """(Class::name or name, number of parameters) of a decorated C++ function name, or None"""
    try:
        f = il2c.parse_func(il2c.undname([dec])[dec])
    except il2c.Unsupported:
        return None
    if not f or "<" in f["name"] or "operator" in f["name"] or "`" in f["name"]:
        return None
    return f["name"], len([p for p in f["params"] if p != "void"])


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
    ap.add_argument("--real", action="append", default=[], metavar="DIR_OR_FILE")
    ap.add_argument("--real-max", type=int, default=24, help="at most this many real bodies per row (default 24)")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--keep")
    ap.add_argument("--json", help="write the rows there (one object per row, the base first)")
    ap.add_argument("-v", dest="verbose", action="store_true", help="every pair, not only those better than both members")
    a = ap.parse_args(argv)
    text = open(a.src, errors="replace").read()
    INCDIRS[:] = [x[2:] for x in cl if x[:2] in ("/I", "-I") and len(x) > 2] + [os.path.dirname(os.path.abspath(a.src))]
    orig = tsweep.orig_instrs(a.asm_vs)
    d = a.keep or tempfile.mkdtemp(prefix="calleevis_")
    os.makedirs(d, exist_ok=True)
    stem = os.path.splitext(os.path.basename(a.src))[0]

    raw = {}                                   # tag -> cl's whole output of a variant that did not compile

    def build(tag, src_text):
        """-> (rdiff, bdiff, {name: lines}) of one variant, or (None, cl's first error, {})."""
        vd = os.path.join(d, tag)
        os.makedirs(vd, exist_ok=True)
        p = os.path.join(vd, stem + ".cpp")
        open(p, "w").write(src_text)
        asm, obj = os.path.join(vd, stem + ".asm"), os.path.join(vd, stem + ".obj")
        rc, out = msvc.run("cl", ["/nologo", "/c", "/O2"] + cl + ["/I" + os.path.dirname(os.path.abspath(a.src))] + ["/I" + x for x in EXTRA_INC] + ["/FAsc",
                                                                   "/Fa" + asm, "/Fo" + obj, p], capture=True)
        if rc or not os.path.exists(asm):
            raw[tag] = out or ""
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
    real_rows = []
    if a.real and stubs:
        files = [f for f in sources(a.real) if os.path.abspath(f) != os.path.abspath(a.src)]

        def chain(tag, roots):
            """the unit with the real bodies of roots and of what they call -> a row"""
            got, order, ends, err = {}, [], [], None      # dec -> (text, file, line); order: callers first
            dropped, tries = {}, [0]
            notes = []
            pre, asked = [], set()               # declarations the pulled bodies need, each name asked for once
            want = list(roots)
            res_ = None

            def near(defs):          # a helper's definition in the file of a body already pulled comes first
                mine = {g[1] for g in got.values()}
                return sorted(defs, key=lambda d: d[1] not in mine)
            while True:
                for c in want:
                    if c in dropped:
                        continue
                    q = qual_of(c)
                    defs = near(find_real(files, q[0], q[1])) if q else []
                    if not defs:
                        ends.append((c, "no body in --real's sources" if q else "no C++ name to look up"))
                    elif len(order) >= a.real_max:
                        ends.append((c, "not tried: --real-max %d bodies" % a.real_max))
                    else:
                        got[c] = defs[0] + (len(defs),)
                        order.append(c)
                if not order:
                    return dict(label=tag, bodies=[], ends=ends, rdiff=None, error="no real body found")
                # callees before their callers: each is compiled, and summarised, before the one that calls it
                src_ = text[:at] + "".join(pre) + "".join(got[c][0] + "\n" for c in reversed(order)) + text[at:]
                res_ = build("real_%s_%d" % (tag, len(order)), src_)
                if res_[0] is None:
                    # a body that calls a free function this unit does not declare: that function's body goes first
                    u_ = re.search(r"C3861: '(\w+)'|C2065: '(\w+)'", raw.get("real_%s_%d" % (tag, len(order)), ""))
                    u_ = u_ and (u_.group(1) or u_.group(2))
                    defs = near(find_real(files, u_, None)) if u_ and ("=" + u_) not in got and len(order) < a.real_max else []
                    if defs:
                        got["=" + u_] = defs[0] + (len(defs),)
                        order.append("=" + u_)
                        want = []
                        continue
                    # an error inside a pulled body (it names something this unit does not declare): that callee
                    # stays declared, the rest is tried again
                    el = re.search(r"\((\d+)\) ?: (?:fatal )?error (C\d+: [^\r\n]*)", raw.get("real_%s_%d" % (tag, len(order)), ""))
                    ln, hit = text.count("\n", 0, at) + 1 + len(pre), None
                    for c in reversed(order):
                        n_ = got[c][0].count("\n") + 1
                        if el and ln <= int(el.group(1)) < ln + n_:
                            hit = c
                        ln += n_
                    un = el and re.match(r"C(?:2065|3861): '(\w+)'", el.group(2))
                    if hit and un and un.group(1) not in asked:
                        # a global the body names and this unit does not declare: its declaration from the body's file
                        asked.add(un.group(1))
                        dc, searched = decl_of(got[hit][1], un.group(1))
                        if dc and dc + "\n" not in pre:
                            pre.append(dc + "\n")
                            want = []
                            continue
                        notes.append(searched or "%s is already included and %s still unknown" % (dc, un.group(1)))
                    if hit and hit not in roots:
                        order.remove(hit)
                        del got[hit]
                        dropped[hit] = 1
                        ends.append((hit, "its body does not compile in this unit: %s" % el.group(2).strip()[:90]))
                        want = []
                        tries[0] += 1
                        res_ = None
                        if tries[0] < 2 * a.real_max:
                            continue
                    err = res_[1] if res_ else "too many bodies that do not compile"
                    break
                want = []
                for c in order:
                    for l in res_[2].get(c, []):
                        m_ = re.match(r"(?:call|jmp) (?:DWORD PTR )?(?:__imp_)?([?_@][^\s,\[\]]*)$", l)
                        if m_ and re.match(r"jmp \$|jmp SHORT", l):
                            continue
                        if m_:
                            t_ = m_.group(1)
                            if t_ in res_[2] or t_ in got or t_ in want or any(t_ == e[0] for e in ends):
                                continue
                            if t_.startswith("?") and not l.startswith(("call DWORD PTR __imp_", "jmp DWORD PTR __imp_")):
                                want.append(t_)
                            else:
                                ends.append((t_, "a C function or an import: declared only"))
                        elif re.match(r"call (?:DWORD PTR )?(?:\[|e[a-ds][xip]\b)", l) and not any(
                                e[0] == c and e[1].startswith("an indirect") for e in ends):
                            ends.append((c, "an indirect call in its body (a virtual or a pointer: no summary)"))
                if not want:
                    break
            row = dict(label=tag, bodies=[dict(callee=c[1:] + "()" if c[0] == "=" else und.get(c) or il2c.undname([c])[c] or c, file=got[c][1], line=got[c][2],
                                               definitions=got[c][3]) for c in order],
                       ends=[dict(callee=(il2c.undname([c])[c] if c.startswith("?") else None) or c.lstrip("="), why=w_) for c, w_ in ends])
            row["declared"] = [x.strip() for x in pre]
            row["notes"] = notes
            if err is not None:
                row.update(rdiff=None, error=err)
            else:
                row.update(rdiff=res_[0], bdiff=res_[1], better=res_[:2] < base[:2], worse=res_[:2] > base[:2],
                           stand_in=list(single[roots[0]]) if len(roots) == 1 and roots[0] in single else None,
                           gained=[base[0] - res_[0], base[0] - single[roots[0]][0]] if len(roots) == 1 and roots[0] in single else None,
                           others_changed=[il2c.undname([n])[n] or n for n, ls in ref.items()
                                           if n != name and n in res_[2] and res_[2][n] != ls and n not in got])
                row["others"] = len(row["others_changed"])
            return row
        good = [r_["_cs"][0] for r_ in sorted(rows, key=lambda r_: (r_["rdiff"], r_["bdiff"])) if r_["kind"] == "alone" and r_["better"]]
        if a.only:                               # the callees were named: each is tried, better or not
            good = [r_["_cs"][0] for r_ in rows if r_["kind"] == "alone"]
        if not good:
            print("\n--real: no stand-in row is better, so no real body is tried (--only REGEX names callees to try anyway)")
        jobs_ = [("%d" % i, [c]) for i, c in enumerate(good)] + ([("all", good)] if len(good) > 1 else [])
        with ThreadPoolExecutor(a.jobs) as ex:
            real_rows = list(ex.map(lambda j: chain(*j), jobs_))
        if real_rows:
            print("\n  rdiff bdiff  others  real bodies (--real), with everything they call that has one")
        for (tag, roots), r_ in zip(jobs_, real_rows):
            what = "all %d of them" % len(roots) if tag == "all" else nm(roots[0])
            sb = single.get(roots[0]) if tag != "all" else None
            if r_["rdiff"] is None:
                print("      -     -       -  %s   (%s)" % (what, r_["error"]))
                for x in r_.get("notes") or []:
                    print("%24s%s" % ("", x))
            else:
                print("  %5d %5d  %6d  %s: %d real bod%s%s" % (
                    r_["rdiff"], r_["bdiff"], r_["others"], what, len(r_["bodies"]), "y" if len(r_["bodies"]) == 1 else "ies",
                    "" if not sb else "  <- the stand-in's result" if (r_["rdiff"], r_["bdiff"]) == sb else
                    "  <- beats the stand-in's %d / %d" % sb if (r_["rdiff"], r_["bdiff"]) < sb else
                    "  <- BETTER, short of the stand-in's %d / %d (%d of its %d rdiff gained)" % (
                        sb + (base[0] - r_["rdiff"], base[0] - sb[0])) if r_["better"] else
                    "  <- NO CHANGE with the real body (every body found): the stand-in's %d / %d has another cause" % sb
                    if (r_["rdiff"], r_["bdiff"]) == base[:2] and not r_["ends"] else
                    "  <- the stand-in's %d / %d is NOT reached" % sb if not r_["worse"] or r_["ends"] else
                    "  <- WORSE than the source as it is (%d / %d): the original did not see this body, or saw another; "
                    "the stand-in's gain has another cause" % base[:2]))
            for b_ in r_["bodies"]:
                print("%24s%s  [%s:%d%s]" % ("", re.sub(r"^.*? (\S+\(.*)$", r"\1", b_["callee"]), os.path.relpath(b_["file"]), b_["line"],
                                           ", first of %d definitions" % b_["definitions"] if b_["definitions"] > 1 else ""))
            oc = r_.get("others_changed") or []
            if oc:
                print("%24s%d other function(s) of the unit change with these bodies (a body visible to one function is "
                      "visible to all; check each against its original): %s%s" % (
                          "", len(oc), ", ".join(re.sub(r"^.*? (\S+)\(.*$", r"\1", x) for x in oc[:8]), " .." if len(oc) > 8 else ""))
            for x in r_.get("declared") or []:
                print("%24sdeclared for them (from the body's file): %s" % ("", x))
            for e_ in r_["ends"]:
                print("%24sstays declared: %s (%s)" % ("", re.sub(r"^.*? (\S+\(.*)$", r"\1", e_["callee"]), e_["why"]))
            for x in (r_.get("notes") or []) if r_["rdiff"] is not None else []:
                print("%24s%s" % ("", x))
            if r_["rdiff"] is not None and sb and (r_["rdiff"], r_["bdiff"]) > sb and r_["ends"]:
                if r_["worse"]:
                    print("%24sworse than the source as it is (%d / %d)" % (("",) + base[:2]))
                print("%24sthe chain ends in callees without a summary: the stand-in's result needs bodies for them too, "
                      "or is out of reach (a script call, a virtual)" % "")
    if a.json:
        import json
        with open(a.json, "w") as f:
            json.dump(dict(func=name, base=dict(rdiff=base[0], bdiff=base[1]), callees=len(called), with_body=len(have),
                           rows=[{k: v for k, v in r_.items() if k[0] != "_"} for r_ in rows],
                           failed=[dict(label=l_, error=e_) for l_, e_ in failed], real=real_rows,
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
