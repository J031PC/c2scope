#!/usr/bin/env python3
"""Wanted commutative operand orders read off the original's code: the `--site` list for `symkeys.py levers`.

usage: symkeys.py levers <src> --func F --asm-vs ORIG.s [--asm-func NAME] [--asm-save B.json] [levers options] [-- <cl>]
       symkeys.py sites  <src> --func F --asm-vs ORIG.s [--asm-func NAME] [--pass 2] [-- <cl args>]
       symkeys.py levers --asm-ours B.json --func F --asm-vs ORIG.s ...        (a saved bundle: no compile)
       opsites.py orig <src> --func F --out ORIG.s [-- <cl args>]   our compile's listing in the ORIG.s format (tests)

Doc: docs/c2/symkeys.md section 13.  The method is DovaSinS's (https://github.com/DovaSinS/c2scope-predictor, MIT:
docs/msvc17-findings.md section 2, conv.cpp `asm_values`): a register-independent value graph over the original's
code and ours, in which the k-th commutative instruction of either column is described by the values of its two
operands, so that the two columns' instructions pair by value and the original's operand order can be read against
ours whatever registers either allocator chose.  This module is our own implementation of that idea (in Python, on
our traces); where it differs is said below.

1. Our side.  One traced compile records, besides the symkeys events, the tuple pointer of every operand sort (the
   node OptLeftWeightTree sorted) and the IL at dop2_Codegen and at the encoder (EncEmitFunc).  The tuple a pass-2
   sort orders is the same object that codegen lowers to the final instruction, so a sort is tied to its instruction
   by that pointer (exact; DovaSinS pairs sorts with codegen-IL sites by leaf keys instead).  The final IL is
   aligned with our /FAsc listing by mnemonic, which gives the listing instruction.  An intrinsic is lowered into
   new tuples made in the memory of freed ones (its own OPARGs' among them, in no fixed relation to it: c2scope
   issue #3), so its instruction is the one that computes its result in the IL at the entry of
   dop2_PostLowerPreRegAllocGlobalOpts (`movaps T <- x; andps T <- T, y; movaps R <- T`), whose tuple the final
   IL keeps.
2. Values (both columns, one shared table, hash-consed): a register holds the value last written to it; affine
   forms for add / sub / lea / inc / dec / neg / shl / imul by a constant; sorted operand sets for the associative
   and / or / xor / imul; commutative pairs for the SSE add / mul / packed integer ops; zero idioms; volatile
   registers clobbered by a call (its result: the n-th call's value); a global by the order of its first use (the
   original names it by address, our object by relocation); loads by address.  Stores are forwarded to later loads
   of the same address (DovaSinS does not), so that a spill slot or a frame variable reads back as the value
   stored, whatever slot either frame layout gave it; non-frame memory is forgotten at a call.
3. Sites.  Every commutative two-operand instruction (add, and, or, xor, imul, test, cmp; SSE scalar and packed
   add / mul / and / or / xor / cmpeq / cmpneq / cmpord / cmpunord, packed integer add / mul / compare-equal / min /
   max) and every address
   `[base + index]` (scale 1) is a site: kind, family, width and the values of its operands in the order the
   instruction has them.
4. Pairing.  Our site and the original's pair when they have the same (kind, family, width) and the same set of
   operand values, the k-th of ours with the k-th of the original's when both have the same number of such sites;
   then (family, values) alone where that is unique on both sides.  The original's order against ours is the
   verdict: same, or swapped (so the original's sort put the operands the other way round).
5. What is not read (reported, never guessed): a site where either column has a memory operand (`mulss xmm0, [p]`
   is the encoding whichever operand the sort put first: codegen folds the load into the second position), a
   constant operand (sorted last by weight anyway), two operands of equal value, a sort whose tuple is no
   instruction of its own in the final code (folded into an address, or deleted), a sort whose codegen IL writes
   one of its operands (`x = x op y`: coded as `op x, y` whatever the order), and a site with no or several
   candidates in the original.  x87: the order is that in which the two operands reached
   the stack (not their positions: an fxch in between is scheduling); an operand held on the stack from an earlier
   block, copied or stored before, or kept after the op (`fadd st(3)`) is placed by the x87 stack allocation, not by
   the sort, and the site is reported as hidden.  x64: an intrinsic written back into one of its operands
   (`x = y OP x`) with addps / mulps / addpd / mulpd / andps / orps / xorps keeps x in the destination whatever the
   sort (hidden), and an OPADD with a load operand (`p + *q`) places the load by codegen, not by the sort (memory;
   both c2scope issue #5, DovaSinS's leads, measured in docs/c2/symkeys.md section 13).  Before 14.00 an x87 variable
   times (or plus) a load through a pointer, and on x86 an integer + | ^ * with one load operand, are one code for both
   orders (`either`): neither right nor WRONG, free to flip.
6. Sums (and products, and / or / xor) of three and more terms (Mount & Blade's light_mesh report).  c2 sorts them as one
   list [a, b, c] and hands codegen `t1 = a + b; t2 = t1 + c`, the sorted node the first step.  An x87 or integer sum is
   one value however it is grouped, so the original's sum of the same terms is found by value and taken apart step by
   step (unfold): which term each step adds is its place in the original's order, and the first two are ordered as in 4.
"""
import argparse, collections, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import seqmatch
import c2trace

X64 = c2trace.c2build.get("arch") == "x64"
BUNDLE_VERSION = 1


# ------------------------------------------------------------------------------------------------- operand text


def _regmap():
    m = {}
    r64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
    r8 = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"]
    for i, n in enumerate(r64):
        m[n] = (n, 8)
        m["e" + n[1:]] = (n, 4)
        m[n[1:]] = (n, 2)
        m[r8[i]] = (n, 1)
    for n in ("ah", "ch", "dh", "bh"):
        m[n] = ("r" + n[0] + "x", 0)
    for i in range(8, 16):
        n = "r%d" % i
        m[n], m[n + "d"], m[n + "w"], m[n + "b"] = (n, 8), (n, 4), (n, 2), (n, 1)
    for i in range(16):
        m["xmm%d" % i] = ("xmm%d" % i, 16)
        m["ymm%d" % i] = ("xmm%d" % i, 32)
    for i in range(8):
        m["mm%d" % i] = ("mm%d" % i, 8)
        m["st(%d)" % i] = ("st%d" % i, 10)
    m["st"] = ("st0", 10)
    return m


REGS = _regmap()


def split_ops(ops):
    out, depth, cur = [], 0, ""
    for ch in ops:
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
            continue
        depth += ch == "["
        depth -= ch == "]"
        cur += ch
    return out + [cur.strip()] if cur.strip() else out


# ------------------------------------------------------------------------------------------------- the value table

class Vals:
    """Hash-consed symbolic values shared by both columns: equal tuples are one id."""

    def __init__(self):
        self.ids, self.node = {}, []

    def mk(self, t):
        i = self.ids.get(t)
        if i is None:
            i = self.ids[t] = len(self.node)
            self.node.append(t)
        return i

    def c(self, k):
        k &= (1 << 64) - 1
        return self.mk(("c", k - (1 << 64) if k >> 63 else k))

    def is_c(self, v):
        return self.node[v][0] == "c"

    def lin(self, terms, c0=0):
        acc = collections.OrderedDict()
        for v, k in terms:
            n = self.node[v]
            if n[0] == "c":
                c0 += k * n[1]
            elif n[0] == "sum":
                c0 += k * n[1]
                for v2, k2 in n[2]:
                    acc[v2] = acc.get(v2, 0) + k * k2
            else:
                acc[v] = acc.get(v, 0) + k
        ts = tuple(sorted((v, k) for v, k in acc.items() if k))
        if not ts:
            return self.c(c0)
        if c0 == 0 and len(ts) == 1 and ts[0][1] == 1:
            return ts[0][0]
        return self.mk(("sum", c0, ts))

    def assoc(self, op, vs):
        """An x87 sum or product as the multiset of its terms (`a + b + c` is one value however it is grouped: 13.10
        sorts the flattened sum, so two builds of it may add the terms in another order)."""
        flat = []
        for v in vs:
            n = self.node[v]
            flat.extend(n[2] if n[0] == "nx" and n[1] == op else (v,))
        return self.mk(("nx", op, tuple(sorted(flat))))

    def comm(self, fam, vs):
        flat = []
        for v in vs:
            n = self.node[v]
            flat.extend(n[2] if n[0] == "comm" and n[1] == fam else (v,))
        if fam == "mul":
            k, rest = 1, []
            for v in flat:
                if self.is_c(v):
                    k *= self.node[v][1]
                else:
                    rest.append(v)
            if not rest or k == 0:
                return self.c(k)
            if len(rest) == 1:
                return self.lin([(rest[0], k)])
            flat = rest + ([self.c(k)] if k != 1 else [])
        elif fam == "xor":
            cnt = collections.Counter(flat)
            flat = [v for v, n in cnt.items() if n & 1]
        else:
            flat = list(set(flat))
        if not flat:
            return self.c(0)
        if len(flat) == 1:
            return flat[0]
        return self.mk(("comm", fam, tuple(sorted(flat))))


# ------------------------------------------------------------------------------------------------- one column

SSE_FAM = {}
for _m, _f in (("addss", "add"), ("addsd", "add"), ("mulss", "mul"), ("mulsd", "mul"), ("addps", "add"),
               ("addpd", "add"), ("mulps", "mul"), ("mulpd", "mul"), ("andps", "and"), ("andpd", "and"),
               ("pand", "and"), ("orps", "or"), ("orpd", "or"), ("por", "or"), ("xorps", "xor"), ("xorpd", "xor"),
               ("pxor", "xor"), ("paddb", "add"), ("paddw", "add"), ("paddd", "add"), ("paddq", "add"),
               ("paddsb", "add"), ("paddsw", "add"), ("paddusb", "add"), ("paddusw", "add"), ("pmullw", "mul"),
               ("pmulld", "mul"), ("pmulhw", "mul"), ("pmulhuw", "mul"), ("pmuludq", "mul"), ("pmuldq", "mul"),
               ("pmaddwd", "mul"), ("pcmpeqb", "cmp"), ("pcmpeqw", "cmp"), ("pcmpeqd", "cmp"), ("pcmpeqq", "cmp"),
               ("pminub", "min"), ("pminsw", "min"), ("pminsd", "min"), ("pminud", "min"), ("pmaxub", "max"),
               ("pmaxsw", "max"), ("pmaxsd", "max"), ("pmaxud", "max"), ("pavgb", "avg"), ("pavgw", "avg"),
               ("cmpeqps", "cmp"), ("cmpeqpd", "cmp"), ("cmpneqps", "cmp"), ("cmpneqpd", "cmp"), ("cmpordps", "cmp"),
               ("cmpordpd", "cmp"), ("cmpunordps", "cmp"), ("cmpunordpd", "cmp")):
    SSE_FAM[_m] = _f


# ------------------------------------------------------------------------------------------------- the two columns

def _globals_of_listing(text_ops, decoded):
    """Global identities of our relocated operands, from the listing text (`DWORD PTR ?gs@@3US@@A+4` -> '?gs@@3US@@A+4',
    `_tab[eax*4]` -> '_tab'), in operand order; None for an operand without one."""
    if not decoded or not (decoded[3] or decoded[2]):
        return None
    out = []
    for o in split_ops(text_ops):
        o2 = re.sub(r"\b(?:BYTE|WORD|DWORD|QWORD|TBYTE|FWORD|XMMWORD|MMWORD|OWORD)\s+PTR\s+", "", o.strip())
        o2 = re.sub(r"^(?:OFFSET\s+)?(?:FLAT:)?", "", re.sub(r"^[cdefgs]s:", "", o2))
        m = re.match(r"([A-Za-z_?@$.][\w?@$.]*)((?:\s*[+-]\s*\d+)?)", o2)
        if m and not re.fullmatch(r"\w+\$(?:\d+\$)?", m.group(1)) and m.group(1).lower() not in REGS and "[" not in m.group(1):
            if re.match(r"\s*\[", o2[m.end():]) and m.group(1).endswith("$"):
                out.append(None)
                continue
            out.append(m.group(1) + re.sub(r"\s", "", m.group(2)))
        else:
            out.append(None)
    return out


# ------------------------------------------------------------------------------------------------- our sorts

CONST_KINDS = (7, 8, 9)


def il_instrs(lines):
    """[(tuple pointer, mnemonic, text)] of the I lines of an IL dump."""
    out = []
    for ln in lines:
        if ln.startswith("I "):
            p = ln.split()
            out.append((int(p[1], 16), p[2].lower(), ln))
    return out


IL_NAME = re.compile(r"(?:^|\s)(?:[\w.()]+=)?([^\s\[\]:=()]+):[0-9a-f]+")


def il_dst(line):
    """The first destination name of an IL line (`t76`, `a$1`), or None."""
    if not line or "|" not in line:
        return None
    body = line.split("|", 1)[1].split(";")[0]
    if "<-" not in body:
        return None
    dn = IL_NAME.findall(re.sub(r"\[[^\]]*\]:[0-9a-f]+", " ", body.split("<-", 1)[0]))
    return dn[0] if dn else None


def il_srcs(line):
    """Source names of an IL line (memory operands left out)."""
    if not line or "|" not in line:
        return []
    body = line.split("|", 1)[1].split(";")[0]
    if "<-" not in body:
        return []
    return IL_NAME.findall(re.sub(r"\[[^\]]*\]:[0-9a-f]+", " ", body.split("<-", 1)[1]))


def nonconst(e):
    return [i for i, o in enumerate(e[4]) if o["kind"] not in CONST_KINDS]


# ------------------------------------------------------------------------------------------------- analysis


# ------------------------------------------------------------------------------------------------- sorts of 3+ operands

def pieces(V, s, v):
    """What value v is a sum (product, and, or, xor) of, at a site of s's family, as a sorted tuple with repeats: the
    unit in which the terms of a chain are compared.  Constants of an integer sum are left out (they sort last and end
    in a displacement)."""
    n = V.node[v]
    if s["kind"] == "x87":
        return tuple(n[2]) if n[0] == "nx" and n[1] == "f" + s["fam"] else (v,)
    if s["fam"] == "add":
        return tuple(n[2]) if n[0] == "sum" else () if n[0] == "c" else ((v, 1),)
    return tuple(n[2]) if n[0] == "comm" and n[1] == s["fam"] else (v,)


def unfold(V, sites, s, terms):
    """How site s and the ones before it put `terms` ([pieces]) together: a term's index, or (first, second, site).
    None when a step's operand is no sum of whole terms."""
    left = [list(t) for t in terms]

    def fit(ps):
        """The terms whose pieces make up ps: [index], or None."""
        need, out = collections.Counter(ps), []
        for i, t in enumerate(left):
            c = collections.Counter(t or ())
            if t and all(need[x] >= n for x, n in c.items()):
                need -= c
                out.append(i)
        return None if +need or not out else out

    def go(v, sub, at):
        ps = pieces(V, s, v)
        got = fit(ps)
        if got is None:
            return None
        if len(got) == 1:
            left[got[0]] = None
            return got[0]
        if s["kind"] == "x87":
            q = sub
        else:
            q = next((x for x in reversed(sites) if x["k"] < at and x["kind"] != "x87" and x["fam"] == s["fam"] and
                      x.get("res") is not None and pieces(V, s, x["res"]) == ps), None)
        return step(q) if q is not None else None

    def step(q):
        a, b = q["ops"]
        sa, sb = q.get("sub") or (None, None)
        x = go(a, sa, q["k"])
        y = go(b, sb, q["k"]) if x is not None else None
        return (x, y, q) if y is not None else None
    t = step(s)
    return t if t is not None and not any(left) else None


# The compilers before 14.00 load the operand that is a variable (a frame symbol, a parameter, a global) with `fld` and
# make the one read through a pointer (`[p + d]`) the operand of fmul / fadd whichever the sort put first; every other
# pair keeps the sort's order (first loaded).  14.00 and later load both in the IL and keep the order (docs/c2/symkeys.md
# section 13, "x87: a variable against [p + d]")
X87_VAR_FIRST = c2trace.c2build.name().startswith(("12.", "13."))


def either(a, b):
    """x87: one of the two sort operands is a variable, the other a load through a pointer, on such a compiler."""
    def var(o):
        return o["kind"] in (1, 2) and o.get("sym") is not None and o["sym"].cls in ("frame", "glob")
    return X87_VAR_FIRST and (a["kind"] == 6 and var(b) or b["kind"] == 6 and var(a))


# ------------------------------------------------------------------------------------------------- the Rust engine
# analyse(), site_specs(), tally() and report() are `c2scope opsites` (tools/c2rs/crates/opsites), each record and each
# site kind one complete shape there. tests/opsites_saved.py holds its answers on every saved bundle.

def rust_payload(export_f, bundle_f, orig):
    """What `c2scope opsites` reads: the function's export record (its entry of the bundle's `export`), its bundle
    entry, the original's rows."""
    taddr = getattr(orig, "addrs", None)
    return dict(build=c2trace.c2build.name(), x64=X64, x87_var_first=X87_VAR_FIRST,
                export=export_f,
                bundle={k: bundle_f.get(k) or [] for k in ("listing", "final", "codegen", "lowered", "ptrs")},
                orig=dict(rows=[list(x[:2]) for x in orig], addrs=list(taddr) if taddr is not None else None))


def rust_run(payload):
    """The parsed answer of `c2scope opsites` for a rust_payload."""
    import subprocess
    r = subprocess.run([c2trace.engine_exe(), "opsites", "-"], input=json.dumps(payload), capture_output=True, text=True,
                       env=dict(os.environ, C2_BUILD=c2trace.c2build.name()))
    if r.returncode:
        sys.stderr.write(r.stderr)
        raise SystemExit("opsites: c2scope opsites failed (status %d)" % r.returncode)
    return json.loads(r.stdout)


class Recs(list):
    """analyse()'s records when the Rust engine made them: with its specs, tally and report texts."""
    specs = tally = report = report_wrong = None
    swaps = swap_counts = None      # c2force's swap derive: [(K, note)], [(verdict, count)]


def _site(s):
    if s is not None:
        s["ops"] = tuple(s["ops"])
        s["form"] = tuple(s["form"]) if s["form"] is not None else None
    return s


def analyse(f, bundle_f, orig, symkeys):
    """-> [rec] per pass-2 sort of f: dict(e, idx, status, why, want (operand indices in the wanted order), ours,
    theirs), a Recs. f carries its export record (symkeys.from_json and trace_bundle set f.export_rec)."""
    ans = rust_run(rust_payload(f.export_rec, bundle_f, orig))
    out = Recs()
    by_idx = {}
    for r in ans["recs"]:
        d = dict(e=f.events[r["idx"]], idx=r["idx"], ptr=r["ptr"], status=r["status"], why=r["why"], want=r["want"],
                 ours=_site(r["ours"]), theirs=_site(r["theirs"]))
        d.update((k, r[k]) for k in ("order", "loose", "chain", "inner") if r[k] is not None)
        by_idx[r["idx"]] = d
        out.append(d)
    out.specs = [(sp, [by_idx[i] for i in idxs]) for sp, idxs in ans["specs"]]
    out.tally = tuple(ans["tally"])
    out.report, out.report_wrong = ans["report"], ans["report_wrong"]
    out.swaps, out.swap_counts = [tuple(x) for x in ans["swaps"]], [tuple(x) for x in ans["swap_counts"]]
    return out


def site_specs(f, recs, symkeys):
    """[(--site spec, [rec])] per read order (same and swap; a sort of n operands gives n - 1).  `LINE:A>B` where that
    names this sort alone (or others that want the same); where another sort of the line has the same operand names,
    or the two print alike (`(?h1778 ..)`), the exact form `K234:2nd>1st` (the sort's ordinal, the operands by their
    present place)."""
    return recs.specs


WORD = {"same": "right", "swap": "WRONG"}


def tally(f, recs):
    """(right, WRONG, constant, [(why kind, opcode, operands, n)] of the sorts not compared, one-line text)."""
    return recs.tally


def report(f, recs, specs, listing, orig, symkeys, out=sys.stdout, show_all=True):
    out.write(recs.report if show_all else recs.report_wrong)


# ------------------------------------------------------------------------------------------------- tracing

def _node_reg():
    """The register or stack slot that holds the sorted node at the sort hook (`edi>8`, `ebp>4~..`, `s10>4`)."""
    import symkeys
    spec = symkeys.HOOKS["sort"]
    x = spec.split("/x", 1)[1] if "/x" in spec else spec.split("=", 1)[1]
    return re.match(r"([a-z][a-z0-9]{1,2})", x).group(1)


def il_passes():
    """(codegen pass, lowered pass, final pass) hook names of this build's IL dump: the IL at the entry of
    dop2_Codegen (the VC6 back ends: Lower), of the pass after it (dop2_PostLowerPreRegAllocGlobalOpts: the tuples just lowered, before
    any optimisation or register allocation of the machine instructions) and of EncEmitFunc."""
    import c2il
    names = list(c2il.DEFAULT)
    final = next((n for n in names if "EncEmitFunc" in n), names[-1])
    cg = next((n for n in names if re.search(r"dop2_Codegen@", n)), None)
    # the VC6 back ends (table key `frontend`): 12.00.8966 has no dop2_Codegen, and 13.00.9044's runs before the adds are
    # folded into addresses; the IL dop2_Codegen has elsewhere is Lower's there
    cg = (c2trace.c2build.get("frontend") or {}).get("lower") or cg
    low = next((n for n in names if re.search(r"dop2_PostLower", n)), None)
    return cg, low, final


def trace_bundle(src, cl, keep=None, func=None, trim=False):
    """One traced compile: the symkeys events (Func list), and per function the sort pointers, the IL at codegen and
    at the encoder, and our listing.  -> (funcs, bundle dict).  func: only the functions c2trace.func_match()es
    (symkeys.byfunc: the rest of a big unit is neither logged nor parsed nor exported). trim: symkeys --trim (the unit
    without the definitions func does not reach)."""
    import symkeys, c2il, tsweep
    if not isinstance(symkeys.HOOKS, dict) or "sort" not in symkeys.HOOKS:
        b = c2trace.c2build.name()
        sys.exit("symkeys: build %s has no ported symkeys hooks in tools/c2builds/%s.json (mid-function "
                 "SymFree/OptLeftWeightTree probes and SYM/Symbol offsets are not ported; use `--from EXPORT.json` "
                 "or `--asm-ours BUNDLE.json` for offline analysis)" % (b, b))
    roles = [r for r in symkeys.HOOKS if r not in symkeys.IMM_ROLES]
    specs = [symkeys.HOOKS[r] for r in roles]
    si = roles.index("sort")
    specs[si] = specs[si] + "," + _node_reg()
    cg, low, fin = il_passes()
    ils = [p for p in (cg, low, fin) if p]
    symkeys.ROLE.clear()
    symkeys.ROLE.update(enumerate(roles))
    import tempfile
    keep = keep or tempfile.mkdtemp(prefix="opsites_")
    tr = symkeys.trimmed(src, func, keep) if trim else None
    symkeys.progress("tracing %s (%s, IL dumps)" % (os.path.basename(src), "trimmed: " + tr[2] if tr else
                                                    "one compile of the whole unit, %s logged" % (
                                                        "only --func's functions" if func else "every function")))
    img, hooks, rc, out, text = c2trace.run_trace(tr[0] if tr else src, specs + [p + c2il.SPEC for p in ils],
                                                  (tr[1] + cl) if tr else cl, maxn=None, func=False, keep=keep,
                                                  quiet=True, byfunc=symkeys.byfunc(func, roles))
    if rc:
        sys.stdout.write(out)
    symkeys.progress("traced: log %.1f MB; parsing" % (len(text) / 1e6))
    funcs = symkeys.parse(text, hooks, img, want=(lambda n: c2trace.func_match(func, n)) if func else None, func=func)
    symkeys.progress("parsed %d function%s" % (len(funcs), "" if len(funcs) == 1 else "s"))
    ptrs, ildump = _parse_extra(text, img, si, len(roles), [p for p in ils], symkeys)
    asm = os.path.join(keep, os.path.splitext(os.path.basename(src))[0] + ".asm")
    b = dict(version=BUNDLE_VERSION, build=c2trace.c2build.name(), src=os.path.abspath(src), cl=cl,
             export=symkeys.to_json(funcs), funcs={})
    for f, d in zip(funcs, b["export"]):
        f.export_rec = d
    for f in funcs:
        if not f.name:
            continue
        try:
            lst = listing_rows(asm, f.name, tsweep)
        except (KeyError, ValueError, TypeError):    # TypeError: a listing tsweep cannot decode (PowerPC)
            lst = None
        d = ildump.get(f.name, {})
        b["funcs"][f.name] = dict(ptrs=ptrs.get(f.order, []), codegen=d.get(cg, []), final=d.get(fin, []),
                                  listing=lst)
        if low:
            b["funcs"][f.name]["lowered"] = d.get(low, [])
    return funcs, b


def listing_rows(asm, name, tsweep=None):
    if tsweep is None:
        import tsweep
    l = tsweep.listing_instrs(asm, name)
    cs = tsweep.cs_text(l)
    dec = l.decoded or [None] * len(l)
    return [[ad, c[0], c[1], x[1], bool(d and d[2]), bool(d and d[3])] for x, c, d, ad in zip(l, cs, dec, l.addrs)]


def _parse_extra(text, img, si, nroles, ilnames, symkeys):
    """Per function (keyed by its SymInit line, as symkeys.parse orders them): the sorted node of every operand sort
    that symkeys counts (MscMergeSort called from OptLeftWeightTree), and per function name the IL dumps."""
    lines = text.splitlines()
    groups, thr, delta = collections.OrderedDict(), "0", 0
    for i, ln in enumerate(lines):
        if ln.startswith("# thread "):
            thr = ln.split()[2]
        elif ln.startswith("# c2trace base "):
            delta = int(ln.split()[3], 16) - img.base
        else:
            groups.setdefault(thr, []).append((i, ln))
    init = [r for r in symkeys.ROLE if symkeys.ROLE[r] == "init"][0]
    ptrs, il = {}, {}
    for _t, g in groups.items():
        cur, st, ilcur = None, [], None
        for i, ln in g:
            if ln.startswith("T "):
                if ilcur is not None:
                    ilcur.append(ln[2:])
                continue
            if not (ln.startswith("E ") or ln.startswith("X ")):
                continue
            ilcur = None if ln.startswith("E ") else ilcur
            head, _, rest = ln.partition("|")
            hd = head.split()
            hk = int(hd[3])
            if hk == init and hd[0] == "E":
                cur = ptrs.setdefault(i, [])
            elif hk == si:
                v = rest.split()
                if hd[0] == "E" and symkeys.SORT_RET:
                    st.append((int(v[0], 16) - delta) & 0xffffffff if v and v[0] != "?" else 0)
                elif ((hd[0] == "E" and not symkeys.SORT_RET) or (st and st.pop() == symkeys.SORT_RET)) and cur is not None:
                    cur.append(int(v[-1], 16) if v and v[-1] != "?" else None)
            elif hk >= nroles and hd[0] == "E" and '"' in rest:
                name = rest.split('"')[1]
                ilcur = il.setdefault(name, {}).setdefault(ilnames[hk - nroles], [])
                if ilcur:              # a function compiled twice at that pass: keep the last
                    del ilcur[:]
    return ptrs, il


# ------------------------------------------------------------------------------------------------- symkeys entry

def load_json(path):
    """A JSON file, gzip-compressed when its name ends in .gz (the test fixtures)."""
    import gzip
    with (gzip.open(path, "rt") if path.endswith(".gz") else open(path)) as fp:
        return json.load(fp)


def truth(f, recs, g, symkeys):
    """Verdicts against a traced variant g that has the original's orders (a draft whose code matches, or the
    compiled source change): sorts paired as `compare` pairs them.  -> Counter of 'verdict/real' ('swap/swap' right,
    'same/swap' wrong, 'hidden/swap' a real change not read, '../nopair' no partner sort in g)."""
    sa, sb = symkeys.sort_sig(f), symkeys.sort_sig(g)
    evs = [i for i, e in enumerate(f.events) if symkeys.is_sort(e) and e[1] == 2 and len(e[4]) >= 2]
    key = dict(zip(evs, sa.keys()))
    out = collections.Counter()
    for r in recs:
        k = key.get(r["idx"])
        if k is None or k not in sb or set(symkeys.sigord(sa[k])) != set(symkeys.sigord(sb[k])):
            out[r["status"] + "/nopair"] += 1
            continue
        x, y = symkeys.sigord(sa[k]), symkeys.sigord(sb[k])
        real = "same" if x == y else "swap"
        if real == "swap" == r["status"] and len(r["want"]) > 2 and not r.get("loose"):
            w = r["want"] + [i for i in range(len(x)) if i not in r["want"]]
            real = "swap" if [x[i] for i in w] == list(y) else "other"        # another order than the one read
        out[r["status"] + "/" + real] += 1
    return out


def prepare(a, cl, symkeys):
    """symkeys.py `levers` / `sites` with --asm-vs: trace (or load --asm-ours), read the wanted orders, print them;
    for levers set a.site to them and point a.from_ at an export of the trace.  Returns True when the command is
    done (sites)."""
    import tsweep, tempfile
    if a.asm_ours:
        b = load_json(a.asm_ours)
        funcs = symkeys.from_json(b["export"])
    elif a.from_:
        sys.exit("--asm-vs needs our compile's IL and listing: give <src> (traced here) or --asm-ours BUNDLE.json "
                 "(written by --asm-save), not --from")
    else:
        if not a.src:
            sys.exit("need <src> or --asm-ours")
        # --asm-save keeps every function (a saved bundle may be read again with another --func)
        funcs, b = trace_bundle(a.src, cl, keep=a.keep, func=None if a.asm_save else a.func,
                                trim=getattr(a, "trim", False))
    if a.asm_save:
        json.dump(b, open(a.asm_save, "w"))
        print("# wrote %s" % a.asm_save)
    sel = [f for f in funcs if f.name and c2trace.func_match(a.func, f.name)]
    if not sel:
        sys.exit("no function matching %s" % a.func)
    if len(sel) > 1:
        exact = [f for f in sel if f.name == a.func]
        sel = exact or sel
        if len(sel) > 1:
            sys.exit("--asm-vs: --func %s selects %d functions (%s); name one" % (a.func, len(sel),
                                                                                 ", ".join(f.name for f in sel)))
    f = sel[0]
    bf = b["funcs"].get(f.name)
    if not bf or not bf.get("listing"):
        sys.exit("--asm-vs: no listing of %s in our compile" % f.name)
    orig = tsweep.orig_instrs(a.asm_vs)
    recs = analyse(f, bf, orig, symkeys)
    specs = site_specs(f, recs, symkeys)
    rows = bf["listing"]
    report(f, recs, specs, rows, orig, symkeys, show_all=a.cmd == "sites" or a.asm_all)
    if a.cmd == "sites":
        return True
    nr, nw, _fix, nopen, text = tally(f, recs)
    # every sort the original was not compared with is named again at the end of levers' answer
    a.note = "against the original: %s%s" % (text, "; an answer says nothing about those not compared" if nopen else "")
    ordk = symkeys.sort_ordinals(f)
    only = {int(x.strip().lstrip("K")) for x in a.only.split(",")} if a.only else None
    if only and only - {ordk[r["idx"]] for r in recs if r["status"] == "swap"}:
        sys.exit("--only: K %s: not WRONG in the report above" % ", ".join(
            str(k) for k in sorted(only - {ordk[r["idx"]] for r in recs if r["status"] == "swap"})))
    want = [sp for sp, rs in specs if any(r["status"] == "swap" and (only is None or ordk[r["idx"]] in only) for r in rs)]
    a.site = list(a.site or []) + want
    print("# %d --site constraints from %s: %s" % (len(want), "--only %s" % a.only if only else "the %d WRONG orders" % nw,
                                                   " ".join("'%s'" % sp for sp in want) or "none"))
    a.classes = a.classes or symkeys.ASM_CLASSES
    a.free_sorts = ",".join(str(ordk[r["idx"]]) for r in recs if r["status"] == "either") or None
    keep = sorted(ordk[r["idx"]] for r in recs if r["status"] == "same")
    if a.asm_no_keep or a.keep_rest:
        print("# not kept: the %d orders read as right (--asm-no-keep): an answer may break them, listed as other flips" % nr
              if not a.keep_rest else "# --keep-rest: every other sort keeps its order, read or not")
    elif keep:
        a.keep_sorts = ",".join(([a.keep_sorts] if a.keep_sorts else []) + [str(k) for k in keep])
        print("# %d constraints added: the orders read as right are kept (--asm-no-keep drops these): K %s" % (
            len(keep), " ".join(map(str, keep))))
    if not a.site and not a.sites_file:
        print("# nothing to search for: no WRONG order read; %s" % a.note)
        return True
    fd, tmp = tempfile.mkstemp(suffix=".json", prefix="opsites_")
    with os.fdopen(fd, "w") as fp:
        json.dump(b["export"], fp)
    import atexit
    atexit.register(lambda: os.path.exists(tmp) and os.unlink(tmp))
    a.from_, a.src = tmp, None
    a.func = f.name
    return False


# ------------------------------------------------------------------------------------------------- CLI (tests)

def write_orig(rows, path, name):
    """Our listing rows as an ORIG.s ('+0xOFF  mnemonic  operands'), relocated operands written as the original's
    disassembly names them (`[rip -> NAME]` on x64, an address per symbol on x86; calls to `NAME`)."""
    addr = {}
    with open(path, "w") as fp:
        fp.write("%s  (from our listing: opsites.py orig)\n" % name)
        for off, mn, ops, lops, ir, mr in rows:
            g = _globals_of_listing(lops, (None, None, ir, mr)) or []
            P = split_ops(ops)
            if mn == "call" and g and g[0]:
                ops = g[0]
            elif mn.startswith(("j", "loop")):
                pass                                    # a label in the function: its offset, as capstone has it
            elif mr or ir:
                q = []
                for j, o in enumerate(P):
                    nm = g[j] if j < len(g) else None
                    if nm and "[" in o and "rip" in o:
                        o = re.sub(r"\[rip(?: [+-] (?:0x[0-9a-f]+|\d+))?\]", "[rip -> %s]" % nm, o)
                    elif nm and not X64:
                        va = addr.setdefault(nm, 0x10000000 + 0x100 * len(addr))
                        if "[" in o:
                            o = re.sub(r"\[(.*?)\]", lambda m: "[%s]" % (
                                ("%s + 0x%x" % (re.sub(r"\s*[+-]\s*(0x[0-9a-f]+|\d+)$", "", m.group(1)), va))
                                if re.search(r"[a-z]{2}", m.group(1)) else "0x%x" % va), o)
                        else:
                            o = "0x%x" % va
                    q.append(o)
                ops = ", ".join(q)
            fp.write("+0x%x  %s  %s\n" % (off, mn, ops))


def main(argv):
    ap = argparse.ArgumentParser(prog="opsites.py", usage=__doc__)
    ap.add_argument("cmd", choices=("orig",))
    ap.add_argument("src")
    ap.add_argument("--func", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--keep")
    cl = []
    if "--" in argv:
        k = argv.index("--")
        argv, cl = argv[:k], argv[k + 1:]
    a = ap.parse_args(argv)
    import tempfile, tsweep
    keep = a.keep or tempfile.mkdtemp(prefix="opsites_")
    _img, _h, rc, out, _log = c2trace.run_trace(a.src, [], cl, keep=keep, quiet=True)
    if rc:
        sys.stdout.write(out)
    asm = os.path.join(keep, os.path.splitext(os.path.basename(a.src))[0] + ".asm")
    write_orig(listing_rows(asm, a.func, tsweep), a.out, a.func)
    print("wrote %s" % a.out)
    return 0


if __name__ == "__main__":
    sys.exit(c2trace.pipe_safe(main, sys.argv[1:]))
