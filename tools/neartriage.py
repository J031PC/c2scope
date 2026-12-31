#!/usr/bin/env python3
"""neartriage: which kind of difference keeps a near miss from matching, read from two listings (no compile).
Doc: docs/c2/neartriage.md. Design after LSC4's nearcause / ppc_diagnostics (PowerPC) and alliebyte's PR #2132 there
(a reversed compare with mirrored branches is operand order; an inverted branch is order); the code is c2scope's own.

usage: neartriage.py ORIG DRAFT [--func F] [--src SRC] [--json OUT] [-v] [-- FLAGS]
       neartriage.py --image EXE --va VA --size N [--cold VA:SIZE,..] DRAFT [--func F] [...]
       neartriage.py ORIG DRAFT --by-case [--image EXE] [...]          one row per switch case (big switch functions)
       neartriage.py ORIG DRAFT --regions [--min-lines N] [--top K] [--cut calls|branches|all] [--every K]
                                                                       region by region: counts, opcodes, differing blocks
       neartriage.py ORIG DRAFT --regions --region K                   one region in full, side by side, masked compare
       neartriage.py listing OBJ [--func F] [-o OUT.s]                 an object's function as `VA mnemonic operands`,
                                                                       relocation names in place
       neartriage.py listing SNIPPET.cpp --func F [--c2 BUILD] -- FLAGS   the same after compiling it: try a shape
       neartriage.py batch DIR|MANIFEST.jsonl [--json OUT] [--rows] [-v]
       neartriage.py perturb ORIG.s KIND [--seed S] [-o OUT.s]       a synthetic near miss of a known class
       (any form: --c2 BUILD; x64 is --c2 17.00)

ORIG is the original function: an orig.s (`VA mnemonic operands` per line, capstone style, or `+0xOFF ...`) or
--image EXE --va VA --size N (read and disassembled here). DRAFT is our compile: the same orig.s form (my.s), a
/FAsc listing (.asm / .cod: code bytes needed), or a COFF object (.obj, x86 or x64; relocated fields are masked as in
a listing). --func picks the PROC / symbol, default the one named after ORIG's address, else the largest. ORIG may
be a listing's or object's function too (--func names it on both sides). The listing readers and bdiff's instruction keys are tsweep's (the ones bdiff, rdiff, regmap
and c2force score with), so what this calls a difference is what bdiff counts.

Every row gets one class: the first of these that applies, in the order a near miss is worked on (AGENTS.md
"Workflow for one function": instructions first, then registers, scratch, operand and issue order), and the
c2scope command to run next. The other classes found are listed after it with their counts.

  match          no difference bdiff counts
  structure      over 40% of the instructions on one side only: another statement, not a near miss
  calls          the call census differs (a call more, fewer, or through another dispatch form)   -> callform.py
  tail-merge     a tail copied on one side and jumped to on the other                            -> c2trace.py merges
  saved-set      only pushes / pops of callee-saved registers: one more or fewer saved register  -> icount, regs
  x87-fxch       only fxch on one side: the x87 operands come in the other order                 -> symkeys sites
  count          instructions on one side only (the mnemonics are listed)                       -> icount.py
  values         an immediate or a member displacement (not a frame slot) differs                -> lift.py
                   values/biased-pointer: every displacement off one pointer is off by the same N and the pointer
                   starts N bytes the other way: a loop pointer with another base     -> c2trace.py il (LoptStrengthReduce)
  frame-size     the frame's size (sub esp, N) differs                                           -> slotwant.py
  block-order    an inverted branch, blocks in another order, a jump to another place (by the aligned code around
                 the target, not by the instruction it lands on)                                 -> layout, merges
  motion         an instruction moved into another basic block (hoisted, sunk)                    -> c2trace.py il --diff
  issue-order    the same instructions inside one block in another order                         -> schedwant.py
  operand-order  a commutative pair, a compare reversed with its jcc mirrored, x87 fsub/fsubr, the two loads of a
                 commutative op, a SIB base and index                       -> symkeys sites / rwsweep cmp / addrwhy
  slots          frame displacements only (esp / ebp slots)                                      -> c2trace.py slots
  registers      the same instructions, other registers. Split by which registers trade places:
                   callee-saved (ebx esi edi ebp: Color)                     -> regmap, regs --why
                   scratch (eax ecx edx: RegAssign's picks)                  -> c2trace.py scratch --why
                   x87 (st(i) only)                                          -> rasim check --predict
                   mixed                                                     -> regmap, rasim want
  pad            only an alignment pad (npad) on one side                                        -> loopheads
Before the class, `frame:` lines say what one side's frame has and the other's lacks: a /GS cookie, an EH frame, an
aligned stack (`and esp, -N`), x87 float code against SSE scalar (a missing /arch:SSE), one slot per address-taken
temporary (`slot sharing is off`); neartriage.md 2.1.

Batch: DIR holds pairs NAME.orig.s + NAME.draft.{s,asm,cod,obj} or NAME/orig.s + NAME/draft.{s,asm,cod,obj}; a manifest
is JSONL rows {"name", "orig", "draft", "func"?, "src"?, "truth"?}. A row with "truth" (a class or a list of
classes it may be) is scored: the summary then prints the accuracy per true class and the confusions.
"""
import argparse, bisect, collections, json, os, random, re, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import seqmatch  # noqa: E402
import c2build  # noqa: E402
if __name__ == "__main__":
    c2build.no_trace()      # two listings are all this reads: no note about events the build has no hooks for
import tsweep   # noqa: E402  (imports c2build: --c2 BUILD is taken out of sys.argv here)

X64 = tsweep.X64

# ---- registers ----

_FAM32 = dict(a="eax ax al ah", c="ecx cx cl ch", d="edx dx dl dh", b="ebx bx bl bh", si="esi si sil",
              di="edi di dil", bp="ebp bp bpl", sp="esp sp spl")
FAMILY = {n: f for f, names in _FAM32.items() for n in names.split()}
for _f, _q in (("a", "rax"), ("c", "rcx"), ("d", "rdx"), ("b", "rbx"), ("si", "rsi"), ("di", "rdi"), ("bp", "rbp"),
               ("sp", "rsp")):
    FAMILY[_q] = _f
for _k in range(8, 16):
    for _s in ("", "d", "w", "b"):
        FAMILY["r%d%s" % (_k, _s)] = "r%d" % _k
_REG = r"r(?:[89]|1[0-5])[dwb]?|[re]?[abcd]x|[abcd][lh]|[re]?[sd]il?|[re]?[sb]pl?|st\(\d\)|[xy]mm\d+"
REGTOK = re.compile(r"\b(%s)(?![\w(])" % _REG)
REGFULL = re.compile(_REG)
SAVED = {"b", "si", "di", "bp"} | ({"r12", "r13", "r14", "r15"} if X64 else set())
SCRATCH = {"a", "c", "d"} | ({"r8", "r9", "r10", "r11"} if X64 else set())


def fam(r):
    if r.startswith(("st(", "xmm", "ymm")):
        return r
    return FAMILY.get(r, r)


def width(r):
    if r.startswith(("st(", "xmm", "ymm")):
        return r[:2]
    if re.fullmatch(r"[abcd][lh]|[sd]il|[sb]pl|r\d+b", r):
        return "8"
    if re.fullmatch(r"[abcd]x|[sd]i|[sb]p|r\d+w", r):
        return "16"
    if r.startswith("r") and not re.fullmatch(r"r\d+d", r):
        return "64"
    return "32"


# ---- instructions ----

JCC_INV = dict(je="jne", jne="je", jl="jge", jge="jl", jg="jle", jle="jg", jb="jae", jae="jb", ja="jbe", jbe="ja",
               js="jns", jns="js", jp="jnp", jnp="jp", jo="jno", jno="jo")
JCC_MIRROR = dict(jl="jg", jg="jl", jle="jge", jge="jle", jb="ja", ja="jb", jbe="jae", jae="jbe", je="je", jne="jne")
CC_INV = {a[1:]: b[1:] for a, b in JCC_INV.items()}
CC_MIRROR = {a[1:]: b[1:] for a, b in JCC_MIRROR.items()}
CC_WORDS = dict(l="<", le="<=", g=">", ge=">=", b="< unsigned", be="<= unsigned", a="> unsigned", ae=">= unsigned", e="==",
                ne="!=")
COMMUTATIVE = {"add", "and", "or", "xor", "imul", "test", "xchg", "addss", "addsd", "mulss", "mulsd", "addps", "mulps",
               "addpd", "mulpd", "fadd", "fmul", "faddp", "fmulp", "paddd", "pand", "por", "pxor", "andps", "orps",
               "xorps", "minss", "maxss", "minsd", "maxsd", "vaddss", "vaddsd", "vmulss", "vmulsd", "vminss", "vmaxss",
               "vminsd", "vmaxsd", "vaddps", "vmulps", "vaddpd", "vmulpd", "vpaddd", "vpand", "vpor", "vpxor",
               "vandps", "vorps", "vxorps"}
LOADS = {"mov", "movss", "movsd", "fld", "fild", "movzx", "movsx", "movaps", "movups", "movapd", "movupd", "movd",
         "movq", "vmovss", "vmovsd", "vmovaps", "vmovups", "vmovapd", "vmovupd", "vmovd", "vmovq", "vmovdqa", "vmovdqu"}
X87_REV = {"fsub": "fsubr", "fsubr": "fsub", "fsubp": "fsubrp", "fsubrp": "fsubp", "fdiv": "fdivr", "fdivr": "fdiv",
           "fdivp": "fdivrp", "fdivrp": "fdivp", "fisub": "fisubr", "fisubr": "fisub", "fidiv": "fidivr",
           "fidivr": "fidiv"}
CMPS = {"cmp", "test", "fcom", "fcomp", "fucom", "fucomp", "fcomi", "fcomip", "fucomi", "fucomip", "comiss", "comisd",
        "ucomiss", "ucomisd", "vcomiss", "vcomisd", "vucomiss", "vucomisd", "ficom", "ficomp", "fcompi", "fucompi"}
MEM = re.compile(r"^((?:\w+ ptr )?)((?:[cdefgs]s:)?)\[(.*)\]$")


class Op:
    """One operand of a bdiff key: kind r (register), m (memory), i (immediate), t (masked: A address, T call
    target, L jump target), o (other text)."""
    __slots__ = ("kind", "reg", "size", "regs", "disp", "text")

    def __init__(self, text):
        self.text, self.reg, self.size, self.regs, self.disp = text, None, "", (), ""
        m = MEM.match(text)
        if m:
            self.kind, self.size = "m", m.group(1) + m.group(2)
            regs, disp = [], ""
            for t in re.findall(r"[+-]?[^+-]+", m.group(3)):
                b = t.lstrip("+")
                if REGFULL.fullmatch(b.split("*")[0]):
                    regs.append(b)
                else:
                    disp += t
            self.regs, self.disp = tuple(regs), disp.lstrip("+")
        elif REGFULL.fullmatch(text):
            self.kind, self.reg = "r", text
        elif text in ("A", "T", "L"):
            self.kind = "t"
        elif re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)", text):
            self.kind = "i"
        else:
            self.kind = "o"


class Ins:
    __slots__ = ("key", "mn", "ops", "target", "va", "mid", "coarse", "omid", "block")

    def __init__(self, key, va):
        self.key, self.mn, self.va = key, key[0], va
        self.ops = [Op(o) for o in key[1:]]
        self.target = None          # index of the jump target on this side (None: none, or outside)


def is_jcc(mn):
    return mn in JCC_INV or mn in ("jecxz", "jcxz", "jrcxz", "loop")


def cond(mn):
    """(form, condition) of an instruction that reads the flags: ("j", "le"), ("cmov", "a"), ("set", "ne"); or None."""
    for form in ("cmov", "set", "j"):
        if mn.startswith(form) and mn[len(form):] in CC_INV:
            return form, mn[len(form):]
    return None


def same_form(a, b):
    """Two conditional instructions of one form (jcc, cmovcc, setcc), whatever their conditions."""
    return bool(cond(a) and cond(b) and cond(a)[0] == cond(b)[0])


def cond_diff(x, y):
    """How condition y differs from x when it is neither inverted nor mirrored, in the source's terms."""
    kind = "a type" if (x in ("l", "le", "g", "ge")) != (y in ("l", "le", "g", "ge")) else "another condition"
    if kind == "a type" and {x, y} & {"e", "ne", "s", "ns", "p", "np", "o", "no"}:
        kind = "another condition"
    words = "%s against %s" % (CC_WORDS.get(x, x), CC_WORDS.get(y, y))
    return "%s: %s" % (words, "signed / unsigned compare, a type" if kind == "a type" else kind)


def is_jump(mn):
    return mn == "jmp" or is_jcc(mn)


class Side(list):
    frame_reg = None                # ebp when the function sets up a frame pointer
    frame = None                    # its frame size (sub esp, N in the prologue), or None
    walked = False                  # a row of --by-case: its jmps are where the walk met code it had written
    listing = False                 # a /FAsc listing (may end in EH funclets the original's range lacks)


def is_table_jump(S):
    """Side S has a jump through a table (x64: through a register that an address was just added to)."""
    return any(x.mn == "jmp" and x.ops and (x.ops[0].kind == "m" and any("*4" in r for r in x.ops[0].regs) or
                                            X64 and x.ops[0].kind == "r" and k and S[k - 1].mn == "add")
               for k, x in enumerate(S))


def frame_info(ins):
    fr, size = None, None
    for k, x in enumerate(ins[:20]):
        if x.mn == "call" and k and size is None and ins[k - 1].mn == "mov" and len(ins[k - 1].ops) == 2 and \
                ins[k - 1].ops[0].reg == "eax" and ins[k - 1].ops[1].kind == "i":
            size = ins[k - 1].ops[1].text       # `mov eax, N; call __chkstk` (__alloca_probe): a frame over a page
            continue
        if x.mn == "call" or is_jump(x.mn):
            break
        if x.mn == "mov" and len(x.ops) == 2 and x.ops[0].reg in ("ebp", "rbp") and x.ops[1].reg in ("esp", "rsp"):
            fr = x.ops[0].reg
        if x.mn == "lea" and len(x.ops) == 2 and x.ops[0].reg == "rbp" and x.ops[1].kind == "m" and \
                x.ops[1].regs[:1] == ("rsp",):
            fr = "rbp"                                  # x64: the frame pointer set inside the frame
        if x.mn == "sub" and len(x.ops) == 2 and x.ops[0].reg in ("esp", "rsp") and x.ops[1].kind == "i" and \
                size is None:
            size = x.ops[1].text
    return fr, size


def side(lst, va0=None, rng=None):
    """A Side (list of Ins) from a tsweep listing_instrs / orig_instrs result. lst.frame_reg: the frame register where
    the instructions are a part of a function without its prologue (--by-case)."""
    keys, at, tg = tsweep._bside(lst, va0, rng)
    byk = {k: va for va, k in sorted(at.items(), reverse=True)}
    out = Side(Ins(k, byk.get(i)) for i, k in enumerate(keys))
    for i, t in tg.items():
        if t in at:
            out[i].target = at[t]
    out.frame_reg, out.frame = frame_info(out)
    out.frame_reg = getattr(lst, "frame_reg", None) or out.frame_reg
    out.callee = {}                     # index -> the callee's name, where the listing names it (same_call)
    try:
        dec = lst.decoded
        if len(dec) == len(out):
            for k, d_ in enumerate(dec):
                if d_[0] == "call" and re.search(r"[?@_A-Za-z]", re.sub(r"0x[0-9a-f]+|\b(dword|ptr|e[a-ds][xip]|e[sd]i)\b", "", d_[1])):
                    out.callee[k] = d_[1].strip()
    except Exception:
        pass
    out.listing = bool(getattr(lst, "listing", False))
    out.walked = bool(getattr(lst, "walked", False))
    set_shapes(out, out.frame_reg)
    b = 0
    leaders = {x.target for x in out if x.target is not None}
    for i, x in enumerate(out):
        if i in leaders and i:
            b += 1
        x.block = b
        if is_jump(x.mn) or x.mn in ("ret", "retn"):
            b += 1
    return out


def set_shapes(S, fr):
    S.frame_reg = fr
    for x in S:
        x.mid, x.coarse = shapes(x, fr)


def is_frame(o, fr):
    return o.kind == "m" and bool(o.regs) and fam(o.regs[0].split("*")[0]) in ("sp",) + (("bp",) if fr else ())


def shapes(x, fr):
    """(mid, coarse): mid masks registers (by width), frame displacements, the jcc condition, x87 reversed forms and
    the order of a compare's / commutative op's operands; coarse also masks immediates and member displacements."""
    mn = x.mn
    if is_jcc(mn):
        mn = "jcc"
    elif cond(mn):
        mn = cond(mn)[0] + "cc"
    mn = {"fsubr": "fsub", "fsubrp": "fsubp", "fdivr": "fdiv", "fdivrp": "fdivp", "fisubr": "fisub",
          "fidivr": "fidiv"}.get(mn, mn)
    mid, coarse = [mn], [mn]
    for o in x.ops:
        if o.kind == "r":
            s = "esp" if fam(o.reg) == "sp" else "R" + width(o.reg)
            mid.append(s), coarse.append(s)
        elif o.kind == "m":
            regs = "+".join("R" + ("*" + r.split("*")[1] if "*" in r else "") if fam(r.split("*")[0]) != "sp"
                            else "esp" for r in o.regs)
            if is_frame(o, fr):
                mid.append(o.size + "[%s+S]" % regs)
                coarse.append(mid[-1])
            else:
                mid.append(o.size + "[%s%s]" % (regs, ("+" + o.disp) if o.disp else ""))
                coarse.append(o.size + "[%s+M]" % regs)
        elif o.kind == "i":
            mid.append(o.text), coarse.append("I")
        else:
            mid.append(o.text), coarse.append(o.text)
    x.omid = tuple(mid[1:])
    if x.mn in CMPS or x.mn in COMMUTATIVE:
        mid = mid[:1] + sorted(mid[1:])
        coarse = coarse[:1] + sorted(coarse[1:])
    if x.mn == "sub" and len(x.ops) == 2 and x.ops[0].kind == "r" and fam(x.ops[0].reg) == "sp":
        mid[2] = coarse[2] = "I"                    # the frame size: paired, then told apart
    return tuple(mid), tuple(coarse)


# ---- alignment ----

def loose(c):
    """A coarse shape with register widths and operand sizes masked (`and ecx, 7` / `and al, 7`: a type)."""
    return tuple(re.sub(r"\w+ ptr ", "", re.sub(r"R(?:8|16|32|64)\b", "R", x)) for x in c)


def align(A, B, coarse=False):
    """(pairs [(i, j)], missing [i: original only], extra [j: draft only]) over the mid shapes, replace runs paired by
    their coarse shapes (coarse: over the coarse shapes from the start). A trailing run of the draft past its last pair (EH funclets) is dropped, as bdiff does."""
    sa, sb = ([x.coarse if coarse else x.mid for x in S] for S in (A, B))
    na, nb = (collections.Counter(x.mid for x in S) for S in (A, B))

    def both_there(a, b):       # each shape as often on both sides: two instructions that moved, not one that changed
        return a.mid != b.mid and na[a.mid] == nb[a.mid] and na[b.mid] == nb[b.mid]
    pairs, miss, extra = [], [], []
    for op, i1, i2, j1, j2 in seqmatch.SequenceMatcher(None, sa, sb, autojunk=False).get_opcodes():
        if op == "equal":
            pairs += zip(range(i1, i2), range(j1, j2))
            continue
        ca, cb = [A[i].coarse for i in range(i1, i2)], [B[j].coarse for j in range(j1, j2)]
        for o2, a1, a2, b1, b2 in seqmatch.SequenceMatcher(None, ca, cb, autojunk=False).get_opcodes():
            if o2 == "equal":
                pairs += zip(range(i1 + a1, i1 + a2), range(j1 + b1, j1 + b2))
            elif o2 == "replace" and a2 - a1 == b2 - b1 and all(
                    loose(A[i1 + a1 + k].coarse[1:]) == loose(B[j1 + b1 + k].coarse[1:]) and
                    not both_there(A[i1 + a1 + k], B[j1 + b1 + k]) and (
                        A[i1 + a1 + k].mn == B[j1 + b1 + k].mn or
                        same_form(A[i1 + a1 + k].mn, B[j1 + b1 + k].mn) or
                        X87_REV.get(A[i1 + a1 + k].mn) == B[j1 + b1 + k].mn) for k in range(a2 - a1)):
                pairs += zip(range(i1 + a1, i1 + a2), range(j1 + b1, j1 + b2))
            else:
                miss += range(i1 + a1, i1 + a2)
                extra += range(j1 + b1, j1 + b2)
    if pairs and getattr(B, "listing", False):
        lastj = max(j for _, j in pairs)
        extra = [j for j in extra if j < lastj or len(B) - lastj > 0.5 * len(B)]
    return pairs, miss, extra


# ---- one aligned pair ----

def eh_states(S):
    """[(index, value)] of the stores to the function's EH state field, in listing order; None when S has no EH frame
    (no `push -1` registration in its prologue). An ebp frame: `[ebp-4]`. An esp frame: the state's displacement moves
    with the pushes, so it is read off the stores themselves: c2 updates the state with a byte store where only the
    low byte changes, and those are the only constant byte stores to the frame; the dword stores of a constant at
    the same displacements (the first state, the closing -1) belong to it."""
    if not any(x.mn == "push" and len(x.ops) == 1 and x.ops[0].text in ("-1", "0xffffffff") for x in S[:6]):
        return None
    fr = getattr(S, "frame_reg", None)

    def st(x):
        if x.mn != "mov" or len(x.ops) != 2 or x.ops[0].kind != "m" or x.ops[1].kind != "i" or \
                len(x.ops[0].regs) != 1 or "*" in x.ops[0].regs[0]:
            return None
        v, d = _dnum(x.ops[1].text), _dnum(x.ops[0].disp)
        if v is None or d is None:
            return None
        v = v - (1 << 32) if v >= 0x80000000 else v
        return (fam(x.ops[0].regs[0]), d, x.ops[0].size.split()[0] if x.ops[0].size else "", v)
    rows = [(k, st(x)) for k, x in enumerate(S)]
    rows = [(k, r) for k, r in rows if r and -1 <= r[3] <= 0xffff]
    if fr:                              # an ebp frame
        return [(k, r[3]) for k, r in rows if r[0] == "bp" and r[1] == -4]
    disps = {r[1] for _k, r in rows if r[0] == "sp" and r[2] == "byte"} or \
        {r[1] for _k, r in rows if r[0] == "sp" and r[3] == -1}
    return [(k, r[3]) for k, r in rows if r[0] == "sp" and r[1] in disps]


def eh_line(A, B):
    """The `frame (EH states)` detail line: the two sides' EH state stores in order, when they differ."""
    sa, sb = eh_states(A), eh_states(B)
    if sa is None or sb is None or [v for _k, v in sa] == [v for _k, v in sb]:
        return None
    va, vb = [v for _k, v in sa], [v for _k, v in sb]
    p = next((q for q in range(min(len(va), len(vb))) if va[q] != vb[q]), min(len(va), len(vb)))
    at = lambda S, s_, q: ("%d at 0x%x" % (s_[q][1], S[s_[q][0]].va) if S[s_[q][0]].va is not None else str(s_[q][1])) \
        if q < len(s_) else "none (the sequence ends)"
    show = lambda v: ", ".join(map(str, v[:24])) + (", .. (%d more)" % (len(v) - 24) if len(v) > 24 else "")
    ma, mb = max(va + [-1]), max(vb + [-1])
    hint = ""
    if ma != mb:
        more, n = ("original", ma - mb) if ma > mb else ("draft", mb - ma)
        hint = " The %s has %d more state(s) (highest %d against %d): each state is one more object with a destructor " \
               "alive at some point, so the %s constructs %d more such object(s) (a temporary, e.g. the argument of a " \
               "call built as a temporary where the other side passes an existing object, or a helper expanded inline " \
               "with its own local)." % (more, n, ma, mb, more, n)
    else:
        hint = " The same number of states in another order: objects constructed or destroyed in another order, or " \
               "the blocks in another order."
    return "frame (EH states): the stores to the EH state field, in listing order: original %d (%s); draft %d (%s). " \
           "First difference at store %d: original %s, draft %s.%s" % (
               len(va), show(va), len(vb), show(vb), p + 1, at(A, sa, p), at(B, sb, p), hint)


def same_call(A, B, i, j, pos):
    """True when the calls A[i] and B[j] are one call site: each other's pair, the same callee where both sides name
    it (a listing with names; two addresses or a masked target say nothing), and standing in place (the instruction
    before each is the other's pair, or the two before that)."""
    if pos.get(i) != j:
        return False
    na, nb = getattr(A, "callee", {}).get(i), getattr(B, "callee", {}).get(j)
    if na and nb and na != nb:
        return False
    def before(S, q):                   # the instruction before the call's own argument set-up (pushes, and the
        q -= 1                          # loads between them): one more pushed argument must not hide the place
        n = 0
        while q >= 0 and n < 12 and (S[q].mn in ("push", "lea") or S[q].mn == "mov" and S[q].ops[0].kind == "r"):
            q, n = q - 1, n + 1
        return q
    ia, jb = before(A, i), before(B, j)
    return ia < 0 and jb < 0 or pos.get(ia) == jb or pos.get(i - 1) == j - 1


def epilogue_follows(S, i):
    """True when S[i] (an `add esp, K`) is the frame's release: only the epilogue follows it (pops of saved registers,
    `mov esp, ebp`, the EH record's restore `mov ecx, [esp+N]; mov fs:[0], ecx`, then ret)."""
    if getattr(S, "frame", None) is None and not any(x.mn == "sub" and x.ops and x.ops[0].reg == "esp" or
                                                     x.mn == "push" and x.ops[0].text in ("-1", "0xffffffff")
                                                     for x in S[:24] if x.ops):
        return False                    # no locals and no EH record to release: it pops the last call's arguments
    for x in S[i + 1:i + 10]:
        if x.mn in ("ret", "retn", "leave"):
            return True
        if x.mn not in ("pop", "mov"):
            return False
    return False


def member_tag(a, b, fr_a, fr_b):
    """[("member", (original operand, draft operand))] when the two paired instructions read or write through one
    non-frame register with another displacement and nothing else about the address differs: another member."""
    if len(a.ops) != len(b.ops):
        return []
    for x, y in zip(a.ops, b.ops):
        if x.kind == "m" and y.kind == "m" and x.disp != y.disp and len(x.regs) == len(y.regs) and x.regs and \
                [r.split("*")[1:] for r in x.regs] == [r.split("*")[1:] for r in y.regs] and \
                not is_frame(x, fr_a) and not is_frame(y, fr_b) and \
                all(fam(r.split("*")[0]) != "sp" for r in x.regs + y.regs):
            return [("member", (x.text, y.text))]
    return []


def _dnum(t):
    try:
        return int(t or "0", 0)
    except ValueError:
        return None


def _mem_op(x, fr):
    return next((o for o in x.ops if o.kind == "m" and o.regs and not is_frame(o, fr)), None)


def _base_def(S, i, fr):
    """The last instruction before S[i] that writes the base register of S[i]'s memory operand: (mnemonic, constant)
    when it moves the pointer by a constant (`lea r, [x+K]`, `add r, K`, `sub r, K`), ("other", None) for any other
    write, None when none is in sight (or a label or call comes first: another path may define it)."""
    o = _mem_op(S[i], fr)
    if o is None:
        return None
    base = fam(o.regs[0].split("*")[0])
    for q in range(i - 1, max(i - 80, -1), -1):
        x = S[q]
        if x.ops and x.ops[0].kind == "r" and fam(x.ops[0].reg) == base and x.mn not in ("cmp", "test", "push"):
            if x.mn == "lea" and len(x.ops) == 2 and x.ops[1].kind == "m":
                return ("move", _dnum(x.ops[1].disp))
            if x.mn in ("add", "sub") and len(x.ops) == 2 and x.ops[1].kind == "i":
                k = _dnum(x.ops[1].text)
                return ("move", -k if x.mn == "sub" and k is not None else k)
            if x.mn in ("inc", "dec"):
                return ("move", 1 if x.mn == "inc" else -1)
            return ("other", None)
    return None


def _disp_counts(S):
    """How often each displacement is read or written through a pointer on side S (frame slots apart), kept on S."""
    c = getattr(S, "_dispc", None)
    if c is None:
        c = collections.Counter(_dnum(o.disp) for x in S if x.mn != "lea" for o in x.ops
                                if o.kind == "m" and o.regs and not is_frame(o, S.frame_reg))
        try:
            S._dispc = c
        except Exception:
            pass
    return c


def member_real(m, A, B, pos, shifts, recur):
    """False for a `member` site that another finding explains: a pointer moved by another constant before it on one
    side (a biased pointer: `lea r, [x+K]` / `add r, K`), a displacement difference equal to a reported bias, a `lea`
    (address arithmetic, not an access), both displacements read as often on either side over the whole function (the same
    fields in another order). What is left must recur with the same displacement pair, or stand in a place that pairs in place
    (the instructions before and after it are each other's pair)."""
    i, j = m["i"], m["j"]
    a, b = A[i], B[j]
    oa, ob = _mem_op(a, A.frame_reg), _mem_op(b, B.frame_reg)
    if oa is None or ob is None or a.mn == "lea" or b.mn == "lea":
        return False
    da, db = _dnum(oa.disp), _dnum(ob.disp)
    if da is None or db is None or abs(da - db) in shifts:
        return False
    fa, fb = _base_def(A, i, A.frame_reg), _base_def(B, j, B.frame_reg)
    if fa != fb and ((fa and fa[0] == "move") or (fb and fb[0] == "move")):
        return False
    # the same fields read in another order: each of the two displacements is read through a pointer as often in
    # the original as in the draft, over the whole function. A wrong field is an offset one side never reads, or
    # reads another number of times
    ca, cb = _disp_counts(A), _disp_counts(B)
    if ca[da] == cb[da] and ca[db] == cb[db]:
        return False
    in_place = (i == 0 or pos.get(i - 1) == j - 1) and (i + 1 >= len(A) or pos.get(i + 1) == j + 1)
    return recur[(da, db)] > 1 or in_place


def pair_diff(a, b, A, B, fr_a, fr_b):
    """[(tag, detail)] for one aligned pair: what differs between the two instructions."""
    if a.key == b.key:
        return []
    out = []
    if a.mn != b.mn:
        if same_form(a.mn, b.mn):
            (form, x), (_, y) = cond(a.mn), cond(b.mn)
            both = "%s/%s" % (a.mn, b.mn)
            out.append(("jcc-invert", both) if CC_INV[x] == y else ("jcc-mirror", both) if CC_MIRROR.get(x) == y else
                       ("value", "%s (%s)" % (both, cond_diff(x, y))))
            if form == "j":
                return out
        elif X87_REV.get(a.mn) == b.mn:
            return [("x87-reverse", "%s/%s" % (a.mn, b.mn))]
        else:
            return [("choice", "%s/%s" % (a.mn, b.mn))] + member_tag(a, b, fr_a, fr_b)
    oa, ob = a.ops, b.ops
    if len(oa) != len(ob):
        return [("choice", "%s operands" % a.mn)]
    if len(oa) == 2 and oa[0].text != oa[1].text and oa[0].text == ob[1].text and oa[1].text == ob[0].text:
        if oa[0].kind == "r" and oa[1].kind == "r":
            return [("reverse", (a.mn, oa[0].reg, oa[1].reg))]     # renamed or reversed: decided with the others
        return [("cmp-reverse" if a.mn in CMPS else "commute" if a.mn in COMMUTATIVE else "choice", a.mn)]
    if len(oa) == 2 and a.mn in CMPS and {oa[0].kind, oa[1].kind} == {"r", "m"} and \
            (oa[0].kind, oa[1].kind) == (ob[1].kind, ob[0].kind):
        out.append(("cmp-reverse", a.mn))           # reversed, with registers renamed as well
        oa, ob = oa, list(reversed(ob))
    for x, y in zip(oa, ob):
        if x.text == y.text:
            continue
        if x.kind == "r" and y.kind == "r":
            if width(x.reg) != width(y.reg) and not x.reg.startswith(("st", "xmm")):
                out.append(("value", "%s/%s (operand width: a type)" % (x.reg, y.reg)))
            elif fam(x.reg) != fam(y.reg) or x.reg != y.reg:
                out.append(("reg", (x.reg, y.reg)))
        elif x.kind == "m" and y.kind == "m":
            if x.regs != y.regs:
                xs, ys = [r.split("*") for r in x.regs], [r.split("*") for r in y.regs]
                if len(x.regs) == 2 and len(y.regs) == 2 and x.regs == tuple(reversed(y.regs)):
                    out.append(("sib", (a.mn,) + tuple(r.split("*")[0] for r in x.regs)))
                elif len(xs) == len(ys):
                    for p, q in zip(xs, ys):
                        if p[0] != q[0]:
                            out.append(("reg", (p[0], q[0])))
                        if p[1:] != q[1:]:
                            out.append(("value", "scale"))
                else:
                    out.append(("choice", "address form"))
            if x.disp != y.disp:
                if is_frame(x, fr_a) and is_frame(y, fr_b):
                    out.append(("slot", (x.disp, y.disp)))
                else:
                    out.append(("value", "%s/%s" % (x.disp or "0", y.disp or "0")))
                    out += member_tag(a, b, fr_a, fr_b)
            if x.size != y.size:
                out.append(("value", "operand size"))
        elif x.kind == "i" and y.kind == "i":
            if a.mn in ("sub", "add") and oa[0].kind == "r" and fam(oa[0].reg) == "sp":
                # the frame's size is the prologue's `sub esp, N` and the epilogue's `add esp, N` of that N; any
                # other `add esp, K` pops a call's arguments
                fa_, fb_ = getattr(A, "frame", None), getattr(B, "frame", None)
                if a.mn == "sub" or x.text == fa_ and y.text == fb_:
                    out.append(("frame", (x.text, y.text)))
                else:
                    out.append(("args", (x.text, y.text)))
            else:
                out.append(("value", "%s/%s" % (x.text, y.text)))
        else:
            out.append(("choice", "%s/%s" % (x.text, y.text)))
    return out


def load_swaps(pairs, A, B):
    """Indices into pairs of the load / op pairs whose two sources trade places: `mov r, X; add r, Y` against
    `mov r, Y; add r, X` (and fld / fadd, movss / addss, a compare's two loads): operand order, not two slots."""
    hit = {}
    for k in range(len(pairs) - 1):
        (i, j), (i2, j2) = pairs[k], pairs[k + 1]
        a, b, a2, b2 = A[i], B[j], A[i2], B[j2]
        if a.mn not in LOADS or a.mn != b.mn or a2.mn != b2.mn or i2 != i + 1 or j2 != j + 1:
            continue
        if a2.mn not in COMMUTATIVE and a2.mn not in CMPS:
            continue
        x, y = a.ops[-1:], a2.ops[-1:]
        xb, yb = b.ops[-1:], b2.ops[-1:]
        if not (x and y and xb and yb):
            continue
        if len(a.ops) == 2:     # `mov r, X; op r, Y`: the load's destination is the op's first operand
            if a.ops[0].kind != "r" or len(a2.ops) != 2 or a2.ops[0].text != a.ops[0].text or \
                    len(b.ops) != 2 or len(b2.ops) != 2 or b2.ops[0].text != b.ops[0].text:
                continue
        elif len(a.ops) != 1 or len(a2.ops) != 1:
            continue
        if x[0].text == yb[0].text and y[0].text == xb[0].text and x[0].text != y[0].text:
            hit[k] = hit[k + 1] = "cmp-loads" if a2.mn in CMPS else "commute-loads"
    return hit


# ---- addresses past tsweep's range ----

def far_addresses(A, B):
    """tsweep masks a number of an orig.s as an image address up to 0x4000000; an image with a larger .bss has
    addresses above that (M&B's globals reach 0x8f00000), which our side, relocated, has masked. A number in
    0x4000000 .. 0xfffffff that the other side never uses, where the other side has more masked fields under the same
    mnemonic, is masked here too."""
    def far(S):
        out = collections.defaultdict(list)         # number -> [(instruction, operand, memory operand?)]
        for k, x in enumerate(S):
            for q, o in enumerate(x.ops):
                v = signed(o.text if o.kind == "i" else o.disp if o.kind == "m" else "A")
                if v is not None and 0x4000000 <= v < 0x10000000:
                    out[v].append((k, q, o.kind == "m"))
        return out

    def masked(S):
        return collections.Counter(x.mn for x in S for o in x.ops if o.text == "A" or o.kind == "m" and
                                   o.disp.endswith("A"))
    fa, fb = far(A), far(B)
    for S, mine, other, T in ((A, fa, fb, B), (B, fb, fa, A)):
        for v, at in mine.items():
            if v in other:
                continue
            here, there = masked(S), masked(T)
            if any(there[S[k].mn] > here[S[k].mn] for k, _q, _m in at):
                for k, q, mem in at:
                    o = S[k].ops[q]
                    rekey(S, k, q, "A" if not mem else o.size + ("[%s+A]" % "+".join(o.regs) if o.regs else "[A]"))


# ---- a pointer that starts N bytes further along (biased) ----

_NO_WRITE = {"cmp", "test", "push", "call", "ret", "retn", "npad", "nop", "bt"}
CALL_KILLS = ("a", "c", "d") + (("r8", "r9", "r10", "r11") if X64 else ())


def signed(t):
    """An immediate or displacement of a bdiff key as a signed number; None when it is masked."""
    if t == "":
        return 0
    try:
        v = int(t, 0)
    except ValueError:
        return None
    return v - (1 << 32) if 0x80000000 <= v < 1 << 32 else v


def step_of(x):
    """(family, amount) of an instruction that moves a pointer by a constant (`add r, 32`, `inc r`, `lea r, [r+8]`)."""
    if not x.ops or x.ops[0].kind != "r":
        return None
    f = fam(x.ops[0].reg)
    if x.mn in ("inc", "dec") and len(x.ops) == 1:
        return f, 1 if x.mn == "inc" else -1
    if x.mn in ("add", "sub") and len(x.ops) == 2 and x.ops[1].kind == "i":
        return f, signed(x.ops[1].text) * (1 if x.mn == "add" else -1)
    if x.mn == "lea" and x.ops[1].regs == (x.ops[0].reg,) and signed(x.ops[1].disp) is not None:
        return f, signed(x.ops[1].disp)
    return None


def writes(x):
    """The register families an instruction gives a new value (a constant step is not one: step_of)."""
    if x.mn == "call":
        return CALL_KILLS
    if x.mn.startswith("rep") or re.fullmatch(r"(movs|stos|lods|scas|cmps)[bwd]", x.mn) and not x.ops:
        return ("si", "di", "c", "a")
    if x.mn in ("cdq", "cqo", "cwde") or x.mn in ("mul", "div", "idiv") or x.mn == "imul" and len(x.ops) == 1:
        return ("a", "d")
    if x.mn == "xchg":
        return tuple(fam(o.reg) for o in x.ops if o.kind == "r")
    if x.mn in _NO_WRITE or is_jump(x.mn) or not x.ops or x.ops[0].kind != "r":
        return ()
    return (fam(x.ops[0].reg),)


class Stretch:
    """A register from one definition to the next, in listing order: `at` the defining instruction (-1: the entry),
    `steps` [(index, amount)]."""
    __slots__ = ("fam", "at", "steps")

    def __init__(self, f, at):
        self.fam, self.at, self.steps = f, at, []

    def start(self, S, until):
        """(kind, offset) of the pointer at instruction `until`: kind says what it was made from (ptr: another
        register, sum: two of them, frame: a local's address, addr: a masked address, home: a reload from the frame,
        else the instruction), offset the constant added to that (None when masked)."""
        kind, off = "entry", 0
        if self.at >= 0:
            x = S[self.at]
            kind = x.mn
            if x.mn == "lea":
                o = x.ops[1]
                kind = "frame" if is_frame(o, S.frame_reg) else "ptr" if len(o.regs) == 1 and "*" not in o.regs[0] \
                    else "sum"
                off = signed(o.disp)
                if off is None:
                    kind = "addr"
            elif x.mn == "mov" and len(x.ops) == 2:
                o = x.ops[1]
                if o.kind == "r":
                    kind = "ptr"
                elif o.kind == "t" or o.kind == "i":
                    kind, off = "addr", None
                elif is_frame(o, S.frame_reg):
                    kind = "home"
            elif x.mn == "add":
                kind = "sum"
        if off is not None:
            off += sum(n for k, n in self.steps if k < until)
        return kind, off


def stretches(S):
    """(uses {(instruction, operand index): Stretch} of the memory operands with one unscaled base register that is
    not the frame's, regs {(instruction, operand index): Stretch} of the register operands read by cmp and mov,
    every Stretch)."""
    cur, uses, regs, every = {}, {}, {}, []

    def new(f, at):
        cur[f] = Stretch(f, at)
        every.append(cur[f])
        return cur[f]

    def get(f):
        return cur[f] if f in cur else new(f, -1)
    for k, x in enumerate(S):
        st = step_of(x)
        for q, o in enumerate(x.ops):
            if o.kind == "m" and not (x.mn == "lea" and st):
                base = [r for r in o.regs if "*" not in r]
                if len(base) == 1 and not is_frame(o, S.frame_reg) and signed(o.disp) is not None:
                    uses[(k, q)] = get(fam(base[0]))
            elif o.kind == "r" and (x.mn == "cmp" or x.mn == "mov" and q == 1):
                regs[(k, q)] = get(fam(o.reg))
        if st:
            get(st[0]).steps.append((k, st[1]))
        else:
            for f in writes(x):
                new(f, k)
    return uses, regs, every


def with_disp(o, n):
    """The text of memory operand o with displacement n."""
    return o.size + "[%s%s]" % ("+".join(o.regs), "%+d" % n if n else "")


def rekey(S, k, q, text, mn=None):
    x = S[k]
    key = list(x.key)
    key[q + 1] = text
    if mn:
        key[0] = mn
    y = Ins(tuple(key), x.va)
    y.target, y.block = x.target, x.block
    y.mid, y.coarse = shapes(y, S.frame_reg)
    S[k] = y


def unbias(A, B):
    """(B with every biased pointer's displacements and start rewritten to the original's, notes, absorbed A
    indices, absorbed B indices).

    A biased pointer: every displacement off one base register in one stretch (from its definition to the next)
    differs from the original's by the same N, and the pointer starts N bytes further along, so each access reaches the
    same address. The start must show it (`lea ebx, [esi+16]` for `lea ebp, [esi+8]`, an `add r, 8` more in front);
    where it cannot (a masked global's address, a local whose own frame offset may differ), a loop pointer (the same
    constant step on both sides) with two or more different displacements is enough. Displacements that differ while
    the pointer starts at the same place are a member offset, and stay one."""
    def disps(S):
        return collections.Counter(o.disp for x in S for o in x.ops if o.kind == "m" and not is_frame(o, S.frame_reg))
    if disps(A) == disps(B):
        return B, [], set(), set()
    (ua, ra, alla), (ub, rb, _allb) = stretches(A), stretches(B)
    pairs = []
    sm = seqmatch.SequenceMatcher(None, [x.coarse for x in A], [x.coarse for x in B], autojunk=False)
    for m in sm.get_matching_blocks():
        pairs += [(m.a + t, m.b + t) for t in range(m.size)]
    amap = dict(pairs)
    groups = {}
    for i, j in pairs:
        for q in range(len(A[i].ops)):
            sa, sb = ua.get((i, q)), ub.get((j, q))
            if sa and sb:
                groups.setdefault((id(sa), id(sb)), (sa, sb, []))[2].append((i, j, q))
    found, late = [], []

    def split(st, first):       # its steps in front of the first use (the start), and the loop's own after it
        return [k for k, _ in st.steps if k < first], sorted(n for k, n in st.steps if k >= first)
    for sa, sb, us in groups.values():
        ds = {signed(A[i].ops[q].disp) - signed(B[j].ops[q].disp) for i, j, q in us}
        if len(ds) != 1 or not any(ds):
            continue
        n = ds.pop()
        fa, fb = min(u[0] for u in us), min(u[1] for u in us)
        (prea, loopa), (preb, loopb) = split(sa, fa), split(sb, fb)
        if loopa != loopb:
            continue
        (ka, oa), (kb, ob) = sa.start(A, fa), sb.start(B, fb)
        seen = len({A[i].ops[q].disp for i, j, q in us})
        shown = ka == kb and oa is not None and ob is not None and ob - oa == n
        loop = bool(loopa) and seen > 1
        g = (sa, sb, us, n, prea, preb, loopa)
        if ka == kb and (shown and (ka != "frame" or loop or seen > 1) or ka in ("frame", "addr") and loop):
            found.append((g, shown))
        elif ka == kb and ka in ("home", "ptr"):
            late.append(g)
    # a biased pointer reloaded from its home, or copied: the same shift, no start of its own to see
    for g in late:
        sa, sb, n = g[0], g[1], g[3]
        x, y = A[sa.at], B[sb.at]
        for (h, _s) in list(found):
            same = (h[0].fam, h[1].fam) == ((sa.fam, sb.fam) if x.ops[1].kind == "m" else
                                            (fam(x.ops[1].regs[0]), fam(y.ops[1].regs[0])) if x.ops[1].regs and
                                            y.ops[1].regs else (fam(x.ops[1].reg or ""), fam(y.ops[1].reg or "")))
            if h[3] == n and same and sa.start(A, sa.at)[1] == sb.start(B, sb.at)[1]:
                found.append((g, None))
                break
    if not found:
        return B, [], set(), set()
    out = Side(B)
    out.frame_reg, out.frame, out.listing = B.frame_reg, B.frame, B.listing
    notes, gone_a, gone_b = [], set(), set()

    def same_start(sa, sb, prea, preb):
        """Rewrite the draft's start of the pointer to the original's."""
        x, y = (A[sa.at], out[sb.at]) if sa.at >= 0 and sb.at >= 0 else (None, None)
        if x and x.mn == y.mn == "lea" and signed(x.ops[1].disp) is not None and signed(y.ops[1].disp) is not None:
            rekey(out, sb.at, 1, with_disp(y.ops[1], signed(x.ops[1].disp)))
        elif x and x.mn == "mov" and y.mn == "lea" and x.ops[1].kind == "r":
            rekey(out, sb.at, 1, y.ops[1].regs[0], "mov")
        elif x and x.mn == "lea" and y.mn == "mov" and y.ops[1].kind == "r":
            rekey(out, sb.at, 1, "[%s%+d]" % (y.ops[1].reg, signed(x.ops[1].disp)), "lea")
        rest = set(preb)
        for k in prea:
            j = amap.get(k)
            if j in rest:
                rest.discard(j)
                if len(A[k].ops) == len(out[j].ops) == 2 and out[j].ops[1].kind == "i":
                    rekey(out, j, 1, A[k].ops[1].text)
            else:
                gone_a.add(k)
        gone_b.update(rest)
    at = lambda S, k: ("0x%x" % S[k].va) if S[k].va is not None else "instruction %d" % k
    for (sa, sb, us, n, prea, preb, loop), shown in found:
        for i, j, q in us:
            rekey(out, j, q, with_disp(out[j].ops[q], signed(A[i].ops[q].disp)))
        if shown is not None:
            same_start(sa, sb, prea, preb)
        reg = [next(o for o in S[k].ops[q].regs if "*" not in o) for S, k, q in ((A, us[0][0], us[0][2]),
                                                                                 (B, us[0][1], us[0][2]))]
        if not loop:                # a loop pointer reloaded from its home before the step
            loop = [m for st in alla if st.fam == sa.fam and st.at > sa.at and st.steps and
                    st.start(A, st.at)[0] == "home" for _k, m in st.steps][:1]
        ex = list(dict.fromkeys("%s/%s" % (A[i].ops[q].disp or "0", B[j].ops[q].disp or "0") for i, j, q in us))
        notes.append((len(us), "biased pointer: %s in the original, %s in the draft, starts %d byte(s) further %s in the "
                               "draft; every displacement off it shifts with it (%s)%s%s" % (
                                   reg[0], reg[1], abs(n), "along" if n > 0 else "back", ", ".join(ex[:4]),
                                   "; a loop pointer, step %d" % loop[0] if loop else "",
                                   "" if shown is not False else "; its start is masked or a frame slot: not compared"),
                      (at(A, us[0][0]), at(B, us[0][1]))))
    # the loop's end pointer moves with it: `cmp ebx, edi` where edi was made the same N bytes further along
    byid = {(id(g[0]), id(g[1])): g[3] for g, _s in found}
    for i, j in pairs:
        if A[i].mn != "cmp" or not all((k, q) in r for k, r in ((i, ra), (j, rb)) for q in (0, 1)):
            continue
        for q in (0, 1):
            n = byid.get((id(ra[(i, q)]), id(rb[(j, q)])))
            sa, sb = ra[(i, 1 - q)], rb[(j, 1 - q)]
            (ka, oa), (kb, ob) = sa.start(A, i), sb.start(B, j)
            if n and ka == kb and oa is not None and ob is not None and ob - oa == n:
                same_start(sa, sb, [k for k, _ in sa.steps if k < i], [k for k, _ in sb.steps if k < j])
    # one line per finding: the same pointer biased the same way in several stretches (a reload, a second loop) is one
    # note with every place, the first use of each stretch on both sides
    merged = {}
    for n, text, where in notes:
        m = merged.setdefault(text, [0, []])
        m[0] += n
        m[1].append(where)
    notes = [(n, "%s; first use at %s" % (text, ", ".join("%s (original) / %s (draft)" % w for w in ws[:4]) +
                                          (" and %d more stretch(es)" % (len(ws) - 4) if len(ws) > 4 else "")))
             for text, (n, ws) in merged.items()]
    return out, notes, gone_a, gone_b


# ---- the census and the extra / missing instructions ----

def call_form(x):
    if not x.ops:
        return "call"
    o = x.ops[0]
    if o.kind == "t":
        return "direct" if o.text == "T" else "[global]"
    if o.kind == "r":
        return "call reg"
    if o.kind == "m":
        if not o.regs:
            return "[global]"
        return "[reg+%s]" % (o.disp or "0")
    return "other"


def census(S, skip=()):
    return collections.Counter(call_form(x) for k, x in enumerate(S) if x.mn == "call" and k not in skip)


def dup_tail(S, idx):
    """The indices of idx that are a copy of a tail found elsewhere on side S: a run of 2+ instructions ending in
    ret / jmp whose mid shapes occur again at another place of S (one side copied the tail, the other jumps to it)."""
    out = set()
    idx = sorted(idx)
    runs, cur = [], []
    for k in idx:
        if cur and k != cur[-1] + 1:
            runs.append(cur)
            cur = []
        cur.append(k)
    if cur:
        runs.append(cur)
    mids = [x.mid for x in S]
    for r in runs:
        # the tail part of the run: from some start to its last ret / jmp
        ends = [k for k in r if S[k].mn in ("ret", "retn", "jmp")]
        if not ends:
            continue
        e = ends[-1]
        for s in r:
            if e - s + 1 < 2:
                break
            seq = mids[s:e + 1]
            n = len(seq)
            if any(mids[p:p + n] == seq for p in range(len(mids) - n + 1) if not s <= p <= e):
                out.update(range(s, e + 1))
                break
    return out


# ---- the verdict ----

ORDER = ["structure", "calls", "tail-merge", "saved-set", "x87-fxch", "count", "values", "frame-size",
         "block-order", "motion", "issue-order", "operand-order", "slots", "registers", "pad"]


def classify(A, B):
    """{'class', 'sub', 'components': {class: count}, 'detail': [...], 'regs': ..., 'n': (len A, len B)}."""
    res = dict(n=[len(A), len(B)], components={}, detail=[], sub=None)
    if [x.key for x in A] == [x.key for x in B] and [x.target for x in A] == [x.target for x in B]:
        res["class"] = "match"
        return res
    B, biased, gone_a, gone_b = unbias(A, B)
    pairs, miss, extra = align(A, B)
    if miss and collections.Counter(A[i].mid for i in miss) != collections.Counter(B[j].mid for j in extra) and \
            collections.Counter(A[i].coarse for i in miss) == collections.Counter(B[j].coarse for j in extra):
        # nothing is on one side only: `[r], [r+4]` against `[r+4], [r+8]` paired its `[r+4]`s and left the ends over.
        # Aligned without the displacements, when that leaves nothing but moved instructions
        p2, m2, e2 = align(A, B, coarse=True)
        if collections.Counter(A[i].mid for i in m2) == collections.Counter(B[j].mid for j in e2):
            pairs, miss, extra = p2, m2, e2
    comp, det = collections.Counter(), collections.defaultdict(list)
    # `mov r, X; add r, Y` here and `mov r, Y; add r, X` there with X and Y of different shapes (a register and a
    # memory operand): the two loads of a commutative op, unmatched by shape
    loadswap = 0
    ms, es = set(miss), set(extra)
    for i in sorted(miss):
        if i + 1 not in ms or A[i].mn not in LOADS or not (A[i + 1].mn in COMMUTATIVE or A[i + 1].mn in CMPS):
            continue
        a, a2 = A[i], A[i + 1]
        if len(a.omid) == 2 and (len(a2.omid) != 2 or a2.omid[0] != a.omid[0]):
            continue
        for j in sorted(es):
            if j + 1 in es and B[j].mn == a.mn and B[j + 1].mn == a2.mn and B[j].omid[-1:] == a2.omid[-1:] and \
                    B[j + 1].omid[-1:] == a.omid[-1:] and a.omid[-1:] != a2.omid[-1:]:
                ms -= {i, i + 1}
                es -= {j, j + 1}
                loadswap += 2
                break
    if loadswap:
        miss, extra = sorted(ms), sorted(es)
    # moved: the same mid shape extra on one side and missing on the other
    left = collections.defaultdict(list)
    for i in miss:
        left[A[i].mid].append(i)
    moved, rest_extra = [], []
    for j in extra:
        if left[B[j].mid]:
            moved.append((left[B[j].mid].pop(0), j))
        else:
            rest_extra.append(j)
    rest_miss = sorted(i for v in left.values() for i in v if i not in gone_a)
    rest_extra = [j for j in rest_extra if j not in gone_b]
    unmatched = len(rest_miss) + len(rest_extra)
    big = max(len(A), len(B), 1)
    small = min(len(A), len(B))
    if unmatched > 0.4 * big or len(pairs) < 0.5 * small:
        res.update({"class": "structure"})
        if unmatched > 0.4 * big:
            res["detail"].append("%d instructions on one side only, %.0f%% of the longer side's %d (over 40%%; original %d, "
                                 "draft %d)" % (unmatched, 100.0 * unmatched / big, big, len(A), len(B)))
        else:
            res["detail"].append(
                "only %d instructions paired in order, %.0f%% of the shorter side's %d (under half; original %d, draft %d): "
                "%d stand elsewhere on the other side, %d are on one side only. Blocks in another order do this too%s" % (
                    len(pairs), 100.0 * len(pairs) / small, small, len(A), len(B), len(moved), unmatched,
                    ": --by-case compares a switch case by case" if any(is_table_jump(S) for S in (A, B)) else ""))
        res["components"] = {"structure": unmatched}
        return res
    # every biased pointer counts; the lines name at most three, those with the most displacement sites, and none
    # with one site alone when another has several (one displacement that differs is a weak sign of a bias)
    biased = sorted(biased, key=lambda t: -t[0])
    named = [t for t in biased if t[0] >= 2 or biased[0][0] < 2][:3]
    for n, text in biased:
        comp["values"] += n
    for n, text in named:
        det["values"].append("%s [%d displacement site(s)]" % (text, n))
    if len(biased) > len(named):
        det["values"].append("%d more biased-pointer candidate(s) with fewer sites (%s) not listed" % (
            len(biased) - len(named), ", ".join(str(t[0]) for t in biased if t not in named)))
    bias_n = comp["values"]
    # where the code around a jump target lies: the number of aligned pairs in front of it. The same count on both
    # sides is the same place, whatever instruction comes first there (issued first in its block, or moved across)
    pi, pj = sorted(p[0] for p in pairs), sorted(p[1] for p in pairs)

    def same_place(ta, tb):
        return bisect.bisect_left(pi, ta) == bisect.bisect_left(pj, tb)
    # instruction count: what the extra / missing instructions are
    if rest_miss or rest_extra:
        tm_a, tm_b = dup_tail(A, rest_miss), dup_tail(B, rest_extra)
        lone_a = [i for i in rest_miss if i not in tm_a]
        lone_b = [j for j in rest_extra if j not in tm_b]
        if tm_a or tm_b:
            # the other side's jmp to the shared tail
            jm_a = [i for i in lone_a if A[i].mn == "jmp"]
            jm_b = [j for j in lone_b if B[j].mn == "jmp"]
            comp["tail-merge"] += len(tm_a) + len(tm_b)
            det["tail-merge"].append("a tail of %d instruction(s) copied in the %s" % (
                len(tm_a) or len(tm_b), "original" if tm_a else "draft"))
            lone_a = [i for i in lone_a if i not in jm_a[:1]]
            lone_b = [j for j in lone_b if j not in jm_b[:1]]
        ca, cb = census(A, set(tm_a)), census(B, set(tm_b))
        if ca != cb:
            d = {f: cb[f] - ca[f] for f in sorted(set(ca) | set(cb)) if ca[f] != cb[f]}
            comp["calls"] += sum(abs(v) for v in d.values())
            det["calls"].append("call forms (draft minus original): " +
                                ", ".join("%s %+d" % kv for kv in d.items()))
        if A.walked and B.walked:
            met = [[k for k in lone if S[k].mn == "jmp" and S[k].ops and S[k].ops[0].kind == "t"]
                   for S, lone in ((A, lone_a), (B, lone_b))]
            if met[0] or met[1]:
                comp["block-order"] += len(met[0]) + len(met[1])
                det["block-order"].append("code reached from two places in another order: %d / %d" % tuple(map(len, met)))
                lone_a, lone_b = [k for k in lone_a if k not in met[0]], [k for k in lone_b if k not in met[1]]
        mm = collections.Counter(A[i].mn for i in lone_a)
        me = collections.Counter(B[j].mn for j in lone_b)
        allm = set(mm) | set(me)
        if allm:
            def saved_pp(S, idx):
                return all(S[k].mn in ("push", "pop") and S[k].ops and S[k].ops[0].kind == "r" and
                           fam(S[k].ops[0].reg) in SAVED for k in idx)
            if allm == {"npad"}:
                comp["pad"] += sum(mm.values()) + sum(me.values())
                det["pad"].append("alignment pad: original %d, draft %d" % (mm["npad"], me["npad"]))
            elif allm == {"fxch"}:
                comp["x87-fxch"] += sum(mm.values()) + sum(me.values())
                det["x87-fxch"].append("fxch: original %d, draft %d" % (mm["fxch"], me["fxch"]))
            elif saved_pp(A, lone_a) and saved_pp(B, lone_b):
                comp["saved-set"] += len(lone_a) + len(lone_b)
                regs = sorted({A[k].ops[0].reg for k in lone_a} | {B[k].ops[0].reg for k in lone_b})
                det["saved-set"].append("push/pop of %s on one side only" % ", ".join(regs))
            else:
                npad = mm.pop("npad", 0) + me.pop("npad", 0)
                if npad:
                    comp["pad"] += npad
                def reg0(x, r):
                    return len(x.ops) > 0 and x.ops[0].kind == "r" and fam(x.ops[0].reg) == r
                # two shapes with a declaration behind them, not an edit of the function's body
                for S, lone, who, other in ((A, lone_a, "the original", "the draft"), (B, lone_b, "the draft", "the original")):
                    for k in lone:
                        nx = [S[q] for q in range(k + 1, min(k + 6, len(S)))]
                        if S[k].mn == "mov" and reg0(S[k], "c") and len(S[k].ops) == 2 and S[k].ops[1].kind == "r":
                            # only pushes between it and a DIRECT call (a virtual call's ecx is a register choice), and
                            # the other side calls as often without it (not a loop one side unrolled)
                            O_ = B if S is A else A
                            for q, x in enumerate(nx):
                                if x.mn == "call":
                                    # the other side's same call (k-th call of each side) with ecx written since
                                    # its previous call loads it too, only earlier: issue order, not a declaration
                                    cs_, co_ = ([z for z, y in enumerate(T) if y.mn == "call"] for T in (S, O_))
                                    early = False
                                    if len(cs_) == len(co_):
                                        p_ = co_[cs_.index(k + 1 + q)]
                                        z = p_ - 1
                                        while z >= 0 and O_[z].mn != "call":
                                            early = early or (O_[z].mn in ("mov", "lea", "pop", "xor") and reg0(O_[z], "c"))
                                            z -= 1
                                    if x.ops and x.ops[0].kind == "t" and len(cs_) == len(co_) and not early:
                                        det["count"].append(
                                            "only %s loads ecx (`mov ecx, %s`) right before the direct call%s: there the "
                                            "callee is a member function (thiscall, also one that never reads `this`); "
                                            "%s declares it without `this`. Check the callee; a declaration fix (it "
                                            "changes the callee's symbol)" % (
                                                who, S[k].ops[1].text, " at 0x%x" % S[k + 1 + q].va if S[k + 1 + q].va else "",
                                                other))
                                    break
                                if x.mn != "push":
                                    break
                        if S[k].mn == "xor" and len(S[k].ops) == 2 and reg0(S[k], "d") and S[k].ops[1].kind == "r" and \
                                fam(S[k].ops[1].reg) == "d" and any(x.mn == "or" and len(x.ops) == 2 and x.ops[1].kind == "r"
                                                                    and fam(x.ops[1].reg) == "d" for x in nx[:2]):
                            det["count"].append(
                                "only %s has `xor edx, edx` + `or REG, edx` after a mask: a test of a 64-bit value "
                                "(the high half is zero after the mask); %s reads that field as 32 bits" % (who, other))
                comp["count"] += sum(mm.values()) + sum(me.values())
                det["count"].append("original only: %s; draft only: %s" % (
                    " ".join("%s%s" % (m, "" if n == 1 else "x%d" % n) for m, n in sorted(mm.items())) or "-",
                    " ".join("%s%s" % (m, "" if n == 1 else "x%d" % n) for m, n in sorted(me.items())) or "-"))
    # moved instructions: inside their block, or across a block boundary
    if moved:
        sp = sorted(pairs, key=lambda p: p[1])
        js = [j for _, j in sp]
        for i, j in moved:
            k = bisect.bisect_left(js, j)
            near = [sp[q][0] for q in (k - 1, k) if 0 <= q < len(sp)]
            # the alignment may keep the instruction and call the branch moved (`mov ecx, edi; jne` against `jne; mov
            # ecx, edi`): a jcc to the same place that only crossed one or two plain instructions stayed, they moved
            over = [p for p in pairs if (p[0] < i) != (p[1] < j)]
            if is_jcc(A[i].mn) and A[i].mn == B[j].mn and 0 < len(over) <= 2 and None not in (
                    A[i].target, B[j].target) and same_place(A[i].target, B[j].target) and not any(
                    is_jump(A[p[0]].mn) or A[p[0]].mn in ("ret", "retn", "call", "cmp", "test") for p in over):
                comp["motion"] += len(over)
                det["motion"] += ["%s %s" % (A[p[0]].mn, ", ".join(o.text for o in A[p[0]].ops)) for p in over]
            elif is_jump(A[i].mn) or A[i].mn in ("ret", "retn"):
                comp["block-order"] += 1
                det["block-order"].append("%s moved" % A[i].mn)
            elif any(A[n].block == A[i].block for n in near):
                comp["issue-order"] += 1
                if len(det["issue-order"]) < 4:
                    det["issue-order"].append("%s %s" % (A[i].mn, ", ".join(o.text for o in A[i].ops)))
            else:
                comp["motion"] += 1
                if len(det["motion"]) < 4:
                    det["motion"].append("%s %s" % (A[i].mn, ", ".join(o.text for o in A[i].ops)))
    if loadswap:
        comp["operand-order"] += loadswap
        det["operand-order"].append("commute-loads: a register and a memory operand loaded the other way round")
    # the aligned pairs
    swaps = load_swaps(pairs, A, B)
    subs = collections.Counter()
    tags = [pair_diff(A[i], B[j], A, B, A.frame_reg, B.frame_reg) for i, j in pairs]
    # aligned pairs that only look different: two instructions of one shape exchanged inside a block (`mov [esp+8],
    # eax; mov [esp+12], ecx` issued the other way round) pair up position by position; their exact keys are the
    # same multiset on both sides
    cross = collections.defaultdict(list)
    vpairs, members, crossed, argdiff = [], [], set(), []
    pos_of = dict(pairs)
    allsubs = collections.Counter(d for tg in tags for t, d in tg if t == "reg")
    k = 0
    while k < len(pairs):
        if not tags[k]:
            k += 1
            continue
        e = k
        while e + 1 < len(pairs) and tags[e + 1] and A[pairs[e + 1][0]].block == A[pairs[k][0]].block and \
                pairs[e + 1][0] == pairs[e][0] + 1 and pairs[e + 1][1] == pairs[e][1] + 1 and e + 1 - k < 8:
            e += 1
        for s0 in range(k, e):
            for s1 in range(e, s0, -1):
                ka = sorted(A[pairs[q][0]].key for q in range(s0, s1 + 1))
                kb = sorted(B[pairs[q][1]].key for q in range(s0, s1 + 1))
                own = collections.Counter(d for q in range(s0, s1 + 1) for t, d in tags[q] if t == "reg")
                plain = all(t == "reg" for q in range(s0, s1 + 1) for t, _ in tags[q])
                if plain and own and all(allsubs[d] > own[d] for d in own):
                    continue                # the registers of two values exchanged, as elsewhere: a rename
                if ka == kb and not any(is_jump(A[pairs[q][0]].mn) for q in range(s0, s1 + 1)):
                    for q in range(s0, s1 + 1):
                        tags[q] = [("moved", None)] if A[pairs[q][0]].key != B[pairs[q][1]].key else []
                    break
        k = e + 1
    for k in range(len(pairs)):
        for t, d in tags[k]:
            if t == "reg":
                subs[d] += 1
    # two loads that trade places only through registers other instructions rename the same way (`movss xmm0, [ebx];
    # comiss xmm0, [edi]` against [edi] / [ebx] when ebx and edi trade values) are a rename, not operand order
    for k in sorted(swaps):
        own = collections.Counter(d for t, d in tags[k] if t == "reg")
        if own and all(subs[d] > own[d] for d in own):
            swaps.pop(k)
    # two register operands the other way round: a reversed operand order, or the two values' registers exchanged
    # (`cmp esi, edi` against `cmp edi, esi` when esi and edi trade values). Reversed when the jcc after the compare is
    # mirrored, or when no other instruction renames the two registers into each other
    def renamed_before(k, x, y):
        return any(dd in ((x, y), (y, x)) for kk in range(max(0, k - 12), k) for tt, dd in tags[kk] if tt == "reg")
    for k in sorted(swaps):     # two register sources: reversed unless the two were renamed where they were made
        if k in swaps and swaps[k] and A[pairs[k][0]].ops[-1].kind == "r" and \
                A[pairs[k + 1 if k + 1 < len(pairs) else k][0]].ops[-1].kind == "r":
            x, y = A[pairs[k][0]].ops[-1].reg, A[pairs[k + 1][0]].ops[-1].reg
            if renamed_before(k, x, y):
                swaps.pop(k, None)
                swaps.pop(k + 1, None)
    def readers(k):
        """The pairs behind compare k that read its flags: conditional instructions up to the next compare."""
        for kk in range(k + 1, min(k + 9, len(pairs))):
            if A[pairs[kk][0]].mn in CMPS:
                return
            if cond(A[pairs[kk][0]].mn):
                yield kk

    def compare_of(k):
        """The pair of the compare whose flags pair k reads, or None."""
        return next((kk for kk in range(k - 1, max(-1, k - 9), -1) if A[pairs[kk][0]].mn in CMPS), None)
    for k in range(len(pairs)):
        for q, (t, d) in enumerate(tags[k]):
            if t == "sib":
                if renamed_before(k, d[1], d[2]) or renamed_before(len(pairs), d[1], d[2]) and \
                        subs[(d[1], d[2])] + subs[(d[2], d[1])] >= 4:
                    tags[k][q] = ("reg", (d[1], d[2]))
                    tags[k].append(("reg", (d[2], d[1])))
                    subs[(d[1], d[2])] += 1
                    subs[(d[2], d[1])] += 1
                else:
                    tags[k][q] = ("sib", d[0])
                continue
            if t != "reverse":
                continue
            mn, x, y = d
            nxt = [tt for kk in readers(k) for tt, _ in tags[kk]]
            if mn in CMPS and "jcc-mirror" in nxt:
                tags[k][q] = ("cmp-reverse", mn)
            elif (mn in CMPS or mn in COMMUTATIVE) and not renamed_before(k, x, y):
                # renamed values were renamed where they were made, before the compare / op: none of the
                # dozen instructions before it reads x as y or y as x
                tags[k][q] = ("cmp-reverse" if mn in CMPS else "commute", mn)
            else:
                tags[k][q] = ("reg", (x, y))
                tags[k].append(("reg", (y, x)))
                subs[(x, y)] += 1
                subs[(y, x)] += 1
    for k in range(len(pairs)):
        for q, (t, d) in enumerate(tags[k]):
            if t == "jcc-mirror":
                c = compare_of(k)
                prev = [tt for tt, _ in tags[c]] if c is not None else []
                if not ("cmp-reverse" in prev or c is not None and "cmp-loads" in (swaps.get(c), swaps.get(c - 1))):
                    tags[k][q] = ("jcc-other", d)
    inverted = []
    for k, (i, j) in enumerate(pairs):
        a, b = A[i], B[j]
        if k in swaps:
            comp["operand-order"] += 1
            det["operand-order"].append("%s: the two operands loaded the other way round" % swaps[k])
            continue
        for t, d in tags[k]:
            if t == "reg":
                pass
            elif t == "moved":
                comp["issue-order"] += 1
                if len(det["issue-order"]) < 4:
                    det["issue-order"].append("%s %s" % (a.mn, ", ".join(o.text for o in a.ops)))
            elif t == "slot":
                cross["slots"].append(tuple(d))
                comp["slots"] += 1
                if len(det["slots"]) < 4:
                    det["slots"].append("%s -> %s" % d)
            elif t == "frame":
                comp["frame-size"] += 1
                det["frame-size"].append("%s -> %s" % d)
            elif t == "value" and a.mn == "mov" and i < 20 and i + 1 < len(A) and A[i + 1].mn == "call" and \
                    len(a.ops) == 2 and a.ops[0].reg == "eax" and a.ops[1].kind == "i" and a.ops[1].text == A.frame \
                    and b.ops[1].text == B.frame:
                comp["frame-size"] += 1         # mov eax, N; call __chkstk: the prologue's frame size
                det["frame-size"].append("%s -> %s (through the stack probe, `mov eax, N; call __chkstk`)" % (
                    A.frame, B.frame))
            elif t == "value":
                cross["values"].append(tuple(d.split()[0].split("/")))
                if len(cross["values"][-1]) == 2:
                    vpairs.append((k,) + cross["values"][-1])
                comp["values"] += 1
                if len(det["values"]) < 4:
                    det["values"].append("%s %s" % (a.mn, d))
            elif t == "args":
                # an argument pop is the instruction after its call; an `add esp, K` in front of the epilogue is the
                # frame's release, whatever K is (the EH record's 12 bytes, an alloca probe's size are in it)
                if i and j and A[i - 1].mn == "call" and B[j - 1].mn == "call" and not epilogue_follows(A, i) and \
                        not epilogue_follows(B, j) and same_call(A, B, i - 1, j - 1, pos_of):
                    argdiff.append((a.va, b.va, d[0], d[1], ("0x%x" % A[i - 1].va) if A[i - 1].va is not None else "?"))
                elif i and j and A[i - 1].mn == "call" and B[j - 1].mn == "call" and not epilogue_follows(A, i) \
                        and not epilogue_follows(B, j):
                    comp["calls"] += 1          # two different call sites paired: no finding about either
                    if not any(x.startswith("the pops after") for x in det["calls"]):
                        det["calls"].append("the pops after two different calls were paired (%s / %s): not compared" % (
                            "0x%x" % a.va if a.va is not None else "?", "0x%x" % b.va if b.va is not None else "?"))
                elif epilogue_follows(A, i) or epilogue_follows(B, j):
                    comp["frame-size"] += 1
                    det["frame-size"].append("%s -> %s (the epilogue's release)" % d)
                else:
                    comp["values"] += 1
                    if len(det["values"]) < 4:
                        det["values"].append("%s esp %s/%s" % ((a.mn,) + tuple(d)))
            elif t == "member":
                members.append(dict(k=k, i=i, j=j, t=(k, a.va, b.va, a.mn, b.mn) + tuple(d)))
            elif t == "choice":
                comp["count"] += 1
                det["count"].append("instruction choice %s" % d)
            elif t in ("commute", "cmp-reverse", "sib", "x87-reverse"):
                comp["operand-order"] += 1
                det["operand-order"].append("%s %s" % (t, d))
            elif t == "jcc-invert":
                comp["block-order"] += 1
                det["block-order"].append("inverted %s %s" % ("branch" if a.mn[0] == "j" else "condition", d))
                inverted.append((a.mn, b.mn, i))
            elif t == "jcc-mirror":
                comp["operand-order"] += 1
                det["operand-order"].append("compare reversed, %s mirrored %s" % (
                    "jcc" if a.mn[0] == "j" else "condition", d))
            elif t == "jcc-other" and a.mn[0] != "j":
                comp["values"] += 1
                det["values"].append("%s (%s, no compare reversed)" % (d, cond_diff(cond(a.mn)[1], cond(b.mn)[1])))
            elif t == "jcc-other":
                comp["block-order"] += 1
                det["block-order"].append("mirrored branch %s with no compare reversed before it" % d)
        if a.target is not None and b.target is not None and a.mn == b.mn and not same_place(a.target, b.target):
            comp["block-order"] += 1
            det["block-order"].append("%s to another place" % a.mn)
    # two aligned pairs of one block whose values cross (here [ecx+0x10] then [ecx+0x14], there the other way): the
    # operands of a commutative op (fld a; fmul b against fld b; fmul a) or two instructions issued the other way round
    if vpairs and not any("inverted" in x for x in det.get("block-order", [])):
        byv = collections.defaultdict(list)
        for k, u, v in vpairs:
            byv[(u, v)].append(k)
        done = set()
        for k, u, v in vpairs:
            if k in done:
                continue
            mate = next((q for q in byv.get((v, u), []) if q not in done and q != k and
                         A[pairs[q][0]].block == A[pairs[k][0]].block), None)
            if mate is None:
                continue
            done.update((k, mate))
            crossed.update((k, mate))
            arith = {A[pairs[q][0]].mn for q in (k, mate)} & COMMUTATIVE
            c = "operand-order" if arith or {A[pairs[q][0]].mn for q in (k, mate)} & {"fld", "fild"} else "issue-order"
            comp["values"] -= 2
            comp[c] += 2
            det[c].append("%s / %s exchanged (%s)" % (u, v, "commute-loads" if c == "operand-order" else "moved"))
        if comp.get("values", 0) <= 0:
            comp.pop("values", None)
            det.pop("values", None)
    # another member at a paired site: usually a wrong field in the source. A line of its own, first in `values`
    members = [m for m in members if m["k"] not in crossed]
    try:                                # one unmatched instruction on each side of the same gap (movsx / movzx)
        nxt_a, nxt_b = {}, {}
        pa_, pb_ = sorted(i for i, _ in pairs), sorted(j for _, j in pairs)
        b_of = dict(pairs)
        gap = collections.defaultdict(lambda: ([], []))
        for i in miss:
            q = bisect.bisect_left(pa_, i)
            gap[b_of[pa_[q]] if q < len(pa_) else -1][0].append(i)
        for j in extra:
            q = bisect.bisect_left(pb_, j)
            gap[pb_[q] if q < len(pb_) else -1][1].append(j)
        for ia_, jb_ in gap.values():
            if len(ia_) == 1 and len(jb_) == 1 and A[ia_[0]].mn[:3] == B[jb_[0]].mn[:3]:
                x_, y_ = A[ia_[0]], B[jb_[0]]
                for _t, d in member_tag(x_, y_, A.frame_reg, B.frame_reg):
                    members.append(dict(k=-1, i=ia_[0], j=jb_[0], t=(-1, x_.va, y_.va, x_.mn, y_.mn) + tuple(d)))
    except Exception:
        pass
    # only what no other finding explains (member_real): a false line here costs the reader the most
    shifts = {int(v) for _n, text in biased for v in re.findall(r"starts (\d+) byte", text)}
    recur = collections.Counter()
    for m in members:
        oa_, ob_ = _mem_op(A[m["i"]], A.frame_reg), _mem_op(B[m["j"]], B.frame_reg)
        if oa_ is not None and ob_ is not None:
            recur[(_dnum(oa_.disp), _dnum(ob_.disp))] += 1
    pos_ = dict(pairs)
    for m in members:
        if m["k"] < 0:                  # (an unmatched pair in one gap: its neighbours are each other's pairs)
            pos_[m["i"]] = m["j"]
    members = [m["t"] for m in members if member_real(m, A, B, pos_, shifts, recur)]
    members.sort(key=lambda m: (m[1] is None, m[1] or 0))
    if members:
        h = lambda v: "0x%x" % v if v is not None else "?"
        hx = lambda t: re.sub(r"(?<![\w.])(\d{2,})(?![\w.])", lambda m_: hex(int(m_.group(1))), t)
        members = [m[:5] + (hx(m[5]), hx(m[6])) for m in members]
        other = sum(1 for m in members if m[3] != m[4] and m[0] >= 0)
        comp["values"] = comp.get("values", 0) + other        # (a pair with another opcode was counted `count` only)
        member_line = ("another member at %d paired site(s), original / draft: %s%s. The same instruction "
                             "through the same pointer with another displacement is usually a wrong field in the "
                             "source (the neighbouring member, a struct laid out 4 or 8 bytes off from there on); "
                             "check these before any motion or register difference" % (
                                 len(members), "; ".join("%s `%s%s` / %s `%s%s`" % (
                                     h(m[1]), m[3] + " " if m[3] != m[4] else "", m[5], h(m[2]),
                                     m[4] + " " if m[3] != m[4] else "", m[6]) for m in members[:6]),
                                 "; .. (%d more)" % (len(members) - 6) if len(members) > 6 else ""))
    # a frame size difference moves every slot above it: one cause
    if comp.get("frame-size") and comp.get("slots"):
        det["frame-size"].append("%d slot displacement(s) differ with it" % comp.pop("slots"))
        det.pop("slots", None)
    # an inverted branch reorders blocks: the moved instructions are its consequence, and so are aligned pairs
    # whose values cross (24/26 here, 26/24 there: two arms' instructions paired with each other)
    if comp.get("block-order") and any("inverted" in x for x in det["block-order"]):
        for c in ("values", "slots"):
            vs = collections.Counter(cross[c])
            if comp.get(c) and vs and all(vs[(q[1], q[0])] for q in vs if len(q) == 2):
                det["block-order"].append("%d %s pair(s) of the exchanged arms" % (comp.pop(c), c))
                det.pop(c, None)
        for c in ("issue-order", "motion"):
            if comp.get(c):
                det["block-order"].append("%d moved instruction(s) (%s) with it" % (comp.pop(c), c))
                det.pop(c, None)
    # an inverted branch (cmov, setcc) and nothing else: the arms were not exchanged, so the draft does the opposite
    # thing. That is a wrong condition in the source, not a block order. (Two registers traded around a cmov exchange
    # its arms; two arms of one shape, `push A; call T` both, may have been exchanged unseen: still a block order.)
    def arms_alike(S, k):
        def arm(q):
            return [S[x].mid for x in range(q, len(S)) if S[x].block == S[q].block and not is_jump(S[x].mn)] \
                if q is not None and q < len(S) else []
        return S[k].mn[0] == "j" and bool(arm(k + 1)) and arm(k + 1) == arm(S[k].target)
    if inverted and not any(arms_alike(A, i) for _x, _y, i in inverted) and not (moved or rest_miss or rest_extra or loadswap) and set(comp) == {"block-order"} and comp["block-order"] == len(inverted) and not (
            subs and any(x[0] != "j" for x, _y, _i in inverted)):
        comp["values"] = comp.pop("block-order")
        det["values"] = ["%s/%s (the opposite condition with the same blocks: %s against %s)" % (
            x, y, CC_WORDS.get(cond(x)[1], cond(x)[1]), CC_WORDS.get(cond(y)[1], cond(y)[1])) for x, y, _i in inverted[:4]]
        det.pop("block-order")
    # registers
    if subs:
        diff = [p for p in subs if fam(p[0]) != fam(p[1])]
        fd = {fam(r) for p in diff for r in p}
        if not diff:
            sub = "mixed"
        elif all(f.startswith("st(") for f in fd):
            sub = "x87"
        elif all(f.startswith("xmm") for f in fd):
            sub = "xmm"
        elif fd <= SAVED:
            sub = "callee-saved"
        elif fd <= SCRATCH:
            sub = "scratch"
        else:
            sub = "mixed"
        comp["registers"] += sum(subs.values())
        res["regs"] = sub
        res["reg_pairs"] = ["%s->%s x%d" % (p[0], p[1], n) for p, n in subs.most_common(6)]
        det["registers"].append("%s: %s" % (sub, ", ".join(res["reg_pairs"])))
    if not comp:
        comp["block-order"] += 1
        det["block-order"].append("only jump targets or encodings differ")
    res["components"] = {c: comp[c] for c in ORDER if comp.get(c)}
    cls = next(c for c in ORDER if comp.get(c))
    res["class"] = cls
    if cls == "registers":
        res["sub"] = res["regs"]
    elif cls == "operand-order":
        res["sub"] = operand_sub(det["operand-order"])
    elif cls == "values" and bias_n and comp["values"] == bias_n:
        res["sub"] = "biased-pointer"
    res["detail"] = ["%s: %s" % (c, "; ".join(det[c][:4])) for c in ORDER if comp.get(c) and det.get(c)]
    try:
        eh_ = eh_line(A, B)
    except Exception:
        eh_ = None
    if eh_:
        res["detail"].insert(0, eh_)
    if argdiff:                         # another number of pushed argument bytes at a call: a calling convention
        num = lambda t: int(t, 0) if re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)", t) else 0
        h = lambda v: "0x%x" % v if v is not None else "?"
        more = sum(1 for m in argdiff if num(m[3]) > num(m[2]))
        who = "the draft pushes more" if more * 2 >= len(argdiff) else "the original pushes more"
        res["detail"].insert(0, "calls (arguments): %d call(s) pop another number of argument bytes (%s; this is not "
                             "the frame's size, which is the prologue's): %s. One argument more or fewer on the stack "
                             "at a call to the same function means the other side passes it in a register: a custom "
                             "calling convention, which only a whole-program build makes (/GL + /LTCG: a callee with "
                             "its first argument in eax, a dead parameter dropped). Derive under it: `c2ltcg.py`, "
                             "`c2force.py SRC --func F --asm-vs ORIG.s --ltcg -- FLAGS`; each callee's convention read "
                             "from the original: `ltcgstub.py callees EXE VA`" % (
                                 len(argdiff), who, "; ".join(
                                     "after the call at %s: add esp, %s at %s / add esp, %s at %s" % (
                                         m[4], m[2], h(m[0]), m[3], h(m[1])) for m in argdiff[:4])))
        comp["calls"] = comp.get("calls", 0) + len(argdiff)
    if members:                         # a line of its own, before the classes' lines
        res["detail"].insert(0, "values (member): " + member_line)
    return res


def operand_sub(d):
    t = " ".join(d)
    if "sib" in t:
        return "sib"
    if "x87-reverse" in t or "fadd" in t or "fmul" in t:
        return "x87"
    if "cmp" in t or "jcc" in t:
        return "compare"
    return "commutative"


# ---- next step ----

def next_step(res, ctx):
    """The c2scope command line to run next for a verdict (AGENTS.md "Which tool for which symptom"), with `--c2 BUILD`
    after the tool's name on a build other than the default."""
    cmd = _next_step(res, ctx)
    import c2build
    if cmd and c2build.table() is not None:
        cmd = with_build(cmd, c2build.cli_name())
        cmd += "   [compiler: `--c2 %s` on every tool named here, or C2_BUILD=%s in the environment]" % (
            c2build.cli_name(), c2build.cli_name())
    return cmd


def with_build(cmd, build):
    """Every `uv run tools/NAME.py` command of a next-step text with `--c2 BUILD` after the tool's name (the tools take
    it anywhere on the line); a `--c2 BUILD` placeholder becomes the build; a command that names a build is left."""
    cmd = cmd.replace("--c2 BUILD", "--c2 " + build)
    parts = re.split(r"(uv run tools/\w+\.py)", cmd)
    out = [parts[0]]
    for k in range(1, len(parts), 2):
        rest = parts[k + 1] if k + 1 < len(parts) else ""
        out.append(parts[k] + ("" if re.search(r"(?<!\S)--c2 ", rest) else " --c2 " + build) + rest)
    return "".join(out)


def _next_step(res, ctx):
    S, F, O, FL = ctx.get("src") or "SRC", ctx.get("func") or "F", ctx.get("orig") or "orig.s", ctx.get("flags") or "FLAGS"
    D = ctx.get("draft") or "my.s"
    D = "my.s" if D.lower().endswith((".obj", ".o")) else D        # callform reads listings
    O = "orig.s" if O.lower().endswith((".obj", ".o")) else O
    u = "uv run tools/"
    cls, sub = res["class"], res.get("sub")
    import c2build
    ncolor_x86 = c2build.table() is not None and c2build.name().startswith("17.00") and not X64
    if X64:
        hooks = c2build.get("hooks") or {}
        has_ncol = "ncol" in hooks
        has_symkeys = "symkeys" in hooks
        if has_ncol and has_symkeys:
            x64 = {
                "registers": "%sc2ncol.py %s --func %s --why -- %s   (then ncolsim.py whatif)" % (u, S, F, FL),
                "operand-order": "%saddrwhy.py %s --func %s --asm-vs %s -- %s" % (u, S, F, O, FL),
                "issue-order": "%sc2sched_x64.py %s --func %s --ready -- %s" % (u, S, F, FL),
                "slots": "%sc2force.py %s --func %s --image EXE --va VA --size N -- %s   (slot lines: which element "
                         "goes where)" % (u, S, F, FL),
            }
            if cls in x64 and not (cls == "operand-order" and sub != "sib"):
                return x64[cls]
        else:
            partial_x64 = {
                "registers": ("%sc2ncol.py %s --func %s --why -- %s   (then ncolsim.py whatif)" % (u, S, F, FL)
                              if has_ncol else
                              "%sc2trace.py il %s --func %s --at @NColor@4,@Encode@4 -- %s   (c2ncol is not ported to "
                              "this build)" % (u, S, F, FL)),
                "issue-order": ("%sc2sched_x64.py %s --func %s --ready -- %s" % (u, S, F, FL)
                                if c2build.get("probes") or c2build.name() in ("19.29.30159-x64", "19.38.33145-x64") else
                                "%sc2trace.py il %s --func %s --at @Schedule@8,@Encode@4 -- %s   (c2sched_x64 is not "
                                "ported to this build)" % (u, S, F, FL)),
                "slots": ("%sc2slots.py %s --func %s -- %s" % (u, S, F, FL)
                          if "slots" in hooks else
                          "%sc2trace.py il %s --func %s --at @NColor@4,@Encode@4 -- %s   (c2slots is not ported to "
                          "this build)" % (u, S, F, FL)),
                "frame-size": "%sc2trace.py il %s --func %s --at @NColor@4,@Encode@4 -- %s" % (u, S, F, FL),
                "tail-merge": "%sc2trace.py il %s --func %s --at @FgDoLateFlowOpts@8,@Encode@4 -- %s" % (u, S, F, FL),
                "block-order": "%sc2trace.py il %s --func %s --at @FgCodeMotion@4,@Encode@4 -- %s" % (u, S, F, FL),
                "operand-order": ("%saddrwhy.py %s --func %s --asm-vs %s -- %s" % (u, S, F, O, FL)
                                  if has_ncol and sub == "sib" else
                                  "%sc2trace.py il %s --func %s --at @Lower@4,@NColor@4 -- %s   (symkeys is not ported "
                                  "to this build)" % (u, S, F, FL)),
                "motion": "%sc2trace.py il %s --func %s --diff @Lower@4,@Schedule@8 -- %s" % (u, S, F, FL),
                "saved-set": "%sicount.py %s --func %s --asm-vs %s -- %s" % (u, S, F, O, FL),
            }
            if cls in partial_x64:
                return partial_x64[cls]
    if ncolor_x86 and cls == "registers":      # cl 17.00 x86 runs NColor: regs / scratch / rasim do not apply
        return "%sc2ncol.py %s --func %s --why -- %s   (then ncolsim.py why / whatif)" % (u, S, F, FL)
    if cls == "values" and sub == "biased-pointer":
        # which access a loop pointer starts at follows the order the loop body reads the fields in (loopopt.md 4)
        fams = "swap,reread,subst,alias,unalias"
        if not any("a loop pointer" in d for d in res["detail"]):
            return "%srwsweep.py %s --func %s --asm-vs %s --families %s -- %s" % (u, S, F, O, fams, FL)
        return "%sc2trace.py il %s --func %s --at @LoptStrengthReduce@12,@LoptFindInductionVariables@4," \
               "@LoptEliminateInductionVariables@8 -- %s   (the loop's pointers before and after they are merged into " \
               "one: loopopt.md 4; then the order the body reads the fields in: rwsweep.py --families %s)" % (
                   u, S, F, FL, fams)
    hint = "   (a scratch register differs too: where a moved instruction needs it, the pick decided the order; start " \
           "with c2trace.py scratch --why)" if cls == "issue-order" and res.get("regs") == "scratch" else ""
    table = {
        "match": "",
        "structure": "%slift.py %s --func %s --asm-vs %s -- %s   (what the original computes; judge.py --listing "
                     "for equivalence; a draft much longer or shorter with the same logic: %scallset.py %s %s --func F, "
                     "which callees one side expands inline; no source yet, or the draft is another function: "
                     "%sil2c_lift.py lift BINARY VA --size N --c2 BUILD writes a first C++ draft from the binary, "
                     "start there)" % (u, S, F, O, FL, u, O, D, u),
        "calls": "%scallset.py %s %s --func F  (per callee: calls in the original / in the draft, which side expands it "
                 "inline); dispatch forms: %scallform.py %s %s --targets" % (u, O, D, u, O, D),
        "tail-merge": "%sc2trace.py merges %s --func %s --pairs -- %s   (then c2force --derive flow)" % (u, S, F, FL),
        "saved-set": "%sicount.py %s --func %s --asm-vs %s -- %s   (one saved register more or fewer: "
                     "c2trace.py regs)" % (u, S, F, O, FL),
        "x87-fxch": "%ssymkeys.py sites %s --func %s -- %s   (x87 operand order; icount's flags: line for "
                    "/fp:fast; a sum whose terms come in an order no spelling of ONE expression gives: accumulate in "
                    "separate statements, `d = y*y; d += z*z; d += x*x;`, first the term the original computes first)"
                    % (u, S, F, FL),
        "count": "%sicount.py %s --func %s --asm-vs %s -- %s" % (u, S, F, O, FL),
        "values": "%slift.py %s --func %s --asm-vs %s -- %s   (a constant, member offset or type: the "
                  "declaration)" % (u, S, F, O, FL),
        "frame-size": "%sslotwant.py %s --func %s --asm-vs %s -- %s" % (u, S, F, O, FL),
        "block-order": "%sc2trace.py merges %s --func %s -- %s   (layout.md; rwsweep --families cflow for an "
                       "inverted branch)" % (u, S, F, FL),
        "motion": "%sc2trace.py il %s --func %s --diff @Globregs@4,@Color@4 -- %s   (which pass moved it)"
                  % (u, S, F, FL),
        "issue-order": "%sschedwant.py %s --func %s --asm-vs %s -- %s" % (u, S, F, O, FL) + hint +
                       "   (no answer there: the variant search, %srwsweep.py %s --func %s --asm-vs %s -- %s; your own "
                       "spellings: tsweep.py with {{a<|>b}})" % (u, S, F, O, FL),
        "slots": "%sc2trace.py slots %s --func %s --orig %s -- %s   (a local stored once before a branch and addressed "
                 "in every arm: one declaration at the head of each arm, slots.md rule 3)" % (u, S, F, O, FL),
        "pad": "%sc2trace.py loopheads %s --func %s --orig %s -- %s" % (u, S, F, O, FL),
    }
    if cls == "operand-order":
        if sub == "sib":
            return "%saddrwhy.py %s --func %s --asm-vs %s -- %s" % (u, S, F, O, FL)
        if sub == "compare":
            return "%srwsweep.py %s --func %s --asm-vs %s --families cmp -- %s   (symkeys.py sites for the " \
                   "compare's key)" % (u, S, F, O, FL)
        return "%ssymkeys.py sites %s --func %s -- %s   (then symkeys.py levers)" % (u, S, F, FL)
    if cls == "registers":
        if sub == "scratch":
            return "%sc2trace.py scratch %s --func %s --why -- %s" % (u, S, F, FL)
        if sub == "x87":
            return "%sc2trace.py regs %s --func %s --export snap.json -- %s; then rasim check snap.json " \
                   "--predict" % (u, S, F, FL)
        return "%sc2trace.py regmap %s --func %s --asm-vs %s --all -- %s   (then rasim want; regs --why A,B for " \
               "two swapped callee-saved values)" % (u, S, F, O, FL)
    return table.get(cls, "")


# ---- reading ----

class Img:
    """A PE image: read(va, n) -> bytes."""

    def __init__(self, path):
        import pefile
        pe = pefile.PE(path, fast_load=True)
        import pemem
        self.mem, self.base = pemem.mapped(pe), pe.OPTIONAL_HEADER.ImageBase

    def read(self, v, n):
        return self.mem[max(0, v - self.base):max(0, v - self.base + n)]


def parse_cold(text):
    """[(va, size)] of `VA:SIZE[,VA:SIZE ..]`: where the original's cold parts lie."""
    out = []
    for x in (text or "").replace(",", " ").split():
        m = re.fullmatch(r"(?:0x)?([0-9a-fA-F]+):(0x[0-9a-fA-F]+|\d+)", x)
        if not m:
            raise SystemExit("neartriage: --cold wants VA:SIZE[,VA:SIZE ..], not %s" % x)
        out.append((int(m.group(1), 16), int(m.group(2), 0)))
    return out


def read_orig(path=None, image=None, va=None, size=None, func=None, cold=()):
    if image:
        import capstone, c2judge
        img = Img(image)
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if X64 else capstone.CS_MODE_32)
        text = c2judge.orig_listing(img, md, dict(va=va, size=size, cold=list(cold)), X64)
        fd, tmp = tempfile.mkstemp(suffix=".s")
        with os.fdopen(fd, "w") as f:
            f.write(text)
        try:
            return tsweep._orig_instrs(tmp)
        finally:
            os.unlink(tmp)
    return read_draft(path, func)[0]


LINE_COMMENT = re.compile(r"[ \t]+;(?![ \t]*->).*$", re.M)


def read_s(path):
    """tsweep._orig_instrs of a `VA mnemonic operands` listing, without the comments another tool appended to its
    lines (`00d68771 fld dword ptr [0x1470f1c]   ; = 2f`): read as operand text they made the line another
    instruction than its twin. A `; -> SYMBOL` comment (the name of a relocated field) stays."""
    try:
        text = open(path, errors="replace").read()
    except OSError:
        return tsweep._orig_instrs(path)
    clean = LINE_COMMENT.sub("", text)
    if clean == text:
        return tsweep._orig_instrs(path)
    fd, tmp = tempfile.mkstemp(suffix=".s")
    with os.fdopen(fd, "w") as f:
        f.write(clean)
    try:
        return tsweep._orig_instrs(tmp)
    finally:
        os.unlink(tmp)


def cut_tables(lst):
    """A linear disassembly whose jump tables tsweep could not take out (their addresses are not the rows': the offset
    form `+0xOFF`, or a table jump whose field is not relocated) still has the tables' bytes decoded as instructions
    (`add byte ptr [eax], al`, `xchg`, `out`): every count and region would read them. Cut here by position: cl puts a
    function's tables behind its code, 4-aligned, after an instruction nothing falls through; the table is the last
    such place that leaves room for the entries the bounds check lets through (to the end when there is no check).
    Returns the note, or None when nothing was cut. Rows behind the entries (a byte index table, fill) go too unless a
    jump of the function lands there (a cold part)."""
    import jumptables
    addrs = getattr(lst, "addrs", None)
    if X64 or not addrs or len(addrs) != len(lst) or getattr(lst, "listing", False) or getattr(lst, "relocs", False) \
            or getattr(lst, "jt", None) or getattr(lst, "dropped", None):
        return None
    rows = [(v,) + tuple(x) for v, x in zip(addrs, lst)]
    us = [u for u in jumptables.uses(rows, False) if u.jt is not None]
    if not us:
        return None
    lo, hi = addrs[0], addrs[-1]
    offs = lo < 0x1000 and any(u.jt > hi + 0x1000 for u in us)         # rows from 0, tables at image addresses
    us = [u for u in us if offs or u.jt < 0x1000 and not lo <= u.jt <= hi]  # or a field no relocation filled in
    if not us:
        return None                             # the tables lie at the rows' own addresses (tsweep read them), or
        #                                         the jump goes through a table of another place (function pointers)
    last = max(u.row for u in us)
    need = 4 * max((u.n or 1) for u in us)
    tg = set()
    for v, mn, ops in rows:
        t = jumptables.number(ops.lstrip("+")) if jumptables.is_jump(mn) else None
        if t is not None:
            tg.add(t)
    end = addrs[-1] + 1
    cand = [k for k in range(last + 1, len(rows)) if addrs[k] % 4 == addrs[0] % 4 and
            (jumptables.ends(rows[k - 1][1]) or jumptables.is_fill(*rows[k - 1][1:])) and end - addrs[k] >= need
            and addrs[k] not in tg]
    if not cand:
        return None
    k0 = cand[-1]
    stop = next((k for k in range(k0 + 1, len(rows)) if addrs[k] in tg and addrs[k] >= addrs[k0] + need), len(rows))
    keep = list(range(k0)) + list(range(stop, len(rows)))
    while keep and keep[-1] < k0 and jumptables.is_fill(*rows[keep[-1]][1:]) and keep[-1] + 1 == k0:
        k0 -= 1
        keep.remove(k0)
    n = len(rows) - len(keep)
    dec = getattr(lst, "decoded", None)
    lst[:] = [lst[k] for k in keep]
    lst.addrs = [addrs[k] for k in keep]
    if dec is not None and len(dec) == len(rows):
        lst.decoded = [dec[k] for k in keep]
    lst.dropped = ("%d row(s) from %#x on are read as the function's jump table(s), not as instructions (placed by "
                   "position: the table's address in the `jmp` is not one of the listing's; `#table ADDR T1 T2 ..` "
                   "lines say it exactly)" % (n, addrs[k0]))
    return lst.dropped


PROC = re.compile(r"^(\S+)[ \t]+PROC\b", re.M)


def is_listing(path):
    with open(path, errors="replace") as f:
        head = f.read(1 << 16)
    return bool(PROC.search(head)) or path.endswith((".asm", ".cod"))


def named_after(names, va):
    """The function named after the original's address: FUN_<va> first (a class or a helper may carry it too)."""
    hit = [n for n in names if ("%08x" % va) in n.lower() or ("%x" % va) in n.lower()]
    return next((n for n in hit if re.search(r"FUN_0*%x(?![0-9a-f])" % va, n, re.I)), hit[0] if hit else None)


def pick_func(path, func, va=None):
    """The PROC to read: --func, else the one named after the original's address, else the largest."""
    if func:
        return func
    text = open(path, errors="replace").read()
    names = PROC.findall(text)
    names = [n for n in names if not re.search(r"\$\d*$|^__ehhandler|^__unwindfunclet", n)]
    if va:
        hit = named_after(names, va)
        if hit:
            return hit
    best, size = None, -1
    for n in names:
        i = text.index(n + " ") if (n + " ") in text else text.index(n)
        e = text.find("ENDP", i)
        if e - i > size:
            best, size = n, e - i
    return best


def read_obj(path, func=None, va=None, osize=None, strict=False):
    """(listing_instrs-like result, symbol) of one function of a COFF object: its bytes decoded with capstone, the
    fields under a relocation masked as they are in a /FAsc listing. Jump tables are left out (kept in
    `jt` / `bt`), and so is the fill after the last instruction. A split function's cold part (coff.Object.cold: another
    section) follows the hot part."""
    import capstone, coff
    from c2trace import anon_ns, func_pat
    ob = coff.Object(path)
    if ob.arch != ("x64" if X64 else "x86"):
        raise SystemExit("neartriage: %s is an %s object: pass --c2 of an %s build" % (path, ob.arch, ob.arch))
    names = [f[0] for f in ob.functions]
    if func:
        pat = anon_ns(func_pat(func))
        name = next((n for n in names if anon_ns(n) == pat), None) or next((n for n in names if pat in anon_ns(n)), None)
        if name is None:
            raise SystemExit("neartriage: no function %s in %s (it has: %s)" % (func, path, ", ".join(names[:8]) or "none"))
    elif not names:
        raise SystemExit("neartriage: %s defines no function" % path)
    else:
        name = va and named_after(names, va)
        picked = None
        if not name and strict and len(names) > 1:
            # several functions and none asked for: the one whose size is clearly nearest the original's, said; else
            # none (the largest was taken before, silently: another function compared, 0.6% in place)
            by = sorted(ob.functions, key=lambda f: (abs(f[3] - osize) if osize else -f[3], f[0]))
            d0 = abs(by[0][3] - osize) if osize else None
            d1 = abs(by[1][3] - osize) if osize else None
            if osize and d0 <= 0.15 * osize and d1 >= 3 * d0 + 16:
                name = by[0][0]
                picked = ("draft function %s (%d bytes) picked from the %d functions of %s: the nearest to the "
                          "original's size (about %d bytes; the next nearest, %s, has %d). --func NAME picks another" % (
                              name, by[0][3], len(names), os.path.basename(path), osize, by[1][0], by[1][3]))
            else:
                raise SystemExit(
                    "neartriage: %s defines %d functions and none is clearly the original's (%s): give --func NAME. "
                    "Nearest in size first:\n%s%s" % (
                        path, len(names), "about %d bytes" % osize if osize else "its size is not known",
                        "\n".join("  %6d bytes  %s" % (f[3], f[0]) for f in by[:20]),
                        "\n  .. (%d more)" % (len(by) - 20) if len(by) > 20 else ""))
        name = name or max(ob.functions, key=lambda f: f[3])[0]
    _n, si, start, size = next(f for f in ob.functions if f[0] == name)
    cold, warn = ob.cold(name)
    parts, base = [(si, start, start + size, 0)], (size + 15) & ~15     # (section, start, end, our address of its start)
    for cs, lo, hi in cold:
        parts.append((cs, lo, hi, base))
        base = (base + hi - lo + 15) & ~15

    def ours(ts, to):
        return next((b + to - lo for s, lo, hi, b in parts if s == ts and lo <= to < hi), None)
    rel, word = {}, set()                       # our address of each relocated field -> its target's, None outside
    relname = {}                                # ... -> its symbol (tsweep's addend check: Instrs.symat)
    for s, lo, hi, b in parts:
        for r in ob.sections[s]["relocs"]:
            if lo <= r[0] < hi:
                rel[b + r[0] - lo] = ours(*ob.target(s, r))
                relname[b + r[0] - lo] = ob.names.get(r[1]) if isinstance(ob.names, dict) else ob.names[r[1]]
                if r[2] in ((3,) if X64 else (6,)):         # ADDR32NB / DIR32: what a table entry has
                    word.add(b + r[0] - lo)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if X64 else capstone.CS_MODE_32)
    md.detail = True
    out = tsweep.Instrs()
    out.decoded, out.addrs, out.relocs = [], [], True
    out.symat = None if X64 else {}
    out.notes = ["%s: warning: %s" % (os.path.basename(path), w) for w in warn]
    if not func and locals().get("picked"):
        out.notes.insert(0, picked)
    heads, bytetabs = set(), set()              # code addresses jumped to; other tables' addresses
    for s, lo, hi, b in parts:
        code, at, end = ob.sections[s]["data"][lo:hi], b, b + hi - lo
        if b and out.cold is None:
            out.cold = len(out.decoded)
        while at < end:
            raw = code[at - b:at - b + 16]
            if at in word or at in bytetabs and at not in heads:
                # a table: entries, then a byte index table up to the next place the code jumps to (the cold part cl's
                # `counts` puts behind it), or to the end
                while at in word:
                    if rel[at] is not None:
                        out.jt[at] = rel[at]
                        heads.add(rel[at])
                    at += 4
                nxt = min([t for t in heads | word if at <= t < end] or [end])
                out.bt.update((q, code[q - b]) for q in range(at, nxt))
                at = nxt
                continue
            x = next(md.disasm(raw, at, 1), None)
            if raw[:1] == b"\xeb" and raw[2:6] == b"WL  " and at + 2 + raw[1] < end:
                n = 2 + raw[1]                  # an SDK region marker (`jmp` over "WL  " data): data, as in tsweep
                out.decoded.append(("db", code[at - b:at - b + n].hex(), False, False))
                out.addrs.append(at)
                at += n
                continue
            if x is None:                       # not an instruction (data the source put in the code)
                out.decoded.append(("db", raw[:1].hex(), False, False))
                out.addrs.append(at)
                at += 1
                continue
            ops, imm, mem = x.op_str, False, False
            if x.disp_size and at + x.disp_offset in rel:
                mem = True
                t = rel[at + x.disp_offset]
                if t is not None and t >= at:
                    out.tabref[len(out.decoded)] = t
                    if "*4" not in ops or not any(w >= t for w in word):    # (a dword table starts at its entries: one
                        bytetabs.add(t)                                     # indexed from 1 has its base before them)
            jump = x.mnemonic.startswith(("j", "loop"))
            if x.imm_size and at + x.imm_offset in rel:
                imm = True
                if jump:                        # into another part, or a tail jump: outside, not the next instruction
                    t = rel[at + x.imm_offset]
                    ops = "0xffffff0" if t is None else "0x%x" % t
            if jump and ops.startswith("0x"):
                heads.add(int(ops, 16))
            if out.symat is not None and (imm or mem):          # data fields under a named symbol (no section's)
                n = [relname.get(at + o) if on else None for on, o in (
                    (imm and not jump and x.mnemonic != "call", x.imm_offset), (mem, x.disp_offset))]
                n = tuple(None if not w or w.startswith(".") else w for w in n)
                if n != (None, None):
                    out.symat[at] = n
            out.decoded.append((x.mnemonic, ops, imm, mem))
            out.addrs.append(at)
            at += x.size
    while out.decoded and out.decoded[-1][0] in ("int3", "nop"):
        out.decoded.pop(), out.addrs.pop()
    # a long pad is a `jmp` over the padding (cl's npad 5 and more): one pad, as tsweep reads it in an orig.s
    dec, pad = out.decoded, ("npad", ())
    for i in range(len(dec) - 1):
        x = tsweep._num(dec[i][1]) if dec[i][0] == "jmp" and dec[i][1].startswith("0x") else 0
        k = i + 1
        while k < len(dec) and out.addrs[k] < x and (tsweep._key(dec[k][:2]) == pad or dec[k][0] == "jmp"):
            k += 1
        if k > i + 1 and tsweep._key(dec[i + 1][:2]) == pad and k < len(dec) and out.addrs[k] == x:
            dec[i:k] = [("npad", "", False, False)] * (k - i)
    out.extend(d[:2] for d in dec)
    return out, name


def obj_listing(path, func=None):
    """(lines, symbol): one function of a COFF object in the orig.s form, `VA mnemonic operands` (VA from 0, capstone
    syntax), with the symbol its relocation names in place of each relocated field: `call ?f@@YAHH@Z`,
    `mov eax, dword ptr [?g@@3HA]`, `push ??_C@_02..`, `movss xmm0, dword ptr [__real@3f800000]`. The hot part only, without
    the jump tables behind the code (a table jump names its table: `jmp dword ptr [eax*4 + $LN14]`)."""
    import capstone, coff
    lst, name = read_obj(path, func)
    ob = coff.Object(path)
    _n, si, start, size = next(f for f in ob.functions if f[0] == name)
    data = ob.sections[si]["data"]
    rel = {r[0] - start: ob.names[r[1]] for r in ob.sections[si]["relocs"] if start <= r[0] < start + size}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if X64 else capstone.CS_MODE_32)
    md.detail = True

    def put(ops, v, sym, rip=False):
        """ops with the number v (the field's addend) replaced by the symbol, plus the addend when it is not 0."""
        text = sym if not v or rip else "%s%s0x%x" % (sym, "+" if v > 0 else "-", abs(v))
        for t in (("0x%x" % v) if abs(v) > 9 else "%d" % v, "0x%x" % (v & 0xffffffff), "%d" % v):
            q = re.search(r"(?<![\w$@?])-?%s(?![\w])" % re.escape(t.lstrip("-")), ops)
            if q:
                neg = q.group(0).startswith("-") or ops[:q.start()].rstrip().endswith("-")
                pre = ops[:q.start()].rstrip()
                if neg and pre.endswith("-"):
                    pre = pre[:-1].rstrip() + " +"
                return (pre + " " + text + ops[q.end():]).replace("[ ", "[").replace("  ", " ")
        if ops.rstrip().endswith("]"):          # a zero displacement capstone does not print: `[eax*4]`
            return ops.rstrip()[:-1] + " + " + text + "]"
        return ops + " {%s}" % text
    lines, at, end = [], 0, size
    tables = sorted(set(lst.jt) | set(lst.bt))
    stop = min([t for t in tables if t < size] or [size])
    while at < stop:
        x = next(md.disasm(data[start + at:start + at + 16], at, 1), None)
        if x is None:
            lines.append("%08x db 0x%02x" % (at, data[start + at]))
            at += 1
            continue
        ops = x.op_str
        if x.imm_size and at + x.imm_offset in rel:
            sym = rel[at + x.imm_offset]
            if x.mnemonic == "call" or x.mnemonic.startswith(("j", "loop")):
                add = int.from_bytes(data[start + at + x.imm_offset:start + at + x.imm_offset + 4], "little", signed=True)
                ops = sym if not add else "%s%+d" % (sym, add)
            else:
                v = int.from_bytes(data[start + at + x.imm_offset:start + at + x.imm_offset + x.imm_size], "little",
                                   signed=True)
                ops = put(ops, v, sym)
        if x.disp_size and at + x.disp_offset in rel:
            v = int.from_bytes(data[start + at + x.disp_offset:start + at + x.disp_offset + x.disp_size], "little",
                               signed=True)
            ops = put(ops, v, rel[at + x.disp_offset], rip="rip" in ops)
        lines.append(("%08x %s %s" % (at, x.mnemonic, ops)).rstrip())
        at += x.size
    pad = re.compile(r"\S+ (?:int3|nop.*|lea (e\w\w), \[\1(?: \+ 0)?\]|mov (e\w\w), \2|lea esp, \[esp(?: \+ 0)?\])$")
    while lines and pad.match(lines[-1]):       # the fill between the last instruction and a jump table or the end
        lines.pop()
    return lines, name


def read_draft(path, func=None, va=None, osize=None, strict=False):
    import coff
    if coff.is_object(path):
        return read_obj(path, func, va, osize, strict)
    if is_listing(path):
        f = pick_func(path, func, va)
        lst = tsweep.listing_instrs(path, f)
        if getattr(lst, "decoded", None) is None:
            raise SystemExit("neartriage: %s has no code bytes (compile with /FAsc)" % path)
        for k, d in enumerate(lst.decoded):     # a tail jump: relocated, its bytes read as a jump to the next instruction
            if d[0] == "jmp" and re.fullmatch(r"(?:0x)?[0-9a-f]+", d[1]) and re.match(
                    r"(?!\$L|SHORT\b)[?@_A-Za-z$]", lst[k][1]):
                lst.decoded[k] = ("jmp", "0xffffff0") + tuple(d[2:])
        return lst, f
    lst = read_s(path)
    cut_tables(lst)
    return lst, func


INT_FLAGS = {"cmp", "test", "sub", "add", "and", "or", "xor", "dec", "inc", "neg", "sbb", "adc", "shl", "shr", "sar"}
SIGNED_CC, UNSIGNED_CC = {"l", "le", "g", "ge"}, {"b", "be", "a", "ae"}


def op_width(o):
    """8, 16, 32 or 64 of a register or memory operand, else None."""
    if o.kind == "r":
        w = width(o.reg)
        return int(w) if w.isdigit() else None
    return {"byte ptr ": 8, "word ptr ": 16, "dword ptr ": 32, "qword ptr ": 64}.get(o.size.lower()) if o.kind == "m" else None


def type_facts(S):
    """{fact: [Ins]} of one side: what its instructions say about the types of the values, no pairing needed."""
    out = collections.defaultdict(list)
    flags, stored, narrow = None, collections.defaultdict(set), {}
    for x in S:
        c = cond(x.mn)
        if c and flags == "int" and c[1] in SIGNED_CC | UNSIGNED_CC:
            out["signed branch" if c[1] in SIGNED_CC else "unsigned branch"].append(x)
        if x.mn in INT_FLAGS:
            flags = "int"
        elif x.mn in CMPS or x.mn in ("sahf", "call"):
            flags = "float"
        ws = [w for w in map(op_width, x.ops) if w]
        # a test with a mask is encoded as short as the mask allows, whatever the type
        if ws and x.mn in ("cmp", "test") and not (x.mn == "test" and x.ops[-1].kind == "i"):
            out["%d-bit compare" % min(ws)].append(x)
        if x.mn in ("movsx", "movzx", "movsxd") and len(x.ops) == 2:
            out["%s of %s bits" % (x.mn, op_width(x.ops[1]) or "?")].append(x)
        if x.mn in ("sar", "shr", "idiv", "div"):
            out[x.mn].append(x)
        for q, o in enumerate(x.ops):
            if o.kind == "m" and is_frame(o, S.frame_reg) and o.disp and len(o.regs) == 1:
                if q == 0 and x.mn == "mov":
                    stored[o.text.split("[")[1]].add(op_width(o))
                elif op_width(o) == 8 and x.mn in ("cmp", "mov", "movsx", "movzx", "test"):
                    narrow.setdefault(o.text.split("[")[1], x)
    for at, x in narrow.items():
        if stored.get(at) == {32}:
            out["dword local read as a byte"].append(x)
    return out


# (fact, its opposite): evidence when one goes up where the other goes down; both up or both down is more or less code
TYPE_PAIRS = [("8-bit compare", "32-bit compare"), ("16-bit compare", "32-bit compare"), ("8-bit compare", "16-bit compare"),
              ("signed branch", "unsigned branch"), ("sar", "shr"), ("idiv", "div"),
              ("movsx of 8 bits", "movzx of 8 bits"), ("movsx of 16 bits", "movzx of 16 bits")]
TYPE_ALONE = ["dword local read as a byte"]     # evidence when only one side has it at all


def type_evidence(A, B):
    """Texts for `value types:`: facts about widths and signedness in which the two sides differ, whichever class won."""
    a, b = type_facts(A), type_facts(B)
    n = lambda f: (len(a.get(f, ())), len(b.get(f, ())))

    def where(f):
        s, xs = ("original", a[f]) if len(a.get(f, ())) > len(b.get(f, ())) else ("draft", b[f])
        return "" if len(xs) > 3 else " (%s: %s)" % (s, "; ".join(
            ("%x " % x.va if x.va is not None and s == "original" else "") + x.mn + " " + ", ".join(o.text for o in x.ops) for x in xs))
    out = []
    for f, g in TYPE_PAIRS:
        (fa, fb), (ga, gb) = n(f), n(g)
        if (fa - fb) * (ga - gb) < 0:
            out.append("%s %d/%d, %s %d/%d%s" % (f, fa, fb, g, ga, gb, where(f) or where(g)))
    for f in TYPE_ALONE:
        fa, fb = n(f)
        if bool(fa) != bool(fb):
            out.append("%s %d/%d%s" % (f, fa, fb, where(f)))
    return out


# ---- regions: where a big function's real gaps are (--regions) ----

def masked(x):
    """An instruction with registers, frame displacements and jump / call targets masked, as the aligner reads it."""
    return ("%s %s" % (x.mid[0] if is_jcc(x.mn) or cond(x.mn) else x.mn, ", ".join(x.omid))).strip()


def region_cuts(S, cut="all", every=1):
    """The region index of each instruction of one side. A region ends after a call, a jump, a ret, a square root and
    a compare no conditional instruction follows (all); after a call or ret only (calls); after a jump, ret or such a
    compare only (branches). every=K keeps each K-th end."""
    out, r, n = [], 0, 0
    for i, x in enumerate(S):
        out.append(r)
        call = x.mn == "call"
        br = is_jump(x.mn) or x.mn in CMPS and not (i + 1 < len(S) and (is_jcc(S[i + 1].mn) or cond(S[i + 1].mn)))
        end = x.mn in ("ret", "retn") or (call if cut == "calls" else br if cut == "branches" else
                                          call or br or x.mn in ("fsqrt", "sqrtss", "sqrtsd", "sqrtps"))
        if end:
            n += 1
            if n % max(every, 1) == 0 or x.mn in ("ret", "retn"):
                r += 1
    return out


def pair_regions(ka, kb):
    """Pair two sequences of regions by content, in order: [(ia, ib)]. ka / kb: per region the tuple of its masked
    instructions. One global alignment (not a pairing in order, and not difflib, which is no LCS when bodies repeat):
    a pair scores the share of masked instructions the two regions have in common (1 when equal; under a half they
    are no counterparts), a region one side lacks is a gap, so the regions after it pair with their counterparts
    again. Long sequences are aligned in a band around the diagonal (the length difference + 120 regions)."""
    n, m = len(ka), len(kb)
    if not n or not m:
        return []
    ca = [collections.Counter(k) for k in ka]
    cb = [collections.Counter(k) for k in kb]
    ha, hb = [hash(k) for k in ka], [hash(k) for k in kb]
    band = None if n * m <= 250000 else abs(n - m) + 120
    NEG = -1e9
    prev = [0.0] * (m + 1)
    bt = [bytearray(m + 1) for _ in range(n + 1)]
    for i in range(1, n + 1):
        lo, hi = (1, m) if band is None else (max(1, i * m // n - band), min(m, i * m // n + band))
        row = [NEG] * (m + 1)
        row[lo - 1] = prev[lo - 1] if prev[lo - 1] > NEG / 2 else 0.0
        a, h, c, la = ka[i - 1], ha[i - 1], ca[i - 1], len(ka[i - 1])
        for j in range(lo, hi + 1):
            if h == hb[j - 1] and a == kb[j - 1]:
                v = 1.0
            else:
                q = max(la, len(kb[j - 1]))
                v = sum((c & cb[j - 1]).values()) / q if q else 1.0
            best, how = prev[j - 1] + v if v >= 0.5 else NEG, 0      # the diagonal first: ties pair
            if prev[j] > best:
                best, how = prev[j], 1
            if row[j - 1] > best:
                best, how = row[j - 1], 2
            row[j], bt[i][j] = best, how
        prev = row
    i, j, out = n, m, []
    while i > 0 and j > 0:
        how = bt[i][j]
        if how == 0:
            out.append((i - 1, j - 1))
            i, j = i - 1, j - 1
        elif how == 1:
            i -= 1
        else:
            j -= 1
    return out[::-1]


def regions(A, B, min_lines=3, cut="all", every=1):
    """Both sides cut into regions (region_cuts), the two region sequences paired by content (pair_regions), the
    instructions of each pair aligned inside the pair. {rows: one per region with something on one side only, hunks:
    the runs of min_lines or more differing lines, n: the original's regions, same: those with nothing on one side
    only}. A region of the draft without a counterpart is counted with the original's region before it."""
    import difflib
    where = lambda S, k: ("0x%x" % S[k].va) if 0 <= k < len(S) and S[k].va is not None else "#%d" % k
    reg_of, rb = region_cuts(A, cut, every), region_cuts(B, cut, every)
    nreg = (reg_of[-1] + 1) if reg_of else 0
    ia, ib = collections.defaultdict(list), collections.defaultdict(list)
    for i, q in enumerate(reg_of):
        ia[q].append(i)
    for j, q in enumerate(rb):
        ib[q].append(j)
    ma, mb = [masked(x) for x in A], [masked(x) for x in B]
    rp = pair_regions([tuple(ma[i] for i in ia[q]) for q in range(len(ia))],
                      [tuple(mb[j] for j in ib[q]) for q in range(len(ib))])
    b2a = {qb: qa for qa, qb in rp}
    pairs = []
    for qa, qb in rp:
        xa, xb = ia[qa], ib[qb]
        sm = difflib.SequenceMatcher(None, [ma[i] for i in xa], [mb[j] for j in xb], autojunk=False)
        for blk in sm.get_matching_blocks():
            pairs += [(xa[blk.a + k], xb[blk.b + k]) for k in range(blk.size)]
    # across the regions' borders: what stayed unpaired on both sides between two consecutive pairs is aligned once
    # more, whatever region it fell into (a region end one side has and the other lacks puts the same code into region
    # K here and K-1 there; two regions the pairing left without a partner that are one code). Taken when it pairs
    # 4 instructions more than the gap had paired (a lone pair inside a gap is realigned with it)
    pairs.sort()
    repaired, mono, lastj = 0, [], -1
    for i, j in pairs:                          # (in order on both sides: the gaps are then well defined)
        if j > lastj:
            mono.append((i, j))
            lastj = j
    if len(mono) == len(pairs) and pairs:
        ps = set(pairs)                         # the gaps lie between runs of 3 or more pairs in a row; a lone pair
        solid = [p_ for p_ in pairs if sum(     # inside a gap (one instruction that happened to match) is realigned
            (p_[0] + t, p_[1] + t) in ps for t in (-2, -1, 1, 2)) >= 2 and (
                ((p_[0] - 1, p_[1] - 1) in ps) or ((p_[0] + 1, p_[1] + 1) in ps))]
        out_, pi_, pj_, k_ = [], -1, -1, 0
        for i, j in solid + [(len(A), len(B))]:
            ga, gb = list(range(pi_ + 1, i)), list(range(pj_ + 1, j))
            old = []
            while k_ < len(pairs) and pairs[k_] < (i, j):
                if pairs[k_][0] > pi_:
                    old.append(pairs[k_])
                k_ += 1
            old = [p_ for p_ in old if pi_ < p_[0] < i]
            got = old
            if ga and gb and (len(old) < min(len(ga), len(gb))):
                sm = difflib.SequenceMatcher(None, [ma[x] for x in ga], [mb[y] for y in gb], autojunk=False)
                new = [(ga[blk.a + k], gb[blk.b + k]) for blk in sm.get_matching_blocks() for k in range(blk.size)]
                if len(new) >= len(old) + 4:
                    got = new
                    repaired += len(new) - len(old)
            out_ += got
            if i < len(A):
                out_.append((i, j))
            pi_, pj_ = i, j
        pairs = sorted(out_)
    pa, pb = {i for i, _ in pairs}, {j for _, j in pairs}
    miss = [i for i in range(len(A)) if i not in pa]
    extra = [j for j in range(len(B)) if j not in pb]
    breg, cur = [], 0
    for j in range(len(B)):
        cur = b2a.get(rb[j], cur)               # (a draft region without a counterpart: with the one before it)
        breg.append(cur)
    unpaired = [len(ia) - len(rp), len(ib) - len(rp)]
    # [a+b] against [b+a] (no scale): equal under the mask. Count them: each side's registers are followed through
    # the paired instructions' destinations, and a pair whose two address registers correspond crosswise is one
    m, swaps = {}, []
    for i, j in sorted(pairs):
        x, y = A[i], B[j]
        for ox, oy in zip(x.ops, y.ops):
            if ox.kind == "m" and oy.kind == "m" and len(ox.regs) == 2 and len(oy.regs) == 2 and \
                    not any("*" in r for r in ox.regs + oy.regs):
                (a1, a2), (b1, b2) = ox.regs, oy.regs
                if m.get(a1) == b2 and m.get(a2) == b1 and a1 != a2 and b1 != b2:
                    swaps.append((where(A, i), where(B, j), ox.text, oy.text))
        if x.ops and y.ops and x.ops[0].kind == "r" and y.ops[0].kind == "r" and x.mn not in ("cmp", "test", "push"):
            m[x.ops[0].reg] = y.ops[0].reg
    # moved blocks: a run of draft-only instructions that is the code of original-only runs elsewhere (a branch body
    # one side places at the loop's bottom). Runs of 8 or more one-sided instructions, compared as masked multisets.
    def runs_of(idx):
        out = []
        for k in idx:
            if out and k - out[-1][-1] <= 2:
                out[-1].append(k)
            else:
                out.append([k])
        return [r_ for r_ in out if len(r_) >= 8]
    ra_, rb_ = runs_of(miss), runs_of(extra)
    moved, used, within = [], set(), []
    for rd in rb_:
        cd_ = collections.Counter(mb[j] for j in rd)
        best = None
        for s0 in range(len(ra_)):
            if s0 in used:
                continue
            acc, got = collections.Counter(), []
            for s1 in range(s0, min(s0 + 8, len(ra_))):
                if s1 in used:
                    break
                acc += collections.Counter(ma[i] for i in ra_[s1])
                got.append(s1)
                n_ = max(sum(acc.values()), len(rd))
                v = sum((acc & cd_).values()) / n_
                if v >= 0.7 and (best is None or v > best[0]):
                    best = (v, list(got))
        if best:
            used |= set(best[1])
            oi = [i for q in best[1] for i in ra_[q]]
            if sorted({reg_of[i] for i in oi}) == [breg[rd[0]]]:
                within.append(breg[rd[0]])      # the same code in another order inside one region: not a move
                continue                        # between regions (its lines are that region's own differences)
            moved.append(dict(draft_region=breg[rd[0]], draft_at=where(B, rd[0]), draft_n=len(rd),
                              orig_regions=sorted({reg_of[i] for i in oi}), orig_at=where(A, oi[0]), orig_n=len(oi),
                              common=round(best[0], 2), _a=oi, _b=list(rd),
                              orig_span=[A[oi[0]].va, A[oi[-1]].va], draft_span=[B[rd[0]].va, B[rd[-1]].va]))
    mv_a = {i for m_ in moved for i in m_["_a"]}
    mv_b = {j for m_ in moved for j in m_["_b"]}
    rows = []
    ms, es = collections.defaultdict(list), collections.defaultdict(list)
    for i in miss:
        ms[reg_of[i]].append(i)
    for j in extra:
        es[breg[j]].append(j)
    first, last, nb = {}, {}, collections.Counter(breg)
    for i, q in enumerate(reg_of):
        first.setdefault(q, i)
        last[q] = i
    bfirst = {}
    for j, q in enumerate(breg):
        bfirst.setdefault(q, j)
    for q in sorted(set(ms) | set(es)):
        ca = collections.Counter(A[i].mn for i in ms[q])
        cb = collections.Counter(B[j].mn for j in es[q])
        only_a, only_b = ca - cb, cb - ca
        fmt = lambda c: " ".join("%s%s" % (m, "x%d" % n if n > 1 else "") for m, n in sorted(c.items())) or "-"
        end = A[last[q]]
        rows.append(dict(region=q, orig_at=where(A, first[q]), draft_at=where(B, bfirst[q]) if q in bfirst else "-",
                         orig=last[q] - first[q] + 1, draft=nb[q], missing=len(ms[q]), extra=len(es[q]),
                         ends="%s %s" % (end.mn, ", ".join(o.text for o in end.ops)) if end.mn == "call" or
                         is_jump(end.mn) or end.mn in ("ret", "retn") or end.mn in CMPS else "(end)",
                         orig_only=fmt(only_a), draft_only=fmt(only_b),
                         moved=sum(1 for i in ms[q] if i in mv_a) + sum(1 for j in es[q] if j in mv_b),
                         same_opcodes=not only_a and not only_b))
    # hunks: maximal runs of lines on one side only, joined across one paired instruction
    import bisect
    pj = sorted((j, i) for i, j in pairs)
    js = [j for j, _ in pj]

    def after(j):                           # the original instruction paired with the next paired draft instruction
        q = bisect.bisect_right(js, j)
        return pj[q][1] if q < len(pj) else len(A)
    marks = sorted([(i, 0, 0) for i in miss] + [(after(j), 1, j) for j in extra])
    hunks, cur = [], []
    for m in marks:
        if cur and m[0] - cur[-1][0] > 2:
            hunks.append(cur)
            cur = []
        cur.append(m)
    if cur:
        hunks.append(cur)
    out = []
    for h in hunks:
        if len(h) < min_lines:
            continue
        lines = []
        for m in h:
            if m[1] == 0:
                lines.append("- %-10s %s" % (where(A, m[0]), masked(A[m[0]])))
            else:
                lines.append("+ %-10s %s" % (where(B, m[2]), masked(B[m[2]])))
        i0 = min(h[0][0], len(A) - 1)
        out.append(dict(region=reg_of[i0] if reg_of else 0, orig_at=where(A, i0), lines=lines,
                        missing=sum(1 for m in h if m[1] == 0), extra=sum(1 for m in h if m[1] == 1)))
    return dict(rows=rows, hunks=out, n=nreg, same=nreg - len(rows), paired=len(pairs), missing=len(miss), repaired=repaired, within=within,
                extra=len(extra), sizes=[len(A), len(B)], reg_of=reg_of, breg=breg, pairs=pairs, unpaired=unpaired, swaps=swaps,
                in_place=len(pairs), in_place_of=len(A), in_place_share=round(len(pairs) / len(A), 4) if len(A) else 1.0,
                moved=[{k: v for k, v in m_.items() if k[0] != "_"} for m_ in moved],
                cut=cut if every <= 1 else "%s, every %d" % (cut, every))


FLOAT_MN = re.compile(r"(?:f[a-z]+|[a-z]+s[sd]|[a-z]+p[sd]|cvt[a-z0-9]+|u?comis[sd])$")


def float_consts(orig, read):
    """{instruction address: ` = 0.00392157f`} for the original's float instructions that read a constant at an
    absolute address (`mulss xmm0, dword ptr [0x13f26dc]`): 4 bytes as a float, 8 as a double, by the operand's
    size, read from the image. Addresses the image does not hold are left out."""
    import struct
    out = {}
    for va, d in zip(orig.addrs, orig.decoded):
        if not FLOAT_MN.match(d[0]):
            continue
        m = re.search(r"\b(dword|qword) ptr \[(0x[0-9a-f]+)\]", d[1])
        if not m:
            continue
        n = 4 if m.group(1) == "dword" else 8
        try:
            raw = read(int(m.group(2), 16), n)
        except Exception:
            raw = b""
        if len(raw) != n:
            continue
        v = struct.unpack("<f" if n == 4 else "<d", raw)[0]
        out[va] = "   ; [%s] = %s%s" % (m.group(2), "%.9g" % v if n == 4 else "%.17g" % v, "f" if n == 4 else "")
    return out


def const_values(orig, read):
    """{instruction address: (value, size)} behind float_consts: the number itself, to compare with the draft's."""
    import struct
    out = {}
    for va, d in zip(orig.addrs, orig.decoded):
        m = FLOAT_MN.match(d[0]) and re.search(r"\b(dword|qword) ptr \[(0x[0-9a-f]+)\]", d[1])
        if not m:
            continue
        n = 4 if m.group(1) == "dword" else 8
        try:
            raw = read(int(m.group(2), 16), n)
        except Exception:
            raw = b""
        if len(raw) == n:
            out[va] = (struct.unpack("<f" if n == 4 else "<d", raw)[0], n)
    return out


def draft_const_values(lst):
    """{instruction address: (value, size)} of the draft's float instructions that read a `__real@XXXXXXXX` constant:
    the symbol's hex digits are the value (8 digits a float, 16 a double). The symbol comes from the relocation (an
    object, a /FAsc listing: `symat`) or from the text (a listing with names)."""
    import struct
    out = {}
    sym = getattr(lst, "symat", None) or {}
    dec = getattr(lst, "decoded", None) or [tuple(x) for x in lst]
    for k, va in enumerate(getattr(lst, "addrs", None) or []):
        d = dec[k]
        if not FLOAT_MN.match(d[0]):
            continue
        names = [n for n in (sym.get(va) or ()) if n] + re.findall(r"__real@[0-9a-f]+", str(d[1])) + \
            re.findall(r"__real@[0-9a-f]+", str(lst[k][1]) if k < len(lst) else "")
        m = next((q for q in (re.fullmatch(r"__real@([0-9a-f]{8}|[0-9a-f]{16})", n) for n in names) if q), None)
        if m:
            h = m.group(1)
            out[va] = (struct.unpack(">f" if len(h) == 8 else ">d", bytes.fromhex(h))[0], len(h) // 2)
    return out


def const_diffs(A, B, pairs, co, cd):
    """[(original va, draft va, original value, draft value)] of the paired instructions whose float constants are
    known on both sides and are not the same number (the masked operands are equal: `[A]` both)."""
    out = []
    for i, j in pairs:
        x, y = co.get(A[i].va), cd.get(B[j].va)
        if x and y and x[1] == y[1] and x[0] != y[0] and not (x[0] != x[0] and y[0] != y[0]):
            out.append((A[i].va, B[j].va, x[0], y[0]))
    return out


def const_text(v, n):
    return ("%.9g" % v if n == 4 else "%.17g" % v) + ("f" if n == 4 else "")


def annotate_consts(lines, consts, diffs=()):
    """region_full's lines with the original's float constants' values appended (by the original's address column;
    after the comparison: the text is no part of any key). diffs (const_diffs): a paired line whose constant is
    another number in the draft is marked `!` in place of `=` / `~`, with both values."""
    out = []
    bad = {d[0]: d for d in diffs}
    for ln in lines:
        m = re.match(r"[=~-] (0x[0-9a-f]+)\b", ln)
        va = int(m.group(1), 16) if m else None
        c = consts.get(va) if m else None
        if va in bad and ln[0] in "=~":
            ln = "!" + ln[1:]
            c = (c or "") + "   <- ANOTHER CONSTANT in the draft: %.9g (original %.9g)" % (bad[va][3], bad[va][2])
        out.append(ln + c if c else ln)
    if diffs and len(out) > 1 and any(x.startswith("!") for x in out):
        out[0] += "; %d paired line(s) read another float constant (!): a `values` difference" % sum(
            x.startswith("!") for x in out)
    return out


def region_full(A, B, r, k):
    """Region k side by side, every line: `=` the same instruction on both sides, `~` the same once registers, frame
    slots and targets are masked (both texts shown), `-` only in the original, `+` only in the draft."""
    ia = [i for i, q in enumerate(r["reg_of"]) if q == k]
    jb = [j for j, q in enumerate(r["breg"]) if q == k]
    if not ia and not jb:
        return ["no region %d: the original has regions 0 .. %d" % (k, r["n"] - 1)]
    text = lambda x: ("%s %s" % (x.mn, ", ".join(o.text for o in x.ops))).strip()
    at = lambda x: ("0x%x" % x.va) if x.va is not None else ""
    pj = {i: j for i, j in r["pairs"]}
    out, done, j0 = [], set(), 0
    jb_set = set(jb)

    def flush(upto):                    # the draft's own lines before draft index `upto`
        nonlocal j0
        for j in jb:
            if j0 <= j < upto and j not in done and j not in pj.values():
                out.append("+ %-10s %-10s %s" % ("", at(B[j]), text(B[j])))
                done.add(j)
        j0 = max(j0, upto)
    paired_b = set(pj.values())
    for i in ia:
        j = pj.get(i)
        if j is None:
            out.append("- %-10s %-10s %s" % (at(A[i]), "", text(A[i])))
            continue
        for q in jb:
            if q < j and q not in done and q not in paired_b:
                out.append("+ %-10s %-10s %s" % ("", at(B[q]), text(B[q])))
                done.add(q)
        ta, tb = text(A[i]), text(B[j])
        out.append("%s %-10s %-10s %s" % ("=" if ta == tb else "~", at(A[i]), at(B[j]),
                                          ta if ta == tb else "%-44s | %s" % (ta, tb)))
        done.add(j)
    for q in jb:
        if q not in done and q not in paired_b:
            out.append("+ %-10s %-10s %s" % ("", at(B[q]), text(B[q])))
    n = collections.Counter(x[0] for x in out)
    return ["region %d: original %d instruction(s), draft %d; %d equal, %d equal up to registers / slots / targets (~), "
            "%d only in the original (-), %d only in the draft (+)" % (k, len(ia), len(jb), n["="], n["~"], n["-"],
                                                                        n["+"]),
            "  %-10s %-10s" % ("original", "draft")] + out


def show_regions(r, top=30, min_lines=3):
    print("regions: the original cut at its calls, compares and branches into %d; %d with nothing on one side only "
          "(registers, frame slots and jump targets masked). %d instruction(s) paired, %d only in the original, %d only "
          "in the draft (original %d, draft %d)" % (r["n"], r["same"], r["paired"], r["missing"], r["extra"],
                                                    r["sizes"][0], r["sizes"][1]))
    print("  in place: %d of %d original instructions paired in place after masking (%.1f%%; registers, frame "
          "displacements and jump / call targets masked; a moved block's instructions are not in place). The figure "
          "to rank two drafts by: higher is nearer" % (r["in_place"], r["in_place_of"], 100 * r["in_place_share"]))
    print("  cut: %s (--cut calls|branches|all, --every K for fewer regions); the two sides' regions are paired by "
          "content: %d of the original's and %d of the draft's have no counterpart" % (
              r.get("cut", "all"), r["unpaired"][0], r["unpaired"][1]))
    if r.get("swaps"):
        sw = r["swaps"]
        print("  %d paired address(es) have base and index exchanged (`%s` against `%s` at %s / %s%s): counted as equal "
              "here. They are the operand-order class, not structure: `addrwhy.py SRC --func F --asm-vs ORIG.s`, "
              "c2force `swap`" % (len(sw), sw[0][2], sw[0][3], sw[0][0], sw[0][1], ", .." if len(sw) > 1 else ""))
    span = lambda v: "%d" % v[0] if len(v) == 1 else "%d-%d" % (v[0], v[-1])
    if r.get("repaired"):
        print("  %d of the paired instructions were paired across a region border (the same code in region K of one "
              "side and K-1 or K+1 of the other, or in two regions the pairing left without a partner)" % r["repaired"])
    if r.get("within"):
        print("  region(s) %s: a block of the region stands at another place inside the same region (its lines are "
              "listed with the region, not as `moved:`)" % ", ".join(str(q) for q in sorted(set(r["within"]))))
    for m in r.get("moved", []):
        print(("  moved: draft region %d (%d instructions only in the draft, at %s) = original region%s %s (%d only in "
               "the original, from %s; %d%% of the masked instructions in common). The same code at another place: "
               "not missing or extra. " + ("A case body in another position: the order of the `case` labels in the "
                                           "source (`--by-case` gives the original's order), not a branch's sense"
                                           if m.get("case_body") else
               "The lever is the block's placement: which arm of the branch is the fall-through "
               "(the condition's sense, `if (!c) continue;` against `if (c) { .. }`), where the body is written (a "
               "body the original places at the loop's bottom); docs/c2/layout.md")) % (
                  m["draft_region"], m["draft_n"], m["draft_at"], "s" if len(m["orig_regions"]) > 1 else "",
                  span(m["orig_regions"]), m["orig_n"], m["orig_at"], round(100 * m["common"])))
    rows = sorted(r["rows"], key=lambda x: -(x["missing"] + x["extra"] - x.get("moved", 0)))
    if rows:
        print("\n  %6s %-10s %-10s %5s %5s %5s %5s  %s" % ("region", "original", "draft", "orig", "draft", "-", "+",
                                                         "opcodes only in the original / only in the draft; ends with"))
    for x in rows[:top]:
        print("  %6d %-10s %-10s %5d %5d %5d %5d  %s / %s; %s" % (
            x["region"], x["orig_at"], x["draft_at"], x["orig"], x["draft"], x["missing"], x["extra"],
            "(same opcodes, other operands)" if x["same_opcodes"] else x["orig_only"],
            "" if x["same_opcodes"] else x["draft_only"], x["ends"]) + (
                "  [%d of these moved: see `moved:`]" % x["moved"] if x.get("moved") else ""))
    if len(rows) > top:
        print("  ... %d more region(s) with smaller differences (--top N)" % (len(rows) - top))
    hs = r["hunks"]
    print("\n%d block(s) of %d or more differing lines (- original, + draft)%s" % (
        len(hs), min_lines, ":" if hs else ""))
    for h in hs:
        print("\n  region %d, near %s: %d line(s) only in the original, %d only in the draft" % (
            h["region"], h["orig_at"], h["missing"], h["extra"]))
        for ln in h["lines"]:
            print("    " + ln)


# ---- the frame as a whole: a /GS cookie, an EH frame, an aligned stack on one side only ----

X87_FLOAT = re.compile(r"f(?:i?ld|i?stp?|i?add|i?mul|i?subr?|i?divr?|addp|mulp|subr?p|divr?p|sqrt|abs|chs|xch|"
                       r"u?comi?p?p?|ldz|ld1|sin|cos|patan|rndint)$")
X87_ARITH = re.compile(r"f(?:i?add|i?mul|i?subr?|i?divr?|addp|mulp|subr?p|divr?p|sqrt)$")
SSE_SCALAR = re.compile(r"(?:mov|add|sub|mul|div|sqrt|min|max|u?comi|rsqrt|rcp)s[sd]$|cvt\w+$")


FRAME_MOVE = re.compile(r"(?:mov|movs[sd]|mov[au]ps|movq|movdq[au]|fstp?|fld)$")
FRAME_SLOT = re.compile(r"\[(?:[er]sp(?: \+ [^\]]+)?|[er]bp - [^\]]+)\]")


def first_tag(d):
    """A first line with its tag: `counts:` for the opcode counts, `frame:` for the rest."""
    return ("counts: " if d.startswith(("opcode counts", "operations that read a frame slot")) or
            " more store(s) to frame slots" in d else
            "values: " if " reads memory through a pointer " in d else
            "counts: " if d.startswith(("multiplies: ", "byte stores, ")) else
            "" if d.startswith(("case bodies in another order:", "switch: ")) else "frame: ") + d


MEMBER_READ = re.compile(r"\[(e[a-ds][xi]|e[sd]i|ebp|r[a-ds]x|r[sd]i|rbp|r\d+)(?: \+ (0x[0-9a-f]+|\d+))?\]")


def member_line(fa, fb):
    """One side reads members through the object pointer again and again where the other keeps them in locals: many
    more reads `[reg + disp]` of the same displacements (at least 6 more and a fifth more in all, over displacements
    read more often on that side)."""
    ma, mb = fa["member"], fb["member"]
    ta, tb = sum(ma.values()), sum(mb.values())
    if abs(ta - tb) < 6 or 5 * abs(ta - tb) < max(ta, tb):
        return None
    more, less, M, L = ("the original", "the draft", ma, mb) if ta > tb else ("the draft", "the original", mb, ma)
    d = sorted(((M[k] - L[k], k) for k in M if M[k] - L[k] >= 2), reverse=True)
    if sum(n for n, _k in d) < 6:
        return None
    return ("%s reads memory through a pointer %d times and %s %d: it reads the same members again where %s keeps them "
            "in registers. Displacements read more often in %s (original vs draft): %s. In the source of %s the member "
            "is read at each use (`p->n` written out, an accessor called each time, or a store or call between two "
            "reads that may change it), in %s's it is copied to a local once; write the draft the way the original "
            "reads: docs/c2/loadcse.md (which reads c2 reuses and which it reloads; `loadcse.py SRC --func F`)" % (
                more, max(ta, tb), less, min(ta, tb), less, more,
                ", ".join("+0x%x %d vs %d" % (k, ma[k], mb[k]) for _n, k in d[:6]), more, less))


def count_lines(fa, fb):
    """The largest per-opcode count differences, and what they say when it is plain: more values stored to and
    reloaded from frame slots on one side (temporaries one side keeps in memory)."""
    ca, cb = fa["mn"], fb["mn"]
    d = sorted(((abs(ca[m] - cb[m]), m) for m in set(ca) | set(cb)
                if abs(ca[m] - cb[m]) >= 3 and 10 * abs(ca[m] - cb[m]) >= max(ca[m], cb[m]) and
                m not in ("nop", "int3", "npad")), reverse=True)
    out = []
    if d:
        out.append("opcode counts, original vs draft (the largest differences): " +
                   ", ".join("%s %d vs %d" % (m, ca[m], cb[m]) for _n, m in d[:8]))
    ma, mb = fa["memsrc"], fb["memsrc"]
    md = sorted(((abs(ma[m] - mb[m]), m) for m in set(ma) | set(mb)
                 if abs(ma[m] - mb[m]) >= 4 and 5 * abs(ma[m] - mb[m]) >= max(ma[m], mb[m])), reverse=True)
    if md:
        out.append("operations that read a frame slot as their operand (the rest take a register), original vs draft: "
                   + ", ".join("%s %d of %d vs %d of %d" % (m, ma[m], ca[m], mb[m], cb[m]) for _n, m in md[:6]) +
                   ". The side with more keeps those values in memory (an object on the frame: a struct or array "
                   "local, a by-value argument, a temporary whose address is taken) and c2 folds each load into its "
                   "one use; the other side has them in registers (scalars or locals it could enregister)")
    ml = member_line(fa, fb)
    out += [ml] if ml else []
    sa, sb = fa.get("bstore") or {}, fb.get("bstore") or {}
    if any(sa.get(k_, 0) != sb.get(k_, 0) for k_ in ("imm", "reg", "setcc")):
        out.append("byte stores, original vs draft: of an immediate %d vs %d, of a register %d vs %d, of a setcc "
                   "result %d vs %d. `*p = a && b;` builds the value in a register and stores it once (setcc for one "
                   "comparison; for two conditions `mov r, 1` on one path and `xor r, r` on the other, then "
                   "`mov [p], r8`); `if (a && b) *p = 1; else *p = 0;` stores an immediate on each path. One "
                   "comparison alone (`if (c > d) *p = 1; else *p = 0;`) is a setcc store either way (compiled: cl "
                   "14.00 /O2)" % (sa.get("imm", 0), sb.get("imm", 0), sa.get("reg", 0), sb.get("reg", 0),
                                   sa.get("setcc", 0), sb.get("setcc", 0)))
    ds, dl = fb["stores"] - fa["stores"], fb["loads"] - fa["loads"]
    if abs(ds) >= 3 and 10 * abs(ds) >= max(fa["stores"], fb["stores"]) and (ds > 0) == (dl >= 0) or \
            abs(dl) >= 3 and 10 * abs(dl) >= max(fa["loads"], fb["loads"]) and (dl > 0) == (ds >= 0):
        more = "the draft" if ds + dl > 0 else "the original"
        out.append("%s has %d more store(s) to frame slots and %d more load(s) from them (stores %d vs %d, loads %d vs "
                   "%d, original vs draft): temporaries it keeps in memory. A value stored and read back is an "
                   "object on that side (a class temporary, a by-value argument or result, a local whose address is "
                   "taken) where the other side has a scalar in a register: `--regions` shows where" % (
                       more, abs(ds), abs(dl), fa["stores"], fb["stores"], fa["loads"], fb["loads"]))
    return out


# a memory operand at a fixed address (a float constant's: `[__real@3f800000]`, `[0x13f26dc]`), no register in it
CONST_OPERAND = re.compile(r"\[\s*(?!(?:e[a-ds][xip]|e[sd]i|r[a-ds]x|r[sd]i|r[sb]p|r\d+)\b)[\w@?$]+(?:\s*[+-]\s*(?:0x[0-9a-f]+|\d+))?\s*\]")
PREFIXES = ("rep", "repe", "repne", "repz", "repnz", "lock")


def frame_facts(lst):
    """What a listing says about its function's frame: gs (a /GS cookie), eh (an EH registration through fs:[0]),
    align (N of `and esp, -N` in the prologue, 0 without), frame (sub esp, N), taken / sites (distinct local slots whose
    address is taken with lea, and the lea instructions that do it; x86, None when the depth walk fails)."""
    f = dict(gs=False, eh=False, align=0, frame=None, taken=None, sites=0, x87=0, sse=0, sse2=0, x87ops=0, sseops=0, mulc=0, bstore=collections.Counter(),
             mn=collections.Counter(), memsrc=collections.Counter(), member=collections.Counter(), stores=0, loads=0)
    try:
        ct = tsweep.cs_text(lst)
    except Exception:
        return f
    dec = getattr(lst, "decoded", None)
    dec = dec if dec is not None and len(dec) == len(ct) else None
    kreg = set()
    setreg = None
    for k, ((mn, ops), raw) in enumerate(zip(ct, lst)):
        if dec and dec[k][0] == "db" or mn.lower() in ("db", "dd", "dw", ".byte"):
            continue                            # data inside the procedure (a jump table's entries): no instruction
        if mn in PREFIXES and ops:              # `rep movsd ..` is one mnemonic however the input splits it (an
            w = ops.split(None, 1)              # orig.s line gives `rep` + `movsd ..`, an object `rep movsd`)
            mn, ops = mn + " " + w[0], w[1] if len(w) > 1 else ""
        f["mn"][mn] += 1
        if mn.startswith("set") and len(mn) <= 5:   # setcc: its result stored as a byte (to memory, or r8 then stored)
            setreg = None if "[" in ops else (ops.strip(), k)
            f["bstore"]["setcc"] += "[" in ops
        elif mn == "mov" and ops.startswith("byte ptr ["):
            src_ = ops.rsplit(", ", 1)[-1]
            kind_ = "imm" if re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)", src_) else "reg"
            if kind_ == "reg" and setreg and setreg[0] == src_ and k - setreg[1] <= 6:
                kind_, setreg = "setcc", None
            f["bstore"][kind_] += 1
        if not FRAME_MOVE.match(mn) and mn not in ("lea", "push", "pop") and "," in ops and \
                FRAME_SLOT.search(ops.split(", ", 1)[1]):
            f["memsrc"][mn] += 1                # an operation that reads a frame slot as its operand (a folded load)
        if FRAME_MOVE.match(mn):                # a value put into a frame slot / read back from one
            o = ops.split(", ")
            f["stores"] += bool(FRAME_SLOT.search(o[0])) and (len(o) > 1 or mn.startswith("fst"))
            f["loads"] += bool(len(o) > 1 and FRAME_SLOT.search(o[1]) or mn == "fld" and FRAME_SLOT.search(o[0]))
        mm = MEMBER_READ.search(ops.split(", ", 1)[1] if ", " in ops else ops if mn in ("push", "fld") else "")
        if mm and mn not in ("lea",) and not FRAME_SLOT.search(mm.group(0)):
            f["member"][int(mm.group(2) or "0", 0)] += 1    # a read through a pointer: [reg + disp], one register
        if X87_FLOAT.match(mn):
            f["x87"] += 1
            f["x87ops"] += bool(X87_ARITH.match(mn))
        elif SSE_SCALAR.match(mn) and "xmm" in ops:
            f["sse"] += 1
            f["sse2"] += mn.endswith("sd") or "sd2" in mn
            f["sseops"] += bool(re.match(r"(add|sub|mul|div|sqrt)s[sd]$", mn))
            o2 = ops.split(", ", 1)[-1]
            f["mulc"] += bool(mn in ("mulss", "mulsd") and (CONST_OPERAND.search(o2) or o2 in kreg))
        if "xmm" in ops:                        # which xmm registers hold a constant loaded from a fixed address
            o = ops.split(", ", 1)
            if mn in ("movss", "movsd") and len(o) == 2 and CONST_OPERAND.search(o[1]):
                kreg.add(o[0])
            elif not mn.startswith(("comis", "ucomis")):
                kreg.discard(o[0])
        if mn == "call" or mn.startswith("j") or mn.startswith("ret"):
            kreg.clear()                        # (per straight run: no flow analysis)
        text = ops + " " + " ".join(str(x) for x in raw if isinstance(x, str))
        if "security_check_cookie" in text or "security_cookie" in text or mn == "xor" and (
                re.fullmatch(r"[er]ax, [er]sp", ops) or k < 16 and ops == "eax, ebp"):
            f["gs"] = True
        if re.search(r"fs:\[?(0x)?0\]?(?![0-9a-fx])", ops) or "__EH_prolog" in text or "CxxFrameHandler" in text:
            f["eh"] = True
        m = re.fullmatch(r"[er]sp, (-?(?:0x[0-9a-f]+|\d+))", ops) if mn in ("and", "sub") and k < 20 else None
        if m and mn == "and":
            v = int(m.group(1), 0)
            v = (v | ~0xffffffff if X64 or v & 0x80000000 else v) if v > 0 else v
            f["align"] = -v if v < 0 else 0
        elif m and f["frame"] is None:
            f["frame"] = int(m.group(1), 0)
        if mn == "call" and 0 < k < 20 and f["frame"] is None and ct[k - 1][0] == "mov":
            m = re.fullmatch(r"eax, (0x[0-9a-f]+|\d+)", ct[k - 1][1])      # mov eax, N; call __chkstk
            if m:
                f["frame"] = int(m.group(1), 0)
    if not X64 and len(ct):
        try:
            import c2slots
            ins = [(a, mn, ops) for a, (mn, ops) in zip(lst.addrs, ct)]
            got, info = c2slots.orig_slots(ins)
            keys = [q for k, ks in got if ins[k][1] == "lea" for q in ks if q < 0]
            if info["reached"] >= 0.9 * info["total"]:
                f["taken"], f["sites"] = len(set(keys)), len(keys)
        except Exception:
            pass
    return f


def frame_lines(fa, fb):
    """The lines to print before any class: what one side's frame has and the other's lacks (original fa, draft fb)."""
    out = []
    who = lambda a: ("the original", "the draft") if a else ("the draft", "the original")
    if fa["gs"] != fb["gs"]:
        has, lacks = who(fa["gs"])
        out.append("%s has a /GS cookie (__security_check_cookie) and %s does not: %s. Trigger when both are built "
                   "with /GS: a local array of 1- or 2-byte elements larger than 4 bytes (char b[5], wchar_t b[3]), or "
                   "a local struct holding one, that only %s has (docs/c2/frame.md 2.1)" % (
                       has, lacks, "compile the draft with /GS-" if fb["gs"] else
                       "compile the draft with /GS (the default from cl 14.00 on)", has))
    if fa["eh"] != fb["eh"]:
        has, lacks = who(fa["eh"])
        out.append("%s has an EH frame (fs:[0] registration) and %s does not: %s" % (
            has, lacks, "compile the draft without /EHsc / /EHa, or it has an object with a destructor, a try or a "
            "__try that the original lacks" if fb["eh"] else
            "compile the draft with the original's /EH flag; the original has a try, a __try or an object with a "
            "destructor live across a call that can throw"))
    if fa["align"] != fb["align"]:
        big = max(fa["align"], fb["align"])
        has, lacks = who(fa["align"] > fb["align"])
        other = min(fa["align"], fb["align"])
        out.append("%s aligns its stack (`and esp, -%d`) and %s %s: %s" % (
            has, big, lacks, "aligns to %d" % other if other else "does not",
            "a local or temporary of a %d-byte-aligned type (__m128, __declspec(align(%d)), a by-value copy of such a "
            "struct) that only %s has; the other side works through pointers or unaligned loads" % (big, big, has)
            if big >= 16 else
            "8-byte data on the frame (two doubles or __int64 locals whose address is taken in a loop; frame.md 4.4), "
            "or a whole-program build's alignment decision (c2force `frame FUNC align on|off|pad`)"))
    fl = float_line(fa, fb)
    out += [fl] if fl and "/arch" in fl else []
    if out:
        out[-1] += ". Fix this first: every later class is measured through it"
    out += [fl] if fl and "/arch" not in fl else []
    ma, mb = (f.get("mulc", 0) for f in (fa, fb))       # multiplies by a constant only: the others say nothing here
    if fa["sse"] and fb["sse"] and ma != mb:
        out.append("multiplies: %d mulss / mulsd by a constant in the original, %d in the draft. Under /fp:fast two float constants "
                   "in one expression fold into one multiply (`x * (1/255.f) * 2.0f` is one mulss by 2/255); one "
                   "statement per step (`t = x * (1/255.f); t = t * 2.0f;`) keeps two. %s (docs/c2/x87.md 13 rule 5; "
                   "a multiply by zero never folds: rule 4)" % (
                       ma, mb, "The original has more: write its steps as separate statements" if ma > mb else
                       "The draft has more: the original had the constants in one expression"))
    share = sharing_line(fa, fb)
    if fa.get("frame") is not None and fb.get("frame") is not None and fa["frame"] != fb["frame"]:
        d = fb["frame"] - fa["frame"]
        out.append("the frame is %d bytes in the original and %d in the draft (sub esp; %d %s in the draft). The "
                   "original's slots by offset and size beside ours: `c2trace.py slots SRC --func F --orig ORIG.s`; one "
                   "aggregate's fields: `framefields.py SRC --func F --orig ORIG.s`; the edit that gives a layout: "
                   "`slotwant.py`" % (fa["frame"], fb["frame"], abs(d), "more" if d > 0 else "fewer"))
    return out + ([share] if share else []) + count_lines(fa, fb)


def float_line(fa, fb):
    """One side's float code is x87 and the other's SSE scalar (a flag), or one side does more of its arithmetic on
    x87 inside SSE code (a double in the expression)."""
    def share(f):
        n = f["x87"] + f["sse"]
        return (f["x87"] / n, n) if n else (0.0, 0)
    (xa, na), (xb, nb) = share(fa), share(fb)
    if min(na, nb) >= 6 and abs(xa - xb) >= 0.5 and max(xa, xb) >= 0.7 and min(xa, xb) <= 0.3 and \
            not (fa["sse"] and fb["sse"]):          # (SSE scalar code on both sides: both were built with /arch)
        xs, ss = (("the original", fa), ("the draft", fb)) if xa > xb else (("the draft", fb), ("the original", fa))
        arch = "/arch:SSE2" if ss[1]["sse2"] else "/arch:SSE"
        fix = ("compile the draft with %s and /fp:fast (cl 15.00 computes on x87 under /fp:precise even with /arch:SSE)"
               % arch if xs[0] == "the draft" else
               "compile the draft without %s (or the original's unit was /fp:precise: cl 15.00 then computes on x87 even "
               "with /arch:SSE)" % arch)
        return ("%s's float code is x87 (%d of its %d float instructions: fld, fmul, fstp ..) and %s's is SSE scalar "
                "(%d of %d: movss, mulss ..): %s. With the flag already there, the expressions are double on the x87 "
                "side: under /arch:SSE only float arithmetic is SSE (docs/c2/x87.md 10; a `1.0` literal, sqrt(), a "
                "double local). What the code says about its flags: docs/c2/lift2il.md \"Flags the code shows\" "
                "(tools/flagfix.py)" % (xs[0], xs[1]["x87"], xs[1]["x87"] + xs[1]["sse"], ss[0],
                                                     ss[1]["sse"], ss[1]["x87"] + ss[1]["sse"], fix))
    if fa["sse"] and fb["sse"] and abs(fa["x87ops"] - fb["x87ops"]) >= 2 and \
            max(fa["x87ops"], fb["x87ops"]) >= 2 * max(min(fa["x87ops"], fb["x87ops"]), 1):
        more, less = (("the draft", fb), ("the original", fa)) if fb["x87ops"] > fa["x87ops"] else \
            (("the original", fa), ("the draft", fb))
        return ("both sides have SSE scalar code (both built with /arch:SSE), but %s does %d arithmetic operations on x87 (fmul, fdiv, fsqrt ..) and %s %d: "
                "under /arch:SSE a float expression is SSE and anything that touches a double is x87 (docs/c2/x87.md "
                "10, rule 6; crit1500-values.md T4): a `1.0` literal, sqrt() or another double function, a double "
                "local or parameter in the expression on %s's side (`1.0f`, sqrtf, a float temporary keep it in "
                "SSE). Also x87 inside SSE code: a 32-bit unsigned converted to float (fild; the chain after it "
                "stays x87, and two constants in it fold into one fmul under /fp:fast: x87.md 13 rule 5)" % (more[0], more[1]["x87ops"], less[0], less[1]["x87ops"], more[0]))
    return None


def sharing_line(fa, fb):
    """`slot sharing is off in ...`: one side's frame is much larger and it has a slot per place that takes one's
    address, the other side far fewer (docs/c2/slots.md 1a)."""
    for big, small, who, other in ((fa, fb, "the original", "the draft"), (fb, fa, "the draft", "the original")):
        if not (big["frame"] and small["frame"] and big["taken"] and small["taken"]):
            continue
        if big["frame"] >= small["frame"] + 64 and 2 * big["frame"] >= 3 * small["frame"] and \
                big["taken"] >= small["taken"] + 3 and 2 * big["taken"] >= 3 * small["taken"]:
            return ("slot sharing is off in %s: frame 0x%x against 0x%x, %d address-taken local slots (%d places take "
                    "one) against %d (%d places). c2 has no per-function switch for this; three causes are known "
                    "(docs/c2/slots.md 1a): (1) class temporaries written in the function's own body get one slot "
                    "each, the same expressions inside inline helpers or as named block locals share: write them where "
                    "%s has them; (2) cl 14.00 / 15.00: one access to a volatile object anywhere in the function (a "
                    "volatile global or member, also inside an inlined helper such as a reference count) gives every "
                    "address-taken local its own slot; (3) reported, not probed: several inlined copies of one "
                    "helper each bring their own address-taken temporaries and locals; copies that write one object "
                    "the caller owns (the helper takes a reference) have one element between them" % (
                        who, big["frame"], small["frame"], big["taken"], big["sites"], small["taken"], small["sites"],
                        who))
    return None


def sides(orig_lst, draft_lst):
    """The two listings as Sides with their shapes set the same way (one frame register, far addresses masked)."""
    va0 = getattr(orig_lst, "va0", None)
    rng = [tsweep.address_range(x, va0) for x in (draft_lst, orig_lst)]
    rng = rng[0][:2] + (rng[0][2] | rng[1][2],)         # (two objects: both know their constants)
    A, B = side(orig_lst, va0, rng), side(draft_lst, va0, rng)
    if A.frame_reg != B.frame_reg:     # one side sets up a frame pointer: read ebp as the frame on both
        fr = A.frame_reg or B.frame_reg
        set_shapes(A, fr), set_shapes(B, fr)
    if not X64:
        far_addresses(A, B)
    return A, B


def addend_values(res, orig_lst, draft_lst):
    """A relocated field of the draft that reads another offset of its symbol than the original's (tsweep's addend
    check, counted by bdiff; the keys mask the field whole): `values`, with the symbol and the offsets."""
    try:
        rows = tsweep.addend_diffs(draft_lst, orig_lst)
    except Exception:
        rows = []
    res["addends"] = rows
    # one symbol's fields that read the same offsets on both sides, only at other places (the loads in another order):
    # no wrong member, so no `values` line; a symbol counts when one side reads an offset the other reads another
    # number of times
    by = collections.defaultdict(list)
    for r in rows:
        by[r[0]].append(r)
    order_only = {n for n, rs in by.items() if all(r[4] is not None for r in rs) and
                  collections.Counter(r[3] for r in rs) == collections.Counter(r[4] for r in rs)}
    if res["class"] == "match":             # nothing else differs: the same instructions read the two fields the
        order_only = set()                  # other way round, which is a wrong member, not an order of loads
    if order_only:
        res["addends_order_only"] = sorted(order_only)
        rows = [r for r in rows if r[0] not in order_only]
        res.setdefault("notes", []).append(
            "%d symbol(s) whose fields are read at the same offsets on both sides, at other places (the loads in "
            "another order; no wrong member): %s" % (len(order_only), ", ".join(sorted(order_only)[:4])))
    if not rows or res["class"] == "structure":
        return
    n = len({r[1] for r in rows})
    res["addend_text"] = ("%d relocated field(s) read another offset of the same symbol than the original's "
                          "(another member; a symbol seen at one address elsewhere: another global or constant here) "
                          "(draft against original): %s" % (n, "; ".join(
                              t.replace("against the original's", "against") for t in tsweep.addend_text(rows))))
    comp = dict(res["components"])
    comp["values"] = comp.get("values", 0) + n
    res["components"] = {c: comp[c] for c in ORDER if comp.get(c)}
    if res["class"] == "match" or ORDER.index(res["class"]) > ORDER.index("values"):
        res["class"], res["sub"] = "values", None


def case_check(orig, draft, read=None):
    """What the by-case walk says about a function with a jump table, for the default verdict and --regions:
    None (no indirect table jump on either side), else dict(order: the original's case order as text when the bodies
    are laid out in another order in the draft, else None; draft_order; unread: why the order could not be checked,
    else None; heads: ({case head addresses of the original}, {of the draft}))."""
    import neartriage_cases as NC
    try:
        A, B = sides(orig, draft)
        if not (is_table_jump(A) or is_table_jump(B)):
            return None
        _rows, notes, n = NC.rows(orig, draft, read)
    except Exception as e:
        return dict(order=None, draft_order=None, unread="the by-case walk failed (%s)" % e, heads=(set(), set()))
    out = dict(order=None, draft_order=None, unread=None, heads=(set(), set()))
    for x in notes:
        m = re.search(r"laid out in another order.*\n    original: (.*)\n    draft:    (.*)\n", x, re.S)
        if m and out["order"] is None:
            out["order"], out["draft_order"] = m.group(1), m.group(2)
        if "layout per instance" in x and "instance(s) differ" in x and out["order"] is None:
            for k_, oa_, ob_ in re.findall(r"^    switch (\d+): (.*) / (.*)$", x, re.M):
                if oa_ != ob_:                  # one source switch several times: the first instance that differs
                    out["order"] = "%s in switch %s (one source switch instantiated several times, each with its " \
                                   "own layout in the original: not the order of the labels)" % (oa_, k_)
                    out["draft_order"] = ob_
                    break
    if out["order"] is None:
        why = [x for x in notes if "is not known" in x or "outside the listing" in x or "no counterpart" in x]
        if why or not n:
            out["unread"] = "; ".join(why) or "no switch was found on both sides"
    try:
        for q, (lst, rd) in enumerate(((orig, read), (draft, None))):
            c = NC.Code(lst, rd)
            out["heads"][q].update(c.addrs[h] for sw in c.switches for h in sw.heads if h is not None)
    except Exception:
        pass
    return out


PAIRED_SITE = ("calls (arguments)", "values (member)")


def distrust_sites(r, cc, share, ctx):
    """The default verdict of a function whose case bodies lie in another order (or whose instructions pair in place
    under 75%): the order first, the findings that pair single sites left out (they pair sites of different
    cases), the next step the by-case comparison."""
    low = share is not None and share < 0.75
    order = cc and cc.get("order")
    if cc and cc.get("unread") and not order:
        r["frame"].insert(0, "switch: the function has a jump table and the order of its case bodies was not checked: "
                          "%s. Until it is, findings that pair single sites may pair two different cases%s" % (
                              cc["unread"], "" if ctx.get("image") else
                              ", and every line below may be unreliable: give `--image EXE` next to ORIG (the tables "
                              "are read from it), or `#table` lines"))
    if not (order or low):
        return
    O, D = ctx.get("orig") or "orig.s", ctx.get("draft") or "my.s"
    if order:
        import shlex
        cmd = (lambda c: with_build(c, ctx["build"]) if ctx.get("build") else c)(
            "uv run tools/neartriage.py %s %s --by-case%s -v" % (
            shlex.quote(O), shlex.quote(D), " --image %s" % shlex.quote(ctx["image"]) if ctx.get("image") else ""))
        r["frame"].insert(0, "case bodies in another order: the original's order is %s (the draft's: %s). %s; every "
                          "whole-function figure below pairs code of different cases until then. next: %s" % (
                              order, cc["draft_order"],
                              "Reordering the `case` labels does not give it (the other instances have the labels' "
                              "order): look at what differs around that instance, the code inlined there and the "
                              "constants its caller passes" if "instantiated several times" in order else
                              "The compiler emits the bodies in the order of the `case` labels in the source: reorder "
                              "them first", cmd))
        r["next"] = cmd + "   (one row per case, paired by value; then `--regions` for what is left)"
    gone = [d for d in r["detail"] if d.startswith(PAIRED_SITE)]
    if gone:
        r["detail"] = [d for d in r["detail"] if not d.startswith(PAIRED_SITE)]
        r["detail"].insert(0, "left out: %s: findings that pair single sites are unreliable %s" % (
            ", ".join("`%s`" % d.split(":")[0] for d in gone),
            "until the case order agrees" if order else
            "while only %.0f%% of the original's instructions pair in place (`--regions`)" % (100 * share)))


def triage(orig_lst, draft_lst, ctx=None):
    ctx = dict(ctx or {})
    A, B = sides(orig_lst, draft_lst)
    res = classify(A, B)
    addend_values(res, orig_lst, draft_lst)
    res["frame"] = frame_lines(frame_facts(orig_lst), frame_facts(draft_lst)) if res["class"] != "match" else []
    res["notes"] = [n for x in (orig_lst, draft_lst) for n in [getattr(x, "dropped", None)] + getattr(x, "notes", []) if n]
    try:
        res["bdiff"] = tsweep.bdiff(draft_lst, orig_lst)
    except Exception:
        res["bdiff"] = None
    headline_share(res)
    res["next"] = next_step(res, ctx)
    res["types"] = type_evidence(A, B) if res["class"] != "match" else []
    return res


def headline_share(res):
    """The headline is the first class in ORDER with a finding, whatever its size. Say its share of the counted
    differences when it is under half; and when the headline is `calls` with under a fifth of them and another class
    has three times as many, that class is the headline (the call sequences pair except at a few sites: the calls are
    an `also:`, and `next:` follows the larger class)."""
    comp = res.get("components") or {}
    cls = res.get("class")
    total = sum(comp.values())
    if cls in (None, "match", "structure") or not total or cls not in comp or len(comp) < 2:
        return
    mine = comp[cls]
    big = max((c for c in comp if c != cls), key=lambda c: (comp[c], -ORDER.index(c)))
    if cls == "calls" and 5 * mine < total and comp[big] >= 3 * mine:
        res["demoted"] = cls
        res["class"] = big
        res["sub"] = res.get("regs") if big == "registers" else None
        res.setdefault("notes", []).insert(0, (
            "headline: %s explains %d of the %d counted differences (%.0f%%); `calls` comes first in the order of "
            "classes but has only %d (%.0f%%: the call sequences pair except at those sites), so it is an `also:` "
            "here" % (big, comp[big], total, 100.0 * comp[big] / total, mine, 100.0 * mine / total)))
    elif 2 * mine < total:
        res.setdefault("notes", []).insert(0, (
            "headline: %s is the first class in the order of classes and explains %d of the %d counted differences "
            "(%.0f%%); the largest part is %s with %d (%.0f%%)" % (cls, mine, total, 100.0 * mine / total, big,
                                                                  comp[big], 100.0 * comp[big] / total)))


def show(name, r, verbose=False):
    for d in r.get("frame") or []:          # before any class: the classes below are measured through these
        print("%-24s %s" % (name, first_tag(d)))
    cls = r["class"] + ("/" + r["sub"] if r.get("sub") else "")
    other = ", ".join("%s %d" % kv for kv in r["components"].items() if kv[0] != r["class"])
    print("%-24s %-28s bdiff %-4s n %d/%d%s" % (name, cls, r.get("bdiff"), r["n"][0], r["n"][1],
                                                 ("  also: " + other) if other else ""))
    for d in r.get("notes") or []:
        print("    note: " + d)
    for d in r.get("types") or []:
        print("    value types (original/draft): " + d)
    if r.get("addend_text"):
        print("    values: " + r["addend_text"])
    if verbose:
        for d in r["detail"]:
            print("    " + d)
    if r.get("next"):
        print("    next: " + r["next"])


# ---- batch ----

def manifest_rows(path):
    exts = (".s", ".asm", ".cod", ".obj")
    if os.path.isdir(path):
        rows, seen = [], set()
        for f in sorted(os.listdir(path)):
            p = os.path.join(path, f)
            if os.path.isdir(p) and os.path.exists(os.path.join(p, "orig.s")):
                d = next((os.path.join(p, "draft" + e) for e in exts
                          if os.path.exists(os.path.join(p, "draft" + e))), None)
                if d:
                    rows.append(dict(name=f, orig=os.path.join(p, "orig.s"), draft=d))
            m = re.match(r"(.+)\.orig\.s$", f)
            if m and m.group(1) not in seen:
                d = next((os.path.join(path, m.group(1) + ".draft" + e) for e in exts
                          if os.path.exists(os.path.join(path, m.group(1) + ".draft" + e))), None)
                if d:
                    seen.add(m.group(1))
                    rows.append(dict(name=m.group(1), orig=p, draft=d))
        return rows
    rows = []
    for ln in open(path):
        if ln.strip() and not ln.startswith("#"):
            rows.append(json.loads(ln))
    return rows


def run_row(row, flags=None):
    try:
        orig = read_orig(row.get("orig"), row.get("image"), int(str(row["va"]), 16) if row.get("image") else None,
                         int(str(row["size"]), 0) if row.get("image") else None, row.get("func"),
                         parse_cold(row.get("cold")))
        va = getattr(orig, "va0", None)
        draft, f = read_draft(row["draft"], row.get("func"), va)
        r = triage(orig, draft, dict(src=row.get("src"), func=row.get("func") or f, orig=row.get("orig"),
                                     draft=row["draft"], flags=row.get("flags") or flags))
    except (Exception, SystemExit) as e:      # one unreadable row never stops a batch
        r = dict(**{"class": "error"}, sub=None, components={}, detail=["%s: %s" % (type(e).__name__, e)],
                 n=[0, 0], next="")
    r["name"] = row.get("name") or os.path.basename(row.get("draft", "?"))
    if "truth" in row:
        r["truth"] = row["truth"]
    return r


def truth_ok(r):
    t = r["truth"]
    t = t if isinstance(t, list) else [t]
    got = {r["class"], r["class"] + "/" + (r.get("sub") or "")}
    return any(x in got for x in t)


def summary(rows):
    n = collections.Counter(r["class"] for r in rows)
    print("\n%d near misses: %s" % (len(rows), ", ".join("%s %d" % kv for kv in n.most_common())))
    reg = collections.Counter(r.get("sub") for r in rows if r["class"] == "registers")
    if reg:
        print("  registers: " + ", ".join("%s %d" % kv for kv in reg.most_common()))
    scored = [r for r in rows if "truth" in r]
    if scored:
        ok = sum(truth_ok(r) for r in scored)
        print("\ntruth: %d of %d (%.1f%%) classified as their truth" % (ok, len(scored), 100.0 * ok / len(scored)))
        by = collections.defaultdict(list)
        for r in scored:
            t = r["truth"]
            by[t if isinstance(t, str) else "|".join(t)].append(r)
        print("  %-36s %5s %5s  %s" % ("truth", "rows", "ok", "classified as (misses)"))
        for t in sorted(by):
            rs = by[t]
            k = sum(truth_ok(r) for r in rs)
            miss = collections.Counter(r["class"] + ("/" + r["sub"] if r.get("sub") else "") for r in rs
                                       if not truth_ok(r))
            print("  %-36s %5d %5d  %s" % (t, len(rs), k, ", ".join("%s %d" % kv for kv in miss.most_common(5))))


# ---- synthetic near misses ----

def parse_s(path):
    out = []
    for ln in open(path):
        p = ln.split(None, 2)
        if len(p) >= 2 and re.fullmatch(r"(?:0x)?[0-9a-fA-F]+:?", p[0]):
            out.append([int(p[0].rstrip(":"), 16), p[1], p[2].strip() if len(p) > 2 else ""])
    return out


def emit_s(rows, targets):
    """Text of rows [va, mn, ops] with internal jump targets (row index -> target row index) re-pointed."""
    vas = [r[0] for r in rows]
    out = []
    for k, (va, mn, ops) in enumerate(rows):
        if k in targets and targets[k] is not None:
            ops = "0x%x" % vas[targets[k]] if targets[k] < len(vas) else ops
        out.append("%08x  %s  %s" % (va, mn, ops))
    return "\n".join(out) + "\n"


REGPART = {"eax": "(?:e?ax|a[lh])", "ebx": "(?:e?bx|b[lh])", "ecx": "(?:e?cx|c[lh])", "edx": "(?:e?dx|d[lh])",
           "esi": "e?si", "edi": "e?di"}
ESPD = r"\[esp \+ (0x[0-9a-f]+|\d+)\]"


def cs_num(v):
    """A displacement as capstone prints it: decimal below 10, hex from 10."""
    return str(v) if v < 10 else "0x%x" % v


PERTURB = ("saved", "scratch", "x87", "commute", "cmp", "sib", "fsub", "fxch", "order", "motion", "slot", "frame",
           "invert", "delete", "call", "value", "tail", "pushpop", "pad", "headorder", "sink", "bias", "layout")
EXPECT = {"saved": "registers/callee-saved", "scratch": "registers/scratch", "commute": "operand-order",
          "cmp": "operand-order", "sib": "operand-order", "fsub": "operand-order", "order": "issue-order",
          "motion": "motion", "slot": "slots", "frame": "frame-size", "invert": "block-order", "delete": "count",
          "call": "calls", "value": "values", "tail": "tail-merge", "x87": "registers/x87", "fxch": "x87-fxch",
          "pushpop": "saved-set", "pad": "pad", "headorder": "issue-order", "sink": "motion",
          "bias": "values/biased-pointer", "layout": "values/"}       # `values/`: values with no sub-class


def perturb(rows, kind, rng):
    """A near miss of a known class made from an original's rows ([va, mn, ops]); None when the function has no
    site for this kind. Jumps keep their targets (by row); row k keeps the original's k-th address."""
    rows = [list(r) for r in rows]
    vas = {r[0]: k for k, r in enumerate(rows)}
    tg = {}
    for k, (va, mn, ops) in enumerate(rows):
        if mn.startswith("j") or mn.startswith("loop"):
            m = re.fullmatch(r"(0x[0-9a-f]+)", ops)
            tg[k] = vas.get(int(m.group(1), 16)) if m else None
    targets_in = {t for t in tg.values() if t is not None}

    def block_ok(k):        # an instruction inside a block: not a jump target, not a jump, call or ret
        return k not in targets_in and not rows[k][1].startswith(("j", "ret", "call", "loop", "push", "pop"))

    old_vas = [r[0] for r in rows]

    def finish(rows2, tg2):
        for k, r in enumerate(rows2):     # the original's addresses by position: pads and tables stay where they were
            r[0] = old_vas[k] if k < len(old_vas) else old_vas[-1] + 4 * (k - len(old_vas) + 1)
        return emit_s(rows2, tg2)

    def swap_regs(r1, r2, lo=0, hi=None, keep_pushpop=True):
        fam1 = {n for n in _FAM32[FAMILY[r1]].split()}
        fam2 = {n for n in _FAM32[FAMILY[r2]].split()}
        m = dict(zip(sorted(fam1, key=width), sorted(fam2, key=width)))
        m.update({v: k for k, v in m.items()})
        n = 0
        for k in range(lo, hi if hi is not None else len(rows)):
            mn, ops = rows[k][1], rows[k][2]
            if keep_pushpop and mn in ("push", "pop") or is_pad(mn, ops):
                continue
            new = REGTOK.sub(lambda q: m.get(q.group(1), q.group(1)), ops)
            n += new != ops
            rows[k][2] = new
        return n

    def is_pad(mn, ops):
        return mn == "nop" or (mn, ops) == ("mov", "edi, edi") or \
            mn == "lea" and re.fullmatch(r"(\w+), (?:dword ptr )?\[\1(?: \+ 0)?\]", ops) is not None

    def used(r):
        return any(re.search(r"\b%s\b" % r, x[2]) for x in rows)

    if kind == "saved":
        cand = [(a, b) for a, b in (("esi", "edi"), ("ebx", "esi"), ("ebx", "edi"), ("ebp", "esi"))
                if used(a) and used(b) and not any(re.search(r"\b(bl|bh|bx)\b", x[2]) for x in rows)
                and not any(x[1] == "mov" and x[2] == "ebp, esp" for x in rows)]
        if not cand:
            return None
        a, b = rng.choice(cand)
        return finish(rows, tg) if swap_regs(a, b) else None
    if kind == "scratch":
        # a window between two calls where both registers are written: a local rotation of eax / ecx / edx
        calls = [k for k, r in enumerate(rows) if r[1] in ("call", "ret")]
        wins = list(zip([-1] + calls, calls))
        rng.shuffle(wins)
        for lo, hi in wins:
            for a, b in (("ecx", "edx"), ("eax", "edx"), ("eax", "ecx")):
                seg = " ".join(rows[k][2] for k in range(lo + 1, hi))
                if re.search(r"\b%s\b" % a, seg) and re.search(r"\b%s\b" % b, seg) and \
                        not any(rows[k][1] in ("rep", "div", "idiv", "mul", "cdq", "movsd", "stosd")
                                for k in range(lo + 1, hi)) and hi - lo > 3:
                    if swap_regs(a, b, lo + 1, hi, keep_pushpop=False):
                        return finish(rows, tg)
        return None
    if kind == "commute":
        cand = [k for k in range(len(rows) - 1) if rows[k][1] in ("mov", "fld") and rows[k + 1][1] in (
            {"mov": ("add", "imul", "and", "or", "xor"), "fld": ("fadd", "fmul")}[rows[k][1]]) and block_ok(k + 1)
            and "," in rows[k + 1][2] if rows[k][1] == "mov"] + \
               [k for k in range(len(rows) - 1) if rows[k][1] == "fld" and rows[k + 1][1] in ("fadd", "fmul")
                and "ptr" in rows[k][2] and "ptr" in rows[k + 1][2]]
        cand2 = []
        for k in cand:
            if rows[k][1] == "mov":
                d, s = [x.strip() for x in rows[k][2].split(",", 1)]
                p = [x.strip() for x in rows[k + 1][2].split(",", 1)]
                if p[0] == d and p[1] != s and REGTOK.fullmatch(d) and d not in s and d not in p[1] and \
                        "ptr" not in p[0] and not re.fullmatch(r"-?(?:0x)?[0-9a-f]+", p[1]):
                    cand2.append((k, d, s, p[1]))
            else:
                cand2.append((k, None, rows[k][2], rows[k + 1][2]))
        tests = [k for k, r in enumerate(rows) if r[1] == "test" and re.fullmatch(r"(\w+), (\w+)", r[2]) and
                 len(set(r[2].split(", "))) == 2]
        if not cand2 and not tests:
            return None
        if cand2 and (not tests or rng.random() < 0.7):
            k, d, s, y = rng.choice(cand2)
            if d is None:
                rows[k][2], rows[k + 1][2] = y, s
            else:
                rows[k][2], rows[k + 1][2] = "%s, %s" % (d, y), "%s, %s" % (d, s)
        else:
            k = rng.choice(tests)
            rows[k][2] = ", ".join(reversed(rows[k][2].split(", ")))
        return finish(rows, tg)
    if kind == "cmp":
        cand = [k for k in range(len(rows) - 1) if rows[k][1] == "cmp" and rows[k + 1][1] in JCC_MIRROR and
                re.fullmatch(r"\w+, (?:\w+|dword ptr \[[^\]]+\])", rows[k][2]) and
                REGTOK.fullmatch(rows[k][2].split(", ")[0]) and rows[k + 1][1] not in ("je", "jne")]
        if not cand:
            return None
        k = rng.choice(cand)
        rows[k][2] = ", ".join(reversed(rows[k][2].split(", ")))
        rows[k + 1][1] = JCC_MIRROR[rows[k + 1][1]]
        return finish(rows, tg)
    if kind == "sib":
        cand = [k for k, r in enumerate(rows) if re.search(r"\[(e\w\w) \+ (e\w\w)(?= [+-]|\])", r[2])
                and not re.search(r"\[(e\w\w) \+ \1\b", r[2])]
        if not cand:
            return None
        k = rng.choice(cand)
        rows[k][2] = re.sub(r"\[(e\w\w) \+ (e\w\w)(?= [+-]|\])", r"[\2 + \1", rows[k][2], 1)
        return finish(rows, tg)
    if kind == "fsub":
        cand = [k for k, r in enumerate(rows) if r[1] in X87_REV]
        if not cand:
            return None
        k = rng.choice(cand)
        rows[k][1] = X87_REV[rows[k][1]]
        return finish(rows, tg)
    if kind in ("order", "motion"):
        cand = []
        for k in range(len(rows) - 1):
            if kind == "order" and block_ok(k) and block_ok(k + 1) and rows[k][1:] != rows[k + 1][1:]:
                cand.append(k)
            if kind == "motion" and block_ok(k) and rows[k + 1][1] in JCC_INV and k + 2 in targets_in:
                pass
        if kind == "motion":
            # an instruction from the start of a fall-through block moved up before the compare of the branch above
            for k in range(2, len(rows) - 1):
                if rows[k - 1][1] in JCC_INV and rows[k - 2][1] in ("cmp", "test") and block_ok(k) and \
                        rows[k][1] in ("mov", "lea") and k not in targets_in:
                    cand.append(k)
        if not cand:
            return None
        k = rng.choice(cand)
        if kind == "order":
            rows[k], rows[k + 1] = rows[k + 1], rows[k]
            return finish(rows, tg)
        x = rows.pop(k)
        rows.insert(k - 2, x)
        tg2 = {}
        for s, t in tg.items():
            s2 = s + 1 if k - 2 <= s < k else s
            t2 = (t + 1 if t is not None and k - 2 <= t < k else t)
            tg2[s2] = t2
        return finish(rows, tg2)
    if kind == "slot":
        disps = collections.Counter(int(m.group(1), 0) for r in rows for m in [re.search(ESPD, r[2])] if m)
        if rows and any(r[1] == "mov" and r[2] == "ebp, esp" for r in rows[:6]):
            return None
        frame = next((int(r[2].split(", ")[1], 16) for r in rows[:4] if r[1] == "sub" and r[2].startswith("esp, 0x")),
                     None)
        if not frame:
            return None
        pick = [v for v in disps if v < frame and v % 4 == 0]
        if len(pick) < 2:
            return None
        a, b = rng.sample(sorted(pick), 2)
        sw = {a: b, b: a}
        for r in rows:
            r[2] = re.sub(ESPD, lambda m: "[esp + %s]" % cs_num(sw.get(int(m.group(1), 0), int(m.group(1), 0))), r[2])
        return finish(rows, tg)
    if kind == "frame":
        k = next((k for k, r in enumerate(rows[:4]) if r[1] == "sub" and re.fullmatch(r"esp, 0x[0-9a-f]+", r[2])),
                 None)
        if k is None or any(r[1] == "mov" and r[2] == "ebp, esp" for r in rows[:6]):
            return None
        n = int(rows[k][2].split(", ")[1], 16)
        rows[k][2] = "esp, 0x%x" % (n + 8)

        def bump(m):
            v = int(m.group(1), 0)
            return "[esp + %s]" % cs_num(v + 8 if v >= n else v)
        for r in rows[k + 1:]:
            r[2] = re.sub(ESPD, bump, r[2])
            if r[1] == "add" and r[2] == "esp, 0x%x" % n:
                r[2] = "esp, 0x%x" % (n + 8)
        return finish(rows, tg)
    if kind == "invert":
        # if / else: jcc T; A..; jmp J; T: B..; J:  ->  jncc A'; B..; jmp J; A': A..(without its jmp J); J:
        for k in rng.sample(range(len(rows)), len(rows)):
            if rows[k][1] not in JCC_INV or tg.get(k) is None:
                continue
            t = tg[k]
            if t <= k + 1 or rows[t - 1][1] != "jmp" or tg.get(t - 1) is None:
                continue
            j = tg[t - 1]
            if j <= t or any(s for s in range(k + 1, j) if tg.get(s) is not None and not k < tg[s] <= j) or \
                    any(k < u < j and u not in (t, j) for u in targets_in if any(
                        tg.get(s) == u for s in range(0, k + 1) or range(j, len(rows)))):
                continue
            a_rows, b_rows = list(range(k + 1, t - 1)), list(range(t, j))
            order = list(range(0, k + 1)) + b_rows + [t - 1] + a_rows + list(range(j, len(rows)))
            pos = {old: new for new, old in enumerate(order)}
            new_rows = [rows[o] for o in order]
            new_rows[pos[k]] = [rows[k][0], JCC_INV[rows[k][1]], rows[k][2]]
            tg2 = {}
            for s, tt in tg.items():
                tg2[pos[s]] = pos[tt] if tt is not None else None
            tg2[pos[k]] = pos[a_rows[0]] if a_rows else pos[j]
            return finish(new_rows, tg2)
        return None
    if kind == "delete":
        cand = [k for k in range(len(rows)) if block_ok(k) and rows[k][1] in ("mov", "lea", "add", "and", "or")
                and not is_pad(rows[k][1], rows[k][2]) and rows[k][2] not in ("ebp, esp", "esp, ebp")]
        if not cand:
            return None
        k = rng.choice(cand)
        del rows[k]
        tg2 = {(s - 1 if s > k else s): (t - 1 if t is not None and t > k else t) for s, t in tg.items()}
        return finish(rows, tg2)
    if kind == "call":
        cand = [k for k, r in enumerate(rows) if r[1] == "call" and k not in targets_in]
        if not cand:
            return None
        k = rng.choice(cand)
        del rows[k]
        tg2 = {(s - 1 if s > k else s): (t - 1 if t is not None and t > k else t) for s, t in tg.items()}
        return finish(rows, tg2)
    if kind == "value":
        cand = [k for k, r in enumerate(rows) if re.search(r"\[e(?:ax|bx|cx|dx|si|di) \+ 0x([0-9a-f]+)\]", r[2])
                and r[1] not in ("lea",) and not r[1].startswith("j")]
        if not cand:
            return None
        k = rng.choice(cand)
        rows[k][2] = re.sub(r"\[(e(?:ax|bx|cx|dx|si|di)) \+ 0x([0-9a-f]+)\]",
                            lambda m: "[%s + 0x%x]" % (m.group(1), int(m.group(2), 16) + 4), rows[k][2], 1)
        return finish(rows, tg)
    if kind == "tail":
        # a jmp to a short tail that ends in ret: the tail copied in place of the jmp
        for k in rng.sample(range(len(rows)), len(rows)):
            if rows[k][1] != "jmp" or tg.get(k) is None:
                continue
            t = tg[k]
            e = next((q for q in range(t, min(t + 6, len(rows))) if rows[q][1] in ("ret", "jmp")), None)
            if e is None or rows[e][1] != "ret" or e - t < 1 or any(tg.get(q) is not None for q in range(t, e)):
                continue
            copy = [list(rows[q]) for q in range(t, e + 1)]
            new_rows = rows[:k] + copy + rows[k + 1:]
            d = len(copy) - 1
            tg2 = {}
            for s, tt in tg.items():
                if s == k:
                    continue
                tg2[s + d if s > k else s] = (tt + d if tt is not None and tt > k else tt)
            return finish(new_rows, tg2)
        return None
    def insert(k, row):
        rows.insert(k, row)
        return {(q + 1 if q >= k else q): (t + 1 if t is not None and t >= k else t) for q, t in tg.items()}
    if kind == "x87":
        cand = [k for k, r in enumerate(rows) if re.search(r"\bst\([12]\)", r[2]) and r[1] != "fxch"]
        if not cand:
            return None
        k = rng.choice(cand)
        rows[k][2] = re.sub(r"\bst\(([12])\)", lambda m: "st(%d)" % (3 - int(m.group(1))), rows[k][2], 1)
        return finish(rows, tg)
    if kind == "fxch":
        cand = [k for k, r in enumerate(rows) if r[1] in ("fmul", "fadd", "fmulp", "faddp", "fstp", "fcomp")
                and block_ok(k)]
        if not cand:
            return None
        k = rng.choice(cand)
        return finish(rows, insert(k, [0, "fxch", "st(1)"]))
    if kind == "pushpop":
        free = [r for r in ("ebx", "esi", "edi", "ebp") if not used(r)]
        rets = [k for k, r in enumerate(rows) if r[1] == "ret"]
        if not free or len(rets) != 1 or rows[0][1] != "push" and rows[0][1] != "sub":
            return None
        r = free[0]
        tg2 = insert(rets[0], [0, "pop", r])
        rows.insert(0, [0, "push", r])
        tg2 = {(q + 1): (t + 1 if t is not None else t) for q, t in tg2.items()}
        return finish(rows, tg2)
    if kind == "pad":
        heads = sorted(t for s0, t in tg.items() if t is not None and t <= s0 and t > 0 and
                       rows[t - 1][1] != "jmp")
        if not heads:
            return None
        k = heads[0]
        return finish(rows, insert(k, [0, "lea", "ecx, [ecx]"]))
    if kind == "headorder":     # the first two instructions of a jump's target block issued the other way round
        cand = [t for t in sorted(targets_in) if t + 1 < len(rows) and t + 1 not in targets_in and not any(
            rows[q][1].startswith(("j", "ret", "call", "loop", "push", "pop")) or is_pad(rows[q][1], rows[q][2])
            for q in (t, t + 1)) and rows[t][1:] != rows[t + 1][1:]]
        if not cand:
            return None
        k = rng.choice(cand)
        rows[k], rows[k + 1] = rows[k + 1], rows[k]
        return finish(rows, tg)
    if kind == "sink":          # a mov / lea in front of a jcc moved to the head of the block the jcc jumps to
        cand = [k for k in range(1, len(rows) - 1) if rows[k][1] in JCC_INV and tg.get(k) and tg[k] > k + 1 and
                rows[tg[k] - 1][1] not in ("jmp", "ret") and block_ok(k - 1) and rows[k - 1][1] in ("mov", "lea") and
                not is_pad(rows[k - 1][1], rows[k - 1][2]) and not any(      # not written again on the way
                    rows[q][1:] == rows[k - 1][1:] or
                    rows[q][2].split(",")[0] == rows[k - 1][2].split(",")[0] for q in range(k + 1, tg[k] + 1))]
        if not cand:
            return None
        k = rng.choice(cand)
        t = tg[k]
        rows.insert(t - 1, rows.pop(k - 1))
        move = {q: q - 1 for q in range(k, t)}
        return finish(rows, {move.get(q, q): (t - 1 if u == t else move.get(u, u)) for q, u in tg.items()})
    if kind in ("bias", "layout"):
        # bias: `lea r, [b + X]` starts 8 bytes further along and every displacement off r is 8 less, up to r's next
        # definition; layout: the displacements alone (two or more) 4 more, the pointer made as before
        cand = []
        for k, (_va, mn, ops) in enumerate(rows):
            m = re.fullmatch(r"(e(?:ax|bx|cx|dx|si|di)), (?:\[(e\w\w) \+ (0x[0-9a-f]+|\d)\]|dword ptr \[.*\]|e\w\w)", ops)
            if not m or mn != ("lea" if kind == "bias" else "mov") or kind == "bias" and (
                    m.group(2) in (None, "esp", "ebp", m.group(1))):
                continue
            r, us = m.group(1), []
            for q in range(k + 1, len(rows)):
                o = rows[q][2]
                if is_pad(rows[q][1], o):
                    continue
                if "es:[" in o and r in ("esi", "edi"):     # a string instruction steps it
                    us = None
                    break
                if rows[q][1] == "call" and r in ("eax", "ecx", "edx"):
                    break
                if re.match(r"%s\b" % r, o) and rows[q][1] in ("mov", "lea", "pop", "movzx", "movsx") and "[%s" % r not in o:
                    break
                u = re.search(r"\[%s(?: ([+-]) (0x[0-9a-f]+|\d))?\]" % r, o)
                if u:
                    us.append((q, int((u.group(1) or "+") + (u.group(2) or "0"), 0)))
                    if re.match(r"%s\b" % r, o):
                        break
                elif re.search(r"\b%s\b" % REGPART.get(r, r), o):
                    us = None                   # its value goes elsewhere: not a pointer used through [r + N] only
                    break
            if us and (kind == "bias" or len({v for _q, v in us}) > 1):
                cand.append((k, r, us))
        if not cand:
            return None
        k, r, us = rng.choice(cand)
        n = -8 if kind == "bias" else 4
        if kind == "bias":
            rows[k][2] = re.sub(r"(0x[0-9a-f]+|\d)\]$", lambda m: cs_num(int(m.group(1), 0) + 8) + "]", rows[k][2])
        for q, v in us:
            v += n
            rows[q][2] = re.sub(r"\[%s(?: [+-] (?:0x[0-9a-f]+|\d))?\]" % r, "[%s%s]" % (
                r, " %s %s" % ("-" if v < 0 else "+", cs_num(abs(v))) if v else ""), rows[q][2], 1)
        return finish(rows, tg)
    raise SystemExit("perturb: unknown kind %s (%s)" % (kind, ", ".join(PERTURB)))


# ---- main ----

def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    flags = None
    if "--" in argv:
        k = argv.index("--")
        import shlex                    # every flag goes into the `next:` commands, quoted where the shell needs it
        argv, flag_args = argv[:k], argv[k + 1:]
        flags = shlex.join(flag_args)
    if argv[:1] == ["batch"]:
        ap = argparse.ArgumentParser(prog="neartriage.py batch")
        ap.add_argument("what")
        ap.add_argument("--json")
        ap.add_argument("--rows", action="store_true", help="print every row (default: the summary only)")
        ap.add_argument("-v", action="store_true")
        a = ap.parse_args(argv[1:])
        rows = [run_row(r, flags) for r in manifest_rows(a.what)]
        rows.sort(key=lambda r: r["name"])
        if a.rows or a.v:
            for r in rows:
                show(r["name"], r, a.v)
        summary(rows)
        if a.json:
            with open(a.json, "w") as f:
                json.dump(rows, f, indent=1, sort_keys=True)
        return 0
    if argv[:1] == ["perturb"]:
        ap = argparse.ArgumentParser(prog="neartriage.py perturb")
        ap.add_argument("orig")
        ap.add_argument("kind", choices=PERTURB)
        ap.add_argument("--seed", type=int, default=0)
        ap.add_argument("-o")
        a = ap.parse_args(argv[1:])
        text = perturb(parse_s(a.orig), a.kind, random.Random(a.seed))
        if text is None:
            sys.stderr.write("perturb: %s has no site for %s\n" % (a.orig, a.kind))
            return 2
        if a.o:
            open(a.o, "w").write(text)
        else:
            sys.stdout.write(text)
        return 0
    if argv[:1] == ["listing"]:
        ap = argparse.ArgumentParser(prog="neartriage.py listing", description="one function of a COFF object in the "
                                     "orig.s form (`VA mnemonic operands`) with relocation names: a draft's listing "
                                     "without a /FAsc compile or a script of your own (neartriage.md 1.3)")
        ap.add_argument("obj", help="an object, or a source file (.c .cpp .cc .cxx): compiled first with the flags "
                        "after `--` (`listing SNIPPET.cpp --func F --c2 BUILD -- /O2 /arch:SSE`: try a shape)")
        ap.add_argument("--func", help="decorated name or a part of one (default: the largest function); `all`, or "
                        "a regular expression (one with | * ^ ( [ or a backslash in it; `?` of a decorated name is "
                        "written `\\?`): every function it matches, each under a `; NAME` line")
        ap.add_argument("-o", help="write to this file instead of stdout")
        flags = flag_args if flags else []          # (what followed `--`, taken out above)
        a = ap.parse_args(argv[1:])
        if a.obj.lower().endswith((".c", ".cpp", ".cc", ".cxx")):
            import subprocess
            d = tempfile.mkdtemp(prefix="ntlist_")
            obj = os.path.join(d, os.path.splitext(os.path.basename(a.obj))[0] + ".obj")
            env = dict(os.environ)
            if c2build.table() is not None:
                env["C2_BUILD"] = c2build.name()
            r = subprocess.run([sys.executable, os.path.join(HERE, "msvc.py"), "cl", "/nologo", "/c"] +
                               (flags or ["/O2"]) + ["/Fo" + obj, os.path.abspath(a.obj)], capture_output=True,
                               text=True, env=env)
            if not os.path.exists(obj):
                sys.stderr.write(r.stdout[-3000:] + r.stderr[-1000:])
                sys.stderr.write("neartriage listing: the compile failed (cl %s; flags %s)\n" % (
                    c2build.name() if c2build.table() is not None else "14.00, the default: --c2 BUILD for another",
                    " ".join(flags or ["/O2"])))
                return 2
            a.obj = obj
        multi = a.func == "all" or bool(a.func and re.search(r"[|*^(\[\\]", a.func))
        if multi:                               # several functions of one compile, each under a `; NAME` header
            import coff
            try:
                pat = re.compile("" if a.func == "all" else a.func)
            except re.error as e:
                ap.error("--func %s: not a regular expression (%s)" % (a.func, e))
            names = [f[0] for f in coff.Object(a.obj).functions if pat.search(f[0])]
            if not names:
                sys.stderr.write("neartriage listing: no function of %s matches %s\n" % (a.obj, a.func))
                return 2
            parts = []
            for n_ in names:
                ls_, nm_ = obj_listing(a.obj, n_)
                parts.append("; %s\n" % nm_ + "".join(x + "\n" for x in ls_))
            text = "\n".join(parts)
            if a.o:
                open(a.o, "w").write(text)
                sys.stderr.write("neartriage: %d function(s) -> %s\n" % (len(names), a.o))
            else:
                sys.stdout.write(text)
            return 0
        lines, name = obj_listing(a.obj, a.func)
        text = "".join(x + "\n" for x in lines)
        if a.o:
            open(a.o, "w").write(text)
            sys.stderr.write("neartriage: %s, %d instruction(s) -> %s\n" % (name, len(lines), a.o))
        else:
            sys.stdout.write(text)
        return 0
    ap = argparse.ArgumentParser(usage=__doc__.split("\n\n")[1][len("usage: "):],
                                 description="docs/c2/neartriage.md; batch / perturb: `neartriage.py batch --help`")
    ap.add_argument("files", nargs="+", help="ORIG DRAFT, or DRAFT with --image")
    ap.add_argument("--image", help="the original's image: with --va and --size in place of ORIG; next to ORIG (any mode: "
                    "the verdict, --regions, --region, --by-case) to read the jump tables and constants from")
    ap.add_argument("--cold", help="VA:SIZE[,VA:SIZE ..] of the function's cold parts, with --va and --size")
    ap.add_argument("--by-case", action="store_true", help="one row per switch case, paired by the case values")
    ap.add_argument("--regions", action="store_true",
                    help="a big function region by region (cut at the original's calls, compares and branches): the "
                         "instruction counts and opcode differences per region, then the differing blocks with "
                         "registers, frame slots and targets masked")
    ap.add_argument("--cut", choices=("all", "calls", "branches"), default="all",
                    help="--regions: where a region ends: all (calls, jumps, compares, square roots), calls, branches")
    ap.add_argument("--every", type=int, default=1, metavar="K", help="--regions: keep each K-th region end only")
    ap.add_argument("--region", type=int, metavar="K",
                    help="--regions: region K alone, every line side by side (= same, ~ same up to registers / slots)")
    ap.add_argument("--min-lines", type=int, default=3, help="--regions: print differing blocks of N or more lines (3)")
    ap.add_argument("--top", type=int, default=30, help="--regions: the N regions with the largest differences (30)")
    ap.add_argument("--va")
    ap.add_argument("--size")
    ap.add_argument("--func")
    ap.add_argument("--src")
    ap.add_argument("--json")
    ap.add_argument("-v", action="store_true", help="the detail lines")
    a = ap.parse_args(argv)
    if a.image and len(a.files) == 1:
        if not (a.va and a.size) or len(a.files) != 1:
            ap.error("--image needs --va, --size and one DRAFT")
        orig_path, draft = None, a.files[0]
        orig = read_orig(image=a.image, va=int(a.va, 16), size=int(a.size, 0), cold=parse_cold(a.cold))
    else:
        if len(a.files) != 2:
            ap.error("give ORIG DRAFT")
        if a.cold:
            ap.error("--cold goes with --image, one DRAFT, --va and --size")
        orig_path, draft = a.files
        orig = read_orig(orig_path, func=a.func)
    try:
        osize = orig.addrs[-1] - orig.addrs[0] + 1 if len(orig.addrs) > 1 else None
    except Exception:
        osize = None
    lst, f = read_draft(draft, a.func, getattr(orig, "va0", None), osize, True)
    if f:                                       # the draft's function, always named (an object holds many): on
        # stdout when the tool chose it, on stderr when --func named it (the rows' first line stays the verdict)
        print("%-24s draft function: %s" % (os.path.basename(draft), f), file=sys.stdout if not a.func else sys.stderr)
        for n_ in [x for x in getattr(lst, "notes", []) if x.startswith("draft function ")]:
            print("%-24s note: %s" % (os.path.basename(draft), n_))
    ctx = dict(src=a.src, func=a.func or f, orig=orig_path or "orig.s", draft=draft, flags=flags)
    if a.by_case:
        import neartriage_cases
        rows, notes, n = neartriage_cases.run(orig, lst, ctx, Img(a.image).read if a.image else None)
        notes = [x for y in (orig, lst) for x in [getattr(y, "dropped", None)] + getattr(y, "notes", []) if x] + notes
        notes = [first_tag(x) for x in frame_lines(frame_facts(orig), frame_facts(lst))] + notes
        if not n:
            notes.append("no switch found on both sides: the row is the function in walk order")
        neartriage_cases.show(rows, notes, a.v)
        if a.json:
            with open(a.json, "w") as fo:
                json.dump(dict(rows=rows, notes=notes), fo, indent=1, sort_keys=True)
        return 0
    if a.regions or a.region is not None:
        A, B = sides(orig, lst)
        if a.region is None:                    # (--region K is one region's text: the function-wide lines are
            for d in frame_lines(frame_facts(orig), frame_facts(lst)):       # those of the run without it)
                print("%-24s %s" % (os.path.basename(draft), first_tag(d)))
        rr = regions(A, B, a.min_lines, a.cut, a.every)
        try:
            rr["cases"] = case_check(orig, lst, Img(a.image).read if a.image else None)
        except Exception:
            rr["cases"] = None
        if rr["cases"]:
            cc = rr["cases"]
            ho, hd = cc.pop("heads")
            for m in rr.get("moved", []):
                inside = lambda sp, hs: sp and None not in sp and any(sp[0] <= h <= sp[1] for h in hs)
                m["case_body"] = bool(cc["order"] or inside(m.get("orig_span"), ho) or inside(m.get("draft_span"), hd))
            if cc["order"]:
                print("%-24s case bodies in another order: the original's order is %s (the draft's: %s): `--by-case` "
                      "pairs the cases by value" % (os.path.basename(draft), cc["order"], cc["draft_order"]))
            elif cc["unread"]:
                print("%-24s switch: the order of the case bodies was not checked: %s" % (os.path.basename(draft),
                                                                                          cc["unread"]))
        if a.region is not None:
            lines = region_full(A, B, rr, a.region)
            if a.image and not X64:             # the original's float constants by value
                try:
                    rd_ = Img(a.image).read
                    lines = annotate_consts(lines, float_consts(orig, rd_), const_diffs(
                        A, B, rr["pairs"], const_values(orig, rd_), draft_const_values(lst)))
                except Exception:
                    pass
            print("\n".join(lines))
            return 0
        show_regions(rr, a.top, a.min_lines)
        print("\none region in full, side by side: --regions --region K")
        if a.json:
            with open(a.json, "w") as fo:
                json.dump(rr, fo, indent=1, sort_keys=True)
        return 0
    r = triage(orig, lst, ctx)
    r["name"] = os.path.basename(draft)
    if r["class"] != "match" and not X64:
        try:                                    # a switch: the case order first; paired-site findings only when sound
            cc = case_check(orig, lst, Img(a.image).read if a.image else None)
            A_, B_ = sides(orig, lst)
            share = regions(A_, B_, a.min_lines, a.cut, a.every)["in_place_share"]
            distrust_sites(r, cc, share, dict(ctx, image=a.image, build=c2build.cli_name() if c2build.table() is not None else None))
            r["case_order"] = cc and {k: cc[k] for k in ("order", "draft_order", "unread")}
            r["in_place_share"] = share
        except Exception as e:
            if any(is_table_jump(S_) for S_ in sides(orig, lst)):
                r["frame"].insert(0, "switch: the function has a jump table and the order of its case bodies was not "
                                  "checked: the check failed (%s). Every line below may be unreliable%s" % (
                                      e, "" if a.image else ": give `--image EXE` next to ORIG, or `#table` lines"))
            else:
                r["notes"].append("the case-order / in-place check failed (%s)" % e)
    if a.image and not X64:                     # paired float constants that are another number in the draft: the
        try:                                    # keys mask both as `[A]`, so a match by bytes can still hide one
            A_, B_ = sides(orig, lst)
            cdf = const_diffs(A_, B_, regions(A_, B_, a.min_lines, a.cut, a.every)["pairs"],
                              const_values(orig, Img(a.image).read), draft_const_values(lst))
            if cdf:
                r["const_diffs"] = cdf
                r["notes"].insert(0, "values: %d paired instruction(s) read another float constant than the "
                                  "original's (original / draft): %s" % (len(cdf), "; ".join(
                                      "0x%x %.9g / %s %.9g" % (o_, vo, "0x%x" % d_ if d_ is not None else "?", vd)
                                      for o_, d_, vo, vd in cdf[:6])))
        except Exception:
            pass
    if a.image and a.va and a.size and not X64 and r["class"] != "match":
        import rettype                          # what the original's callers do with eax against the draft's declaration
        h = rettype.hint(a.image, int(a.va, 16), int(a.size, 0), f)
        r["notes"] += [h] if h else []
    show(r["name"], r, True)
    if a.json:
        with open(a.json, "w") as fo:
            json.dump(r, fo, indent=1, sort_keys=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
