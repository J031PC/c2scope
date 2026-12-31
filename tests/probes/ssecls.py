# docs/c2/x87.md 13: under /arch:SSE /fp:fast the instructions say what the classes of the source were.
# tests/data/rules/RX_ssecls.cpp, one untraced compile.
import re as _re


def ssecls_tests():
    what = "ssecls: what SSE code says about the classes"
    if lacking("rules"):
        skip(what, lacking("rules"))
        return
    if not RKEY.startswith(("14.00", "15.00")):
        skip(what, "measured on 14.00 and 15.00 (x87.md 13), not on " + RKEY)
        return
    asm = rule_compile("RX_ssecls.cpp", "/arch:SSE", "/fp:fast", "/GS-")

    def mn(f):
        return [m.group(1) for m in _re.finditer(r"\t ([a-z][a-z0-9]*)[\t\r\n]", rule_proc(asm, "?%s@@" % f))]

    def has(f, *seq):                   # the mnemonics seq in this order (others between)
        it = iter(mn(f))
        return all(any(x == s for x in it) for s in seq)
    c = lambda f, pat: len([x for x in mn(f) if _re.fullmatch(pat, x)])
    check("ssecls 1: sqrtf of a plain float sum: the whole expression on x87; through a one-float class (taken and "
          "returned by value by the sqrt helper): the sum in SSE, stored, fld / fsqrt / fstp, then 1.0 loaded with "
          "movss and divss from memory",
          (c("w1b", r"\w+ss"), has("w1b", "fmul", "fsqrt", "fdivrp"),
           has("w1d", "addss", "movss", "fld", "fsqrt", "fstp", "divss"), c("w1d", r"fdiv\w*|fmul\w*|fadd\w*")),
          (0, True, True, 0))
    check("ssecls 2: a by-value class argument: copied with integer movs when the copy constructor is the compiler's, "
          "as floats when it is written memberwise: fld / fstp straight from memory, movss when the value is in an "
          "xmm register already",
          ((c("w2b", "mov"), c("w2b", "fld|fstp|movss")), (c("w2", "fld"), c("w2", "fstp"), c("w2", "movss")),
           (c("w2c", "movss"), c("w2c", "fld|fstp"))), ((8, 0), (3, 3, 0), (7, 0)))
    check("ssecls 3: value-returning operators: each result is stored with movss to a frame temporary and copied on "
          "with an integer mov pair (3 pairs for a 3-float class); member by member there is no frame and no mov pair",
          (has("w3", "movss", "mov", "mov"), c("w3", "sub") == 1, c("w3", "mov") - c("w3b", "mov"), c("w3b", "sub")),
          (True, True, 6, 0))

    body = lambda f: rule_proc(asm, "?%s@@" % f)
    check("ssecls 4: a multiply by zero is not folded under /fp:fast: by a global it reads the global, by the literal "
          "0.0f the zero is made with xorps (a static const: the constant in memory); x + 0.0f and x * 1.0f fold",
          ((c("zg", "mulss"), "g_zero" in body("zg"), c("zg", "xorps")), (c("zl", "mulss"), c("zl", "xorps")),
           (c("zs", "mulss"), "__real@00000000" in body("zs")), (c("zf", "mulss|addss|fmul\\w*|fadd\\w*"),)),
          ((2, True, 0), (2, 1), (1, True), (0,)))


ssecls_tests()
