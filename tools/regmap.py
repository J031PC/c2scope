#!/usr/bin/env python3
"""Which register each of our variables should have, read off the original's code (inverse constraints for rasim).

usage: c2trace.py regmap <src> --func SUBSTR --asm-vs ORIG.s --asm-func DECORATED [--all] [-- <cl args>]

Compiles src with the traced c2 and takes the final IL at @Encode@4, where every allocated operand is written
`reg=var` (e.g. `edi=s386:1004`). Each instruction is placed in our listing by its encoded offset, our listing is
aligned to the original's disassembly (--asm-vs: 'VA mnemonic operands' lines, as tsweep takes; our side is read as
capstone decodes the listing's code bytes, so operand order is the original's: tsweep.cs_text), and for every
aligned pair with the same mnemonic and the same number of register operands, the register the original has in
the position where we have `var`'s register is a vote for `var`. Per variable it prints our register(s), the
original's votes, and a verdict:

  ok        every vote agrees with our register
  WANTS r   the votes say r (majority)
  mixed     votes for several registers: a split range, or the alignment is off there

Two kinds of difference are not counted as register votes and are reported on their own `#` lines: an address
with the same registers in the other base/index order (`[edx + edi]` against our `[edi + edx]`: the address's
operand order), and two nearby instructions (at most four aligned pairs apart) that the original issues the other
way round (scheduling); the latter are paired crosswise, so their registers are compared with each other.

Every register class the final IL names is covered: integer rows first (the format `rasim want` reads), then XMM
(Color class 6), MMX, and x87. For x87 the "register" is the stack position ST(i) the value has at each aligned
instruction (the final IL writes `ST(2)=var`), so a row says whether the original's stack has the value at the same
depth there; it is a layout check, not a colour to ask rasim for. Each non-integer class starts with a `#` line.

Then it lists swaps (A has what B wants and B has what A wants), which in rasim terms are usually ordering
constraints: of two interfering values with the same candidates, the one coloured first gets the first free
register (regalloc.md section 5). The names are the IL's (`_this`, `s386` = regs' `local386`, `t591`), and the
`regs` names are shown next to them for `rasim need`.

This file compiles and starts the engine: the alignment, the votes and the report are tools/c2rs/crates/trace
(regmap*.rs). The functions below hand its answers to the Python tools that import them.
"""
import argparse, collections, functools, json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace, c2regs, c2scratch, tsweep


@functools.lru_cache(None)
def _norm(mn, ops):
    return tuple(c2regs.rust("norm", ins=(mn, ops)))


def norm(ins):
    """(mnemonic, operands) in lower case, an x87 instruction's ST(0) left out (fmul st(0), st(2): fmul st(2))."""
    return _norm(ins[0], ins[1])


@functools.lru_cache(None)
def regs_name(il_name):
    """The `regs` name of an IL name: `_this` this, `s386` local386."""
    return c2regs.rust("regs_name", name=il_name)


def name_constants(final, segments=False):
    """The final IL with every constant's register operand named by its value (k0, k1, k-1; segments: k0@1, k0@2 per
    definition), as c2force's `reg FUNC k<value> REG` and c2regs.kname name the web."""
    return c2regs.rust("name_constants", final=final, segments=segments)


def final_ops(final):
    """{offset: [(reg, var)]} from the final IL."""
    return {int(o): [tuple(x) for x in v] for o, v in c2regs.rust("final_ops", final=final).items()}


def align(ours, orig):
    """[(our index, orig index)] for aligned instructions with the same mnemonic and operand shape."""
    return [tuple(p) for p in c2regs.rust("align", ours=ours, orig=orig)]


def analyse(final, asm, asm_func, orig, segments=False):
    """(have, votes, where, agree, order, notes), each by (variable, register class): our registers, the original's,
    [(offset, our instruction, the original's, our register, the original's)] where they differ, how many votes agree,
    how many are a commutative operation's operand order."""
    d = c2regs.rust("votes", final=final, segments=segments, listing=sorted(tsweep.listing_cs_offsets(asm, asm_func).items()),
                    orig=[tuple(x) for x in orig])
    have, votes = collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter)
    where, agree, order = collections.defaultdict(list), collections.Counter(), collections.Counter()
    for r in d["by"]:
        k = (r["var"], r["cls"])
        have[k] = collections.Counter(dict(r["have"]))
        if r["votes"]:
            votes[k] = collections.Counter(dict(r["votes"]))
        if r["where"]:
            where[k] = [(w["off"], w["ours"], w["orig"], w["mine"], w["theirs"]) for w in r["where"]]
        agree.update({k: r["agree"]} if r["agree"] else {})
        order.update({k: r["order"]} if r["order"] else {})
    return have, votes, where, agree, order, dict(addr=collections.Counter(dict(d["addr"])), swapped=d["swapped"])


def sources(log, func, nhooks):
    """({IL temp or variable name: where its register comes from}, the final IL) for the function's body run. nhooks:
    the length of the c2scratch list before Color's hooks and the origin hooks. `%s` in a text stands for the name."""
    src, final = c2regs.rust("sources", log, func=func or "", color_at=nhooks, origin_at=nhooks + len(c2scratch._color_hooks()),
                             roles=[r for r, _ in c2scratch.origin_hooks()])
    return src, final


def main(argv):
    if c2trace.c2build.get("arch") == "x64" or "ncol" in (c2trace.c2build.get("hooks") or {}):
        # Color / RegAssign only: cl 17.00 (x64 and x86) allocates with NColor (docs/c2/port-1700.md, tool status)
        sys.exit("c2trace.py regmap: votes for the x86 allocator's rasim; "
                 "on %s use tools/c2ncol.py (NColor's registers) and tools/ncolsim.py whatif" % c2trace.c2build.name())
    ap = argparse.ArgumentParser(prog="c2trace.py regmap", usage=__doc__)
    ap.add_argument("--func", required=True)
    ap.add_argument("--asm-vs", required=True)
    ap.add_argument("--asm-func", required=True)
    ap.add_argument("--all", action="store_true", help="also list the variables that agree")
    ap.add_argument("--keep")
    ap.add_argument("src")
    argv, cl = c2trace.split_cl(argv)
    a = ap.parse_args(argv)
    hooks = c2scratch.HOOKS + c2scratch._color_hooks() + [h for _, h in c2scratch.origin_hooks()]
    with tempfile.TemporaryDirectory(prefix="regmap_") as tmp:
        keep = a.keep or tmp
        _, _, rc, out, _log = c2trace.run_trace(a.src, hooks, cl, keep=keep, quiet=True)
        asm = os.path.join(keep, os.path.splitext(os.path.basename(a.src))[0] + ".asm")
        if rc or not os.path.exists(asm):
            sys.exit("no final IL for %r (compile error?)\n%s" % (a.func, out[-500:]))
        sides = os.path.join(tmp, "sides.json")
        with open(sides, "w") as f:
            json.dump(c2scratch._sides(asm, a.asm_func, a.asm_vs), f)
        sys.stdout.flush()
        return subprocess.call([c2trace.engine_exe(), "trace", "regmap", os.path.join(keep, "c2trace.log"), "--func", a.func, "--sides", sides,
                                "--c2", c2trace.c2build.name()] + ["--all"] * a.all)


if __name__ == "__main__":
    sys.exit(c2trace.pipe_safe(main, sys.argv[1:]))
