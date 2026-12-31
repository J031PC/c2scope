#!/usr/bin/env python3
"""Every tail and head merge of the late flow optimiser, and why each candidate pair stopped.  Doc: docs/c2/il_fg.md §7.5

usage: c2trace.py merges <src> --func SUBSTR [--pairs] [--off HEX,..] [--all] [--keep DIR] [--max N] [-- <cl args>]
       c2trace.py merges --from DIR/c2trace.log --func SUBSTR [...]   (a log kept by --keep: no compile)
       c2trace.py il <src> --func SUBSTR --merges [...]          (the same report)

FgDoLateFlowOpts (dop2_FinalFlowOpts, mode 2) tries, over the final machine instructions:
  tail  FgTryCommonTailMerge(label) -> FgDoCommonTailMerge(J1, J2) for each pair of `jmp label`: walk back from
        both jumps comparing instructions (FgMdInstrsMatch), then the size rule (layout.md §6)
  ftail FgTryTailMerge(jmp L): the jump's block against the code that falls into L (DAG match, no size rule)
  head  FgTryCommonHeadMerge(label) -> FgDoCommonHeadMerge, and FgTryHeadMerge(jcc): identical leading
        instructions hoisted above the branch
  cross FgCrossJumpRemove(jmp): `jcc; d = s1; jmp; L: d = s2` (il_fg.md §7.3)
For each tail pair it prints the two jumps (tuple, block number in the dump at the pass, source line relative to
the function, listing offset in the final code or `gone`), how many instructions matched, and the verdict:
  merged                      the duplicate was removed (`size` = the size rule's count + credit when it ran)
                              (17.00: `(roles swapped: J2's copy removed)` when J1's walk reached J2's label)
  stop: call target f2 / f1   the first differing instruction is a call to another symbol (the compare is by
                              symbol, not by body: two functions that /OPT:ICF folds later still differ here)
  stop: register ecx / eax    the instructions differ only in a register (scratch rotation, allocation)
  stop: operand X / Y         another operand differs (constant, memory, label)
  stop: instruction A / B     different opcodes
  stop: same text             equal in the dump; refused for what it does not show: an esp reference while
                              _FCantMergeStackRef is set (a jump with tuple+9 bit 8 in a function without a frame
                              pointer), type bits
  stop: other jump / start    the walk reached the other jump or ran out of instructions
  size N <= 20                matched, but the size rule refused (whole-block exception not met)
--pairs lists every pair (default: merged pairs, and refused pairs with at least one matched instruction or a
call/register stop, which are the ones a source edit can change); --off keeps the pairs and merges that involve an
instruction at one of these listing offsets (a jump, or a compared instruction: what to pass for one case of a big
switch); --all also prints FgDoLateFlowOpts runs other than mode 2.
Builds: 14.00 (default), 13.10.3077, 13.10.3052, 13.00.9466, 15.00, 17.00 x64, 19.38 x64.

The hooks, the reading of the log and the report are c2scope's (tools/c2rs/crates/trace/src/merges.rs); this file runs
the traced compile.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace, c2il
from c2trace import c2build

# for icount.py, which traces these hooks with its own: {build: {hook: its text}}, and the hooks' order in a trace
BUILDS = json.loads(c2trace.engine().merges_sites())
KEYS = "late once trytail dotail walk size match ftail cross tryhead dohead jcchead final".split()


def hooks_for(name):
    """The hook texts of a merges trace on the build `name`, in KEYS' order."""
    try:
        return c2trace.engine().merges_hooks(c2trace.ROOT, name)
    except ValueError as e:
        sys.exit(str(e))


def parse(log, hooks=None):
    """[{name, mode, ev}] per run of FgDoLateFlowOpts; an event: {kind, args (the tuples), ret, sub (the events
    inside it)}. ValueError on a log of other hooks."""
    return json.loads(c2trace.engine().merges_events(log, c2trace.ROOT, c2build.name()))


def main(argv):
    ap = argparse.ArgumentParser(prog="c2trace.py merges", usage=__doc__.replace("%", "%%"))
    ap.add_argument("--func", required=True)
    ap.add_argument("--pairs", action="store_true")
    ap.add_argument("--off", help="listing offsets (hex, comma-separated): only what involves them")
    ap.add_argument("--all", action="store_true", help="every FgDoLateFlowOpts run (also mode 0 / funclets)")
    ap.add_argument("--keep")
    ap.add_argument("--max", type=int)
    ap.add_argument("--merges", action="store_true", help=argparse.SUPPRESS)   # `il --merges` forwards here
    ap.add_argument("--from", dest="fromlog", action="store_true",
                    help="SRC is a c2trace.log kept (--keep) by this tool: report it without compiling")
    ap.add_argument("src")
    argv, cl = c2trace.split_cl(argv)
    a = ap.parse_args(argv)
    rc, args = 0, ["--func", a.func] + ["--" + o for o in ("pairs", "all") if getattr(a, o)] + (["--off", a.off] if a.off else [])
    if a.fromlog:
        with open(a.src, errors="replace") as f:
            log = f.read()
    else:
        _img, _hk, rc, out, log = c2trace.run_trace(a.src, hooks_for(c2build.name()), cl, maxn=a.max, keep=a.keep)
        if rc:
            sys.stdout.write(out)
    c2il.report(["merges", "-"] + args, log)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
