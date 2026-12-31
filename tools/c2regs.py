#!/usr/bin/env python3
"""Register-allocation report for one function, from a traced compile.  Doc: docs/c2/tracer.md, docs/c2/regalloc.md

usage: c2trace.py regs <src> [--func SUBSTR] [--all-classes] [--raw] [--keep DIR] [-- <cl args>]
       c2trace.py regs --log KEEP/c2trace.log [--func SUBSTR] [--export PATH [--export-only]]   from a kept log

For every function whose decorated name contains SUBSTR (default: all), prints the globregs (register candidates:
user variables, parameters, multi-def temporaries) in the order c2's Color loop pops them off its priority list,
with the numbers the decision is made from:

  prio    GLOBREG.prio (+0x0c): Σ_blocks (cost of refs in block)·P_B·w_B − Σ_live-through P_B·w_B (regalloc.md §3.2)
  benefit GLOBREG.benefit (+0x40): Σ cost·w; <= 0 means "spill" (with one /O2 exception, §3.1)
  refs    GLOBREG.nrefs (+0x24)
  def     GLOBREG.defOrd (+0x44), the tie-break among equal prio: the LARGER def is popped first, in every
          register class (int, x87, XMM) and on all three c2 builds (InsertInList sorts by prio descending, then
          defOrd descending; 13.10's x87 list, FPAddToPriorityList, compares the same way). defOrd numbers the
          instructions with the blocks in list order and each block walked backwards, so inside one block the
          value defined EARLIER has the larger def and goes first, and across blocks the value defined in the
          LATER block goes first. Same prio and same def (immediates: def 0; split pieces: the parent's def): the
          web inserted last goes first. A web with benefit <= 0 is not in this order: it is deferred
          (InsertByBenefit) and pops a second time showing its list neighbour's prio.
          Probe: tests/data/tieorder.c (regalloc.md section 3.4).
  src     (--why) source line offsets of the block's instructions, counted from the function's first line
          (the line with its name; offset 0 also covers compiler-made code such as the entry)
  cands   the registers ChoosePhysReg considered (only free ones are tried) with their preference weight;
          the lowest weight wins, ties go to the earlier one in eax ecx edx esi edi ebx ebp

After the table: every local and parameter with no row ("not in the table"), with the phase that dropped it:
propagated away by GlobalOptimize, only its address used, volatile, a type the candidate test rejects,
address-taken, kept in memory before Color, or a globreg spilled, folded or left without a register before its pop
(the pop that took its last register is named). Exported as `missing`.

Globregs are popped in priority order, so a variable that should have got a register another one got must
outrank it: compare their prio (and the per-block terms that make it up), not the source order. Short-lived
single-def temporaries are not globregs: regasg's scratch pass gives them eax/ecx/edx later (regalloc.md §4).

This file compiles and starts the engine: the hooks, the reading of the log, the report and the snapshot are
tools/c2rs/crates/trace (regs*.rs). The functions below hand their records to the Python tools that import them.
"""
import argparse, json, os, re, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace


def rust(call, log="", **kw):
    """One answer of the trace reports in the Rust engine (tools/c2rs/crates/trace/src/api.rs)."""
    return json.loads(c2trace.engine().trace_call(json.dumps(dict(kw, call=call, build=c2trace.c2build.name(), root=c2trace.ROOT)), log))


_LISTS = rust("hooks")
HOOKS = c2trace.c2build.Unported("regs") if _LISTS["regs"] is None else _LISTS["regs"]
PIECE_HOOK, PIECE_COST_HOOKS = _LISTS["piece"], _LISTS["piece_cost"]         # --pieces: three more hooks


def _function(d, log, func, k):
    """One function of regs_snapshot.rs's `View` as the dict the tools read: addresses as numbers, (pass, block) keys."""
    num = lambda x: int(x, 16) if x is not None else None
    rows = [dict(r, gr=num(r["gr"])) for r in d["rows"]]
    for r in rows:
        if "choice" in r:
            r["choice"] = dict(r["choice"], nbrs=[dict(n, gr=num(n["gr"])) for n in r["choice"]["nbrs"]],
                               partners=[dict(p, gr=num(p["gr"])) for p in r["choice"]["partners"]])
    fn = dict(name=d["name"], base=d["base"], rows=rows, bborder=d["bborder"], ilb=d["ilb"], _fields=d["fields"], missing=d["missing"],
              lines={b: set(v) for b, v in d["lines"].items()}, pcls={}, blkP={}, blkbb={}, bbs=[], byblock={}, passes={}, immof={},
              splitrm={int(n): [num(g) for g in v] for n, v in d["splitrm"].items()}, _source=(log, func, k))
    if d["dec"] is not None:
        fn["dec"] = [dict(e, gr=num(e["gr"])) for e in d["dec"]]
    if d["fp"] is not None:
        fn["fp"] = dict(ev=d["fp"])
    for p in d["passes"]:
        n = p["n"]
        fn["pcls"][n] = p["cls"]
        for b, w, P, bb in p["blocks"]:
            fn["blkP"][n, b], fn["blkbb"][n, b] = (w, P), bb
            if n == 1:
                fn["bbs"].append((b, w, P, bb))
        for b, nm, g, cost, delta in p["terms"]:
            fn["byblock"].setdefault((n, b), []).append((nm, num(g), cost, delta))
            if nm != "?":
                tot = fn["passes"].setdefault(n, {})
                tot[nm, num(g)] = tot.get((nm, num(g)), 0) + delta
        fn["immof"].update({(n, num(g)): im for g, im in p["imm"].items()})
    return fn


def parse(log, func):
    """The functions matching `func` in a regs compile's log, for realize, c2force, tsweep, rwsweep, helpersweep, constregs."""
    return [_function(d, log, func or "", k) for k, d in enumerate(rust("regs", log, func=func or "", pieces=False))]


def export(fn):
    """The snapshot rasim reads, of a function `parse` gave."""
    log, func, k = fn["_source"]
    return rust("regs_export", log, func=func, pieces=False, k=k)


def missing(fn):
    """[(name, kind, reason)] of the locals and parameters without a row; None: the log has no candidate events."""
    return None if fn["missing"] is None else [(m["name"], m["kind"], m["reason"]) for m in fn["missing"]]


def kname(im):
    """The value name of an integer-constant candidate (`k0`, `k-1`, `k1000`: what c2force's `reg FUNC k0 REG` and the
    DLL call it; every constant's regs row is `imm0`), else None. Takes a row or its `imm` dict."""
    im = im.get("imm", im) if isinstance(im, dict) else None
    return "k%d" % im["value"] if im and im.get("kind") == "const" and isinstance(im.get("value"), int) else None


def main(argv):
    if c2trace.c2build.get("arch") == "x64" or "ncol" in (c2trace.c2build.get("hooks") or {}):
        # Color / RegAssign only: cl 17.00 (x64 and x86) allocates with NColor (docs/c2/port-1700.md, tool status)
        sys.exit("c2trace.py regs: the x86 allocator (Color); %s allocates with NColor: "
                 "use tools/c2ncol.py (traced) or tools/ncolsim.py (model)" % c2trace.c2build.name())
    ap = argparse.ArgumentParser(prog="c2trace.py regs", usage=__doc__)
    ap.add_argument("--func")
    ap.add_argument("--all-classes", action="store_true")
    ap.add_argument("--block", type=int, help="N: list every value competing in block N (per Spillcosts pass)")
    ap.add_argument("--blocks", help="LO-HI: print the IL (at Color entry) of blocks LO..HI (pass-1 numbers, or "
                    "--pass N's)")
    ap.add_argument("--pass", dest="npass", type=int, help="N: --blocks and --block number blocks as Spillcosts pass N "
                    "does (--why and rasim --pass N use the pass a web was costed in; later passes renumber)")
    ap.add_argument("--why", default="", help="comma-separated variable names (or *) to break their prio down by block")
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--export", help="write a JSON snapshot of the allocation for rasim (tools/c2rs) (of the first function "
                    "matched; a path with %%s writes one per function, %%s = its decorated name)")
    ap.add_argument("--keep")
    ap.add_argument("--spilldumps", action="store_true", help="also export the IL as GLOBREG numbers at the entry "
                    "of every Spillcosts pass (key sdumps)")
    ap.add_argument("--pieces", action="store_true", help="also export the IL as GLOBREG numbers at every split round "
                    "(snapshot key gdumps: the inputs of rasim's piece model, regalloc.md 3.6.11; large for big functions)")
    ap.add_argument("--log", help="read this c2trace.log (of an earlier `regs --keep DIR` with the same build and "
                    "--pieces) instead of compiling: no SRC, no --raw, no x87 key")
    ap.add_argument("--export-only", action="store_true", help="with --export: write the snapshots, no report")
    ap.add_argument("src", nargs="?")
    cl = []
    if "--" in argv:
        k = argv.index("--")
        argv, cl = argv[:k], argv[k + 1:]
    a = ap.parse_args(argv)
    a.cl = cl
    if not a.log and not a.src:
        ap.error("need SRC (or --log LOG)")
    if a.export_only and not a.export:
        ap.error("--export-only needs --export")
    if a.log and a.raw:
        ap.error("--raw needs a compile (SRC)")
    hooks_ = list(HOOKS)
    if a.pieces:
        hooks_ += [PIECE_HOOK] + PIECE_COST_HOOKS
    if a.spilldumps and PIECE_HOOK and "=" not in hooks_[7]:
        hooks_[7] += "=" + PIECE_HOOK.partition("=")[2]      # the dump rides on the Spillcosts hook itself (a second hook there crashes)
    with tempfile.TemporaryDirectory(prefix="c2regs_") as tmp:
        rc, path = 0, a.log
        if a.log:
            log = regs_log(a.log, hooks_)
            if log is not None:
                path = os.path.join(tmp, "c2trace.log")
                with open(path, "w") as fp:
                    fp.write(log)
        else:
            path = os.path.join(a.keep or tmp, "c2trace.log")
            _, hooks, rc, out, log = c2trace.run_trace(a.src, hooks_, a.cl, keep=a.keep or tmp)
            if a.pieces and c2trace.c2build.name() != c2trace.c2build.DEFAULT and "# gdump 1" not in log[:4096]:
                sys.stderr.write("c2regs: the c2trace.dll that ran this compile has no globreg view ('^'): no gdumps "
                                 "(a compile server's copy? C2TRACE_REMOTE=0 compiles here)\n")
            if rc:
                sys.stdout.write(out)
            if a.raw:
                sys.stdout.write(c2trace.decode(log, hooks, False))
        cmd = [c2trace.engine_exe(), "trace", "regs", path, "--c2", c2trace.c2build.name()]
        for o, v in (("--func", a.func), ("--why", a.why), ("--block", a.block), ("--blocks", a.blocks), ("--pass", a.npass), ("--export", a.export)):
            cmd += [o, str(v)] if v not in (None, "") else []
        cmd += [o for o, v in (("--pieces", a.pieces), ("--all-classes", a.all_classes), ("--export-only", a.export_only)) if v]
        sys.stdout.flush()
        ran = subprocess.call(cmd)
    if ran == 0 and a.export and not a.log:
        _add_x87(a)                      # 14.00 / 15.00: snapshot key x87 (tools/c2x87.py)
    return ran or rc


def regs_log(path, hooks):
    """The text of a kept c2trace.log with its hooks renumbered to `hooks`, from the c2trace.cfg beside it (a log another
    tool kept puts its own hooks first); None: read the file as it is."""
    cfg = os.path.join(os.path.dirname(os.path.abspath(path)), "c2trace.cfg")
    if not os.path.exists(cfg):
        return None
    img, ours = c2trace.Image("c2"), []
    for h in hooks:
        try:
            p = c2trace.parse_hook(img, h)
            ours.append(dict(rva=p["va"] - img.base, enter=p["e"], exit=p["x"]))
        except SystemExit:
            ours.append(None)
    with open(path, errors="replace") as fp, open(cfg, errors="replace") as fc:
        try:
            r = rust("renumber", fp.read(), cfg=fc.read(), hooks=ours)
        except ValueError as e:
            sys.exit("c2regs: %s: %s (%s)" % (path, e, cfg))
    if r["log"] is not None:
        sys.stderr.write("c2regs: %s: %d of its %d hooks are regs hooks (renumbered from %s)\n" % (path, r["ours"], r["hooks"], os.path.basename(cfg)))
    return r["log"]


def _add_x87(a):
    """14.00 / 15.00: the x87 stack decisions after Color (tools/c2x87.py, docs/c2/x87.md section 12) as snapshot key
    x87, from one more traced compile; skipped on 13.10 (FPColor), on the Xbox 360 builds (PowerPC: no x87 stack)
    and with C2X87=0."""
    if os.environ.get("C2X87") == "0" or c2trace.c2build.v13() or c2trace.c2build.get("arch") == "ppc":
        return
    try:
        import c2x87
        fx, callees = c2x87.collect(a.src, a.func or "", a.cl)
        for f in fx:
            p = a.export % re.sub(r"[^\w@$]+", "_", f["name"])[:120] if "%s" in a.export else a.export
            if os.path.exists(p):
                snap = json.load(open(p))
                if f["name"] == snap.get("func"):
                    snap["x87"] = c2x87.export(f, callees, a.cl)
                    json.dump(snap, open(p, "w"), indent=0)
    except SystemExit as e:
        sys.stderr.write("c2regs: no x87 key (%s)\n" % e)


if __name__ == "__main__":
    sys.exit(c2trace.pipe_safe(main, sys.argv[1:]))
