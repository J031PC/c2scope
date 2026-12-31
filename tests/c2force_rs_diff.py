#!/usr/bin/env python3
"""The Rust c2force code (tools/c2rs/crates/c2force) against the Python reference in tools/c2force.py.

    uv run python tests/c2force_rs_diff.py [CASES.json.gz ..] [-v]
    uv run python tests/c2force_rs_diff.py --asm A.asm B.asm ..      (asm_cases)
    uv run python tests/c2force_rs_diff.py --logs LOG|DIR ..         (log_cases)

Log tables (log.rs): the saved logs tests/data/c2force/rs/*.log.gz (the `# c2force` lines of forced compiles), each
table of force_log .. scratch_log from both.

Frame derives (frame.rs): recorded `frame` payloads (a slots snapshot and the original's offsets) through derive_slots_py,
derive_colours_py and derive_members_py and through the binary, with the votes moved (frame_variants).

Regs helpers (regs.rs): recorded regs reports (the part c2force.py hands over), every op asked for each of the
report's names, rows and registers (regs_cases).

Reviews (review.rs): every call of il_return, return_review, il_calls and call_review is run in both and compared.
Without arguments the cases are the fixtures tests/data/c2force/rs/*.json.gz, plus variants made from each: every
of: no original, no unforced compile, the unforced compile as the forced one, the directive lines with and
without a `slot` line, each return kind. A new fixture: run anything that reviews
(the probes tests/probes/c2force_retval.py and c2force_regarg.py made probes.json.gz) with C2FORCE_RS_RECORD=FILE
(one case per line), then gzip the lines as one JSON list.
"""
import glob
import collections
import gzip
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import c2force as C  # noqa: E402


def rows(d):
    if d is None:
        return None
    r = C.Rows(tuple(x) for x in d["rows"])
    r.text = None if d.get("text") is None else {int(a): t for a, t in d["text"].items()}
    r.callee = None if d.get("callee") is None else {int(a): t for a, t in d["callee"].items()}
    return r


def variants(c):
    yield c
    if c["op"] in ("ret", "call"):
        for drop in (("orig",), ("unforced",), ("orig", "unforced")):
            yield dict(c, **{k: None for k in drop})
        yield dict(c, unforced=c["forced"])
        yield dict(c, orig=c["unforced"])
        fam = ("eax", "edx", "ecx") if c["arch"] == "x86" else ("rax", "rcx", "rdx", "r8", "xmm0")
        for r in fam:
            yield dict(c, lines=["reg F v %s" % r])
            yield dict(c, lines=["scratch F t1 %s" % r, "slot F x -8"], unforced=c["forced"])
    if c["op"] == "ret":
        for k in ("void", "int", "int64", "x87", "xmm", "other", "mixed"):
            yield dict(c, kind=k)
    if c["op"] == "call":
        for sl in ([], [0], [1], [0, 1], [2, 3]):
            yield dict(c, calls=[[k, sl, n] for k, _s, n in c["calls"]])
        yield dict(c, calls=[["indirect", s, n] for _k, s, n in c["calls"]])


def asm_cases(paths):
    """--asm A.asm B.asm ..: cases from our listings of one source by several compiles (other flags or builds): each
    function of A as the forced code and the original, the same function of the next listing as the unforced compile;
    its calls as the IL would name them, passing nothing."""
    import re
    import tsweep
    out = []
    for k, path in enumerate(paths):
        other = paths[(k + 1) % len(paths)]
        names = re.findall(r"^(\S+)\s+PROC\b", open(path, errors="replace").read(), re.M)
        for fn in names:
            try:
                f = C.rows_x86(tsweep.listing_instrs(path, fn))
                u = C.rows_x86(tsweep.listing_instrs(other, fn))
            except (Exception, SystemExit):
                continue
            if not f:
                continue
            rw = lambda r: None if r is None else C._rs_rows(r)
            calls = [[key, [], []] for key in dict.fromkeys((f.callee or {}).values()) if key]
            base = {"arch": "x86", "how": "h", "forced": rw(f), "orig": rw(f), "unforced": rw(u), "lines": []}
            out.append(dict(base, op="ret", kind="void"))
            if calls:
                out.append(dict(base, op="call", calls=calls))
    return out


LOGS = ("force", "slot", "colour", "order", "dest", "swap", "spill", "fpreg", "prio", "riscify", "scratch")


def canon(x):
    if isinstance(x, dict):
        return {repr(k): canon(v) for k, v in x.items() if v != []}
    if isinstance(x, (list, tuple)):
        return [canon(v) for v in x]
    return x


def log_cases(paths):
    """--logs LOG|DIR ..: each *_log table of c2force.py (force_log .. scratch_log) from the Rust reader (log.rs)
    against its Python scan, on trace logs of forced compiles (a DIR: every c2trace.log under it; .gz is read).
    -> (cases, differing)."""
    n = bad = 0
    logs = []
    for p in paths:
        if os.path.isdir(p):
            logs += [os.path.join(d, f) for d, _s, fs in os.walk(p) for f in fs if f == "c2trace.log"]
        else:
            logs.append(p)
    for p in sorted(logs):
        text = (gzip.open(p, "rt", errors="replace") if p.endswith(".gz") else open(p, errors="replace")).read()
        for name in LOGS:
            py = canon(getattr(C, name + "_log_py")(text))
            rs = canon(getattr(C, name + "_log")(text))
            n += 1
            if json.loads(json.dumps(py)) != json.loads(json.dumps(rs)):
                bad += 1
                if bad <= 3:
                    a_, b_ = json.dumps(py, sort_keys=True), json.dumps(rs, sort_keys=True)
                    k = next((i for i, (x, y) in enumerate(zip(a_, b_)) if x != y), min(len(a_), len(b_)))
                    print("DIFF %s %s_log\n  py ..%s\n  rs ..%s" % (p, name, a_[max(0, k - 200):k + 200],
                                                                  b_[max(0, k - 200):k + 200]))
        for cnt in ((1, 0, 0, 0), (3, 2, 2, 1), (0, 4, 0, 3), (6, 0, 5, 0), (2, 3, 4, 5), (12, 6, 9, 8)):   # noops (lib.rs)
            cur = dict(zip(C.KINDS, [[0] * c for c in cnt + (2, 1)]))
            py, rs = sorted(C.noops_py(cur, text)), sorted(C.noops(cur, text))
            n += 1
            if py != rs:
                bad += 1
                if bad <= 3:
                    print("DIFF %s noops %s\n  py %s\n  rs %s" % (p, cnt, py, rs))
        for name, py_, rs_ in (("force_log64", C.force_log64_py, C.force_log64), ("flow_sites", C.flow_sites_py, C.flow_sites),
                               ("inline_sites", C.inline_sites_py, C.inline_sites)):
            fns = [None] + sorted({x.split()[3] for x in text.splitlines() if x.startswith(("# c2force flow ", "# c2force inline-site "))
                                   and len(x.split()) > 3})[:3]
            for fn in ([None] if name == "force_log64" else fns):
                py, rs = (canon(py_(text)), canon(rs_(text))) if name == "force_log64" else (py_(text, fn), rs_(text, fn))
                n += 1
                if json.loads(json.dumps(py)) != json.loads(json.dumps(rs)):
                    bad += 1
                    if bad <= 3:
                        print("DIFF %s %s(%s)\n  py %s\n  rs %s" % (p, name, fn, json.dumps(py)[:600], json.dumps(rs)[:600]))
        import contextlib, io
        fl = [" ".join(m.group(2).split()) for m in map(C.FLDIR.match, text.splitlines()) if m]
        il = [" ".join(m.group(2).split()) for m in map(C.INDIRE.match, text.splitlines()) if m]
        fl = fl + ["tailmerge _nosuch L1,L2 on", "frame _nosuch align pad", "flowlog _f"] if fl else fl
        il = il + ["inline _nosuch _g yes", "inline _nosuch _h#2 no", "inlinelog _f"] if il else il
        for name, dirs, py_, rs_, kw in (("report_flow", fl, C.report_flow_py, C.report_flow, {}),
                                         ("report_inline", il, C.report_inline_py, C.report_inline,
                                          dict(calls=lambda fn_: ["_g"] if fn_ == "_nosuch" else {}[fn_]))):
            if not dirs:
                continue
            res = []
            for f in (py_, rs_):
                dead, buf = set(), io.StringIO()
                with contextlib.redirect_stdout(buf):
                    cnt = f(dirs, text, dead, **kw)
                res.append((buf.getvalue(), sorted(dead), sorted(cnt.items())))
            n += 1
            if res[0] != res[1]:
                bad += 1
                if bad <= 3:
                    print("DIFF %s %s\n  py %r\n  rs %r" % (p, name, res[0], res[1]))
    return n, bad


def frame_both(c):
    """A recorded `frame` payload (frame.rs) through the Python derives and the binary."""
    s = dict(c["s"], elems={int(k): v for k, v in c["s"]["elems"].items()},
             listing={int(k): v for k, v in c["s"]["listing"].items()})
    om = {i: (o, n, t) for i, o, n, t in c["om"]}
    rs = C.rs_call("frame", {k: v for k, v in c.items() if k != "cmd"})
    if c["op"] == "slots":
        import c2ffollow
        del c2ffollow.WANTS[:]
        offs = None if c["offs"] is None else {int(k): v for k, v in c["offs"].items()}
        out, agree = C.derive_slots_py(s, {"offs": offs or {}}, om, {"frames": (None, c["frame"])}, offs is not None)
        py = {"out": [list(x) for x in out], "agree": agree,
              "conflicts": [[w["a"], w["b"], w["offset"], w["wants"][1:]] for w in c2ffollow.WANTS]}
        seen, cf = [], []                   # note_conflict keeps the first of a pair, either way round
        for x in rs["conflicts"]:
            if (x[0], x[1]) not in seen and (x[1], x[0]) not in seen:
                seen.append((x[0], x[1]))
                cf.append(x)
        return py, dict(rs, conflicts=cf)
    if c["op"] == "colours":
        names = c.get("names")
        name = (lambda s_, i: names[str(i)]) if names else None
        return [list(x) for x in C.derive_colours_py(s, om, c["fname"], tuple(c["widths"]), name, c["up"])], rs
    return [list(x) for x in C.derive_members_py(s, om, c["fname"])], rs


def frame_variants(c):
    """The case, and the same with the votes moved: every element's offset shifted, two elements' offsets traded,
    one element's votes split, the model's offsets left out."""
    yield c
    om = c["om"]
    for d in (4, -4, 1, 8):
        yield dict(c, om=[[i, o + d, n, t] for i, o, n, t in om])
    for k in range(len(om) - 1):
        m = [list(x) for x in om]
        m[k][1], m[k + 1][1] = m[k + 1][1], m[k][1]
        yield dict(c, om=m)
        m = [list(x) for x in om]
        m[k][1] = m[k + 1][1]
        yield dict(c, om=m)
        m = [list(x) for x in om]
        m[k][2], m[k][3] = 1, 2
        yield dict(c, om=m)
    if c["op"] == "slots":
        yield dict(c, offs=None)
        yield dict(c, frame=None)
    if c["op"] == "colours":
        yield dict(c, up=not c["up"], widths=[2, 4, 8, 16])


REGS8 = ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp")


def regs_cases(c):
    """Every regs.rs op on a recorded report (the `fn` of a `regs` payload), for each of its names, rows and
    registers: [(what, the Python answer, the Rust answer)]. The Python side runs under C2SCOPE_PY=1 (all Python)."""
    d = c["fn"]
    if d is None:
        return []
    fn = dict(d, immof={(a, b): v for a, b, v in d["immof"]})
    if not fn["fp"]:
        fn.pop("fp")
    rows = fn["rows"]
    rowno = lambda rs: [next(k for k, x in enumerate(rows) if x is r) for r in rs]
    names = list(dict.fromkeys([r["name"] for r in rows] + [C.c2regs.kname(r) for r in rows if C.c2regs.kname(r)] +
                               list(fn["_fields"].values()) + ["t99999", "nosuch"]))
    vars_ = names + [n + "#1" for n in names[:12]] + [n + "#2" for n in names[:12]] + [n + "#9" for n in names[:3]]
    miss = c.get("missing") or [["nosuch", "local", "optimised away"]]
    asks = [("colourings", dict(name=n), lambda n=n: rowno(C.colourings_py(fn, n))) for n in names]
    asks += [("prio_rows", dict(var=v), lambda v=v: rowno(C.prio_rows_py(fn, v))) for v in vars_]
    notes = ["mixed votes (eax->esi:3 eax->ecx:1)", "mixed votes (ebx->esi:1)", "mixed votes (esi->edi:2 edi->esi:12 x)",
             "mixed votes", "a->b:1c->d:22 e_1->f:", "x->->y:3 q->:4 z->w:5:6"]
    asks += [("mixed_note", dict(name=n, note=t, searched=bool(k % 2)),
              lambda n=n, t=t, k=k: _mixed(C, fn, n, t, bool(k % 2))) for k, n in enumerate(names[:40]) for t in notes]
    asks += [("fp_rows", dict(var=v), lambda v=v: rowno(C.fp_rows_py(fn, v))) for v in names]
    asks += [("so_pass", dict(row=k), lambda k=k: [C._so_pass_py(fn, rows[k])]) for k in range(len(rows))]
    ords = lambda o: {"k": sorted([a, b, j] for (a, b), j in o.items() if a != "_seen"),
                      "seen": sorted(([b, j] for (a, b), j in o.items() if a == "_seen"), key=repr)}
    asks += [("spill_ordinals", dict(classes=list(cl)), lambda cl=cl: ords(C.spill_ordinals_py(fn, cl)))
             for cl in ((0, None), (1,), (0, 1, None), (2,))]
    asks += [("fp_ordinals", {}, lambda: ords(C.fp_ordinals_py(fn)))]
    pairs = [(v, o) for v in vars_[:14] for o in vars_[:14] if v != o]
    asks += [("prio_resolve", dict(var=v, mode="%s:%s" % (rel, o)), lambda v=v, o=o, rel=rel:
              list(C.prio_resolve_py(fn, v, "%s:%s" % (rel, o)))) for v, o in pairs for rel in ("before", "after")]
    asks += [("prio_resolve", dict(var=vars_[0], mode=m), lambda m=m: list(C.prio_resolve_py(fn, vars_[0], m)))
             for m in ("first", "last", "7")]
    for v in vars_[:40]:
        regs = [["F", v, r] for r in REGS8]
        asks += [("prio_candidates", dict(regs=regs), lambda regs=regs: [
            [regs.index(list(d_)), ln] for d_, ln in C.prio_candidates_py(fn, [tuple(x) for x in regs], "F")])]
    asks += [("holder", dict(e=dict(gr=r.get("gr"), had=r.get("out"), want=w, var=r["name"])), lambda r=r, w=w:
              C.holder_py(fn, dict(gr=r.get("gr"), had=r.get("out"), want=w, var=r["name"])))
             for r in rows[:60] for w in REGS8]
    asks += [("spilled_webs", dict(var=v), lambda v=v: C.spilled_webs_py(fn, v)) for v in vars_]
    asks += [("reg_targets", dict(name=n, fr=fr), lambda n=n, fr=fr: list(C.reg_targets_py(fn, n, fr)))
             for n in names for fr in (None, "eax", "esi")]
    asks += [("fp_candidates", {}, lambda: [[nm, w, rowno([r])[0]] for nm, w, r in C.fp_candidates_py(fn)])]
    asks += [("not_reached", dict(var=v, missing=miss), lambda v=v: C.not_reached_py(fn, v)) for v in vars_]
    out = []
    old, old_missing = os.environ.get("C2SCOPE_PY"), C.c2regs.missing
    C.c2regs.missing = lambda _fn: [tuple(m) for m in miss]
    try:
        for op, kw, py in asks:
            os.environ["C2SCOPE_PY"] = "1"
            try:
                want = py()
            except KeyError:                # a question the Python code cannot take (a row without a GLOBREG)
                continue
            finally:
                os.environ.pop("C2SCOPE_PY")
            got = C.rs_regs(op, fn, **kw)
            if op.endswith("ordinals"):
                got = {"k": sorted(got["k"]), "seen": sorted(got["seen"], key=repr)}
            out.append(("%s %s" % (op, json.dumps(kw)[:200]), want, got))
    finally:
        C.c2regs.missing = old_missing
        if old is not None:
            os.environ["C2SCOPE_PY"] = old
        else:
            os.environ.pop("C2SCOPE_PY", None)
    return out


class FakeRegion:
    """A schedwant Region as dag_preds reads it, from a predecessor map {lex: [predecessor lex]}."""

    def __init__(self, pred):
        self.pred = {int(k): [int(x) for x in v] for k, v in pred.items()}
        lex = set(self.pred) | {x for v in self.pred.values() for x in v}
        self.N = {x: {"lex": x, "unit": 0} for x in lex}

    def holds(self):
        return [(a, b) for b, ps in self.pred.items() for a in ps]


def pure_both(c):
    """(Python's answer, Rust's) for one recorded or generated question of the sched, flow and text parts."""
    cmd, op = c["cmd"], c["op"]
    rs = json.loads(sys.modules["c2scope_py"].c2force(cmd, json.dumps({k: v for k, v in c.items() if k != "cmd"})))
    if cmd == "flow":
        return [list(x) for x in C.flow_candidates_py([tuple(x) for x in c["sites"]])], rs
    if cmd == "text":
        if op == "directive_text":
            return [C.directive_text_py(x) for x in c["lines"]], rs
        if op == "target_problems":
            C.TARGETS["_test"] = dict(kinds=tuple(c["kinds"]), lines=c["lines"], line_bytes=c["line_bytes"], func=c["func"])
            name = c["target"]
            C.TARGETS[name] = C.TARGETS.pop("_test")
            return C.target_problems_py(c["text"], name), rs
        if op == "wrap_comments":
            return C.wrap_comments_py(c["text"], c["width"]), rs
        if op == "lever_meaning":
            return C.lever_meaning_py(c["label"]), rs
        os.environ["C2SCOPE_PY"] = "1"
        try:
            return [list(x) for x in C.call_stretches_py(c["a"], c["b"], c["srcl"], c["targets"], c["x64"])], rs
        finally:
            os.environ.pop("C2SCOPE_PY")
    pred = lambda d: {int(k): set(v) for k, v in d.items()}
    if op == "chain_of":
        return C._chain_of_py(c["want"], c["lexo"]), rs
    if op == "chain_runs":
        return C.chain_runs_py(c["ch"], {tuple(x) for x in c["bad"]}), rs
    if op == "chain_waits":
        return C.chain_waits_py(c["ch"], pred(c["pred"])), rs
    if op == "dag_close":
        return C.dag_close_py(c["want"], {int(k): v for k, v in c["pred"].items()}), rs
    if op == "derive_orders":
        regions = [(k, None, lexo, want, how, (FakeRegion(pr), want) if pr is not None else None)
                   for k, lexo, want, how, pr in c["regions"]]
        return C.derive_orders_py(regions, c["fname"]), rs
    if op == "hold_pairs":
        chains = [(f, r, C.Hold(ch) if h else ch) for f, r, ch, h in c["chains"]]
        refused = {k: [(a, b, set(ps)) for a, b, ps in v] for k, v in c["refused"]}
        dags = {r: (FakeRegion(pr) if pr is not None else None, None) for r, pr in c["dags"]}
        return C.hold_pairs_py(chains, refused, dags), rs
    raise ValueError(op)


def generated():
    """Questions made here (a fixed seed): chains and DAGs of every small shape, flow sites, directive texts."""
    import random
    R = random.Random(20261230)
    out = []
    for _ in range(400):
        n = R.randint(2, 12)
        lexo = [x + 1 for x in range(n)]
        want = lexo[:]
        for _k in range(R.randint(0, 4)):
            i, j = R.randrange(n), R.randrange(n)
            want[i], want[j] = want[j], want[i]
        pred = {}
        for b in lexo:
            ps = [a for a in lexo if a < b and R.random() < 0.25]
            if ps:
                R.shuffle(ps)
                pred[str(b)] = ps
        ch = C._chain_of_py(want, lexo)
        bad = [[a, b] for a, b in zip(ch, ch[1:]) if R.random() < 0.3]
        out += [dict(cmd="sched", op="chain_of", want=want, lexo=lexo),
                dict(cmd="sched", op="chain_waits", ch=want, pred=pred),
                dict(cmd="sched", op="dag_close", want=want, pred=pred),
                dict(cmd="sched", op="derive_orders", fname="_f", regions=[
                    [7, lexo, want, "test", pred], [8, lexo, want, "asm", None], [9, lexo, None, "x", None]])]
        if ch:
            out.append(dict(cmd="sched", op="chain_runs", ch=ch, bad=bad))
        refused = [[0, [[a, b, sorted(R.sample(lexo, R.randint(1, min(3, n))))] for a, b in bad]]] if bad else []
        out.append(dict(cmd="sched", op="hold_pairs", chains=[["_f", 7, ch, False], ["_f", 7, ch, True], ["_f", 3, ch, False]],
                        refused=refused + ([[2, refused[0][1]]] if refused else []), dags=[[7, pred], [3, None]]))
    kinds = ["tailmerge", "codemotion", "cse", "blockmove", "headmerge", "ftail", "crossjump"]
    for _ in range(300):
        sites = []
        for _k in range(R.randint(1, 9)):
            k = R.choice(kinds)
            site = "L%d%s%s" % (R.randint(1, 6), ",L%d" % R.randint(1, 6) if k == "tailmerge" else "",
                                "#%d" % R.randint(1, 2) if R.random() < 0.4 else "")
            if k == "tailmerge":
                info = R.choice([{"walk": R.randint(-1, 5)}, {"size": R.randint(1, 40), "limit": 20},
                                 {"walk": R.randint(1, 5), "size": R.randint(1, 40), "limit": 20}])
            elif k == "codemotion":
                info = {"size": R.randint(1, 40), "limit": R.choice([10, 20])}
            else:
                info = R.choice([{"ret": 0}, {"ret": 1}, {}, {"ret": 3}])
            sites.append([k, site, info])
        out.append(dict(cmd="flow", op="candidates", sites=sites))
    words = ["reg", "_f", "t12#1", "esi", "#", "# note", "order", "0", "3 < 4", "x#1", "\t", "  ", "slot", "hold", "?f@@YAHXZ" * 30,
             "a" * 600, "#   refused", "caf\u00e9", "prio"]
    texts = []
    for _ in range(200):
        lines = [" ".join(R.choice(words) for _k in range(R.randint(0, 9))) for _l in range(R.randint(0, 80))]
        texts.append("\n".join(lines) + R.choice(["", "\n", "\r\n"]))
    for t in texts:
        out += [dict(cmd="text", op="directive_text", lines=t.splitlines(True)),
                dict(cmd="text", op="target_problems", text=t, target="upstream4", kinds=["reg", "scratch", "slot", "order"],
                     lines=R.choice([5, 64]), line_bytes=R.choice([60, 511]), func=R.choice([8, 255])),
                dict(cmd="text", op="wrap_comments", text=t, width=R.choice([40, 100, 511]))]
    for lab in ["ns:1-1", "ns:12+1", "unalias:14", "alias:3", "cut:2>3(anti)", "cut:2>3(true)", "cut:4>9(mem+anti)", "cut:1>2(output)",
                "cut:1>2(control)", "cut:1>2(volatile)", "cut:1>2(weird)", "lat0:3>5", "a + b", "ns:1-1 + cut:2>3(mem)", "x"]:
        out.append(dict(cmd="text", op="lever_meaning", label=lab))
    ins = ["mov eax, [esp+4]", "call _f", "add eax, 1", "push esi", "call _g", "ret", "mov ecx, 0x10", "lea edx, [eax+ecx*2]",
           "call dword ptr [eax+8]", "xor eax, eax", "mov rax, r8", "movss xmm0, xmm1"]
    for _ in range(300):
        a = [R.choice(ins) for _k in range(R.randint(0, 40))]
        b = a[:]
        for _k in range(R.randint(0, 6)):
            if b and R.random() < 0.5:
                del b[R.randrange(len(b)):][:R.randint(1, 4)]
            else:
                q = R.randrange(len(b) + 1)
                b[q:q] = [R.choice(ins) for _j in range(R.randint(1, 4))]
        out.append(dict(cmd="text", op="call_stretches", a=a, b=b, srcl=[R.choice([None, k // 3]) for k in range(len(a))],
                        targets=[x.split()[-1] if x.startswith("call") else None for x in a], x64=R.random() < 0.3))
    return out


def report_cases(c):
    """report_spill / report_fpreg (regs.rs) against the Python on a recorded report: every name, #k, word, with no
    event, the events of its rows, and a forced report whose outcomes moved. -> (cases, differing)."""
    import contextlib, copy, io, random
    d = c["fn"]
    if d is None:
        return 0, 0
    R = random.Random(len(d["rows"]))
    fn = dict(d, immof={(a, b): v for a, b, v in d["immof"]})
    if not fn["fp"]:
        fn.pop("fp")
    fn2 = copy.deepcopy(fn)
    outs = [r.get("out") for r in fn2["rows"]]
    for r, o in zip(fn2["rows"], outs[1:] + outs[:1] + ["spill/defer"]):
        if "out" in r:
            r["out"] = o
    rows = fn["rows"]
    names = list(dict.fromkeys([r["name"] for r in rows] + [C.c2regs.kname(r) for r in rows if C.c2regs.kname(r)] +
                               list(fn["_fields"].values()) + ["nosuch"]))[:30]
    vars_ = names + [x + "#1" for x in names[:10]] + [x + "#2" for x in names[:10]] + [x + "#9" for x in names[:3]]
    n = bad = 0
    old_missing = C.c2regs.missing
    C.c2regs.missing = lambda _fn: [("nosuch", "local", "optimised away")]
    os.environ["C2SCOPE_PY"] = "1"
    spk, fpk = C.spill_ordinals_py(fn), C.fp_ordinals_py(fn)
    os.environ.pop("C2SCOPE_PY")
    try:
        for v in vars_:
            b = v.partition("#")[0]
            mine = [r for r in rows if C.named(r, b)][:3]
            evs = [[], [dict(gr=r.get("gr"), web=r.get("id") or 0, nrefs=3, ben=R.randint(-2, 4), kept=R.random() < 0.3, prio=5,
                             color=R.random() < 0.5) for r in mine]]
            others = [x for x in vars_ if x != v][:2]
            pmodes = ["first", "last", "7"] + ["%s:%s" % (rel, o) for o in others for rel in ("before", "after")]
            for w, f_py, f_rs in [("spill", C.report_spill_py, C.report_spill), ("unspill", C.report_spill_py, C.report_spill),
                                  ("st", C.report_fpreg_py, C.report_fpreg), ("mem", C.report_fpreg_py, C.report_fpreg)] + \
                    [(("prio", m_), C.report_prio_py, C.report_prio) for m_ in pmodes]:
                for es in evs:
                    for f1 in (fn, fn2):
                        for echo in ({}, {5: "bad"}) if not es and f1 is fn else ({},):
                            res = []
                            for f, py in ((f_py, True), (f_rs, False)):
                                C.SPK.clear(); C.SPK.update(spk); C.FPK.clear(); C.FPK.update(fpk); C.FPK["_fn"] = fn
                                C.PARTLY.clear()
                                dead, counts, buf = set(), collections.Counter(), io.StringIO()
                                if py:
                                    os.environ["C2SCOPE_PY"] = "1"
                                try:
                                    with contextlib.redirect_stdout(buf):
                                        dd = (fn.get("name") or "F", v, w) if isinstance(w, str) else (fn.get("name") or "F", v) + w
                                        ev_ = [dict(e, was=e["prio"] if k_ % 2 else 3) for k_, e in enumerate(es)]
                                        f(2, dd, 3, {5: ev_} if es else {}, echo, dead, fn, f1, counts)
                                except (KeyError, TypeError, ValueError) as e:
                                    buf.write("EXC %s" % type(e).__name__ if py else "")
                                finally:
                                    os.environ.pop("C2SCOPE_PY", None)
                                res.append((buf.getvalue(), sorted(dead), dict(counts), dict(C.PARTLY)))
                            if res[0][0].startswith("EXC") or "EXC" in res[0][0]:
                                continue
                            n += 1
                            if res[0] != res[1]:
                                bad += 1
                                if bad <= 3:
                                    print("DIFF report %s %s es=%d\n  py %r\n  rs %r" % (w, v, len(es), res[0], res[1]))
        # the reg rows (report_regs): several directives at once, events made from the rows
        saved = (C._ebp_note, C.ebp_frame, C.FRAME_WHY, C.tsweep.cs_text, C.tsweep.listing_instrs, C.tsweep.orig_instrs)
        C.ebp_frame, C.FRAME_WHY = (lambda _x: True), "why"
        C.tsweep.cs_text = C.tsweep.listing_instrs = C.tsweep.orig_instrs = lambda *_a: []
        try:
            for trial in range(12):
                dirs, ev, echo = [], {}, {}
                for k in range(R.randint(1, 6)):
                    v = R.choice(vars_)
                    f_ = R.choice([fn.get("name") or "F"] * 4 + ["other"])
                    dirs.append((f_, v, R.choice(["esi", "ebp", "eax"])))
                    mine = [r for r in rows if C.named(r, v.partition("#")[0])][:2]
                    if mine and R.random() < 0.75:
                        ev[k] = [dict(what=R.choice(["applied", "same", "refused"]), func=f_, var=v, web=r.get("id") or 0, gr=r.get("gr"),
                                      nth=q + 1, had=r.get("out") or "eax", want=dirs[-1][2],
                                      avail=["eax", "ecx"], why=R.choice(["interferes with web 3", "reserved (ebp)", "byte"]))
                                 for q, r in enumerate(mine)]
                    if R.random() < 0.1:
                        echo[k] = "bad"
                xd = [(fn.get("name") or "F", R.choice(vars_), "unspill")]
                res = []
                for py in (True, False):
                    dead, counts, buf = set(), collections.Counter(), io.StringIO()
                    if py:
                        os.environ["C2SCOPE_PY"] = "1"
                    try:
                        with contextlib.redirect_stdout(buf):
                            (C.report_regs_py if py else C.report_regs)(dirs, ev, echo, fn, fn2, fn.get("name") or "F", "o.s", "a.asm",
                                                                         xd, dead, 0, counts)
                    except (KeyError, TypeError):
                        buf.write("EXC")
                    finally:
                        os.environ.pop("C2SCOPE_PY", None)
                    res.append((buf.getvalue(), sorted(dead), dict(counts)))
                if "EXC" in res[0][0]:
                    continue
                n += 1
                if res[0] != res[1]:
                    bad += 1
                    if bad <= 3:
                        print("DIFF report regs %s\n  py %r\n  rs %r" % (dirs, res[0], res[1]))
        finally:
            C._ebp_note, C.ebp_frame, C.FRAME_WHY, C.tsweep.cs_text, C.tsweep.listing_instrs, C.tsweep.orig_instrs = saved
    finally:
        C.c2regs.missing = old_missing
        C.SPK.clear(); C.FPK.clear(); C.PARTLY.clear()
    return n, bad


def _mixed(C, fn, n, t, searched):
    old = dict(C.WSEG)
    C.WSEG.clear()
    C.KSEG.pop(n, None)
    if searched:
        C.WSEG[n] = 1
    try:
        return C.mixed_note_py(fn, n, t)
    finally:
        C.WSEG.clear()
        C.WSEG.update(old)


def plain_report_cases():
    """The riscify, dest and swap report lines (regs.rs report_plain) against the Python, on made-up events."""
    import contextlib, io, random
    R = random.Random(11)
    n = bad = 0
    C.OPNAMES_SWAP.update({0x2d: "OPADD", 0x30: "OPOR"})
    for _ in range(400):
        kind = R.choice(["riscify", "dest", "swap"])
        echo = {7: R.choice(["bad", "unsupported"])} if R.random() < 0.1 else {}
        ne = R.choice([0, 1, 1, 2])
        if kind == "riscify":
            d = ("_f", R.randint(0, 9), "riscify", R.choice(["eax", "none", "esi"]))
            es = [dict(what=R.choice(["same", "applied", "refused"]), busy=R.randint(0, 255), cur=R.randint(0, 3), got=R.choice(["eax", "ecx"]),
                       to=R.choice(["none", "edx", None]), why=R.choice(["busy", None])) for _k in range(ne)]
            ev, call = {7: es}, lambda f, dead, counts: f(3, d, 4, ev if es else {}, echo, dead, counts)
            fs = (C.report_riscify_py, C.report_riscify)
        elif kind == "dest":
            kk = R.choice([1, 2, C.DESTLIST])
            d = ("_f", kk, "dest", R.choice([1, 2]))
            cs = [dict(k=k_, op=R.choice([0x2d, 0x34, 0x99]), line=R.randint(1, 90), src=R.choice([["a", "b"], ["t12"], ["x", "y"]]),
                       dest=R.choice([1, 2]), temp=(0, 1)) for k_ in range(R.randint(0, 3))]
            es = [dict(what=R.choice(["same", "applied", "refused"]), copy=R.random() < 0.5, why=R.choice(["not a temp", None])) for _k in range(ne)]
            dev = ({7: es} if es else {}, {R.choice(["_f", "__f", "g"]): cs})
            call = lambda f, dead, counts: f(3, d, 4, dev, echo, dead, counts)
            fs = (C.report_dest_py, C.report_dest)
        else:
            d = ("_f", R.randint(1, 400))
            es = [dict(what=R.choice(["applied", "refused"]), op=R.choice([0x2d, 0x30, 0x77]), n=R.randint(2, 4), x87=R.random() < 0.3,
                       why=R.choice(["assoc", None])) for _k in range(ne)]
            call = lambda f, dead, counts: f([d], 7, {7: es} if es else {}, echo, dead)
            fs = (C.report_swaps, C.report_swaps)
        res = []
        for k_, f in enumerate(fs):
            dead, counts, buf = set(), collections.Counter(), io.StringIO()
            if k_ == 0:
                os.environ["C2SCOPE_PY"] = "1"
            try:
                with contextlib.redirect_stdout(buf):
                    r = call(f, dead, counts)
            finally:
                os.environ.pop("C2SCOPE_PY", None)
            res.append((buf.getvalue(), sorted(dead), dict(r if kind == "swap" else counts)))
        n += 1
        if res[0] != res[1]:
            bad += 1
            if bad <= 3:
                print("DIFF report %s %s\n  py %r\n  rs %r" % (kind, d, res[0], res[1]))
    return n, bad


def row_report_cases():
    """The scratch, colour, pad, slot and order report rows (report.rs) against the Python, on made-up events."""
    import contextlib, io, random
    R = random.Random(23)
    n = bad = 0
    for _ in range(600):
        kind = R.choice(["scratch", "colours", "pads", "slots", "orders"])
        nd, base = R.randint(1, 4), R.randint(0, 3)
        echo = {base + k: R.choice(["bad", "unsupported", "directive"]) for k in range(nd) if R.random() < 0.15}
        what = lambda: R.choice(["applied", "same", "refused"])
        ev, dirs, extra = {}, [], ()
        for k in range(nd):
            ne = R.choice([0, 1, 1, 2])
            if kind == "scratch":
                dirs.append(("_f", R.choice(["t12", "t12#2", "t7"]), R.choice(["eax", "esi"])))
                es = [dict(what=R.choice(["applied", "refused"]), nth=R.randint(1, 3), tmp=12, cur=R.choice(["eax", "ecx"]), pref="-",
                           to=R.choice(["eax", "esi", None]), keep=R.random() < 0.5, why=R.choice(["busy", None])) for _k in range(ne)]
            elif kind == "colours":
                ck = R.choice(["corder", "cwidth", "csplit", "cjoin"])
                dirs.append(("_f", ck, "_a$ _b$" if ck == "cjoin" else R.choice(["_a$ _b$", "_x$ 4", "_p$"])))
                es = [dict(what=what(), text=R.choice([" conflict with _q$ ", "size 4 against 16", "moved", " ok\t"])) for _k in range(ne)]
            elif kind == "pads":
                dirs.append(("_f", R.choice([-20, "8"]), R.randint(1, 16), R.choice([(None, "noboundary"), ("@3", "colour 2 at 4..8")])))
                es = [dict(what=R.choice(["applied", "refused"]), text=R.choice([" grown ", "no room"])) for _k in range(ne)]
            elif kind == "slots":
                dirs.append((R.choice(["_f", "_g"]), R.choice(["_x$", "tv12"]), R.choice([-8, "p1", 16])))
                es = [dict(what=what(), name="_x$", elem=R.choice([-1, 3]), size=R.choice([None, 0, 4, 8]), off=R.choice([-12, "p0"]),
                           to=R.choice([-8, "p1"]), slot=R.choice([None, (-8, 4), ("p1", 8)]), want=R.choice([None, -8, "p1"]),
                           why=R.choice(["overlap _y$ at -8 (4)", None])) for _k in range(ne)]
                es = [e for e in es if e["what"] != "applied" or (e["slot"] and e["size"] is not None)]
            else:
                ch = R.sample(range(1, 9), R.randint(2, 5))
                dirs.append((R.choice(["_f", "g"]), R.randint(0, 2), C.Hold(ch) if R.random() < 0.3 else ch))
                es = [dict(what=R.choice(["applied", "refused", "held", "hold"]), a=R.choice(ch), b=R.choice(ch), c=R.randint(1, 9),
                           why=R.choice(["not-ready (lex 3 waits on unissued lex 2)", "x87", None])) for _k in range(ne)]
            if es:
                ev[base + k] = es
        picks = {(R.choice(["_f", "__f", "_g"]), r): R.sample(range(1, 9), R.randint(3, 8)) for r in range(3) if R.random() < 0.8}
        fname = "_f"
        res = []
        for py in (True, False):
            C.PARTLY.clear(); C.PARTGOT.clear(); C.ORDERWHY.clear()
            dead, buf = set(), io.StringIO()
            if py:
                os.environ["C2SCOPE_PY"] = "1"
            sfx = "_py" if py else ""
            try:
                with contextlib.redirect_stdout(buf):
                    if kind == "scratch":
                        r = getattr(C, "report_scratch" + sfx)(dirs, base, ev, echo, fname, dead)
                    elif kind == "colours":
                        r = getattr(C, "report_colours" + sfx)(dirs, base, ev, echo, fname, dead)
                    elif kind == "pads":
                        r, any_ = getattr(C, "report_pads" + sfx)(dirs, base, ev, echo, dead)
                        r = dict(r, _any=any_)
                    elif kind == "slots":
                        r = getattr(C, "report_slots" + sfx)(dirs, base, ev, echo, R.choice(["x64"]) if n % 3 == 0 else None if n % 3 == 1 else {}, fname, dead)
                    else:
                        r = getattr(C, "report_orders" + sfx)(dirs, base, ev, echo, picks, fname, dead, {})
            finally:
                os.environ.pop("C2SCOPE_PY", None)
            res.append((buf.getvalue(), sorted(dead), sorted(dict(r).items()), sorted(C.PARTLY.items()), sorted(C.PARTGOT.items()),
                        sorted(C.ORDERWHY.items())))
        n += 1
        if json.dumps(res[0]) != json.dumps(res[1]):
            bad += 1
            if bad <= 3:
                print("DIFF report %s %s\n  py %r\n  rs %r" % (kind, dirs, res[0], res[1]))
    C.PARTLY.clear(); C.PARTGOT.clear(); C.ORDERWHY.clear()
    return n, bad


def regs64_cases():
    """The x64 reg report rows (report.rs regs64) against the Python, on made-up NColor records and events."""
    import contextlib, io, random
    R = random.Random(64)
    n = bad = 0
    regs = ["rax", "rbx", "r8", "r12d", "esi", "xmm0", "xmm7", "dxmm3", "-"]
    for _ in range(500):
        def rec():
            return {"cands": [{"name": nm, "regions": [{"reg": R.choice(regs), "first": a_, "last": a_ + R.randint(0, 40)}
                                                       for a_ in R.sample(range(0, 200), R.randint(0, 3))],
                               "final": R.choice([None, [], ["-"], [R.choice(regs)], ["rbx", "-"]])}
                              for nm in R.sample(["p$1", "p$2", "q", "tv64", "i$3", "x"], R.randint(0, 5))],
                    "given": R.sample(regs, R.randint(0, 2))}
        rec0, rec1 = R.choice([None, rec()]), R.choice([None, rec()])
        dirs, ev, echo = [], {}, {}
        for k in range(R.randint(1, 4)):
            v = R.choice(["p", "p$1", "q", "q#1", "q#9", "nosuch", "tv64"])
            dirs.append((R.choice(["F", "F", "G"]), v, R.choice(["rbx", "r12", "xmm6"])))
            if R.random() < 0.7:
                ev[k] = [dict(what=R.choice(["applied", "same", "refused"]), func="F", var=R.choice(["p$1", "q", "tv64", "zz"]), web=5,
                              nth=R.randint(1, 3), had=R.choice(regs), want=R.choice(regs[:8] + ["weird"]), avail=["rbx", "rsi"],
                              first=R.randint(0, 100), last=R.randint(100, 240),
                              why=R.choice([None, "interferes", "partial (rbx over 10..20)", "byte"])) for _k in range(R.randint(1, 2))]
            if R.random() < 0.1:
                echo[k] = "bad"
        res = []
        for py in (True, False):
            dead, counts, buf = set(), collections.Counter(), io.StringIO()
            with contextlib.redirect_stdout(buf):
                (C.report_regs64_py if py else C.report_regs64)(dirs, ev, echo, "F", rec0, rec1, dead, 0, counts)
            res.append((buf.getvalue(), sorted(dead), dict(counts)))
        n += 1
        if res[0] != res[1]:
            bad += 1
            if bad <= 3:
                print("DIFF report regs64 %s\n  py %r\n  rs %r" % (dirs, res[0], res[1]))
    return n, bad


def helper_cases():
    """remap_orders and inherits (sched.rs, regs.rs) against the Python, on made-up regions and final-IL lines."""
    import random
    R = random.Random(31)
    n = bad = 0
    texts = ["mov", "add", "lea", "cmp", "fld"]
    for _ in range(400):
        def regs_():
            return [(r, {lx: R.choice(texts) for lx in R.sample(range(1, 14), R.randint(2, 7))}) for r in R.sample(range(0, 6), R.randint(1, 4))]
        before = regs_()
        after = regs_() if R.random() < 0.4 else [(r + R.choice([0, 0, 1, 2]), dict(R.sample(sorted(t.items()), len(t))) if R.random() < 0.7 else
                                                   {lx + 1: x for lx, x in t.items()}) for r, t in before]
        odirs = []
        for _k in range(R.randint(1, 4)):
            r, t = R.choice(before)
            ch = R.sample(sorted(t), min(len(t), R.randint(2, 3))) if R.random() < 0.85 else [1, 99]
            odirs.append(("_f", r if R.random() < 0.9 else 77, C.Hold(ch) if R.random() < 0.3 else ch))
        res = []
        for py in (True, False):
            said = []
            o, g = (C.remap_orders_py if py else C.remap_orders)(odirs, before, after, say=said.append)
            res.append(json.dumps([[(f, k, list(c), isinstance(c, C.Hold)) for f, k, c in o],
                                   [(f, k, list(c), isinstance(c, C.Hold), w) for f, k, c, w in g], said]))
        n += 1
        if res[0] != res[1]:
            bad += 1
            if bad <= 3:
                print("DIFF remap_orders %s %s %s\n  py %s\n  rs %s" % (odirs, before, after, res[0], res[1]))
    regs = ["eax", "ecx", "esi", "al", "cx", "xmm1", "xmm1s", "ST(0)", "bp"]
    names = ["t1", "t2", "t3", "_x", "s12", "t9"]
    for _ in range(600):
        op = lambda: "%s=%s:4" % (R.choice(regs), R.choice(names))
        final = []
        for _k in range(R.randint(1, 10)):
            kind = R.random()
            final.append("I 12 | add %s <- %s, %s" % (op(), op(), op()) if kind < 0.7 else "I 3 | call %s" % op() if kind < 0.8 else
                         "B 4 | %s <- %s" % (op(), op()) if kind < 0.9 else "I 5 mov %s <- %s" % (op(), op()))
        colour = set(R.sample(["t1", "t2", "t3", "x", "local12", "t9"], R.randint(0, 3)))
        var, depth = R.choice(names), R.choice([6, 6, 1, 2])
        n += 1
        if C.inherits_py(final, var, colour, depth) != C.inherits(final, var, colour, depth):
            bad += 1
            if bad <= 3:
                print("DIFF inherits %s %s %s\n  py %s\n  rs %s" % (final, var, colour, C.inherits_py(final, var, colour, depth), C.inherits(final, var, colour, depth)))
    return n, bad


def drop_worse_cases():
    """drop_worse (search.rs) against drop_worse_py: the forced compile, the log's readings and the clock are fakes
    (answers made from a hash of the question), so both must ask the same compiles and make the same choices."""
    import hashlib, random
    R = random.Random(77)
    n = bad = 0
    saved = {k: getattr(C, k) for k in ("forced_score", "noops", "not_ready_pairs", "hold_pairs", "reg_swaps", "did_apply",
                                        "out_of_time", "progress", "skip_for_budget", "pmap")}
    old_orig, old_jobs, old_pairs = C.tsweep.orig_instrs, C.JOBS[0], C.PAIRS[0]
    h = lambda *x: int(hashlib.md5(repr(x).encode()).hexdigest()[:8], 16)  # noqa: E731
    try:
        C.tsweep.orig_instrs = lambda _p: []
        C.progress = lambda *_a: None
        C.pmap = lambda fn, items: [fn(x) for x in items]
        for case in range(700):
            seed = R.randint(0, 10 ** 9)
            spread = R.choice([2, 3, 6])
            asked, skipped, clock = [], [], [0, R.choice([10 ** 9] * 3 + [R.randint(0, 25)])]

            def forced_score(src, cl, keep, func, fname, orig, reg, slot, scratch, order, colour=(), swap=(), with_log=False):
                k = (tuple(reg), tuple(slot), tuple(scratch), tuple(C.order_lines(order)), tuple(colour), tuple(swap))
                asked.append(k)
                return (h(seed, k) % spread, h(seed, k, 1) % spread), repr(k)
            C.forced_score = forced_score
            C.noops = lambda cur, log: {(kind, base + k) for kind, base in zip(C.KINDS, [sum(len(cur[q]) for q in C.KINDS[:j]) for j in range(6)])
                                        for k in range(len(cur[kind])) if h(seed, "nop", log, kind, k) % 4 == 0}
            C.not_ready_pairs = lambda cur, log: {k: [(ch[0], ch[1], {ch[0] + 20, 3})] for k, (_f, _r, ch) in enumerate(cur["order"])
                                                  if len(ch) >= 2 and h(seed, "nr", log, k) % 3 == 0}
            C.hold_pairs = lambda chains, refused, dags: [(chains[k][0], chains[k][1], C.Hold([a_, b_])) for k, v in refused.items()
                                                          for a_, b_, _ps in v if h(seed, "hp", k, a_, b_) % 3 != 0]
            C.reg_swaps = lambda cur, log, mine, func, fname: [(d, (fname, "q%d" % k, "edi")) for k, d in enumerate(cur["reg"])
                                                               if d in mine and h(seed, "sw", log, k) % 5 == 0]
            C.did_apply = lambda log, i, same=True: h(seed, "ap", log, i) % 4 != 0

            def out_of_time():
                clock[0] += 1
                return clock[0] > clock[1]
            C.out_of_time = out_of_time
            C.skip_for_budget = skipped.append
            C.JOBS[0], C.PAIRS[0] = R.choice([1, 2]), R.choice([0, 0, 3])
            reg = [("_f", R.choice(["a", "p#1", "p#2", "p#3", "q#1", "q#2", "t7"]), R.choice(["esi", "edi"])) for _ in range(R.randint(0, 4))]
            reg = list(dict.fromkeys(reg))
            slot = list(dict.fromkeys(("_f", R.choice(["_x$", "_y$", "tv9"]), R.choice([-8, -12, -16])) for _ in range(R.randint(0, 3))))
            scr = list(dict.fromkeys(("_f", "t%d" % R.randint(1, 6), R.choice(["eax", "ecx"])) for _ in range(R.randint(0, 5))))
            order = []
            for _ in range(R.randint(0, 4)):
                ch = R.sample(range(1, 12), R.randint(2, 4))
                order.append(("_f", R.randint(0, 3), C.Hold(ch) if R.random() < 0.2 else ch))
            col = list(dict.fromkeys(("_f", R.choice(["cjoin", "csplit"]), R.choice(["_a$ _b$", "_c$"])) for _ in range(R.randint(0, 3))))
            swp = list(dict.fromkeys(R.choice([("_f", R.randint(1, 9)), ("_f", "v%d" % R.randint(1, 3), "spill"), ("_f", "w", "st")])
                                     for _ in range(R.randint(0, 3))))
            cur = {"reg": reg, "slot": slot, "scratch": scr, "order": order, "colour": col, "swap": swp}
            der = {k: [d for d in v if R.random() < 0.7] for k, v in cur.items()}
            if R.random() < 0.4:
                der["reg"] = der["reg"] + [("_f", "z%d" % k, "ebx") for k in range(R.randint(1, 3))]
                der["scratch"] = der["scratch"] + [("_f", "t9%d" % k, "edx") for k in range(R.randint(0, 3))]
            fixes = {(f, r, tuple(ch)): (f, r, [ch[-1] + 30] + list(ch)) for f, r, ch in der["order"] if R.random() < 0.4}
            hold = R.random() < 0.8
            res = []
            for py in (True, False):
                del asked[:], skipped[:]
                clock[0] = 0
                said, dropped = [], [("old line", ["why"])] if R.random() < 0.0 else []
                fn = C.drop_worse_py if py else C.drop_worse
                out = fn("s.c", [], "keep", "f", "_f", "o.s", list(reg), list(slot), list(scr), list(order), {k: list(v) for k, v in der.items()},
                         list(col), say=said.append, xdirs=list(swp), fixes=dict(fixes), dags={}, hold=hold, dropped=dropped)
                res.append(json.dumps([[[list(d[:2]) + [list(d[2]), isinstance(d[2], C.Hold)] if kk == 3 else list(d) for d in l]
                                        for kk, l in enumerate(out)], said, dropped, list(skipped), [list(map(list, k)) for k in asked]]))
            n += 1
            if res[0] != res[1]:
                bad += 1
                if bad <= 2:
                    a_, b_ = json.loads(res[0]), json.loads(res[1])
                    for nm, x, y in zip(("out", "said", "dropped", "skipped", "asked"), a_, b_):
                        if x != y:
                            print("DIFF drop_worse case %d %s\n  py %s\n  rs %s" % (case, nm, json.dumps(x)[:1500], json.dumps(y)[:1500]))
    finally:
        for k, v in saved.items():
            setattr(C, k, v)
        C.tsweep.orig_instrs, C.JOBS[0], C.PAIRS[0] = old_orig, old_jobs, old_pairs
    return n, bad


def pair_stage_cases():
    """pair_stage (search.rs) against pair_stage_py, with made-up trials: both must run the same trials in the same
    order and keep the same moves."""
    import hashlib, random
    R = random.Random(5)
    n = bad = 0
    saved = {k: getattr(C, k) for k in ("out_of_time", "progress", "skip_for_budget", "pmap_trials", "pairs_json")}
    old_jobs, old_stat = C.JOBS[0], dict(C.PAIRSTAT)
    h = lambda *x: int(hashlib.md5(repr(x).encode()).hexdigest()[:8], 16)  # noqa: E731
    try:
        C.pmap_trials = lambda fn, items: [fn(x) for x in items]
        C.pairs_json = lambda: None
        for case in range(1500):
            seed, spread = R.randint(0, 10 ** 9), R.choice([2, 4, 9])
            cands = [("_f", "v%d" % k, R.choice(["esi", "edi"])) for k in R.sample(range(9), R.randint(0, 6))]
            if R.random() < 0.3:
                cands = [("_f", k, [k, k + 1]) for k in R.sample(range(9), R.randint(0, 5))]
            partners = [(R.choice(cands), ("_f", "h%d" % k, "ebx")) for k in range(R.randint(0, 2))] if cands and R.random() < 0.4 else []
            best = (R.randint(0, 6), R.randint(0, 6))
            key = R.choice([None, lambda s_: (s_[0] + s_[1],), lambda s_: s_[0] * 10 + s_[1]])
            compat = R.choice([None, None, lambda x, y: h(seed, "c", sorted([repr(x), repr(y)])) % 4 != 0])
            nn, cap = R.choice([None, 0, 2, 4, 8]), R.choice([None, 3, 6, 40])
            clock, log = [0, R.choice([10 ** 9] * 3 + [R.randint(0, 12)])], []

            def trial(units):
                log.append(repr(units))
                if h(seed, "none", repr(units)) % 23 == 0:
                    return None
                sc = None if h(seed, "scn", repr(units)) % 17 == 0 else (h(seed, repr(units)) % spread, h(seed, repr(units), 1) % spread)
                return sc, lambda u: h(seed, "ok", repr(units), repr(u)) % 5 != 0

            def out_of_time():
                clock[0] += 1
                return clock[0] > clock[1]
            C.out_of_time = out_of_time
            res = []
            for py in (True, False):
                del log[:]
                clock[0] = 0
                said, skipped, prog = [], [], []
                C.skip_for_budget, C.progress = skipped.append, prog.append
                C.JOBS[0] = 1 + case % 3
                C.PAIRS[0], old_p = 3, C.PAIRS[0]
                C.PAIRSTAT.update(tried=0, kept=[], stages=0)
                try:
                    out = (C.pair_stage_py if py else C.pair_stage)("w", list(cands), best, trial, say=said.append, partners=list(partners),
                                                                    compat=compat, key=key, n=nn, cap=cap)
                finally:
                    C.PAIRS[0] = old_p
                res.append(repr((out, said, skipped, prog, list(log), sorted(C.PAIRSTAT.items()))))
            n += 1
            if res[0] != res[1]:
                bad += 1
                if bad <= 2:
                    print("DIFF pair_stage case %d\n  py %s\n  rs %s" % (case, res[0][:1800], res[1][:1800]))
    finally:
        for k, v in saved.items():
            setattr(C, k, v)
        C.JOBS[0] = old_jobs
        C.PAIRSTAT.clear(); C.PAIRSTAT.update(old_stat)
    return n, bad


def flow_search_cases():
    """derive_flow (its loop in search.rs) against derive_flow_py: compiles, scores, regions and the clock are
    fakes, so both must try the same flips in the same order and keep the same ones."""
    import hashlib, random
    R = random.Random(41)
    n = bad = 0
    names = ("compile_one", "set_flow", "flow_sites", "flow_candidates", "flow_rank", "pscore", "order_log", "sched_regions")
    saved = {k: getattr(C, k) for k in names}
    old_ts, old_time = (C.tsweep.orig_instrs, C.tsweep.listing_instrs), C.time.time
    h = lambda *x: int(hashlib.md5(repr(x).encode()).hexdigest()[:8], 16)  # noqa: E731
    try:
        C.tsweep.orig_instrs = lambda _p: []
        C.tsweep.listing_instrs = lambda asm, _f: asm
        for case in range(600):
            seed, spread = R.randint(0, 10 ** 9), R.choice([2, 5, 30])
            flow, calls, clock = [[]], [], [0.0, R.choice([0.4, 3.0, 11.0])]

            def set_flow(lines, _root):
                flow[0] = list(lines)

            def compile_one(src, cl, keep, func, regs, more):
                k = repr((flow[0], list(regs), list(more)))
                calls.append((os.path.basename(keep), k))
                return k, k, None

            def tick():
                clock[0] += clock[1]
                return clock[0]
            C.set_flow, C.compile_one, C.time.time = set_flow, compile_one, tick
            C.pscore = lambda L, _o: (h(seed, L) % spread, h(seed, L, 1) % spread)
            C.order_log = lambda lg: ({}, {k: [0] * (h(seed, "pk", lg, k) % 2 + 1) for k in range(2)})
            C.sched_regions = lambda src, cl, keep, fname, lines=None: [(r + h(seed, "rg", flow[0]) % 2, {1: "mov", 2: "add", 3 + h(seed, "rx", flow[0]) % 2: "cmp"})
                                                                         for r in range(3)]
            sites = [(R.choice(["tailmerge", "codemotion"]), k) for k in range(R.randint(0, 5))]
            C.flow_sites = lambda lg, fname: sites
            cands = [(["%s L%d %s" % (R.choice(["tailmerge", "codemotion", "headmerge"]), R.randint(1, 9), R.choice(["on", "off"]))
                       for _ in range(R.choice([1, 1, 2]))], "why%d" % k) for k in range(R.randint(0, 12))]
            C.flow_candidates = lambda s_: cands
            C.flow_rank = lambda cs, asm, fname, orig: [(c, w, None if h(seed, "d", c) % 4 == 0 else h(seed, "d", c) % 50) for c, w in cs]
            ldirs = ["flowlog _f"] + ["tailmerge _f L%d off" % k for k in R.sample(range(1, 9), R.randint(0, 2))]
            given = ["reg _f a esi", "slot _f _x$ -8"][:R.randint(0, 2)]
            odirs = [("_f", r, [1, 2] if R.random() < 0.5 else C.Hold([2, 3])) for r in R.sample(range(3), R.randint(0, 2))]
            cap, budget = R.choice([24, 3, 1, 0]), R.choice([None, None, 0, 5, 40])
            res = []
            for py in (True, False):
                del calls[:]
                clock[0], flow[0] = 0.0, []
                said = []
                out = (C.derive_flow_py if py else C.derive_flow)("s.c", [], "keep", "f", "_f", "o.s", list(ldirs), list(given), "root", cap=cap,
                                                                  say=said.append, odirs=list(odirs), budget=budget)
                res.append(repr((out[0], [(f, r, list(c), isinstance(c, C.Hold)) for f, r, c in out[1]], said, list(calls), flow[0])))
            n += 1
            if res[0] != res[1]:
                bad += 1
                if bad <= 2:
                    print("DIFF derive_flow case %d\n  py %s\n  rs %s" % (case, res[0][:2500], res[1][:2500]))
    finally:
        for k, v in saved.items():
            setattr(C, k, v)
        C.tsweep.orig_instrs, C.tsweep.listing_instrs = old_ts
        C.time.time = old_time
    return n, bad


def cascade_cases():
    """scratch_cascade (its rounds in search.rs) against scratch_cascade_py, with made-up picks per compile."""
    import hashlib, random
    R = random.Random(9)
    n = bad = 0
    saved = {k: getattr(C, k) for k in ("scratch_picks", "pick_names", "out_of_time", "skip_for_budget")}
    h = lambda *x: int(hashlib.md5(repr(x).encode()).hexdigest()[:8], 16)  # noqa: E731
    try:
        C.pick_names = lambda pk: {p["n"]: p["nm"] for p, _r, _w in pk if p.get("nm")}
        for case in range(800):
            seed = R.randint(0, 10 ** 9)
            regs = ["eax", "ecx", "edx", None]
            picks0 = [({"n": k, "nm": "t%d" % (k % 6) if R.random() < 0.9 else None, "reg": R.choice(regs)}, R.choice(regs + ["esp"]), "w")
                      for k in R.sample(range(40), R.randint(0, 10))]
            cdirs = [("_f", "t%d" % k, "eax") for k in R.sample(range(6), R.randint(0, 3))]
            calls, clock = [], [0, R.choice([10 ** 9] * 3 + [R.randint(0, 3)])]

            def scratch_picks(src, cl, keep, fname, asm_vs, lines):
                calls.append((os.path.basename(keep), tuple(lines)))
                return [({"n": p["n"], "nm": p.get("nm"), "reg": R2.choice(regs)}, r, w) for p, r, w in picks0
                        for R2 in [random.Random(h(seed, tuple(lines), p["n"]))]]

            def out_of_time():
                clock[0] += 1
                return clock[0] > clock[1]
            C.scratch_picks, C.out_of_time = scratch_picks, out_of_time
            rounds = R.choice([None, 1, 2, 5])
            res = []
            for py in (True, False):
                del calls[:]
                clock[0] = 0
                said, skipped = [], []
                C.skip_for_budget = skipped.append
                out = (C.scratch_cascade_py if py else C.scratch_cascade)("s.c", [], "keep", "_f", "o.s", ["reg _f a esi"], list(cdirs), list(picks0),
                                                                          say=said.append, rounds=rounds)
                res.append(repr((out, said, skipped, list(calls))))
            n += 1
            if res[0] != res[1]:
                bad += 1
                if bad <= 2:
                    print("DIFF scratch_cascade case %d\n  py %s\n  rs %s" % (case, res[0][:2000], res[1][:2000]))
    finally:
        for k, v in saved.items():
            setattr(C, k, v)
    return n, bad


def inline_search_cases():
    """derive_inline (its rounds in search.rs) against derive_inline_py, with made-up candidates and scores."""
    import hashlib, random
    R = random.Random(13)
    n = bad = 0
    names = ("compile_one", "inline_sites", "listing_srclines", "orig_call_lines", "inline_cands", "shape_counts", "out_of_time", "pmap")
    saved = {k: getattr(C, k) for k in names}
    old_ts = (C.tsweep.orig_instrs, C.tsweep.listing_instrs, C.tsweep.rdiff, C.tsweep.bdiff)
    h = lambda *x: int(hashlib.md5(repr(x).encode()).hexdigest()[:8], 16)  # noqa: E731
    try:
        C.tsweep.orig_instrs = lambda _p: ["o"] * 7
        C.tsweep.listing_instrs = lambda asm, f: [asm] if f == "_f" else ["x"] * 4
        C.pmap = lambda fn, items: [fn(x) for x in items]
        C.inline_sites = lambda lg, f: [{"callee": "g", "line": 3}]
        C.listing_srclines = lambda asm, f: ([], 0)
        C.orig_call_lines = lambda L, o, s_: ([], [], [], [])
        for case in range(700):
            seed, spread = R.randint(0, 10 ** 9), R.choice([2, 6, 40])
            calls, clock = [], [0, R.choice([10 ** 9] * 4 + [R.randint(0, 4)])]
            C.shape_counts = lambda L: (0, 5 if L and L[0] == "o" else h(seed, "c", L) % 3 + 4)
            C.tsweep.rdiff = lambda L, o: h(seed, "r", L) % spread
            C.tsweep.bdiff = lambda L, o: h(seed, "b", L) % spread

            def compile_one(src, cl, keep, func, regs, more):
                calls.append((os.path.basename(keep), tuple(more)))
                return "log" + repr(more), "asm" + repr(more), None

            def inline_cands(fname, sites, size, fit, near, mine, more, less, net, seen):
                st_ = h(seed, "cd", sorted(seen))
                ls = [("inline _f  callee%d#%d %s" % (st_ % 7, k, "no" if k % 2 else "yes") + "x" * (60 * (k % 2)), {"k": k}) for k in range(st_ % 12)]
                return [x for x in ls if x[0] not in seen], {"g", "h"}, [1], [2, 3]

            def out_of_time():
                clock[0] += 1
                return clock[0] > clock[1]
            C.compile_one, C.inline_cands, C.out_of_time = compile_one, inline_cands, out_of_time
            given, cap = ["reg _f a esi"][:R.randint(0, 1)], R.choice([16, 16, 3, 9, 0])
            res = []
            for py in (True, False):
                del calls[:]
                clock[0] = 0
                said = []
                out = (C.derive_inline_py if py else C.derive_inline)("s.c", [], "keep", "f", "_f", "dir/o.s", "log0", "asm0", list(given), cap=cap,
                                                                      say=said.append)
                res.append(repr((out, said, list(calls))))
            n += 1
            if res[0] != res[1]:
                bad += 1
                if bad <= 2:
                    print("DIFF derive_inline case %d\n  py %s\n  rs %s" % (case, res[0][:2500], res[1][:2500]))
    finally:
        for k, v in saved.items():
            setattr(C, k, v)
        C.tsweep.orig_instrs, C.tsweep.listing_instrs, C.tsweep.rdiff, C.tsweep.bdiff = old_ts
    return n, bad


def trim_cases():
    """trim_partly (its search in search.rs) against trim_partly_py, with a made-up `same code` answer per trial."""
    import hashlib, random
    R = random.Random(19)
    n = bad = 0
    names = ("compile_one", "order_log", "chain_bad", "out_of_time", "skip_for_budget", "pmap")
    saved = {k: getattr(C, k) for k in names}
    old_ts, old_jobs = (C.tsweep.listing_instrs, C.tsweep.bdiff), C.JOBS[0]
    h = lambda *x: int(hashlib.md5(repr(x).encode()).hexdigest()[:8], 16)  # noqa: E731
    try:
        C.pmap = lambda fn, items: [fn(x) for x in items]
        C.tsweep.bdiff = lambda L, L1: 0
        C.order_log = lambda lg: ({}, {})
        for case in range(900):
            seed = R.randint(0, 10 ** 9)
            calls, clock = [], [0, R.choice([10 ** 9] * 4 + [R.randint(0, 5)])]

            def compile_one(src, cl, keep, func, regs, more):
                calls.append((os.path.basename(keep), tuple(regs), tuple(more)))
                return "log", (tuple(regs), tuple(more)), None
            C.compile_one = compile_one
            C.tsweep.listing_instrs = lambda asm, f: ["same"] if h(seed, asm) % 3 else ["other"]
            C.chain_bad = lambda ch, got: h(seed, "cb", ch) % 5 == 0

            def out_of_time():
                clock[0] += 1
                return clock[0] > clock[1]
            C.out_of_time = out_of_time
            lines, partly, partgot = [], {}, {}
            for k in range(R.randint(1, 6)):
                kind = R.random()
                if kind < 0.6:
                    ch = R.sample(range(1, 12), R.randint(2, 6))
                    lines.append("%s _f %d %s" % (R.choice(["order", "hold"]), R.randint(0, 3), R.choice([" < ", "<"]).join(map(str, ch))))
                    if R.random() < 0.8:
                        prs = [(a_, b_) for a_, b_ in zip(ch, ch[1:]) if R.random() < 0.5]
                        partly[k] = prs
                        if R.random() < 0.7:
                            partgot[k] = (R.sample(ch + [77], R.randint(0, len(ch))), R.choice([0, 0, 2]))
                elif kind < 0.8:
                    lines.append("fpreg _f v%d st" % k)
                    if R.random() < 0.6:
                        partly[k] = R.choice([[], [("a", "b")]])
                else:
                    lines.append("reg _f a%d esi" % k)
            dead = set(R.sample(range(len(lines)), R.randint(0, 1)))
            res = []
            for py in (True, False):
                del calls[:]
                clock[0] = 0
                said, skipped = [], []
                C.skip_for_budget = skipped.append
                C.JOBS[0] = 1 + case % 2
                C.PARTLY.clear(); C.PARTLY.update(partly)
                C.PARTGOT.clear(); C.PARTGOT.update(partgot)
                out = (C.trim_partly_py if py else C.trim_partly)("s.c", [], "keep", "f", "_f", list(lines), list(lines), set(dead), ["same"], say=said.append)
                res.append(repr((sorted(out[0].items()), out[1], said, skipped, list(calls))))
            n += 1
            if res[0] != res[1]:
                bad += 1
                if bad <= 2:
                    print("DIFF trim_partly case %d %s %s\n  py %s\n  rs %s" % (case, lines, partly, res[0][:2500], res[1][:2500]))
    finally:
        for k, v in saved.items():
            setattr(C, k, v)
        C.tsweep.listing_instrs, C.tsweep.bdiff = old_ts
        C.JOBS[0] = old_jobs
        C.PARTLY.clear(); C.PARTGOT.clear()
    return n, bad


def reg_cascade_cases():
    """reg_cascade (its trials in search.rs) against reg_cascade_py, with made-up compiles, moves and saved registers."""
    import hashlib, random
    R = random.Random(29)
    n = bad = 0
    names = ("compile_one", "pscore", "pick_func", "rows_of", "moved_values", "saved_regs", "colourings", "out_of_time", "progress")
    saved = {k: getattr(C, k) for k in names}
    old_ts = (C.tsweep.orig_instrs, C.tsweep.listing_instrs)
    h = lambda *x: int(hashlib.md5(repr(x).encode()).hexdigest()[:8], 16)  # noqa: E731
    try:
        C.tsweep.orig_instrs = lambda _p: "ORIG"
        C.tsweep.listing_instrs = lambda asm, f: asm
        C.rows_of = lambda log, func: log
        C.progress = lambda *_a: None
        for case in range(900):
            seed, spread = R.randint(0, 10 ** 9), R.choice([2, 4, 20])
            calls, clock = [], [0, R.choice([10 ** 9] * 4 + [R.randint(0, 4)])]

            def compile_one(src, cl, keep, func, regs, more):
                calls.append((os.path.basename(keep), tuple(regs), tuple(more)))
                return ("log", tuple(regs)), ("asm", tuple(regs)), None
            C.compile_one = compile_one
            C.pscore = lambda L, o: (h(seed, L) % spread, h(seed, L, 1) % spread)
            C.pick_func = lambda rows, func: None if h(seed, "fn", rows) % 13 == 0 else rows
            C.moved_values = lambda fn0, fn1, ds: [("m%d" % k, "ebx", R2.choice(["esi", "edi", None])) for k in range(h(seed, "mv", fn1) % 4)
                                                   for R2 in [random.Random(h(seed, fn1, k))] if not any(d[1] == "m%d" % k for d in ds)]
            C.saved_regs = lambda L: {"ebx", "esi"} if L in ("ORIG", "asm0") else {r for r in ("ebx", "esi", "edi") if h(seed, "sv", L, r) % 2}
            C.colourings = lambda fn0, v: [{"out": R2.choice(["ebx", "esi", "eax"])} for R2 in [random.Random(h(seed, "col", v))]]

            def out_of_time():
                clock[0] += 1
                return clock[0] > clock[1]
            C.out_of_time = out_of_time
            dirs = list(dict.fromkeys(("_f", R.choice(["a", "b#1", "b#2", "c", "m1"]), R.choice(["esi", "edi", "ebp"])) for _ in range(R.randint(1, 4))))
            mine = [d for d in dirs if R.random() < 0.7]
            res, rr = [], R.choice([3, 3, 1])
            for py in (True, False):
                del calls[:]
                clock[0] = 0
                said = []
                out = (C.reg_cascade_py if py else C.reg_cascade)("s.c", [], "keep", "f", "_f", "o.s", "fn0", "asm0", list(dirs), list(mine), ["slot _f x -8"],
                                                                  say=said.append, rounds=rr)
                res.append(repr((out, said, list(calls))))
            n += 1
            if res[0] != res[1]:
                bad += 1
                if bad <= 2:
                    print("DIFF reg_cascade case %d\n  py %s\n  rs %s" % (case, res[0][:2500], res[1][:2500]))
    finally:
        for k, v in saved.items():
            setattr(C, k, v)
        C.tsweep.orig_instrs, C.tsweep.listing_instrs = old_ts
    return n, bad


def spec_scan_cases():
    """spec_scan (search.rs) against spec_scan_py: the same evaluations in the same order, the same items taken."""
    import random
    R = random.Random(3)
    n = bad = 0
    old_jobs, old_pmap = C.JOBS[0], C.pmap_trials
    try:
        C.pmap_trials = lambda fn, items: [fn(x) for x in items]
        for case in range(1500):
            items = [R.randint(0, 99) for _ in range(R.randint(0, 12))]
            keep = {k for k in range(len(items)) if R.random() < 0.3}
            C.JOBS[0] = R.choice([0, 1, 2, 3, 8])
            res = []
            for py in (True, False):
                log, state = [], [0]

                def ev(it):
                    log.append(("ev", it, state[0]))
                    return None if it % 7 == 0 else (it, state[0])

                def take(it, r):
                    log.append(("take", it, r))
                    if r is not None and (it + state[0]) % 3 == 0:
                        state[0] += 1
                        return True
                    return False
                (C.spec_scan_py if py else C.spec_scan)(list(items), ev, take)
                res.append(repr(log))
            n += 1
            if res[0] != res[1]:
                bad += 1
                if bad <= 2:
                    print("DIFF spec_scan %s jobs %d\n  py %s\n  rs %s" % (items, C.JOBS[0], res[0][:1500], res[1][:1500]))
    finally:
        C.JOBS[0], C.pmap_trials = old_jobs, old_pmap
    return n, bad


def grow64_cases():
    """_grow64 (search.rs) against _grow64_py: the same trials in the same order, the same set kept."""
    import hashlib, random
    R = random.Random(64)
    n = bad = 0
    h = lambda *x: int(hashlib.md5(repr(x).encode()).hexdigest()[:8], 16)  # noqa: E731
    for case in range(2500):
        seed, cnt, spread = R.randint(0, 10 ** 9), R.randint(0, 6), R.choice([2, 3, 6, 40])
        slots, cap = R.random() < 0.5, R.choice([10 ** 9, 10 ** 9, R.randint(0, 12)])
        k0 = None if not slots and R.random() < 0.7 else (R.randint(0, spread), R.choice([0.5, 1, 2.25]), R.randint(0, 2))
        done0 = slots and R.random() < 0.1
        res = []
        for py in (True, False):
            log, used = [], [0]

            def trial(ix):
                log.append(tuple(ix))
                if used[0] >= cap or h(seed, "no", tuple(ix)) % 9 == 0:
                    return None
                used[0] += 1
                e = h(seed, tuple(sorted(ix))) % spread
                return (e, h(seed, 1, tuple(ix)) % 5 / 2.0, h(seed, 2, tuple(ix)) % 2), e == 0
            out = (C._grow64_py if py else C._grow64)(cnt, trial, k0, done0, slots, lambda: used[0] >= cap,
                                                      lambda ix: log.append(("step", tuple(ix))))
            res.append(repr((list(out[0]), bool(out[1]), log)))
        n += 1
        if res[0] != res[1]:
            bad += 1
            if bad <= 2:
                print("DIFF grow64 case %d\n  py %s\n  rs %s" % (case, res[0][:1500], res[1][:1500]))
    return n, bad


def inline_cands_cases():
    """inline_cands (the order from lib.rs) against inline_cands_py on made-up sites."""
    import random
    R = random.Random(77)
    n = bad = 0
    old = C.avoided
    C.avoided = lambda ln: hash(ln) % 11 == 0
    try:
        for case in range(3000):
            cal = ["_a", "_b", "_c", "_d", "_e", "_f"][:R.randint(1, 6)]
            sites = [{"inlined": R.random() < 0.5, "cost": R.choice([False, False, True, None]), "callee": R.choice(cal),
                      "depth": R.randint(1, 3), "seq": k, "path": "%s#%d" % (R.choice(cal), R.randint(1, 3)), "func": "_f"}
                     for k in range(R.randint(0, 9))]
            R.shuffle(sites)
            size = {c: R.choice([None, 1, 2, 3, 5, 5, 9, 40]) for c in cal if R.random() < 0.9}
            near = [(1, 2)] * R.choice([0, 0, 1, 2])
            mine = [(k, R.choice(cal + ["_zz"])) for k in range(R.choice([0, 0, 1, 3]))]
            more, less, net = R.random() < 0.3, R.random() < 0.3, R.choice([0, 0, 3, -4, 12, -1])
            fit = lambda s_, blocks: (hash((s_["callee"], s_["seq"])) % 5, 0)  # noqa: E731
            seen = {"inline _f %s %s" % (R.choice(cal), R.choice(["yes", "no"])) for _ in range(R.randint(0, 2))}
            py = C.inline_cands_py("_f", sites, size, fit, near, mine, more, less, net, set(seen))
            rs = C.inline_cands("_f", sites, size, fit, near, mine, more, less, net, set(seen))
            n += 1
            if repr(py) != repr(rs):
                bad += 1
                if bad <= 2:
                    print("DIFF inline_cands case %d\n  py %s\n  rs %s" % (case, repr(py)[:1500], repr(rs)[:1500]))
    finally:
        C.avoided = old
    return n, bad


def resolve_pad_cases():
    """resolve_pad (the colour chosen in lib.rs) against resolve_pad_py on made-up frames."""
    import random
    R = random.Random(5)
    n = bad = 0
    old = C.c2slots_ename
    C.c2slots_ename = lambda s, m: "e%s" % m
    try:
        for case in range(3000):
            ne = R.randint(0, 8)
            elems = {(str(i) if R.random() < 0.5 else i): {"size": R.choice([1, 4, 4, 8, 12])} for i in range(ne)}
            ids, cols = list(range(ne)), []
            R.shuffle(ids)
            while ids:
                mem = [ids.pop() for _ in range(min(len(ids), R.randint(1, 3)))]
                base = R.choice([None, -4, -8, -8, -12, -16, -24, 0, 4, 8])
                cols.append({"c": len(cols), "base": base,
                             "members": [] if R.random() < 0.1 else [[i, (base or 0) + R.choice([0, 0, 4])] if R.random() < 0.5 else i for i in mem]})
            s_ = {"elems": elems, "obs": {"cols": cols}, "fn": {"nparams": R.choice([0, 0, 1, 2]), "ebp": R.random() < 0.5}}
            for off in (R.choice([-24, -16, -12, -8, -4, 0, 4, 8, 16]), R.randint(-30, 20)):
                py, rs = C.resolve_pad_py(s_, off, 4), C.resolve_pad(s_, off, 4)
                n += 1
                if py != rs:
                    bad += 1
                    if bad <= 2:
                        print("DIFF resolve_pad case %d off %d %s\n  py %s\n  rs %s" % (case, off, s_, py, rs))
    finally:
        C.c2slots_ename = old
    return n, bad


def name_map_cases():
    """name_map (lib.rs) against name_map_py: the same map, lines and exit message."""
    import random
    R = random.Random(43)
    n = bad = 0
    for case in range(4000):
        stems = R.sample(["it", "p", "tmp", "v2", "a_b"], R.randint(1, 3))
        groups = {st: ["_%s$%d" % (st, x) for x in sorted(R.sample(range(1, 40), R.randint(0, 3)))] for st in stems}
        pool = [nm for g in groups.values() for nm in g]
        names = []
        for _ in range(R.randint(0, 6)):
            st = R.choice(stems + ["zz"])
            names.append(R.choice([
                "_%s#%d" % (st, R.randint(0, 4)), "%s#%d" % (st, R.randint(1, 3)), "_%s$%d" % (st, R.randint(1, 60)),
                "%s$%d" % (st, 100 + R.randint(1, 60)), "$T%d" % R.randint(1, 9), "tv%d" % R.randint(1, 99), "@7#1", "_%s$" % st, "_%s" % st,
                "_%s$#2" % st, "_%s$3#%d" % (st, R.randint(1, 25)), "a#b", "x##1"] + pool))
        res = []
        for f in (C.name_map_py, C.name_map):
            said = []
            try:
                out = ("ok", sorted(f(dict(groups), list(names), said.append).items()))
            except SystemExit as e:
                out = ("exit", str(e))
            res.append(repr((out, said)))
        n += 1
        if res[0] != res[1]:
            bad += 1
            if bad <= 3:
                print("DIFF name_map %r %r\n  py %s\n  rs %s" % (groups, names, res[0][:900], res[1][:900]))
    return n, bad


def x64_helper_cases():
    """derive64, holder64, frame_desc64, frame_cmp64 (report.rs) against their _py versions."""
    import random
    R = random.Random(65)
    n = bad = 0
    regs = ["rax", "rbx", "r8", "r12d", "esi", "xmm0", "xmm7", "dxmm3", "-", "al", "r9b"]

    def same(tag, f, g, show):
        nonlocal n, bad
        res = []
        for h in (f, g):
            try:
                res.append(repr(h()))
            except Exception as e:                  # noqa: BLE001
                res.append("raise " + type(e).__name__)
        n += 1
        if res[0] != res[1]:
            bad += 1
            if bad <= 4:
                print("DIFF %s %r\n  py %s\n  rs %s" % (tag, show, res[0][:700], res[1][:700]))
    for _ in range(3000):
        rec = {"cands": [{"name": nm, "regions": [{"reg": R.choice(regs), "first": a_, "last": a_ + R.randint(0, 40)}
                                                   for a_ in R.sample(range(0, 200), R.randint(0, 3))]}
                         for nm in R.sample(["p$1", "p$2", "q", "tv64", "i$3", "x"], R.randint(0, 5))]}
        pairs = {R.choice(["rax", "rbx", "r8", "r12", "rsi", "xmm0", "xmm7", "xmm3"]): R.choice(["rbx", "rdi", "r13", "xmm6", "xmm0", "rax", None])
                 for _k in range(R.randint(0, 5))}
        have = R.choice([None, {("q", 0): "rbx", ("zz", 2): "r15"}])
        same("derive64", lambda: sorted(C.derive64_py(rec, pairs, "F", have).items()),
             lambda: sorted(C.derive64(rec, pairs, "F", have).items()), (rec, pairs))
        e = dict(var=R.choice(["p$1", "q", "tv64", "zz"]), want=R.choice(regs + ["weird", "xmm5", "xmm6", "r11"]),
                 first=R.randint(0, 100), last=R.randint(100, 240))
        rc = R.choice([rec, rec, None])
        same("holder64", lambda: C.holder64_py(rc, e), lambda: C.holder64(rc, e), (rc, e))

        def sig():
            fr = []
            for _f in range(R.randint(0, 2)):
                codes = bytearray()
                for _c in range(R.randint(0, 6)):
                    op, info = R.choice([0, 1, 1, 2, 3, 4, 5, 8, 9, 10]), R.randint(0, 15)
                    codes += bytes([R.randint(0, 40), op | info << 4])
                    if op in (4, 8) or (op == 1 and info == 0):
                        codes += bytes([R.randint(0, 255), R.randint(0, 3)])
                    elif op in (5, 9) or op == 1:
                        codes += bytes([R.randint(0, 255), R.randint(0, 255), R.randint(0, 3), 0])
                x = bytes([1, R.randint(0, 30), len(codes) // 2, R.choice([0, 0, 5, 0x35])]) + bytes(codes)
                if R.random() < 0.05:
                    x = x[:-1]
                fr.append((R.randint(0, 50), R.randint(50, 500), x))
            return sorted(fr), R.choice([[], ["sub rsp, 40"], ["sub rsp, 56"]])
        a_ = sig()
        b_ = R.choice([a_, sig(), (a_[0], ["sub rsp, 72"])])
        if a_[0] and R.random() < 0.4:              # the same frame, one save's offset moved
            x = bytearray(a_[0][0][2])
            if len(x) > 6:
                x[6] ^= R.choice([0, 1, 2])
            b_ = ([(a_[0][0][0], a_[0][0][1], bytes(x))] + a_[0][1:], a_[1])
        nd = lambda r: (r[0], [sorted(d.items()) for d in r[1]])      # noqa: E731
        same("frame_desc64", lambda: nd(C.frame_desc64_py(a_)), lambda: nd(C.frame_desc64(a_)), a_)
        same("frame_cmp64", lambda: C.frame_cmp64_py(a_, b_), lambda: C.frame_cmp64(a_, b_), (a_, b_))
    return n, bad


def orig_rows64_cases():
    """orig_rows64 (lib.rs) against orig_rows64_py on the saved x64 listings and made-up lines."""
    import glob, random, tempfile
    R = random.Random(66)
    n = bad = 0
    files = sorted(glob.glob(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "work", "fo4tickets", "**", "*.s"), recursive=True))[:60]
    texts = [open(f, errors="replace").read() for f in files]
    mk = ["+0x0000  mov  qword ptr [rsp + 8], rbx", "+0x0010 call 0x140001000", "+0x14 call rax", "+0x18 call qword ptr [rip + 0x20]",
          "+0x20 lea rcx, [rip + 0x1234]", "0x140001000  mov   rax, [rip+0x10]", "140001004: call 0x140001000", "140001009 jne 0x140001004",
          "14000100b jmp 0x150000000", "14000100d call r8", "14000100f  ret", "; comment", "", "140001011 call qword ptr [rax]",
          "  +0x30   ret   ", "140000ff0 nop", "+0x40 call   foo", "abcdef12 mov.x eax,  ebx"]
    for _ in range(600):
        k = R.random()
        pool = [x for x in mk if not x.startswith("+")] if k < 0.5 else mk
        texts.append("\n".join(R.choice(pool) for _k in range(R.randint(0, 12))) + R.choice(["", "\n"]))
    with tempfile.TemporaryDirectory() as d:
        for t in texts:
            p = os.path.join(d, "o.s")
            with open(p, "w") as f:
                f.write(t)
            a_, b_ = C.orig_rows64_py(p), C.orig_rows64(p)
            n += 1
            if a_ != b_:
                bad += 1
                if bad <= 3:
                    k = next((i for i, (x, y) in enumerate(zip(a_, b_)) if x != y), min(len(a_), len(b_)))
                    print("DIFF orig_rows64 at row %d of %d/%d: py %r rs %r" % (k, len(a_), len(b_), a_[k:k + 2], b_[k:k + 2]))
    return n, bad


def hookchk_cases():
    """hookchk (lib.rs) against hookchk_py on each compiler set up here: the table's point and wrong addresses."""
    import random
    R = random.Random(67)
    n = bad = 0
    m = sys.modules.get("c2scope_py")
    old = os.environ.get("C2_BUILD")
    for b in ["14.00", "15.00", "13.10.3077", "13.10.3052", "17.00", "17.00-x86", "13.00.9466", "12.00.8966"]:
        if not C.c2_here(b):
            continue
        os.environ["C2_BUILD"] = b
        try:
            fp = C.c2trace.force_point("reg") if C.c2trace.c2build.table() else C.c2trace.FORCE14
            fp = fp.get("reg", fp) if fp and "at" not in fp else fp
            path = C.c2trace.c2build.orig_c2() if C.c2trace.c2build.table() else os.path.join(C.c2trace.ROOT, "Bin", "c2.dll")
        finally:
            if old is None:
                os.environ.pop("C2_BUILD", None)
            else:
                os.environ["C2_BUILD"] = old
        if fp and fp.get("kind") == "ncol" and os.path.exists(path):
            at = int(fp["at"], 16)
            for d in [0, 1, 2, 3, -1, -2, -5] + [R.randint(-0x4000, 0x4000) for _ in range(30)]:
                f2 = dict(fp, at="%x" % (at + d))
                if d and R.random() < 0.3:
                    f2[R.choice(["dpa", "ffo", "covered", "best"])] = "%x" % (int(fp["dpa"], 16) + R.randint(-64, 64))
                if R.random() < 0.1:
                    f2["nranges"] = "s4"
                os.environ["C2SCOPE_PY"] = "1"
                try:
                    a_ = C.hookchk64_py(f2, path)
                finally:
                    del os.environ["C2SCOPE_PY"]
                b_ = C.hookchk64(f2, path)
                n += 1
                if a_ != b_:
                    bad += 1
                    if bad <= 3:
                        print("DIFF hookchk64 %s %r\n  py %r\n  rs %r" % (b, f2, a_[:4], b_[:4]))
            continue
        if not fp or fp.get("kind") == "ncol" or not os.path.exists(path):
            continue
        at = int(fp["at"], 16)
        for d in [0, 1, 2, 3, -1, -2] + [R.randint(-0x8000, 0x8000) for _ in range(40)]:
            f2 = dict(fp, at="%x" % (at + d))
            a_ = C.hookchk_py(f2, path)
            b_ = json.loads(m.c2force("hookchk", json.dumps({"path": path, "at": at + d})))
            n += 1
            if a_ != b_:
                bad += 1
                if bad <= 3:
                    print("DIFF hookchk %s at %x\n  py %r\n  rs %r" % (b, at + d, a_[:4], b_[:4]))
    return n, bad


def cs_text_cases():
    """The Rust printer of x86 instructions in capstone's spelling (lib.rs CsFmt) against capstone, on windows of
    the 14.00 c2.dll's code: sizes always, texts except where capstone names an instruction compilers do not emit."""
    import capstone, pefile, random
    R = random.Random(68)
    path = os.path.join(C.c2trace.ROOT, "Bin", "c2.dll")
    m = sys.modules.get("c2scope_py")
    if not os.path.exists(path) or m is None:
        return 0, 0
    pe = pefile.PE(path, fast_load=True)
    base, img = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
    t = next(x for x in pe.sections if x.Name.rstrip(b"\0") == b".text")
    lo, hi = base + t.VirtualAddress, base + t.VirtualAddress + t.Misc_VirtualSize
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    rare = {"enter", "les", "lds", "retf", "lcall", "ljmp", "sal", "xlatb", "rcl", "rcr", "notrack", "sidt", "sgdt", "repz", "bound", "arpl"}
    n = bad = 0
    for _ in range(150):
        va = R.randrange(lo, hi - 0x800)
        cs = [(i.address, i.size, ("%s %s" % (i.mnemonic, i.op_str)).strip()) for i in md.disasm(img[va - base:va - base + 0x800], va)]
        rs = [tuple(x) for x in json.loads(m.c2force("cstext", json.dumps({"path": path, "lo": va, "hi": va + 0x800})))]
        for a_, b_ in zip(cs, rs):
            n += 1
            if a_[:2] != b_[:2] or (a_[2] != b_[2] and a_[2].split()[0] not in rare and " es," not in a_[2] and "s:[" not in a_[2]
                                    and not a_[2].startswith(("mov es", "mov ds", "mov ss", "mov fs", "mov gs", "mov cs"))):
                bad += 1
                if bad <= 5:
                    print("DIFF cs_text capstone %r rust %r" % (a_, b_))
    return n, bad


def shrink_shape_cases():
    """shrink_shape in Rust against the Python checks (C2SCOPE_PY=1) on cl 17.00 x86's table and altered tables."""
    import random
    R = random.Random(69)
    if not C.c2_here("17.00-x86"):
        return 0, 0
    old = os.environ.get("C2_BUILD")
    os.environ["C2_BUILD"] = "17.00-x86"
    try:
        sw0 = dict(C.c2trace.force_point("shrinkwrap") or {})
    finally:
        if old is None:
            os.environ.pop("C2_BUILD", None)
        else:
            os.environ["C2_BUILD"] = old
    if not sw0:
        return 0, 0
    n = bad = 0
    for case in range(120):
        sw = dict(sw0)
        if case:
            for _ in range(R.randint(1, 2)):
                k = R.choice(["prolog", "gate", "locs", "can", "wrap", "tls", "glob", "lists"])
                d = R.choice([1, 2, 3, -1, -2, 4, 8, -4, 16, R.randint(-200, 200)])
                if k in ("tls", "glob", "lists"):
                    v = list(sw[k])
                    j = R.randrange(len(v))
                    x = int(v[j], 16) + d
                    v[j] = ("-%x" % -x) if x < 0 else "%x" % x
                    sw[k] = v
                else:
                    sw[k] = "%x" % (int(sw[k], 16) + d)
        res = []
        for py in (True, False):
            if py:
                os.environ["C2SCOPE_PY"] = "1"
            try:
                res.append(repr(C.shrink_shape("17.00-x86", sw)))
            except Exception as e:                  # noqa: BLE001
                res.append("raise " + type(e).__name__)
            finally:
                os.environ.pop("C2SCOPE_PY", None)
        n += 1
        if res[0] != res[1] and not res[0].startswith("raise"):
            bad += 1
            if bad <= 3:
                print("DIFF shrink_shape %r\n  py %s\n  rs %s" % ({k: v for k, v in sw.items() if sw0.get(k) != v}, res[0][:900], res[1][:900]))
    return n, bad


def frame_shape_cases():
    """frame_shape in Rust against the Python checks (C2SCOPE_PY=1): each build's table and altered tables."""
    import copy, random
    R = random.Random(70)
    n = bad = 0
    for b in ("14.00", "15.00", "17.00-x86", "13.10.3077"):
        if not C.c2_here(b):
            continue
        old = os.environ.get("C2_BUILD")
        os.environ["C2_BUILD"] = b
        try:
            fr0 = C.c2trace.force_point("frame")
        finally:
            if old is None:
                os.environ.pop("C2_BUILD", None)
            else:
                os.environ["C2_BUILD"] = old
        if not fr0:
            continue
        bump = lambda x, d: "%x" % max(0, int(x, 16) + d)       # noqa: E731
        for case in range(70):
            fr = copy.deepcopy(fr0)
            if case:
                for _ in range(R.randint(1, 2)):
                    d = R.choice([1, 2, 3, -1, -2, 4, -4, 8, 16, R.randint(-300, 300)])
                    if isinstance(fr, list):
                        k = R.randrange(len(fr))
                        fr[k] = bump(fr[k], d)
                    else:
                        k = R.choice(["points", "fix", "layout", "data", "dda", "onoff", "preg"])
                        if k == "points":
                            j = R.randrange(5)
                            fr[k][j][0] = bump(fr[k][j][0], d)
                        elif k == "preg":
                            fr["points"][R.randrange(5)][1] = R.choice(["eax", "esi", "edi", "edx"])
                        elif k == "fix":
                            fr[k] = bump(fr[k], d)
                        elif k == "layout":
                            j = R.randrange(len(fr[k]))
                            fr[k][j] = bump(fr[k][j], d)
                        elif k == "data":
                            fr[k] = fr[k][0] + bump(fr[k][1:], d)
                        elif k == "dda" and fr.get("dda"):
                            fr[k] = R.choice([fr[k].replace("e-", "s", 1), fr[k].replace("|", "|1", 1), "e-4|" + fr[k].split("|", 1)[-1]])
                        elif k == "onoff" and fr.get("onoff"):
                            q = R.choice(["entry", "join", "undo", "aflags", "abit", "lalign", "oy", "gates", "ureg"])
                            oo = fr["onoff"]
                            if q in ("join", "undo"):
                                oo[q][0] = bump(oo[q][0], d)
                            elif q == "ureg":
                                oo["undo"][R.choice([1, 2])] = R.choice(["eax", "esi", "edi", "ecx"])
                            elif q == "gates":
                                oo[q][0] = bump(oo[q][0], d)
                            else:
                                oo[q] = bump(oo[q], d)
            res = []
            for py in (True, False):
                if py:
                    os.environ["C2SCOPE_PY"] = "1"
                try:
                    res.append(repr(C.frame_shape(b, fr)))
                except Exception as e:                  # noqa: BLE001
                    res.append("raise " + type(e).__name__)
                finally:
                    os.environ.pop("C2SCOPE_PY", None)
            n += 1
            if res[0] != res[1] and not res[0].startswith("raise"):
                bad += 1
                if bad <= 3:
                    print("DIFF frame_shape %s %r\n  py %s\n  rs %s" % (b, fr, res[0][:1200], res[1][:1200]))
    return n, bad


def branch_scan_cases():
    """branch_scan (lib.rs) against the Python byte scan of hookchk_more, on spans placed at branch targets and elsewhere."""
    import pefile, random, struct
    R = random.Random(71)
    path = os.path.join(C.c2trace.ROOT, "Bin", "c2.dll")
    m = sys.modules.get("c2scope_py")
    if not os.path.exists(path) or m is None:
        return 0, 0
    pe = pefile.PE(path, fast_load=True)
    base, img = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
    t = next(x for x in pe.sections if x.Name.rstrip(b"\0") == b".text")
    lo, hi = t.VirtualAddress, t.VirtualAddress + t.Misc_VirtualSize
    tg = []
    for o in range(lo, hi - 1):
        b = img[o]
        v = None
        if b in (0xe8, 0xe9) and o + 5 <= hi:
            v = base + o + 5 + struct.unpack_from("<i", img, o + 1)[0]
        elif b == 0x0f and 0x80 <= img[o + 1] <= 0x8f and o + 6 <= hi:
            v = base + o + 6 + struct.unpack_from("<i", img, o + 2)[0]
        elif 0x70 <= b <= 0x7f or b == 0xeb:
            v = base + o + 2 + struct.unpack_from("<b", img, o + 1)[0]
        if v is not None:
            tg.append((v, base + o))
    n = bad = 0
    for _ in range(40):
        spans = [[R.choice(tg)[0] - R.randint(0, 6) if R.random() < 0.7 else base + R.randrange(lo, hi), R.randint(5, 9)] for _k in range(R.randint(1, 6))]
        want = sorted([k, o] for v, o in tg for k, (at, w) in enumerate(spans) if at < v < at + w)
        got = sorted(json.loads(m.c2force("branchscan", json.dumps({"path": path, "spans": spans}))))
        n += 1
        if want != got:
            bad += 1
            if bad <= 3:
                print("DIFF branch_scan %r: py %d hit(s) %r, rs %d %r" % (spans, len(want), want[:4], len(got), got[:4]))
    return n, bad


def hookmore_cases():
    """hookmore.rs against the Python loop of hookchk_more: each build's points as they are, and with one point
    moved or one of its fields changed."""
    import copy, random
    if sys.modules.get("c2scope_py") is None:
        return 0, 0
    R = random.Random(83)
    n = bad = 0

    def run(build, py):
        old = os.environ.get("C2SCOPE_PY")
        if py:
            os.environ["C2SCOPE_PY"] = "1"
        try:
            return sorted(C.hookchk_more(build))
        except Exception as e:
            return "raised %s" % type(e).__name__
        finally:
            if py and old is None:
                os.environ.pop("C2SCOPE_PY", None)

    for build in ("14.00", "15.00", "13.10.3077", "13.10.3052", "17.00", "17.00-x86", "13.00.9466", "12.00.8966"):
        try:
            C.hookchk_more(build)
        except Exception:
            continue
        for case in range(13):
            def alter(pts, case=case, seed=R.random()):
                r = random.Random(seed)
                pts = copy.deepcopy(pts)
                ks = [k for k, v in pts.items() if v]
                if not case or not ks:
                    return pts
                k = r.choice(ks)
                fp = pts[k]
                f = r.choice([x for x, v in fp.items() if isinstance(v, str)] or ["at"])
                try:
                    v = int(fp[f], 16)
                except ValueError:
                    fp[f] = r.choice(["eax", "esi", "ebx", "s2"])
                    return pts
                if f == "at" and r.random() < 0.4:
                    v = int(pts[r.choice(ks)]["at"], 16)
                else:
                    v += r.choice([-8, -5, -3, -2, -1, 1, 2, 3, 4, 7, 16])
                fp[f] = "%x" % v
                return pts
            C._HOOKMORE_ALTER = alter
            try:
                a, b = run(build, True), run(build, False)
            finally:
                C._HOOKMORE_ALTER = None
            n += 1
            if a != b:
                bad += 1
                if bad <= 4:
                    print("DIFF hookmore %s case %d\n  py %r\n  rs %r" % (build, case, a, b))
    return n, bad


def unspill_votes_cases():
    """unspill_votes (lib.rs) against unspill_votes_py on generated listing pairs (ours with immediates, the
    original with registers at some of those places, lines inserted and removed)."""
    import random
    if sys.modules.get("c2scope_py") is None:
        return 0, 0
    R = random.Random(97)
    regs = ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "al", "bl", "ch", "dh", "ax", "si", "bp", "sp", "xmm1", "st(1)"]
    imms = ["0", "1", "0xff", "-1", "0x80", "0xffff", "0xffffffff", "255", "0x7f", "-0x80", "0x12345678"]
    mems = ["dword ptr [esi + 0x188]", "byte ptr [eax]", "word ptr [esp + 4]"]
    n = bad = 0
    old = (C.tsweep.listing_cs_offsets, C.tsweep.orig_instrs)
    try:
        for case in range(1500):
            ours = []
            for _ in range(R.randint(0, 30)):
                mn = R.choice(["mov", "cmp", "add", "push", "FADDP", "fmul", "ret", "test"])
                ops = [R.choice(mems + regs + imms) for _k in range(R.choice([0, 1, 2, 2, 2]))]
                if mn.lower().startswith("f") and R.random() < 0.7:
                    ops = R.choice([["st(1)", "st(0)"], ["ST(0)", "ST(2)"], ["st(3)"]])
                ours.append((mn, ", ".join(ops)))
            orig = []
            for mn, ops in ours:
                r = R.random()
                if r < 0.08:
                    continue
                if r < 0.16:
                    orig.append(("nop", ""))
                o = [R.choice(regs) if x in imms and R.random() < 0.5 else R.choice(imms) if x in imms and R.random() < 0.2 else x
                     for x in (ops.split(", ") if ops else [])]
                orig.append((mn if R.random() < 0.95 else "sub", ", ".join(o)))
            C.tsweep.listing_cs_offsets = lambda a_, f_, ours=ours: {4 * k: (m + " " + o).strip() for k, (m, o) in enumerate(ours)}
            C.tsweep.orig_instrs = lambda p_, orig=orig: list(orig)
            norm = lambda v: [(k, list(c.items())) for k, c in v.items()]  # noqa: E731
            a_, b_ = norm(C.unspill_votes_py("a", "f", "o")), norm(C.unspill_votes("a", "f", "o"))
            n += 1
            if a_ != b_:
                bad += 1
                if bad <= 3:
                    print("DIFF unspill_votes\n  ours %r\n  orig %r\n  py %r\n  rs %r" % (ours, orig, a_, b_))
    finally:
        C.tsweep.listing_cs_offsets, C.tsweep.orig_instrs = old
    return n, bad


def unwind64_cases():
    """unwind64 / frame_sig64 (lib.rs) against the Python readers, on every function of the AMD64 objects under work/."""
    import glob, struct
    if sys.modules.get("c2scope_py") is None:
        return 0, 0
    import x64check
    root = os.path.join(C.c2trace.ROOT, "work")
    objs = sorted(glob.glob(os.path.join(root, "toolchain", "c2-17.00*x64", "VC", "LIB", "*.obj")) +
                  glob.glob(os.path.join(root, "fo4tickets", "**", "*.obj"), recursive=True) +
                  glob.glob(os.path.join(root, "c2force64", "**", "*.obj"), recursive=True))[:400]
    n = bad = 0
    for p in objs:
        try:
            if struct.unpack("<H", open(p, "rb").read(2))[0] != 0x8664:
                continue
            coff = x64check.Coff(p)
        except Exception:
            continue
        fns = coff.functions()
        for s_ in fns[:60]:
            nxt = [x["value"] for x in fns if x["section"] == s_["section"] and x["value"] > s_["value"]]
            ext = (min(nxt) if nxt else len(coff.sections[s_["section"]]["data"])) - s_["value"]
            for ex in (ext, max(ext // 2, 1)):
                f = (coff, s_, [(0, "sub rsp, 40")], ex)
                res = []
                for fn in (lambda: (C.unwind64_py(coff, s_, ex), C.frame_sig64_py(f)), lambda: (C.unwind64(coff, s_, ex), C.frame_sig64(f))):
                    try:
                        res.append(fn())
                    except Exception as e:
                        res.append("raised %s" % type(e).__name__)
                n += 1
                if res[0] != res[1]:
                    bad += 1
                    if bad <= 3:
                        print("DIFF unwind64 %s %s\n  py %r\n  rs %r" % (p, s_["name"], res[0], res[1]))
    return n, bad


def spill_count_cases():
    """spill_count (lib.rs) against spill_count_py on generated aligned listings."""
    import random
    if sys.modules.get("c2scope_py") is None:
        return 0, 0
    R = random.Random(113)
    regs = ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "al", "bx", "xmm1", "st(1)"]
    mems = ["dword ptr [esp + 0x10]", "dword ptr [ebp - 0x18]", "[esp]", "dword ptr [esi + 4]", "byte ptr [eax]",
            "dword ptr [edi + ecx*4]", "dword ptr [ebx]"]
    vars_ = ["_a", "_b", "s12", "t40", "k0"]
    n = bad = 0
    for case in range(2500):
        def row():
            mn = R.choice(["mov", "mov", "mov", "add", "lea", "cmp", "push", "ret", "movzx"])
            return (mn, ", ".join(R.choice(regs + regs + mems + ["4"]) for _k in range(R.choice([0, 1, 2, 2, 2]))))
        ours = [row() for _ in range(R.randint(1, 25))]
        orig = [(m, ", ".join(R.choice(regs + mems) if R.random() < 0.5 else x for x in o.split(", ")) if o else o)
                if R.random() < 0.85 else row() for m, o in ours]
        if R.random() < 0.5:
            orig.insert(R.randrange(len(orig) + 1), ("mov", "%s, %s" % (R.choice(regs), R.choice(mems))))
        offs = [3 * k for k in range(len(ours))]
        ops = {o: [(R.choice(regs), R.choice(vars_)) for _k in range(R.randint(1, 3))] for o in offs if R.random() < 0.8}
        pairs = [(i, R.choice([i, i, i, i + 1])) for i in range(len(ours))]
        pairs = [(i, j) for i, j in pairs if j < len(orig) and R.random() < 0.9]
        a_ = C.spill_count_py(ours, orig, offs, ops, pairs)
        b_ = C.spill_count(ours, orig, offs, ops, pairs)
        n += 1
        if a_ != b_:
            bad += 1
            if bad <= 3:
                print("DIFF spill_count\n  ours %r\n  orig %r\n  ops %r\n  pairs %r\n  py %r\n  rs %r" % (ours, orig, ops, pairs, a_, b_))
    return n, bad


def read_more_cases():
    """read_more (lib.rs) against read_more_py on generated directive files: the same dict (keys in the same
    order) or the same exit message."""
    import random, tempfile
    if sys.modules.get("c2scope_py") is None:
        return 0, 0
    R = random.Random(131)
    good = ["slot _f _x$ -8", "slot _f _x$ p2", "sswap _f a b", "order _f 0 12 < 13", "hold _f 1 3 < 4", "scratch _f t12 eax keep",
            "corder _f a < b < c", "cwidth _f a 4", "csplit _f a", "cjoin _f a b", "swap _f 311", "fpreg _f v#1 st", "spill _f k0",
            "unspill _f k0#2", "pad _f -0x10 4", "inlinelog _f", "prio _f v before:w#2", "prio _f v -3", "riscify _f 2 none",
            "frame _f align pad", "dest _f 3 2", "tailmerge _f L10,L12#2 on", "codemotion _f L4 off", "blockmove _f L4 off",
            "headmerge _f L4,L5 off", "crossjump _f 7 off", "copyprop _f L3 off", "cse _f L3 off", "flowlog _f", "ftail _f L9#1 off",
            "reg _f a esi", "# a comment", "", "slot _f it's -4   # note", 'cjoin _f a"b c']
    badl = ["slot _f x", "slot _f x 0xg", "sswap _f a", "swap _f k", "swap _f 1 2", "dest _f 1 3", "pad _f 1 x", "spill _f", "unspill _f a b",
            "riscify _f 0 eax", "riscify _f 1 esp", "prio _f v sideways", "fpreg _f v reg", "corder _f a", "corder _f a b", "cwidth _f a x",
            "csplit _f", "cjoin _f a", "frame _f align sideways", "frame _f", "tailmerge _f L10 on", "crossjump _f L1 on", "headmerge _f L1 on",
            "blockmove _f L1 on", "codemotion _f Lx off", "cse _f L3 on", "copyprop _f L3", "inlinelog", "inlinelog _f g", "inline _f g",
            "inline _f g#1 maybe", "inline _f g yes", "ftail _f L1,L2 sideways", "slot _f it's 'q\"' x"]
    n = bad = 0
    d = tempfile.mkdtemp()
    p = os.path.join(d, "f.c2force")
    for case in range(1500):
        lines = [R.choice(good) for _ in range(R.randint(0, 12))]
        for _ in range(R.choice([0, 0, 1, 1, 2])):
            lines.insert(R.randrange(len(lines) + 1), R.choice(badl))
        with open(p, "w") as f:
            f.write("\n".join(lines) + R.choice(["", "\n"]))
        res = []
        for fn in (C.read_more_py, C.read_more):
            try:
                o = fn(p)
                res.append([(k, v) for k, v in o.items()])
            except SystemExit as e:
                res.append("exit %s" % (e.code,))
            except Exception as e:
                res.append("raised %s" % type(e).__name__)
        n += 1
        if res[0] != res[1]:
            bad += 1
            if bad <= 3:
                print("DIFF read_more %r\n  py %r\n  rs %r" % (lines, res[0], res[1]))
    return n, bad


def wants_of_cases():
    """wants_of / kseg_of (lib.rs) against the Python functions on generated regmap votes."""
    import collections, random
    if sys.modules.get("c2scope_py") is None:
        return 0, 0
    R = random.Random(149)
    regs = ["eax", "ebx", "ecx", "esi", "edi", "xmm1"]
    n = bad = 0
    for case in range(3000):
        have, votes, where, agree = {}, {}, {}, {}
        for _ in range(R.randint(0, 9)):
            var = R.choice(["_a", "_b", "s12", "t40", "k0", "k-1", "k0@1", "k0@2", "k-1@3", "sx", "_"])
            key = (var, R.choice(["int", "int", "xmm", "x87"]))
            have[key] = collections.Counter({R.choice(regs): R.randint(1, 5) for _k in range(R.randint(1, 3))})
            votes[key] = R.choice([0, 1, 3])
            where[key] = [(0, 0, 0, R.choice(regs[:3]), R.choice(regs[2:5])) for _k in range(R.choice([0, 0, 1, 2, 5]))]
            agree[key] = R.randint(0, 3)
        a_ = C.wants_of_py(have, votes, where, agree)
        b_ = C.wants_of(have, votes, where, agree)
        nm = lambda r: (r[0], [(k, list(c.items())) for k, c in r[1].items()], list(r[2].items()), r[3])  # noqa: E731
        mixed = {"k0", "k-1"} if R.random() < 0.7 else {"k0"}
        ka, kb = C.kseg_of_py(have, where, agree, mixed), C.kseg_of(have, where, agree, mixed)
        n += 2
        if nm(a_) != nm(b_):
            bad += 1
            if bad <= 3:
                print("DIFF wants_of %r %r %r %r\n  py %r\n  rs %r" % (have, votes, where, agree, nm(a_), nm(b_)))
        if ka != kb:
            bad += 1
            if bad <= 3:
                print("DIFF kseg_of %r %r %r\n  py %r\n  rs %r" % (have, where, agree, ka, kb))
    return n, bad


def greedy_lines_cases():
    """greedy_lines (search.rs) against greedy_lines_py: the same trials in the same order, the same lines kept."""
    import hashlib, random
    R = random.Random(41)
    n = bad = 0
    old = (C.JOBS[0], C.pmap_trials, C.out_of_time)
    h = lambda *x: int(hashlib.md5(repr(x).encode()).hexdigest()[:8], 16)  # noqa: E731
    try:
        C.pmap_trials = lambda fn, items: [fn(x) for x in items]
        for case in range(2500):
            seed, spread = R.randint(0, 10 ** 9), R.choice([2, 4, 30])
            names = ["a", "b", "b#1", "b#2", "c", "k#1", "k#2"]
            cands = []
            for _ in range(R.randint(0, 8)):
                v = R.choice(names)
                mode = R.choice("sfk")
                cands.append(("spill _f %s" % v, None, None) if mode == "s" else
                             ("fpreg _f %s %s" % (v, R.choice(["st", "mem"])), v, v.partition("#")[0]) if mode == "f" else
                             ("reg _f %s %s" % (v, R.choice(["esi", "edi"])), v[-1], v[-1]))
            given = ["slot _f x -8"] * R.randint(0, 1)
            best = (R.randint(0, spread), R.randint(0, spread))
            C.JOBS[0] = R.choice([1, 2, 3, 8])
            limit = R.choice([10 ** 9] * 3 + [R.randint(0, 6)])
            res = []
            for py in (True, False):
                log, clock = [], [0]

                def oot():
                    clock[0] += 1
                    return clock[0] > limit
                C.out_of_time = oot

                def score(lines):
                    log.append(tuple(lines))
                    return (h(seed, tuple(lines)) % spread, h(seed, 1, tuple(lines)) % spread)
                said = []
                out = (C.greedy_lines_py if py else C.greedy_lines)(list(cands), list(given), best, score, said.append)
                res.append(repr((out, said, log)))
            n += 1
            if res[0] != res[1]:
                bad += 1
                if bad <= 2:
                    print("DIFF greedy_lines case %d jobs %d\n  py %s\n  rs %s" % (case, C.JOBS[0], res[0][:1500], res[1][:1500]))
    finally:
        C.JOBS[0], C.pmap_trials, C.out_of_time = old
    return n, bad


def minimize_cases():
    """--minimize's loop (search.rs) against _minimize_py on made-up `ok` answers: the same trials in the same order,
    the same report lines, the same result and the same last kept state, also when `ok` raises. -> (cases, differing)."""
    import random
    R = random.Random(7)
    n = bad = 0
    for _ in range(300):
        lines = []
        for k in range(R.randint(0, 8)):
            if R.random() < 0.4:
                lines.append("%s _f %d %s" % (R.choice(["order", "hold"]), k, " < ".join(str(x) for x in R.sample(range(1, 12), R.randint(2, 6)))))
            else:
                lines.append("reg _f v%d %s" % (k, R.choice(["esi", "edi", "ebx"])))
        need = {x for x in lines if R.random() < 0.4}
        nodes = {y for x in lines if x not in need for y in x.split()[3:] if y.isdigit() and R.random() < 0.5}
        stop = R.choice([None, None, R.randint(1, 12)])
        res = []
        for f in (C._minimize_py, C._minimize):
            seen, logs = [], []

            def ok(t, seen=seen):
                seen.append(list(t))
                if stop is not None and len(seen) > stop:
                    raise TimeoutError
                return need <= set(x if not x.startswith(("order", "hold")) or x in need else "" for x in t) | {""} and \
                    all(y in " ".join(t).split() for y in nodes) and (len(seen) % 7 != 3 or R is None)
            C.MINIMIZED[0] = None
            try:
                got = f(list(lines), ok, logs.append, R.choice([4]))
            except TimeoutError:
                got = "stopped"
            res.append((got, seen, logs, C.MINIMIZED[0]))
        n += 1
        if json.dumps(res[0]) != json.dumps(res[1]):
            bad += 1
            if bad <= 3:
                print("DIFF minimize %s\n  py %s\n  rs %s" % (lines, json.dumps(res[0])[:700], json.dumps(res[1])[:700]))
    return n, bad


def both(c):
    if c.get("cmd") == "frame":
        return frame_both(c)
    a = c["arch"]
    if c["op"] == "il_return":
        return list(C.il_return_py(c["il"])), C.rs_review("il_return", a, il=c["il"])
    if c["op"] == "il_calls":
        return ([[k, sorted(s), n] for k, s, n in C.il_calls_py(c["il"], a)], C.rs_review("il_calls", a, il=c["il"]))
    f, o, u = rows(c["forced"]), rows(c["orig"]), rows(c["unforced"])
    if c["op"] == "ret":
        return ([list(x) for x in C.return_review_py(a, c["kind"], c["how"], f, o, u, c["lines"])],
                C.rs_review("ret", a, kind=c["kind"], how=c["how"], forced=f, orig=o, unforced=u, lines=c["lines"]))
    calls = [(k, frozenset(s), n) for k, s, n in c["calls"]]
    py = [list(x) for x in C.call_review_py(a, calls, c["how"], f, o, u, c["lines"])] if f is not None else []
    kf = C._occurrences(f, C.call_sites(f)) if f is not None else {}
    py = {"review": py, "helpers": sorted({kf[k][0] or "?" for k, v in C.call_passed(calls, kf).items() if v is None}),
          "lost": C.unpaired_calls(calls, kf)}
    return py, C.rs_review("call", a, calls=c["calls"], how=c["how"], forced=f, orig=o, unforced=u, lines=c["lines"])


def main():
    args = [x for x in sys.argv[1:] if not x.startswith("-")]
    verbose = "-v" in sys.argv
    if C.rs_review("il_return", "x86", il=[]) is None:
        print("c2force_rs_diff: no c2scope binary (cargo build --release in tools/c2rs): nothing compared")
        return 0
    if "--logs" in sys.argv:
        n, bad = log_cases(args)
        print("c2force_rs_diff: %d of %d the same (log tables)" % (n - bad, n))
        return 1 if bad else 0
    files = args or sorted(glob.glob(os.path.join(HERE, "data", "c2force", "rs", "*.json.gz")))
    ln, lbad = log_cases(sorted(glob.glob(os.path.join(HERE, "data", "c2force", "rs", "*.log.gz")))) if not args else (0, 0)
    if "--asm" in sys.argv:
        files = [None]
    n = bad = 0
    for path in files + ([] if args else ["generated"]):
        if path is None:
            cases, path = asm_cases(args), "--asm"
        elif path == "generated":
            cases = generated()
        else:
            with gzip.open(path, "rt") as f:
                cases = json.load(f)
        for c in cases:
            if c.get("cmd") in ("sched", "flow", "text"):
                py, rs = pure_both(c)
                n += 1
                if json.loads(json.dumps(py)) != rs:
                    bad += 1
                    if verbose or bad <= 3:
                        print("DIFF %s %s %s\n  in %s\n  py %s\n  rs %s" % (os.path.basename(path), c["cmd"], c["op"],
                              json.dumps(c)[:600], json.dumps(py)[:800], json.dumps(rs)[:800]))
                continue
            if c.get("cmd") == "regs":
                rn, rbad = report_cases(c)
                n, bad = n + rn, bad + rbad
                for what, py, rs in regs_cases(c):
                    n += 1
                    if json.loads(json.dumps(py)) != rs:
                        bad += 1
                        if verbose or bad <= 3:
                            print("DIFF %s regs %s\n  py %s\n  rs %s" % (os.path.basename(path), what,
                                                                         json.dumps(py)[:800], json.dumps(rs)[:800]))
                continue
            seen = set()
            for v in (frame_variants(c) if c.get("cmd") == "frame" else variants(c)):
                key = json.dumps(v, sort_keys=True)
                if key in seen:
                    continue
                seen.add(key)
                py, rs = both(v)
                n += 1
                if json.loads(json.dumps(py)) != rs:
                    bad += 1
                    if verbose or bad <= 3:
                        print("DIFF %s %s\n  py %s\n  rs %s" % (os.path.basename(path), v["op"], json.dumps(py)[:1500],
                                                               json.dumps(rs)[:1500]))
    n, bad = n + ln, bad + lbad
    if not args and hasattr(sys.modules.get("c2scope_py"), "c2force_minimize"):
        mn, mbad = minimize_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = plain_report_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = row_report_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = regs64_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = helper_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = drop_worse_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = pair_stage_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = flow_search_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = cascade_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = inline_search_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = trim_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = reg_cascade_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = spec_scan_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = grow64_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = inline_cands_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = resolve_pad_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = greedy_lines_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = name_map_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = x64_helper_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = orig_rows64_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = hookchk_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = cs_text_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = shrink_shape_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = frame_shape_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = branch_scan_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = hookmore_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = unspill_votes_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = spill_count_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = read_more_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = wants_of_cases()
        n, bad = n + mn, bad + mbad
        mn, mbad = unwind64_cases()
        n, bad = n + mn, bad + mbad
    print("c2force_rs_diff: %d of %d the same (%d file(s), %d log table(s))" % (n - bad, n, len(files), ln))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
