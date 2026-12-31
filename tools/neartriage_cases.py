"""neartriage --by-case: a switch function cut into one row per switch case, both sides alike, and each row triaged.
Doc: docs/c2/neartriage.md "By case". Asked for by the MSVC-2012-Decomp project, after its own one-off for one function.

The compiler places the cases (and a profile the halves of each) in any order, so one alignment of the whole function
pairs little. Here each side is read as control flow: the switches (jumptables.uses), the tables' contents, and from
each case's address its blocks in walk order, with unconditional jumps followed, alignment pads dropped and every jcc
written in one polarity (its arms exchanged with it). What is left of the block order is a jump to another block. Cases
are paired by switch value. Code most cases reach (more than two thirds of a switch's targets: what follows the switch,
the loop around it) belongs to no case; it and everything else is the row `outside`.
"""
import collections, re, seqmatch
import jumptables, tsweep

POLARITY = dict(jne="je", jge="jl", jg="jle", jae="jb", ja="jbe", jns="js", jnp="jp", jno="jo")
OUTSIDE = 0xffffff0         # a jump out of the row (what read_obj writes for a tail jump)


class Switch:
    """One switch of one side: `row` its indirect jump, `cases` {value: target row}, `default` target row or None."""

    def __init__(self, use, cases, default):
        self.use, self.row, self.cases, self.default = use, use.row, cases, default
        self.heads = set(cases.values()) | ({default} if default is not None else set())
        self.join, self.entries = set(), []

    def head(self, v):
        return self.cases.get(v, self.default)


class Code:
    """One side as control flow over the rows of a tsweep reader's result."""

    def __init__(self, lst, read=None):
        self.lst, self.dec, self.addrs = lst, lst.decoded, lst.addrs
        self.at = {}
        for k, a in enumerate(self.addrs):
            self.at.setdefault(a, k)
        rows = [(a, d[0], d[1]) for a, d in zip(self.addrs, self.dec)]
        self.pad = [tsweep._key(d[:2]) == ("npad", ()) for d in self.dec]
        self.switches, self.missing, self.outside = [], [], []
        for u in jumptables.uses(rows, tsweep.X64, lst.tabref):
            jt, bt = dict(lst.jt), dict(lst.bt)
            if read:
                self.fill(u, read, jt, bt)
            c = jumptables.cases(u, jt, bt)
            c = c and {v: self.at.get(t) for v, t in c.items()}
            if c and None in c.values():
                self.outside.append(self.addrs[u.row])
                continue
            if not c:
                self.missing.append(self.addrs[u.row])
                continue
            d = self.at.get(u.default)
            self.switches.append(Switch(u, {v: self.thread(t) for v, t in c.items()}, d if d is None else self.thread(d)))
        self.table = {s.row: s for s in self.switches}
        for s in self.switches:
            self.find_join(s)
        self.used = set()

    def fill(self, u, read, jt, bt):
        """The tables of u from an image: read(address, size) -> bytes."""
        n, i, top = u.n or jumptables.MAX_CASES, u.first, -1
        while i < u.first + n:
            q = i
            if u.bt is not None:
                b = read(u.bt + i, 1)
                if not b:
                    return
                q = bt[u.bt + i] = b[0]
            a = u.jt + 4 * q
            t = (u.base or 0) + int.from_bytes(read(a, 4), "little")
            if t not in self.at:
                if u.n is None:                         # no bounds check: the table ends here
                    bt.pop(u.bt + i, None) if u.bt is not None else None
                    jt.pop(a, None)
                    return
                return
            jt[a], top = t, max(top, q)
            i += 1

    def next(self, k):
        """The row execution falls into behind row k, or None."""
        return k + 1 if k + 1 < len(self.dec) and not jumptables.ends(self.dec[k][0]) and \
            0 < self.addrs[k + 1] - self.addrs[k] <= 32 else None

    def target(self, k):
        mn, ops = self.dec[k][:2]
        t = jumptables.number(ops) if jumptables.is_jump(mn) else None
        return self.at.get(t)

    def thread(self, k):
        """Row k with pads and unconditional jumps followed."""
        for _ in range(64):
            if k is None:
                return None
            t = self.target(k) if self.dec[k][0] == "jmp" else None
            if t is not None:
                k = t
            elif self.pad[k] and self.next(k) is not None:
                k += 1
            else:
                break
        return k

    def succ(self, k):
        if k in self.table:
            return sorted(self.table[k].heads)
        out = [self.target(k), self.next(k)]
        return [t for t in out if t is not None]

    def reach(self, start, cut):
        seen, todo = set(), [start]
        while todo:
            k = todo.pop()
            if k in seen:
                continue
            seen.add(k)
            if k != cut:
                todo += self.succ(k)
        return seen

    def find_join(self, s):
        """s.join: the rows more than two thirds of the switch's targets reach without another turn through it;
        s.entries: where the cases enter them, in the order of the switch values."""
        n = collections.Counter(k for h in s.heads for k in self.reach(h, s.row))
        s.join = {k for k, c in n.items() if c >= 2 and 3 * c > 2 * len(s.heads)}
        seen, out = set(), []
        order = [s.cases[v] for v in sorted(s.cases)] + ([s.default] if s.default is not None else [])
        for h in order:
            todo = [h]
            while todo:
                k = self.thread(todo.pop())
                if k is None or k in seen:
                    continue
                seen.add(k)
                if k in s.join:
                    out.append(k)
                elif k != s.row:
                    todo += reversed(self.succ(k))
        s.entries = out

    def piece(self, start, stop, own, frame, base, through=False):
        """The rows walked from `start` as an Instrs of their own (addresses base, base + 8, ..), stopping at rows of
        `stop` and at the cases' heads but `own` (through: only at `stop`). .exits: the rows it left to, in order."""
        out, at, exits, todo = [], {}, [], [start]
        heads = set() if through else {h for s in self.switches for h in s.heads if h not in s.join} - {own}
        jumps = []                                              # (index in out, row it goes to)

        def leave(k):
            exits.append(k)
            out.append(("jmp", "0x%x" % OUTSIDE, False, False))
        while todo:
            k = self.thread(todo.pop())
            fell = None                                         # index of the jcc the walk came from
            while True:
                if k is None:
                    break
                if k in at:
                    if fell is not None or not out or out[-1][0] not in ("ret", "jmp"):
                        jumps.append((len(out), k))
                        out.append(("jmp", None, False, False))
                    break
                at[k] = len(out)
                if k in stop or k in heads:
                    leave(k)
                    break
                self.used.add(k)
                d = self.dec[k]
                nx = self.next(k)
                if k in self.table:
                    out.append(tuple(d[:4]))
                    todo += reversed([e for e in self.table[k].entries if e not in stop])
                    break
                t = self.target(k)
                if t is not None and d[0] != "jmp" and nx is not None:
                    mn, t, nx = d[0], self.thread(t), self.thread(nx)
                    if mn in POLARITY:
                        mn, t, nx = POLARITY[mn], nx, t
                    jumps.append((len(out), t))
                    out.append((mn, None, False, False))
                    todo.append(t)
                    fell, k = len(out) - 1, nx
                    continue
                out.append(tuple(d[:4]))
                fell, k = None, self.thread(nx)
        for i, k in jumps:
            out[i] = (out[i][0], "0x%x" % (base + 8 * at[k] if k in at else OUTSIDE), False, False)
        r = tsweep.Instrs(d[:2] for d in out)
        r.decoded, r.addrs = out, [base + 8 * i for i in range(len(out))]
        r.va0, r.relocs, r.frame_reg, r.exits = self.lst.va0, self.lst.relocs, frame, exits
        r.walked = True             # a jmp of its own is where the walk met rows it had written
        return r

    def looks(self, k, n=6):
        """What stands at row k, by mnemonics: to tell two places the rows leave to apart."""
        out = []
        while k is not None and len(out) < n:
            out.append(POLARITY.get(self.dec[k][0], self.dec[k][0]))
            k = self.thread(self.next(k))
        return out

    def unread(self):
        """Rows in no piece: code no path of the walk reaches."""
        return [k for k, d in enumerate(self.dec) if k not in self.used and not self.pad[k] and d[0] not in (
            "db", "int3") and not (d[0] == "jmp" and self.target(k) is not None)]


def pair_switches(a, b):
    """[(switch of a, switch of b)] by the overlap of their case values, the switches left over on each side."""
    score = []
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            both = len(set(x.cases) & set(y.cases))
            if both:
                score.append((-both / len(set(x.cases) | set(y.cases)), abs(i - j), i, j))
    pairs, ia, ib = [], set(), set()
    for _s, _d, i, j in sorted(score):
        if i not in ia and j not in ib:
            pairs.append((i, j))
            ia.add(i), ib.add(j)
    return [(a[i], b[j]) for i, j in sorted(pairs)], [x for i, x in enumerate(a) if i not in ia], \
        [y for j, y in enumerate(b) if j not in ib]


def spell(values, width=30):
    """`4,7-9,12` cut to width with the number of values left out."""
    runs = []
    for v in sorted(values):
        if runs and v == runs[-1][1] + 1:
            runs[-1][1] = v
        else:
            runs.append([v, v])
    text, n = "", 0
    for a, b in runs:
        t = "%d" % a if a == b else "%d-%d" % (a, b)
        if text and len(text) + len(t) + 1 > width:
            return text + ",+%d" % (len(values) - n)
        text, n = text + "," * bool(text) + t, n + b - a + 1
    return text


def case_order(name, A, B, s, t, groups, both_orders=None):
    """A note when the case bodies of one switch lie in another order in the original than in the draft, else None.
    groups: [(label, row of A, row of B)], one per case body both sides have. cl emits the bodies of a switch in the
    order of the `case` labels in the source (blocks a later pass moves aside), so the original's order is the
    source's. Bodies that only leave the switch (their head is what follows it) have no place and are left out."""
    na, nb = collections.Counter(h for _l, h, _m in groups), collections.Counter(m for _l, _h, m in groups)
    g = [(l, A.addrs[h], B.addrs[m]) for l, h, m in groups if h not in s.join and m not in t.join and
         na[h] == 1 and nb[m] == 1]     # (cases that share a body on one side only have no one place: `shared`)
    oa = [x[0] for x in sorted(g, key=lambda x: (x[1], x[2]))]
    ob = [x[0] for x in sorted(g, key=lambda x: (x[2], x[1]))]
    if both_orders is not None:
        both_orders.append((oa, ob))
    if oa == ob:
        return None
    k = next(i for i, (x, y) in enumerate(zip(oa, ob)) if x != y)
    off = sum(x != y for x, y in zip(oa, ob))
    posb = {l: i for i, l in enumerate(ob)}
    where = "; ".join("%s: %d. in the original, %d. in the draft" % (l, i + 1, posb[l] + 1)
                      for i, l in enumerate(oa) if posb[l] != i)
    return ("%sthe case bodies are laid out in another order (%d of %d at another position, the first difference at "
            "position %d): reorder the `case` labels in the source to the original's order, the "
            "compiler emits the bodies in source order. Until then the rows above pair the cases by value, but the "
            "function's size, its jumps and a whole-function comparison stay off\n"
            "    original: %s\n    draft:    %s\n    moved:    %s" % (
                name and name + ": ", off, len(oa), k + 1, ", ".join(oa), ", ".join(ob), where))


def shared(name, A, B, groups):
    """Notes for cases that are one body on one side and several on the other. That is not a layout order, and
    reordering the labels does nothing for it: either the source has the labels on one body, or the bodies were
    identical and merged (cl merges identical tails after register allocation), so the other side's differ somewhere."""
    out = []
    for q, (one, many, S) in enumerate((("original", "draft", A), ("draft", "original", B))):
        by = collections.defaultdict(list)
        for l, h, m in groups:
            by[(h, m)[q]].append((l, (m, h)[q]))
        for head, ls in sorted(by.items()):
            if len({o for _l, o in ls}) < 2:
                continue
            labels = ", ".join(l for l, _o in ls)
            out.append("%scases %s share one body in the %s (at %#x) and have %d bodies in the %s: not a layout order, "
                       "reordering the `case` labels does not change it. Either the %s's source has these labels on one "
                       "body (`case A: case B:`), or its bodies were identical and merged (identical tails are merged "
                       "after register allocation; `c2trace.py merges SRC --func F` lists the pairs and the first "
                       "difference that kept two apart). Make the %s's bodies %s: the rows of these cases show what "
                       "differs" % (name and name + ": ", labels, one, S.addrs[head], len({o for _l, o in ls}), many, one,
                                    "draft" , "identical, or one body" if q == 0 else
                                    "differ as the original's do (it has one per case)"))
    return out


def nesting(c, switches):
    """{index of a switch: (index of the switch it lies inside, [case values / 'default' whose body holds it])} on one
    side: its table jump is reached from some bodies of the other switch and not from most of them."""
    out = {}
    for i, s in enumerate(switches):
        best = None
        for j, o in enumerate(switches):
            if i == j:
                continue
            heads = {}
            for v in sorted(o.cases):
                heads.setdefault(o.cases[v], []).append(v)
            if o.default is not None:
                heads.setdefault(o.default, []).append("default")
            hit = [h for h in heads if s.row in c.reach(h, o.row)]
            if not hit or len(hit) >= 2 and 3 * len(hit) > 2 * len(heads) or len(hit) == len(heads) > 1:
                continue                        # behind the other switch (most bodies lead there), not inside it
            if best is None or len(hit) < best[0]:
                best = (len(hit), j, [v for h in hit for v in heads[h]])
        if best:
            out[i] = (best[1], best[2])
    return out


def rows(orig, draft, read=None):
    """([dict(name, values, orig piece, draft piece, note)], [note]) of two sides (tsweep Instrs)."""
    import neartriage as N
    va0 = orig.va0 or 0
    A, B = Code(orig, read), Code(draft)
    fr = [N.side(x, va0).frame_reg for x in (orig, draft)]
    notes = []
    for side, c in (("original", A), ("draft", B)):
        if c.missing:
            notes.append("%s: the jump table read at %s is not known%s: that switch is not cut" % (
                side, ", ".join("%#x" % x for x in c.missing[:4]),
                " (give --image EXE, or `#table ADDR T1 T2 ..` / `#btable ADDR B1 B2 ..` lines)" if side == "original" else ""))
        if c.outside:
            notes.append("%s: the switch at %s has cases outside the listing (another part of the function?): it is not cut" % (
                side, ", ".join("%#x" % x for x in c.outside[:4])))
    pairs, la, lb = pair_switches(A.switches, B.switches)
    for side, c, left in (("original", A, la), ("draft", B, lb)):
        for s in left:                                          # not a switch on the other side: its cases stay whole
            c.switches.remove(s)
            notes.append("%s: the switch at %#x (%s) has no counterpart on the other side" % (
                side, c.addrs[s.row], spell(s.cases)))
    out, empty, orders, per_switch = [], 0, [], []

    def case_of(q, e):
        """The least switch value whose case starts at row e of the side q belongs to, None at another place."""
        return min([v for v, h in q.cases.items() if h == e], default=None) if q and e not in q.join else None

    def add(name, values, k, s, m, t):
        nonlocal empty
        if s and k in s.join and m in t.join:
            empty += 1
            return
        for through in (False, True):
            pa = A.piece(k, s.join if s else (), k, fr[0], va0, through and s is not None)
            pb = B.piece(m, t.join if t else (), m, fr[1], 0, through and t is not None)
            ea, eb = [case_of(s, x) for x in pa.exits], [case_of(t, y) for y in pb.exits]
            if {x for x in ea if x is not None} == {y for y in eb if y is not None}:
                break           # else one side goes on into another case's code where the other has a copy: walk both
        note = None
        for x, y, va, vb in zip(pa.exits, pb.exits, ea, eb):
            u, w = A.looks(x), B.looks(y)
            if va != vb or va is None and seqmatch.SequenceMatcher(None, u, w, autojunk=False).ratio() < 0.5:
                note = "leaves to another place: %#x in the original, %#x in the draft" % (A.addrs[x], B.addrs[y])
                break
        out.append(dict(name=name, values=values, orig=pa, draft=pb, note=note))
    add("outside", None, 0, None, 0, None)
    nest = nesting(A, [s for s, _t in pairs])

    def inside(i):                      # ` (in switch 1 case 7)`: the body of another switch this one lies in
        if i not in nest:
            return ""
        j, vs = nest[i]
        nums = [v for v in vs if v != "default"]
        what = " ".join((["case " + spell(nums, 16)] if nums else []) + (["default"] if "default" in vs else []))
        return "(in switch %d %s) " % (j + 1, what)
    for i, (s, t) in enumerate(pairs):
        pre = "switch %d %s" % (i + 1, inside(i)) if len(pairs) > 1 else ""
        groups = collections.defaultdict(list)
        for v in sorted(set(s.cases) | set(t.cases)):
            groups[s.head(v), t.head(v)].append(v)
        dflt = (s.default, t.default)
        if None not in dflt:
            groups.setdefault(dflt, [])
        both = []
        for (h, g), vs in sorted(groups.items(), key=lambda x: (x[0] == dflt, x[1])):
            name = pre + ("default" if (h, g) == dflt else "case " + spell(vs))
            if h is None or g is None:
                notes.append("%s: only the %s has it" % (name, "draft" if h is None else "original"))
                continue
            add(name, vs, h, s, g, t)
            both.append((name[len(pre):].replace("case ", "", 1), h, g))
        bo = []
        order = case_order(pre.strip(), A, B, s, t, both, bo)
        per_switch.append((i, frozenset(s.cases), tuple(bo[0][0]) if bo else (), tuple(bo[0][1]) if bo else (), order))
        orders += shared(pre.strip(), A, B, both)
    # one source switch instantiated several times (an inline helper or a macro used N times): the switches have the
    # same case values. When the original lays their bodies out in different orders, the order is each instance's
    # layout (what the code around it made of it), not the order of the labels in the source: no advice to reorder
    inst = collections.defaultdict(list)
    for row in per_switch:
        if len(row[1]) >= 3 and row[2]:
            inst[row[1]].append(row)
    per_instance = set()
    front = []
    for cs, rs in inst.items():
        if len(rs) >= 2 and len({r_[2] for r_ in rs}) >= 2:
            per_instance |= {r_[0] for r_ in rs}
            off = [r_ for r_ in rs if r_[2] != r_[3]]
            if not off:
                continue                        # (the draft has every instance in the original's order: nothing to say)
            front.append(
                "the same source switch appears %d times (switches %s: the same %d case values) with different body "
                "orders in the original: layout per instance, not the source's label order. Reordering the `case` "
                "labels cannot give all of them; %s. Per instance, original / draft:\n%s" % (
                    len(rs), ", ".join(str(r_[0] + 1) for r_ in rs), len(cs),
                    "%d instance(s) differ from the original's order (switch %s): what differs is the code around "
                    "that instance (what is inlined there, which cases its caller's constants leave), not the labels"
                    % (len(off), ", ".join(str(r_[0] + 1) for r_ in off)),
                    "\n".join("    switch %d: %s / %s" % (r_[0] + 1, ", ".join(r_[2]), ", ".join(r_[3])) for r_ in rs)))
    orders[:0] = front + [row[4] for row in per_switch if row[4] and row[0] not in per_instance]
    notes[:0] = orders                  # first: it explains most of what the rows and the other notes say
    if empty:
        notes.append("%d case(s) do nothing but leave the switch on both sides: no row" % empty)
    for side, c in (("original", A), ("draft", B)):
        k = c.unread()
        if k:
            notes.append("%s: %d of %d instructions are in no row (first at %#x)" % (
                side, len(k), sum(d[0] != "db" for d in c.dec), c.addrs[k[0]]))
    return out, notes, len(pairs)


def structure_next(text, ctx):
    """The `structure` next step of a row: the function's own (lift, judge, callset) and, for one case's body, the
    variant search. A case is a few statements: spellings of them compiled and scored find what no diff names."""
    S, F, O = ctx.get("src") or "SRC", ctx.get("func") or "F", ctx.get("orig") or "orig.s"
    D, FL = ctx.get("draft") or "my.s", ctx.get("flags") or "FLAGS"
    D = "my.s" if D.lower().endswith((".obj", ".o")) else D
    O = "orig.s" if O.lower().endswith((".obj", ".o")) else O
    u = "uv run tools/"
    if "callset.py" not in text:
        text += "   (which callees one side expands inline: %scallset.py %s %s --func F)" % (u, O, D)
    return text + ("   (one case's statements: the variant search, %srwsweep.py %s --func %s --asm-vs %s -- %s; your own "
                   "spellings of them: %stsweep.py with {{a<|>b}}; `--by-case -v` prints each row's evidence)" % (
                       u, S, F, O, FL, u))


def run(orig, draft, ctx, read=None):
    """(triaged rows, notes, switches paired): neartriage's result per case."""
    import neartriage as N
    got, notes, n = rows(orig, draft, read)
    out = []
    for r in got:
        t = N.triage(r["orig"], r["draft"], ctx)
        t["name"], t["values"] = r["name"], r["values"]
        if t["class"] == "structure" and t.get("next") is not None:
            t["next"] = structure_next(t["next"], ctx)
        if r["note"]:
            t["detail"].append(r["note"])
            if t["class"] == "match":
                t["class"], t["components"] = "block-order", {"block-order": 1}
                t["next"] = N.next_step(t, ctx)
        out.append(t)
    return out, notes, n


def show(out, notes, verbose=False):
    import neartriage as N
    for x in notes:                     # above the rows: a function has hundreds of them, and these explain them
        print("note: " + x)
    if notes:
        print()
    w = max([len(r["name"]) for r in out] + [8])
    print("%-*s  %-26s %6s  %11s  %s" % (w, "row", "class", "bdiff", "n", "also"))
    for r in out:
        print("%-*s  %-26s %6s  %5d/%-5d  %s" % (
            w, r["name"], r["class"] + ("/" + r["sub"] if r.get("sub") else ""), r["bdiff"], r["n"][0], r["n"][1],
            ", ".join("%s %d" % kv for kv in r["components"].items() if kv[0] != r["class"])))
        if verbose:
            for d in r["detail"]:
                print("    " + d)
    N.summary(out)
    seen = set()
    for c in N.ORDER:
        for r in out:
            if r["class"] == c and r.get("next") and (c, r.get("sub")) not in seen:
                seen.add((c, r.get("sub")))
                print("  %s: %s" % (c + ("/" + r["sub"] if r.get("sub") else ""), r["next"]))
