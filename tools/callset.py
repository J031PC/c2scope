#!/usr/bin/env python3
"""callset.py: which callees does one side call where the other expands them inline?

usage: callset.py ORIG.s DRAFT --func F [--names ADDR=NAME ..] [--names-file FILE] [--sequence] [--json FILE]
       DRAFT: our /FAsc listing (.asm / .cod) or .obj; ORIG.s: the original, `VA mnemonic operands` per line
       --names-file FILE: `ADDR NAME` rows (hex address, name; `#` comments), a project's whole symbol table
       --sequence: also the two ordered call lists aligned, showing where a call is missing, extra or moved

A function that is much longer or shorter than the original with the same logic usually differs in inlining: the
original calls a helper at 12 sites where ours expands it, or expands one of four sites. The two listings name callees
differently (an address there, a decorated name here), so counting by hand means pairing them first. This does it:
the listings are aligned as neartriage aligns them, every aligned pair of direct calls gives one (address, name)
pair, and the calls are then counted per callee on both sides.

  callee                              original  draft
  ?Mul@Quat@@QBE?AV1@ABV1@@Z = 0x4a1b20     12      9   draft -3: ours expands 3 site(s) the original calls
  0x4a2f00 (never aligned with a draft call)  3      0   ours expands every site, or calls it under another name
  ?Dot@Vec@@.. (never aligned)                0      2   the original expands these sites

A callee the original calls more often: keep those calls (`__declspec(noinline)` on the helper tests the reading; the
per-site choice is c2force's `inline FUNC CALLEE#k no`, and `c2force.py SRC --func F --force inlinelog:` lists every
inline site of ours with its source line and the cost model's verdict; cl 13.10: c2inline.py). A callee ours calls more
often: the original expanded it there (`__forceinline`, or a smaller callee: inline.md). Indirect calls are counted by
form only. No compile; reads two listings.
"""
import argparse, collections, json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2build   # noqa: E402,F401
import neartriage as NT, tsweep   # noqa: E402


def calls(lst):
    """[(index, target text)] of the direct calls, and a Counter of the indirect forms."""
    direct, ind = [], collections.Counter()
    for i, x in enumerate(lst):
        if x[0] != "call":
            continue
        t = str(x[1]).strip()
        # indirect: through a register. `call dword ptr [0x4a1b20]` / `[__imp__f]` (an import, a function pointer
        # global) names its target and is counted like a direct call
        if re.search(r"\b(?:e[a-ds][xi]|e[sb]p|r[a-ds]x|r[sb]p|r[sd]i|r\d+)\b", t) and "__imp_" not in t:
            ind[re.sub(r"\b(?:e[a-ds][xi]|e[sb]p|r\w\w?)\b", "reg", t)] += 1
        else:
            direct.append((i, re.sub(r"^(?:dword ptr |DWORD PTR )?\[?(__imp_[^\]]+)\]?$", r"\1", t)))
    return direct, ind


def obj_names(path, fname, lst, cd):
    """the direct calls of an object's function with the symbols their relocations name (the hot part only)"""
    import coff
    ob = coff.Object(path)
    f = next((x for x in ob.functions if x[0] == fname), None)
    if f is None:
        return cd
    _n, si, start, size = f
    rel = {r[0] - start: ob.names[r[1]] for r in ob.sections[si]["relocs"] if start <= r[0] < start + size}
    out = []
    for i, t in cd:
        at = lst.addrs[i]
        n = next((rel[at + k] for k in (1, 2, 3) if at + k in rel), None) if at < size else None
        out.append((i, n or t))
    return out


def bodies(path):
    """The names of the functions the draft's unit has a body for, or None when the input does not say (a bare
    `VA mnemonic operands` listing). An object: its function symbols; a /FAsc listing: its `NAME PROC` lines."""
    low = path.lower()
    if low.endswith((".asm", ".cod", ".lst")):
        text = open(path, errors="replace").read()
        return set(re.findall(r"^(\S+)\s+PROC\b", text, re.M))
    if low.endswith(".s"):
        return None
    try:
        import coff
        return {f[0] for f in coff.Object(path).functions}
    except Exception:
        return None


def fewer_note(n_o, n_d, names, have):
    """The note of a paired callee with another count. A site one side lacks is the callee expanded inline there only
    if that side can have its body: an external callee (no body in the draft's unit) can only be merged or missing."""
    k = abs(n_d - n_o)
    ext = have is not None and not any(n in have for n in names) or all("__imp_" in n for n in names)
    if n_d < n_o:
        if ext:
            return ("draft %+d: %d site(s) merged or missing in the draft (the callee is external: no body to expand). "
                    "Two identical call sequences tail-merged (`c2trace.py merges SRC --func F`), or code the draft "
                    "lacks: --sequence shows where" % (n_d - n_o, k))
        if have is None:
            return ("draft %+d: ours expands %d site(s) the original calls, or they are merged / missing in the draft "
                    "(two listings do not say whether the callee has a body: pass the draft's object or /FAsc listing)"
                    % (n_d - n_o, k))
        return "draft %+d: ours expands %d site(s) the original calls" % (n_d - n_o, k)
    if ext:
        return ("draft %+d: the original has %d site(s) fewer: merged there (identical call sequences the draft keeps "
                "apart) or extra code in the draft; it expands them only if its source had a body for this callee, "
                "which the draft's unit has not (external)" % (n_d - n_o, k))
    if have is None:
        return ("draft %+d: the original expands %d site(s) ours calls, or they are merged there / extra here (two "
                "listings do not say whether the callee has a body)" % (n_d - n_o, k))
    return "draft %+d: the original expands %d site(s) ours calls" % (n_d - n_o, k)


HELPERS = (       # compiler-inserted runtime helpers: a flag or a frame property, never an inlining choice
    (r"security_check_cookie|security_cookie|__GSHandlerCheck",
     "a /GS cookie: /GS- or /GS, or a GS buffer one side lacks (a char array over 4 bytes; frame.md 2.1)"),
    (r"_?_chkstk|_?_alloca_probe\w*",
     "a stack probe: a frame of a page (4096 bytes) or more, or _alloca, on that side only (a larger local; /Gs)"),
    (r"_?_ftol\w*|_?_ftoui\w*|_?_dtol3|_?_dtoui3|_?_CI\w+",
     "a float helper: a float-to-integer conversion or an intrinsic called, where the other side has it inline "
     "(/QIfist, /arch:SSE2, /fp:fast, /Oi) or converts another type"),
    (r"_?_EH_prolog\w*|_?_EH_epilog\w*|_?_SEH_prolog\w*|_?_SEH_epilog\w*|_?__CxxFrameHandler\w*|"
     r"_?_CxxThrowException\w*|_?_except_handler\w*",
     "an EH helper: the /EH flag (/EHsc, /EHa), /O1 against /O2 (__EH_prolog is the size form), or a try / a "
     "destructor one side lacks"),
    (r"_?_RTC_\w+", "a run-time check: /RTC on that side only"),
)


def helper_note(name):
    """The flag / frame reading of a compiler-inserted helper's name, or None for any other callee."""
    base = re.sub(r"@\d+$", "", name.strip().lstrip("@"))
    base = re.sub(r"^__imp_", "", base)
    for pat, note in HELPERS:
        if re.fullmatch(r"_{0,3}(?:%s)" % pat, base):
            return note
    return None


def addr_of(t):
    """The address a call target's text names (`0x4a1b20`, `dword ptr [0x4a1b20]`), or None for a name."""
    m = re.fullmatch(r"(?:\w+ ptr )?\[?(?:0x)?([0-9a-fA-F]+)\]?", t.strip())
    return int(m.group(1), 16) if m else None


def bare(name):
    """A name without its decoration, to pair a names-file row with a draft callee of any decoration: `_Normalize3`,
    `_Normalize3@4`, `@Normalize3@4`, `?Normalize3@@YAXPAM@Z` and `Normalize3` are `Normalize3`; a member
    `?get@Box@@QAEHXZ` and `Box::get` are `Box::get`."""
    n = name.strip()
    m = re.match(r"\?([A-Za-z_]\w*)((?:@[A-Za-z_]\w*)*)@@", n)
    if m:
        return "::".join([q for q in reversed(m.group(2).split("@")) if q] + [m.group(1)])
    n = re.sub(r"\(.*$", "", n)                         # an undecorated prototype's parameter list
    n = re.sub(r"^__imp_", "", n)
    m = re.fullmatch(r"[_@]?([A-Za-z_]\w*?)(?:@\d+)?", n)
    if m:
        return m.group(1).lstrip("_") or m.group(1)
    return n.split()[-1] if n else n


def read_names_file(path):
    """{address: [names]} of `ADDR NAME` rows (hex address with or without 0x, the rest of the line is the name;
    blank lines and `#` / `;` comments skipped; `ADDR=NAME` and `ADDR,NAME` rows are read too)."""
    out = collections.defaultdict(list)
    for ln in open(path, errors="replace"):
        ln = ln.strip()
        if not ln or ln[0] in "#;":
            continue
        m = re.match(r"(?:0x)?([0-9a-fA-F]+)\s*[\s=,]\s*(\S.*)$", ln)
        if m and m.group(2).strip() not in out[int(m.group(1), 16)]:
            out[int(m.group(1), 16)].append(m.group(2).strip())
    return out


def sequence_diff(so, sd, context=1):
    """The two ordered call lists aligned (difflib). so / sd: [(key, label, where)]; the lines of the differing hunks
    with `context` equal calls around each, and the number of calls in the same order."""
    import difflib
    sm = difflib.SequenceMatcher(None, [x[0] for x in so], [x[0] for x in sd], autojunk=False)
    ops = sm.get_opcodes()
    out, same = [], 0
    for q, (tag, i1, i2, j1, j2) in enumerate(ops):
        if tag != "equal":
            out += ["    - %-58s original only, at %s" % (x[1], x[2]) for x in so[i1:i2]]
            out += ["    + %-58s draft only, at %s" % (x[1], x[2]) for x in sd[j1:j2]]
            continue
        n = i2 - i1
        same += n
        lead = context if q else 0                          # equal calls shown after the hunk before
        trail = context if q + 1 < len(ops) else 0          # and before the hunk after
        if n <= lead + trail:
            out += ["    = %s" % x[0] for x in so[i1:i2]]
        else:
            out += ["    = %s" % x[0] for x in so[i1:i1 + lead]]
            out.append("    ... %d call(s) in the same order ..." % (n - lead - trail))
            out += ["    = %s" % x[0] for x in so[i2 - trail:i2]]
    return (out if len(ops) > 1 or ops and ops[0][0] != "equal" else []), same


def suggestions(so, sd, lone_o, lone_d):
    """[(original target, draft name)]: two callees without a partner that have the same number of calls, at the same
    places of the two call sequences (so / sd: [(key, ..)] in order; lone_o / lone_d: [(key, target or name)])."""
    import difflib
    out, free = [], list(lone_d)
    cnt_o, cnt_d = collections.Counter(x[0] for x in so), collections.Counter(x[0] for x in sd)
    for ko_, t in sorted(lone_o, key=lambda x: -cnt_o[x[0]]):
        best = None
        for kd_, n in free:
            if cnt_d[kd_] != cnt_o[ko_]:
                continue
            ko = ["X" if x[0] == ko_ else x[0] for x in so]
            kd = ["X" if x[0] == kd_ else x[0] for x in sd]
            sm = difflib.SequenceMatcher(None, ko, kd, autojunk=False)
            hit = sum(1 for bi, bj, size in sm.get_matching_blocks() for q in range(size) if ko[bi + q] == "X")
            if hit == cnt_o[ko_] and (best is None or sm.ratio() > best[0]):
                best = (sm.ratio(), kd_, n)
        if best:
            free.remove(best[1:])
            out.append((t, best[2]))
    return out


def main():
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("orig")
    ap.add_argument("draft")
    ap.add_argument("--func")
    ap.add_argument("--json")
    ap.add_argument("--names", action="append", default=[], metavar="ADDR=NAME",
                    help="a pairing you know (the original's call target, a substring of our callee's name); repeatable")
    ap.add_argument("--names-file", action="append", default=[], metavar="FILE",
                    help="`ADDR NAME` rows (hex address, name): a symbol table; addresses the original does not call are "
                         "skipped, --names wins over it; repeatable")
    ap.add_argument("--sequence", action="store_true",
                    help="also the ordered call lists of both sides aligned: where a call is missing, extra or moved")
    a = ap.parse_args()
    o = NT.read_orig(a.orig)
    d = NT.read_draft(a.draft, a.func)[0]
    va0 = getattr(o, "va0", None)
    rng = [tsweep.address_range(x, va0) for x in (d, o)]
    rng = rng[0][:2] + (rng[0][2] | rng[1][2],)
    A, B = NT.side(o, va0, rng), NT.side(d, va0, rng)
    pairs = NT.align(A, B)[0]
    co, io = calls(o)
    cd, idr = calls(d)
    have = bodies(a.draft)
    if not a.draft.lower().endswith((".asm", ".cod", ".s", ".lst")):
        cd = obj_names(a.draft, NT.read_draft(a.draft, a.func)[1], d, cd)
    to, td = dict(co), dict(cd)
    # NT.align pairs indexes of the Sides, which are not the listings' (a pad run is one Side row): the k-th call of a
    # listing is the k-th call of its Side
    def to_side(S, lst):
        sc = [k for k, x in enumerate(S) if x.mn == "call"]
        lc = [k for k, x in enumerate(lst) if x[0] == "call"]
        return dict(zip(sc, lc)) if len(sc) == len(lc) else None
    ma, mb = to_side(A, o), to_side(B, d)
    if ma is None or mb is None:
        sys.exit("callset: the aligner sees another number of calls than the listing has (a listing it reads differently): "
                 "please report this pair")
    no, nd = collections.Counter(to.values()), collections.Counter(td.values())
    votes = collections.defaultdict(collections.Counter)        # original target -> draft names it was aligned with
    for i, j in pairs:
        i, j = ma.get(i), mb.get(j)
        if i in to and j in td:
            votes[to[i]][td[j]] += 1
    # one callee = a group of the original's targets and the draft's names. Edges: a target's most aligned name, a
    # name's most aligned target (several draft names at one address: identical functions the linker folded, or one
    # function under two names; several addresses under one name: overloads), then the pairs given
    edges, how = set(), {}
    rvotes = collections.defaultdict(collections.Counter)
    for t, v in votes.items():
        for n, c in v.items():
            rvotes[n][t] += c
    # an end's most aligned partner; but one stray alignment must not tie a callee to another's group: a target whose
    # best name is mostly another target's (three times as often) is left without a partner here, for the pairing by
    # position below, and gets the edge back if that finds none (the same for a name)
    stray = []
    for t, v in votes.items():
        n, c = v.most_common(1)[0]
        t2, c2 = rvotes[n].most_common(1)[0]
        if t2 != t and 3 * c <= c2:
            stray.append((t, n, "o"))
        else:
            edges.add((t, n))
    for n, v in rvotes.items():
        t, c = v.most_common(1)[0]
        n2, c2 = votes[t].most_common(1)[0]
        if n2 != n and 3 * c <= c2:
            stray.append((t, n, "d"))
        else:
            edges.add((t, n))
    by_addr = {}
    for t in no:
        if addr_of(t) is not None:
            by_addr.setdefault(addr_of(t), t)
    label = {}                           # original target -> a name the names file gives it
    filed = collections.defaultdict(list)
    for path in a.names_file:
        for ad, nms in read_names_file(path).items():
            filed[ad] += [n for n in nms if n not in filed[ad]]
    given = []
    for ad, nms in filed.items():
        t = by_addr.get(ad)
        if t is None:
            continue                     # a symbol table: most of its rows are not called here
        label[t] = nms[0]
        for nm_ in nms:
            exact = [n for n in nd if n == nm_ or n.lstrip("_") == nm_.lstrip("_")]
            cands = exact or [n for n in nd if bare(n) == bare(nm_)] or \
                ([n for n in nd if nm_ in n] if len(nm_) >= 4 else [])
            if len(cands) == 1:
                given.append((t, cands[0], "the names file"))
    cmdline = []
    for x in a.names:                    # --names ADDR=NAME: pairs you know; they win over the file and the alignment
        ad, _, nm_ = x.partition("=")
        try:
            key = by_addr.get(int(ad, 16))
        except ValueError:
            key = None
        cands = [n for n in nd if n == nm_] or [n for n in nd if nm_ in n]
        if key is None or len(cands) != 1:
            sys.exit("callset: --names %s: %s" % (x, "the original calls no such address" if key is None else
                                                  "%d draft callees match %r" % (len(cands), nm_)))
        cmdline.append((key, cands[0], "--names"))
    given = [g for g in given if not any(g[0] == c[0] or g[1] == c[1] for c in cmdline)] + cmdline
    # a compiler-inserted helper aligned with a call of the original by position only: not a pair when the original's
    # frame has no cookie / EH frame at all (neartriage's frame facts), or the names file calls that address otherwise
    fo_, fd_ = NT.frame_facts(o), NT.frame_facts(d)

    def helper_only(t, n):
        h = helper_note(n)
        if not h:
            return False
        if t in label:
            return not helper_note(label[t])
        return h.startswith("a /GS") and fo_["gs"] != fd_["gs"] or h.startswith("an EH") and fo_["eh"] != fd_["eh"]
    edges = {e for e in edges if not helper_only(*e)}
    for t, n, why in given:              # a given pair replaces what the alignment said of its two ends
        edges = {e for e in edges if e[0] != t and e[1] != n}
    for t, n, why in given:
        edges.add((t, n))
        how[(t, n)] = why
    # callees the instruction alignment never paired (an address there, a decorated name here, and the code around
    # the calls differs): pair them by position in the two call sequences. The sequences are matched on the callees
    # paired so far; where the same number of direct calls stands between two matched calls on both sides, the k-th
    # there is the k-th here. A pair is taken when both ends have no partner yet and each is the other's most
    # frequent partner by position
    def by_position(edges):
        par = {}

        def fnd(x):
            while par.setdefault(x, x) != x:
                par[x] = par[par[x]]
                x = par[x]
            return x
        for t, n in edges:
            par[fnd(("o", t))] = fnd(("d", n))
        done_o, done_d = {t for t, _n in edges}, {n for _t, n in edges}
        ta = [fnd(("o", t)) if t in done_o else ("o", k, t) for k, (_i, t) in enumerate(co)]
        tb = [fnd(("d", n)) if n in done_d else ("d", k, n) for k, (_j, n) in enumerate(cd)]
        import difflib
        blocks = difflib.SequenceMatcher(None, ta, tb, autojunk=False).get_matching_blocks()
        pv, pa, pb = collections.defaultdict(collections.Counter), 0, 0
        for m in blocks:
            ga, gb = co[pa:m.a], cd[pb:m.b]
            if ga and len(ga) == len(gb) and not any(t in done_o for _i, t in ga) and \
                    not any(n in done_d for _j, n in gb):
                for (_i, t), (_j, n) in zip(ga, gb):
                    pv[t][n] += 1
            pa, pb = m.a + m.size, m.b + m.size
        rv = collections.defaultdict(collections.Counter)
        for t, v in pv.items():
            for n, c in v.items():
                rv[n][t] += c
        out = []
        for t, v in pv.items():
            n, c = v.most_common(1)[0]
            if rv[n].most_common(1)[0][0] == t and 2 * c >= no[t] and 2 * c >= nd[n] and not helper_note(n):
                out.append((t, n))
        return out
    positional = by_position(edges)
    for t, n in positional:
        edges.add((t, n))
        how[(t, n)] = "position (the k-th call between two paired calls on both sides; --names ADDR=NAME confirms it)"
    if a.names_file and label and not any(w == "the names file" for _t, _n, w in given):
        ex = next(iter(nd), None)
        print("names file: it names %d of the original's callees, and none of its names matches a callee of the draft "
              "(the draft's are spelled like `%s`; a names-file name is matched whole, without its decoration, or as "
              "a part of the draft's name). Pairing by the aligned call sites and by position instead%s\n" % (
                  len(label), ex, ": %d callee(s) paired by position" % len(positional) if positional else ""))
    for _pass in range(5):
        parent = {}

        def find(x):
            while parent.setdefault(x, x) != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x
        for t, n in edges:
            parent[find(("o", t))] = find(("d", n))
        groups = collections.defaultdict(lambda: ([], []))
        for t in no:
            groups[find(("o", t))][0].append(t)
        for n in nd:
            groups[find(("d", n))][1].append(n)

        def tname(t):
            return "%s [%s]" % (t, label[t]) if t in label else t
        rows, lone_o, lone_d, helpers = [], [], [], []
        canon = {}
        for g, (ts, ns) in groups.items():
            ts.sort(key=lambda t: -no[t]), ns.sort(key=lambda n: -nd[n])
            c_o, c_d = sum(no[t] for t in ts), sum(nd[n] for n in ns)
            hn = next((h for h in map(helper_note, ns + [label[t] for t in ts if t in label]) if h), None)
            if ts and ns:
                text = "%s = %s" % (" / ".join(ns), ", ".join(map(tname, ts)))
                note = "" if c_o == c_d else fewer_note(c_o, c_d, ns, have)
                more = []
                if len(ns) > 1:
                    # the draft's own count per name stays visible: one of the names may be calls the original expands
                    per = "%s: %s in the draft, %d in the original" % (
                        ", ".join(ts), " + ".join("%s %d" % (n, nd[n]) for n in ns), c_o)
                    eq = [n for n in ns if nd[n] == c_o]
                    if c_o != c_d and len(eq) == 1:
                        per += " (%s alone has the original's count: the original probably expands, or lacks, the %d " \
                               "call(s) of %s)" % (eq[0], c_d - c_o, " / ".join(n for n in ns if n != eq[0]))
                    note, more = "", [per] + [note] * bool(note)
                    more.append("%d draft names at one address of the original, counted as one callee (identical functions "
                                "folded by the linker, or one function under two names)" % len(ns))
                if len(ts) > 1:
                    more.append("%d addresses of the original aligned with this one name (overloads, or a wrong alignment)"
                                % len(ts))
                src = sorted({how[e] for e in how if e[0] in ts and e[1] in ns})
                if src:
                    more.append("paired by " + " and ".join(src))
                note = "; ".join([note] * bool(note) + more)
            elif ts:
                text = tname(ts[0]) + " (never aligned with a draft call)"
                note = ("a call through an absolute address (an import table slot, or a function pointer global): "
                        "nothing to expand; ours calls it under another name (an `__imp_` symbol), or lacks these calls"
                        if "[" in ts[0] else "ours expands every site, or calls it under another name")
                lone_o.append(ts[0])
            else:
                text = ns[0] + " (never aligned)"
                note = ("an import: nothing to expand; the original calls it under another address (its import table "
                        "slot, `call dword ptr [0x..]`), or lacks these calls" if "__imp_" in ns[0] else
                        "the original expands these sites, or calls it under another address")
                lone_d.append(ns[0])
            for x in ts:
                canon[("o", x)] = text
            for x in ns:
                canon[("d", x)] = text
            if hn and c_o != c_d:
                helpers.append((text, c_o, c_d, hn))
                lone_o[:] = [t for t in lone_o if t not in ts]
                lone_d[:] = [n for n in lone_d if n not in ns]
            else:
                rows.append((text, c_o, c_d, note))
        # two callees without a partner, the same number of calls, standing at the same places of the two call sequences:
        # probably one function the instruction alignment never met
        so = [(canon[("o", t)], tname(t), "0x%x" % o.addrs[i]) for i, t in co]
        sd = [(canon[("d", n)], n, "+0x%x" % d.addrs[j]) for j, n in cd]
        suggest = [(t, n, no[t]) for t, n in suggestions(so, sd, [(canon[("o", t)], t) for t in lone_o],
                                                         [(canon[("d", n)], n) for n in lone_d])]
        # a suggestion is taken as a pairing (one row, marked): the same number of calls at the same places of the
        # two call sequences; or, failing that, the only callee without a partner on each side with that number
        more_ = [(t, n, "position (the same number of calls at the same places of the two call sequences; "
                  "--names ADDR=NAME confirms it)") for t, n, _c in suggest
                 if not helper_note(n) and "[" not in t and "__imp_" not in n]
        taken_o, taken_d = {x[0] for x in more_}, {x[1] for x in more_}
        for t in lone_o:
            if t in taken_o or "[" in t:
                continue
            same = [n for n in lone_d if nd[n] == no[t] and n not in taken_d and "__imp_" not in n and not helper_note(n)]
            if len(same) == 1 and sum(1 for u in lone_o if no[u] == no[t] and "[" not in u) == 1:
                more_.append((t, same[0], "count (the only callee without a partner on each side with %d call(s); a "
                              "guess: --names ADDR=NAME confirms it)" % no[t]))
                taken_d.add(same[0])
        if more_ and _pass < 2:
            for t, n, why in more_:
                edges.add((t, n))
                how[(t, n)] = why
            continue
        back = [(t, n) for t, n, end in stray       # no partner by position or count either: the alignment's
                if not any((e[0] == t) if end == "o" else (e[1] == n) for e in edges)]     # reading stands
        stray = []
        if not back:
            break
        edges.update(back)
    # an import on both sides under two spellings: a call through an absolute address (the IAT slot) in the original,
    # an `__imp_` symbol in the draft, the same number of calls, and no other such pair with that number
    imports = []
    slot = [t for t in lone_o if "[" in t and addr_of(t) is not None and not any(t == x[0] for x in suggest)]
    imps = [n for n in lone_d if "__imp_" in n and not any(n == x[1] for x in suggest)]
    for t in slot:
        same = [n for n in imps if nd[n] == no[t]]
        if len(same) == 1 and sum(1 for u in slot if no[u] == no[t]) == 1:
            imports.append((t, same[0], no[t]))
    diff = [r for r in rows if r[1] != r[2]]
    print("direct calls: original %d to %d callees, draft %d to %d; %d callee(s) with another count" % (
        len(co), len(no), len(cd), len(nd), len(diff)))
    print("\n  %-64s %8s %6s" % ("callee", "original", "draft"))
    for r in sorted(rows, key=lambda r: (r[1] == r[2], -abs(r[1] - r[2]))):
        print("  %-64s %8d %6d   %s" % (r[0], r[1], r[2], r[3]))
    if helpers:
        print("\ncompiler-inserted helpers on one side only, or another number of times: a flag or the frame, not "
              "inlining (fix these first; `neartriage.py` prints the frame's part as `frame:` lines)")
        for r in sorted(helpers, key=lambda r: -abs(r[1] - r[2])):
            print("  %-64s %8d %6d   %s" % r)
    if suggest:
        print("\nprobably one function each (the same number of calls, at the same places of the two call sequences; a "
              "suggestion, counted as different callees until you confirm it):")
        for t, n, c in suggest:
            ad = addr_of(t)
            print("  %s and %s, %d call(s) each: --names %s=%s" % (tname(t), n, c, "%x" % ad if ad is not None else t, n))
    if imports:
        print("\nprobably one import each (a call through an absolute address in the original, the import table's "
              "slot, and an `__imp_` symbol in the draft, the same number of calls; a suggestion, counted as different "
              "callees until you confirm it; a --names-file row `SLOTADDR NAME` does the same):")
        for t, n, c in imports:
            print("  %s and %s, %d call(s) each: --names %x=%s" % (tname(t), n, c, addr_of(t), n))
    if io != idr:
        print("\nindirect calls by form (original / draft):")
        for f in sorted(set(io) | set(idr), key=lambda f: -abs(io[f] - idr[f])):
            if io[f] != idr[f]:
                print("  call %-40s %4d %4d" % (f, io[f], idr[f]))
    seq = None
    if a.sequence:
        # every call in order, indirect ones by their form (an if-chain dispatcher has no jump table to pair by)
        def full(lst, direct, side_):
            dd = dict(direct)
            out = []
            for i, x in enumerate(lst):
                if x[0] != "call":
                    continue
                at = ("0x%x" if side_ == "o" else "+0x%x") % lst.addrs[i]
                if i in dd:
                    out.append((canon[(side_, dd[i])], dd[i] if side_ == "d" else tname(dd[i]), at))
                else:
                    f = "call " + re.sub(r"\b(?:e[a-ds][xi]|e[sb]p|r\w\w?)\b", "reg", str(x[1]).strip())
                    out.append((f, f, at))
            return out
        fo, fd = full(o, co, "o"), full(d, cd, "d")
        seq, same = sequence_diff(fo, fd)
        print("\ncall sequence: original %d calls, draft %d, %d in the same order (- original only, + draft only, = both; "
              "a call that moved is a - in one place and a + in another)" % (len(fo), len(fd), same))
        print("\n".join(seq) if seq else "    the two call sequences are the same")
    if lone_o and lone_d and len(suggest) < min(len(lone_o), len(lone_d)):
        print("\n%d callee(s) of the original and %d of the draft were never aligned with a call of the other side. If two "
              "of them are one function (you know the address), say so: --names ADDR=NAME, or --names-file FILE with "
              "`ADDR NAME` rows (a symbol table); they are counted as different callees until then."
              % (len(lone_o), len(lone_d)))
    if diff:
        print("\nnext: `c2force.py SRC --func F --force inlinelog: -- FLAGS` lists every inline site of ours with its source "
              "line; `--force 'inline:CALLEE#k=no'` (or yes) per site; `__declspec(noinline)` / `__forceinline` on the "
              "helper tests the reading for all its sites; why c2 chose: inline.md, c2inline.py (cl 13.10)")
    elif not helpers:
        print("\nthe call sets are equal: the size difference is not inlining of direct callees")
    if a.json:
        with open(a.json, "w") as f:
            json.dump(dict(rows=[dict(callee=r[0], original=r[1], draft=r[2], note=r[3]) for r in rows],
                           helpers=[dict(callee=r[0], original=r[1], draft=r[2], note=r[3]) for r in helpers],
                           suggest=[dict(original=t, draft=n, calls=c) for t, n, c in suggest],
                           imports=[dict(original=t, draft=n, calls=c) for t, n, c in imports],
                           sequence=seq, indirect=dict(original=io, draft=idr)), f, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
