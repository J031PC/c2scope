#!/usr/bin/env python3
"""callset.py: which callees does one side call where the other expands them inline?

usage: callset.py ORIG.s DRAFT --func F [--names ADDR=NAME ..] [--json FILE]
       DRAFT: our /FAsc listing (.asm / .cod) or .obj; ORIG.s: the original, `VA mnemonic operands` per line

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


def main():
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("orig")
    ap.add_argument("draft")
    ap.add_argument("--func")
    ap.add_argument("--json")
    ap.add_argument("--names", action="append", default=[], metavar="ADDR=NAME",
                    help="a pairing you know (the original's call target, a substring of our callee's name); repeatable")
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
    votes = collections.defaultdict(collections.Counter)        # original target -> draft names it was aligned with
    for i, j in pairs:
        i, j = ma.get(i), mb.get(j)
        if i in to and j in td:
            votes[to[i]][td[j]] += 1
    name = {t: v.most_common(1)[0][0] for t, v in votes.items()}
    given = {}
    for x in a.names:                    # --names ADDR=NAME: pairs you know; they win over the alignment
        ad, _, nm_ = x.partition("=")
        key = next((t for t in set(to.values()) if re.sub(r"[\[\]]|dword ptr ", "", t).lower().lstrip("0x") ==
                    ad.lower().lstrip("0x")), None)
        cands = [n for n in set(td.values()) if nm_ in n]
        if key is None or len(cands) != 1:
            sys.exit("callset: --names %s: %s" % (x, "the original calls no such address" if key is None else
                                                  "%d draft callees match %r" % (len(cands), nm_)))
        given[key] = cands[0]
    name = {t: n for t, n in name.items() if n not in given.values()}
    name.update(given)
    # callees without a partner on both sides may be one callee the alignment never met, or really two (said below)
    guess = set()
    lone_o = [t for t in set(to.values()) if t not in name]
    lone_d = [n for n in set(td.values()) if n not in name.values()]
    back = collections.defaultdict(list)
    for t, n in name.items():
        back[n].append(t)
    no, nd = collections.Counter(to.values()), collections.Counter(td.values())
    rows, seen = [], set()
    for t in sorted(no, key=lambda t: -no[t]):
        n = name.get(t)
        if n is None:
            rows.append((t + " (never aligned with a draft call)", no[t], 0,
                         "ours expands every site, or calls it under another name"))
            continue
        if n in seen:
            continue
        seen.add(n)
        ts = back[n]
        c_o, c_d = sum(no[x] for x in ts), nd[n]
        rows.append(("%s = %s" % (n, ", ".join(ts)), c_o, c_d,
                     "" if c_o == c_d else "draft %+d: ours expands %d site(s) the original calls" % (c_d - c_o, c_o - c_d)
                     if c_d < c_o else "draft %+d: the original expands %d site(s) ours calls" % (c_d - c_o, c_d - c_o)))
        if n in guess:
            rows[-1] = rows[-1][:3] + ((rows[-1][3] + "; " if rows[-1][3] else "") +
                                       "paired by elimination (the only callee of each side without a partner), not by alignment",)
        if len(ts) > 1:
            rows[-1] = rows[-1][:3] + ((rows[-1][3] + "; " if rows[-1][3] else "") +
                                       "%d addresses of the original aligned with this one name (overloads, or a wrong alignment)" % len(ts),)
    for n in sorted(nd, key=lambda n: -nd[n]):
        if n not in seen:
            rows.append((n + " (never aligned)", 0, nd[n], "the original expands these sites, or calls it under another address"))
    diff = [r for r in rows if r[1] != r[2]]
    print("direct calls: original %d to %d callees, draft %d to %d; %d callee(s) with another count" % (
        len(co), len(no), len(cd), len(nd), len(diff)))
    print("\n  %-64s %8s %6s" % ("callee", "original", "draft"))
    for r in sorted(rows, key=lambda r: (r[1] == r[2], -abs(r[1] - r[2]))):
        print("  %-64s %8d %6d   %s" % (r[0], r[1], r[2], r[3]))
    if io != idr:
        print("\nindirect calls by form (original / draft):")
        for f in sorted(set(io) | set(idr), key=lambda f: -abs(io[f] - idr[f])):
            if io[f] != idr[f]:
                print("  call %-40s %4d %4d" % (f, io[f], idr[f]))
    if lone_o and lone_d:
        print("\n%d callee(s) of the original and %d of the draft were never aligned with a call of the other side. If two "
              "of them are one function (you know the address), say so: --names ADDR=NAME; they are counted as different "
              "callees until then." % (len(lone_o), len(lone_d)))
    if diff:
        print("\nnext: `c2force.py SRC --func F --force inlinelog: -- FLAGS` lists every inline site of ours with its source "
              "line; `--force 'inline:CALLEE#k=no'` (or yes) per site; `__declspec(noinline)` / `__forceinline` on the "
              "helper tests the reading for all its sites; why c2 chose: inline.md, c2inline.py (cl 13.10)")
    else:
        print("\nthe call sets are equal: the size difference is not inlining of direct callees")
    if a.json:
        with open(a.json, "w") as f:
            json.dump(dict(rows=[dict(callee=r[0], original=r[1], draft=r[2], note=r[3]) for r in rows],
                           indirect=dict(original=io, draft=idr)), f, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
