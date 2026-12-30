"""Compare two C2Scope NColor exports offline, with no compiler or extra packages.

Run directly, or use `c2ncol.py diff`. Positions are zero-based trace processing
positions, not a sort by priority. A crossing does not by itself establish why a
register was chosen. Block numbers are local to each export.
"""
import argparse
from collections import defaultdict
import hashlib
import itertools
import json
from pathlib import Path
import re


def signed(x):
    """Interpret a 32-bit traced priority word as signed int (preserving None)."""
    if x is None:
        return None
    if type(x) is not int or not -(1 << 31) <= x < (1 << 32):
        raise ValueError("invalid 32-bit priority")
    return x - (1 << 32) if x >= (1 << 31) else x


def explain(c, st):
    """Return validated per-block priority terms matching ncolsim.prio() on main."""
    pi = c.get("prio_input") or c
    if not st or not pi.get("ranges"):
        return {"kind": "unavailable", "predicted": None, "terms": []}
    n, blocks = st["ntup"], st["blk"]

    def block(t):
        if type(t) is not int or not (0 <= t <= n and t < len(blocks)):
            raise ValueError("tuple outside exported block map")
        b = blocks[t]
        if not (0 <= b < len(st["live"]) and b * 13 + 11 < len(st["info"])):
            raise ValueError("block outside exported liveness")
        return b

    first, last = pi["first"], pi["last"]
    if type(first) is not int or type(last) is not int or last < first:
        raise ValueError("backwards candidate span")
    apps = pi.get("apps") or []
    if any(type(t) is not int or not 0 <= t <= n for t in apps):
        raise ValueError("invalid appearance")
    local = block(first) == block(last)
    terms = []
    previous = None
    cur = 0
    for lo, hi in pi["ranges"]:
        if (
            type(lo) is not int
            or type(hi) is not int
            or not 0 <= lo <= hi <= n
            or (previous is not None and previous >= lo)
        ):
            raise ValueError("invalid lifetime range")
        start, stop = block(lo), block(hi)
        if stop < start:
            raise ValueError("backwards block span")
        if local:
            previous = hi
            continue
        for b in range(start, stop + 1):
            live = st["live"][b]
            depth = st["info"][13 * b + 11]
            if not 0 <= depth <= 31 or not 0 <= live <= st["maxlive"]:
                raise ValueError("invalid depth or live count")
            shift = 2 * depth if st["speed"] else 0
            # One appearance cursor matching NColPrioritizeCandidates / ncolsim.prio().
            if cur < len(apps) and block(apps[cur]) == b:
                k = 0
                while cur < len(apps) and block(apps[cur]) == b:
                    k += 1
                    cur += 1
                term = (st["maxlive"] + 4 - live) * 8 * k
            else:
                k, term = 0, -live
            terms.append((b, k, live, depth, term << shift))
        previous = hi
    if local:
        return {"kind": "local", "predicted": n - (last - first), "terms": []}
    return {"kind": "global", "predicted": sum(t[-1] for t in terms), "terms": terms}


def read(path, func):
    raw = Path(path).read_bytes()
    d = json.loads(raw)
    f = [r for r in d["functions"] if r["func"] == func]
    if len(f) != 1:
        raise ValueError("expected exactly one function named " + func)
    if not d.get("c2") or not f[0].get("cands"):
        raise ValueError("missing compiler identity or empty candidate table")
    return d["c2"], f[0], hashlib.sha256(raw).hexdigest()


def byname(f):
    out = defaultdict(list)
    for pos, c in enumerate(f["cands"]):
        out[c["name"]].append((pos, c))
    return out


def pick(index, selector):
    name, sep, ordinal = selector.rpartition("@")
    name = name if sep else selector
    names = [name] if name in index else [key for key in index if re.sub(r"\$\d+$", "", key) == name]
    hits = [row for key in names for row in index[key]]
    if sep and hits:
        if ordinal != "last" and not (ordinal.isdecimal() and 1 <= int(ordinal) <= len(hits)):
            raise ValueError("ordinal outside candidate table for " + selector)
        hits.sort(key=lambda pair: (pair[1]["first"], pair[1]["last"]))
        if len({(r["first"], r["last"]) for _, r in hits}) != len(hits):
            raise ValueError("duplicated lifetime for " + selector)
        return hits[-1 if ordinal == "last" else int(ordinal) - 1], len(hits)
    if len(hits) != 1:
        raise ValueError("ambiguous or missing candidate " + selector)
    return hits[0], 1


def registers(c):
    # Many compiler exports have a null rewrite list but valid regions.
    if c.get("final") and any(t and t != "-" for t in c["final"]):
        if not isinstance(c["final"], list) or any(t is not None and not isinstance(t, str) for t in c["final"]):
            raise ValueError("invalid final register list")
        return "final", [t for t in c["final"] if t and t != "-"]
    if c.get("regions"):
        regs = [r["reg"] for r in c["regions"]]
        if all(isinstance(r, str) and r and r != "-" for r in regs):
            return "regions", regs
    return "unavailable", []


def snapshot(row, fn):
    pos, c = row
    pr = signed(c.get("prio"))
    if pr is None:
        raise ValueError("missing traced priority for " + c["name"])
    pi = c.get("prio_input") or c
    detail = explain(c, fn.get("state"))
    blocks = defaultdict(lambda: [0, 0])
    for b, k, live, depth, x in detail["terms"]:
        blocks[b][0] += k
        blocks[b][1] += x
    pc = detail["predicted"]
    source, regs = registers(c)
    return dict(
        registers=regs,
        source=source,
        name=c["name"],
        position=pos,
        priority=pr,
        raw_priority=c["prio"],
        kind=detail["kind"],
        predicted=pc,
        model_ok=None if pc is None else pc == pr,
        final=c.get("final"),
        choices=c.get("choices"),
        regions=c.get("regions"),
        first=c["first"],
        last=c["last"],
        ranges=c.get("ranges", []),
        appearances=len(pi.get("apps") or []),
        blocks=dict(blocks),
        given_back=fn.get("given", []),
    )


def overlap(x, y):
    if not x["ranges"] or not y["ranges"]:
        return None
    return any(max(a, c) <= min(b, d) for a, b in x["ranges"] for c, d in y["ranges"])


def comparison(base, other, func, names):
    x, f, h1 = read(base, func)
    y, g, h2 = read(other, func)
    if x != y:
        raise ValueError("compiler builds differ")
    left, right = byname(f), byname(g)
    omitted = {}
    if not names:
        names = []
        for key in sorted(set(left) | set(right)):
            if not key or re.fullmatch(r"(?:[stk]|pas)\d+", key):
                continue
            if len(left.get(key, ())) == len(right.get(key, ())) == 1:
                names.append(key)
            else:
                omitted[key] = [len(left.get(key, ())), len(right.get(key, ()))]
    if not names:
        raise ValueError("no unique common names, specify --watch")
    rows = {}
    for name in names:
        (aa, na), (bb, nb) = pick(left, name), pick(right, name)
        if na != nb:
            raise ValueError("candidate population changed for " + name)
        a, b = snapshot(aa, f), snapshot(bb, g)
        if a["name"] != b["name"] or any(
            r["before"]["position"] == a["position"] or r["after"]["position"] == b["position"]
            for r in rows.values()
        ):
            raise ValueError("resolved names differ or repeat for " + name)
        delta = []
        if a["model_ok"] and b["model_ok"] and a["kind"] == b["kind"] == "global":
            for i in sorted(set(a["blocks"]) | set(b["blocks"])):
                av, at = a["blocks"].get(i, [0, 0])
                bv, bt = b["blocks"].get(i, [0, 0])
                if av != bv or at != bt:
                    delta.append(dict(block=i, apps=[av, bv], terms=[at, bt], delta=bt - at))
            if sum(d["delta"] for d in delta) != b["priority"] - a["priority"]:
                raise ValueError("priority terms do not reconcile")
            delta.sort(key=lambda r: -abs(r["delta"]))
        changed = None
        if a["source"] == b["source"] != "unavailable":
            field = "final" if a["source"] == "final" else "registers"
            changed = a[field] != b[field]
        rows[name] = dict(
            before=a,
            after=b,
            priority_delta=b["priority"] - a["priority"],
            population=na,
            register_changed=changed,
            block_changes=delta,
        )
    pairs = []
    for a, b in itertools.combinations(names, 2):
        u, w = rows[a], rows[b]
        margins = [u[k]["priority"] - w[k]["priority"] for k in ("before", "after")]
        order = [u[k]["position"] < w[k]["position"] for k in ("before", "after")]
        pairs.append(
            dict(
                left=a,
                right=b,
                margins=margins,
                crossed=margins[0] * margins[1] < 0,
                tied=0 in margins,
                order_changed=order[0] != order[1],
                overlaps=[overlap(u[k], w[k]) for k in ("before", "after")],
            )
        )
    return dict(
        build=x,
        function=func,
        sha256=[h1, h2],
        rows=rows,
        pairs=pairs,
        omitted=omitted,
        interpretation=(
            "Block deltas use local ordinals. Confirm block correspondence independently. "
            "Priorities alone do not predict the selected register."
        ),
    )


def render(data, limit):
    lines = [data["build"] + "  " + data["function"] + "  before -> after"]
    for name, r in data["rows"].items():
        a, b = r["before"], r["after"]

        def fmt(x):
            reg = x["source"] + "=" + (",".join(x["registers"]) or "-")
            return "%d #%d %s apps=%d" % (x["priority"], x["position"], reg, x["appearances"])

        lines.append("%s  %s -> %s  delta %+d" % (name, fmt(a), fmt(b), r["priority_delta"]))
        if not (a["model_ok"] and b["model_ok"]):
            lines.append("  Model unavailable or disagrees. No block attribution.")
        for d in r["block_changes"][:limit]:
            lines.append(
                "  B%d  apps %d -> %d   term %d -> %d  (%+d)"
                % (d["block"], *d["apps"], *d["terms"], d["delta"])
            )
    for pair in data["pairs"]:
        if pair["crossed"] or pair["order_changed"] or pair["tied"] or len(data["pairs"]) == 1:
            lines.append(
                "%s minus %s  %+d -> %+d   crossed=%s order_changed=%s overlaps=%s"
                % (pair["left"], pair["right"], *pair["margins"], pair["crossed"], pair["order_changed"], pair["overlaps"])
            )
    if data["omitted"]:
        lines.append("Excluded %d missing or ambiguous names." % len(data["omitted"]))
    return "\n".join(lines + [data["interpretation"]])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("base")
    ap.add_argument("other")
    ap.add_argument("--func", required=True)
    ap.add_argument(
        "--watch",
        nargs="+",
        help="Unique names (optional $N suffix), e.g. out c d dst@last. @N selects one-based lifetime order",
    )
    ap.add_argument("--limit", type=int, default=4)
    ap.add_argument("--json", type=Path)
    ap.add_argument(
        "--fail-on-change",
        action="store_true",
        help="exit 3 on assignment change or unavailable comparison",
    )
    args = ap.parse_args(argv)
    if args.limit < 0:
        ap.error("--limit must be nonnegative")
    try:
        data = comparison(args.base, args.other, args.func, args.watch)
        if args.json:
            if args.json.resolve() in (Path(args.base).resolve(), Path(args.other).resolve()):
                ap.error("refusing to replace an input")
            with args.json.open("x", encoding="utf8") as fd:
                json.dump(data, fd, indent=2)
                fd.write("\n")
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, OSError) as e:
        ap.error(str(e))
    print(render(data, args.limit))
    return 3 if args.fail_on_change and any(r["register_changed"] is not False for r in data["rows"].values()) else 0


if __name__ == "__main__":
    raise SystemExit(main())
