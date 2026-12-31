"""tsweep's scores in Rust (tools/c2rs/crates/c2force/src/score.rs) against the Python reference (_bparts_py,
_rparts_py, _rscore_py, regdiff_py; c2force.py's pad_diffs_py, diff_keys_py) on saved listing pairs and on perturbed copies of them.

    uv run python tests/tsweep_rs_diff.py [DIR ..]     (default: work/slotwant, work/mbgaps; a DIR holds orig*.s and,
                                                         in it or one level below, our /FAsc listing .asm with its .obj)
C2_BUILD picks the build as for the tools (an x64 build compares the x64 keys). Exit status 1 on a difference."""
import glob, os, random, re, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import tsweep as T      # noqa: E402
import c2force as C     # noqa: E402


def funcs_of(asm):
    return re.findall(r"^(\S+)\s+PROC\b", open(asm, errors="replace").read(), re.M)


def sub(lst, keep):
    """A listing with only the rows `keep` (indices): what a shorter or reordered original looks like."""
    out = T.Instrs([lst[k] for k in keep])
    for at in ("va0", "relocs", "listing"):
        setattr(out, at, getattr(lst, at, None))
    if getattr(lst, "decoded", None) is not None:
        out.decoded = [lst.decoded[k] for k in keep]
    if getattr(lst, "addrs", None):
        out.addrs = [lst.addrs[k] for k in keep]
    out.symat = getattr(lst, "symat", None)
    return out


def as_orig(L, va0=0x401000):
    """Our listing as an original: capstone text, absolute addresses."""
    out = T.Instrs(T.cs_text(L))
    out.decoded = [tuple(d[:2]) + (False, False) for d in L.decoded]
    out.addrs = [va0 + (a - L.addrs[0]) for a in L.addrs]
    out.va0 = va0
    return out


def variants(R, lst):
    n = len(lst)
    yield lst
    if n < 6:
        return
    for _ in range(3):
        k = R.randint(1, n - 2)
        m = R.randint(1, min(6, n - k))
        yield sub(lst, [i for i in range(n) if not k <= i < k + m])            # a stretch dropped
        j = R.randint(0, n - 2)
        idx = list(range(n))
        idx[j], idx[j + 1] = idx[j + 1], idx[j]
        yield sub(lst, idx)                                                     # two neighbours exchanged
        a_, b_ = sorted(R.sample(range(n), 2))
        yield sub(lst, list(range(a_)) + list(range(b_, n)) + list(range(a_, b_)))   # a block moved to the end


def norm(x):
    return [list(r) if isinstance(r, tuple) else r for r in x]


def main(argv):
    if sys.modules.get("c2scope_py") is None or not hasattr(sys.modules["c2scope_py"], "c2force"):
        print("tsweep_rs_diff: no engine (cargo build --release in tools/c2rs): nothing compared")
        return 0
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    dirs = argv or [os.path.join(root, "work", "slotwant"), os.path.join(root, "work", "mbgaps")]
    R = random.Random(11)
    n = bad = pairs = 0
    for top in dirs:
        for od in sorted(glob.glob(os.path.join(top, "**", "orig*.s"), recursive=True)):
            try:
                orig = T._orig_instrs(od)
            except Exception:
                continue
            d = os.path.dirname(od)
            asms = sorted(glob.glob(os.path.join(d, "*.asm")) + glob.glob(os.path.join(d, "*", "*.asm")))[:2]
            ours = []
            for asm in asms:
                try:
                    fs = funcs_of(asm)
                    lens = []
                    for f in fs[:400]:
                        try:
                            L = T.listing_instrs(asm, f)
                        except Exception:
                            continue
                        if len(L) >= 4:
                            lens.append((abs(len(L) - len(orig)), f, L))
                    lens.sort(key=lambda t: t[:2])
                    ours += [t[2] for t in lens[:3]] + [t[2] for t in R.sample(lens, min(2, len(lens)))]
                except Exception:
                    continue
            cases = []
            for L in ours:
                for o in variants(R, orig):
                    cases.append((L, o))
                if getattr(L, "decoded", None) and getattr(L, "addrs", None):
                    me = as_orig(L)
                    for o in variants(R, me):
                        cases.append((L, o))
            pairs += len(ours)
            for L, o in cases:
                for name, py, rs in (
                        ("bparts", lambda w: (T._bparts_py(L, o, w), list(w)), lambda w: (T._bparts(L, o, w), list(w))),
                        ("rparts", lambda w: (T._rparts_py(L, o, 8, w), list(w)), lambda w: (T._rparts(L, o, 8, w), list(w))),
                        ("regdiff", lambda w: T.regdiff_py(L, o), lambda w: T.regdiff(L, o)),
                        ("pad_diffs", lambda w: C.pad_diffs_py(L, o), lambda w: C.pad_diffs(L, o)),
                        ("residual", lambda w: C.residual_py(L, o), lambda w: C.residual(L, o)),
                        ("residual_class", lambda w: C.residual_class_py(L, o), lambda w: C.residual_class(L, o)),
                        ("diff_keys", lambda w: C.diff_keys_py(L, o), lambda w: C.diff_keys(L, o))):
                    try:
                        x = py([])
                    except Exception as e:
                        x = "raised %s" % type(e).__name__
                    try:
                        y = rs([])
                    except Exception as e:
                        y = "raised %s" % type(e).__name__
                    n += 1
                    if repr(x) != repr(y):
                        bad += 1
                        if bad <= 4:
                            print("DIFF %s %s (%d / %d rows)\n  py %s\n  rs %s" % (od, name, len(L), len(o), repr(x)[:900], repr(y)[:900]))
    print("tsweep_rs_diff: %d of %d the same (%d listing(s) of ours)" % (n - bad, n, pairs))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
