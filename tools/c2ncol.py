#!/usr/bin/env python3
"""The register allocator NColor of cl 17.00 (x64, and x86: 17.00-x86 runs it for every function too), traced:
which register every candidate got, and in which order.  Doc: docs/c2/ncolor.md (x86: section 15)

usage: c2ncol.py diff LEFT.json RIGHT.json --func F [--watch var other@last] [--fail-on-change]
       c2ncol.py SRC --func F [--why] [--absent] [--raw] [--keep DIR] [-- <cl args>]   (--c2 17.00 or 17.00-x86)

NColor is not the x86 back end's graph colourer (Color / Spillcosts / ChoosePhysReg, docs/c2/regalloc.md): it takes
the candidates (lifetimes of temporaries and variables) one at a time in priority order, and gives each the first
register in its order that is available over the whole lifetime; when none is, the best-covered part becomes a
region of its own and the rest is processed again. The report lists, in processing order:

  #  candidate (variable or tN)  priority  tuples first..last  ->  register per region  [first choice]  notes
and, after allocation, the callee-saved registers NColPostspill gave back. --why adds per region the registers the
order walk looked at and what each was (full cover / fallback classes / rejected): the probes of the build table's
hooks.ncol_why. --absent adds the absent-candidate report (T25): every local and parameter with NO row, and why —
from GrgIdentifyCandidates' leaf walk (the identify-time refusals: volatile, the enregister test, the leaves it
turned into candidates that NColor never saw) and the IL at dop2_PreLowerGlobalOpts' entry (the references
GlobalOptimize removed, with their def sites and the value's carrier). Needs hooks.regs_cand (17.00).

Hook points: tools/c2builds/<build>.json hooks.ncol (entries: candidate, first choice, region store, spill-back,
rewrite); read off the code in work/port1700/ncolor_map.md.
"""
import os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ncoldiff
if __name__ == "__main__" and sys.argv[1:2] == ["diff"]:
    raise SystemExit(ncoldiff.main(sys.argv[2:]))

import c2build   # noqa: E402  (--c2 is taken out of argv here)
import c2trace   # noqa: E402

# event kinds in hooks.ncol order; --why adds STATE (hooks.ncol_state: the liveness arrays after prioritization)
CAND, FIRST, STORE, GIVEBACK, REWRITE, STATE, FN, PREF, PRE, REGSET, PERFUNC, COVREG, COVBEST, SEPARATE = range(14)
MINKEPT, MINREST = 14, 15
DPA_TRY, DPA_COVER, DPA_C, DPA_B, DPA_A = range(16, 21)
# --il: the IL also at NColSubsumption's entry (0x1009ab40, after NColInitializeSyms / NColBuildInfo, before the copies
# are coalesced and NColFoldTooCheap folds: the stream the lifetime indices, live counts and availability come from)
PRE_HOOK = "1009ab40=tdccc>0>0>4$,tdccc>0>8>0>0x1c%"
# --il: every kind-0xa (REGSET) leaf NColBuildInfo's backward walk meets (0x100d7b53, `mov ecx, [esi+0x24]` before
# SbvNextEx: esi = the leaf, [esp+0xc] = the tuple number, [esp+0x1c] = the tuple): its register-set bit vector, which
# the IL dump prints as `regset:0`. A call's clobber set: the Win64 volatiles, or for a callee of the same unit compiled
# before, the registers it uses (interprocedural register usage). Sparse BV nodes {+0 base, +4 low, +8 high, +0xc next}.
REGSET_HOOK = "100d7b53=s7,s3,esi>0x24>0*16:0:4:12,esi>0x24>0*16:8:8:12"
# --il: NColMdPerFuncInit's entry (0x100925b0, ecx = FUNC; after NColCanon): the words its rbp reservation reads
# (0x10092733..0x1009279b): FUNC+0xe4 (0x80 floating point, 0x4801000 EH), FUNC+0xe8, the frame-reference score
# NColCanon summed (TLS+0x1196c, rbp is reserved at 6 * 24 when favoring speed) and TLS+0x1073c (docs/c2/ncolor.md 12.5)
PERFUNC_HOOK = "100925b0=ecx>0xe4,ecx>0xe8,t1196c>0,t1073c>0"
# --cov (with --export --il): NColBestCoverage's intermediate state (docs/c2/ncolor.md 4.4). COVREG_HOOK at 0x1006a348
# (`cmp ecx, [ebp-0x98]`, 6 bytes, the flags it sets feed the jg after it: the trampoline runs it last): one register
# done, ecx = its best cluster's score (benefit - cost; 0x80000000 none), [ebp-0x20] = the physreg SYM, [ebp-0x98] = the
# best score so far, and every cluster of the register ([ebp-0x4c], next at +0): begin / end tuple (+0x10 / +0x14),
# benefit / cost (+0x18 / +0x1c), first / last block (+8 / +0xc). COVBEST_HOOK at 0x1006aeb3 (9 bytes): a new best,
# edx = its cluster. SEPARATE_HOOK at NColSeparateProcessedRegion's entry (0x100c7a20): the covered ranges BestCoverage
# (or NColMakePhysregAvail) left in TLS+0xf668 (0x18-byte entries), [esp+8] their number; edx = R (+0x24 / +0x28)
NCLU = 24
COVREG_HOOK = ("1006a348=ecx,ebp>-0x20>0x20,ebp>-0x98,ebp>-0x4c*%d:16:20,ebp>-0x4c*%d:24:28,ebp>-0x4c*%d:8:12"
               % (NCLU, NCLU, NCLU))
COVBEST_HOOK = "1006aeb3=ecx,ebp>-0x20>0x20,edx>0x10,edx>0x14,edx>0x18,edx>0x1c"
NSEP = 400           # f668 entries read at NColSeparateProcessedRegion (a split global has one per block it keeps)
SEPARATE_HOOK = "100c7a20=s2,edx>0x24,edx>0x28,tf668>0#%d" % (6 * NSEP)
# --cov: what NColSeparateProcessedRegion makes of those pieces (docs/c2/ncolor.md 4.5): MINKEPT_HOOK after the first
# NColRangesToMinTupleRegions (0x100c7a55, eax = the NCOLTUPRGN list the region keeps; `mov edx, [ebp-4]; mov [ebp+0xc],
# eax`, 6 bytes, nothing branches inside), MINREST_HOOK where the second one's result goes into the new region
# (0x100c7acb, esi = the rest's list, eax = the new region; `mov [eax+0x10], esi; mov ecx, [edi+0x14]`, 6 bytes)
MINKEPT_HOOK = "100c7a55=eax*%d" % NSEP
MINREST_HOOK = "100c7acb=esi*%d" % NSEP
# --dpa (with --export --il, after --cov's hooks): NColDeterminePhysregAvail's order loop (docs/c2/ncolor.md 7): a
# register number that passed the useable test (0x10069635, esi), a physreg that covers every range (0x10069750, its
# number; the displaced cmp feeds a later jae), the fallbacks C (0x100699d0, ecx = its gap), B (0x10069a35), A
# (0x100699fb); the result is the FIRST event (0x10068751; the common exit 0x1006988e displaces the ret)
DPA_HOOKS = ["10069635=esi", "10069750=esi>0x20", "100699d0=esi>0x20,ecx", "10069a35=esi>0x20", "100699fb=esi>0x20"]
FN_FLAGS = ",ecx>0xe4"   # NColor's entry (ecx = FUNC): FUNC+0xe4, whose bit 0x80 stops NColMdAdjustPriority
NAVAIL = 400         # nodes of each register's initial availability list (--export)
# register numbers of _RegName whose lists are exported: rax..r15; fxmm0l..15l (doubles), fxmm0s..15s (floats);
# preference windows are kept per master: rax..r15 and ymm0..15 (the xmm family's master, docs/c2/ncolor.md 9)
AVAIL_REGS = list(range(1, 17)) + list(range(320, 352))
PREFWIN_REGS = list(range(1, 17)) + list(range(112, 128))
NAPP, NRNG, NBLK, NTUP = 400, 64, 640, 4000   # appearances and ranges read per candidate; blocks / tuples of the state

# cl 17.00 x86 (17.00.61030-x86): the same NColor (ncolor.obj is shared; dop2_GlobalRegAlloc calls NColor for every
# function: the `fNColor` word 0x51170880 is set to 1 by dop2's entry and never cleared, so Color is dead code; x87
# values go through FPColor first). Its register numbers are the x86 _RegName's (1..8 eax..edi, 9..16 the 16-bit,
# 17..24 the 8-bit names, 85..92 ymm0..7, 101..108 xmm0..7, 189..196 fxmm0l..7l, 197..204 fxmm0s..7s), and NColor's
# TLS words from 0xf600 on sit 0x38 lower than in the x64-target c2.dll (read off NColor, NColCreateAvailabilityBlock-
# Maps and the build table's ncol_state). One anti-preference set (TLS+0x113cc = {ebp}: NColMdInitialize, a base
# without a displacement; NColMdAddToPreferences 0x50deb4b0).
AVAIL_REGS_X86 = list(range(1, 9)) + list(range(189, 205))
PREFWIN_REGS_X86 = list(range(1, 9)) + list(range(85, 93))

# cl 19.29 / 19.38 x64 per-build NColor configs live under `ncol` in tools/c2builds/<build>.json.
# 19.38's FUNC flag bit positions are unverified, so its table sets `translate_func_flags: false`.
_BYNAME_CACHE = {}


def ncol_cfg():
    """The selected build's `ncol` config dict from tools/c2builds/<build>.json (19.29, 19.38), or None."""
    return c2build.get("ncol")


def is_x86():
    """The selected build is the x86-target cl 17.00 (arch x86 with NColor hooks)."""
    return c2build.get("arch") == "x86" and "ncol" in (c2build.get("hooks") or {})


def is_modern_x64():
    """The selected build uses the table-driven 19.29/19.38 x64 NColor layout."""
    return bool(ncol_cfg())


def is_1938():
    """The selected build is cl 19.38 x64 (VS 2022 17.8)."""
    return c2build.name().startswith("19.38")


def _byname_map(build_name=None):
    """Map build_name's register numbers to 17.00.61030-x64 canonical numbers by register name (zmmN[h] -> ymmN[h])."""
    bn = build_name or c2build.name()
    if bn in _BYNAME_CACHE:
        return _BYNAME_CACHE[bn]
    import json
    d = os.path.join(os.path.dirname(os.path.abspath(__file__)), "c2builds")
    with open(os.path.join(d, "17.00.61030-x64.json"), encoding="utf-8") as f:
        rn17 = json.load(f).get("regnames") or {}
    old = {nm: int(k) for k, nm in rn17.items()}
    with open(os.path.join(d, bn + ".json"), encoding="utf-8") as f:
        rn = json.load(f).get("regnames") or {}
    out = {}
    for k, nm in rn.items():
        m = re.match(r"^zmm(\d+)(h?)$", nm)
        nm2 = "ymm%s%s" % m.groups() if m else nm
        if nm2 in old:
            out[int(k)] = old[nm2]
    _BYNAME_CACHE[bn] = out
    return out


def _norm_ranges_1938(n):
    """Map a 19.38 register number to 17.00's canonical x64 numbering by PR 38's range table."""
    if n is None:
        return None
    if 1 <= n <= 64:
        return n
    if 120 <= n < 136:          # zmm0..15 -> XMASTER (112..127)
        return 112 + (n - 120)
    if 152 <= n < 168:          # ymm0..15 -> XMASTER (112..127)
        return 112 + (n - 152)
    if 200 <= n < 216:          # xmm0..15 -> 144..159
        return 144 + (n - 200)
    if 360 <= n < 376:          # fxmm0l..15l -> 320..335
        return 320 + (n - 360)
    if 392 <= n < 408:          # fxmm0s..15s -> 336..351
        return 336 + (n - 392)
    return n


def _norm_reg(n):
    """Translate a modern build's register number to 17.00's canonical x64 numbering (unmapped -> None)."""
    cfg = ncol_cfg()
    if not cfg or n is None:
        return n
    if cfg.get("reg_norm") == "byname":
        if 1 <= n <= 64:
            return n
        return _byname_map().get(n)
    return _norm_ranges_1938(n)


def _norm_bv(u):
    """Repack a modern [next, base, lo, hi] SparseBitVector node into 17.00's [base, lo, hi, 0] numbering."""
    if not u or len(u) < 4:
        return u
    base, lo, hi = u[1], u[2], u[3]
    m = (lo & 0xffffffff) | ((hi & 0xffffffff) << 32)
    nums = [x for x in (_norm_reg(base + i) for i in range(64) if (m >> i) & 1) if x is not None]
    if not nums:
        return [0, 0, 0, 0]
    nb = nums[0] & ~63
    nm = 0
    for x in nums:
        if nb <= x < nb + 64:
            nm |= 1 << (x - nb)
    return [nb, nm & 0xffffffff, (nm >> 32) & 0xffffffff, 0]


def _norm_1938_reg(n):
    """Compatibility wrapper for PR 38 callers/tests."""
    return _norm_ranges_1938(n) if is_1938() else _norm_reg(n)


def _norm_1938_bv(u):
    """Compatibility wrapper for PR 38 callers/tests."""
    return _norm_bv(u)


def _translate_func_flag_word(val, word):
    """Translate modern FUNC flag bits to 17.00's layout when configured (19.29 only; 19.38 is unverified)."""
    cfg = ncol_cfg()
    if val is None or not cfg or not cfg.get("translate_func_flags"):
        return val
    if word == "e4":
        return (val & ~0x80) | (0x80 if (val & 0x2000) else 0)
    if word == "e8":
        return val & ~0x1000
    return val


def tls(off):
    """NColor's TLS word `off` (an x64-target c2.dll offset, as the docs give them) in the selected build: the words
    from 0xf600 on move with the build table's ncol_state (its first word is maxLive, x64 0xf698)."""
    if off < 0xf600 or off >= 0x10000:
        return off
    m = re.search(r"=t([0-9a-f]+)>0", c2build.hooks("ncol_state", "") or "")
    return off - (0xf698 - int(m.group(1), 16)) if m else off


def avail_regs():
    if is_x86():
        return AVAIL_REGS_X86
    cfg = ncol_cfg()
    return cfg["avail_regs"] if cfg else AVAIL_REGS


def prefwin_regs():
    if is_x86():
        return PREFWIN_REGS_X86
    cfg = ncol_cfg()
    return cfg["prefwin_regs"] if cfg else PREFWIN_REGS


def state_export_specs():
    """The STATE event's --export words after ncol_state: each register's initial availability list, the preference
    windows, the anti-preference sets (x64: TLS+0x119c8 / cc / d0, r12 / rbp, r13 / all three; x86: TLS+0x113cc, ebp)."""
    sp = ["t%x>0>%d*%d" % (tls(0xf65c), 4 * r, NAVAIL) for r in avail_regs()]
    sp += ["t%x>0>%d*%d" % (tls(0xf6a0), 4 * r, NAVAIL) for r in prefwin_regs()]
    if is_modern_x64():
        return sp               # anti-preference sets are static globals in cfg["anti_rva"] (attached in parse_all)
    sp += ["t113cc>0"] if is_x86() else ["t119c8>0", "t119cc>0", "t119d0>0"]
    return sp


def curfunc():
    """The TLS word of the current FUNC (x64-target 0xdccc, x86 0xdcc0: the build table's dll.curfunctls)."""
    return (c2build.get("dll") or {}).get("curfunctls") or "dccc"


def why_specs():
    """Extra entry specs of the candidate hook: the appearance list (tup#s) and the range list (begin, end)."""
    cfg = ncol_cfg()
    if cfg:
        lt, lp = cfg["l_tied"], cfg["l_prefwin"]
        return ["ecx>0x1c*%d:4" % NAPP, "ecx>0x10*%d" % NRNG,
                "ecx>0x%x>8" % lp, "ecx>0x%x>0xc" % lp, "ecx>0x%x>4" % lt,
                "ecx>4>0x48",                                  # anti-preference set (SYM+0x48)
                "ecx", "t%x>0" % tls(0xf640),                  # record and lifetimes array
                "ecx>4"]                                       # SYM
    return ["ecx>0x1c*%d:4" % NAPP, "ecx>0x10*%d" % NRNG,
            "ecx>0x3c>8", "ecx>0x3c>0xc", "ecx>0x38>0x20",   # its own preference window; the tied physreg
            "ecx>4>0x44",                                     # the anti-preference set (TLS+0x119c8 / cc / d0)
            "ecx", "t%x>0" % tls(0xf640),                     # its record and the array: lifetime index (ties)
            "ecx>4"]                                          # its SYM (--il: the root of the IL leaves' symbols)


def absent_hooks():
    """The T25 absent-candidate probes (hooks.regs_cand in the build table; 17.00 only) plus the IL dump at
    dop2_PreLowerGlobalOpts' entry — before GlobalOptimize, where every source local still has operands
    (the references its copy propagation removes are only visible there). None when the table has no regs_cand."""
    rc = c2build.hooks("regs_cand", None)
    if not rc:
        return None
    il = c2build.hooks("il_spec", "")
    if il.startswith("="):
        il = il[1:]
    if il.endswith("%"):
        il += "+"                       # the extended dump: the sN=/dN= notes ('&' = the address is taken)
    return list(rc) + ["@dop2_PreLowerGlobalOpts@4=" + il]


def hooks():
    if "ncol" not in (c2build.get("hooks") or {}):
        b = c2build.name()
        if b.startswith(("19.16", "19.29")):
            sys.exit("c2ncol: build %s has no internal NColor candidate-loop hooks (35 internal ncolor.obj functions "
                     "are static/internal linkage with no public PDB symbols; use `c2trace.py il --c2 %s --at "
                     "@NColor@4,@dop2_CodegenUpdate@4` for pass-level NColor IL diffs)" % (b, c2build.cli_name()))
        sys.exit("c2ncol: the selected c2 build (%s) has no NColor hooks (cl 17.00.61030, 19.29, or 19.38: --c2 17.00, "
                 "17.00-x86, 19.29, or 19.38)" % b)
    return c2build.hooks("ncol", None)


def symtext(name, num, kind):
    """A candidate as the IL dump prints it: the variable's name, else tN (temporaries) / sN."""
    name = (name or "").strip('"')
    if name and name != "?":
        return name
    try:
        k = int(kind, 16) & 0xff
        return ("t%d" if k == 3 else "s%d") % int(num, 16)
    except ValueError:
        return "?"


def unq(v):
    return v.strip('"') if v and v not in ("?",) else "-"


def parse(text):
    """Events -> candidates in processing order: dict(name, prio, first, last, regions=[...], choices=[...])."""
    fns = parse_all(text)
    if not fns:
        return [], [], None
    f = fns[-1] if len(fns) > 1 and not fns[0]["cands"] else fns[0]
    return f["cands"], f["given"], f["state"]


def parse_all(text, fn_flags=False, absent0=None, prio_kind=None):
    """Events -> one record per NColor run: {func, cands, given, state} (state and per-candidate apps / ranges /
    avail only with --why / --export). c2 17.00 compiles functions on worker threads: the log's "# thread N" lines
    say whose events follow, and each thread has its own current function and candidate. absent0: the first kind
    index of the --absent hooks (the leaf walk, the enregister-test passes, the candidate stores, the pre-
    GlobalOptimize IL); their events fire in phase 3, before the function's FN event, so they buffer per thread
    and attach to the record the next FN event opens."""
    fns = []
    ctx = {}            # thread -> {"fn": record, "cur": candidate}
    th = 0
    c2base = 0x10000000 # relocated c2.dll image base from `# c2trace base <hex>` (for static-global RVAs)
    ilrec = {}          # thread -> the record whose STATE event the following T lines (--il) belong to
    pend = {}           # thread -> the phase-3 (pre-NColor) data of the function whose FN event follows
    priopend = {}       # thread -> {L pointer: priority-time first/last/apps/ranges} (NColPrioritizeCandidates)

    def fn_of(t):
        c = ctx.setdefault(t, {"fn": None, "cur": None})
        if c["fn"] is None:
            c["fn"] = dict(func=None, cands=[], given=[], state=None)
            fns.append(c["fn"])
        return c
    hx = lambda x: int(x, 16)
    # '?' = a word the probe could not read (the state probe reads the block arrays past their end): 0
    arr = lambda t: [hx(x) if x != "?" else 0 for x in t.strip("[]").split()]
    for ln in text.splitlines():
        if ln.startswith("# c2trace base "):
            c2base = int(ln.split()[3], 16)
            continue
        if ln.startswith("# thread "):
            th = int(ln.split()[2])
            continue
        if ln.startswith("T ") and th in ilrec:
            r_, key = ilrec[th] if isinstance(ilrec[th], tuple) else (ilrec[th], "il")
            r_.setdefault(key, []).append(ln[2:])
            continue
        if not ln.startswith("E ") or "|" not in ln:
            continue
        ilrec.pop(th, None)
        head, _, rest = ln.partition("|")
        f = head.split()
        kind, v = int(f[3]), c2trace._split(rest)
        if absent0 is not None and kind >= absent0:      # T25: phase-3 events, before the FN event
            k2 = kind - absent0
            p = pend.setdefault(th, {})
            if k2 == 0 and len(v) >= 6:                 # GrgIdentifyCandidates' leaf walk
                p.setdefault("cand", []).append(dict(leaf=hx(v[0]), flags=hx(v[1]), sym=hx(v[2]),
                                                     kw=hx(v[3]), name=unq(v[4]),
                                                     ty=hx(v[5]) if len(v) > 5 else None))
            elif k2 == 1 and len(v) >= 2:               # a leaf TyMdCanEnReg passed
                s = p.setdefault("ctype", [])
                if hx(v[1]) not in s:
                    s.append(hx(v[1]))
            elif k2 == 2 and len(v) >= 2:               # a leaf turned into a candidate (SetKind(1))
                s = p.setdefault("cstore", [])
                if hx(v[1]) not in s:
                    s.append(hx(v[1]))
            elif k2 == 3:                               # the pre-GlobalOptimize IL follows (T lines)
                if v:
                    p["func_pg"] = unq(v[0])
                ilrec[th] = (p, "il_pg")
            continue
        if kind == FN:
            c = ctx.setdefault(th, {"fn": None, "cur": None})
            pd = pend.pop(th, None)
            c["fn"] = dict(func=v[0].strip('"') if v else "?", cands=[], given=[], state=None)
            if pd:
                c["fn"].update(pd)       # this function's phase-3 data, buffered above
            if fn_flags and len(v) > 1 and v[-1] not in ("?", ""):
                c["fn"]["fflags"] = _translate_func_flag_word(hx(v[-1]), "e4")
            c["cur"] = None
            fns.append(c["fn"])
            priopend[th] = {}
            continue
        c = fn_of(th)
        rec, cur = c["fn"], c["cur"]
        if prio_kind is not None and kind == prio_kind:
            g = lambda x: hx(x) if x not in ("?", "") else None
            if len(v) >= 5:
                lp = g(v[0])
                rg = arr(v[4]) if v[4].startswith("[") else []
                if lp is not None:
                    priopend.setdefault(th, {})[lp] = dict(
                        first=g(v[1]), last=g(v[2]),
                        apps=arr(v[3]) if v[3].startswith("[") else [],
                        ranges=[(rg[2 * k], rg[2 * k + 1]) for k in range(len(rg) // 2)])
            continue
        if kind == PRE:
            ilrec[th] = (rec, "il_pre")    # --il: the IL before NColSubsumption (T lines follow)
            continue
        if kind == PERFUNC:                # --il: NColMdPerFuncInit's inputs (PERFUNC_HOOK)
            g = lambda x: hx(x) if x not in ("?", "") else None
            if len(v) >= 4:
                rec["perfunc"] = dict(
                    e4=_translate_func_flag_word(g(v[0]), "e4"),
                    e8=_translate_func_flag_word(g(v[1]), "e8"),
                    rbpscore=g(v[2]),
                    m1073c=g(v[3]),
                )
            continue
        if kind in (COVREG, COVBEST, SEPARATE) and cur is not None:     # --cov
            g = lambda x: hx(x) if x not in ("?", "") else None
            pairs = lambda t: [(x[2 * k], x[2 * k + 1]) for x in [arr(t)] for k in range(len(x) // 2)] \
                if t.startswith("[") else []
            if kind == COVREG and len(v) >= 6:
                cl = [dict(begin=b, end=e, benefit=bn, cost=co, blocks=bl) for (b, e), (bn, co), bl in
                      zip(pairs(v[3]), pairs(v[4]), pairs(v[5]))]
                rg_ = _norm_reg(g(v[1]))
                cur.setdefault("cov", []).append(dict(reg=rg_, score=g(v[0]), best=g(v[2]), clusters=cl))
            elif kind == COVBEST and len(v) >= 6:
                rg_ = _norm_reg(g(v[1]))
                cur.setdefault("covbest", []).append(dict(score=g(v[0]), reg=rg_, begin=g(v[2]), end=g(v[3]),
                                                          benefit=g(v[4]), cost=g(v[5])))
            elif kind == SEPARATE and len(v) >= 4:
                n, w = g(v[0]) or 0, arr(v[3]) if v[3].startswith("[") else []
                cur.setdefault("separate", []).append(dict(n=n, first=g(v[1]), last=g(v[2]),
                                                           ranges=[w[6 * k:6 * k + 6] for k in range(min(n, len(w) // 6))]))
            continue
        if kind in (MINKEPT, MINREST) and cur is not None and cur.get("separate"):   # --cov: the kept / rest lists
            w = arr(v[0]) if v and v[0].startswith("[") else []
            cur["separate"][-1]["kept" if kind == MINKEPT else "rest"] = [w[2 * k:2 * k + 2] for k in range(len(w) // 2)]
            continue
        if DPA_TRY <= kind <= DPA_A and cur is not None:                # --dpa
            g = lambda x: hx(x) if x not in ("?", "") else None
            tag = ("try", "cover", "C", "B", "A")[kind - DPA_TRY]
            vals = [g(x) for x in v]
            if is_modern_x64() and vals:
                vals[0] = _norm_reg(vals[0])
            cur.setdefault("dpa", []).append([tag] + vals)
            continue
        if kind == REGSET:                 # --il: a REGSET leaf's registers (NColBuildInfo, before il_pre)
            if len(v) >= 4 and v[2].startswith("[") and v[3].startswith("["):
                lo, hi = arr(v[2]), arr(v[3])
                regs = []
                for k in range(min(len(lo), len(hi)) // 2):
                    base, m = lo[2 * k], lo[2 * k + 1] | hi[2 * k] << 32
                    regs += [base + i for i in range(64) if m >> i & 1]
                if is_modern_x64():
                    regs = [q for q in map(_norm_reg, regs) if q is not None]
                rec.setdefault("regsets", []).append(dict(tup=v[0], n=hx(v[1]), regs=regs))
            continue
        if kind == CAND:
            cur = dict(name=symtext(v[0], v[1], v[2]), prio=int(v[3], 16) if v[3] != "?" else None,
                       first=hx(v[4]), last=hx(v[5]), regions=[], choices=[], final=None)
            if len(v) >= 8 and v[6].startswith("["):
                cur["apps"] = arr(v[6])
                rg = arr(v[7])
                cur["ranges"] = [(rg[2 * k], rg[2 * k + 1]) for k in range(len(rg) // 2)]
                if len(v) >= 11:
                    cfg = ncol_cfg()
                    g = lambda x: int(x, 16) if x not in ("?", "") else None
                    cur["prefwin"] = (g(v[8]), g(v[9])) if g(v[8]) is not None else None
                    cur["tied"] = _norm_reg(g(v[10]))
                    cur["anti"] = g(v[11]) if len(v) > 11 else None
                    if len(v) > 13 and g(v[12]) is not None and g(v[13]):
                        cur["index"] = (g(v[12]) - g(v[13])) // (cfg["l_stride"] if cfg else 0x5c)
                    if len(v) > 14 and g(v[14]) is not None:
                        cur["sym"] = g(v[14])
            if len(v) > 12 and v[12] not in ("?", ""):
                pd = (priopend.get(th) or {}).get(hx(v[12]))
                if pd:
                    cur["prio_input"] = pd
            rec["cands"].append(cur)
            c["cur"] = cur
        elif kind == PREF and cur is not None:
            x = arr(v[0]) if v and v[0].startswith("[") else []
            if is_modern_x64():
                pairs_ = [(kr, x[2 * k + 1]) for k in range(len(x) // 2)
                          for kr in (_norm_reg(x[2 * k]),) if kr is not None]
            else:
                pairs_ = [(x[2 * k], x[2 * k + 1]) for k in range(len(x) // 2)]
            cur.setdefault("prefs", []).append(pairs_)
            if len(v) > 1 and v[1] != "?":
                cur.setdefault("anti_r", []).append(hx(v[1]))
            if len(v) > 2 and v[2].startswith("["):
                u = [int(x, 16) if x != "?" else 0 for x in v[2].strip("[]").split()]
                cur.setdefault("useable", []).append(_norm_bv(u) if is_modern_x64() else u)
        elif kind == FIRST and cur is not None:
            cur["choices"].append(unq(v[0]))
        elif kind == STORE and cur is not None:
            cur["regions"].append(dict(reg=unq(v[0]), first=hx(v[1]), last=hx(v[2]), benefit=v[3]))
        elif kind == STATE:
            cfg = ncol_cfg()
            raw_info = arr(v[4])
            if cfg:
                bdw = cfg["block_dwords"]
                # Pack blockInfo (depth at dword bdw - 2) into 17.00's 13-dword layout (depth at dword 11).
                nb = len(raw_info) // bdw
                info = [0] * (13 * nb)
                for b in range(nb):
                    info[b * 13 + 11] = raw_info[b * bdw + (bdw - 2)]
            else:
                info = raw_info
            st = dict(maxlive=hx(v[0]), ntup=hx(v[1]), live=arr(v[2]), blk=arr(v[3]), info=info, speed=hx(v[5]))
            ar, pr, nanti = avail_regs(), prefwin_regs(), (0 if cfg else (1 if is_x86() else 3))
            if len(v) >= 6 + len(ar):
                st["avail"], st["prefwin"] = {}, {}
                for r, t in zip(ar, v[6:6 + len(ar)]):
                    x = arr(t) if t.startswith("[") else []
                    kr = _norm_reg(r)
                    if kr is not None:
                        st["avail"][kr] = [(x[2 * k], x[2 * k + 1]) for k in range(len(x) // 2)]
                        if len(st["avail"][kr]) >= NAVAIL:      # a list cut short gives ncolsim a wrong start
                            sys.stderr.write("c2ncol: register %s's availability list has %d or more nodes, only %d "
                                             "are exported (NAVAIL): ncolsim replays this function wrongly\n" % (
                                                 kr, NAVAIL, NAVAIL))
                np_ = 6 + len(ar)
                for r, t in zip(pr, v[np_:np_ + len(pr)]):
                    x = arr(t) if t.startswith("[") else []
                    kr = _norm_reg(r)
                    if kr is None:
                        continue
                    vals = [(x[2 * k], x[2 * k + 1]) for k in range(len(x) // 2)]
                    if vals or kr not in st["prefwin"]:
                        st["prefwin"][kr] = vals
                na = np_ + len(pr)
                if cfg:
                    st["anti"] = [c2base + rva for rva in cfg["anti_rva"]]
                elif len(v) >= na + nanti:
                    st["anti"] = [hx(x) if x != "?" else None for x in v[na:na + nanti]]
            elif len(v) == 7 and v[6].startswith("["):
                x = arr(v[6])
                st["rbp_avail"] = [(x[2 * k], x[2 * k + 1]) for k in range(len(x) // 2)]
            rec["state"] = st
            ilrec[th] = rec       # --il: the IL as NColDoLiveness numbered it follows (T lines)
        elif kind == GIVEBACK:
            rec["given"].append(unq(v[0]))
        elif kind == REWRITE:
            nm = symtext(v[0], v[1], v[2])
            for x in reversed(rec["cands"]):
                if x["name"] == nm:
                    x["final"] = [unq(y) for y in v[3:]]
                    break
    return fns


def prio_terms(c, st):
    """The global-priority formula of NColPrioritizeCandidates (docs/c2/ncolor.md 2) from the traced liveness:
    [(block, appearances, term)], total. None when the candidate is local or the state is missing."""
    pi = c.get("prio_input") or c
    if not st or not pi.get("ranges"):
        return None
    blk = lambda t: st["blk"][t] if t < len(st["blk"]) else None
    if blk(pi["first"]) is not None and blk(pi["first"]) == blk(pi["last"]):
        return None
    depth = lambda b: st["info"][b * 13 + 11] if (b * 13 + 11) < len(st["info"]) else 0
    terms, total = [], 0
    apps, cur = pi.get("apps") or [], 0
    for lo, hi in pi["ranges"]:
        b0, b1 = blk(lo), blk(hi)
        if b0 is None or b1 is None:
            return None
        for b in range(b0, b1 + 1):
            sh = 2 * depth(b) if st["speed"] else 0
            live = st["live"][b] if b < len(st["live"]) else 0
            if cur < len(apps) and blk(apps[cur]) == b:
                k = 0
                while cur < len(apps) and blk(apps[cur]) == b:
                    k += 1
                    cur += 1
                t = ((st["maxlive"] + 4) - live) * k * 8 << sh
            else:
                k, t = 0, -(live << sh)
            terms.append((b, k, live, depth(b), t))
            total += t
    return terms, total


KIND = {3: "temp", 4: "local", 5: "param", 0xd: "imm"}
_DOLLAR = re.compile(r"\$\d+$")
_IL17 = re.compile(r"(?<![\w?@$])([A-Za-z_$][\w$]*):[0-9a-fA-F]+")
_TMP17 = re.compile(r"^(?:[stk]|pas)\d+$")   # t/k<N> temps and immediates, pas<N>: the extended dump's
                                             # per-side PAS annotation (17.00); a user local with one of
                                             # these exact names is filtered from the early scan too


def basename(nm):
    """The leaf / pre-IL name form of a candidate's base: NColor names its lifetimes p$1 (the enter-load and
    replacement syms take the next SSR slot of the name), the phase-3 leaf walk and the pre-IL say p."""
    return _DOLLAR.sub("", nm or "")


def absent_rows(rec):
    """[(name, kind, reason)] for every local and parameter with no row in the NColor candidate table
    (T25 --absent): from GrgIdentifyCandidates' leaf walk (the identify-time refusals: the volatile flag,
    the enregister test, the kind gate; and the candidates it made that NColor never saw) and the IL at
    dop2_PreLowerGlobalOpts' entry (the references GlobalOptimize removed, with their def sites and the
    value's carrier). The join key is the base name: the leaf/pre-IL names are bare, NColor's carry $N."""
    rows = {}                      # base name -> the row's NColor name (p$1)
    for c in rec.get("cands") or []:
        rows.setdefault(basename(c["name"]), c["name"])
    leaves, lorder = {}, []
    for lf in rec.get("cand") or []:
        e = leaves.get(lf["sym"])
        if e is None:
            e = leaves[lf["sym"]] = dict(sym=lf["sym"], name=lf["name"], kw=lf["kw"], flags=[], ty=lf.get("ty"))
            lorder.append(lf["sym"])
        e["flags"].append(lf["flags"])
    ctype = set(rec.get("ctype") or [])
    cstore = set(rec.get("cstore") or [])
    # the pre-GlobalOptimize IL: every named operand, per side (dst = a def), with the & notes ('s0=&':
    # that operand's ADDRESS is what flows — the address-taken family the leaf walk never sees)
    src = {}
    for ln in rec.get("il_pg") or []:
        if not ln.startswith("I "):
            continue
        head, _, ops = ln.partition("|")
        hf = head.split()
        if len(hf) < 4:
            continue
        op, line = hf[2], hf[3]
        dst, _, srct = ops.partition("<-")
        dtoks, stoks = dst.split(), srct.split()
        addrof = set()
        for side, idx in re.findall(r"([sd])(\d+)=&", ops):
            toks = stoks if side == "s" else dtoks
            if int(idx) < len(toks):
                addrof.update(basename(m.group(1)) for m in _IL17.finditer(toks[int(idx)]))
        call = "call" in op.lower()
        for side, toks in ((0, dtoks), (1, stoks)):
            for i, tok in enumerate(toks):
                for m in _IL17.finditer(tok):
                    nm = m.group(1)
                    if nm.startswith("__") or _TMP17.match(nm) or (call and side == 1 and i == 0):
                        continue                     # compiler names, temps/immediates, the call target
                    e = src.setdefault(nm, dict(defs=[], uses=0, addrs=0, dsts=set(), rhs=set()))
                    if side == 0:
                        e["defs"].append((line, op))
                        e["rhs"].update(basename(x.group(1)) for x in (_IL17.search(t) for t in stoks) if x)
                    else:
                        e["uses"] += 1
                        if nm in addrof:
                            e["addrs"] += 1
                    e["dsts"].update(basename(x.group(1)) for x in (_IL17.search(t) for t in dtoks) if x)

    def carrier(nm):
        """The candidate(s) the value lives in: the RHS of its defs and the dsts of its uses, that have
        rows (found's `found = p` def, head's `p = head` use). None, the name, or a short list."""
        e = src.get(nm)
        if not e:
            return None
        got = {}
        for nm2 in (e["rhs"] | e["dsts"]):
            if nm2 in rows and nm2 != basename(nm):
                got[nm2] = got.get(nm2, 0) + 1
        if not got or len(got) > 3:
            return None
        return ", ".join(rows[k] for k in sorted(got, key=got.get, reverse=True))
    out, seen = [], set()

    def emit(nm, kd, why):
        key = basename(nm)
        if key in seen or key in rows:
            return
        seen.add(key)
        out.append((nm, kd, why))

    lnames = {}
    for sym in lorder:
        lnames.setdefault(basename(leaves[sym]["name"]), leaves[sym])
    for nm, e in lnames.items():
        k = e["kw"] & 0xff
        if e["sym"] in cstore:
            why = ("a register candidate before NColor whose references NColor never saw (NColCanon's "
                   "replacement syms, or a copy into it was coalesced)")
            c = carrier(nm)
            if c:
                why += "; its value lives in %s" % c
        elif any(f & ((ncol_cfg() or {}).get("vol_flag", 0x100)) for f in e["flags"]):
            vf = (ncol_cfg() or {}).get("vol_flag", 0x100)
            why = "volatile (leaf flag 0x%x): GrgIdentifyCandidates leaves it in memory" % vf
        elif e["sym"] not in ctype:
            why = "its type is not enregisterable (TyMdCanEnReg refused it)"
        elif k == 0xa:
            why = "the candidate test refused it (sym kind 0xa)"
        else:
            why = "the optimizer gates refused it (TLS+0x123f4, or global optimisation is off)"
        emit(nm, KIND.get(k, "kind %d" % k), why)
    for nm, e in src.items():
        if basename(nm) in lnames:
            continue
        if e["addrs"]:
            why = ("only its address is used (&%s, or an aggregate whose fields are separate locals): "
                   "it lives in memory" % nm)
        else:
            why = ("every reference was removed before GrgIdentifyCandidates, by GlobalOptimize (copy or "
                   "constant propagation, CSE, dead stores)")
            if e["defs"]:
                why += " (defs at +%s; %d use(s) also removed)" % (", +".join(d[0] for d in e["defs"]), e["uses"])
            c = carrier(nm)
            why += "; its value lives in %s" % c if c else \
                ": its value lives in the values it was copied into"
            if e["defs"]:
                shifted = any(d[1].upper() in ("OPSHR", "OPSHL") for d in e["defs"])
                divided = any(d[1].upper() == "OPDIV" for d in e["defs"])
                if shifted or divided:
                    # 24 Nov 2026 (an x64 library function): a shift/divide whose single use was the
                    # zero-test is the mask fold (`test reg,-2/-4`) or the sdiv idiom; the original's bare
                    # `sub; sar 1; jne` needs a zero-code use to keep the idiom's sar.
                    why += ("; a removed %s whose only use was the compare is the mask fold (test reg,-2/-4) "
                            "or the sdiv idiom (cdq;sub;sar): to reproduce a bare `sub; sar 1; jne`, keep the "
                            "pointer-difference idiom and add a zero-code use - `__assume(v >= 0)` on a named "
                            "local of the difference (library L0550)"
                            % ("shift" if shifted else "division"))
        emit(nm, "?", why)
    return out


_REG_FAM_MAP = {
    "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
    "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
    "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
    "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
    "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
    "rbp": "rbp", "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "rsp": "rsp", "esp": "rsp", "sp": "rsp", "spl": "rsp",
}


def _reg_fam(name):
    """Normalize x64 sub-register name (`ebx`, `ebp`, `r15d`) to its full register family (`rbx`, `rbp`, `r15`)."""
    s = (name or "").lower()
    if s in _REG_FAM_MAP:
        return _REG_FAM_MAP[s]
    m = re.fullmatch(r"(r(?:[89]|1[0-5]))[dwb]?", s)
    if m:
        return m.group(1)
    m = re.fullmatch(r"[yz]mm(\d+)", s)
    if m:
        return "xmm" + m.group(1)
    return s


def report(cands, given, state=None, absent=None):
    out = []
    given_fams = {_reg_fam(g) for g in (given or ())}
    w = max([len(c["name"]) for c in cands] + [9])
    for i, c in enumerate(cands):
        regs = ", ".join("%s %x..%x" % (r["reg"], r["first"], r["last"]) for r in c["regions"]) or "(no register)"
        notes = []
        ch = [x for x in c["choices"] if x != "-"]
        if c["regions"] and ch and ch[0] != c["regions"][0]["reg"]:
            notes.append("first choice %s" % ch[0])
        if len(c["regions"]) > 1:
            notes.append("split")
        gb = [r["reg"] for r in c["regions"] if _reg_fam(r["reg"]) in given_fams]
        if gb:
            notes.append("given back by NColPostspill (not in %s)" % ", ".join(dict.fromkeys(gb)))
        priority = ncoldiff.signed(c["prio"])
        out.append("%3d  %-*s  prio %-8s  %4x..%-4x -> %s%s" % (
            i, w, c["name"], "%d" % priority if priority is not None else "?", c["first"], c["last"], regs,
            "  ; " + ", ".join(notes) if notes else ""))
        if state is not None and "apps" in c:
            pt = prio_terms(c, state)
            if pt is None:
                pi = c.get("prio_input") or c
                blk = state.get("blk") or []
                f_idx, l_idx = pi.get("first"), pi.get("last")
                is_local = (
                    isinstance(f_idx, int) and isinstance(l_idx, int)
                    and 0 <= f_idx < len(blk) and 0 <= l_idx < len(blk)
                    and blk[f_idx] == blk[l_idx]
                )
                if is_local:
                    out.append("       local: prio = %d tuples - length %d" % (state["ntup"], l_idx - f_idx))
                else:
                    out.append("       priority breakdown unavailable")
            else:
                out.append("       global: " + "  ".join(
                    "B%d:%s%+d" % (b, "%dx(%d-%d)" % (k, state["maxlive"] + 4, live) if k else "live%d" % live, t)
                    + ("<<%d" % (2 * d) if d and state["speed"] else "") for b, k, live, d, t in pt[0])
                    + "  = %d%s" % (pt[1], "" if pt[1] == priority else "  (traced %s: model off)" % priority))
    if absent:
        out.append("  not in the table (locals and parameters with no NColor row):")
        w2 = max([len(nm) for nm, _, _ in absent] + [5])
        for nm, kd, why in absent:
            out.append("    %-*s  %-5s  %s" % (w2, nm, kd, why))
    if given:
        out.append("given back by NColPostspill: %s" % ", ".join(given))
    if state is not None:
        if not is_x86():
            rbp_fp = False
            rbp_av = state["rbp_avail"] if "rbp_avail" in state else (state.get("avail") or {}).get(6)
            if rbp_av == []:
                rbp_fp = True
            else:
                # In NColor's useable bitvectors, integer base-0 words drop bit 6 (rbp) when rbp is the frame pointer.
                int_u = [u for c in cands for u in (c.get("useable") or [])
                         if len(u) >= 3 and u[0] == 0 and (u[1] & 0x0E)]
                if int_u and all(not (u[1] & (1 << 6)) for u in int_u):
                    rbp_fp = True
            if rbp_fp:
                out.append("rbp: frame pointer (reserved, unavailable for allocation)")
        out.append("max live %d (+4 = the per-appearance base); live per block: %s" % (
            state["maxlive"], " ".join("B%d:%d" % (b, n) for b, n in enumerate(state["live"][:max(state["blk"][:state["ntup"]] or [0]) + 1]))))
    return "\n".join(out) + "\n"


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(prog="c2ncol.py", usage=__doc__)
    ap.add_argument("src")
    ap.add_argument("--func")
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--why", action="store_true", help="appearances per block and the priority formula per candidate")
    ap.add_argument("--absent", action="store_true",
                    help="also report every local and parameter with no NColor row, and why (T25: GrgIdentifyCandidates' "
                         "leaf walk + the IL before GlobalOptimize; needs hooks.regs_cand: 17.00)")
    ap.add_argument("--export", help="JSON of every function's NColor run (candidates, liveness, initial "
                    "availability): rasim's input; --func optional (empty: all functions)")
    ap.add_argument("--il", action="store_true", help="with --export: also the IL after prioritization, with raw "
                    "words (T R: branch targets) and each leaf's symbol (T S: root, size, offset), the IL at "
                    "NColSubsumption's entry and every REGSET leaf's registers (the calls' clobber sets), for ncolsim's "
                    "trace-free inputs (docs/c2/ncolor.md 11, 12)")
    ap.add_argument("--cov", action="store_true", help="with --export --il: NColBestCoverage's scores and clusters per "
                    "register, its new bests and the ranges NColSeparateProcessedRegion keeps (candidates get cov, "
                    "covbest, separate: the pieces, kept and rest; docs/c2/ncolor.md 4.4, 4.5)")
    ap.add_argument("--dpa", action="store_true", help="with --export --il --cov: NColDeterminePhysregAvail's order "
                    "loop per region (candidates get dpa: [event, register ..]; docs/c2/ncolor.md 4.3)")
    ap.add_argument("--keep")
    argv, cl = c2trace.split_cl(argv)
    a = ap.parse_args(argv)
    if not a.func and not a.export:
        sys.exit("c2ncol: --func is required (or --export)")
    if is_x86() and (a.absent or a.cov or a.dpa):
        sys.exit("c2ncol: --absent, --cov and --dpa are x64 only (their probes sit inside NColor's x64-target code); "
                 "on 17.00-x86 --why, --export and --export --il work")
    hk = list(hooks())
    absent0 = None
    prio_kind = None
    if a.why or a.export or a.absent:
        cfg = ncol_cfg()
        hk[CAND] += "," + ",".join(why_specs())
        st = c2build.hooks("ncol_state", None) % dict(nblk=NBLK, ntup=NTUP,
                                                      ninfo=(cfg["block_dwords"] if cfg else 13) * NBLK)
        if a.export:
            st += "," + ",".join(state_export_specs())     # availability, preference windows, anti sets
            if a.il:          # the whole tuple stream (NColDoLiveness numbers every tuple from 1), raw words
                st += ",t%s>0>8>0>0x1c%%" % curfunc()
                os.environ.setdefault("C2TRACE_ILRAW", str(cfg["ilraw"]) if cfg else "12")
                os.environ.setdefault("C2TRACE_ILSYMW", "11")    # each leaf's symbol: +0xc root, +0x24 / +0x28
                os.environ.setdefault("C2TRACE_ILPAS", "28")
        hk.append(st)
        hk.append(c2build.hooks("ncol_fn", None) + ((cfg["fn_flags"] if cfg else FN_FLAGS) if a.export and a.il else ""))
        hk.append(c2build.hooks("ncol_pref", None))
        if a.export and a.il and (c2build.name() == "17.00.61030-x64" or cfg):
            if cfg:
                hk += [cfg["pre_hook"], cfg["regset_hook"], cfg["perfunc_hook"]]
                if a.cov or a.dpa:
                    hk += [cfg["covreg_hook"], cfg["covbest_hook"], cfg["separate_hook"],
                           cfg["minkept_hook"], cfg["minrest_hook"]]
                if a.dpa:
                    hk += cfg["dpa_hooks"]
                if cfg.get("prio_hook"):
                    prio_kind = len(hk)
                    hk.append(cfg["prio_hook"])
            else:
                hk.append(PRE_HOOK)
                hk.append(REGSET_HOOK)
                hk.append(PERFUNC_HOOK)
                if a.cov or a.dpa:
                    hk += [COVREG_HOOK, COVBEST_HOOK, SEPARATE_HOOK, MINKEPT_HOOK, MINREST_HOOK]
                if a.dpa:
                    hk += DPA_HOOKS
        if cfg and cfg.get("prio_hook") and prio_kind is None:
            prio_kind = len(hk)
            hk.append(cfg["prio_hook"])
        if a.absent:                       # T25: the leaf walk, the enregister-test passes, the candidate
            ah = absent_hooks()            # stores, and the pre-GlobalOptimize IL — appended last (after
            if ah is None:                 # the --il/--cov/--dpa hooks, whose kind indexes are constants)
                sys.exit("c2ncol: --absent needs hooks.regs_cand in the build table (17.00)")
            absent0 = len(hk)
            hk += ah
            if c2build.name() == "17.00.61030-x64":
                hk.append(PRE_HOOK)
                hk.append(REGSET_HOOK)
                hk.append(PERFUNC_HOOK)
                if a.cov or a.dpa:
                    hk += [COVREG_HOOK, COVBEST_HOOK, SEPARATE_HOOK, MINKEPT_HOOK, MINREST_HOOK]
                if a.dpa:
                    hk += DPA_HOOKS
    img, hk, rc, out, text = c2trace.run_trace(a.src, hk, cl or ["/O2"], keep=a.keep,
                                               func=a.func if a.func else (False if a.export else None))
    if rc:
        sys.stdout.write(out)
        return rc
    if a.raw:
        sys.stdout.write(text)
        return 0
    if a.export:
        import json
        fns = [f for f in parse_all(text, fn_flags=a.il, absent0=absent0, prio_kind=prio_kind) if f["cands"]]
        if a.il:
            if is_modern_x64():
                import ncolil
                reg_alias = ncolil.canonical_reg_alias((c2build.get("regnames") or {}).values())
                for f in fns:
                    for key in ("il", "il_pre"):
                        if f.get(key):
                            f[key] = ncolil.normalize_phys_regs(
                                ncolil.normalize_raw_il(f[key], c2build.name()), reg_alias)
            for f in fns:                     # the REGSET probe ran: a function without an event has no such leaf
                f.setdefault("regsets", [])
        if a.absent:
            for f in fns:                     # T25: the absent candidates ride along in the export
                f["absent"] = absent_rows(f)
        json.dump(dict(c2=c2build.name(), src=os.path.basename(a.src), functions=fns), open(a.export, "w"))
        print("%d functions, %d candidates -> %s" % (len(fns), sum(len(f["cands"]) for f in fns), a.export))
        return 0
    fns = parse_all(text, absent0=absent0, prio_kind=prio_kind)
    if not fns:
        sys.exit("c2ncol: no NColor events for %s (wrong --func, or the function was not optimized)" % a.func)
    f = fns[-1] if len(fns) > 1 and not fns[0]["cands"] else fns[0]
    cands, given, state = f["cands"], f["given"], f["state"]
    if not cands:
        sys.exit("c2ncol: no NColor events for %s (wrong --func, or the function was not optimized)" % a.func)
    sys.stdout.write(report(cands, given, state, absent=absent_rows(f) if a.absent else None))
    return 0


if __name__ == "__main__":
    sys.exit(c2trace.pipe_safe(main, sys.argv[1:]))
