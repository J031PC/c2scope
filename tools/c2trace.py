#!/usr/bin/env python3
"""Trace c2.dll's own functions during a real compile.  Doc: docs/c2/tracer.md

usage: c2trace.py install                      build c2trace.dll and patch the traced toolchain copy's c2.dll
       c2trace.py ltcgcfg OUT                   a trace config with only the c2force `conv` hook (T41), for /LTCG links
       c2trace.py il <src> --func S [--at P,P] [--grep RE | --count RE] [-- <cl args>]   IL dump at passes (c2il.py)
       c2trace.py il <src> --func S --diff PASS_A,PASS_B [-- <cl args>]   what the passes between A and B changed
       c2trace.py merges <src> --func S [--pairs] [-- <cl args>]   every tail/head merge and why each pair stopped
                                     (also `il --merges`; tools/c2merges.py)
       c2trace.py scratch <src> --func S [--why] [--color] [-- <cl args>]   scratch-register picks -> listing offsets, and
                                     which registers are Color's instead (C rows); --why: why each pick (c2scratch.py)
       c2trace.py regs <src> [--func S] [--why a,b] [-- <cl args>]   register-allocation report (tools/c2regs.py)
       c2trace.py slots <src> --func S [--what EDIT..] [--orig ORIG.s [--diff]] [--search] [-- <cl args>]   stack-slot packing:
                                     colours, elements, replay model, what-if (tools/c2slots.py)
       c2trace.py loopheads <src> --func S [--orig ORIG.s] [--search] [-- <cl args>]   why each loop head has (or
                                     lacks) its alignment pad: the loop-head flag's history, AlignmentWins, the
                                     original's pads (offset or flag), loop spellings (tools/c2loops.py)
       c2trace.py regmap <src> --func S --asm-vs ORIG.s --asm-func DEC [-- <cl args>]   which register each variable
                                     should have, read off the original's code (tools/regmap.py)
       c2trace.py [options] <src.c> [-- <extra cl args>]
  -H, --hook NAME[+0xOFF][=SPEC,SPEC..][/xSPEC,..]   hook a c2 function by PDB name (@Color@4) or VA (hex);
                                     SPECs are logged at entry, /x... ones at exit (see SPEC below). Repeatable.
                                     With +0xOFF (or a VA inside a function) it is a probe on that instruction:
                                     logged each time it is reached, sN = words at the current esp, no exit.
  --exit                             also log returns of every hook (eax/edx + exit specs)
  --max N                            stop logging after N events
  --raw                              print the raw log, not the decoded one
  --keep DIR                         keep cfg/log/obj/asm in DIR (default: a temp dir)
  --func S                           log only while function S is compiled (default: $C2TRACE_FUNC, else all)
  --unit SPEC | --f3pack DIR         (every tool) SRC is a candidate: compile the unit SPEC composes around it
                                     (tools/unitcompose.py; tracer.md "Composed units")
  default hooks (no -H): @Color@4 and @Spillcosts@12 with a few stack words
SPEC := base {'>' off | '~' table} ['#' n | '$']   base = eax..edi | sN (entry stack word N; s0 = return address, s1 =
        first stack arg) | aN (same word, saved at entry: usable in exit specs) | gHEX (a c2 VA, e.g. a global);
        '>off' loads dword [v+off]; '~T' loads dword [T + 4*v] (T a c2 VA in hex: index a table);
        '#n' logs n dwords at v; '$' logs the C string at v.
        Examples: s1  s1>0x10  ecx#8  a2#4  g10d123ac>0>0>4$ (name of the function being compiled)
                  a1>0x10>0x1c~10cec7b8$ (at ChoosePhysReg exit: name of the register it picked)
Compile flags default to /O2; extra cl args after '--' are appended (e.g. -- /Ox /Oy-).

The traced toolchain is work/toolchain/vs2005-trace (copy of work/toolchain/vs2005); only its VC/Bin/c2.dll is
patched (entry point -> 45-byte cave that LoadLibraryA's c2trace.dll) and VC/Bin/c2trace.dll is added. The helper
DLL reads %C2TRACE_CFG% and writes 5-byte JMP detours into c2's .text in memory; without C2TRACE_CFG it is inert,
so the traced copy compiles exactly like the original.
"""
import argparse, hashlib, os, re, shutil, struct, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import time
import c2build                # takes --c2 BUILD out of sys.argv; C2_BUILD selects a non-default c2 (port-1310.md)
import unitcompose            # --unit SPEC / --f3pack DIR: SRC is a candidate, composed into its unit (tracer.md)
unitcompose.take_argv()


def _argv_func(argv):
    """The tool's own --func value (before any `--`), or None: the default of the tracer's function filter."""
    end = argv.index("--") if "--" in argv else len(argv)
    for k in range(1, end):
        if argv[k] == "--func" and k + 1 < end:
            return argv[k + 1]
        if argv[k].startswith("--func="):
            return argv[k][len("--func="):]
    return None


ARGV_FUNC = _argv_func(sys.argv)   # every tool that imports c2trace logs only its --func's compile by default
from image import Image, ROOT
import ccache, fecache, msvc

TRACE = os.path.join(ROOT, "work", "toolchain", "vs2005-trace")
TBIN = c2build.tcpath(TRACE, "VC", "Bin")
ORIG_C2 = os.path.join(ROOT, "Bin", "c2.dll")
CAVE_RVA = 0x1D7BB0          # .text slack: VirtualSize ends at RVA 0x1d7bab, raw data at 0x1d8000
TEXT_HDR_VSIZE = 0x1D6BAB
ENTRY_RVA = 0x1D706D         # __DllMainCRTStartup@12
IAT_LOADLIBRARYA = 0x1D8028  # KERNEL32!LoadLibraryA IAT slot (RVA)
FILE_DELTA, NSEC = 0, 5     # .text RVA - file offset; number of sections (build tables may override: patch)
LOADLIB_W = False
LOADLIB_EXW = False
NAME_RVA = 0                # the DLL name's RVA when it is not after the cave's code (build table patch.name_rva)
DEFAULT_HOOKS = ["@Color@4=s1,s2", "@Spillcosts@12=s1,s2,s3"]
# c2force (docs/c2/c2force.md, ticket T32): where ChoosePhysReg's pick is final in each build. `at` is the instruction
# after the pick loop, before `gr.color = &RegSym[best]` is written; `gr` is where the web being coloured is there,
# `best` every place that holds the pick (all are written; the first is read); `regavail` is _regAvail[9]. Another
# build: its table's "force" entry. 14.00.50727.762: 10b14e1a, the loop's join (best in ebx and [esp+0x10]).
FORCE14 = {"reg": {"at": "10b14e1a", "gr": "s8", "best": ["ebx", "s4"], "regavail": "10d0f9f0"}}
# c2force slots (T32 M2): ColorStackElements' exit (after FixOffsetsForEbpAdj: the listing's offsets), and the globals
# force_slot reads: elements, num2sym, LiveOnDef, colours, colour count, FUNC; FUNC offsets of the alignment cap,
# the flags word (alloca mask, GS-copies mask), the no-home byte and the cookie SSR; the overlay list. 14.00: 10beb703.
FORCE14["slot"] = {"at": "10beb703", "nelem": "10d0faac", "num2sym": "10d0faa4", "lod": "10d0faa0", "colours": "10d0fa9c",
                   "ncolours": "10d0fa98", "func": "10d0d700", "cap": "48", "flags": "ac", "alloca": "100",
                   "nohome": "52", "cookie": "5c", "gscopy": "1", "overlays": "10d0dd38",
                   # colour order / width: the offset loop's join after the sort (step in [esp+0x2c]), the parameter count
                   "colour": "10beb38d", "nparams": "10d0faa8", "step": "s11",
                   # colour membership (csplit / cjoin): colorElemental after `push ecx; mov eax, [_numOfParameters]`
                   # (the slots probe's bytes): where the element SYM, the return address and the parameter count are
                   "elem": {"at": "10beb766", "sym": "s2", "ret": "s1", "npar": "eax"}}
# c2force schedule (T32 M4): `pick` is SchSelectInstrs where its node (edi) passed the unit / busy / est tests, before the
# ready-list unlink; `region` a point in SchSchedGraph after the region's entry / exit nodes are stored (globals
# `entry`, `exit`); `ready` the ready-list head; DAGNODE offsets of the lexical index, the unit and the flags byte.
FORCE14["sched"] = {"pick": "10c72378", "region": "10c720f6", "ready": "10d0fb78", "entry": "10d0fb5c", "exit": "10d0fb58",
                    "lex": "3a", "unit": "3e", "fl": "40",
                    # x87 picks (T35 M3c): SchmdBadForFPSch 10c60150 (edi = node; only its _preSched branch), _Speed,
                    # the unit in esi, busy 10d0f810 (ebx = max(busy[unit], 0))
                    "bad": "10c60150", "badkind": "0", "speed": "10d0d71c", "last": "0", "unitloc": "esi",
                    "busy": "10d0f810", "busyloc": "ebx", "busyloc2": "-"}
# c2force cross-block placement (docs/c2/c2force.md "Flow"): per point [address, ret N of a skippable function entry or
# -1, three locations]: FgDoCommonTailMerge's entry (J1, J2), the walk's end (the match count), the size rule (size +
# credit, _Speed), FgCodeMotion's copy test (size, limit, the jmp), and the entries of FgCanMoveCode (two tuples),
# FgTryHeadMerge (the jcc), FgDoCommonHeadMerge (two jumps), FgTryTailMerge (the jmp), FgCrossJumpRemove (the jmp).
FORCE14["flow"] = {"tail": ["10b307e0", -1, "ecx", "edx", "-"], "walk": ["10b30a1f", -1, "s9", "-", "-"], "size": ["10b30b6a", -1, "ebp", "ebx", "-"], "copy": ["10b31866", -1, "edi", "eax", "s4"], "move": ["10b319b0", 4, "eax", "edi", "-"], "jcchead": ["10b2eb00", 16, "s1", "-", "-"], "dohead": ["10b31050", 8, "s1", "s2", "-"], "ftail": ["10b2e1b0", 12, "s1", "-", "-"], "cross": ["10b2e700", 4, "s1", "-", "-"], "cv": ["10b526e0", 8, "s1", "s2", "-"], "cantcse": ["10b518f0", 0, "esi", "-", "-"]}
# T40 M1: GoptFindCopyValue (the use instruction, the leaf; 0 = no copy value: the leaf is not propagated) and
# GoptCantCse (the tuple, in esi on 14.00's LTCG convention; 1 = not CSE'd: GoptCommonSubExpression keeps the
# recomputation, c2's own path for a tuple with side effects) as skippable entries
# c2force operand swaps (T35 M3a): OptLeftWeightTree after the sorted operand list is stored (node+0x28; `tup` where
# the node is), before `call OptHashNode`; 14.00 joins the unsorted path there, so `pre` (the sort path's `push
# comparator`) marks a sort: 10bb6637 / 10bb6628 (node in ebp).
FORCE14["swap"] = {"at": "10bb6637", "tup": "ebp", "pre": "10bb6628", "fpcls": "5000"}
# c2force spill: SpillObvious' look at one web (`mov edx, [gr+0x24]; cmp edx, 2`, gr in `web`), after Spillcosts
# computed its benefit and before the nrefs test. 14.00: 10b115b2.
FORCE14["spill"] = {"at": "10b115b2", "web": "eax"}
# c2force fpreg on 14.00 / 15.00 (docs/c2/c2force.md "x87" (d)): x87 values are Color's class 1, so the
# point is the spill point (`at` the same), only for class 1: `cls` where the class Color is colouring is at that point
# (14.00: s3, the ebx SpillObvious pushed first, Color's class counter; 15.00: ebp-4, its saved ebx, which Color holds
# as &_NewGlobregs[class]: `clsbase` the table, so class = (value - clsbase) / 4; 0: the value is the class)
FORCE14["fpreg"] = {"at": "10b115b2", "web": "eax", "cls": "s3", "clsbase": "0"}
# c2force scratch picks: RegAssign's preference test (regalloc.md 6.3), `tmp` / `leaf` where the temp's SYM and the
# operand leaf are there; the globals force_scratch reads. 14.00: 10bda895 (`mov eax, [ebp+0x30]`).
FORCE14["scratch"] = {"at": "10bda895", "tmp": "ebp", "leaf": "s10", "regmap": "10d0fd10", "regavail": "10d0f9f0",
                      "conflicts": "10d0fba0", "regsym": "10d09f70", "next": "10d0f854", "list": "10d0cfd0"}
SCRATCH_KEYS = ("tmp", "leaf", "regmap", "regavail", "conflicts", "regsym", "next", "list")
SCHED_KEYS = ("ready", "entry", "exit", "lex", "unit", "fl")
# x87 picks (T35 M3c): SchmdBadForFPSch, its call kind (1: 13.10's ecx / edx / eax / push; 0: edi = node), _Speed, the
# last-issued global 13.10 passes it (0 elsewhere), where SchSelectInstrs holds the pick's unit, the busy table (12-byte
# rows) and where it holds max(busy[unit], 0) ("-": a second copy not kept)
SCHED2_KEYS = ("bad", "badkind", "speed", "last", "unitloc", "busy", "busyloc", "busyloc2")
SLOT_KEYS = ("nelem", "num2sym", "lod", "colours", "ncolours", "func", "cap", "flags", "alloca", "nohome", "cookie",
             "gscopy", "overlays")
# x64 (17.00, kind "stackpack"): `this` (StackPack) where the point has it, TLS offsets of FUNC / the overlay list / the
# no-home switch / MOD, MOD's /GS byte, FUNC offsets (cap, cookie SSR, flags, GS-copies mask, the param-shadow byte),
# StackPack offsets, the SYM fields (ssr kind tnum toff size acode fl6) and the overlay node's next
SLOT64_KEYS = ("this", "tfunc", "tovl", "tnohome", "tmod", "modgs", "cap", "cookie", "flags", "gscopy", "shadow",
               "nelem", "lod", "colours", "ncolours", "nparams", "num2sym", "sssr", "skind", "stnum", "stoff", "ssize",
               "sacode", "sfl6", "nnext")


def force_point(kind="reg"):
    """The build's c2force decision point for `kind` (dict: at, gr, best, regavail), or None if not ported."""
    t = c2build.get("force") if c2build.table() else FORCE14
    return (t or {}).get(kind)


# the flow points' numbers in c2trace.dll (force_flow)
FLOW_POINTS = (("tail", 1), ("walk", 2), ("size", 3), ("copy", 4), ("move", 5), ("jcchead", 6), ("dohead", 7),
               ("ftail", 8), ("cross", 9), ("cv", 10), ("cantcse", 11), ("copylim", 12), ("cseat", 13), ("pull", 14),
               ("noret", 15))
# c2force inline decisions (docs/c2/c2force.md "Inline"): the points' numbers in c2trace.dll (force_inline). Table key
# force.inline: top (Inline's entry), sict (ShouldInlineCallTuple's entry), icgd (InlCallGraphDecision's entry), cc
# (ConsiderCandidate's entry), cand (where SICT has the CANDIDATES), node / nfl (the callee SYM's call-graph node and
# flags offsets: the node is ready when bit 1 of the flags is set and bit 4 clear). 14.00.50727.762 (inline.obj):
FORCE14["inline"] = {"top": "10b69110", "sict": "10b69e90", "icgd": "10b6a040", "cc": "10b69860", "cand": "edi",
                     "node": "88", "nfl": "50"}
# cl 17.00 (inline.obj, x86_amd64): SICT takes the CANDIDATES in ecx and has another layout (layout: the call tuple's
# callee leaf, its kind, the SYM; the other leaf's chain; the depth's and limit's stack words), and the optional point
# nodeat (5): a probe after SICT's depth tests where nodeloc holds the call-graph node it goes on with (0: the IL-size
# path), which classifies a `yes` refusal (c2force.md "Inline decisions", x64)
INLINE_POINTS = (("top", 1), ("sict", 2), ("icgd", 3), ("cc", 4), ("nodeat", 5))
# c2force callee conventions (T41, docs/c2/c2force.md "Callee conventions"): MscRemoveDeadArguments' entry (14.00,
# misc.obj; f is its stack argument), where the knob writes the callee SSRs' register map and dead-parameter mask
FORCE14["conv"] = {"entry": "10b98da0", "end": "10b23a50"}   # end: EncProcessSymbols' entry (records put back
# before the function's symbols are encoded: it reads the callee records, and +0xb4 is not a register map to it)
# c2force frame alignment `pad` (docs/c2/c2force.md "Frame alignment"; 14.00 and 15.00 have `pad` only): points 3 to 7
# [VA, the FUNC's register (point 7: the SYM's)]: Lower after its node test, StkSetStackAlignment after it stored 4,
# MdmInsertEntryExit at its run-time-aligned test, MdmFixFrameAlignment at its node test (eax: the node), and
# MdmDetermineDoubleAlignAndFpo where it reads the node before the weighing; MdmFixFrameAlignment (s: __stdcall), the
# global "8-byte data" (g: a global VA), and the layout: FUNC's stack alignment, frame size, run-time-aligned byte and
# bit, flags word and has-a-call bit; SYM's node; the node's flags, padded bit, relies bit (c2trace.dll's fframel);
# func7: where point 7 finds the FUNC (a register, or sHEX: the dword at esp+HEX); dda: what the weighing after point 7
# reads, for the report's "c2's own" (score slots A,B,C: sHEX at esp, eHEX at ebp; the speed word G+O; the global H)
FORCE14["frame"] = {"points": [["10c3e6b3", "esi"], ["10bed0ca", "edx"], ["10c54027", "esi"], ["10c540cf", "edi"],
                               ["10c585f9", "esi"]],
                    "fix": "10c54070", "conv": "s", "data": "g10d0f870", "func7": "s3c",
                    "dda": "s20,s1c,s10|10d195cc+454|10d0dd9c",
                    "layout": ["48", "74", "52", "1", "ac", "800", "88", "b3", "200000", "100000"],
                    "onoff": {"entry": "10c57f80", "join": ["10c5404a", "esi"], "undo": ["10c53eb8", "edi", "ecx"],
                              "aflags": "b0", "abit": "80", "lalign": "20000000", "oy": "10d0d70c",
                              "gates": ["10d0d708", "!10d07a24", "10d0d71c"]}}
# frame `on` / `off` (onoff): MdmDetermineDoubleAlignAndFpo's entry (point 8; the FUNC is its stack argument), the
# join after MdmInsertEntryExit's MdmFixFrameAlignment call (point 9) [VA, the FUNC's register], its test of the node's
# hint before it takes the alignment away from a function without locals (point 10) [VA, the SYM's register, the
# node's register], the FUNC's second flags word and its aligned bit (0x180 is set there for `and esp, -8`), the
# first word's over-aligned-locals bit, the /Oy global and the three speed gates the routine tests before it weighs
# (! = must be 0)


def force_file(force=None):
    """The directive file c2trace.dll reads (env C2FORCE), or None. With C2FORCE_MORE (a second directive file:
    c2force's cross-block placement lines, docs/c2/c2force.md "Flow") the two are joined, C2FORCE's lines first, into
    one file named by its content, so every compile of a c2force run (the derive's too) gets those lines. `force` (a
    path, or False for none) is used instead of env C2FORCE: a caller that compiles from several threads (c2force's
    parallel trials) passes its file here rather than through the shared environment."""
    p = os.environ.get("C2FORCE") if force is None else (force or None)
    m = os.environ.get("C2FORCE_MORE")
    if m and os.path.isfile(m):
        import hashlib
        text = (open(p, errors="replace").read() if p else "").rstrip("\n") + "\n" + open(m, errors="replace").read()
        path = os.path.join(tempfile.gettempdir(), "c2force_more_%s.txt" % hashlib.sha256(text.encode()).hexdigest()[:16])
        if not os.path.exists(path):
            with open(path + ".%d" % os.getpid(), "w") as f:
                f.write(text)
            os.replace(path + ".%d" % os.getpid(), path)
        return path
    return os.path.abspath(p) if p else None
if c2build.table():           # another c2 build: its own toolchain copies and cave addresses (tools/c2builds/*.json)
    TRACE = c2build.toolchain(True)
    TBIN = c2build.tcpath(TRACE, "VC", "Bin")
    ORIG_C2 = c2build.orig_c2()
    CAVE_RVA, TEXT_HDR_VSIZE, ENTRY_RVA, IAT_LOADLIBRARYA = (int(c2build.get("patch")[k], 16) for k in (
        "cave_rva", "text_vsize", "entry_rva", "iat_loadlibrarya"))
    # optional: .text RVA minus file offset (0 when the file is section-aligned like 14.00), section count
    FILE_DELTA, NSEC = int(c2build.get("patch").get("file_delta", "0"), 16), int(c2build.get("patch").get("nsec", 5))
    LOADLIB_W = c2build.get("patch").get("loadlib") == "w"   # the IAT slot is LoadLibraryW (cl 17.00)
    NAME_RVA = int(c2build.get("patch").get("name_rva", "0"), 16)
    LOADLIB_EXW = c2build.get("patch").get("loadlib") == "exw"   # LoadLibraryExW (the Xbox 360 cross c2)
    DEFAULT_HOOKS = c2build.hooks("default", DEFAULT_HOOKS)

# c2trace.dll: C, compiled for Windows and loaded into c2.dll by install()
DLL_SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "c2trace_dll.c"), newline="", encoding="utf-8").read()

def cave(dll="c2trace.dll"):
    """The entry-point cave: LoadLibrary(dll) once at process attach, then c2's own entry. `dll` (c2trace.dll, or
    tools/c2count.py's c2count.dll) must be 11 characters, so the 0x40 bytes the patch checks hold it."""
    assert len(dll) == 11
    c = CAVE_RVA
    ex = LOADLIB_EXW                       # LoadLibraryExW(name, 0, 0): two more pushes (the Xbox 360 c2 imports no
    n = 0x21 + (4 if ex else 0)            # other loader); n = the cave's code length, the string follows it
    code = bytes.fromhex("837c240801") + b"\x75" + bytes([n - 0xc]) + bytes.fromhex("60" "e800000000" "5b")
    if ex:
        code += bytes.fromhex("6a00" "6a00")                                # push 0 (dwFlags); push 0 (hFile)
    code += b"\x8d\x83" + struct.pack("<i", (NAME_RVA or c + n) - (c + 0xd))  # lea eax,[ebx+str]
    code += b"\x50"                                                         # push eax
    code += b"\xff\x93" + struct.pack("<i", IAT_LOADLIBRARYA - (c + 0xd))   # call [ebx+IAT]
    code += b"\x61"                                                         # popad
    code += b"\xe9" + struct.pack("<i", ENTRY_RVA - (c + n))                # jmp original entry
    assert len(code) == n
    if NAME_RVA:                                           # the name lives elsewhere (patch.name_rva): code only
        return code
    if LOADLIB_W or ex:
        out = code + (dll + "\0").encode("utf-16-le")   # 0x21 + 24 / 0x25 + 24: inside the 0x40 the patch checks
        assert len(out) <= 0x40
        return out
    return code + (dll + "\0").encode()


def patch_c2(data, dll="c2trace.dll"):
    data = bytearray(data)
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    opt = lfanew + 24
    nsec = struct.unpack_from("<H", data, lfanew + 6)[0]
    shdr = opt + struct.unpack_from("<H", data, lfanew + 20)[0]
    assert data[shdr:shdr + 5] == b".text" and nsec == NSEC
    assert struct.unpack_from("<I", data, opt + 16)[0] == ENTRY_RVA, "c2.dll is not the pristine %s build" % (
        c2build.get("version", "50727.762"))
    assert struct.unpack_from("<I", data, shdr + 8)[0] == TEXT_HDR_VSIZE
    co = CAVE_RVA - FILE_DELTA                                             # 14.00 .text: file offset == RVA
    cv = cave(dll)
    room = 0x40 if not NAME_RVA else len(cv)
    assert data[co:co + room] == bytes(room)
    data[co:co + len(cv)] = cv
    struct.pack_into("<I", data, opt + 16, CAVE_RVA)                       # AddressOfEntryPoint
    struct.pack_into("<I", data, shdr + 8, CAVE_RVA + room - 0x1000)       # .text VirtualSize covers the cave
    if NAME_RVA:
        # the DLL name in another section's file-backed slack (17.00.50727 RTM: .text has 0x24 bytes past its
        # VirtualSize, the code alone fits; a .text grown on disk made c2 fail with an internal error)
        name = (dll + "\0").encode("utf-16-le") if LOADLIB_W or LOADLIB_EXW else (dll + "\0").encode()
        for k in range(nsec):
            h = shdr + 40 * k
            vs, va, rs, rp = struct.unpack_from("<IIII", data, h + 8)
            if va <= NAME_RVA and NAME_RVA + len(name) <= va + rs:
                fo = rp + NAME_RVA - va
                assert data[fo:fo + len(name)] == bytes(len(name)), "patch.name_rva is not free"
                data[fo:fo + len(name)] = name
                if NAME_RVA + len(name) > va + vs:
                    struct.pack_into("<I", data, h + 8, NAME_RVA + len(name) - va)   # VirtualSize covers it
                break
        else:
            raise AssertionError("patch.name_rva %x is in no section's raw data" % NAME_RVA)
    import pefile
    pe = pefile.PE(data=bytes(data), fast_load=True)
    struct.pack_into("<I", data, opt + 64, pe.generate_checksum())
    return bytes(data)


LOGCAP_RC = 0xc2          # c2trace.dll ended the compile at its log size cap (C2TRACE_MAXLOG_MB): `# log cap reached`


def _log_ended(log):
    """True when the trace log ends with the DLL's `# end seq N` line (written at c2's process detach)."""
    try:
        with open(log, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 4096))
            return b"# end seq " in f.read()
    except OSError:
        return False


def _replace(path, data):
    """Write a file by rename, so a compile that has the old one mapped (another agent's, under wine) keeps it."""
    tmp = path + ".new%d" % os.getpid()
    open(tmp, "wb").write(data)
    os.replace(tmp, path)


def dll_builder():
    """(build, toolchain root) whose cl compiles c2trace.dll. The table's dll_build is a build or a list of them in
    order of preference: the first one set up here is used (17.00: its own x86 cl, else 14.00's); none: this build."""
    db = c2build.get("dll_build")
    def root(b):
        r = c2build.ALIASES.get(b, b)
        return os.path.join(ROOT, "work", "toolchain", "vs2005") if r == c2build.DEFAULT else c2build.toolchain(False, r)
    if not db:
        return None, root(c2build.name())
    for b in ([db] if isinstance(db, str) else db):
        if os.path.isfile(c2build.tcpath(root(b), "VC", "Bin", "cl.exe")):
            return b, root(b)
    if _vcvars32_bat():                   # fallback: no listed build is set up, but the host has a Visual Studio x86 cl
        return "vcvars32", None
    sys.exit("c2trace.dll is compiled by cl %s, and none is set up here (tools/c2build.py setup --c2 BUILD)" %
             " or ".join([db] if isinstance(db, str) else db))


def kernel32_lib(root, cl, env, d):
    """None when the toolchain has kernel32.lib. Else (Visual C++ 2012 from the ISO, no Windows SDK) an import
    library made here, kept as <root>/c2trace-kernel32.lib: link once without it, take every stdcall symbol the
    linker misses (DLL_SRC's and the static CRT's kernel32 functions), `lib /DEF` them, then mark each import
    record "undecorate" (lib names a DEF's `Sleep@4` import "Sleep@4"; Windows exports "Sleep")."""
    lib = c2build.tcpath(root, "SDK", "Lib")
    if os.path.isdir(lib) and any(f.lower() == "kernel32.lib" for f in os.listdir(lib)):
        return None
    out_lib = os.path.join(root, "c2trace-kernel32.lib")
    if os.path.isfile(out_lib):
        return out_lib
    rc, out = run_tool(cl + ["/link", "/NODEFAULTLIB:kernel32.lib"], trace=False, extra_env=env)
    syms = sorted(set(re.findall(r"unresolved external symbol (?:__imp_)?_(\w+@\d+)", out)))
    if not syms:
        sys.exit("no kernel32.lib in %s, and the linker names no missing function:\n%s" % (lib, out))
    dfile = os.path.join(d, "kernel32.def")
    open(dfile, "w").write("LIBRARY kernel32.dll\nEXPORTS\n" + "".join("  %s\n" % x for x in syms))
    tmp = os.path.join(d, "kernel32.lib")
    # link /LIB: the x86 bin/ that MSVC-2012-Decomp's setup unpacks has no lib.exe
    rc, out = run_tool(["--tool", "link", "/LIB", "/nologo", "/MACHINE:X86", "/DEF:" + dfile, "/OUT:" + tmp], trace=False,
                       extra_env=env)
    if rc or not os.path.isfile(tmp):
        sys.exit("lib /DEF for kernel32.lib failed:\n" + out)
    b = bytearray(open(tmp, "rb").read())
    i = 8                                      # "!<arch>\n", then 60-byte member headers
    while i + 60 <= len(b):
        size, m = int(b[i + 48:i + 58].decode().strip()), i + 60
        if b[m:m + 4] == b"\0\0\xff\xff":          # a short import record: name type in bits 2-4 of the word at +18
            w = int.from_bytes(b[m + 18:m + 20], "little")
            b[m + 18:m + 20] = ((w & ~(7 << 2)) | (3 << 2)).to_bytes(2, "little")
        i = m + size + (size & 1)
    _replace(out_lib, bytes(b))
    print("made %s: %d kernel32 functions (no Windows SDK here)" % (os.path.relpath(out_lib, ROOT), len(syms)))
    return out_lib


DLL_KEPT = {"bt"}      # c2trace.dll's variables that live as long as the process; every other one is reset per file


def check_statics(obj):
    """[(section, name)] of c2trace.obj's variables outside .c2td / .c2tb (what batch_enter copies back for each file of a
    process) that are not in DLL_KEPT: such a variable would carry one file's state into the next. None when the
    compiler that built it is too old for the sections (13.00, VC6: the DLL has no `batch` there)."""
    b = open(obj, "rb").read()
    nsec, _, st, ns, oh = struct.unpack_from("<HIIIH", b, 2)
    strs = st + 18 * ns

    def text(o):
        if b[o:o + 4] != b"\0\0\0\0":
            return b[o:o + 8].rstrip(b"\0").decode("latin-1")
        p = strs + struct.unpack_from("<I", b, o + 4)[0]
        return b[p:b.index(b"\0", p)].decode("latin-1")
    secs = [text(20 + oh + 40 * k) for k in range(nsec)]
    flags = [struct.unpack_from("<I", b, 20 + oh + 40 * k + 36)[0] for k in range(nsec)]
    if ".c2tb" not in secs:
        return None
    out, i = [], 0
    while i < ns:
        o = st + 18 * i
        val, sec, _ty, cl, aux = struct.unpack_from("<IhHBB", b, o + 8)
        name = text(o)
        i += 1 + aux
        if sec == 0 and cl == 2 and val:                               # a common variable: the linker puts it in .bss
            out.append(("common", name))
        if sec <= 0 or not flags[sec - 1] & 0x80000000 or secs[sec - 1] in (".c2td", ".c2tb") or name == secs[sec - 1]:
            continue                                                   # (0x80000000: a writable section)
        if name.lstrip("_") not in DLL_KEPT:
            out.append((secs[sec - 1], name))
    return out


def install():
    if not os.path.isdir(TRACE):
        sys.exit("missing %s: cp -RL work/toolchain/vs2005 work/toolchain/vs2005-trace" % TRACE)
    orig = open(ORIG_C2, "rb").read()
    if c2build.table() and c2build.sha256(ORIG_C2) != c2build.get("c2_sha256"):
        sys.exit("%s is not c2.dll %s" % (ORIG_C2, c2build.get("version")))
    _replace(os.path.join(TBIN, "c2.dll"), patch_c2(orig))
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        src = os.path.join(d, "c2trace.c")
        open(src, "w").write(DLL_SRC)
        db, root = dll_builder()              # a cross compiler (17.00 x64) builds c2trace.dll with an x86 cl
        if db == "vcvars32":                  # none set up (no 14.00 / 15.00 x86 cl): the host's Visual Studio x86 cl
            _host_dll(src, d)
            return _installed()
        env = {"C2_BUILD": db} if db else None
        cl = ["/nologo", "/O2", "/MT", "/LD", "/W2", src, "/Fo" + os.path.join(d, "c2trace.obj"),
              "/Fe" + os.path.join(d, "c2trace.dll")]
        inc = c2build.tcpath(root, "SDK", "Include")
        if not any(os.path.isfile(c2build.tcpath(inc, *w)) for w in (("windows.h",), ("um", "windows.h"))):
            cl.insert(1, "/DC2T_NOSDK")       # VC++ 2012 from the ISO alone: DLL_SRC declares what it uses
        k32 = kernel32_lib(root, cl, env, d)
        if k32:
            cl += ["/link", "/NODEFAULTLIB:kernel32.lib", k32]
        rc, out = run_tool(cl, trace=False, extra_env=env)
        if rc:
            sys.exit(out)
        bad = check_statics(os.path.join(d, "c2trace.obj"))
        if bad:
            sys.exit("c2trace.dll: variables outside the sections that are reset for each file (docs/c2/c2force.md "
                     "\"Several files in one process\"): %s" % ", ".join("%s in %s" % (n, x) for x, n in bad))
        _replace(os.path.join(TBIN, "c2trace.dll"), open(os.path.join(d, "c2trace.dll"), "rb").read())
    _installed()


def _build_x86(cl):
    """(rc, output) of the cl that builds c2trace.dll (install): for fecache's nofe.dll."""
    db, _root = dll_builder()
    return (1, "") if db == "vcvars32" else run_tool(cl, trace=False, extra_env={"C2_BUILD": db} if db else None)


def _vcvars32_bat():
    """The host Visual Studio's vcvars32.bat (Windows only): C2TRACE_VCVARS32, else vswhere's latest install with the VC
    tools. None when there is none."""
    bat = os.environ.get("C2TRACE_VCVARS32")
    if not bat and os.name == "nt":
        vsw = os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Microsoft Visual Studio",
                           "Installer", "vswhere.exe")
        p = subprocess.run([vsw, "-latest", "-products", "*", "-requires",
                            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"],
                           capture_output=True, text=True) if os.path.isfile(vsw) else None
        inst = p.stdout.strip().splitlines()[0] if p and p.stdout.strip() else ""
        bat = os.path.join(inst, "VC", "Auxiliary", "Build", "vcvars32.bat") if inst else None
    return bat if bat and os.path.isfile(bat) else None


def _host_dll(src, d):
    """c2trace.dll built by the host's x86 cl through vcvars32.bat (the dll_builder fallback)."""
    script = os.path.join(d, "build.cmd")
    open(script, "w").write('@call "%s" >nul\r\ncl /nologo /O2 /MT /LD /W2 "%s" /Fo"%s" /Fe"%s"\r\n' % (
        _vcvars32_bat(), src, os.path.join(d, "c2trace.obj"), os.path.join(d, "c2trace.dll")))
    p = subprocess.run(["cmd", "/c", script], capture_output=True, text=True, errors="replace", cwd=d)
    if p.returncode or not os.path.isfile(os.path.join(d, "c2trace.dll")):
        sys.exit(p.stdout + p.stderr)
    _replace(os.path.join(TBIN, "c2trace.dll"), open(os.path.join(d, "c2trace.dll"), "rb").read())


def _installed():
    print("patched %s (entry -> cave at rva %x), built %s" % (os.path.join(TBIN, "c2.dll"), CAVE_RVA,
                                                             os.path.join(TBIN, "c2trace.dll")))
    # local to this checkout (work/ is never shared): e.g. copy the new DLLs to a compile server. Per checkout, not
    # per user: another checkout (c2scope next to this repo) must not run this one's deploy.
    hook = os.path.join(ROOT, "work", "c2trace-post-install")
    if os.path.isfile(hook):
        cmd = open(hook).read().strip()
        if cmd:
            print("running %s: %s" % (hook, cmd))
            subprocess.run(cmd, shell=True, cwd=ROOT)


_FAST = {}
_FAST_LOCK = __import__("threading").Lock()


def _fast_cl(root):
    """(cl.exe, environment) of toolchain `root` as tools/msvc.py would run it, built once per process: a separate
    msvc module instance with TC set to `root`. None off Windows (Wine needs msvc.py's prefix handling) or when the
    toolchain has no cl.exe. A peer session, 2026-12-05: msvc.py's Python start per traced compile was most of a short
    compile's time (the f4c.py -> msvc11.py chain: 1.03 s against 0.42 s cl.exe straight)."""
    with _FAST_LOCK:
        if root not in _FAST:
            res = None
            try:
                if msvc.NATIVE and not os.environ.get("C2TRACE_NO_FAST"):     # 1: the msvc.py route
                    import importlib.util
                    spec = importlib.util.spec_from_file_location("msvc_fast_%d" % len(_FAST),
                                                                  os.path.join(ROOT, "tools", "msvc.py"))
                    m = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(m)
                    m.TC, m.BUILD = m.Path(root), None
                    cl = m.tc("VC/Bin/cl.exe")
                    if cl.is_file():
                        res = (str(cl), m.env())
            except Exception:                          # noqa: BLE001
                res = None
            _FAST[root] = res
        return _FAST[root]


def run_tool(args, trace=True, extra_env=None, timeout=None):
    """(exit status, output) of a tool of the (traced) toolchain. timeout: seconds, then it is killed with what it
    started and subprocess.TimeoutExpired raised."""
    fast = _fast_cl(TRACE) if trace and not (args[:1] and (args[0] == "--tool" or args[0].lower() in msvc.TOOLS)) \
        else None
    if fast:                                           # cl.exe straight (what msvc.py would start), no Python start
        e = dict(fast[1])
        e["VS8_ROOT"] = TRACE
        e.update(extra_env or {})
        p = subprocess.run([fast[0]] + list(args), env=e, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).decode("latin-1")
    e = os.environ.copy()
    if trace:
        e["VS8_ROOT"] = TRACE
    e.update(extra_env or {})
    cmd = [sys.executable, os.path.join(ROOT, "tools", "msvc.py")] + args
    if timeout is None or os.name == "nt":
        p = subprocess.run(cmd, env=e, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                           timeout=timeout)
        return p.returncode, p.stdout + p.stderr
    with subprocess.Popen(cmd, env=e, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          errors="replace", start_new_session=True) as p:
        try:
            out, err = p.communicate(timeout=timeout)
        except BaseException:
            os.killpg(p.pid, 9)                        # msvc.py and the cl it waits for (the wine keeper has its own)
            p.wait()
            raise
    return p.returncode, out + err


def run_pch(args, remote=True):
    """A /Yc compile (rwsweep's and c2force's precompiled header): on the compile server when `remote` and it takes it
    (the client ships the headers and brings the .pch back, stamped as the server's, so the /Yu compiles that follow
    go there too: docs/c2/remote.md "Precompiled headers"), else here under wine. A /Yu compile that is forced
    (c2force) always runs here, so its header is made with remote=False. -> (rc, text)."""
    # opt-in (C2TRACE_PCH_REMOTE=1): a header made on the server records the stage's header paths, so a /Yu compile
    # that then falls back to wine (server busy, a header missed) cannot use it; with the server taking every job it works
    if remote and os.environ.get("C2TRACE_PCH_REMOTE") == "1" and os.environ.get("MSVC_REMOTE") != "0" and \
            os.environ.get("C2TRACE_REMOTE") != "0":
        r = msvc.run_remote(args) if hasattr(msvc, "run_remote") else None     # (not in a release copy)
        if r is not None and r[0] == 0:
            return r
    return run_tool(args)       # (msvc.py sends it to a compile server that is up, else it is made here)


# Compile servers on a Windows machine, used for every traced compile when one is reachable. The clients come from
# C2TRACE_REMOTE (one path; "0" turns remote compiles off) or from the local file ~/.config/c2trace-remote: one client
# per line, tried in order, each optionally followed by the build prefixes it serves (`/path/client.py 13.10`).
# A client takes cl's arguments, MB_RC_TC (the traced compiler directory's name), MB_RC_TRACE_CFG and MB_RC_TRACE_LOG,
# and exits with cl's status, 75 (busy) or 76 (cannot compile this here). No client configured: compile locally.
def _remote_clients():
    path = os.path.expanduser("~/.config/c2trace-remote")
    out = []
    try:
        for line in open(path):
            parts = line.split()
            if parts and not parts[0].startswith("#"):
                out.append((os.path.expanduser(parts[0]), parts[1:]))
    except OSError:
        pass
    return out


REMOTE_CLIENTS = _remote_clients()
REMOTE_DEFAULT = REMOTE_CLIENTS[0][0] if REMOTE_CLIENTS else ""


def remote_configured():
    """Is a compile server configured (and not turned off with C2TRACE_REMOTE=0)? Tools that refuse to fall back to
    wine (effectmine, icount) refuse only then: with no server configured, every traced compile is local anyway."""
    v = os.environ.get("C2TRACE_REMOTE")
    if v == "0":
        return False
    return bool(v) or bool(REMOTE_CLIENTS)


def local_refused():
    """Would a traced compile that the compile server did not take be refused here rather than run under wine?
    icount and effectmine (and tools that import it) refuse while a server is configured, unless local compiles were
    asked for: --allow-local (any tool: c2build takes it from the command line) = EFFECTMINE_ALLOW_LOCAL=1, C2S_OFF=1,
    or C2TRACE_REMOTE=0 (no server tried at all). The release never refuses: local wine is its normal path."""
    if os.environ.get("EFFECTMINE_ALLOW_LOCAL") != "1" and os.environ.get("C2S_OFF") != "1":
        return remote_configured()
    return False


def run_remote(args, cfg, log):
    """The traced compile on a Windows machine instead of under wine, or None to compile here (see REMOTE_CLIENTS).
    The client ships the source, the headers it reaches and the hook list, and writes the listing, object and trace
    log back to the paths asked for."""
    if os.environ.get("C2TRACE_REMOTE") == "0":
        return None
    if any(a in ("/Zi", "/ZI", "/Z7") for a in args) or any(a[:3].upper() == "/GL" for a in args):
        return None                                    # /GL objects belong to the local link (c2ltcg)
    pch = next((a for a in args if a[:3] in ("/Fp", "-Fp")), None) if any(a[:3] in ("/Yu", "-Yu") for a in args) else None
    plain = [a for a in args if a[:3] not in ("/Yu", "-Yu", "/Fp", "-Fp")]
    if pch in _PCH_LOCAL:           # a header the server refused before: the whole unit there, not a wine compile here
        args, pch = plain, None
    clients = [(os.environ["C2TRACE_REMOTE"], [])] if os.environ.get("C2TRACE_REMOTE") else REMOTE_CLIENTS
    for client, builds in clients:
        if not os.path.isfile(client) or (builds and not any(c2build.name().startswith(b) for b in builds)):
            continue
        r = _run_remote_client(client, args, cfg, log)
        if pch and (r is None or r[0] and PCH_REFUSED.search(r[1])):   # (None: the client would not ship it)
            _PCH_LOCAL.add(pch)                        # a header the cl there cannot use (made here, or its source
            if os.path.exists(log):                    # is gone there): the whole unit there instead
                os.remove(log)
            r = _run_remote_client(client, plain, cfg, log)
        if r is not None:
            return r
    return None


def _run_remote_client(client, args, cfg, log):
    # not msvc.winpath: it resolves symlinks, and the client tells a toolchain header (already on the server) from a
    # file to ship by the path as written
    # A path that already has a drive (`/IZ:\...`, as a caller that runs cl under wine itself spells it) is passed as
    # written: abspath would glue it under the cwd (Z:\cwd\Z:\...) and the client then misses the directory.
    wp = lambda q: q if re.match(r"[A-Za-z]:[\\/]", q) else "Z:" + os.path.abspath(q).replace("/", "\\")
    w = []
    for a in args:
        if a[:3] in ("/Fd", "-Fd"):
            continue                                   # only /Zi writes a PDB, and /Zi compiles stay here
        if a[:2] in ("/I", "-I") and len(a) > 2 and a[2] != "{":
            a = "/I" + wp(a[2:])
        elif a[:3] in ("/Fa", "/Fo", "/Fp") and len(a) > 3:
            a = a[:3] + wp(a[3:])
        elif a[:1] not in "/-" or os.path.isfile(a):   # a source: an absolute path here starts with "/" like an option
            a = wp(a)
        if a[:2] == "/E" and a not in ("/E", "/EP"):
            a = "-" + a[1:]                            # the client reads every /E... as "preprocess": -EHsc is the same option
        w.append(a)
    e = dict(os.environ, MB_RC_TC=os.path.basename(TRACE), MB_RC_TRACE_CFG=cfg, MB_RC_TRACE_LOG=log)
    for attempt in range(40):                          # 75: every slot there is taken (or a connect timed out); wait, a
        p = subprocess.run([sys.executable, client] + w, env=e, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           errors="replace")           # compile there is far cheaper than one more wine process here
        if p.returncode != 75:
            break
        time.sleep(0.5 + 0.1 * attempt)
    if p.returncode in (75, 76) or (not os.path.exists(log) and p.returncode == 0):
        if os.environ.get("C2TRACE_REMOTE_DEBUG"):
            sys.stderr.write("c2trace: remote compile declined (%d), compiling here\n%s" % (
                p.returncode, (p.stdout + p.stderr)[-1500:]))
        return None
    if not _REMOTE_SAID:
        _REMOTE_SAID.append(1)
        sys.stderr.write("c2trace: traced compiles run on the remote compile server (%s); C2TRACE_REMOTE=0 keeps "
                         "them local\n" % os.path.basename(client))
    return p.returncode, p.stdout + p.stderr


_REMOTE_SAID = []
_PCH_LOCAL = set()         # /Fp options a compile server refused: those compiles go there without the header
PCH_REFUSED = msvc.PCH_REFUSED
_FPDUMP_SAID = []
# traced compiles run_trace started in this process: "compiles" (cl ran), "cached" (a ccache hit), "seconds" (both):
# a long-running tool's progress line (c2force's derive) reads them
STATS = {"compiles": 0, "cached": 0, "seconds": 0.0}


def steal_len(img, va):
    """Whole prologue instructions (>= 5 bytes) to move into the trampoline: (length, [(len, kind, cc, target)]).
    Relative jcc/jmp/call are re-encoded by the DLL (kind 1/2/3); anything else that is eip-relative is refused."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    n, ins = 0, []
    for i in md.disasm(img.read(va, 32), va):
        op = i.bytes
        imm = i.operands[0].imm if i.operands and i.operands[0].type == capstone.x86.X86_OP_IMM else None
        if i.group(capstone.CS_GRP_RET) or i.group(capstone.CS_GRP_INT) or (
                (i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL)) and imm is None) or \
                i.mnemonic in ("jecxz", "jcxz", "loop", "loope", "loopne"):
            raise SystemExit("%08x: cannot displace %s %s from the hooked prologue" % (i.address, i.mnemonic, i.op_str))
        if i.group(capstone.CS_GRP_CALL):
            kind, cc = 3, 0
        elif i.mnemonic == "jmp":
            kind, cc = 2, 0
        elif i.group(capstone.CS_GRP_JUMP):
            kind, cc = 1, (op[0] - 0x70) if 0x70 <= op[0] <= 0x7f else (op[1] - 0x80)
        else:
            kind, cc = 0, 0
        ins.append((i.size, kind, cc, (imm - img.base) if kind else 0))
        n += i.size
        if n >= 5 or kind == 2:
            break
    if n < 5:
        raise SystemExit("%08x: function too short to hook" % va)
    row = containing(img, va)
    if row:  # nothing in the function may branch into the moved bytes
        if row["va"] + row["size"] < va + n:
            raise SystemExit("%08x: the 5-byte detour would run past the end of %s" % (va, row["symbol"]))
        for i in md.disasm(img.read(row["va"], row["size"]), row["va"]):
            if i.group(capstone.CS_GRP_JUMP) and i.operands and i.operands[0].type == capstone.x86.X86_OP_IMM:
                if va < i.operands[0].imm < va + n:
                    raise SystemExit("%08x branches into the hooked prologue of %08x" % (i.address, va))
    return n, ins


def containing(img, va):
    import bisect
    k = bisect.bisect_right(img.starts, va) - 1
    r = img.by_va[img.starts[k]] if k >= 0 else None
    if c2build.table() and not (r and va < r["va"] + r["size"]) and img.base + 0x1000 <= va < img.base + TEXT_HDR_VSIZE + 0x1000:
        # a build without a PDB (functions scattered by BBT, sizes unknown): any .text address can be hooked;
        # the caller is responsible for it being an instruction that nothing branches into the middle of
        return dict(va=va, size=16, symbol="%08x" % va, flags="address")
    return r if r and va < r["va"] + r["size"] else None


def parse_hook(img, text):
    """NAME[+0xOFF] or VA, '=' entry specs, '/x' exit specs. A hook not at a function start is a probe:
    it logs registers/specs when that instruction is reached, sN are words at the current esp, no exit."""
    text, _, xspecs = text.partition("/x")
    name, _, specs = text.partition("=")
    base, _, off = name.partition("+")
    try:
        va = int(base, 16)
    except ValueError:
        r = img.func(base)
        if not r:
            sys.exit("no c2 function %s" % base)
        va = r["va"]
    va += int(off, 0) if off else 0
    fn = containing(img, va)
    if not fn:
        sys.exit("%08x is not inside a known c2 function" % va)
    entry = fn["va"] == va
    sym = fn["symbol"] + ("" if entry else "+0x%x" % (va - fn["va"]))
    loose = fn.get("flags") in ("probe", "address")     # another c2 build: a listed probe, or a bare address
    if loose:        # never given exit logging by --exit; a bare address counts as an entry only with /x specs
        entry = fn["flags"] == "address" and bool(xspecs)
    if xspecs and not entry:
        sys.exit("%s: exit specs need a function-entry hook" % sym)
    if not entry and not loose:  # a probe must sit on an instruction boundary (linear sweep of the function)
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        if va not in {i.address for i in md.disasm(img.read(fn["va"], fn["size"]), fn["va"])}:
            sys.exit("%s (%08x) is not an instruction boundary" % (sym, va))
    return dict(va=va, name=sym, entry=entry, fn=fn, e=[s for s in specs.split(",") if s],
                x=[s for s in xspecs.split(",") if s])


def decode(log, hooks, raw):
    if raw:
        return log
    out = []
    for ln in log.splitlines():
        if ln.startswith("#") or ln.startswith("T ") or "|" not in ln:
            out.append(ln)
            continue
        head, _, rest = ln.partition("|")
        f = head.split()
        h = hooks[int(f[3])]
        vals = _split(rest)
        ind = "  " * int(f[2])
        if f[0] == "E":
            regs = dict(zip("eax ecx edx ebx ebp esi edi esp".split(), f[4:12]))
            sp = " ".join("%s=%s" % (s, v) for s, v in zip(h["e"], vals))
            out.append("%5s %s> %s  ecx=%s edx=%s eax=%s esp=%s%s" % (f[1], ind, h["name"], regs["ecx"], regs["edx"],
                                                                    regs["eax"], regs["esp"], "  " + sp if sp else ""))
        else:
            sp = " ".join("%s=%s" % (s, v) for s, v in zip(h["x"], vals))
            out.append("%5s %s< %s  eax=%s%s" % (f[1], ind, h["name"], f[4], "  " + sp if sp else ""))
    return "\n".join(out) + "\n"


def _load_rs():
    """The Rust engine (tools/c2rs, crate pyext: module c2scope_py), or None: not built, or C2SCOPE_PY=1 for the tools
    that still have Python code beside it."""
    if os.environ.get("C2SCOPE_PY", "") not in ("", "0"):
        return None
    m, _why = _open_engine()
    return m if hasattr(m, "split_sval") else None      # an older build without the tokenizer


def _open_engine():
    """(module c2scope_py, "") or (None, why it did not load)."""
    if "c2scope_py" in sys.modules:
        return sys.modules["c2scope_py"], ""
    d = os.path.join(os.path.dirname(os.path.abspath(__file__)), "c2rs", "target", "release")
    for n in ("libc2scope_py.dylib", "libc2scope_py.so", "c2scope_py.dll"):
        p = os.path.join(d, n)
        if os.path.isfile(p):
            try:
                import importlib.machinery, importlib.util
                ld = importlib.machinery.ExtensionFileLoader("c2scope_py", p)
                m = importlib.util.module_from_spec(importlib.util.spec_from_file_location("c2scope_py", p, loader=ld))
                ld.exec_module(m)
                sys.modules["c2scope_py"] = m
                return m, ""
            except (ImportError, OSError) as e:
                return None, "%s does not load here (%s)" % (os.path.relpath(p, ROOT), e)
    return None, "it is not built"


BUILD_ENGINE = "uv run cargo build --release --manifest-path tools/c2rs/Cargo.toml"


def engine():
    """The Rust engine for a tool that has no other code: exits with how to build it when it is missing or older than
    the tools (a build from before the last update)."""
    m, why = _open_engine()
    if m is not None and not hasattr(m, "c2force"):
        m, why = None, "the build in tools/c2rs/target is older than these tools"
    if m is None:
        sys.exit("c2scope: this tool needs c2scope's Rust engine, and %s. Build it from the c2scope checkout (Rust: "
                 "https://rustup.rs):\n    %s" % (why, BUILD_ENGINE))
    return m


def engine_exe():
    """The c2scope binary of the same build, for a tool that runs one of its commands; exits as engine() does."""
    exe = c2build.exe(os.path.join(os.path.dirname(os.path.abspath(__file__)), "c2rs", "target", "release", "c2scope"))
    if not os.path.isfile(exe):
        sys.exit("c2scope: this tool needs c2scope's Rust engine, and %s is not built. Build it from the c2scope checkout "
                 "(Rust: https://rustup.rs):\n    %s" % (os.path.relpath(exe, ROOT), BUILD_ENGINE))
    return exe


_RS = None              # the engine module, from the first _split on


def _split(s):
    """The values of an event line after its `|`: blank-separated, a `[..]` (nested) or `".."` token kept whole."""
    global _RS
    if _RS is None:
        _RS = engine()
    return _RS.split(s)


def func_filter(pat):
    """The `func` lines of the trace config for a --func value: the decorated-name text it is looked up as
    (func_pat), split around anonymous-namespace hashes (the DLL tests plain substrings; the hash depends on the
    compile's path). [] selects everything."""
    p = func_pat(pat) if pat else ""
    return [x for x in re.split(r"\?A0x[0-9a-fA-F]*@", p) if x and not x.isspace()][:4] if p else []


def curfunc_va():
    """c2 VA of _CurFunc (the FUNC being compiled) in this build."""
    return c2build.get("globals", {}).get("_CurFunc", "10d123ac") if c2build.table() else "10d123ac"


def write_cfg(cfg, img, hooks, maxn=None, exit_all=False, func=None, forced=None, byfunc=None):
    """The trace config c2trace.dll reads (%C2TRACE_CFG%) for these parsed hooks. `func` (or the environment
    variable C2TRACE_FUNC when func is None, else the tool's own --func; C2TRACE_FUNC= empty turns it off): log only
    while that function is compiled (DLL directive `func`).
    byfunc: (--func value, k, j) for a trace that needs a function's events from before _CurFunc names it: hooks[k] is
    SymInit (a function starts), hooks[j] the IL reader (DLL directives `begin`, `named`, `bfunc`; a DLL that does not
    know them logs every function: byfunc_said)."""
    if byfunc:
        func = False
    if func is None:   # C2TRACE_FUNC (set and empty: no filter), else the tool's --func
        func = (os.environ["C2TRACE_FUNC"] if "C2TRACE_FUNC" in os.environ else ARGV_FUNC) or None
    with open(cfg, "w") as f:
        if maxn is not None:
            f.write("max %d\n" % maxn)
        ff = func_filter(func)
        if ff:
            if c2build.table() and not (c2build.get("dll") or {}).get("curfunctls") and not (c2build.get("globals") or {}).get("_CurFunc"):
                sys.exit("c2trace: --func filter on %s requires dll.curfunctls or globals._CurFunc in "
                         "tools/c2builds/%s.json" % (c2build.name(), c2build.name()))
            f.write("set curfunc %s\n" % curfunc_va())
            f.writelines("func %s\n" % x for x in ff)
        elif ((force_file() if forced is None else forced) or os.environ.get("C2FEED")) and not c2build.get("gen17"):
            # c2force (T32), c2feed: the DLL reads _CurFunc
            f.write("set curfunc %s\n" % curfunc_va())
        rname = c2build.get("reader_name") if c2build.table() else "s1>4"      # the reader's FUNC argument -> its name
        if byfunc and rname and func_filter(byfunc[0]):
            f.write("begin %d\nnamed %d %s\n" % (byfunc[1], byfunc[2], rname))
            f.writelines("bfunc %s\n" % x for x in func_filter(byfunc[0]))
        if os.environ.get("C2TRACE_ILMAX"):
            f.write("ilmax %d\n" % int(os.environ["C2TRACE_ILMAX"]))
        if os.environ.get("C2TRACE_ILPAS"):          # memory leaves print their PAS index (tools/loadcse.py)
            f.write("set ilpas %s\n" % (os.environ["C2TRACE_ILPAS"] if os.environ["C2TRACE_ILPAS"] != "1" else
                                        c2build.get("dll", {}).get("ilpas_off", "1c")))
        if os.environ.get("C2TRACE_ILVIEW"):         # register leaves read as a view of another symbol: "a~b" (c2feed)
            f.write("set ilview 1\n")
        if os.environ.get("C2TRACE_ILRAW"):          # "T R" raw words after each tuple and leaf (c2ncol.py --il)
            f.write("set ilraw %x\n" % int(os.environ["C2TRACE_ILRAW"]))
        if os.environ.get("C2TRACE_CASEDBG"):        # raw switch case node words (porting casen/casenx)
            f.write("set casedbg 1\n")
        if os.environ.get("C2TRACE_PASDUMP"):        # alias data after each IL dump (tools/dagsim.py)
            f.write("set pasdump 1\n")
        if os.environ.get("C2TRACE_ILSYMW"):         # with ilraw: "T S" the words of each leaf's symbol
            f.write("set ilsymw %x\n" % int(os.environ["C2TRACE_ILSYMW"]))
        if os.environ.get("C2TRACE_ILNUM"):          # tuple numbers after each instruction (tools/c2ncol.py)
            f.write("set ilnum %s\n" % (os.environ["C2TRACE_ILNUM"] if os.environ["C2TRACE_ILNUM"] != "1" else
                                        c2build.get("dll", {}).get("ilnum_off", "28")))
        if c2build.table():
            f.write("set base %s\n" % c2build.get("image_base"))
            f.writelines("set %s %s\n" % kv for kv in sorted(c2build.get("dll", {}).items()))
            f.writelines("op %s %s\n" % kv for kv in sorted(c2build.get("opnames", {}).items()))
            f.writelines("kind %s %s\n" % kv for kv in sorted(c2build.get("kinds", {}).items()))
        if (force_file() if forced is None else forced) and (c2build.get("force") or {}).get("onethread"):
            pk = c2build.get("force")["onethread"]
            for q in range(0, len(pk), 2):
                f.write("poke32 %s %s\n" % (pk[q], pk[q + 1]))
        counts_cfg = False
        taken = {}
        for k, h in enumerate(hooks):
            n, ins = steal_len(img, h["va"])
            # two hooks on the same bytes: the second one would displace the first one's jmp, and c2 crashes (C1001)
            for va, (sz, nm) in taken.items():
                if va < h["va"] + n and h["va"] < va + sz:
                    raise SystemExit("hooks %s (%08x) and %s (%08x) displace the same bytes: move one of them (build table)"
                                     % (nm, va, h["name"], h["va"]))
            taken[h["va"]] = (n, h["name"])
            f.write("# %s\nhook %d %x %d %d\n" % (h["name"], k, h["va"] - img.base, n, int(h["entry"] and (exit_all or bool(h["x"])))))
            if any(kind for _, kind, _, _ in ins):
                f.writelines("i %d %d %d %x\n" % t for t in ins)
            f.writelines("e %s\n" % s for s in h["e"])
            f.writelines("x %s\n" % s for s in h["x"])
            if h.get("batch"):                  # several files in one process: _InvokeCompilerPassW, once per file
                f.write("batch %d\n" % k)
            if h.get("fslot") and h["fslot"].get("kind") == "stackpack":   # x64 (17.00): force_slot64's layout
                f.write("fslot64 %d %s\n" % (k, " ".join(h["fslot"][x] for x in SLOT64_KEYS)))
                if h["fslot"].get("x86"):       # 17.00 x86: 14.00's frame rules on StackPack (force_slot)
                    f.write("fslot86 %s\n" % " ".join(h["fslot"]["x86"]))
            elif h.get("fslot"):                # c2force slots (T32 M2): force_slot's globals
                f.write("fslot %d %s\n" % (k, " ".join(h["fslot"][x] for x in SLOT_KEYS)))
            if h.get("fslot2"):
                f.write("fslot2 %d\n" % k)
            if h.get("fslot") and h["fslot"].get("csize"):   # the colour record (13.00.9466: 0x18 bytes, no /GS byte)
                f.write("fcol %s %d\n" % (h["fslot"]["csize"], int(h["fslot"].get("cgs", "18"), 16)
                                          if h["fslot"].get("cgs", "18") != "-" else -1))
            if h.get("fcolour") and h["fcolour"].get("kind") == "stackpack":   # x64 (17.00): StackPack in a register
                f.write("fcolour86 %d %s %s\n" % (k, h["fcolour"]["cthis"], h["fcolour"]["step"]) if h["fcolour"].get("x86")
                        else "fcolour64 %d %s\n" % (k, h["fcolour"]["cthis"]))
            elif h.get("fcolour"):              # c2force colour order / width: after the colour sort
                f.write("fcolour %d %s %s\n" % (k, h["fcolour"]["nparams"], h["fcolour"]["step"]))
            if h.get("fcelem"):                 # c2force colour membership: colorElemental's element, return, npar
                f.write("fcelem %d %s %s %s%s\n" % (k, h["fcelem"]["sym"], h["fcelem"]["ret"], h["fcelem"]["npar"],
                                                        " %s 40" % h["fcelem"]["this"] if h["fcelem"].get("this") else ""))
            if h.get("ffp"):                    # c2force x87 stack or memory (T35 M3b): where the web is (14.00 /
                f.write("ffp %d %s%s\n" % (k, h["ffp"]["web"], " %s %s" % (h["ffp"]["cls"], h["ffp"].get("clsbase", "0"))
                                          if h["ffp"].get("cls") else ""))   # 15.00: and where Color's class is)
            if h.get("fconv"):                  # c2force callee conventions (T41): 1 MscRemoveDeadArguments' entry,
                f.write("fconv %d %s\n" % (k, h["fconv"]))   # 2 EncProcessSymbols' (the callee records put back)
            if h.get("fflow"):                  # c2force cross-block placement: the point, ret N, its locations
                pt, rn, locs = h["fflow"]
                f.write("fflow %d %d %d %s\n" % (k, pt, rn, " ".join(locs)))
            if h.get("fframel"):                # c2force frame alignment: another build's layout (14.00, 15.00)
                f.write("fframel %s\n" % h["fframel"])
            if h.get("fframeo"):                # c2force frame alignment on / off: their layout (14.00, 15.00)
                f.write("fframeo %s\n" % h["fframeo"])
            if h.get("fframew"):                # c2force frame alignment, `pad+untrained`: the weighing, the profile mode
                f.write("fframew %s\n" % h["fframew"])
            if h.get("fframe"):                 # c2force frame alignment: the point, the hint bit, the flags
                f.write("fframe %d %s\n" % (k, " ".join(str(x) for x in h["fframe"])))
            if h.get("fcounts"):                # c2force profile counts: the point, FUNC's location; c2's functions
                f.write("fcounts %d %d %s %d\n" % (k, h["fcounts"][0], h["fcounts"][1], h["fcounts"][2]))
                if not counts_cfg:
                    np = c2build.get("force")["counts"]
                    f.write("fcountscfg %s\n" % " ".join(np["fn"] + np["glob"] + np["tls"] + [np.get("machine", "14c")] + np["zero"]))
                    if np.get("rec"):           # the inlined helpers' and switches' offsets (fcountsx)
                        f.write("fcountsx %s\n" % " ".join([np["rec"]] + np["inl"]))
                    counts_cfg = True
            if h.get("fshrink"):                # c2force shrink-wrapping: the point and the fields its checks read
                f.write("fshrink %d %s\n" % (k, " ".join(str(x) for x in h["fshrink"])))
            if h.get("fspeed"):                 # c2force size or speed: the flag's TLS offset
                f.write("fspeed %d %s\n" % (k, " ".join(h["fspeed"])))
            if h.get("fspeednc"):               # c2force size or speed for NColor alone: the flag, the point
                f.write("fspeednc %d %s %d\n" % ((k,) + h["fspeednc"]))
            if h.get("flayout"):                # c2force block layout: FUNC's location, the pragma, c2's functions
                f.write("flayout %d %s\n" % (k, " ".join(h["flayout"][1:])))
                if force_point("layout_ccexclude"):     # TupCCExclude, for `B^`
                    f.write("flaypair %s\n" % force_point("layout_ccexclude"))
            if h.get("finl"):                   # c2force inline decisions: the point, the CANDIDATES' loc, node / flags
                f.write("finl %d %s\n" % (k, " ".join(str(x) for x in h["finl"])))
            if h.get("fxorder"):                # c2force prio on NColor: its candidate array, the non-integer count
                f.write("fporder %d %s %s\n" % (k, h["fxorder"]["array"], h["fxorder"]["nfp"]))
            if h.get("fsp"):                    # c2force spill: where SpillObvious holds the web
                f.write("fsp %d %s\n" % (k, h["fsp"]["web"]))
            if h.get("frc7"):                   # c2force recalc (17.00 x86): the step-7 test's locations
                f.write("fprc7 %d %s\n" % (k, " ".join(h["frc7"])))
            if h.get("frl"):                    # c2force recalcload (17.00 x86): NColLoadCanBeRecalcd's helpers, TLS
                f.write("frl %d %s\n" % (k, " ".join(h["frl"][x] for x in ("md", "get", "spill", "has", "tups", "webs",
                                                                            "func", "rng"))))
            if h.get("fgr"):                    # c2force riscify (13.10): GetReg's cursor, register list, count
                f.write("fgr %d %s %s %s\n" % (k, h["fgr"]["cursor"], h["fgr"]["list"], h["fgr"]["count"]))
            if h.get("fswap"):                  # c2force operand swaps (T35 M3a): where the sorted node is
                f.write("fswap %d %s %d %s\n" % (k, h["fswap"]["tup"], k + 1 if h["fswap"].get("pre") else -1,
                                                h["fswap"].get("fpcls", "4000")))
            if h.get("fdest"):                  # c2force dest (T35 M3c): LoLegalizeTuple's action word
                dp = h["fdest"]
                f.write("fdest %d %s %s %s\n" % (k, dp["tup"], dp["act"], dp["dope"]))
            if h.get("fscratch"):               # c2force scratch picks: force_scratch's locations and globals
                f.write("fscratch %d %s\n" % (k, " ".join(h["fscratch"][x] for x in SCRATCH_KEYS)))
            if h.get("fsched"):                 # c2force schedule (T32 M4): the pick hook, the region hook (next)
                f.write("fsched %d %d %s\n" % (k, k + 1, " ".join(h["fsched"][x] for x in SCHED_KEYS)))
                if h["fsched"].get("bad"):      # x87 picks (T35 M3c): SchmdBadForFPSch and where the unit / busy are
                    f.write("fsched2 %s\n" % " ".join(h["fsched"][x] for x in SCHED2_KEYS))
            if h.get("feed"):                   # c2feed: the IL replacement point (Lower's entry)
                f.write("ipoint %d\n# feed %s\n" % (k, h["feed"]))
            if h.get("force"):                  # c2force's decision point (force_point): no events of its own
                fp = h["force"]
                if fp.get("kind") == "ncol":    # x64 NColor (17.00, T32 M3): force_ncol's locations and functions
                    f.write("fpoint64 %d %s %s%s\n" % (k, " ".join(fp["locs"]), " ".join(
                        fp[x] for x in ("ffo", "covered", "regattrib", "phys", "init")),
                        " %s %s" % (fp["best"], fp["nranges"]) if fp.get("best") and fp.get("nranges") else ""))
                    if fp.get("benefit"):       # unspill / recalc: the stack word of the region's benefit (and
                        f.write("fpben %s\n" % " ".join([fp["benefit"]] + fp.get("bendef", [])))   # what its cost reads)
                    continue
                f.write("fpoint %d %s %s\n" % (k, fp["gr"], " ".join(fp["best"])))
                if fp.get("regavail"):
                    f.write("set regavail %s\n" % fp["regavail"])


def func_pat(pat):
    """The text a --func value is looked up as in decorated names (shared by every subcommand and the sweeps).
    `Class::method` -> `?method@Class@` (nested: `N::C::m` -> `?m@C@N@`; `C::C` / `C::~C` -> `??0C@` / `??1C@`):
    the qualifiers' end is left open, so a class inside any enclosing namespace matches too (`?method@Class@NS@@`);
    `::name` -> a global function (`?name@@` in C++ names; for C names use the plain form);
    anything else (a plain name, `method@Class`, a full decorated name) is returned unchanged: a substring (`_` = every C
    function); `=name` matches whole name parts only (`=n7`: ?n7@@.., _n7, @n7@8, not ?n7w@@..; namehas in the DLL)."""
    if not pat or "::" not in pat:
        return pat
    parts = [x for x in pat.split("::") if x]
    if not parts:
        return pat
    name, scope = parts[-1], parts[:-1]
    end = "@" if scope else "@@"
    if scope and name in (scope[-1], "~" + scope[-1]):      # constructor / destructor: ??0C@ / ??1C@ (no @ after 0/1)
        return "??" + ("1" if name[0] == "~" else "0") + "@".join(scope[::-1]) + end
    return "?" + "@".join([name] + scope[::-1]) + end


def func_decl(pat):
    """A --func value as the start of a decorated member name where one is needed to find the definition in the
    source (rwsweep, helpersweep): `Class::method` and `method@Class` -> `?method@Class@` (any enclosing namespace
    still matches); others unchanged."""
    pat = func_pat(pat)
    m = re.fullmatch(r"(\w+)@(\w+)", pat or "")
    return "?%s@%s@" % m.groups() if m else pat


_ANON_NS = re.compile(r"\?A0x[0-9a-fA-F]+@")


def anon_ns(s):
    """`s` with every anonymous namespace's hash removed (`?A0x1a2b3c4d@` -> `?A0x@`): cl hashes the source file's
    path into it, so the same function is named differently when compiled at another path (a compile server)."""
    return _ANON_NS.sub("?A0x@", s) if s and "?A0x" in s else s


_FUNCLET = re.compile(r"\?(?:dtor|catch|fin|filt|catchall|unwind)\$\d*")    # an EH funclet's decorated name


def func_match(pat, name):
    """True when the decorated `name` is selected by the --func value `pat` (None or '' selects everything).
    Anonymous-namespace hashes are ignored on both sides (anon_ns)."""
    p = anon_ns(func_pat(pat))
    name = anon_ns(name.strip('"'))  # some callers pass the logged value with its quotes (c2scratch)
    # an EH funclet (?dtor$14@?0??Parent@@...@4HA) contains its parent's decorated name: it is not the function a
    # pattern naming the parent selects (effectmine took a parent's ?dtor$14 funclet for the parent itself)
    # a pattern that names a funclet itself (`?dtor$14@...`, or `dtor$14` without the `?`) selects it
    if pat and _FUNCLET.match(name) and not re.search(r"(?:dtor|catch|fin|filt|catchall|unwind)\$", p or ""):
        return False
    # a c2trace.dll before FNMAX logged names cut to 79 characters (1,023 until FNMAX was 4097): a full decorated name
    # longer than that contains the cut name
    return not pat or p in name or (len(name) >= 79 and len(p) > len(name) and p.startswith(name))


def listing_proc(text, func):
    """(start, end) of the PROC..ENDP text of the function selected by `func` (any --func form) in a /FAsc listing;
    a PROC named exactly that wins, else the first whose name contains it (a decorated name is contained in the names
    of its local classes' members: `?normalize_inl@vec4n@?2??compute_normals@mesh@rgl@@QAEXXZ@QAEMXZ` comes before
    `?compute_normals@mesh@rgl@@QAEXXZ` in Mount & Blade's mesh listing).  KeyError when there is none."""
    pat = anon_ns(func_pat(func) or "")
    first = None
    for m in re.finditer(r"^(\S+)[ \t]+PROC\b", text, re.M):
        name = anon_ns(m.group(1))
        if name == pat:
            return m.start(), text.index("ENDP", m.end())
        if first is None and pat in name:
            first = m
    if first is not None:
        return first.start(), text.index("ENDP", first.end())
    raise KeyError("%s PROC not in the listing" % func)


def split_cl(argv):
    """(tool arguments, cl arguments): everything after the first `--` is passed to cl untouched, so the tool's own
    options may come anywhere before it (before or after the source path)."""
    if "--" in argv:
        k = argv.index("--")
        return argv[:k], argv[k + 1:]
    return argv, []


def keep_path(keep):
    """A --keep directory as an absolute path. Relative paths are taken against the caller's cwd, except that the
    repository root is not a scratch place: from there a relative path outside work/ goes under work/keep/ (a
    script that `cd`s here and passes its own relative `--keep b/k_x` wrote 512 such directories into the root)."""
    if os.path.isabs(keep):
        return keep
    ab = os.path.abspath(keep)
    root = os.path.abspath(ROOT)
    if os.path.abspath(os.getcwd()) == root and ab.startswith(root + os.sep) and \
            not ab.startswith(os.path.join(root, "work") + os.sep):
        ab = os.path.join(ROOT, "work", "keep", os.path.relpath(ab, ROOT))
        if not _KEEP_SAID:
            _KEEP_SAID.append(1)
            sys.stderr.write("c2trace: --keep %s is relative to the repository root: kept in %s instead\n" % (keep, ab))
    return ab


_KEEP_SAID = []


def force_hooks(img, hooks, fhooks, ff):
    """c2force's hooks for the directive file ff, appended to fhooks (hooks: the traced ones, for the overlap
    checks). run_trace for a compile; ltcgcfg for an /LTCG link (T41)."""
    fp = force_point("reg")
    if not fp:
        sys.exit("c2force: no register decision point for c2 %s (build table key \"force\"; docs/c2/c2force.md)"
                 % c2build.name())
    fh = parse_hook(img, fp["at"])
    fh["force"] = fp
    fhooks = fhooks + [fh]
    sp = force_point("slot")        # T32 M2: the slot decision point, where the build has one
    if sp:
        sh = parse_hook(img, sp["at"])
        sh["fslot"] = sp
        fhooks = fhooks + [sh]
        if sp.get("at2"):           # VC6 12.00.8966: separate EBP-frame exit hook
            sh2 = parse_hook(img, sp["at2"])
            sh2["fslot2"] = True
            fhooks = fhooks + [sh2]
        if sp.get("colour"):        # the colour order / width point (after the sort, before the offset loop)
            kh = parse_hook(img, sp["colour"])
            kh["fcolour"] = sp
            fhooks = fhooks + [kh]
        ep = sp.get("elem")           # colour membership (csplit / cjoin): colorElemental, after its first instructions
        if ep and not [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(ep["at"], 16)) < 5]:
            eh = parse_hook(img, ep["at"])
            eh["fcelem"] = ep
            fhooks = fhooks + [eh]
        elif ep:
            print("c2force: the colour-membership point %s overlaps a traced hook; csplit / cjoin are off in this "
                  "compile" % ep["at"], file=sys.stderr)
    cp = force_point("scratch")     # the scratch-pick point (RegAssign's preference test)
    if cp:
        ch = parse_hook(img, cp["at"])
        ch["fscratch"] = cp
        fhooks = fhooks + [ch]
    xp = force_point("fpreg")       # T35 M3b: FPAddToPriorityList's insertion of one web (13.10); on 14.00 /
    if xp and xp.get("cls"):        # 15.00 (`cls`: Color's class 1) the spill point, shared with spill below
        pass
    elif xp and not [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(xp["at"], 16)) < 7]:
        xh = parse_hook(img, xp["at"])
        xh["ffp"] = xp
        fhooks = fhooks + [xh]
    bp = force_point("spill")       # spill: SpillObvious' look at one web, after Spillcosts gave its benefit
    if bp:
        same = [h for h in hooks if h.get("va") == int(bp["at"], 16)]
        if same:                    # a traced probe at the point itself (regs' SpillObvious event): it does both
            same[0]["fsp"] = bp     # (the DLL forces first, then logs the event)
        elif [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(bp["at"], 16)) < 7]:
            print("c2force: the spill point %s overlaps a traced hook; spill directives are off in this compile"
                  % bp["at"], file=sys.stderr)
            same = None
        else:
            same = [parse_hook(img, bp["at"])]
            same[0]["fsp"] = bp
            fhooks = fhooks + same
        if same and xp and xp.get("cls") and int(xp["at"], 16) == int(bp["at"], 16):
            same[0]["ffp"] = xp     # 14.00 / 15.00: fpreg at the same look (the DLL: fpreg, then spill)
    tp = force_point("recalc7")     # 17.00 x86: the region's second fold test (size); only with a recalc / ncollog line
    if tp and re.search(r"(?m)^\s*(?:recalc|ncollog)\s", open(ff, errors="replace").read()):
        if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(tp["at"], 16)) < 8]:
            print("c2force: the recalc point %s overlaps a traced hook; recalc lines act at step 6 only in this compile" %
                  tp["at"], file=sys.stderr)
        else:
            fhooks = fhooks + [dict(parse_hook(img, tp["at"]), frc7=tp["locs"])]
    rp = force_point("recalcload")  # 17.00 x86: NColLoadCanBeRecalcd, its entry and return; only with a recalcload line
    if rp and re.search(r"(?m)^\s*recalcload\s", open(ff, errors="replace").read()):
        if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(rp["at"], 16)) < 7]:
            print("c2force: the recalcload point %s overlaps a traced hook; recalcload lines are off in this compile" %
                  rp["at"], file=sys.stderr)
        else:
            fhooks = fhooks + [dict(parse_hook(img, rp["at"]), frl=rp)]
    gp = force_point("riscify")     # 13.10: Riscify's GetReg, its entry and return; only with a riscify line
    if gp and re.search(r"(?m)^\s*riscify\s", open(ff, errors="replace").read()):
        same = [h for h in hooks if h.get("va") == int(gp["getreg"], 16)]
        if same:                    # a traced GetReg (scratch's origin event): its exit forces first, then logs
            same[0]["fgr"] = gp
        else:
            gh = parse_hook(img, gp["getreg"])
            gh["fgr"] = gp
            fhooks = fhooks + [gh]
    wp = force_point("swap")        # T35 M3a: the operand sort's return (OptLeftWeightTree)
    if wp:
        lo = int(wp["at"], 16)
        clash = [h for h in hooks if h.get("va") is not None and any(
            abs(h["va"] - int(x, 16)) < 5 for x in (wp["at"], wp.get("pre") or wp["at"]))]
        if clash:                   # a probe in its displaced bytes (symkeys' sort3 on 14.00 / 15.00): no swaps
            print("c2force: the swap point %s overlaps a traced hook; operand swaps are off in this compile"
                  % wp["at"], file=sys.stderr)
        else:
            wh = parse_hook(img, wp["at"])
            wh["fswap"] = wp
            fhooks = fhooks + [wh] + ([parse_hook(img, wp["pre"])] if wp.get("pre") else [])
    dp = force_point("dest")        # T35 M3c: LoLegalizeTuple's action word; only with a dest line
    if dp and re.search(r"(?m)^\s*dest\s", open(ff, errors="replace").read()):
        if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(dp["at"], 16)) < 5]:
            print("c2force: the dest point %s overlaps a traced hook; dest directives are off in this compile"
                  % dp["at"], file=sys.stderr)
        else:
            fhooks = fhooks + [dict(parse_hook(img, dp["at"]), fdest=dp)]
    lp = force_point("flow")        # cross-block placement: the flow optimiser's points (docs/c2/c2force.md "Flow")
    if lp:
        for nm, pt in FLOW_POINTS:
            at = lp.get(nm)
            if not at:
                continue
            if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(at[0], 16)) < 7]:
                print("c2force: the flow point %s (%s) overlaps a traced hook; it is off in this compile" % (nm, at[0]),
                      file=sys.stderr)
                continue
            lh = parse_hook(img, at[0])
            lh["fflow"] = (pt, at[1], at[2:5])
            fhooks = fhooks + [lh]
    sp = force_point("speed")       # size or speed per function (cl 17.00): only with a speed line
    if sp and re.search(r"(?m)^\s*speed\s", open(ff, errors="replace").read()):
        fhooks = fhooks + [dict(parse_hook(img, sp[0]), fspeed=sp[1:])]
    if re.search(r"(?m)^\s*speed\s[^#\n]*\sncolor=", open(ff, errors="replace").read()):     # NColor alone (x86)
        np = force_point("speed_ncolor")
        clash = [at for at in (np or {}).get("points", [])
                 if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(at, 16)) < 7]]
        if not np or clash:
            print("c2force: speed .. ncolor= %s; it is not forced in this compile" % (
                "overlaps a traced hook (%s)" % ", ".join(clash) if clash else "is ported to cl 17.00.61030 x86 only"),
                file=sys.stderr)
        else:
            fhooks = fhooks + [dict(parse_hook(img, at), fspeednc=(np["flag"], min(k + 1, 2))) for k, at in enumerate(np["points"])]
    wp = force_point("shrinkwrap")  # shrink-wrapping (cl 17.00 x86): only with a shrinkwrap line
    if wp and re.search(r"(?m)^\s*shrinkwrap\s", open(ff, errors="replace").read()):
        pts = [(1, wp["prolog"]), (2, wp["gate"]), (3, wp["locs"])]
        clash = [at for _k, at in pts if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(at, 16)) < 7]]
        if clash:
            print("c2force: the shrinkwrap point(s) %s overlap a traced hook; shrinkwrap lines are off in this compile" %
                  ", ".join(clash), file=sys.stderr)
        else:
            more = wp["tls"] + wp["glob"] + [str(int(x, 16)) for x in wp["lists"]]
            fhooks = fhooks + [dict(parse_hook(img, at), fshrink=[k] + more) for k, at in pts]
    np = force_point("counts")      # profile counts (cl 17.00): only with a counts / countslog / countsmap line
    if np and re.search(r"(?m)^\s*counts(?:log|map)?\s", open(ff, errors="replace").read()):
        for p in np["points"]:          # [at, point, FUNC's location(, ret N: a skippable function entry)]
            if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(p[0], 16)) < 7]:
                print("c2force: the counts point %s overlaps a traced hook; counts lines are off in this compile" % p[0],
                      file=sys.stderr)
                break
        else:
            fhooks = fhooks + [dict(parse_hook(img, p[0]), fcounts=(p[1], p[2], p[3] if len(p) > 3 else -1))
                               for p in np["points"]]
    ap = force_point("frame")       # frame alignment (cl 17.00 x86; `pad` 14.00, 15.00): only with a frame line
    if isinstance(ap, dict) and re.search(r"(?m)^\s*frame\s", open(ff, errors="replace").read()):
        # 14.00 / 15.00: points 3 to 7 [VA, register]; the layout goes in one fframel line; `on` / `off` (the
        # table's onoff): point 8, MdmDetermineDoubleAlignAndFpo's entry, 9, MdmInsertEntryExit's join after its
        # MdmFixFrameAlignment call, and 10, its test that keeps a frameless function's alignment, with one fframeo line
        oo = ap.get("onoff")
        pts = [(k + 3, at) for k, (at, _r) in enumerate(ap["points"])] + ([(8, oo["entry"]), (9, oo["join"][0]),
                                                                           (10, oo["undo"][0])] if oo else [])
        clash = [at for _k, at in pts if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(at, 16)) < 7]]
        if clash:
            print("c2force: the frame point(s) %s overlap a traced hook; frame lines are off in this compile" %
                  ", ".join(clash), file=sys.stderr)
        else:
            lay = " ".join([ap["data"], ap["conv"]] + ap["layout"] + [r for _at, r in ap["points"]] + [ap["func7"], ap["dda"]])
            more = {"fframel": lay}
            if oo:
                more["fframeo"] = " ".join([oo["aflags"], oo["abit"], oo["lalign"], oo["oy"]] + oo["gates"] +
                                           [oo["join"][1]] + oo["undo"][1:])
            fhooks = fhooks + [dict(parse_hook(img, at), fframe=[k, 0, 0, 0, 0, 0, 0, ap["fix"], 0],
                                    **(more if k == 3 else {})) for k, at in pts]
    elif ap and re.search(r"(?m)^\s*frame\s", open(ff, errors="replace").read()):
        # [entry, after MdmCanDoubleAlign, hint bit, 4 TLS words, global(, `pad`: Lower's, StkSetStackAlignment's and
        # MdmInsertEntryExit's points, MdmFixFrameAlignment, its call-graph test, the TLS word "8-byte data")]:
        # points 1 and 2, and 3 to 6 for `pad` when ported
        v = ap[2:8] + ap[11:12] + ap[13:14]
        fw = force_point("frame_weights")   # `pad+untrained`: MdmComputeReferenceWeights, TLS word of the profile mode
        fhooks = fhooks + [dict(parse_hook(img, at), fframe=[k + 1] + v, **({"fframew": " ".join(fw)} if fw and not k else {}))
                           for k, at in enumerate(ap[:2] + (ap[8:11] + ap[12:13] if len(ap) >= 14 else []))]
    yp = force_point("layout")      # block layout (cl 17.00): only with a layout / blocks line
    if yp and re.search(r"(?m)^\s*(?:layout|blocks)\s", open(ff, errors="replace").read()):
        yh = parse_hook(img, yp[0])
        yh["flayout"] = yp
        fhooks = fhooks + [yh]
    ip = force_point("inline")      # inline decisions (docs/c2/c2force.md "Inline"): only with an inline line
    if ip and re.search(r"(?m)^\s*inline(?:log)?\s", open(ff, errors="replace").read()):
        ats = [(nm, pt, ip[nm]) for nm, pt in INLINE_POINTS if ip.get(nm)]
        clash = [nm for nm, _pt, at in ats if [h for h in hooks if h.get("va") is not None and
                                                abs(h["va"] - int(at, 16)) < 7]]
        if clash:                   # c2inline's own hooks sit on these entries: all four or none
            print("c2force: the inline point(s) %s overlap a traced hook; inline lines are off in this compile" %
                  ", ".join(clash), file=sys.stderr)
        else:
            for nm, pt, at in ats:
                ih = parse_hook(img, at)
                ih["finl"] = (pt, ip.get("cand", "-") if nm == "sict" else ip.get("nodeloc", "-") if nm == "nodeat"
                              else "-", ip.get("node", "0"), ip.get("nfl", "0")) + \
                    (tuple(ip["layout"]) if nm == "sict" and ip.get("layout") else ())
                fhooks = fhooks + [ih]
    op = force_point("order")       # 17.00: NColor's candidate order (prio)
    if op and re.search(r"(?m)^\s*(?:prio|fpreg)\s", open(ff, errors="replace").read()):
        same = [h for h in hooks if h.get("va") == int(op["at"], 16)]
        oh = same[0] if same else parse_hook(img, op["at"])     # c2ncol's state probe may sit on it: the DLL forces
        oh["fxorder"] = op                                      # first, then logs the event
        if not same:
            if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(op["at"], 16)) < 6]:
                print("c2force: the order point %s overlaps a traced hook; prio lines are off in this compile" % op["at"],
                      file=sys.stderr)
            else:
                fhooks = fhooks + [oh]
    cp = force_point("conv")        # callee conventions (T41): only with a conv line
    if cp and re.search(r"(?m)^\s*conv\s", open(ff, errors="replace").read()):
        if isinstance(cp, list):            # cl 17.00: MscRemoveDeadArguments' entry alone
            fhooks = fhooks + [dict(parse_hook(img, cp[0]), fconv="3 " + " ".join(cp[1:5]))] + [
                dict(parse_hook(img, x), fconv=4) for x in cp[5:]]          # x86: EncProcessSymbols (`sse` put back)
            al = force_point("conv_align")  # x86: MdmAlignCall's entry, only with an `align` line
            if al and re.search(r"(?m)^\s*conv\s+\S+\s.*\balign\b", open(ff, errors="replace").read()):
                fhooks = fhooks + [dict(parse_hook(img, al[0]), fconv="5 " + " ".join(al[1:]))]
            pr = force_point("conv_params")  # x86: RdrEntry and RdrFunction, only with a `params` line
            if pr and re.search(r"(?m)^\s*conv\s+\S+\s.*\bparams\b", open(ff, errors="replace").read()):
                fhooks = fhooks + [dict(parse_hook(img, pr[0]), fconv="6 " + " ".join(pr[2:])),
                                   dict(parse_hook(img, pr[1]), fconv=7)]
        else:
            ch, eh = parse_hook(img, cp["entry"]), parse_hook(img, cp["end"])
            ch["fconv"], eh["fconv"] = 1, 2
            fhooks = fhooks + [ch, eh]
    qp = force_point("sched")       # T32 M4: the scheduler's pick and region points
    if qp:
        qh, rh = parse_hook(img, qp["pick"]), parse_hook(img, qp["region"])
        qh["fsched"] = qp
        fhooks = fhooks + [qh, rh]
    return fhooks


PCH_HEAD = "#include <atomic>\n"
_PCH = {}
_IMAGES = {}


def atomic_pch(cl, src):
    """['/Yuatomic', '/Fp<pch>'] for a source whose first line is `#include <atomic>` (generated drafts that
    start with it: parsing <atomic> was ~0.29 s of a ~0.37 s x64 compile; c2 sees the same IL), or [] (no PCH: another first
    line, /Zi, /GL, /Y.. already given, a compile server configured, or the PCH did not build). The header is
    precompiled once per flag set and toolchain in the temp directory (a stable path: it is part of ccache's key),
    written under a temporary name and moved in, so parallel processes never read a half-written PCH."""
    import hashlib
    try:
        with open(src, errors="replace") as fh:
            if fh.read(len(PCH_HEAD) + 1).replace("\r\n", "\n")[:len(PCH_HEAD)] != PCH_HEAD:
                return []
    except OSError:
        return []
    if any(a[:3].upper() in ("/ZI", "/Z7", "/GL", "-ZI", "-Z7", "-GL") or a[:2] in ("/Y", "-Y") for a in cl):
        return []
    if os.environ.get("C2TRACE_REMOTE") != "0" and (os.environ.get("C2TRACE_REMOTE") or _remote_clients()):
        return []
    key = (tuple(cl), TRACE)
    if key in _PCH:
        return _PCH[key]
    d = os.path.join(tempfile.gettempdir(), "c2trace_pch_" + hashlib.md5(repr(key).encode()).hexdigest()[:12])
    pch = os.path.join(d, "atomic.pch")
    if not os.path.exists(pch):
        os.makedirs(d, exist_ok=True)
        tmp = os.path.join(d, "atomic.%d.pch" % os.getpid())
        cpp = os.path.join(d, "pch_%d.cpp" % os.getpid())
        with open(cpp, "w", newline="\n") as fh:
            fh.write(PCH_HEAD)
        rc, _out = run_tool(["/nologo", "/c", "/O2"] + list(cl) + [
            "/Ycatomic", "/Fp" + tmp, "/Fo" + os.path.join(d, "pch_%d.obj" % os.getpid()), cpp])
        if rc == 0 and os.path.exists(tmp):
            try:
                os.replace(tmp, pch)
            except OSError:              # another process moved its copy in first
                pass
        for x in (tmp, cpp, os.path.join(d, "pch_%d.obj" % os.getpid())):
            try:
                os.remove(x)
            except OSError:
                pass
    _PCH[key] = ["/Yuatomic", "/Fp" + pch] if os.path.exists(pch) else []
    return _PCH[key]


_BYFUNC_SAID = []


def _byfunc_ran(cfg_text, log_text):
    return "\nbegin " not in "\n" + cfg_text or "\n# byfunc " in "\n" + log_text[:4096]


def byfunc_said(cfg_text, log_text):
    """False (and one line on stderr per process) when the config asked for one function's events from its start
    (`begin`) and the c2trace.dll that ran does not know that: its log holds every function (the readers select the
    function from it, so results are the same, only slower)."""
    if _byfunc_ran(cfg_text, log_text):
        return True
    if not _BYFUNC_SAID:
        _BYFUNC_SAID.append(1)
        sys.stderr.write("c2trace: the c2trace.dll that ran this compile cannot start a function's log before c2 names it "
                         "(directive `begin`): every function was logged, slower with the same result; reinstall it: "
                         "C2_BUILD=%s uv run tools/c2trace.py install (%s, or a compile server's copy)\n" % (
                             c2build.name(), os.path.join(TBIN, "c2trace.dll")))
    return False


def default_build_hint():
    """A line for a failed front end when no compiler was chosen: the default is cl 14.00, and a source written for
    a later one fails in it (`error C3861: '_mm_cvtss_f32': identifier not found`)."""
    if os.environ.get("C2_BUILD"):
        return ""
    return ("\nthe compile failed under the default compiler (%s); if the project uses another, pass --c2 15.00 (or "
            "set C2_BUILD): `--c2 13.10`, `--c2 15.00`, `--c2 17.00`, see AGENTS.md" % c2build.name()[:5])


def run_trace(src, hook_texts, cl, maxn=None, keep=None, exit_all=False, quiet=False, func=None, force=None, byfunc=None):
    """Compile src with the traced c2; returns (img, hooks, rc, cl output, raw log text).
    Relative `src` and `keep` paths are taken against the caller's cwd (resolved here, before anything runs elsewhere).
    func: a --func value; events are then logged only while that function is compiled (write_cfg; default: the
    environment variable C2TRACE_FUNC if set, else the tool's own --func; False or C2TRACE_FUNC= empty: everything).
    force: c2force's directive file (False: none) instead of env C2FORCE (force_file), for compiles from threads.
    byfunc: (--func value, k, j): only that function's events, those before _CurFunc names it included; hook_texts[k] is
    SymInit's entry, hook_texts[j] the IL reader's (symkeys, opsites; write_cfg, byfunc_said)."""
    src = os.path.abspath(src)
    if not os.path.isfile(src):
        # before anything is written: a script that passed a relative source from the wrong cwd used to leave one
        # keep directory per call with only c2trace.cfg in it (the stray b/k_wm_b000.. at the repository root)
        sys.exit("c2trace: %s: no such source file" % src)
    keep = keep_path(keep) if keep else keep
    if (TBIN, ORIG_C2) not in _IMAGES and (
            open(os.path.join(TBIN, "c2.dll"), "rb").read() == open(ORIG_C2, "rb").read() or
            not os.path.exists(os.path.join(TBIN, "c2trace.dll"))):
        sys.exit("traced toolchain not installed: uv run tools/c2trace.py install")
    _IMAGES[(TBIN, ORIG_C2)] = True     # checked once per process (two whole DLLs read and compared each time)
    # one Image per process and build: reading c2.dll and its index was ~0.1 s of every traced compile (realize
    # compiles up to 80 variants in one process); parse_hook only reads it
    ik = (c2build.name(), ORIG_C2)
    img = _IMAGES.get(ik)
    if img is None:
        img = _IMAGES[ik] = Image("c2")
    hooks = [parse_hook(img, h) for h in hook_texts]
    ff = force_file(force)
    fhooks = hooks
    if os.environ.get("C2FEED"):        # c2feed (tools/c2feed.py): replace one function's IL at Lower's entry
        fd = parse_hook(img, os.environ.get("C2FEED_AT") or "@Lower@4")   # or an earlier pass (c2feed.md "Early")
        fd["feed"] = hashlib.sha1(open(os.environ["C2FEED"], "rb").read()).hexdigest()   # in the cfg: the cache key
        fhooks = hooks + [fd]
    if ff:               # c2force: the decision point goes last (it logs only `# c2force` lines); callers get `hooks`
        fhooks = force_hooks(img, hooks, fhooks, ff)
    d = keep or tempfile.mkdtemp(prefix="c2trace_")
    os.makedirs(d, exist_ok=True)
    cfg, log = os.path.join(d, "c2trace.cfg"), os.path.join(d, "c2trace.log")
    write_cfg(cfg, img, fhooks, maxn, exit_all, func, forced=bool(ff), byfunc=byfunc)
    if os.path.exists(log):
        os.remove(log)
    stem = os.path.splitext(os.path.basename(src))[0]
    asm, obj = os.path.join(d, stem + ".asm"), os.path.join(d, stem + ".obj")
    pdb = [] if any(a[:3] in ("/Fd", "-Fd") for a in cl) else ["/Fd" + os.path.join(d, stem + ".pdb")]
    # ^ with /Zi every compile would otherwise share vcNN.pdb in the cwd: parallel sweeps then fail with C1033
    ltcg_mode = os.environ.get("C2TRACE_LTCG", "") not in ("", "0")   # the code /LTCG generates (c2fltcg.py)
    yu = atomic_pch(cl, src) if not ff and not ltcg_mode else []
    args = ["/nologo", "/c", "/O2"] + cl + pdb + ["/FAsc", "/Fa" + asm, "/Fo" + obj] + yu + [os.path.abspath(src)]
    if ltcg_mode:
        import c2fltcg
        _p = c2fltcg.prepare(src, cl)   # (the link's arguments are in the key: a plan that changes is another compile)
        args = ["LTCG", _p["dir"], " ".join(_p["args"])] + args + [open(os.environ["C2TRACE_LTCG_CONV"]).read()
                                                                   if os.environ.get("C2TRACE_LTCG_CONV") else ""]
    k = ccache.key(src, args, [open(cfg).read(), ccache.file_sha(os.path.join(TBIN, "c2.dll")),
                               ccache.file_sha(os.path.join(TBIN, "c2trace.dll")), "trace"] +
                   (["force", open(ff, errors="replace").read()] if ff else []))
    hit = ccache.get(k)
    # a full log an older c2trace.dll (a compile server's) wrote for a one-function trace: not a result to reuse
    whole = lambda p: bool(byfunc) and not _byfunc_ran(open(cfg).read(), open(p, encoding="latin-1").read(4096))
    if hit and whole(os.path.join(hit, "log")):
        hit = None
    ccache.disk_guard(d)            # a full disk truncates logs, listings and objects without an error: stop first
    t0 = time.time()
    STATS["cached" if hit else "compiles"] += 1
    if hit:
        info = ccache.meta(hit)
        for name, dst in (("log", log), ("asm", asm), ("obj", obj)):
            if os.path.exists(os.path.join(hit, name)):
                shutil.copy(os.path.join(hit, name), dst)
        rc, out = info["rc"], info["out"]
    else:
        r = None if ff or ltcg_mode else run_remote(args, cfg, log)    # c2force: this checkout's c2trace.dll (a server's may predate it)
        if ltcg_mode:
            r = c2fltcg.link_traced(src, cl, d, cfg, log, ff)
        if r and os.path.exists(log) and any(x.startswith("set fpdump 1") for x in open(cfg)) and \
                "# fpdump 1" not in open(log, errors="replace").read(4096):
            # the compile server's c2trace.dll predates the x87 view ('&', `set fpdump`): compile here instead
            if not _FPDUMP_SAID:
                _FPDUMP_SAID.append(1)
                sys.stderr.write("c2trace: the compile server's c2trace.dll has no x87 view ('&' spec): compiled here; "
                                 "redeploy %s there\n" % TBIN)
            os.remove(log)
            r = None
        if r and os.path.exists(log) and any(x.startswith("set gdump 1") for x in open(cfg)) and \
                "# gdump 1" not in open(log, errors="replace").read(4096):
            # the same for the globreg view ('^', `set gdump`, c2regs.py --pieces)
            if not _FPDUMP_SAID:
                _FPDUMP_SAID.append(1)
                sys.stderr.write("c2trace: the compile server's c2trace.dll has no globreg view ('^' spec): compiled "
                                 "here; redeploy %s there\n" % TBIN)
            os.remove(log)
            r = None
        env = dict({"C2TRACE_CFG": msvc.winpath(cfg), "C2TRACE_LOG": msvc.winpath(log)},
                   **({"C2FORCE": msvc.winpath(ff)} if ff else {}))
        rc, out = r or fecache.compile(         # the front end's output is reused when only the hooks differ
            args, src, TBIN, lambda a: run_tool(a, extra_env=env), _build_x86,
            clean=lambda: os.path.exists(log) and os.remove(log))
        if yu and rc != 0:              # the precompiled header refused (C2859 / C1083 ..): the plain compile decides
            if os.path.exists(log):
                os.remove(log)
            rc, out = run_tool([a for a in args if a not in yu],
                               extra_env={"C2TRACE_CFG": msvc.winpath(cfg), "C2TRACE_LOG": msvc.winpath(log)})
        if os.path.exists(log) and rc >= 0 and _log_ended(log) and not whole(log):
            # a compile killed by a signal (rc < 0) left a partial log: not a result; nor a log without the DLL's
            # closing `# end seq` line (its process killed with the caller's: a truncated 5 MB of 100 MB was cached
            # and replayed as a trace without the function, M&B 0x4caa40)
            ccache.put(k, {"log": log, "asm": asm, "obj": obj}, {"rc": rc, "out": out, "src": os.path.abspath(src)})
        ccache.disk_guard(d, when="after a compile")
        if os.path.exists(log) and rc == 0 and not _log_ended(log):
            # cl succeeded but the trace has no closing `# end seq` line: truncated (a full disk; M&B's RunPod run
            # read such logs as traces without the function, 26 garbage rows). Not a result.
            msg = ("the trace log %s has no closing `# end seq` line although cl succeeded: truncated (a full disk?); "
                   "not read" % log)
            sys.stderr.write("c2trace: " + msg + "\n")
            print("# ERROR " + msg)
            sys.stdout.flush()
            sys.exit(2)
    STATS["seconds"] += time.time() - t0
    if not os.path.exists(log):
        sys.stdout.write(out)
        sys.exit("no log: the compile failed before c2 ran (cl rc %d)%s" % (rc, default_build_hint()) if rc else
                 "no log written: c2trace.dll did not load or C2TRACE_* did not reach wine")
    if rc == LOGCAP_RC:             # a log at its size cap (GBs): only its tail, which says so
        with open(log, "rb") as f:
            f.seek(max(0, os.path.getsize(log) - 4096))
            text = f.read().decode("latin-1")
    else:
        text = open(log, errors="replace").read()
    if byfunc:
        byfunc_said(open(cfg).read(), text)
    if "\nset fename 1" in "\n" + open(cfg).read() and "# fename 1" not in text[:4096]:
        sys.stderr.write("c2trace: the c2trace.dll that ran this compile predates `set fename` (a compile server's copy: "
                         "redeploy %s there, or C2TRACE_REMOTE=0): call-target and label names in the plain IL dump "
                         "are the old, wrong ones\n" % TBIN)
    if c2build.get("dll", {}).get("ssrn") and "# c2trace" in text[:4096] and "# ssrn " not in text[:4096]:
        sys.stderr.write("c2trace: %s is older than this build's table (no `set ssrn`): the IL dump lacks callee names and "
                         "constants, and c2force's checks read less; reinstall it: C2_BUILD=%s uv run tools/c2trace.py "
                         "install\n" % (os.path.join(TBIN, "c2trace.dll"), c2build.name()))
    if keep:
        if not quiet:
            print("# kept %s" % d)
    else:
        shutil.rmtree(d, ignore_errors=True)
    return img, hooks, rc, out, text


def pipe_safe(fn, *args):
    """fn(*args), but a reader that goes away (`c2trace.py regmap ... | head`) ends the program quietly with status
    141 (128 + SIGPIPE, as a C tool would), instead of a BrokenPipeError traceback. Only stdout's own pipe counts: a
    broken pipe elsewhere (a socket) is re-raised."""
    try:
        try:
            return fn(*args)
        finally:                             # also on sys.exit (argparse --help): the buffer is written here
            sys.stdout.flush()
    except OSError as ex:                    # Windows: a closed pipe is EINVAL on flush, not EPIPE
        if not isinstance(ex, BrokenPipeError) and not (os.name == "nt" and ex.errno == 22):
            raise
        try:
            sys.stdout.flush()
            ours = _stdout_closed()
        except OSError:
            ours = True
        if not ours:
            raise
        try:                                 # the interpreter flushes stdout again at exit: send that to /dev/null
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except OSError:
            pass
        os._exit(141)


def _stdout_closed():
    """True when stdout is a pipe whose reader has closed it (a zero-byte write does not tell; poll does)."""
    import select
    try:
        p = select.poll()
        p.register(sys.stdout.fileno(), select.POLLOUT)
        return any(ev & (select.POLLERR | select.POLLHUP) for _, ev in p.poll(0))
    except (OSError, AttributeError, ValueError):
        return os.name != "nt"               # Windows has no poll: stdout just flushed fine, so it is not closed


def ltcgcfg(out, ff=None):
    """Write a trace config for an /LTCG link run with the traced toolchain (T41): VS8_ROOT=work/toolchain/vs2005-trace
    C2_BOX=0 C2TRACE_CFG=<Z: path> C2FORCE=<Z: path> tools/ltcg.py ... With the directive file ff, every c2force hook
    its lines need (as a compile's); without, only the callee-convention hook (`conv`)."""
    img = Image("c2.dll")
    if ff:
        hooks = force_hooks(img, [], [], ff)
    else:
        cp = force_point("conv")
        if not cp:
            sys.exit("c2trace ltcgcfg: no conv point for this build")
        h, e = parse_hook(img, cp["entry"]), parse_hook(img, cp["end"])
        h["fconv"], e["fconv"] = 1, 2
        hooks = [h, e]
    write_cfg(out, img, hooks, forced=True)
    print(out)


def main():
    if sys.argv[1:2] == ["install"]:
        return install()
    if sys.argv[1:2] == ["ltcgcfg"]:
        return ltcgcfg(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)
    if sys.argv[1:2] == ["scratch"]:
        import c2scratch
        return c2scratch.main(sys.argv[2:])
    if sys.argv[1:2] == ["merges"] or sys.argv[1:2] == ["il"] and "--merges" in split_cl(sys.argv[2:])[0]:
        import c2merges
        return c2merges.main(sys.argv[2:])
    if sys.argv[1:2] == ["il"]:
        import c2il
        return c2il.main(sys.argv[2:])
    if sys.argv[1:2] == ["regmap"]:
        import regmap
        return regmap.main(sys.argv[2:])
    if sys.argv[1:2] == ["regs"]:
        import c2regs
        return c2regs.main(sys.argv[2:])
    if sys.argv[1:2] == ["slots"]:
        import c2slots
        return c2slots.main(sys.argv[2:])
    if sys.argv[1:2] == ["loopheads"]:
        import c2loops
        return c2loops.main(sys.argv[2:])
    ap = argparse.ArgumentParser(usage=__doc__.replace("%", "%%"))   # argparse %-formats the usage text
    ap.add_argument("-H", "--hook", action="append", default=[])
    ap.add_argument("--exit", action="store_true")
    ap.add_argument("--max", type=int)
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--keep")
    ap.add_argument("--func")            # log only while this function is compiled (default: C2TRACE_FUNC)
    ap.add_argument("src")
    ap.add_argument("cl", nargs="*")     # cl arguments without `--` (c2ltcg.py raw passes them so)
    argv, cl = split_cl(sys.argv[1:])    # options anywhere before `--`; everything after it goes to cl unchanged
    a = ap.parse_args(argv)
    img, hooks, rc, out, text = run_trace(a.src, a.hook or DEFAULT_HOOKS, a.cl + cl, a.max, a.keep, a.exit,
                                          func=a.func)
    sys.stdout.write(out)
    sys.stdout.write(decode(text, hooks, a.raw))
    return rc


if __name__ == "__main__":
    sys.exit(pipe_safe(main))
