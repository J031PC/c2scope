# Tool × compiler cross product (19.38 focus)

Companion to [support-matrix.md](support-matrix.md): the full cell text and change history are there. This view
puts **cl 19.38 x64** (Visual Studio 2022 17.8, `c2.dll` `19.38.33145`, PE32 Hostx86/x64) first, then shows the
compact tool × build grid and the 19.38-specific measurements and limits.

**Legend:** ✅ works · ◐ partly (see note) · — not ported / refuses cleanly · n/a not applicable · ? not checked.

## 1. 19.38 by tool and capability

| Tool | Capability / command | 19.38 | Notes |
|---|---|---|---|
| `c2trace.py` | IL dump, plain `%` | ◐ | Names, constants, register operands work; line numbers follow the compiler's Allman-`{` +1 convention and plain branch targets print `s<raw>` |
| `c2trace.py` | IL dump, extended `%+` | ◐ | Verified with constants, switch cases, EH notes; extended dump does not make the plain-target caveat disappear |
| `c2trace.py` | pass tracing, `il --diff`, `@Schedule@8 → @Encode@4` | ✅ | 19.38 tuple/leaf offsets, switch case nodes, EH pseudo-opcodes and register names are mapped |
| `c2trace.py` | `regs`, `scratch` | — | Refuses cleanly; use `ncolsim.py ilbench` on x64 |
| `c2trace.py` | `slots` | ✅ | 19.38 StackPack probes and SBV layout |
| `c2trace.py` | `merges` | ✅ | `FgDoCommonTailMerge` walk/size probes, `/O2` and `/O1` verified |
| `c2ncol.py` + `ncolsim.py` | `prio`, `replay`, `sim`, `why`, `whatif`, `ilin`, `ilprio`, `ilsim`, `ilfull` | ✅ | Python; `prio` 1816/1816, `replay` 1639/1639 int + 90/90 xmm, `sim` 1729/1729, `ilfull` replay 1639/1639 + 90/90 and sim 1729/1729 |
| `c2ncol.py` + `ncolsim.py` | Rust `c2scope ncolsim` | ✅ | `prio`, `replay`, `sim` match Python on the 19.38 corpus: 1816 / 1639+90 / 1729; `ilfull` remains Python-only |
| `c2ncol.py` + `ncolsim.py` | `ilbench`, `ncolspill.py` | ✅ | IL-boundary NColor path and spill/split report work on 19.38 exports |
| `c2sched_x64.py` | `--il`, `--predict`, `--check`, `--ready`, `diff` | ◐ | Atom model with fusion hold, 19.38 register numbers/regsets, partial-vector anti-edge widening and synthetic rows for 19.38-only opcodes; predicted DAG and issue order match the fixtures (c1 11/11, sum 13/13, xmm 33/33, avx512 13/13, fold 22/22, vm 55/55, lz 66/66, sortx 96/96 order). Still missing 2 scheduling-added sortx edges |
| `schedwant.py` | region replay / wanted source edit | ✅ | Live `schedwant17b.c` finds `move:2>6`; Python and Rust agree; falls back to the traced DAG when predicted order differs |
| `symkeys.py` | `keys`, `sites`, `whatif`, `levers` | ✅ | 100% key replay across 42/42 functions in 6 `symkeys*.cpp` fixtures, including inlinees and 19.38 inlined `MscMergeSort` |
| `addrwhy.py` | NColor / folded-OPADD sort diagnosis | ✅ | NColor diagnostics and folded-sort sites; no `c2force` oracle line (19.38 has no `force` table) |
| `c2slots.py` + `slotwant.py` | `what`, `search`, `want`, clone/listing checks | ✅ | Exact model replay and final-offset match on `/GS`, `QSortColors`, pushed registers and `_alloca`; Python and Rust identical |
| `c2merges.py` | `merges` / tail-merge probes | ✅ | Tail and fall-through merges live-verified at `/O2` and `/O1` |
| `neartriage.py` | near-miss classification | ✅ | `--image` on 19.38 DLL + draft; issue-order hint points at `c2sched_x64.py --ready` |
| `inlinefind.py` | inlined/called/written-out/lacking | ✅ | Live on `drafts.cpp` compiled/linked by 19.38 |
| `loadcse.py` | load CSE / kill-call diagnosis | ✅ | Verified on `tests/data/loadcse.cpp` |
| `icount.py` | extra/missing instruction attribution | ✅ | Self-compare 24/24, 0 extra/missing; `regs`/`scratch` events remain unported on this build |
| `lift2il64.py` | `check --c2 19.38` | ◐ | Runs and lifts (shape 0) but was not byte-exact on the two probes tried |
| `calleesum.py`, `tsweep.py`, `xdata.py`/`ehinfo64.py`, `c2ltcg.py` | shared-code tools | not rechecked | Work on 19.29; not rechecked in the 19.38 wrap-up |
| `c2force.py` | force decisions | — | Refuses cleanly; no 19.38 force sites ported |
| `judge.py` | equivalence judge | — | Refuses cleanly (x86 only) |
| `regback.py` | register snapshot / reversal | n/a | No x64 register snapshot on this build; use `ncolsim ilbench` |

## 2. 19.38 × peer x64 builds (compact cross product)

| Tool | 19.38 x64 | 19.29 x64 | 19.16 x64 | 17.00 x64 | 17.00 x86 |
|---|---|---|---|---|---|
| `neartriage` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `inlinefind` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `c2force` | — | — | — | ✅ | ✅ |
| `c2ncol`/`ncolsim` (`regs` model) | ✅ | ✅ | ◐ | ✅ | ✅ (Python only) |
| `icount` | ✅ | ✅ | ✅ | ✅ | ✅ |
| IL dump (`c2trace il`) | ◐ | ✅ | ✅ | ✅ | ✅ |
| `c2sched_x64` | ◐ | ✅ | ◐ (`diff` only) | ✅ | — |
| `schedwant` | ✅ | ✅ | — | ✅ | — |
| `symkeys` | ✅ | — | — | ✅ | — |
| `addrwhy` | ✅ | — | — | ✅ | — |
| `slots`/`slotwant` | ✅ | ✅ | — | ✅ | — |
| `regback` | n/a | n/a | n/a | n/a | — |
| `scratch` | n/a | n/a | n/a | n/a | — |
| `lift2il64` / lifter | ◐ | ◐ | ◐ | ✅ | — |
| `judge` | — | — | — | — | ? |
| profile/block-order forcing | — | — | — | ◐ (counts/layout) | ✅ |

## 3. Full build grid (status summary)

| Tool | 12.00 | 13.00.9044 | 13.00.9466 | 13.10 | 14.00 | 15.00 | 17x86 | 17x64 | 19.16 | 19.29 | **19.38** | x360-14 | x360-15 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `neartriage` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **✅** | — | — |
| `inlinefind` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **✅** | — | — |
| `c2force` | ✅ | — | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | — | **—** | — | — |
| `regs`+`rasim` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ◐ | ✅ | **✅** | ✅ | ✅ |
| `icount` | ◐ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **✅** | ✅ | ✅ |
| IL dump | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **◐** | ✅ | ✅ |
| `c2sched` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ◐ | ✅ | **◐** | ✅ | ✅ |
| `schedwant` | ✅ | ? | ? | ✅ | ✅ | ✅ | — | ✅ | — | ✅ | **✅** | ✅ | ◐ |
| `symkeys` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | — | — | **✅** | ✅ | ✅ |
| `addrwhy` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | — | — | **✅** | ✅ | ✅ |
| `slots`/`slotwant` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | — | ✅ | **✅** | — | — |
| `regback` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | n/a | n/a | n/a | **n/a** | n/a | n/a |
| `scratch` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | n/a | n/a | n/a | **n/a** | n/a | n/a |
| lifter | ? | — | — | ✅ | ✅ | ✅ | — | ✅ | ◐ | ◐ | **◐** | — | — |
| `judge` | ? | ? | ? | ? | ✅ | ✅ | ? | — | — | — | **—** | — | — |
| profile/block order | n/a | n/a | n/a | n/a | pad | pad | ✅ | ◐ | — | — | **—** | — | — |

## 4. 19.38 NColor cross product (measured)

15 `tests/data/ncol` sources that compile locally (198 functions, 1816 candidates):

| Mode | Metric | 19.38 result | Python | Rust |
|---|---|---|---|---|
| traced | `prio` | **1816 / 1816** | ✅ | ✅ |
| traced | `replay` | **1639 / 1639 int + 90 / 90 xmm** | ✅ | ✅ |
| traced | `sim` | **1729 / 1729** | ✅ | ✅ |
| IL-only | `ilfull` replay | **1639 / 1639 int + 90 / 90 xmm** | ✅ | — |
| IL-only | `ilfull` sim | **1729 / 1729** | ✅ | — |

Key 19.38-specific model pieces: `prio_input` captured at `1035e993`; one appearance cursor; `swcase` word-9
guard and per-switch liveness grouping; scalar `movsd` and alias-width preferences; `NColIsLousyCoverage` /
`NColTryToImproveAllocation` (`improve`); pre-subsumption ranges `_il_pre_union_1938`; float gate `FUNC+0xfc &
0x2000`; `e8regs` disabled for 19.38. Fixtures: `tests/data/ncol/1938/{sum,flags,vm}.json.gz`.

## 5. 19.38 known limits / follow-ups

- Scheduler: 2 control edges added during scheduling in `sortx.c` are still not predicted; `/LTCG` not covered.
- `lift2il64 check --c2 19.38` lifts but is not yet byte-exact on the probes tried.
- `c2trace il` plain `%` line-number and branch-target caveats remain; extended `%+` is the reliable form for
  cases/constants/EH.
- NColor still leaves `NColMakePhysregAvail`, PGO weights and the constant-fold path unmodelled.
- 19.29 live verification (and PR #39's private 23-fixture dataset) is not available in this checkout; the
  19.38 port is verified from the local 19.38 toolchain and committed fixtures.
