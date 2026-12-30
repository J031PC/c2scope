# Ticket: replace the 19.38 / 19.29 NColor model's heuristic pieces with the algorithm from c2.dll

**Status: OPEN — 19.38 single-region corpus 100% on modelled commands; 19.29 live verification blocked locally.**

**Initial state (when paused for PR review):** the `c2ncol` / `ncolsim` port was not 100%: 19.38
`sim 785/793`, `prio 824/831`, and 19.29 `ilfull sim 2137/2233`. The model had been fitted/tuned around
traces; the next step was to disassemble the real allocator in
`work/toolchain/c2-19.38.33145-x64/VC/Bin/c2.dll`
(PE32 x86-hosted, base `0x10000000`, `CS_MODE_32`) and recover the actual 19.38 algorithms
(priority, ordering, candidate selection, folds, avail/useable, IL-boundary inputs) instead
of continuing to guess formulas from misses. Then verify whether the same binary-derived
model closes the 19.29 IL-only gap (19.29 toolchain is not installed locally).

## Reproduction already done (2026-12-29)

All test sources under `tests/data/ncol` compiled with `--c2 19.38 -- /O2`, exported with
`c2ncol.py --export --il --c2 19.38`, 15 of 18 sources succeeded (missing Win10 SDK headers
blocked `c2.cpp`, `fp.cpp`, `walk.c`: `string.h`, `math.h`). Sources: `c1`, `c2`, `sum`,
`fp`, `calls`, `copies`, `eqif`, `flags`, `fold`, `walk`, `xmm`, `bucket/scope`, and six
`split/*` files (`fmt`, `hmap`, `lz`, `sortx`, `tok`, `vm`).

Exports and full miss lists are kept at
`/private/var/folders/wr/mf569sn926sbyxfqgdct0ymw0000gn/T/opencode/ncol38/`
(`*.json`, `prio.out`, `replay.out`, `sim.out`, `ilfull.out`). The repo working tree had no
tracked edits for this investigation.

### Counts on the 15 exported sources

- `prio` 1802/1816 (14 misses)
- `replay` 1635/1639 int + 90/90 xmm (4 int misses)
- `sim` 1715/1729 (14 misses; first 10 shown)
- `ilfull` replay 1595/1639 int + 79/90 xmm; sim 1631/1729 (98 misses; first 10 shown)

### Concrete 19.38 `prio` misses (traced vs model)

- `h_loop s9`: 3462 vs 4294
- `frame t941`: 148 vs 147
- `frame t938`: 2400 vs 2816
- `frame t915`: 1913 vs 2361
- `lz_compress t1849`: -11748 vs -11620
- `lz_compress head$1`: -16068 vs -15940
- `qsort_int s26`: 79144 vs 83240
- `qsort_int a$1`: 55828 vs 64020
- `qsort_int s25`: -443 vs 2817
- `qsort_int s23`: -1003 vs 1189
- `heapsort_recs v$1`: 4232 vs 5480
- `heapsort_recs t416`: 1868 vs 3116
- `sum t471`: 137 vs 136
- `sum s9`: 621 vs 749

### Concrete 19.38 `replay` misses

- `vm_run t679`: traced `rdx`, model `rax`; ranges `[[42,66],[166,168]]`
- `vm_run code$1`: traced `r8`, model `rbp`; ranges `[[9,76],[77,82],[83,88]]`
- `vm_run r1$1`: traced `r10`, model `rax`; ranges `[[25,76],[77,82],[83,88]]`
- `vm_run r2$1`: traced `r11`, model `rax`; ranges `[[28,76],[77,82],[83,88]]`

Notably the model picks `rax` where the trace picks other registers even though `rax` availability
ends at 44/45/55 while the later range starts at 64/166 (the model's nearest-interval prefs are
shown in `replay.out`).

### Concrete 19.38 `sim` misses

`lz_compress head$1` (r9/rbx), `merge_runs b$1` (rsi/rdi), `qsort_int lo$1` (r12/r13),
`qsort_int hi$1` (r13/r11), `qsort_int s25` (r9/r12), `qsort_int s23` (r11/r9),
`heapsort_recs s682` (rbx/rsi), `heapsort_recs t416` (rsi/rbx), `vm_run t679` (rdx/rax),
`vm_run code$1` (r8/rbp); full list in `sim.out`.

### Concrete 19.38 `ilfull` misses

- replay: `h_wide t70` (traced `rcx`, model `rax`), `?try_float... w$1` (xmm2/xmm1),
  `loads s$1` (rbx/r8), `format s475` (rax/rbp), `format n$1` (rdx/rbp), `format s474`
  (r8/rbp), `format t1515` (rax/rcx), `format t1512` (rax/rcx), `format s473` (rcx/rbp),
  `format t1517` (rax/r8)
- sim: `h_wide t70` (rcx/rax), `h_wide a$1` (rax/r9), `?try_float... w$1` (xmm2/xmm1),
  `loads s$1` (rbx/r8), `format b$GSCopy$1` (rbx/r15), `format t1633` (rax/rcx),
  `format t1666/t1667/t1635` (rax/rcx), `format t1632` (rcx/rdx)

## Next steps once resumed

1. Disassemble 19.38 `NColor` / `NCol*` routines in c2.dll and compare the actual loops/logic
   against `ncolsim.prio()`, `order_walk()`, `simulate()`, `il_model_state()`.
2. Find the first diverging decision per miss above (tie-break/priority formula/avail interval,
   IL boundary canonicalization/fold/useable/order); implement the binary logic rather than a
   heuristic patch.
3. Commit regression fixtures for the 19.38 misses (and Rust `ncolsim` parity).
4. Check whether the same fixes explain 19.29 `ilfull` misses; obtain 19.29 toolchain only if
   needed for live verification.
5. Update `docs/c2/ncolor.md`, `docs/c2/port-1938.md`, `docs/c2/port-1929.md`,
   `docs/c2/support-matrix.md`.

## Related files

- `tools/c2ncol.py`, `tools/ncolsim.py`, `tools/ncolil.py`
- `tools/c2builds/19.38.33145-x64.json`, `tools/c2builds/19.29.30159-x64.json`
- `tools/c2rs/crates/ncolsim` (Rust parity)
- `work/toolchain/c2-19.38.33145-x64/VC/Bin/c2.dll`
- `docs/c2/ncolor.md`, `docs/c2/port-1938.md`, `docs/c2/port-1929.md`

## Progress (2026-12-30)

Decompiled from 19.38 `c2.dll` (NColPrioritizeCandidates `0x1035e897`, NColMdAdjustPriority `0x1035eec5`,
NColBestCoverage `0x102a04c0`, NColAddToPreferences `0x10226b8b`); fixed real model bugs rather than fitting:

- **Priority-instrument timing:** `NColProcessCandidate` entry sees lifetime ranges/apps extended during earlier
  candidates' allocation; `NColPrioritizeCandidates` uses one appearance cursor over the prioritization-time lists.
  Added 19.38 `prio_hook` at `1035e993` (`prio_input` on candidate records), exact cursor in Python + Rust.
  `prio` 1802/1816 -> **1816/1816**; `sim` 1715/1729 -> **1727/1729**.
- **Switch-label word 9:** in 19.38 LABEL word 9 is an offset/line (>1), not 17.00's boolean case flag. `swcase`
  now applies only with 0/1 values, else falls back to branch-unnamed labels. `replay` **1639/1639 int + 90/90 xmm**
  (was 1635 + 90).
- **19.38 preferences/copies:** NColAddToPreferences walks register aliases to the candidate's useable width/bank;
  scalar float copy opcode is `movsd` (17.00 `movsdx`). Conditional on 19.38 exports so 17.00 tests stay unchanged.
  IL-only xmm replay 79/90 -> **90/90**.
- **IL-only honesty:** `il_state` now rebuilds `prio_input` from IL lists; `ilfull` is 1637/1639 int + 90/90 xmm
  replay, 1710/1729 sim (from 1595/1639 + 79/90, 1631/1729).
- Applied swcase/pref guards for 17.00 fixtures so the full existing offline suites pass (55/55 ncolsim suite,
  44/44 `test_msvc_1916_1929.py`); new fixtures `tests/data/ncol/1938/{sum,flags,vm}.json.gz`.

Previous remaining gaps: `sim` 2/1729, `ilfull` 2/1639 + sim gaps, and 19.29 not live-verified because its toolchain
is not installed locally. See the closure below.

## Closure on 19.38 (2026-12-30)

Disassembled 19.38 NColor helpers and implemented the real paths rather than fitting:

- **Partial BestCoverage:** `NColIsLousyCoverage` `0x1038d181` (+ helpers `0x1038d28c`, `0x1038d344`),
  `NColSearchForRegionWithGap` `0x102b03d5`, `NColAdjustWindow` `0x1032c188`,
  `NColTryToImproveAllocation` `0x1032c049` -> `_lousy_coverage`, `_search_gap`, `_adjust_window`, `_try_improve`
  in Python, and `lousy_coverage` / `search_gap` / `adjust_window` / `try_improve` in Rust `ncolsim`.
  `improve` is in `WALK_FULL`. Closes `lz_compress head$1` and `merge_runs b$1`; traced-input `sim` 1727 -> 1729.
- **IL-only pre-subsumption ranges:** `_il_pre_union_1938` maps pre-subsumption webs via `il_premap` plus removed
  copy/fold tuples, replays `il_subsume` dead-first absorption events, unions ranges with `NColInsertRangeList`
  overlap/adjacent-block semantics, and rewrites ranges / first / last / `prio_input`. Closes the remaining
  `NColInsertUse`/fold IL mismatches.
- **19.38 flags/liveness:** float gate is `FUNC+0xfc & 0x2000` (not 17.00's `FUNC+0xe4 & 0x80`); `e8regs` r12-r15
  drop disabled (19.38's `NColMdPerFuncInit` lacks 17.00's `FUNC+0xe8 & 0x1000` test); non-boolean LABEL word 9
  liveness groups each switch's unreferenced labels from its own position to the next switch (Python & Rust).
- **Rust parity:** `c2scope ncolsim` ports `improve` and switch grouping; 19.38 corpus default `prio` 1816/1816,
  `replay` 1639/1639 int + 90/90 xmm, `sim` 1729/1729; `ncolsim_rs_diff.py --quick` 132/132.

Results on the 15-source 19.38 corpus (198 functions, 1816 candidates):

| command | before | after |
|---|---|---|
| `prio` | 1816/1816 | **1816/1816** |
| `replay` int / xmm | 1639/1639 + 90/90 | **1639/1639 + 90/90** |
| `sim` | 1727/1729 | **1729/1729** |
| `ilfull` replay int / xmm | 1637/1639 + 90/90 | **1639/1639 + 90/90** |
| `ilfull` sim | 1710/1729 | **1729/1729** |

17.00 behavior did not regress: offline NColor suites 50/50 (`ncolsim_split_tests` split pre-change expected IL-only
630/596), `tests/test_msvc_1916_1929.py` 44/44, `cargo test -p ncolsim` 1/1. Docs updated in `docs/c2/ncolor.md`
(4.8, 4.9, 12.5-12.7, 14), `docs/c2/port-1938.md`, `docs/c2/support-matrix.md`.

Still open/blocked: 19.29 live verification (no local 19.29 toolchain; PR #39's private 23-fixture dataset is not in
the repo), so whether the same 19.38 fixes close 19.29 remains to be checked; `NColMakePhysregAvail`, `constfold`,
PGO weights of NColBestCoverage.
