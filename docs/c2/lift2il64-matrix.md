# x64 lifter support matrix (`lift2il64.py`, `x64check.py`, `ehinfo64.py`)

Companion to [lift2il64.md](lift2il64.md), [lift2il64-unsupported.md](lift2il64-unsupported.md) and
[support-matrix.md](support-matrix.md). Scope: **PE32+ x64** machine code, MSVC cl 17.00 / 19.16 / 19.29 / 19.38.
The 32-bit lifter is [lift2il-matrix.md](lift2il-matrix.md).

**Legend:** ✅ verified/works · ◐ partly (see note) · — refused/not supported · ? not checked · n/a other lifter.

## 1. Compiler build cross product

| Build | Lifting / fixture match | 128-bit SSE / VEX / FMA | 256-bit `ymm` AVX2 | 512-bit `zmm` AVX-512 | C++ EH metadata | Evidence / notes |
|---|---|---|---|---|---|---|
| cl 17.00.61030-x64 | ✅ core; retail sample **51%** exact (82% ≤32 B) | ✅ | ✅ | — fail-closed | ✅ FH3 (`try/catch(...)`, RAII; other objects limited) | main development target; `lift2il64.md` sample table and unsupported inventory (`lift2il64-unsupported.md`: 218 lifted, 23 refused by name, 86 never on lifted path) |
| cl 19.16.27054-x64 | ◐ `6/7` clean fixture; sole core diff `lift_branch_clamp` (1 insn / 2 B) | ◐ `6/6` lift/build, `2/6` `MATCH`, `3/6` shape 0 | ◐ `6/6` lift/build, `2/6` `MATCH`, `5/6` shape 0 | — fail-closed | ✅ FH3 (`ehinfo64`) | `port-1916.md`; `--c2 19.16` works without `C2_CL64` via `msvc.py` fallback; `roundtrip.py` refuses (x86-only) |
| cl 19.29.30159-x64 | ◐ `7/7` clean fixture | ◐ `6/6` lift/build, `4/6` `MATCH`, `6/6` shape 0 | ◐ `6/6` lift/build, `4/6` `MATCH`, `5/6` shape 0 | — fail-closed | ◐ FH4 (`ehinfo64` decodes; `eh_wrap` parity `2/2`; byte-exact EH limited) | `port-1929.md`; `--c2 19.29` works without `C2_CL64`; FH4 `FuncInfo4` / `SepIPtoStateMap4` |
| cl 19.38.33145-x64 | ✅ fixture `/O2` **27/27**, `/O1` **6/6** `MATCH`; TLS **2/2** `MATCH` | ✅ AVX2 fixture **7/7** `MATCH` (128/256-bit VEX add/mul/broadcast/FMA/store; `vaddss` on vector) | ✅ AVX2 fixture includes 256-bit; mixed scalar/packed `dots8` shape 5 near miss | — fail-closed (`zmm` refused) | ◐ FH4 (`ehinfo64` decodes + try wrapper; byte-exact blocked by catch landing blocks / RAII layout) | `tests/data/lift1938/`, `lift1938_x64_tests`; fixes `cdq/cqo`, scalar min/max, `bsf/bsr` zero default, `__mulh`, TLS `tlsdef`, VEX scalar-on-vector, `/GS` names |

## 2. Construct / instruction support

| Area | Status | Notes |
|---|---|---|
| Leaf / linear integer code, branches, loops, calls, callee-saved regs, struct return, virtual calls | ✅ | core fixtures and 19.38 `/O2` probes |
| Scalar SSE float/double | ✅ | 19.38 min/max as source ternary; SSE ops through `_mm_*_ss/sd`; `fconv` named double-conversion temp remains a known near miss on 17.00 and 19.38 |
| Packed SSE / 128-bit VEX / AVX2 | ✅ / ◐ | 19.38 `/arch:AVX2` 7/7 `MATCH`; 19.16/19.29 partial as table above; AVX2 mixed scalar/packed `dots8` compiles but shape 5 off |
| 256-bit `ymm` AVX2 | ✅ | supported and tested; 19.16/19.29 partial byte-exact as table above |
| 512-bit `zmm` / AVX-512 | — | fail-closed with `Unsupported` (512-bit `zmm`); not ported |
| Integer 64-bit ops, div/mod, rotates, popcnt | ✅ | `cdq`/`cqo` dividend web fix; 19.38 `gcd`, `div64`, `mod64` `MATCH` |
| `bsf`/`bsr` zero default | ✅ | `bsr_select` folds the zero-flag `cmov` arm into `_c2_bsr32`/`_c2_bsf32`; 19.38 `clz32`/`bitscanf` `MATCH` |
| `__mulh` / `__umulh` | ✅ | 19.38 argument order matches cl's `mov rax, b; imul a` lowering; `mulhi` `MATCH` |
| Bitfield / shifts / flags / setcc / `sbb` masks | ✅ / ◐ | common forms supported; a single `sbb` mask without preceding compare is unsupported (inventory) |
| TLS | ✅ | 19.38 `tlsget`/`tlsset` `MATCH` with `tlsdef` variant; `x64check` compares TLS by `.tls` offset; synthetic TLS directory in no-CRT fixture |
| `/GS` cookie/checker | ✅ | 19.38 verified prologue/epilogue; `lift2il64.check` passes `__security_cookie` / `__security_check_cookie` names to `x64check` |
| C++ EH | ◐ | FH3: `try/catch(...)`, RAII wrappers, `ehobj64` constructors; FH4: `ehinfo64` decodes `FuncInfo4`, `try` wrapper offered; catch landing blocks/other destructor objects remain incomplete |
| Small switch (no jump table) | ◐ | 19.38 lowers to compare chain; lifter structures as nested `if`s (`sw` shape 5) |
| Auto-vectorized / expression-temp loops | ◐ | scheduling/unroll shape differences (`cntbits`, `sumloop`, `vcopy`); not a semantic failure |
| Named double conversion temps | ◐ | extra dead `xorps`/`movaps` (`fconv`, same on 17.00) |
| Large retail x64 sample (17.00) | ✅ measured | 1,000 functions: 51% exact, 4% close, 7% near; 82% exact ≤32 B; see `lift2il64.md` |

## 3. Companion tools

| Tool | Status | Notes |
|---|---|---|
| `lift2il64.py il/unit/check/bench` | ✅ | 17.00–19.38; `check` tries variants; `--c2` / `C2_BUILD` / `C2_CL64`; `x64check` runs with `/GS-` default and `/GS` checked |
| `x64check.py` | ✅ | byte + relocation comparison, TLS/`.tls`, `FUN_`/`g_`/`DAT_`/`LAB_` names, placeholder resolution incl. defined TLS symbols |
| `ehinfo64.py` | ✅ | FH3 (17.00/19.16) and FH4 `FuncInfo4` (19.29/19.38) decode |
| `x64metrics.py` | ✅ | edits, shape (edits ignoring registers/slots), mapcost, regpairs |
| `tidy64.py` / `tidycheck64.py` | ✅ | readable rewrite keeping a match; PACKDIR workflow |
| `frameinfo64.py` / `regfix64.py` | ✅ (17.00 NColor) | return/out slots; `--from-ncol --want-regs`; stack/slot reports |
| `ehlocal64.py` / `ehobj64.py` | ◐ | FH3/FH4 helper experiments; not universal byte-exact EH |
| `roundtrip.py` | — | x86-only; refuses on x64 |

## 4. Verification and known limits

- Committed 19.38 fixture: `tests/data/lift1938/` (`probes`, `avx`, `tls`, `eh`, `gs`; sources + `make_fixture.py` +
  `index.json`); test `lift1938_x64_tests`: **11/11** checks, live `MATCH` on 27 `/O2` probes, 7 `/arch:AVX2`, 2 TLS,
  6 `/O1`; `test_msvc_1916_1929`: **45/45**.
- 19.16/19.29 fixture results are in `port-1916.md` / `port-1929.md`; 17.00 benchmark and 218/23/86 instruction
  inventory are in `lift2il64.md` / `lift2il64-unsupported.md`.
- Known unsupported/refused inventory is build-dependent: 17.00's 23 refused mnemonics (`adc`, `pushfq`, `cpuid`,
  `ldmxcsr`, `repne scas*`, vector `pmuludq`/`haddps`/`cvttpd2dq`/`pmovmskb`/`sqrtpd`/`pminsw`/`paddusw`/`movntdq`/
  `pmulld`, ...) are documented in `lift2il64-unsupported.md`; 19.38 fixes `minsd/maxsd/minss/maxss`, `__mulh`,
  TLS/VEX scalar-on-vector and `cdq`/`cqo`. No `zmm` support on any build.
