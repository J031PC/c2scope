# x86 lifter support matrix (`il2c_lift.py`, `lift2il.py`, `il2c_od.py`)

Companion to [lift2il.md](lift2il.md) and [support-matrix.md](support-matrix.md). Scope: **32-bit x86** machine
code, MSVC 7.1 / 8 / 9 (c2 13.10, 14.00, 15.00); x64 code uses [lift2il64-matrix.md](lift2il64-matrix.md).

**Legend:** ✅ supported/verified · ◐ partly (see note) · — not supported/refused · ? not checked · n/a other lifter.

## 1. Compiler builds

| Compiler build | `lift2il` / `il2c_lift` | `/Od` mode (`il2c_od`) | Notes |
|---|---|---|---|
| VC6 12.00.8966 | ? | ? | not checked; the port targets MSVC 7.1 / 8 / 9 |
| VC6 13.00.9044 | — | — | unsupported build |
| VS2002 13.00.9466 | — | — | unsupported build |
| VS2003 13.10.3052 / 13.10.3077 | ✅ | ✅ | `--c2 13.10`; float types 4004 / 4008; Riscify shapes |
| VS2005 14.00.50727.762 | ✅ | ✅ | default build; main development target |
| VS2008 15.00.30729.1 | ✅ | ✅ | float types 5004 / 5008; `fistp qword` as `X87RoundToInt64` |
| VS2012 17.00 x86 | — | — | NColor x86 backend; not the supported 7.1/8/9 lifter path |
| x64 builds (17.00+) | n/a | n/a | use `lift2il64.py` |
| Xbox 360 (PowerPC) | n/a | n/a | no PowerPC lifter |

## 2. Constructs and features

| Area | Status | Notes |
|---|---|---|
| `if` / `if-else` / else-if chains | ✅ | il2c structuring of forward branches |
| `while` / `for` / `do-while` | ✅ | rotated guard + bottom test as cl emits it |
| `break` / `continue` / early return / `&&` / `\|\|` | ✅ | `degoto.py` rewrites jumps; **no goto ever** (a lift that needs one is `UNSUPPORTED`) |
| Dense `switch` | ✅ | jump tables and byte-indexed two-level tables; sparse switches as compare/if chains |
| Calls | ✅ | cdecl / stdcall / fastcall / thiscall, virtual calls, function pointers, imports, recursion |
| Structs/classes by value | ✅ | dword copies and copy-constructor classes (`FUN_<ctor>`) |
| Integer arithmetic | ✅ | magic-number division, `rep movsd`/`stos` as memcpy/memset |
| `__int64` register pairs | ◐ | add/adc, sub/sbb, shifts, and/or/xor, loads/returns and split halves; unrelated halves are not joined |
| x87 | ✅ | arithmetic incl. integer operands, `fsqrt`/`fabs`/`fsin`/`fcos`/`fpatan`, `fnstsw` parity compares, `fcomi`, `_ftol`, float returns |
| SSE scalar | ✅ | float/double, `cvtss2si`, floor/ceil, `maxss`/`minss` helpers (version-specific helpers) |
| TLS | ✅ | `__declspec(thread)` globals |
| C++ EH (`__CxxFrameHandler3`) | ✅ | static initializers, ctors/dtors, RAII, `new`/`delete`, `try { } catch (...) { ..; throw; }`; requires C++ linkage |
| `/partial` / `--outline` | ✅ | partial draft with `unsupported` comments / basic-block outline |
| `/Od` mode | ✅ | folding, parentheses, packed frame layout, control-flow rewrites, shapes, return values; see limits below |
| `l2c_search.py` | ✅ | semantics-keeping rewrites scored by bytes; a match is proof, a diff is a lead |

## 3. Known limits

- **Not lifted:** jump tables of other shapes (index bias, computed jumps); `__int64` halves from unrelated
  definitions; 3DNow!, SSE3, SSSE3, vector arguments in xmm; a function-ending jump through a pointer when the
  outgoing argument count is unknown; hand-written assembly entered mid-function or shared with other functions;
  member functions called from a C unit; `this` reassigned.
- **C++ EH:** shapes outside `try/catch (...)`/RAII as above, and `__try`, stay unsupported; an unsupported EH
  shape leaves the plain body with states as comments under `--partial`.
- **`/Od` limits:** inlined callee bodies whose parameters cl spilled to temporaries, complex expressions needing
  callee-saved registers, nested in-place constructor objects, x87 stack underflow, `sbb` masks other than the
  bool-store form, and EH frames.
- The lift works at Lower's entry (the optimized IL's terms), not at the pre-optimizer source shape; the source
  construct behind a difference is left to the reader (`frontend_il.md`, line numbers).

## 4. Verification and fixtures

- Probes: `tests/probes/lift.py` (`lift_rmw.cpp`), `lift_od.py`, `lift_odforms.py`, `lift_objects.py`,
  `lift_exprs.py`, `lift_objvals.py`, `lift_answerkey.py`, `lift_fast.py`, `lift_flow.py`, and the `il2c*` probes.
- `tests/data/lift/` holds the source fixtures; `lift2il.md` records the measured results (`/Od` Spore run
  177 → 225 `MATCH` on 832 functions; all four builds for the core probe).
