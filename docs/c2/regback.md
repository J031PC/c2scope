# regback: the register allocator run backwards

`tools/regback.py` starts from the registers the original function has and works out what the allocator's input must have
been. The other register tools go forwards: they change something and look at what the registers do.

    uv run tools/regback.py SRC --func F --asm-vs ORIG.s --c2 15.00 -- /O2 ...

SRC is a draft that already has the original's instructions but not all of its registers. If instructions differ, fix those
first (`icount.py`): the original's register of a value is read by lining the two listings up.

## 1. The step and its inverse

c2 colours values one at a time (`Color`, regalloc.md). At a value's turn `ChoosePhysReg` gives each register a weight:

- plus the copies its uncoloured neighbours have with that register, if the register is still available to them;
- plus 100 x a neighbour's benefit, if that register is the only one the neighbour has left;
- minus the value's own copies with it.

Neighbours whose benefit is 0 or less do not count. The available register with the lowest weight wins, and a tie goes to
the earlier one in the class's `_RegOrders[class]` order: `eax ecx edx esi edi ebx ebp` for integer values (Color class 0),
`xmm0 xmm1 xmm2 xmm3 xmm4 xmm5 xmm6 xmm7` for XMM values (Color class 6). The choice snapshot holds c2 register numbers;
`regback` maps them to names per class (the XMM numbers are 66..73 on 13.00/13.10 and 84..91 on 14.00/15.00, read from
`_RegName` in each c2.dll; 12.00 has no XMM registers).

That can be turned around exactly. The value gets register R **if and only if** R is available and, for every other
available register r of its class, `weight(r) > weight(R)` when r comes earlier in that order, or `weight(r) >= weight(R)`
when it comes later. `regback` prints these inequalities for each value, which hold, and how far the others miss.

An inequality that fails has few ways to be met, and each is printed:

| way | what it asks of the source |
|---|---|
| r was taken: another value that has r in the original was coloured first | priority: more references, or a shorter life, for that value (`rasim need SNAP 'A>B'`) |
| a copy more or fewer with r or R | a call result, an argument, a copy between two variables |
| r was never available | the value lives across something that overwrites r |
| **no way that shows in the code** | r is free over the value's whole life in the original too. See section 2 |

"must not hold" lines are contradictions: two values that live at once in the draft and have one register in the
original. The draft's lives are then wrong, and no priority or copy repairs that.

## 2. "No way that shows in the code": the value was not a variable

This is what the inverse adds. When r is free over the value's whole life and nothing prefers R, ChoosePhysReg cannot have
picked R. So the value did not go through it. c2 has a second allocator for short temporaries, `RegAssign`, which hands out
`eax`, `ecx`, `edx` in rotation (regalloc.md section 6). A named variable goes through `Color`; the result of an expression goes
through the rotation.

`regback` tests that reading. It takes the value out of Color, replays the rotation, and prints whether the value now gets
the original's register and whether the later scratch picks still agree:

    a: a gets edx (the original's); scratch picks that differ from the original 1 -> 0   FITS: read the memory again ...

The source this points to reads the memory **again** at each use. c2 removes the second load late
(isel.md 11.2, 11.3), after the value became a scratch temporary, so the listing looks as if a variable had been kept:

```cpp
int a = o->r.first;                       // a draft written from the listing: `a` is a variable, so Color places it
if (a != o->r.last)
    use(*(volatile int*)&o->r.last - a);  // volatile only to get the second load the listing has

if (!o->r.empty())                        // the original: two accessors, each reading memory
    use(o->r.bytes());
```

Both give the same instructions (tests/data/regback.cpp). A `volatile` or a `_ReadWriteBarrier()` that a draft needs beside
a kept value is a sign of the second form.

`(read N pick(s) later)` means that it fits only if the source computes N other values first. Write those into locals
before it.

This replay is integer-only (Color class 0): `RegAssign`'s rotation is the integer scratch allocator (`eax`, `ecx`, `edx`).
An XMM value with an unmet inequality is reported with its conditions and ways like an integer one, but is not offered as a
hidden scratch temporary. XMM webs are marked `Color class 6 (XMM)` in the report.

## 3. What is proved and what is tested

Proved against the machine code of c2.dll 15.00.30729.1 with an SMT solver (z3), not by running cases:

| script | what |
|---|---|
| `tools/regsm/lockstep.py` | `ChoosePhysReg`, from the start of the weighing to the stored register, does what section 1 says, for every number of neighbours and copies and every 32-bit value; and the inverse is exact |
| `tools/regsm/ordering.py` | `InsertInList` keeps the values in colouring order: priority (signed) first, then the later definition, then the later insertion |
| `tools/regsm/schedpick.py` | the instruction scheduler's pick, readiness and priorities (sched.md "The proof") |

Each has wrong models to run as a control (`lockstep.py '<='`, `ordering.py tie`, ...): they must fail, and do.

The proofs assume:

- the integer class, with registers numbered below 64, held as one set node;
- records that do not overlap, lists that end, and lookup chains that contain the neighbour asked for;
- a cost table cleared at the start, and at least one register available (c2 tests that before);
- the scripts' own reading of the x86 instructions involved.

They say nothing about the code around those two functions. **Not proved, only tested** by replaying traced compiles
(`rasim check --predict`): the priorities, taking the chosen register away from the neighbours, splits and spills, and the
rotation. How the lives, copies and references come out of C++ is not modelled backwards at all.

XMM values (class 6) use the same `ChoosePhysReg` code with `_RegOrders[6]` (`xmm0 .. xmm7`), so `choose`/`condition` are
the same inverse with that order. They are not part of the SMT proof above (which is integer-only); `tests/probes/regback.py`
checks the inverse exhaustively for 1-3 XMM registers and weights -1..1, and checks forward that `choose` reproduces c2's
register (and `condition` agrees with it) on the XMM pops of traced compiles (14.00, 13.10, 15.00).

The weights wrap at 32 bits. A neighbour needs a benefit above 21 million for that to matter; `rasim` uses wider numbers
and would differ there.

## 4. Limits

- `FITS` is a hypothesis to compile. The replay keeps the draft's other values, and the edit may change those.
- A value read again only helps if the front end does not fold the reads. If a plain re-read becomes one variable again,
  put the reads in two small inline accessors, or in the two operands of one expression.
- The implied order names which value must come first, not the C++ that makes it so.
- Only x86 builds that colour with Color (12.00 to 15.00). cl 17.00 has another allocator (ncolor.md).
- Color classes covered: integer (class 0) and XMM (class 6, on builds with SSE2: 13.10, 14.00 and 15.00; 12.00
  and the 13.00 builds lack `/arch:SSE2`). MMX (class 5) is not covered.
- x87 is not covered. On 14.00/15.00 Color's class 1 chooses virtual `GF0..GF7` colours which are mapped to x87 stack
  positions later by `X87MapGFxToSTx`, while `regmap` reads the final listing's stack positions `ST(i)`; the two are not the
  same register and a `GF` choice cannot be lined up with `regmap`'s votes. On 13.10 x87 values are coloured by FPColor, a
  different allocator (x87.md section 11), not Color's `ChoosePhysReg` loop.
- `--reg` overrides work for XMM names too (`--reg a=xmm0`), and the report's implied order uses `rasim need`'s XMM pass.
- Hidden-scratch replay (`no web?`, `FITS`) is integer-only; see section 2.
