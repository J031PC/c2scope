# Near-miss triage from two listings (`tools/neartriage.py`)

The tool is Rust (tools/c2rs/crates/neartriage, `c2scope neartriage`); `uv run tools/neartriage.py` starts it, so
the engine has to be built (tools/c2rs/README.md).

The first step for any near miss, before a traced compile: read the original's listing and the draft's, say which
kind of difference keeps them apart, and print the c2scope command to run next. It compiles nothing and takes a few
milliseconds per function (21,492 synthetic rows in 84 s), so it sorts thousands of near misses at
once. It does by rule what the AGENTS.md table "Which tool for which symptom" asks a reader to do by eye.

Design after LSC4's PowerPC tools `nearcause.py` and `ppc_diagnostics` (Large Steal Car 4, GTA IV) and alliebyte's
PR #2132 there: a reversed compare with its branch mirrored is operand order, an inverted branch is order. The code
is c2scope's own (MIT); nothing was copied from that GPLv3 repository.

The Mount & Blade decompilation (cl 13.10.3052) tried it on ten of its near misses and reported three faults, fixed
on 2026-12-21: jump targets compared by the instruction they land on, a biased loop pointer read as a wrong constant,
and no way to give it an object file. Section 4 has the ten rows before and after.

The MSVC-2012-Decomp project (cl 17.00 x86, c2.dll) reported on 2026-12-21, from its work on LgoEvaluateZero, that the cold
part of a profile-split function was not read, that the `structure` text gave the wrong reason, and that one row says
little about a big switch; its own one-off cut that function into cases. Sections 1.1 and 1.2 are the result.

```sh
uv run tools/neartriage.py orig.s my.s                         # one function, both in orig.s form
uv run tools/neartriage.py orig.s build/f.asm --func F          # the draft as a /FAsc listing (code bytes)
uv run tools/neartriage.py orig.s build/f.obj --func F          # the draft as a COFF object, no listing needed
uv run tools/neartriage.py --image GAME.exe --va 0x4c25e0 --size 412 build/f.asm
uv run tools/neartriage.py orig.s my.s --src f.cpp --func F -- /O2 /MD /Gy   # fill the next-step command in
uv run tools/neartriage.py orig.s build/f.obj --func F --by-case --image GAME.exe        # one row per switch case (1.2)
uv run tools/neartriage.py batch DIR | MANIFEST.jsonl [--rows] [-v] [--json OUT]
uv run tools/neartriage.py perturb orig.s KIND [--seed S] [-o OUT.s]       # a synthetic near miss of a known class
uv run tools/neartriage.py --c2 13.10 ...                       # any build; x64: --c2 17.00
```

One row per function:

```
0062bdb0.asm   registers/callee-saved   bdiff 12   n 92/92
    registers: callee-saved: ebp->ebx x5, ebx->ebp x3
    next: uv run tools/c2trace.py regmap SRC --func F --asm-vs orig.s --all -- FLAGS   (then rasim want; ...)
```

`-v` (always on for one function) prints a detail line per class found; `also:` lists the other classes with their
counts. Without `--src`, `--func` and the flags after `--` the command names them `SRC`, `F`, `FLAGS`; on a build
other than 14.00 it carries `--c2 BUILD`.

## 1. Input

- The original: an orig.s (`VA mnemonic operands`, capstone style, or `+0xOFF mnemonic operands`), or
  `--image EXE --va VA --size N` (read with pefile, disassembled with capstone, jump tables taken out as
  `c2judge.orig_listing` does; `--cold VA:SIZE[,VA:SIZE]` names the function's parts elsewhere in the image).
- The draft: the same orig.s form (`my.s`), our /FAsc listing, or a COFF object. A listing needs its code bytes (`/FAsc`, not
  `/FAs`): they are decoded with capstone, so both sides are compared in one spelling. `--func` picks the PROC; by
  default the one whose name holds the original's address (`FUN_005c50b0`), else the largest (`FUN_<address>` before other names that hold it).
- An object (`.obj`, x86, or x64 with `--c2 17.00`; recognised by its header, not its name) is read with `tools/coff.py`:
  `--func` picks the symbol as it picks a PROC (decorated name, part of one, `Class::method`), the same defaults
  otherwise. The function ends at the next function symbol; its jump tables are left out; fields under a
  relocation are masked like a listing's symbols, a tail jump goes outside the function. /GL and /bigobj objects are
  refused with a message.
- The original may be a listing or an object too (say, another build's): `--func` then names the function on both sides.
- The instruction keys are bdiff's (crates/c2force score.rs, what tsweep's `bdiff` / `rdiff`, regmap and c2force
  score with), and the listings are read as tsweep reads them (crates/neartriage listing.rs; tsweep.py still has
  its own readers for the other tools). Relocated addresses are `A` (tsweep takes numbers up to
  0x4000000 for addresses; a higher one, up to 0xfffffff, is masked here when only the other side has a relocation for
  it: M&B's globals reach 0x8f00000. `bdiff` still counts those), call targets `T`, jump targets `L` (compared by
  place, section 3), alignment pads one `npad`. The row's `bdiff` is tsweep's.
- A relocated field is masked whole in the keys, so a draft that reads another offset of a global than the original
  has equal keys. tsweep's addend check (tracer.md, `bdiff`) finds it where the draft is a listing with its `.obj` or
  an object (x86): the row is `values` (not `match`), with a line `values: 2 relocated field(s) read another offset
  of the same symbol than the original's (draft against original): ?g@@3UG@@A +136/+132 against +132/+136 (exchanged)
  at 0xd/0x15`. Two orig.s listings carry no symbols: no check, as before.

### 1.1 Jump tables and split functions

A profile (or c2force's `counts` / `layout` lines) splits a function: the hot part, its jump tables, and a cold part
elsewhere. All of it is compared **[C]**:

- An orig.s. A jump table read as code gives garbage rows. `tools/jumptables.py` finds each table from the instructions
  that read it (the indirect jump, the byte index table's `movzx`, the bounds check for the length; x64: the image-relative
  forms) and leaves out its bytes, no more. Code behind a table stays when it belongs to the function: a jump leads there, or,
  where the table's entries are not known, two jumps lead back. Anything else is taken for the next function of a listing
  that is too long (M&B 0x4b9110) and left out; the row then has a `note:` with the number of rows, and bdiff's users a
  warning. A switch without a bounds check (`__assume(0)`) leaves the table's end unknown: its rows are left out up to the
  first place the code jumps to, and the note says so. `#table ADDR T1 T2 ..` and `#btable ADDR B1 B2 ..` lines state the
  tables; the listing must then not have their bytes.
- A /FAsc listing. The cold part follows the tables inside the PROC, with offsets from 0 again. Its rows get addresses behind
  the hot part, and jumps between the parts their targets. EH funclets restart the same way but no jump reaches them.
- An object. The cold part is a section `.text$zy`, a COMDAT associated with the function's own; no symbol names it
  (`coff.Object.cold`). Without /Gy the functions share one: the jumps into it say where each function's part starts. When that
  is not clear, or nothing leads to an associated section, a `note:` says what is not read.

### 1.2 By case (`--by-case`)

A switch with 40 cases seldom has them in the original's order, and one alignment then pairs little. `--by-case` reads both
sides as control flow and compares one row per case:

- The switches come from the indirect jumps (1.1), the cases from the tables' contents: an object and a listing have them,
  an orig.s needs `#table` / `#btable` lines or `--image EXE` next to it (the tables are read at the addresses the code
  names). Several switches are paired by the case values they share.
- A row is a set of values that go to one place on each side (`case 4,6`), `default`, or `outside`: everything else. Its
  blocks come in walk order: jumps followed, pads dropped, each jcc in one polarity (`jne` as `je` with its arms
  exchanged). What most cases reach (more than two thirds of a switch's targets) is the code behind the switch and is in
  `outside`. A case that goes on into another case ends there when both sides do so; otherwise both are walked through.
- The notes come first (above the rows: a big function has hundreds), then one line per row, `batch`'s summary and the
  next command per class; `-v` prints the details, `--json` both.
- With several switches the rows are `switch N case V`. A switch that lies inside one body of another is named with it:
  `switch 4 (in switch 1 case 7) case 1` (its table jump is reached from that body and not from most of the outer
  switch's bodies; a switch behind another one has no such part).
- Notes name what is not compared: a switch of one side only, a table that is not known, cases that only leave the switch,
  instructions no path reaches.
- The first note, when it applies, is the order of the case bodies: `the case bodies are laid out in another order`, then
  the original's order and the draft's (the rows' names, by the address each body starts at) and each body's position on
  both sides. cl emits the bodies in the order of the `case` labels in the source, so write the labels in the original's
  order first: the rows pair the cases whatever their order, but the function's size, its jump encodings and every
  whole-function comparison stay off until then (Spore 0x010b48b0, cl 13.10, 24 cases: bdiff 4,598 to 2,362 and the exact
  size). Bodies that only leave the switch have no place and are left out; a switch compiled to compares (no table) is
  not read.
- `cases 4, 6 share one body in the original (at 0x..) and have 2 bodies in the draft` is another matter than the order,
  and has its own note: the original's source had the labels on one body (`case 4: case 6:`), or its bodies were
  identical and c2 merged them (identical tails are merged after register allocation; `c2trace.py merges SRC --func F`
  lists the pairs and the first difference that kept two apart). Reordering labels does nothing for it: the draft's
  bodies must become identical, and the rows of those cases show what differs. Such cases are left out of the order
  note. The reverse (`in the draft`) says the draft's bodies are one where the original has one per case.
- A `structure` row's next step names, beside the function's own (lift.py, callset.py), the variant search for one case's
  statements: `rwsweep.py`, and `tsweep.py` for spellings you write.

Limits: a jump the walk writes where it meets code it had written is `block-order`, never `count`. A row that matches but
leaves to another place than the original's is `block-order`; the place is compared by the next six mnemonics only. `bdiff`
of a row is that of the rewritten blocks, so the rows do not add up to the function's.

### 1.3 The draft's listing from an object (`neartriage.py listing`)

    uv run tools/neartriage.py listing build/f.obj --func F -o my.s

One function of a COFF object in the orig.s form, `VA mnemonic operands` (capstone syntax, VA from 0), with the
symbol each relocation names in place of the relocated field: `call ?use@@YAXABUV@@@Z`, `movss xmm5, dword ptr
[__real@3f000000]`, `push OFFSET`-style immediates as the symbol, a table jump as `jmp dword ptr [eax*4 + $LN14]`
(a nonzero addend as `sym+0x8`). It is what `read_obj` decodes, so `neartriage.py my.s f.obj --func F` is a match; the
jump tables behind the code and the fill before them are left out, and only the hot part of a split function is
printed. Every tool that takes a draft listing takes the object directly; this is for reading the draft beside the
original, for diffing, and for scripts that want names. Without `--func`: the object's largest function.
`--func all`, or a regular expression (a `--func` with `|`, `*`, `^`, `(`, `[` or a backslash in it; the `?` of a
decorated name is written `\?`), prints every function it matches, each under a `; NAME` line: several shapes of
one compile in one run (`--func 'shape_a|shape_b'`).

A source file in place of the object is compiled first, with the flags after `--`: the way to try a shape (what does
cl make of this expression with these flags?) in one command:

    uv run tools/neartriage.py listing snippet.cpp --func F --c2 15.00 -- /O2 /TP /arch:SSE /fp:fast

### 1.4 Region by region (`--regions`)

    uv run tools/neartriage.py orig.s build/f.obj --func F --regions [--min-lines N] [--top K] [--json OUT]

For a big function whose two sides have the same logic and thousands of instructions (straight-line SSE code, a
chain of string tests), where one class says little and a raw diff is all register and slot noise. The original is
cut into regions after each call, each jump and `ret`, each square root, and each compare that no conditional instruction follows;
the draft is cut the same way and its regions are paired with the original's by content (below). Registers (by width), frame displacements and jump / call targets are
masked, as everywhere in neartriage; member displacements and immediates are not.

    regions: the original cut at its calls, compares and branches into 212; 187 with nothing on one side only ...

      region original   draft       orig draft     -     +  opcodes only in the original / only in the draft; ends with
          41 0x7708a2   0x8f1         96   131     3    38  movaps / movaps movssx9 mulssx12 addssx8 shufpsx8; call T
          17 0x770511   0x4d0         12    14     0     2  - / lea sub; call T

One row per region that has an instruction on one side only, largest difference first (`--top K` rows, default 30):
where it starts on each side, its instruction counts, the lines only the original has (`-`) and only the draft has
(`+`), and the opcodes those lines do not have in common; `(same opcodes, other operands)` when the opcode counts
agree and a member displacement or an immediate differs. Then every block of `--min-lines` (default 3) or more
differing lines, joined across up to two aligned instructions, each line masked and with its own address:

      region 41, near 0x770915: 3 line(s) only in the original, 38 only in the draft
        - 0x770915   movaps xmmword ptr [esp+S], R128
        + 0x93a      movss R128, dword ptr [R32+0x10]

One region in full, when a row says where to look:

    uv run tools/neartriage.py orig.s build/f.obj --func F --regions --region 41

    region 41: original 96 instruction(s), draft 131; 80 equal, 13 equal up to registers / slots / targets (~), ...
      original   draft
    = 0x7708a2   0x8f1      movss xmm0, dword ptr [esi + 0x10]
    ~ 0x7708a7   0x8f6      mulss xmm0, dword ptr [esp + 0x24]          | mulss xmm1, dword ptr [esp + 0x40]
    - 0x7708ad              movaps xmmword ptr [esp + 0x30], xmm0
    +            0x8fc      movss xmm2, dword ptr [eax + 0x10]

Every instruction of the region with both addresses: `=` the same text, `~` the same once registers, frame slots and
targets are masked (both texts, so the slot or register that differs can be read), `-` / `+` on one side only.

Both sides are cut the same way, and the two region sequences are paired by content, not in order: one global
alignment in which a pair of regions scores the share of masked instructions they have in common (equal regions 1;
under a half they are not counterparts) and a region one side lacks is a gap. So three call blocks the draft lacks
are three rows `orig 23, draft 0`, and the blocks after them pair with their counterparts again (paired in order they
gave a run of rows that were drift). The second line says how many regions of each side have no counterpart; a
draft region without one is counted with the original's region before it (its lines are that row's `+`). Inside a
pair the instructions are aligned by their masked text.

    --cut all        a region ends after a call, a jump, `ret`, a square root (`fsqrt`, `sqrtss`, `sqrtsd`,
                     `sqrtps`: straight-line vector code without calls is cut per normalisation) and a compare
                     that no conditional instruction follows (the default)
    --cut calls      after a call or `ret` only        --cut branches   after a jump, `ret` or such a compare only
    --every K        each K-th end only: a function with 695 calls has over a thousand regions with `all`;
                     `--cut calls --every 8` gives about ninety

The header's `in place: N of M original instructions paired in place after masking (P%)` is the one figure to rank
drafts of a big function by (`in_place`, `in_place_of`, `in_place_share` in `--json`): the original's instructions
that have a counterpart with the same masked text at the same place of the same region pair. It is not bdiff.
bdiff counts what differs in aligned instructions as the bytes encode it (registers, displacements, immediates,
shifts), so a draft with the right code and other registers scores badly and one allocation ripple counts on every
line; this figure masks registers, frame slots and targets and counts position after the region alignment, so it
measures how much of the original's code the draft has where the original has it. Instructions of a moved block
are not in place (the `moved:` lines say how many would be). A match is still bdiff 0.

A block that only moved is said so: every run of 8 or more draft-only instructions is compared, as a multiset of
masked instructions, with the original-only runs (one, or up to eight consecutive ones), and at 70% in common the
header has `moved: draft region 227 (125 instructions only in the draft, at 0x..) = original regions 249-254 (..)`.
Its rows stay in the table, marked `[N of these moved]` and ranked by what is left without the moved lines. The lever
is the block's placement, not its contents: which arm of the branch falls through (the sense of the condition, `if
(!c) continue;` against `if (c) { .. }`) and where the body is written (docs/c2/layout.md).

An address with base and index the other way round (`[eax+ecx]` against `[ecx+eax]`, no scale) is equal under the
mask, as any two registers are. How many paired addresses are exchanged is one line under the header (`N paired
address(es) have base and index exchanged ..`; each side's registers are followed through the paired instructions'
destinations): they are the operand-order class (`addrwhy.py`, c2force `swap`), not structure.

`frame:` lines (2.1) come first. Limits: with `--every K` a block one side lacks moves the later region ends by one
block on that side, so use it for an overview and `--every 1` to pair; code in another order shows as a region
without a counterpart on each side; the rows say where the two sides differ, not why. Test: `tests/probes/neartriage_regions.py`.

## 2. The classes

One class per row: the first of this list that the row has, in the order AGENTS.md "Workflow for one function"
works on a function (instructions first, then registers, scratch, operand and issue order).

| class | what the two listings show | next |
|---|---|---|
| `match` | nothing bdiff counts | |
| `structure` | over 40% of the instructions on one side only, or under half paired in order: another statement or function, not a near miss. The detail line says which test it was, with its numbers; in the second case most instructions may stand elsewhere on the other side (blocks in another order: try `--by-case`) | `lift.py SRC --func F --asm-vs orig.s` (what the original computes), `judge.py --listing` (equivalent?) |
| `calls` | the call census differs: a call more or fewer, or one through another dispatch form (direct, `[reg+N]`, register, global) | `callform.py orig.s my.s --targets` |
| `tail-merge` | a run of 2+ instructions ending in `ret` / `jmp` on one side only that also stands elsewhere on that side: a tail copied where the other side jumps to it | `c2trace.py merges SRC --func F --pairs`, then `c2force --derive flow` |
| `saved-set` | only `push` / `pop` of callee-saved registers on one side: one saved register more or fewer | `icount.py`; `c2trace.py regs` (which value took it) |
| `x87-fxch` | only `fxch` on one side: the x87 operands come in the other order | `symkeys.py sites` (and icount's `flags:` line for a missing `/fp:fast`) |
| `count` | other instructions on one side only, or one instruction in another form (`instruction choice`); the detail names the mnemonics on each side | `icount.py SRC --func F --asm-vs orig.s` |
| `values` | an immediate, a member displacement (not a frame slot), an operand width (`and ecx, 7` / `and al, 7`) or a signed / unsigned branch (`jl` / `jb`): a constant, a member offset or a type | `lift.py` (what the original does at that line); the declaration |
| `values/biased-pointer` | the only value differences are displacements off one pointer (its register may be renamed), all off by the same N, and the pointer starts N bytes the other way: `lea ebp, [esp+0xe8]` with `[ebp+4]`, `[ebp+8]`, `[ebp]` against `lea ebx, [esp+0xf0]` with `[ebx-4]`, `[ebx]`, `[ebx-8]`. Every access reaches the same address: no constant or type is wrong. One detail line per pointer and shift, ending `first use at 0x.. (original) / 0x.. (draft)` for each stretch that has it (a second loop, a reload) | a loop pointer: `c2trace.py il SRC --func F --at @LoptStrengthReduce@12,@LoptFindInductionVariables@4,@LoptEliminateInductionVariables@8` (the loop's pointers, one per field, then merged into one), then the order the body reads the fields in: `rwsweep.py --families swap,reread,subst,alias,unalias` (loopopt.md 4). Outside a loop: the same rwsweep |
| `frame-size` | `sub esp, N` differs (every slot above the frame moves with it) | `slotwant.py SRC --func F --asm-vs orig.s` |
| `block-order` | an inverted branch (`je` / `jne` at one place), blocks in another order, a jump to another block, a mirrored branch with no compare reversed before it | `c2trace.py merges`, layout.md; `rwsweep --families cflow` for an inverted branch |
| `motion` | an instruction moved into another basic block (hoisted above a branch, sunk below one) | `c2trace.py il SRC --func F --diff @Globregs@4,@Color@4` (which pass moved it) |
| `issue-order` | the same instructions inside one block in another order | `schedwant.py SRC --func F --asm-vs orig.s` |
| `operand-order` | a compare reversed with its jcc mirrored (`cmp edi, esi; jg` for `cmp esi, edi; jl`: sub `compare`), a commutative pair the other way round or the two loads of a commutative op exchanged (`mov eax, X; add eax, Y` / `fld X; fmul Y` for Y, X: `commutative`), `fsub` / `fsubr` (`x87`), the base and index of an address (`sib`) | `rwsweep --families cmp` (compare), `symkeys.py sites` then `levers` (commutative, x87), `addrwhy.py` (sib) |
| `slots` | frame displacements only (esp / ebp slots; x64 also the homes of saved registers) | `c2trace.py slots SRC --func F --orig orig.s`; x64 `c2force.py --image` (slot lines) |
| `registers` | the same instructions, other registers; sub by which registers trade places: `callee-saved` (ebx esi edi ebp; x64 also r12-r15), `scratch` (eax ecx edx; x64 also r8-r11), `x87` (st(i) only), `xmm`, `mixed` | callee-saved / mixed: `c2trace.py regmap` then `rasim want`, `regs --why A,B`; scratch: `c2trace.py scratch --why`; x87: `rasim check --predict`; 17.00 x86 and x64: `c2ncol.py --why` |
| `pad` | only an alignment pad (`npad`, `lea r, [r]`, `mov edi, edi`) on one side | `c2trace.py loopheads SRC --func F --orig orig.s` |

### 2.1 The frame first (`frame:` lines, before the class)

Before the class row, one line per fact that holds for one side's frame only. Each of them changes the prologue, the
epilogue, the frame size and every slot, so the classes below are measured through it (the usual verdict without the
line was `structure` or `calls`), and it is fixed with a flag or one declaration:

| line | read from | what it asks for |
|---|---|---|
| `the draft has a /GS cookie (__security_check_cookie) and the original does not` (or the reverse) | a call to `__security_check_cookie`, the cookie's name, or `xor eax, esp` / `xor eax, ebp` in the prologue (an original without names) | `/GS-` (or `/GS`); with the same flag on both sides, a GS buffer only one side has: an array of 1- or 2-byte elements larger than 4 bytes, alone or inside a local struct (frame.md 2.1) |
| `... has an EH frame (fs:[0] registration) ...` | an `fs:[0]` operand, `__EH_prolog*`, `___CxxFrameHandler*` (x86) | the `/EH` flag, or an object with a destructor, a `try` or a `__try` that one side lacks |
| `... aligns its stack (and esp, -N) ...` | `and esp, -N` in the prologue | N = 16: a local or temporary of a 16-byte-aligned type on one side only; N = 8: 8-byte data on the frame (frame.md 4.4) or a whole-program alignment decision (c2force `frame FUNC align`) |
| `the draft's float code is x87 (..) and the original's is SSE scalar (..)` (or the reverse) | one side has no SSE scalar instruction with an xmm operand (movss, mulss, cvt..) and at least 70% x87 among 6 or more float instructions, the other at most 30% | `/arch:SSE` (`/arch:SSE2` when the SSE side has double forms) and `/fp:fast` on the x87 side, or their removal; cl 15.00 computes on x87 under `/fp:precise` even with `/arch:SSE` (lift2il.md "Flags the code shows", tools/flagfix.py) |
| `both sides have SSE scalar code .., but the draft does N arithmetic operations on x87 .. and the original M` | SSE scalar code on both sides (so both have the flag), and one side with at least 2 more and twice as many x87 arithmetic instructions (fadd, fmul, fdiv, fsqrt ..) | a double in that side's expressions: under `/arch:SSE` only float arithmetic is SSE (x87.md 10 rule 6, crit1500-values.md T4); a `1.0` literal, `sqrt()`, a double local |
| `slot sharing is off in the original` (or `in the draft`) | the frame at least 64 bytes and 1.5 times larger, and at least 3 more and 1.5 times as many distinct local slots whose address a `lea` takes (push depth removed, as `c2slots.py orig`) | c2 has no per-function switch; the two known causes are in slots.md 1a: class temporaries written in the function's own body (one slot each) against the same in inline helpers or as named block locals (shared), and on cl 14.00 / 15.00 one access to a volatile object anywhere in the function |

After them come the `counts:` lines, read from the two listings' opcode counts:

- `opcode counts, original vs draft (the largest differences): movss 929 vs 675, fld 20 vs 47, divss 11 vs 2`: up to
  eight opcodes whose counts differ by 3 or more and by a tenth, largest difference first (pads left out). The two
  float lines above are read from the same counts.
- `operations that read a frame slot as their operand .., original vs draft: shufps 100 of 180 vs 2 of 180, addps ..`:
  per opcode, how many instances take `[esp+..]` / `[ebp-..]` as their source against a register, where the two
  sides differ by 4 or more and a fifth. The side with more has those values in memory (objects on the frame) and the
  load folded into the one use; the other has them in registers.
- `values: the original reads memory through a pointer 16 times and the draft 4 .. Displacements read more often in
  the original (original vs draft): +0x4 5 vs 1, +0x0 5 vs 1`: reads `[reg + disp]` through one non-frame register,
  counted per displacement; printed when one side has at least 6 more and a fifth more, on displacements it reads
  at least twice more often. That side's source reads the member at each use (`p->n` written out, an accessor, a
  store or call between two reads), the other's keeps a local: docs/c2/loadcse.md says which reads c2 reuses and
  which it reloads.
- `case bodies in another order: the original's order is 0, 7, 6, 4-5, 1-3 (the draft's: ..)` as line one of the
  default verdict (and of `--regions`) for a function with a jump table whose case bodies the by-case walk finds
  in another order; `next:` is then the `--by-case` command, not icount. The compiler emits the bodies in the order
  of the `case` labels, so reorder them first. When the table cannot be read (an original's listing without
  `--image EXE` or `#table` lines) line one is `switch: .. the order of its case bodies was not checked: ..` with
  what to give. While the order disagrees, or while under 75% of the original's instructions pair in place, the
  findings that pair single sites (`calls (arguments)`, `values (member)`) are left out and one `left out:` line
  says why: they would pair sites of different cases. In `--regions` a `moved:` block is then (or when a case head
  lies in it) `A case body in another position`, without the branch-sense hint.
- The frame's size is the prologue's `sub esp, N`, or the N of `mov eax, N; call __chkstk` (`__alloca_probe`) for a
  frame over a page; a difference there is `frame-size .. (through the stack probe ..)`, and the epilogue's
  `add esp` of such a frame is its release like any other.
- `--region K` with `--image EXE --va VA --size N` (x86): a float instruction of the original that reads a constant
  at an absolute address gets its value after the line, 4 bytes as a float and 8 as a double by the operand's size
  (`mulss xmm0, dword ptr [A]   ; [0x13f26dc] = 0.00392156886f`).
- `counts:` reads instructions only, on every input: a prefix and its instruction are one mnemonic (`rep movsd`,
  `lock inc`) however the input splits them; a data row of the draft (a table entry in a /FAsc listing) is none; a
  jump table's bytes decoded as instructions (`add byte ptr [eax], al`, `xchg`, `out`) are cut. Where the table's
  address is not one of the listing's (the offset form `+0xOFF`, a field no relocation filled in) it is placed by
  position: the last 4-aligned place after an instruction nothing falls through that leaves room for the entries
  the bounds check lets through; the note says `N row(s) from X on are read as the function's jump table(s)`.
  `#table` lines say it exactly.
- `counts: byte stores, original vs draft: of an immediate 0 vs 4, of a register 3 vs 0, of a setcc result 1 vs 1`
  (when the kinds differ): `mov byte ptr [m], imm`, `mov byte ptr [m], r8`, and a `setcc` to memory or to a
  register stored within the next instructions. Compiled (cl 14.00 /O2): `*p = a && b;` builds the value in a
  register (`mov r, 1` on one path, `xor r, r` on the other) and stores it once; `if (a && b) *p = 1; else *p = 0;`
  stores an immediate on each path; one comparison alone is a setcc store in both spellings.
- `counts: multiplies:` counts `mulss` / `mulsd` by a constant only: a memory operand at a fixed address
  (`[__real@..]`, `[0x13f26dc]`) or an xmm register loaded from one in the same straight run.
- `biased pointer` lines: at most three, those with the most displacement sites (`[N displacement site(s)]`), and
  none with one site when another has two or more; the others are one `N more biased-pointer candidate(s)` line.
- The headline's `--image EXE` may stand next to ORIG in every mode (the verdict, `--regions`, `--region K`,
  `--by-case`): the jump tables and float constants are read from it.
- `--regions` pairs once more across the regions' borders: what stayed unpaired on both sides between two runs of
  paired instructions is aligned again whatever region it fell into, and taken when it pairs 4 instructions more
  (`N of the paired instructions were paired across a region border`). A region end one side lacks (a call the
  draft does not make) no longer leaves its code `only in the original` in region K and `only in the draft` in
  K+1. A block that stands elsewhere inside its own region is not a `moved:` line.
- `--region K --image EXE`: a paired line whose float constant is another number in the draft is `!` in place of
  `=` / `~`, with both values (`<- ANOTHER CONSTANT in the draft: 0.25 (original 0.5)`), and the region's first
  line counts them. The original's value is read from the image at the operand's address; the draft's is its
  `__real@XXXXXXXX` symbol, whose hex digits are the value (from the relocation of an object or /FAsc listing, or
  from the name in a listing with names). The same number is an equal line: the keys mask both operands as `[A]`,
  and the annotation is added after the comparison. The verdict with `--image` prints `note: values: N paired
  instruction(s) read another float constant ..`, also when the bytes match under the masks.
- `note: headline: ..`: the headline is the first class in a fixed order that has a finding. When it explains
  under half of the counted differences, the note says its share and the largest class. When the headline would
  be `calls` with under a fifth of them and another class has three times as many, that class is the headline
  (and gives `next:`); `calls` stays in `also:`.
- `--by-case`, several switches over the same case values (three or more values; an inline helper or macro with a
  switch, used several times) whose bodies the original lays out in different orders: `the same source switch
  appears N times .. layout per instance, not the source's label order`, with each instance's order on both sides,
  in place of the advice to reorder the labels (no order of the labels gives them all). Printed when an instance
  of the draft differs; the verdict's `case bodies in another order` line then names that instance.
- A `VA mnemonic operands` listing may carry comments another tool appended (`fld dword ptr [0x1470f1c]   ; = 2f`):
  everything from a ` ;` on is cut before the line is read (it was operand text, which made the line another
  instruction than its twin: `-` / `+` lines and `same opcodes, other operands` regions). A `; -> SYMBOL` comment
  stays. This is neartriage's and callset's reader; a tool that reads the listing through tsweep directly (icount,
  c2force ..) still wants a listing without comments.
- A function with a jump table whose case order could not be checked (the table is not in the listing and no
  `--image`): line one is `switch: .. was not checked: .. every line below may be unreliable: give --image EXE`.
- `--regions --region K` prints that region only: the function-wide `frame:` / `counts:` first lines come with the
  run without `--region`.
- An object as the draft, without `--func`: with one function it is taken; with several, the one named after the
  original's address, else the one whose size is clearly nearest the original's (within 15%, the next nearest at
  least three times as far), named on line one (`draft function: ?big@@..`) with a note; otherwise the run stops
  and lists the functions with their sizes (`give --func NAME`). With `--func` the name goes to stderr. (Before,
  the largest function was compared without a word.)
- `calls (arguments)` needs one call site on both sides: the two calls are each other's pair, the instruction
  before each call's argument set-up is too, and the callees' names agree where both listings have names. Pops
  after two different calls print `the pops after two different calls were paired .. : not compared`.
- `frame (EH states): the stores to the EH state field, in listing order: original 8 (0, 1, 0, 2, 3, 2, 0, -1);
  draft 4 (0, 1, 0, -1). First difference at store 4: ..` (x86, both sides with an EH registration, the sequences
  different): each `mov [state], N` in listing order. The state field is `[ebp-4]` in an ebp frame; in an esp frame
  its displacement moves with the pushes, so the constant byte stores to `[esp+K]` are taken (c2 updates the state
  with a byte store) with the dword constant stores at the same displacements. One more state on one side is one
  more object with a destructor alive there: a temporary the other side does not build (`v.push_back(T(x))` against
  `v.push_back(t)`: two states per call against one), or a helper expanded inline with a local of its own. A dword
  store made while other pushes are outstanding can be missed, and blocks in another order change the sequence too.
- `calls (arguments): N call(s) pop another number of argument bytes ..: after the call at 0x..: add esp, 0x8 at ..
  / add esp, 0xc at ..` (a detail line of the row): an `add esp, K` directly after a call on both sides, with more
  than the epilogue after it, pops that call's arguments, so it is never `frame-size`. An `add esp, K` in front of
  the epilogue (pops, `mov esp, ebp`, the EH record's restore, `ret`) is the frame's release whatever K is (an EH
  frame releases its record's 12 bytes with the locals: `sub esp, 0x1bc` .. `add esp, 0x1c8`) and counts as
  `frame-size`. One argument more on the stack at a call to the same function means the other side passes it in a
  register: a custom calling convention, which only a whole-program build makes (/GL + /LTCG). Tools: `c2ltcg.py`,
  `c2force.py --ltcg`, `ltcgstub.py callees EXE VA`.
- `values (member): another member at 2 paired site(s), original / draft: 0x401003 \`movsx word ptr [esi+0x2bc]\` /
  0x3 \`movzx word ptr [esi+0x2b4]\`; ..` (a detail line of the row, the first one): paired instructions through one
  non-frame pointer whose displacement differs and nothing else about the address, with both addresses; also one
  unmatched instruction on each side of the same gap with opcodes of one family (`movsx` / `movzx`). It is usually a
  wrong field in the source, so read it before any motion or register class. Not listed, since another finding
  explains them: a site whose pointer one side moved by another constant before it (`lea r, [x+K]`, `add r, K`: a
  biased pointer, also where the `biased pointer` line did not catch it), a difference equal to a reported bias, a
  `lea`, a pair whose two displacements are each read through a pointer as often in the original as in the draft
  over the whole function (the same fields in another order: `[ebp+0x34]` against `[ebp+0x2c]` where both sides
  read 0x2c, 0x30 and 0x34 once each; a wrong field is an offset one side never reads, or reads another number of
  times), an exchanged base / index. The same for a symbol's relocated fields: when its rows read the same offsets
  on both sides at other places and something else differs too, a `note:` names the symbol and nothing counts as
  `values`; when nothing else differs (the same instructions, two fields exchanged) it is `values` as before. What is left must recur with the same displacement pair or stand where the instructions before and
  after it are each other's pairs.
- `the draft has N more store(s) to frame slots and M more load(s) from them`: moves (`mov`, `movss`, `movaps`,
  `fstp`, `fld` ..) to and from `[esp+..]` / `[ebp-..]`. A value stored and read back is an object on that side (a
  class temporary, a by-value argument or result, a local whose address is taken) where the other side has a scalar
  in a register; what the code says about which: docs/c2/x87.md 13.

The `slot sharing` line is a statement about counts, not a proof that no two temporaries overlap; `c2trace.py slots SRC --func F
--orig orig.s` shows the draft's colours beside the original's slots. `--json` has the lines under `frame`; with
`--by-case` they are the first notes. Test: `tests/probes/neartriage_frame.py`.

## 3. How a row is read

1. Both sides become instruction keys (bdiff's), then two shapes each: *mid* (registers masked by width, frame
   displacements masked, the jcc condition, `fsubr` / `fsub` and the operand order of a compare or commutative op
   folded) and *coarse* (immediates and member displacements masked too).
2. difflib aligns the mid shapes; each unequal run is aligned again on the coarse shapes, and an equal-length run is
   paired position by position when the coarse shapes agree up to register width and operand size. What stays
   unpaired is missing (original only) or extra (draft only). A trailing run of a /FAsc listing past its last pair
   (EH funclets) is dropped, as bdiff does.
3. An unpaired instruction whose mid shape is unpaired on the other side too was moved: inside its block (the paired
   neighbours are in the original's same basic block: `issue-order`), across a block boundary (`motion`), or a jump /
   `ret` (`block-order`; a jcc to the same place that only crossed one or two plain instructions stayed, they moved:
   `motion`). Blocks are the original's: leaders at jump targets and after jumps and returns.
4. The rest decide `tail-merge`, `calls` (the census over what is not a copied tail), `saved-set`, `x87-fxch`, `pad`
   and `count`, in that order.
5. A jump goes to another place when its two targets do not have the same number of aligned pairs in front of them. So
   a target block whose first instructions were issued in another order, or that got an instruction moved in from
   another block, is the same place.
6. Biased pointers are found before all this, on an alignment without displacements: a register is followed from each
   definition to the next on both sides, and the displacements off it in one such stretch must all differ by the same
   N, with equal steps (`add r, 32`) and a start N bytes further along. A start that cannot be compared (a masked
   global's address; a local, whose own slot may differ) is accepted only for a loop pointer with two or more
   different displacements. A reload from the pointer's home or a copy goes with it, and so does the end pointer it
   is compared with. Equal starts mean a member offset: `values`.
7. Every pair is compared operand by operand: registers (a substitution `orig -> draft`), frame displacements
   (`slots`), `sub esp` (`frame-size`), other values (`values`), a mnemonic in another form (`count`, `instruction
   choice`), jcc inverted or mirrored, a jump to another block.

When what is left over on the two sides is the same instructions up to their displacements (`[r]`, `[r+4]` against
`[r+4]`, `[r+8]`: the two `[r+4]` pair up and the ends stay), the alignment without displacements is used: these are
`values`, not a `count` of one `mov` on each side.

Rules that keep renames apart from reversals (each found on a real row; the synthetic set checks all of them):

- Two register operands the other way round (`cmp esi, edi` / `cmp edi, esi`, `add ecx, eax` / `add eax, ecx`) are a
  rename when the same two registers are renamed into each other in the dozen pairs before it (where the values were
  made), and an operand order otherwise, or always when the compare's jcc is mirrored. Spore 00c04960, 005c50b0 and 35
  more c2force rows read `cmp`/`test` reversals as operand order before this rule; Spore 00ec92b0 (`swap` directive,
  `add ecx, eax` / `add eax, ecx`) is operand order under it.
- Base and index exchanged (`[esi + edi]` / `[edi + esi]`) follow the same rule (a callee-saved swap renames both).
- Two loads of a commutative op exchanged are operand order unless their registers are renamed the same way
  elsewhere (Spore 00c04960: `movss xmm0, [ebx]; comiss xmm0, [edi]` with ebx and edi traded is a rename). A store
  (`mov [eax], esi`) is never such a load.
- Two paired instructions of one block whose exact keys are each other's (`mov [esp+4], ebx; mov [esp+8], edi`
  issued the other way round pairs up position by position) are `issue-order`, unless they are a rename seen
  elsewhere too.
- Two paired instructions of one block whose values cross (`+0x14` here and `+0x10` there, then the reverse) are
  operand order when one is a commutative op or an x87 load (M&B 004952f0: `fld a; fmul b` / `fld b; fmul a` in
  two products), issue order otherwise; after an inverted branch they are its exchanged arms (`block-order`).

### 3.1 Value types (`value types (original/draft): ...`)

Printed under any class but `match`: facts about widths and signedness in which the two sides differ, counted over each
whole function, so nothing has to pair. A fact counts only when it goes up where its opposite goes down (8-bit against
32-bit compares, `movsx` against `movzx`, `sar` against `shr`, `idiv` against `div`, signed against unsigned integer
branches); both up is more code, not another type. `dword local read as a byte` (an int stored in the frame and compared or
loaded as a byte: a cast to `char` / `bool` of an int result) counts when only one side has it. A `test` with a mask is left
out: its encoding is as short as the mask allows. Float compares' `jb` / `ja` are left out as well.

Fix these first: a cast can change the registers of the whole function. M&B 0x4b3910 read `tail-merge`, and its line says
`dword local read as a byte 1/0 (original: 4b3a52 cmp byte ptr [esp+28], al)`: the source is `(char)f(a) != (char)f(b)`
with an int-returning inline `f` (their aligned distance 65 -> 44 with the casts).

Measured: no line on the 153 stock drafts whose types are right (110 Spore and 43 Fallout 4 rows that match when forced), nor
on 118 other Fallout 4 near misses (their types are not proven); a line for each of 12 deliberate changes (a cast to char, an unsigned, `signed char` or `unsigned
short` member; 13.10, 14.00, 17.00 x64). Asked for by the Mount & Blade decompilation.

### 3.2 Return type (`note: return type: ...`, x86, with `--image`)

A draft that returns a value where the original returns nothing (or the reverse) keeps eax busy up to every `ret`: other
registers, another block order, other slots, and no class names the cause. With `--image` the original's callers do
(tools/rettype.py, also a command of its own):

- the draft returns a value, some direct call drops eax and none reads it: **try void**. No note when the original writes
  eax before a `ret` and nothing reads it (`xor al, al`; `mov eax, esi`): the optimizer would have dropped that write in a
  void function. The `add eax, ebx` left over from an address folded into the accesses beside it does not count.
- the draft is void and a caller reads eax, or eax is written only to be returned: **does it return a value?**

Constructors, floats and classes returned by value are not judged. Calls through pointers are not seen, and the draft's
name must be decorated (an object or a /FAsc listing). M&B 0x51d7c0 (`NavData::walk`): 15 instructions off as `int*`,
byte-exact as `void`. Asked for by the Mount & Blade decompilation, whose voidscan.py it follows.

Measured on byte-exact functions, where every note is a false one: `try void` on 35 of 743 (M&B) and 39 of 1,106 (Spore)
functions that return a value and have a direct caller; the void note on 9 of 1,452 and 30 of 4,061. Mostly functions
whose result their few callers ignore. So it is one compile to try, not a verdict.

## 4. Validation (2026-12-20, again 2026-12-21)

2026-12-21, after the changes from Mount & Blade's report (`before` is the tool of 2026-12-20 on the same rows):

| set | rows | before | after |
|---|---|---|---|
| Spore (15.00) c2force MATCH rows, stock /FAsc listing; the stock object instead | 110 | 110; - | 110; 110 |
| FO4 (17.00 x64) c2force FORCED MATCH rows, listing; object | 43 | 43; - | 43; 43 |
| synthetic, the kinds of the table below, from 2,922 originals (Spore, M&B, Fallout 3; not the same originals as on 2026-12-20, whose list was not kept) | 25,433 | 25,342 (99.6%) | 25,342 (99.6%), no row changed sides |
| new kind `headorder`: the first two instructions of a jump's target block exchanged (issue-order) | 1,833 | 153 (1,680 block-order) | 1,833 |
| new kind `sink`: a mov / lea in front of a jcc moved to the head of its target (motion) | 178 | 1 (177 block-order) | 177 |
| new kind `bias`: `lea r, [b+X]` 8 further along, every displacement off r 8 less (values/biased-pointer) | 188 | 0 (146 values, 42 count) | 186 (2 values) |
| new kind `layout`: two or more displacements off one pointer 4 more, its start unchanged (values, no sub) | 1,219 | 640 (562 count) | 1,219 |

The object reader gives the /FAsc reader's instructions and jump targets on all 4,127 functions compared (13.10.3052
824, 13 with jump tables; 15.00 2,404; 17.00 x64 899), up to the EH funclets a listing keeps in the PROC (67) and
tail jumps, which the listing reader took for a jump to the next instruction (neartriage since reads them as leaving the
function).

Mount & Blade's ten rows (13.10.3052):

| row | before | after |
|---|---|---|
| 0049b4f0 | block-order | **motion** (`mov ecx, edi` sunk across the jne) |
| 004b5c30 | values | **values/biased-pointer** (starts 8 bytes further along, step 32) |
| 0052ba10 | count (`mov ecx, 0x8ee3c48`, an address above tsweep's range) | **issue-order** |
| 00443140 | calls, also 7 block-order | calls, no block-order |
| 0041b960, 0046b940 | issue-order | the same; the next step now names the scratch pick (section 5) |
| 004d92c0 | frame-size | the same |
| 0051c5a0, 0051db70 | count | the same (0051c5a0: section 5) |
| 0051ee80 | registers/scratch | the same |

The first run, 2026-12-20:

| set | rows | result |
|---|---|---|
| Spore (15.00) c2force MATCH rows, `work/c1w/regder`: the stock compile's listing against the original; truth = the classes of the directive kinds that made it match (`reg` / `prio` / `scratch` -> registers, `swap` -> operand-order, `order` -> issue-order) | 110 | 110 (100%): 95 registers, 6 operand-order (4 `commutative`, 2 `sib`), 5 operand-order or registers, 4 issue-order or registers |
| FO4 (17.00 x64) c2force FORCED MATCH rows, `work/c2force64/f4slots`, original read with `--image Fallout4.exe` | 43 | 43 (100%): all `slots` (22 also registers, one class first) |
| Synthetic: 2,507 matched originals (Spore, M&B, Fallout 3, lifter corpora), each perturbed once per kind (`perturb`), class known by construction | 21,492 | 21,405 (99.6%); per class below |
| M&B (13.10) `work/bench/mb` drafts against M&B's own comparator class (`base_cmp.txt`: another heuristic, not truth) | 71 | agreement on every near row read by hand (below) |

Sub-class against the directive kinds (Spore, the 103 rows called registers): `callee-saved` 29 rows, all with a
`reg` / `prio` line (Color); `scratch` 54 rows, 38 with a `scratch` line and 16 Color webs that sit in eax / ecx /
edx (`reg` / `prio` only: regmap says which; `scratch --why` reads RegAssign's picks only); `mixed` 13; `xmm` 6. The
4 rows with an `order` directive show no order difference in the stock listing: their `order` lines moved RegAssign's
scratch picks (the listing reads registers, which is what the stock code differs by).

Synthetic, per class (rows, right; misses):

| perturbation | class | rows | right | misses |
|---|---|---|---|---|
| none (addresses re-emitted) | match | 2,507 | 2,507 | |
| esi / edi (ebx, ebp) exchanged | registers/callee-saved | 1,424 | 1,422 | 2 operand-order |
| eax / ecx / edx exchanged between two calls | registers/scratch | 2,366 | 2,316 | 48 issue-order (two identical loads, `mov ecx, [ebp+12]; push ecx` twice: a rename and an exchange are the same text), 2 operand-order |
| st(1) / st(2) | registers/x87 | 130 | 130 | |
| loads of a commutative op, `test` operands, cmp + mirrored jcc, SIB, fsub/fsubr | operand-order | 1,201 | 1,193 | 8 count |
| two adjacent instructions of a block exchanged | issue-order | 2,497 | 2,497 | |
| a mov / lea hoisted above the compare before it | motion | 1,422 | 1,422 | |
| two frame displacements exchanged | slots | 389 | 367 | 14 issue-order, 8 operand-order (two adjacent stores, or `fld [esp+4]; fmul [esp+8]`: the same ambiguity) |
| `sub esp, N+8` and every slot above | frame-size | 533 | 533 | |
| an if / else inverted, arms exchanged | block-order | 532 | 532 | |
| one instruction deleted | count | 2,504 | 2,504 | |
| one call deleted | calls | 2,168 | 2,168 | |
| a member displacement +4 | values | 2,069 | 2,069 | |
| a `jmp` to a `pop; ret` tail replaced by a copy | tail-merge | 32 | 32 | |
| `push` / `pop` of an unused callee-saved register | saved-set | 823 | 820 | 3 count |
| `fxch st(1)` inserted | x87-fxch | 458 | 456 | 2 count |
| `lea ecx, [ecx]` before a loop head | pad | 437 | 437 | |

M&B rows read by hand where the two tools disagree (`work/neartriage` in the main checkout keeps the inputs):
00412150 (M&B `registers`; here `fld a; fmul b` against `fld b; fmul a`: operand order), 0047c810 (`scratch-registers`;
here `[edx+eax+48]` / `[eax+edx+48]`: sib), 00432860 (`stack-slots/imm`; here two fld/fmul pairs issued after a store:
issue order), 004952f0 (`stack-slots/imm`; the x87 products above: operand order). Rows M&B calls `frame` are `count`,
`calls` or `tail-merge` here when instructions differ as well (a frame-size difference is listed after them; 23 of
24 rows with M&B's frame difference show `frame-size` or `structure`; the 24th, 0052ba1d, is `count` with no
`frame-size` component, not read further).

Not validated: lbench residual rows (their `cls` is diffclass's own guess, and the listings are not kept), 13.00 and
17.00 x86 originals (the code paths are the x86 ones; 17.00 x86 registers point at `c2ncol`).

### 4.1 Odd C++ through cl 17.00 (2026-12-21, tests/oddsyntax/)

The sets above change listings by hand or come from finished work. `tests/oddsyntax/run.py` asks the compiler instead:
random functions of odd constructs (Duff's device, comma chains, `3[p]`, `-~x`, `goto` loops, bitfields, fall-through,
virtual calls), about 23 one-edit permutations of each, all compiled by cl 17.00 for x64 and x86 at /O2 and /O1, every
verdict compared with an oracle written from section 2 that shares no code with the tool. Seeds 1 to 4 (45,656 pairs)
were used to fix the tool, 5 and 6 were not looked at before:

| seed 5, 11,288 pairs | before | after |
|---|---|---|
| verdicts the oracle contradicts | 350 | 4 (moved instructions, which it cannot see) |
| `match` although a constant differs | 4 | 0 |
| cmovcc / setcc conditions | all wrong (`count`) | all right |
| an opposite condition with the same blocks | `block-order` | `values` |

Seed 6: 2 of 10,644 judged. No crash in 68,236 pairs. What it found: the condition rules were for jcc only; `je` /
`jne` with nothing moved is a wrong condition, not a layout; `jl` / `jle` was described as signed / unsigned; two moves
that traded places paired up as an operand width; and tsweep's keys masked every number of the image's address range, so
`0x3200000` and `0x3280000` (100 << 19, 101 << 19) were equal for bdiff, rdiff and every tool built on them. Where our
side knows its relocations a number without one is now a constant (`tsweep.address_range`). **[C]**

The other compilers (`--builds`, seed 8, 100 functions, 3,882 pairs each, never used for a fix): 13.10.3052 2 of 3,581
judged contradicted, 14.00 3 of 3,583, 15.00.30729.1 3 of 3,579; no crash. An inverted branch whose two arms have one
shape once addresses are masked (`push X; call F` both) stays `block-order`: an exchange of the arms would look the same.

The oracle abstains on mixed differences (6% of the pairs), and permutations of the source seldom give a pure register
difference on this compiler (about 20 rows a seed): the register classes rest on the sets above.

### 4.2 Split functions (2026-12-21)

LgoEvaluateZero (0x1006d150, cl 17.00 x86; the original has 3,354 instructions, 1,424 before its table) **[C]**:

| pair | before | after |
|---|---|---|
| the original against itself | match, n 1422/1422 | match, n 3353/3353 |
| against the object of a split build | structure, n 1422/1404 | calls, n 3353/3442 |
| against the same build's listing | structure, n 1422/3442 | calls, n 3353/3442 |
| that listing against that object | - | match, n 3442/3442 |

By case, on their best build: 41 rows, count 18, slots 8, issue-order 5, block-order 3, calls 3, match 2, structure 1,
tail-merge 1, and 2 cases that only leave the switch. Their own cut of the same pair, written for this function alone, has 43
rows: count 18, slots 8, issue-order 5, block-order 3, calls 4, match 4, structure 1; its 2 more matches are those 2 cases.
Two rows read differently: a copied tail is `tail-merge` here and `count` there, and case 318 goes on into another case on
both sides, so it ends there here (`count`) and takes that case's calls along there (`calls`).

Existing rows: 6,392 orig.s files are read as before except the two of that function and two listings that start at
address 0, where a member offset was taken for a table (15 of 1,696 and 4 of 1,491 instructions read). 2,981 x86 listing /
original pairs (Spore, M&B, Fallout 3) keep bdiff, rdiff and class; regdiff drops on 5 of them, by the 9 or 16 table rows it
counted. On x64 a jump's target was never found in an image above 4 GB, so 884 Fallout 4 pairs changed in class 100 times:
80 went from `block-order` to `match` (all of them byte matches) and 20 to `block-order`, and 15 bdiffs rose by 1 or 2; the
two read by hand (0x140480c70, 0x14035d330) are the 1 and 2 bytes their forced builds were known to differ in.
656 functions of c2.dll and c1xx.dll with a table, listed 3,000 bytes too far, keep no row of the next function.
tests/oddsyntax seed 9 (17.00 x64 and x86, 13.10.3052; 17,586 pairs of objects): no verdict changed.

## 5. Limits

- 32-bit code that reads thread-local variables (`__declspec(thread)`): a draft that is not linked does not know a variable's
  offset in the TLS block (`_v[eax]`), the original has it (`[eax+4]`), so each access counts in bdiff and as `values: 4/A`.
  17.00 x64 is not affected. The index and the array (`__tls_index`, `fs:__tls_array`) compare as equal.
- Two loads exchanged around an equality compare in different places (`mov ecx, [rdi]; cmp [rsp+80], ecx` against
  `mov ecx, [rsp+80]; cmp [rdi], ecx`) is still `count`, not operand order.

- `issue-order` with a scratch register that differs too can be the scratch pick's doing: a register taken again too
  early pins the instructions that still need it. In M&B 0046b940 the original keeps -1.0f in edx and issues its
  stores late, ours has it in eax, so both stores must come before `lea eax, [esp+12]`; 0041b960 and 0052ba10 are the
  same with ecx. The class stays `issue-order`; the next step says to start with `c2trace.py scratch --why`.
- A tail that both sides reach by a `jmp`, shared from an earlier instruction on in one of them (M&B 0051c5a0: `lea`,
  `mov`, `push` in front of the join copied in the original, in other registers), is `count` and not `tail-merge`: the
  copied run does not end in `ret` / `jmp`. `c2trace.py merges` is the better next step there.
- A biased pointer whose start is a masked global's address is plain `values` outside a loop.
- A listing cannot tell a rename from an exchange when the instructions are identical up to the registers (two
  `mov ecx, [ebp+12]; push ecx` sequences) or two frame slots from two stores issued the other way round. The row
  takes the order reading; the `also:` counts keep both.
- `scratch` means "eax / ecx / edx trade places", not "RegAssign decided it": 16 of 54 Spore rows were Color webs.
  Start with `regmap` when `scratch --why` shows no pick for the register.
- `values` covers constants, member offsets, operand widths and signed / unsigned branches: all source declarations,
  but which one is the detail line's to say.
- `calls` compares dispatch forms and counts, not callees (an orig.s from an image has addresses, our listing
  names); `callform.py --targets` pairs them.
- Precedence hides lower classes: a row with one extra instruction and a register swap is `count`. Fix it and
  triage again.

## 6. Files

- `tools/c2rs/crates/neartriage`: the tool (classify.rs the verdict, listing.rs / read.rs / coff.rs / decode.rs the
  readers, facts.rs the frame lines, regions.rs, cases.rs, perturb.rs, cli.rs). `tools/neartriage.py` starts it and
  gives Python scripts `read_orig`, `read_draft`, `triage`, `side` / `align` / `regions` and `perturb` through
  `c2scope neartriage api`.
- `tests/neartriage_saved.py`: saved verdicts, regions, by-case rows and listings (x86, x64, Xbox 360 text).
- `tests/run_tests.py` `neartriage_tests`: a synthetic 37-instruction function against hand-made drafts, one per
  class, every perturbation kind, a /FAsc listing and a batch manifest; Mount & Blade's three points on hand-made
  functions and x86 / x64 objects the test writes (no game bytes).
- `tools/coff.py`, `tools/jumptables.py`: the Python object and table readers other tools use.
- `tools/neartriage_cases.py`: `run` / `structure_next` of `--by-case` for Python scripts.
- Batch manifests: JSONL rows `{"name", "orig" | "image" + "va" + "size", "draft", "func"?, "src"?, "flags"?,
  "truth"?}`; `truth` is a class, `class/sub`, or a list of acceptable ones. A directory holds `NAME.orig.s` +
  `NAME.draft.{s,asm,cod,obj}` or `NAME/orig.s` + `NAME/draft.{s,asm,cod,obj}`.
