# callset: which callees one side calls and the other expands inline

`uv run tools/callset.py ORIG.s DRAFT --func F [--json FILE]`. DRAFT is our /FAsc listing or object; ORIG.s the
original, `VA mnemonic operands` per line. No compile.

A draft that has the original's logic and is kilobytes longer or shorter usually differs in inlining. The original's
listing names callees by address, ours by decorated name, so the two cannot be compared directly. callset aligns the
two listings as neartriage does; each aligned pair of direct calls pairs one address with one name; then it counts
the calls per callee on both sides.

    direct calls: original 4 to 2 callees, draft 3 to 2; 2 callee(s) with another count

      callee                                        original  draft
      0x500100 (never aligned with a draft call)           3      0   ours expands every site, or calls it under another name
      ?dot@Q@@QBEMABU1@@Z (never aligned)                  0      2   the original expands these sites, or ...
      ?ext@@YAHH@Z = 0x501100                              1      1

Reading it:

- `NAME = 0xADDR` with other counts: the difference is the number of sites one side expands. `draft -3`: ours
  expands three sites the original calls.
- An address never aligned: ours expands every site of that callee (or has it under a name the alignment never met).
  A name never aligned: the original expands every site.
- Several addresses for one name: overloads behind one alignment, or a misalignment; read those rows by hand.

What to do with a row: `__declspec(noinline)` or `__forceinline` on the helper tests the reading for all its sites
at once. Per site: `c2force.py SRC --func F --force inlinelog: -- FLAGS` lists every inline site of ours with its
source line and the cost model's verdict, `--force 'inline:CALLEE#k=no'` (or `yes`) forces one, and the default derive
tries them first. Why c2 chose: docs/c2/inline.md, `c2inline.py` (cl 13.10).

`--names ADDR=NAME` (repeatable) gives a pairing you know (the original's call target, a substring of our callee's
name); it wins over the alignment. Use it when a row pairs wrongly or two rows are one callee: on a draft that differs
a lot the alignment pairs few calls (Spore 0x009f4660's old draft: one of five callees mispaired, three unpaired). A
call through an absolute address (`call dword ptr [0x13cc45c]`, an import or a function pointer) is counted like a
direct call; only calls through a register are "indirect".

Limits: pairing rests on the alignment, which is weakest exactly where the two sides differ most; indirect calls are
counted by form only (callform.py); it does not say which inlining rule decided a site. Checked on a synthetic pair
(`callset_tests`); the case it was written for is Spore 0x009f4660 (reported by that project, not rerun here).
