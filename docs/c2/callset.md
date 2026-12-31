# callset: which callees one side calls and the other expands inline

`uv run tools/callset.py ORIG.s DRAFT --func F [--names ADDR=NAME ..] [--names-file FILE] [--sequence] [--json FILE]`. DRAFT is our /FAsc listing or object; ORIG.s the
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
  That reading needs a body to expand. A callee the draft's unit has no body for (an external: `realloc`, an import,
  a function of another unit; read from the object's symbols or the /FAsc listing's `PROC` lines) cannot be expanded,
  so its row says `N site(s) merged or missing in the draft (the callee is external: no body to expand)`: two identical
  call sequences tail-merged on one side (`c2trace.py merges`), or code one side lacks; `--sequence` shows where.
  With two bare listings the tool cannot tell and says both (`expands .., or they are merged / missing`).
- An import is `call dword ptr [0x13cc2bc]` in the original (the import table's slot) and `__imp__NAME` in the
  draft. Both are counted as direct calls and usually paired by the alignment. When they are not, neither row says
  `expands` (nothing to expand), and the two are suggested as one callee when their counts are equal: by the places
  of their calls in the two sequences, or, failing that, as the only slot and the only `__imp_` name with that count
  (`probably one import each`). A `--names-file` row with the slot's address (`13cc2bc HeapAlloc`) pairs them.
- An address never aligned: ours expands every site of that callee (or has it under a name the alignment never met).
  A name never aligned: the original expands every site.
- Several addresses for one name: overloads behind one alignment, or a misalignment; read those rows by hand.
- Several draft names for one address (`?one@@.. / ?uno@@.. = 0x500100`): one row, the calls summed. The linker folds
  identical functions into one address, and one function can be declared under two names in a draft; counted apart,
  each name would be a row with another count.
  The row keeps the draft's count per name (`0x476fe0: ??0Entry.. 2 + ?DoInsertValue.. 2 in the draft, 3 in the
  original`): when the sums differ, one of the names may be calls the original expands inline (a constructor), which
  the sum alone hides; a name whose own count equals the original's is said.
- `compiler-inserted helpers ...`: `__security_check_cookie`, `__chkstk` / `__alloca_probe*`, `_ftol2*`, `__EH_prolog*`,
  `___CxxFrameHandler*`, `__RTC_*` on one side only (or another number of times) are a flag or a frame property, said
  per helper, not an inlining difference; they stand in their own section and are not paired with a call of the
  original by position when the original has no cookie or EH frame at all (neartriage's `frame:` facts) or the names
  file names that address otherwise. Fix them first.
- `paired by position`: an address and a name the instruction alignment never paired (the code around the calls
  differs too much), paired through the two call sequences instead. The sequences are matched on the callees paired
  so far; where the same number of direct calls stands between two matched calls on both sides, the k-th there is the
  k-th here. Taken only when both have no partner yet, each is the other's most frequent partner, and the pairs cover
  at least half of both callees' calls. It is a reading by position: `--names ADDR=NAME` confirms it, and a wrong one
  shows as a callee paired with a name that means something else.
  Also `paired by position (the same number of calls at the same places of the two call sequences ..)`: what was a
  `probably one function each` suggestion is now one row (imports stay a suggestion), and `paired by count`: the
  only callee without a partner on each side with that number of calls (a guess, said so in the row).
- One stray alignment does not merge two callees: an address aligned with a name that is aligned three times as
  often with another address (the original calls X where the draft calls M once more, the code before the two calls
  being the same) is left without a partner there and paired by position or count; only when that finds nothing
  does the alignment's reading stand (`2 addresses of the original aligned with this one name`).
- `names file: .. none of its names matches a callee of the draft`: the file names callees the original calls here,
  and no name is a draft callee whole, without its decoration, or as a part of one (the line shows how the draft
  spells one). The file then only labels the addresses; pairing goes by aligned call sites and by position.
- `probably one function each`: an address and a name that were never aligned, with the same number of calls standing
  at the same places of the two call sequences. A suggestion with the `--names ADDR=NAME` to confirm it; they stay
  different callees until you do.

What to do with a row: `__declspec(noinline)` or `__forceinline` on the helper tests the reading for all its sites
at once. Per site: `c2force.py SRC --func F --force inlinelog: -- FLAGS` lists every inline site of ours with its
source line and the cost model's verdict, `--force 'inline:CALLEE#k=no'` (or `yes`) forces one, and the default derive
tries them first. Why c2 chose: docs/c2/inline.md, `c2inline.py` (cl 13.10).

`--names ADDR=NAME` (repeatable) gives a pairing you know (the original's call target, a substring of our callee's
name); it wins over the alignment. Use it when a row pairs wrongly or two rows are one callee: on a draft that differs
a lot the alignment pairs few calls (Spore 0x009f4660's old draft: one of five callees mispaired, three unpaired). A
call through an absolute address (`call dword ptr [0x13cc45c]`, an import or a function pointer) is counted like a
direct call; only calls through a register are "indirect".

`--names-file FILE` (repeatable) takes a symbol table: one `ADDR NAME` row per line (hex address with or without
`0x`, then the name; `ADDR=NAME` and `ADDR,NAME` are read too; blank lines and `#` / `;` comments are skipped; two
rows may give one address two names). Rows for addresses the original does not call are skipped, so a project can
pass its whole table. An address it names is printed as `0xADDR [NAME]`, and paired with the draft callee of exactly
that name (leading underscores apart), or the one that is the same name under another decoration (`Normalize3`,
`_Normalize3`, `_Normalize3@4`, `@Normalize3@4` and `?Normalize3@@YAXPAM@Z` are one name; `Box::get` and
`?get@Box@@QAEHXZ` too: an extern "C" function whose address is known from a comment needs only its row), or the
only one that contains it; no such draft callee: the row stays unpaired, with its name. `--names` pairs win over the file, and both win over the alignment.

`--sequence` adds the two ordered call lists aligned with each other (difflib; direct calls by callee, calls through
a register by form): `-` a call only the original makes there, `+` one only the draft makes, each with its address
(the original's VA, the draft's offset in the function), `=` and `... N call(s) in the same order ...` between them. A
call that moved is a `-` in one place and a `+` in another. This is the comparison for a dispatcher that is a chain of
ifs with no jump table: the order of its branches is the order of its calls.

Limits: pairing rests on the alignment, which is weakest exactly where the two sides differ most; indirect calls are
counted by form only (callform.py); it does not say which inlining rule decided a site. Checked on synthetic pairs
(`callset_tests`, `tests/probes/callset_more.py`); the case it was written for is Spore 0x009f4660 (reported by that project, not rerun here).
