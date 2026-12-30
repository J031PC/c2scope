# calleevis: does it matter that a callee has no body in this unit?

    uv run tools/calleevis.py SRC --func F --asm-vs orig.s [--only REGEX] [--pairs] [--keep DIR] -- FLAGS

c2 compiles a function before its callers and keeps a summary of it (callee.md, ipa.md): the memory it writes, the
pointers it keeps, the registers it leaves alone. A callee that is only declared has none, and a call to it kills every
global and every address-taken local. Whether the original's unit held a callee's body therefore decides things in the
caller that no listing difference names: a memory edge of the scheduler (an x87 load issued in the call's cycle or the
next), one more Globregs web (register pressure, the split mode), an airlock that two arcs share or not (a load hoisted
above a branch), a dead store kept.

The probe lists F's direct C++ callees without a body in the unit and gives each a stand-in:
`inline __declspec(noinline)`, no store, no call, a result made of its arguments. It compiles F with each stand-in
alone, all at once and (`--pairs`) every pair, and prints per row rdiff and bdiff against the original and how many
other functions of the unit change.

    ?f@@YAHPAUS@@H@Z: rdiff 8, bdiff 17 against the original; 2 direct C++ callees, 0 with a body in the unit
      rdiff bdiff  others  stand-in body for
          8    17       -  (none: the source as it is)
          0     0       0  S::get(int)  <- BETTER
          0     0       0  all 2 at once  <- BETTER
          8    17       0  S::peek(void) const

Rows are sorted best first. With `--pairs` only the pairs better than both of their members are shown (`-v`: all).
`--json FILE` writes every row. A callee that returns a class by value gets `T r; return r;` (listed as "did not
compile" when the class has no default constructor). On two Mount & Blade rows (13.10.3052) it gave the known answers:
0x5284a0 `Slot::is_ready` alone 52 -> 48 and with `GameKeys::is_down` 0; 0x4556d0 `GameData::is_night` 13 -> 0, two
callees much worse alone.

Reading it:

- A row that gets closer: the original's unit knew that callee. Write its body (the project's own source of it, or
  `calleebody.py` for a body with the original's memory effects). Its real body counts only if everything IT calls has
  a summary too; the stand-in calls nothing, so the row shows the best a body can do.
- A row that gets worse: the original had no summary for that callee. "All at once" can be worse than one group alone
  for that reason (Mount & Blade 0x4556d0: one group of three gave a match, all nine together were further away), so
  read the single rows first, then `--pairs`.
- `others`: the unit's other functions that call the same callee change too; a body that fixes F and breaks three
  byte-exact neighbours is not the original's.
- No row moves: callee visibility is not the difference, for the callees that could be given a stand-in. Those that
  could not are listed with the reason (a class returned by value, a template, a constructor, variable arguments).

What it does not do: bodies with the original's effects (calleebody.py), callees reached through a pointer, and C
callees (no signature in the name). Needs llvm-undname. Checked on 13.10, 14.00 and 15.00 (`calleevis_tests`).
