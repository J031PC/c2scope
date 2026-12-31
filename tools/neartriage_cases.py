"""neartriage --by-case: a switch function cut into one row per switch case. The code is in
tools/c2rs/crates/neartriage/src/cases.rs; doc: docs/c2/neartriage.md "By case". Asked for by the MSVC-2012-Decomp
project, after its own one-off for one function. This file gives Python callers its two functions."""
import neartriage as N


def run(orig, draft, ctx, image=None):
    """(triaged rows, notes, switches paired): neartriage's result per case. image: the original's PE, for its jump
    tables."""
    rows, notes, n = N.api("cases", orig=N.to_listing(orig), draft=N.to_listing(draft), ctx=ctx, image=image)
    return rows, notes, n


def structure_next(text, ctx):
    """The `structure` next step of a row."""
    return N.api("structure_next", text=text, ctx=ctx)
