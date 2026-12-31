#!/usr/bin/env python3
"""Composed translation units: trace a candidate inside the unit a checker really compiles.  Doc: docs/c2/tracer.md
("Composed units")

A candidate function is often checked inside a larger translation unit: a header hoisted first, the project's
unit headers, a pragma, then the candidate with some of its own lines removed. A spec describes that unit; every
tool built on c2trace.py then takes `--unit SPEC` (or an adapter, `--f3pack DIR`) and compiles the composed unit
where it would have compiled SRC. SRC (the tool's source argument) is the candidate.

usage: unitcompose.py compose SPEC [CANDIDATE] [-o OUT]   write the composed unit (default: print it)
       unitcompose.py line OUT N..                         composed line N -> candidate (or header) line
       unitcompose.py extract OUT [VARIANT]                the candidate's part of OUT (or of an edited copy of it)
SPEC is a JSON file, `f3pack:DIR` (the f3decomp pack adapter, below) or `PREFIX:DIR` of a local adapter module
(tools/<name>_adapter.py defining PREFIX, OPTION and spec(DIR)).

Spec (JSON; relative paths are taken against the spec's directory):
  {"parts": [PART, ..], "flags": ["/MT", ..], "func": "SYMBOL", "name": "STEM"}
  PART is one of
    {"text": "LINE\\nLINE"}                 literal lines
    {"include": "PATH"}                     an `#include "/absolute/PATH"` line (the file ships to a compile server
                                            like any header the unit includes)
    {"inline": "PATH", "drop": [RE..]}      the file's text, without the lines a `drop` regex finds
    {"candidate": true | "PATH", "drop": [RE..], "hoist": [RE..], "incdirs": [DIR..]}
                                            the candidate: SRC on a tool's command line (or PATH); lines found by a
                                            `hoist` regex are moved to the {"hoisted": true} part (or to the top
                                            when there is none), other lines found by a `drop` regex are removed
                                            incdirs: a candidate line `#include "X"` becomes the absolute path
                                            of the first DIR/X that exists (the header then ships to a compile
                                            server; cl's own /I search would not see the server's copy)
    {"hoisted": true}                       where hoisted candidate lines go
  `drop` and `hoist` are Python regular expressions searched in each line (without its newline).
  flags: cl flags put before the ones given after `--` (so a later flag of yours wins); func: the function's symbol
  (any --func form): `--func` for the tool when none is given, and C2TRACE_FUNC unless it is in the environment
  (`C2TRACE_FUNC=` empty: no filter) or --func is given.

On any tool (taken out of sys.argv when c2trace is imported, like --c2):
  --unit SPEC | --unit f3pack:DIR | --f3pack DIR    compose; the tool runs on the composed unit
  OPTION DIR of a local adapter (= --unit PREFIX:DIR)
  --unit-out PATH                                    where to write it (default: the --keep directory, else next
                                                     to --export, else work/units/<hash>/<stem>.unit.cpp)
The composed unit is written with a line map (<out minus .cpp>.json). Reports that print absolute source lines
(slots, scratch --phase, icount) print candidate lines; a line outside the candidate prints as `tu:N`.

f3pack:DIR builds the spec from an f3decomp pack (pack.json: headers, flags, symbol, source):
  #include <windows.h>; the candidate's other `#include <..>` / `#pragma intrinsic|function` lines (hoisted);
  #include "DIR/<header>" for each pack.json header in order; the unit source's own text, when it has any besides
  those header includes (inlined); #pragma optimize("", on); the candidate without its `#include <windows.h>` and
  without any other preprocessor line (as the checker does).
The code is the Rust engine's (tools/c2rs/crates/toolchain/src/unit.rs); this module is its Python face.
"""
import json, os, sys

import engine

ROOT = engine.ROOT


_ADAPTERS = None


def adapters():
    """Local pack adapters: every tools/*_adapter.py (defining PREFIX, OPTION and spec(DIR)); none in the release."""
    global _ADAPTERS
    if _ADAPTERS is None:
        import glob, importlib.util
        _ADAPTERS = []
        for f in sorted(glob.glob(os.path.join(ROOT, "tools", "*_adapter.py"))):
            sp = importlib.util.spec_from_file_location(os.path.basename(f)[:-3], f)
            m = importlib.util.module_from_spec(sp)
            sp.loader.exec_module(m)
            _ADAPTERS.append(m)
    return _ADAPTERS


def _adapted(s):
    """The spec of a local adapter's `PREFIX:DIR` as JSON; None: not one."""
    for m in adapters():
        if s.startswith(m.PREFIX):
            return json.dumps(m.spec(s[len(m.PREFIX):]))
    return None


def load_spec(s):
    """A spec (a dict) from `f3pack:DIR`, an adapter's `PREFIX:DIR` or a JSON file; relative part paths resolved against
    the file's directory."""
    got = _adapted(s)
    return json.loads(got) if got else engine.engine().unit_spec(s)


def _dict(native):
    m = json.loads(native.json())
    _LAST[:] = [m, native]
    return m


def compose(spec, cand=None):
    """(text, map). map["parts"]: per part {kind, file, first (1-based line in the text), n, lines (the source line of
    each of its lines; [] for literal lines)}."""
    text, m = engine.engine().unit_compose(json.dumps(spec), cand)
    return text.decode("utf-8", "surrogateescape"), _dict(m)


def default_out(spec, cand, argv=()):
    """Where the composed unit goes: --keep DIR, else next to --export FILE, else work/units/<hash>/."""
    return engine.toolchain().unit_default_out(json.dumps(spec), cand, list(argv))


def write(spec, cand, out):
    """Compose and write out (atomically: parallel tools may compose the same unit) and its line map (OUT minus .cpp,
    .json). Returns the map."""
    return _dict(engine.engine().unit_write(json.dumps(spec), cand, out))


# ---------------------------------------------------------------- line numbers
ACTIVE = None          # the map of the unit this process composed from --unit (None: line numbers pass unchanged)
_LAST = [None, None]   # the map asked about last and the engine's form of it


def _map(m):
    m = m or ACTIVE
    if m and _LAST[0] is not m:
        _LAST[:] = [m, engine.engine().UnitMap(json.dumps(m))]
    return _LAST[1] if m else None


def where(n, m=None):
    """Composed line n -> (kind, file, line in that file or None)."""
    m = _map(m)
    return m.place(n) if m and n is not None else None


def cand_line(n, m=None):
    """The candidate's line for composed line n (None outside the candidate; n itself with no unit)."""
    m = _map(m)
    return n if not m else None if n is None else m.candidate_line(n)


def unit_line(c, m=None):
    """Candidate line c -> composed line (None if it was dropped)."""
    m = _map(m)
    return m.unit_line(c) if m else c


def label(n, m=None):
    """How a report prints composed line n: the candidate's line number, `name.h:L` for an inlined file's line,
    `tu:N` for anything else in the unit; str(n) when no unit is active."""
    m = _map(m)
    try:
        return m.label(int(n)) if m else str(n)
    except (TypeError, ValueError):
        return str(n)


def offsets(m=None):
    """{'first': the candidate's first line in the unit, 'delta': unit line - candidate line for that line}."""
    m = _map(m)
    o = m.offsets() if m else None
    return dict(first=o[0], delta=o[1]) if o else None


# ---------------------------------------------------------------- command lines of the tools
def take_argv(argv=None, quiet=False):
    """Take --unit / --f3pack / --unit-out (before any `--`) out of argv (default sys.argv, changed in place); compose
    the unit; put its path where the candidate (the first source file argument) was; add the spec's flags after
    `--` (before the user's), `--func SYMBOL` when no --func is given, and C2TRACE_FUNC. Returns the map or None."""
    global ACTIVE
    a = sys.argv if argv is None else argv
    ours = ["--unit", "--f3pack", "--unit-out"] + [m.OPTION for m in adapters()]
    if not any(x.split("=", 1)[0] in ours for x in a[1:]):     # (the usual command line: the engine is not needed)
        return None
    got = engine.toolchain().take_argv(a, [(m.OPTION, m.PREFIX) for m in adapters()], _adapted)
    if got is None:
        return None
    a[:], native, func, said = got
    if func:
        os.environ["C2TRACE_FUNC"] = func
    ACTIVE = _dict(native)
    if not quiet:
        sys.stderr.write(said + "\n")
    return ACTIVE


def extract(out, variant=None):
    """The candidate's part of the composed unit `out` (or of `variant`, an edited copy written by a sweep): the
    variant's text after the unit's prefix, which must be unchanged."""
    return engine.engine().unit_extract(out, variant).decode("utf-8", "surrogateescape")


def main(argv):
    if not argv or argv[0] in ("-h", "--help") or argv[0] not in ("compose", "line", "extract"):
        sys.exit(__doc__)
    sys.stdout.flush()
    sys.stdout.buffer.write(engine.engine().unit_main(argv, _adapted))


if __name__ == "__main__":
    main(sys.argv[1:])
