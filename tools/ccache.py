#!/usr/bin/env python3
"""Content-addressed cache for compiles and traces: thin over the Rust engine (tools/c2rs/crates/toolchain/src/ccache.rs,
which says what a key covers).

Entries live in work/cache/<key>/ and hold the files the caller stored plus meta.json. Set CCACHE=0 to bypass,
CCACHE=refresh to recompute and overwrite. `uv run tools/ccache.py stats|clear|prune`.

Size cap: CCACHE_MAX_GB (default 20). At most once every 30 minutes (across processes) a store checks the total and, when it
is over the cap, removes the least recently used entries (a hit refreshes an entry's time) down to 80% of the cap.
Trace logs are large (up to hundreds of MB), so an uncapped cache filled the disk within a day.

A disk under the C2_MIN_FREE_GB floor (default 2) stops a traced compile with an error (status 28) before it runs and
after it ran, rather than let truncated output pass as a result (disk_guard).

A compile that died with an internal compiler error (C1001 in the stored output) is never stored, and an entry
holding one is a miss.
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine
from image import ROOT

DIR = os.path.join(ROOT, "work", "cache")


def _tc():
    t = engine.toolchain()
    t.cache_dir = DIR
    return t


def mode():
    return os.environ.get("CCACHE", "1")


def file_sha(path):
    return engine.engine().file_sha(str(path))


def include_closure(src, incdirs):
    return engine.engine().include_closure(src, list(incdirs))


def host_path(p):
    """A cl argument's path as this machine reads it: a wine `Z:\\dir\\x` (drive Z: is /) as `/dir/x`; others as given."""
    return engine.engine().host_path(p)


def key(src, args, extra=()):
    return _tc().cache_key(src, list(args), [x if isinstance(x, bytes) else str(x).encode() for x in extra])


def get(k):
    """The entry directory if k is cached (and CCACHE allows reading), else None."""
    return _tc().cache_get(k)


def meta(d):
    with open(os.path.join(d, "meta.json")) as f:
        return json.load(f)


def put(k, files, info):
    """Store files ({name: path or None}) and info (JSON-able) under k. Returns the entry directory, or None when
    nothing was stored (CCACHE=0, or the compile died with an internal compiler error)."""
    out = info.get("out") if isinstance(info, dict) else None
    return _tc().cache_put(k, [(n, p) for n, p in files.items() if p], json.dumps(info), out if isinstance(out, str) else None)


class DiskFull(SystemExit):
    """Raised (as a SystemExit, so no caller's `except Exception` swallows it) when a disk holding compile output is
    below the free-space floor."""


def disk_guard(*paths, when="before a compile"):
    """Exit loudly (DiskFull, status 28 = ENOSPC) when the disk of any of paths (or of the cache) has less free space
    than C2_MIN_FREE_GB. Prunes this cache once first when the cache's own disk is the short one."""
    _tc().disk_guard([str(p) for p in paths], when)


def prune(limit=None):
    """Remove least recently used entries until the cache is at most 80% of `limit` (default the cap); returns
    (bytes before, bytes after)."""
    return _tc().cache_prune(limit)


if __name__ == "__main__":
    sys.stdout.write(_tc().cache_main(sys.argv[1:]))
