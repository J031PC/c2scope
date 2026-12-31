#!/usr/bin/env python3
"""The front end's output kept between traced compiles of one unchanged source: only c2 runs again. The code is the Rust
engine's (tools/c2rs/crates/toolchain/src/fecache.rs, which says how); c2trace.run_trace uses it. C2_FECACHE=0 turns it
off, and so does CCACHE=0. The files (0.1 to a few MB a source) are in work/cache (tools/ccache.py: size cap, prune).
"""
import c2build, engine

# compiles of this process whose front end's output was stored / not run again (c2trace.run_trace counts them)
STATS = {"kept": 0, "reused": 0}


def runs_here():
    """Does the selected build's cl take the switches this needs, and give the whole compile's bytes?"""
    return engine.engine().front_end_runs_here(c2build.name())


def usable(args):
    return engine.toolchain().front_end_usable(list(args))
