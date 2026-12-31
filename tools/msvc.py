#!/usr/bin/env python3
"""Run the VS2005 SP1 tools (cl 14.00.50727.762): directly on Windows, elsewhere under this project's own Wine prefix.
Thin over the Rust engine (tools/c2rs/crates/toolchain: msvc.rs, wine.rs).

usage: msvc.py [--tool cl|link|lib|dumpbin|undname|ml] <MSVC arguments>     (or: msvc.py cl|link|... <arguments>)
Under wine, absolute Unix paths (bare, or after /I /Fo /Fa /Fe /OUT: /LIBPATH: /PDB: /MAP: /DEF: /IMPLIB:) become
Z:\\ paths; on Windows (c2build.WINDOWS) the arguments go to the tool as given and there is no prefix.

Toolchain: work/toolchain/vs2005 (VC/{Bin,INCLUDE,LIB} + SDK/{Include,Lib}). Its VC/Bin is byte-identical to
Bin/, the binaries we decompile. Prefix: work/toolchain/wineprefix (our own, so our waves never share a wineserver
with another project's). Override with VS8_ROOT / VS8_PREFIX. WINE_KEEP=0: no resident Wine process between compiles,
WINE_KEEP=N (N > 1): its life in seconds (900).
"""
import os, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import c2build                # C2_BUILD / --c2 selects another compiler build's toolchain copy (docs/c2/port-1310.md)
import engine
TC = Path(os.environ.get("VS8_ROOT") or (c2build.toolchain() if c2build.table() else ROOT / "work" / "toolchain" / "vs2005"))
# the build TC was chosen for, at import (None: VS8_ROOT names a toolchain by hand). A process compiles with this one
# build: setting C2_BUILD later changes nothing here (check_build), so work for another build goes to a child process
BUILD = None if os.environ.get("VS8_ROOT") else c2build.name()
NATIVE = c2build.WINDOWS


def check_build(want=None):
    """Raise when this process's toolchain is not the build `want` (a corpus row's c2, any c2build alias) or, without
    `want`, not the build C2_BUILD names now (set after this module was imported)."""
    if BUILD is None:
        return
    w = c2build.name() if want is None else c2build.ALIASES.get(want, want)
    if w != BUILD:
        raise RuntimeError("this process compiles with cl %s (C2_BUILD at import); %s needs %s: run it in a process "
                           "with C2_BUILD=%s" % (BUILD, "the row" if want is not None else "C2_BUILD now", w, w))


def tc(rel):
    """A path in the toolchain, matched case-insensitively (c2build.tcpath: a lower-case `vc/bin` unpack on Linux)."""
    return Path(c2build.tcpath(TC, rel))


def winpath(p):
    """The path as a Windows program reads it: under Wine drive Z: is /."""
    return engine.engine().winpath(str(p))


def _dirs():
    return engine.toolchain().msvc_dirs(str(TC))


def vc_bin():
    """Compiler binary directory: legacy VC/Bin, or modern VC/Tools/MSVC/<ver>/bin/Hostx86/{x64,x86}."""
    return Path(_dirs()["bin"])


def vc_include():
    return Path(_dirs()["include"])


def vc_lib():
    return Path(_dirs()["lib"])


def sdk_include():
    """SDK/Include as include directories: flat, Win8's shared/um, or Win10/11's [version/]ucrt, shared, um."""
    return [Path(p) for p in _dirs()["sdk_include"]]


def sdk_lib():
    """SDK/Lib as library directories: flat, or Win10/11's [version/]{ucrt,um}/{x64,x86}."""
    return [Path(p) for p in _dirs()["sdk_lib"]]


def tool_path_dirs():
    """Directories holding compiler binaries and companion DLLs (mspdb*.dll may live in Common7/IDE or
    COMMON/MSDEV98/BIN in VS2005/VS2003/VC6 layouts). Falls back to vc_bin() when none exist."""
    return _dirs()["path"]


def convert(args):
    return engine.engine().msvc_convert([str(a) for a in args])


def env():
    """The environment the tools run in."""
    return engine.toolchain().msvc_env(str(TC))


def ensure_wine(e, reset=False):
    """Start the prefix's wineserver if it is not running, under a lock file, and keep it resident. Windows: nothing."""
    engine.toolchain().ensure_wine(str(TC), e, reset)


def remote_on():
    """Whether cl compiles go to a compile server first (run_remote: one source a call)."""
    return engine.toolchain().msvc_remote_on(str(TC))


def run_remote(args):
    """A plain (untraced) cl compile on the compile server -> (rc, text), or None to compile here."""
    return engine.toolchain().msvc_run_remote(str(TC), [str(a) for a in args])


def run(tool, args, capture=False, timeout=None):
    """timeout (seconds): a compile still running then is killed, with everything it started, and fails with rc -9."""
    rc, text, late = engine.toolchain().msvc_run(str(TC), tool, [str(a) for a in args], timeout)
    if late:
        rc, text = -9, text + "\nTIMEOUT: %s ran over %d s\n" % (tool, timeout)
    if capture:
        return rc, text
    sys.stdout.write(text)
    return rc


if __name__ == "__main__":
    sys.exit(__import__("subprocess").call([engine.engine_exe(), "msvc"] + sys.argv[1:]))
