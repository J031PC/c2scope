"""c2scope's Rust engine (tools/c2rs) for the Python tools: the module c2scope_py and the program c2scope.

engine()      the module; exits with how to build it when it is missing or older than the tools
engine_exe()  the program's path, the same way
toolchain()   the module's Toolchain of this checkout: compiles, caches, images, hooks (crates/toolchain)
"""
import os, sys, threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RELEASE = os.path.join(ROOT, "tools", "c2rs", "target", "release")
BUILD_ENGINE = "uv run cargo build --release --manifest-path tools/c2rs/Cargo.toml"


_LOADING = threading.RLock()     # (the module can be initialised once a process: a tool's threads load it one at a time)


def _open_engine():
    """(module c2scope_py, "") or (None, why it did not load)."""
    if "c2scope_py" in sys.modules:
        return sys.modules["c2scope_py"], ""
    with _LOADING:
        return _load()


def _load():
    if "c2scope_py" in sys.modules:
        return sys.modules["c2scope_py"], ""
    for n in ("libc2scope_py.dylib", "libc2scope_py.so", "c2scope_py.dll"):
        p = os.path.join(RELEASE, n)
        if os.path.isfile(p):
            try:
                import importlib.machinery, importlib.util
                ld = importlib.machinery.ExtensionFileLoader("c2scope_py", p)
                m = importlib.util.module_from_spec(importlib.util.spec_from_file_location("c2scope_py", p, loader=ld))
                ld.exec_module(m)
                sys.modules["c2scope_py"] = m
                return m, ""
            except (ImportError, OSError) as e:
                return None, "%s does not load here (%s)" % (os.path.relpath(p, ROOT), e)
    return None, "it is not built"


def _missing(why):
    sys.exit("c2scope: this tool needs c2scope's Rust engine, and %s. Build it from the c2scope checkout (Rust: "
             "https://rustup.rs):\n    %s" % (why, BUILD_ENGINE))


def engine():
    m, why = _open_engine()
    if m is not None and not hasattr(m, "Toolchain"):
        m, why = None, "the build in tools/c2rs/target is older than these tools"
    return m or _missing(why)


def engine_exe():
    exe = os.path.join(RELEASE, "c2scope" + (".exe" if os.name == "nt" else ""))
    if not os.path.isfile(exe):
        _missing("%s is not built" % os.path.relpath(exe, ROOT))
    return exe


_TOOLCHAIN = []


def toolchain():
    if not _TOOLCHAIN:
        with _LOADING:
            if not _TOOLCHAIN:
                _TOOLCHAIN.append(engine().Toolchain(ROOT, sys.executable))
    return _TOOLCHAIN[0]
