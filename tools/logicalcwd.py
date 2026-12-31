"""Relative path arguments read from the directory the user came through ($PWD), not its physical parent.

A shell that reached the current directory through a symbolic link keeps the path it walked in $PWD (`cd work/c2scope`
where c2scope is a link), and `..` on its command line means that path's parent: `ls ../X` works, tab completion
offers it. A process's own working directory is the physical one, so open("../X") looks beside the link's target and
fails. fix_argv() (run by c2build at import, and by the tools that do not import it: callform.py, x360check.py)
rewrites such arguments once, for every tool and every path option:

  - only when $PWD is absolute, names the current directory and differs from os.getcwd();
  - only arguments before a `--` (cl flags stay as they are), bare (`../x/orig.s`) or as `--opt=../x`;
  - only a relative argument with a `..` component that exists read from $PWD, as the shell reads it (also when the
    process's own reading names another file), or names no file either way and has its directory there (a file to
    write). An argument found only as the process reads it stays.
A note on stderr names the first rewrite. C2SCOPE_PHYSICAL_PATHS=1 turns it off. explain(path) is the sentence for
an error message about a path that still was not found.
"""
import os, sys

OFF = "C2SCOPE_PHYSICAL_PATHS"


def logical_cwd(environ=None, cwd=None):
    """$PWD when it is another spelling of the current directory (through a link), else None."""
    pwd = (os.environ if environ is None else environ).get("PWD") or ""
    cwd = cwd or os.getcwd()
    if not os.path.isabs(pwd) or os.path.normpath(pwd) == os.path.normpath(cwd):
        return None
    try:
        return os.path.normpath(pwd) if os.path.samefile(pwd, cwd) else None
    except OSError:
        return None


def _there(p):
    """A new file's directory exists."""
    return bool(os.path.basename(p)) and os.path.isdir(os.path.dirname(p) or ".")


def logical(path, base=None):
    """path read from $PWD if that is where it is (see the module text); else path unchanged."""
    base = base if base is not None else logical_cwd()
    if not base or not path or os.path.isabs(path) or ".." not in path.replace("\\", "/").split("/"):
        return path
    cand = os.path.normpath(os.path.join(base, path))
    if os.path.exists(cand) or (not os.path.exists(path) and _there(cand)):
        return cand                 # as the shell reads it: there, or a new file in a directory that is there
    return path


def fix_argv(argv=None):
    """Rewrite sys.argv's (or argv's) path arguments in place; the number rewritten."""
    argv = sys.argv if argv is None else argv
    if os.environ.get(OFF) or getattr(fix_argv, "done", None) is argv:
        return 0
    fix_argv.done = argv
    base = logical_cwd()
    if not base:
        return 0
    n = 0
    end = argv.index("--") if "--" in argv else len(argv)
    for k in range(1, end):
        a = argv[k]
        opt, eq, val = a.partition("=") if a.startswith("--") else ("", "", a)
        if a.startswith("-") and not eq:
            continue
        new = logical(val, base)
        if new != val:
            argv[k] = opt + eq + new
            if not n:
                sys.stderr.write("c2scope: %s read as %s (relative to $PWD, the path you came through; this directory "
                                 "is %s)\n" % (val, new, os.getcwd()))
            n += 1
    return n


def explain(path):
    """A sentence for a not-found error about a relative path under a linked directory, or ''."""
    base = logical_cwd()
    if base and path and not os.path.isabs(path):
        return (" (this directory was reached through a link: the process reads %s as %s, your shell as %s)"
                % (path, os.path.normpath(os.path.join(os.getcwd(), path)), os.path.normpath(os.path.join(base, path))))
    return ""
