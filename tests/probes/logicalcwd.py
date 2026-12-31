# tools/logicalcwd.py: a relative path argument with `..` given in a directory reached through a symbolic link is read
# from $PWD (the path the shell walked), for every tool that imports c2build, callform.py and x360check.py.
# Reported by the spore-decomp session: `--image ../X` and callset's `../../work/..` listings raised FileNotFoundError.


def logicalcwd_tests():
    import shutil
    d = os.path.realpath(tempfile.mkdtemp(prefix="lcwd_"))
    D = os.path.join(HERE, "tests", "data", "callset")
    os.makedirs(os.path.join(d, "real", "deep", "sub"))
    os.makedirs(os.path.join(d, "proj", "listings"))
    os.symlink(os.path.join(d, "real", "deep", "sub"), os.path.join(d, "proj", "link"))
    for f in ("pad_orig.s", "pad_draft.s"):
        shutil.copy(os.path.join(D, f), os.path.join(d, "proj", "listings", f))
    cwd = os.path.join(d, "real", "deep", "sub")          # where the process is
    pwd = os.path.join(d, "proj", "link")                 # how the shell got there

    def run(tool_, args, env_pwd=pwd, **env):
        e = dict(os.environ, PWD=env_pwd, **env)
        return subprocess.run([sys.executable, os.path.join(HERE, "tools", tool_)] + args, capture_output=True, text=True,
                              cwd=cwd, env=e)
    args = ["../listings/pad_orig.s", "../listings/pad_draft.s"]
    r = run("callset.py", args)
    check("logicalcwd: callset's two listings as `../listings/..` under a linked directory are read from $PWD, with one "
          "note on stderr",
          (r.returncode, "0 callee(s) with another count" in r.stdout, r.stderr.count("relative to $PWD")), (0, True, 1))
    r = run("neartriage.py", args + ["--json=../out.json"])
    check("logicalcwd: the same for neartriage, and a file to write (`--json=../out.json`) goes beside the link",
          (r.returncode, "Traceback" in r.stderr, os.path.exists(os.path.join(d, "proj", "out.json"))), (0, False, True))
    r = run("callform.py", args)
    check("logicalcwd: a tool that does not import c2build (callform) does the same", "Traceback" in r.stderr, False)
    r = run("callset.py", args, C2SCOPE_PHYSICAL_PATHS="1")
    r2 = run("callset.py", args, env_pwd=os.path.join(d, "proj"))
    check("logicalcwd: off with C2SCOPE_PHYSICAL_PATHS=1, and when $PWD is another directory (a stale variable)",
          (r.returncode != 0, r2.returncode != 0, "relative to $PWD" in r.stderr + r2.stderr), (True, True, False))
    import logicalcwd as L
    os.makedirs(os.path.join(d, "real", "deep", "listings"))
    for f in ("pad_orig.s", "only_here.s"):
        shutil.copy(os.path.join(D, "pad_orig.s"), os.path.join(d, "real", "deep", "listings", f))
    old = os.getcwd()
    try:
        os.chdir(cwd)
        got = (L.logical("../listings/only_here.s", pwd), L.logical("../listings/pad_orig.s", pwd),
               L.logical("x.s", pwd), L.logical("../nowhere/x.s", pwd),
               L.logical_cwd({"PWD": pwd}), L.logical_cwd({"PWD": cwd}), L.logical_cwd({}))
    finally:
        os.chdir(old)
    check("logicalcwd: a path found only as the process reads it is kept; one found both ways is the shell's; one "
          "without `..`, or found nowhere, is kept",
          got, ("../listings/only_here.s", os.path.join(d, "proj", "listings", "pad_orig.s"), "x.s", "../nowhere/x.s",
                pwd, None, None))


logicalcwd_tests()
