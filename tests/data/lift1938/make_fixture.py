#!/usr/bin/env python3
"""Rebuild the cl 19.38 x64 lift regression fixtures in this directory (not run by the test suite).

    C2_TOOLCHAIN_DIR=$PWD/work/toolchain python3 tests/data/lift1938/make_fixture.py

Uses the staged 19.38 x64 compiler through tools/msvc.py, links a PE32+ with no CRT (stubs are in each source),
gives tls.dll a TLS data directory for its .tls$ contribution merged into .rdata (the no-CRT link has none), and
writes tests/data/lift1938/index.json.  /D_INC_MALLOC skips xmmintrin.h's malloc.h include, which the staged
toolchain lacks because it carries no Windows SDK headers; it changes no code here.
"""
import gzip, json, os, re, shutil, struct, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
TOOL = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOL)
os.environ.update(C2_BUILD="19.38", C2SCOPE_NO_UPDATE_CHECK="1", C2TRACE_REMOTE="0", MSVC_REMOTE="0",
                  C2_TOOLCHAIN_DIR=os.environ.get("C2_TOOLCHAIN_DIR", os.path.join(ROOT, "work", "toolchain")))
os.environ.pop("C2_CL64", None)
import msvc
import lift2il64 as L
import x64check

WORK = os.path.join(ROOT, "work", "lift1938", "fixture_build")
GEN_WORK = os.path.join(ROOT, "work", "lift1938")


def run_msvc(tool, args):
    r = subprocess.run([sys.executable, os.path.join(TOOL, "msvc.py"), tool] + args,
                       capture_output=True, text=True, cwd=ROOT)
    if r.returncode:
        raise SystemExit("%s failed (%d):\n%s" % (tool, r.returncode, (r.stdout + r.stderr)[-2000:]))
    return r.stdout + r.stderr


def map_functions(mp):
    rows = []
    for ln in open(mp, errors="replace"):
        m = re.match(r"^\s*([0-9a-fA-F]{4}):([0-9a-fA-F]{8})\s+(\S+)\s+([0-9a-fA-F]{16})\s+f\s+", ln)
        if m and m.group(1) == "0001":
            rows.append((int(m.group(4), 16), m.group(3)))
    rows.sort()
    return rows


def build(name, src, flags, link_extra=(), names=None):
    d = os.path.join(WORK, name)
    os.makedirs(d, exist_ok=True)
    obj, dll, mp = (os.path.join(d, name + x) for x in (".obj", ".dll", ".map"))
    run_msvc("cl", ["/nologo", "/c"] + flags + ["/Fo" + obj, os.path.join(HERE, src)])
    run_msvc("link", ["/nologo", "/DLL", "/NOENTRY", "/NODEFAULTLIB", "/OUT:" + dll, "/MAP:" + mp, obj] + list(link_extra))
    return d, dll, mp, obj


def leaf_size(pe, va, nxt):
    data = pe.read(va, nxt - va)
    end = len(data)
    while end and data[end - 1] in (0xCC, 0x90):
        end -= 1
    return end or len(data)


def index_image(name, dll, mp, flags, names):
    img = L.Image(dll)
    ps = L.pdata_span(img)
    pe = x64check.Pe(dll)
    rows = map_functions(mp)
    by_name = {n: va for va, n in rows}
    text_end = next(v + vs for nm, v, vs, ptr, rs in pe.secs if nm == ".text")
    all_rows = sorted(rows)
    nxt_of = {va: (all_rows[k + 1][0] if k + 1 < len(all_rows) else text_end) for k, (va, _n) in enumerate(all_rows)}
    out = []
    for nm in names:
        va = by_name[nm]
        sz = ps[va]["size"] if va in ps else leaf_size(pe, va, nxt_of[va])
        out.append({"name": nm, "address": "0x%x" % va, "size": sz})
    return out


def patch_tls(dll, mp):
    """Add a TLS data directory for the .tls$ contribution the linker merged into .rdata."""
    m = re.search(r"^\s*([0-9a-f]{4}):([0-9a-f]{8})\s+([0-9a-fA-F]{8})H\s+\.tls\$\s+DATA", open(mp, errors="replace").read(), re.M)
    m2 = re.search(r"^\s*[0-9a-f]{4}:[0-9a-f]{8}\s+_tls_index\s+([0-9a-fA-F]{16})", open(mp, errors="replace").read(), re.M)
    if not m or not m2:
        raise SystemExit("tls map symbols missing")
    secnum, off, size = int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16)
    idx_va = int(m2.group(1), 16)
    d = bytearray(open(dll, "rb").read())
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    opt = pe + 24
    base = struct.unpack_from("<Q", d, opt + 24)[0]
    ns = struct.unpack_from("<H", d, pe + 6)[0]
    opt_size = struct.unpack_from("<H", d, pe + 20)[0]
    sh = pe + 24 + opt_size
    secs = []
    for k in range(ns):
        h = sh + 40 * k
        nm = d[h:h + 8].rstrip(b"\0").decode("latin1")
        vs, rva, rs, rp = struct.unpack_from("<IIII", d, h + 8)
        secs.append((nm, h, vs, rva, rs, rp))
    _nm, h, vs, rva, rs, rp = secs[secnum - 1]
    new_rva = (rva + vs + 7) & ~7
    foff = rp + (new_rva - rva)
    if new_rva - rva + 40 > rs:
        raise SystemExit("no room for TLS directory in section %s" % _nm)
    struct.pack_into("<I", d, h + 8, max(vs, new_rva - rva + 40))
    struct.pack_into("<II", d, opt + 112 + 8 * 9, new_rva, 40)
    struct.pack_into("<QQQQII", d, foff, base + rva, base + rva + off + size, idx_va, 0, 0, 0)
    out = os.path.splitext(dll)[0] + "_tls.dll"
    open(out, "wb").write(d)
    return out, {"tls_start": "0x%x" % (base + rva), "tls_index": "0x%x" % idx_va,
                 "secrel_span": "0x%x" % (off + size)}


def gzip_copy(src, name):
    dst = os.path.join(HERE, name)
    with open(src, "rb") as f, open(dst, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as g:
        shutil.copyfileobj(f, g)
    return name


def main():
    os.makedirs(WORK, exist_ok=True)
    images = {}
    PFLAGS = ["/O2", "/GS-", "/Gy", "/D_INC_MALLOC"]
    pnames = ["callee", "add3", "branchy", "clamp", "calls2", "gcd", "popcnt32", "clz32", "bitscanf", "rot3",
              "bittest", "many", "mkpair", "usepair", "fmix", "dmix", "fmin_", "fmax_", "fminf_", "fmaxf_",
              "div64", "mod64", "mul64", "mulhi", "vcall", "vadd", "vaddssm"]
    d, dll, mp, _ = build("probes", "probes.cpp", PFLAGS)
    images["probes"] = {"file": gzip_copy(dll, "probes.dll.gz"), "flags": PFLAGS,
                        "functions": index_image("probes", dll, mp, PFLAGS, pnames)}
    A_FLAGS = ["/O2", "/GS-", "/Gy", "/arch:AVX2", "/D_INC_MALLOC"]
    anames = ["vadd4", "vadd8", "vaddssm", "vbcast", "vfma8", "vmul8", "vstore"]
    d, dll, mp, _ = build("avx", "avx.cpp", A_FLAGS)
    images["avx"] = {"file": gzip_copy(dll, "avx.dll.gz"), "flags": A_FLAGS,
                     "functions": index_image("avx", dll, mp, A_FLAGS, anames)}
    d, dll, mp, _ = build("tls", "tls.cpp", PFLAGS)
    dll_tls, tls_meta = patch_tls(dll, mp)
    images["tls"] = {"file": gzip_copy(dll_tls, "tls.dll.gz"), "flags": PFLAGS, "tls": tls_meta,
                     "functions": index_image("tls", dll_tls, mp, PFLAGS, ["tlsget", "tlsset"])}
    E_FLAGS = ["/O2", "/GS-", "/Gy", "/EHsc", "/D_INC_MALLOC"]
    d, dll, mp, _ = build("eh", "eh.cpp", E_FLAGS)
    images["eh"] = {"file": gzip_copy(dll, "eh.dll.gz"), "flags": E_FLAGS,
                    "functions": index_image("eh", dll, mp, E_FLAGS, ["f"]),
                    "note": "FH4 decode/wrap probe; byte-exact lift not expected (see docs/c2/lift2il64.md)"}
    G_FLAGS = ["/O2", "/GS", "/Gy"]
    gd = os.path.join(WORK, "gs")
    os.makedirs(gd, exist_ok=True)
    sec_obj = os.path.join(gd, "gs_sec.obj")
    cmd = ["wine", str(msvc.vc_bin() / "ml64.exe"), "/nologo", "/c", "/Fo" + msvc.winpath(sec_obj),
           msvc.winpath(os.path.join(HERE, "gs_sec.asm"))]
    p = subprocess.run(cmd, env=msvc.env(), capture_output=True, text=True)
    if p.returncode:
        raise SystemExit("ml64 failed:\n" + p.stdout + p.stderr)
    d, dll, mp, _ = build("gs", "gs.cpp", G_FLAGS, link_extra=[sec_obj])
    rows = map_functions(mp)
    by_name = {n: va for va, n in rows}
    gimg = L.Image(dll)
    gva = by_name["gsum"]
    glf = L.Lifter(gimg, gva, L.pdata_span(gimg)[gva]["size"])
    glf.run()
    images["gs"] = {"file": gzip_copy(dll, "gs.dll.gz"), "flags": G_FLAGS,
                    "functions": index_image("gs", dll, mp, G_FLAGS, ["gsum"]),
                    "gs": {"cookie": "0x%x" % glf.gs_names.get("__security_cookie", 0),
                           "checker": "0x%x" % glf.gs_names.get("__security_check_cookie", 0)},
                    "note": "GS prologue/epilogue and cookie/checker relocations verify; loop/width shape differs"}
    json.dump({"compiler": "19.38.33145-x64", "images": images}, open(os.path.join(HERE, "index.json"), "w"), indent=1)
    print("wrote", os.path.join(HERE, "index.json"))


if __name__ == "__main__":
    main()
