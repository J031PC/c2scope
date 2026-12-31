"""PE images made of our own objects, for the tests of tools/inlinefind.py (no link, no compile)."""
import os, re, struct, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import coff


def import_name(sym):
    """The import a `__imp_` symbol of an object names, as the image's import table spells it."""
    n = sym[6:]
    if n.startswith("?"):
        return n
    return re.sub(r"@\d+$", "", n[1:] if n.startswith("_") else n)


def make_image(path, out):
    """A PE image of an object's sections, linked by hand (no import library, no compile): .text, .rdata with an import
    table, 16 MB of .bss without bytes in the file. Writes OUT.exe and OUT.csv, the list of its functions."""
    o = coff.Object(path)
    x64 = o.arch == "x64"
    base, secs = 0x140000000 if x64 else 0x400000, o.sections
    text, ro, at = bytearray(), bytearray(), {}
    for n, sc in enumerate(secs):
        if sc["code"] or sc["name"].startswith((".rdata", ".data", ".xdata")):
            b = text if sc["code"] else ro
            b.extend(b"\xcc" * (-len(b) % 16) if sc["code"] else bytes(-len(b) % 16))
            at[n] = (0x1000 if sc["code"] else None, len(b))
            b.extend(sc["data"])
    text.extend(b"\xcc" * (-len(text) % 16) + b"\xc2\x04\x00" + b"\xcc" * 13)   # where calls of undefined functions go
    stub, up = 0x1000 + len(text) - 16, lambda n: n + 0xfff & ~0xfff
    rdata = 0x1000 + up(len(text))
    at = {n: (r or rdata) + p for n, (r, p) in at.items()}
    word, imps = 8 if x64 else 4, sorted({n for n in o.names.values() if n.startswith("__imp_")}) + ["__imp_#ws2_32", "__imp__puts"]
    ro.extend(bytes(-len(ro) % 16))
    slots, names, hints = rdata + len(ro) + 64, bytearray(b"WS2_32.dll\0"), []
    text_at = slots + (len(imps) + 1) * word * 2
    for n in imps:
        hints.append((1 << (word * 8 - 1)) + 115 if n == "__imp_#ws2_32" else text_at + len(names))
        names += b"\0\0" + import_name(n).encode() + b"\0"
    table = b"".join(h.to_bytes(word, "little") for h in hints) + bytes(word)
    ro.extend(struct.pack("<IIIII", slots + len(table), 0, 0, text_at, slots).ljust(64, b"\0") + table + table + names)
    imp = slots - 64
    bss = rdata + up(len(ro))
    undefined = {}

    def where(k):
        sec, val = o.where.get(k, (None, 0))
        n = o.names.get(k, "?")
        if sec in at:
            return at[sec] + val
        if n in imps:
            return slots + imps.index(n) * word
        return stub if ("@@Y" in n or "@@Q" in n) else undefined.setdefault(n, bss + 64 * len(undefined))
    for n, sc in enumerate(secs):
        b, first = (text, 0x1000) if sc["code"] else (ro, rdata)
        for off, k, typ in sc["relocs"] if n in at else ():
            p, s = at[n] + off, where(k)
            if typ == (1 if x64 else 6):
                size, v = word, base + s
            elif typ == (3 if x64 else 7):
                size, v = 4, s
            elif typ == 0x14 and not x64 or x64 and 4 <= typ <= 9:
                size, v = 4, s - p - 4 - (typ - 4 if x64 else 0)
            else:
                continue
            q = p - first
            b[q:q + size] = (int.from_bytes(b[q:q + size], "little") + v & (1 << size * 8) - 1).to_bytes(size, "little")
    write_image(out, x64, base, text, ro, bss, imp)
    with open(out + ".csv", "w") as f:
        f.write("address,size_bytes,name\n")
        for n, (si, off, size) in {n: (a, b, c) for n, a, b, c in o.functions}.items():
            if size:
                f.write('0x%x,%d,"%s"\n' % (base + at[si] + off, size, n.replace('"', '""')))
    return out + ".exe", out + ".csv"


def write_image(out, x64, base, text, ro, bss, imp):
    """OUT.exe: .text at 0x1000, .rdata behind it, .bss at RVA bss, the import table at RVA imp (0: none)."""
    rdata, file = 0x1000 + (len(text) + 0xfff & ~0xfff), lambda n: n + 0x1ff & ~0x1ff
    opt = struct.pack("<HBBIIIII", 0x20b if x64 else 0x10b, 8, 0, len(text), len(ro), 1 << 24, 0x1000, 0x1000)
    opt += (struct.pack("<Q", base) if x64 else struct.pack("<II", rdata, base)) + struct.pack("<II", 0x1000, 0x200)
    opt += struct.pack("<HHHHHHIIIIHH", 4, 0, 0, 0, 5, 2 if x64 else 0, 0, bss + (1 << 24), 0x400, 0, 3, 0)
    opt += struct.pack("<QQQQ" if x64 else "<IIII", 1 << 20, 4096, 1 << 20, 4096) + struct.pack("<II", 0, 16)
    opt += struct.pack("<IIII", 0, 0, imp, 40 if imp else 0) + bytes(14 * 8)
    head = b"MZ".ljust(0x3c, b"\0") + struct.pack("<I", 0x40) + b"PE\0\0"
    head += struct.pack("<HHIIIHH", 0x8664 if x64 else 0x14c, 3, 0, 0, 0, len(opt), 0x22 if x64 else 0x102) + opt
    row = lambda n, size, va, raw, p, ch: n.ljust(8, b"\0") + struct.pack("<IIIIIIHHI", size, va, raw, p, 0, 0, 0, 0, ch)
    head += row(b".text", len(text), 0x1000, file(len(text)), 0x400, 0x60000020)
    head += row(b".rdata", len(ro), rdata, file(len(ro)), 0x400 + file(len(text)), 0x40000040)
    head += row(b".bss", 1 << 24, bss, 0, 0, 0xc0000080)
    with open(out + ".exe", "wb") as f:
        f.write(head.ljust(0x400, b"\0") + bytes(text).ljust(file(len(text)), b"\0") + bytes(ro).ljust(file(len(ro)), b"\0"))
