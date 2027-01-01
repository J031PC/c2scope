#!/usr/bin/env python3
"""Read-only data tables of c2.dll 19.16.27030 x86 off the image: RegName (VA given), Opcode_name (found through the
"_last" string), and their sizes. usage: tablas_1916x86.py <c2.dll> <RegName VA hex>"""
import struct, sys

d = open(sys.argv[1], 'rb').read()
lfanew = struct.unpack_from('<I', d, 0x3c)[0]; opt = lfanew + 24
nsec = struct.unpack_from('<H', d, lfanew + 6)[0]; shdr = opt + struct.unpack_from('<H', d, lfanew + 20)[0]
base = struct.unpack_from('<I', d, opt + 28)[0]
secs = [struct.unpack_from('<IIII', d, shdr + 40 * i + 8) for i in range(nsec)]
def off(va):
    rva = va - base
    for vs, v, rs, raw in secs:
        if v <= rva < v + max(vs, rs): return rva - v + raw
    raise ValueError(hex(va))
def cstr(va, n=16):
    try: o = off(va)
    except ValueError: return None
    s = d[o:o + n].split(b'\0')[0]
    return s.decode('ascii') if s and all(32 <= c < 127 for c in s) else None
def table_of_ptrs(va, limit=800):
    out = []
    for i in range(limit):
        p = struct.unpack_from('<I', d, off(va) + 4 * i)[0]
        s = cstr(p) if p else None
        if p and s is None: break
        out.append(s)
    while out and out[-1] is None: out.pop()
    return out
rn = int(sys.argv[2], 16)
regs = table_of_ptrs(rn)
print('RegName @%x: %d entries; 0..8 %s; last %s' % (rn, len(regs), regs[:9], regs[-4:]))
xm = [i for i, s in enumerate(regs) if s in ('xmm0', 'xmm7', 'ymm0', 'zmm0', 'k0', 'mm0', 'st0', 'st(0)')]
print('  marks:', {regs[i]: i for i in xm})
# Opcode_name: the pointer table whose last entries point at "endbr64" and "_last"
def find_str(s):
    b = s.encode() + b'\0'; res = []; i = d.find(b)
    while i >= 0:
        if i == 0 or d[i - 1] == 0: res.append(i)
        i = d.find(b, i + 1)
    return res
def off2va(o):
    for vs, v, rs, raw in secs:
        if raw <= o < raw + rs: return o - raw + v + base
for name in ('_last', 'endbr64', 'nop'):
    for o in find_str(name):
        va = off2va(o); hits = []
        b = struct.pack('<I', va); j = d.find(b)
        while j >= 0:
            if j % 4 == 0: hits.append(off2va(j))
            j = d.find(b, j + 1)
        print('string %-8s at va %x; pointers to it at %s' % (name, va, ['%x' % h for h in hits][:6]))
last = find_str('_last')
if last:
    va = off2va(last[0]); b = struct.pack('<I', va); j = d.find(b)
    while j >= 0 and j % 4: j = d.find(b, j + 1)
    if j >= 0:
        end_va = off2va(j)
        # walk back while entries are string pointers
        k = 0
        while True:
            p = struct.unpack_from('<I', d, j - 4 * (k + 1))[0]
            if not p or cstr(p) is None: break
            k += 1
        start = end_va - 4 * k
        names = table_of_ptrs(start, k + 2)
        print('Opcode_name start %x count %d (0x%x) first %s last %s' % (start, len(names), len(names), names[:4], names[-3:]))
        for w in ('mov', 'add', 'call', 'jmp', 'lea', 'push', 'movss', 'cvtsi2sd', 'endbr64', '_last'):
            if w in names: print('  %-9s = %x' % (w, names.index(w)))
print('REGNAMES_JSON', {str(i): s for i, s in enumerate(regs) if s})
