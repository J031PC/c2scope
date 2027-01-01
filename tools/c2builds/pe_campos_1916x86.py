#!/usr/bin/env python3
"""Fields of a c2.dll build table's `patch` block read off the PE itself (for the 19.16.27030-x86 port):
nsec, entry_rva, .text VirtualSize / VirtualAddress / raw pointer (file_delta), the aligned cave in .text slack,
the IAT slot of LoadLibraryA / LoadLibraryW / LoadLibraryExW, and the RegName / RegAttrib / IntRegOrder tables' strings.
usage: pe_campos_1916x86.py <c2.dll> [regname_va regattrib_va]"""
import struct, sys, hashlib

p = sys.argv[1]; d = open(p, 'rb').read()
print('sha256', hashlib.sha256(d).hexdigest(), 'size', len(d))
lfanew = struct.unpack_from('<I', d, 0x3c)[0]
machine, nsec = struct.unpack_from('<HH', d, lfanew + 4)
opt = lfanew + 24; optsz = struct.unpack_from('<H', d, lfanew + 20)[0]
magic = struct.unpack_from('<H', d, opt)[0]
entry = struct.unpack_from('<I', d, opt + 16)[0]
base = struct.unpack_from('<I', d, opt + 28)[0]
salign, falign = struct.unpack_from('<II', d, opt + 32)
print('machine %04x magic %x nsec %d entry_rva %x image_base %x salign %x falign %x' % (machine, magic, nsec, entry, base, salign, falign))
shdr = opt + optsz
secs = []
for i in range(nsec):
    o = shdr + 40 * i
    name = d[o:o + 8].rstrip(b'\0').decode()
    vsize, va, rsize, raw = struct.unpack_from('<IIII', d, o + 8)
    secs.append((name, vsize, va, rsize, raw))
    print('  %-8s vsize %8x va %8x rsize %8x raw %8x' % (name, vsize, va, rsize, raw))
def rva2off(rva):
    for n, vs, va, rs, raw in secs:
        if va <= rva < va + max(vs, rs): return rva - va + raw
    raise ValueError(hex(rva))
text = [s for s in secs if s[0] == '.text'][0]
n, vs, va, rs, raw = text
end = va + vs; cave = (end + 0xf) & ~0xf
slack = va + rs - cave
print('text_vsize %x file_delta %x cave_rva %x slack %x (need >= 0x40)' % (vs, va - raw, cave, slack))
print('cave bytes zero:', all(b == 0 for b in d[rva2off(cave):rva2off(cave) + 0x40]))
# imports
imp_rva, imp_sz = struct.unpack_from('<II', d, opt + 104)
o = rva2off(imp_rva)
while True:
    ilt, ts, fc, name_rva, iat = struct.unpack_from('<IIIII', d, o)
    if not (ilt or iat or name_rva): break
    dll = d[rva2off(name_rva):].split(b'\0')[0].decode()
    if dll.lower() == 'kernel32.dll':
        k = 0
        while True:
            e = struct.unpack_from('<I', d, rva2off(ilt) + 4 * k)[0]
            if not e: break
            if not e & 0x80000000:
                fn = d[rva2off(e) + 2:].split(b'\0')[0].decode()
                if fn.startswith('LoadLibrary'):
                    print('iat %s %x' % (fn, iat + 4 * k))
            k += 1
    o += 20
# register names
if len(sys.argv) > 3:
    rn = int(sys.argv[2], 16) - base; ra = int(sys.argv[3], 16) - base
    names = []
    for i in range(700):
        ptr = struct.unpack_from('<I', d, rva2off(rn) + 4 * i)[0]
        if ptr == 0: names.append(None); continue
        try:
            s = d[rva2off(ptr - base):].split(b'\0')[0].decode()
        except Exception: break
        if not s.replace('_', '').isalnum() or len(s) > 8: break
        names.append(s)
    print('regname entries', len(names), 'first', names[:12], 'last', names[-6:])
    print('REGNAMES_JSON', {str(i): s for i, s in enumerate(names) if s})
