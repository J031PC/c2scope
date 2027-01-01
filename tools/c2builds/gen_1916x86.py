#!/usr/bin/env python3
"""Generate tools/c2builds/19.16.27030-x86.json for cl 19.16.27030.1 x86 (Visual C++ 2017 15.9.11, toolset 14.16.27023,
Hostx86/x86) from: the 19.16.27054-x64 table (same compiler family, both PE32 DLLs), Microsoft's public PDB of our
c2.dll (names.tsv: VA, decorated, undecorated), and the image itself (pe_campos_1916x86.py / tablas_1916x86.py).
Every value carries its origin in "note": [C] read off the image or the PDB, [I] inferred from 27054 and to be pinned live.
usage: gen_1916x86.py <c2.dll> <nombres.tsv> <out.json>"""
import json, os, struct, subprocess, sys, hashlib, re

HERE = os.path.dirname(os.path.abspath(__file__))
dll, nombres, out = sys.argv[1:4]
base27054 = json.load(open(os.path.join(HERE, '19.16.27054-x64.json')))
d = open(dll, 'rb').read()
sha = hashlib.sha256(d).hexdigest()
assert sha.startswith('bc04836023312b8a'), sha

# --- PDB publics: VA (base 10000000) -> decorated name; sizes = gap to the next public in .text
pub = {}
for l in open(nombres, encoding='utf-8', errors='replace'):
    p = l.rstrip('\n').split('\t')
    if len(p) >= 2 and re.fullmatch(r'[0-9a-f]{8}', p[0]):
        pub.setdefault(p[1], int(p[0], 16))
addrs = sorted(set(pub.values()))
import bisect
def size_of(va):
    i = bisect.bisect_right(addrs, va)
    return (addrs[i] - va) if i < len(addrs) else 16

BASE = 0x10000000
functions, absent = {}, list(base27054.get('absent_functions', []))
for k, v in base27054['functions'].items():
    dec = v[3]
    va = pub.get(dec) or pub.get(k)
    if va is None:
        absent.append(re.sub(r'^[@?_]|@.*$', '', dec) if dec.startswith('@') else dec)
        continue
    functions[k] = ['%x' % (va - BASE), size_of(va), 'pdb', dec]

# --- globals: C++-decorated in the x86 PDB (no leading underscore)
gl = {}
for k in base27054['globals']:
    bare = k.lstrip('_')
    cands = [k, '?%s@@3QBQBDB' % bare, '?%s@@3QBKB' % bare, '?%s@@3QBHB' % bare, '?%s@@3PAUtag%s@@A' % (bare, bare)]
    va = next((pub[c] for c in cands if c in pub), None)
    if va is None:
        va = next((v for n, v in pub.items() if n.startswith('?%s@@3' % bare)), None)
    if va is not None:
        gl[k] = '%x' % va
gl['?tlsContext@@3UCContext@@A'] = '%x' % pub['?tlsContext@@3UCContext@@A']
gl['__tls_index'] = '%x' % pub['__tls_index']

# --- tables read off the image
tab = subprocess.run([sys.executable, '-I', os.path.join(HERE, 'tablas_1916x86.py'), dll, '%x' % pub['?RegName@@3QBQBDB']],
                     capture_output=True, text=True).stdout
regnames = eval(tab.split('REGNAMES_JSON', 1)[1].strip().splitlines()[0])
m = re.search(r'Opcode_name start ([0-9a-f]+) count (\d+) \(0x([0-9a-f]+)\)', tab)
opname_va, opcount = m.group(1), int(m.group(2))        # _last = opcount-1; pseudo (IL) opcodes follow
shift = opcount - int(base27054['dll']['opcount'], 16)  # x86 machine table is longer than x64's: 0x702 vs 0x6a5

pe = subprocess.run([sys.executable, '-I', os.path.join(HERE, 'pe_campos_1916x86.py'), dll], capture_output=True, text=True).stdout
g = lambda rx: re.search(rx, pe).group(1)
patch = {'cave_rva': g(r'cave_rva ([0-9a-f]+)'), 'text_vsize': g(r'text_vsize ([0-9a-f]+)'), 'entry_rva': g(r'entry_rva ([0-9a-f]+)'),
         'iat_loadlibrarya': g(r'iat LoadLibraryW ([0-9a-f]+)'), 'file_delta': g(r'file_delta ([0-9a-f]+)'),
         'nsec': int(g(r'nsec (\d+)')), 'loadlib': 'w'}

# _CurFunc in the TLS block [C]: dop2_GetInitialTuples (10198f47) allocates the FUNC (call 100cd370 -> edi) and stores it
# at 10199045 `mov [esi+0xe3ec],edi`, esi = TLS block ([fs:2c][__tls_index*4]); 27054 x64 has it at e408, 17.00 x86 at dcc0.
CURFUNC = 'e3ec'
old_cf = base27054['tls']['_CurFunc']
dllk = dict(base27054['dll'])
dllk.update({'regname': '%x' % pub['?RegName@@3QBQBDB'], 'opname': opname_va, 'opcount': '%x' % opcount,
             'tlsidx': '%x' % pub['__tls_index'], 'curfunctls': CURFUNC, 'fx86': '1'})
hooks = json.loads(json.dumps(base27054['hooks']).replace('t' + old_cf + '>', 't' + CURFUNC + '>'))
for k in ('ehop', 'ulabop'):
    dllk[k] = '%x' % (int(base27054['dll'][k], 16) + shift)
# Pseudo-opcode numbers: x86 = x64 + shift, except the OPARG..OPSPADJUST stretch (x64 6bc..700), which is x64 + shift - 1.
# That is the pattern measured between the two pinned 17.00 tables (x86 - x64 = +0x49 for leaves and from OPCALL on,
# +0x48 from OPARG to OPSPADJUST), and it is what the first 19.16 x86 dump shows: OPARG 718 (push), OPASSIGN 71b (mov),
# OPLOAD 71d, OPENTERLOAD 723, OPRET 733, OPADD 737 (all +0x5c) against OPBRANCH 75f / OPGOTO 760 (+0x5d).
# Refined on the first dump (pin_ops_1916x86.py, what each tuple lowers to): OPARG..OPMUL (x64 6bc..6dd) +0x5c;
# OPSHL..OPCMP (6e1..6f9) +0x5d (73e lowers to shl, 73f to and, 742 to divss/shr/sar, 743 to div/and, 744 two results,
# 745 to shr, 756 to cmp/test); OPCALL on (701..) +0x5e (75f lowers to call, 760 to jcc with a cc source, 761 to jmp,
# 76d to an intrinsic call, 7c0 writes the EH state local).
def x86_op(n):
    if n < 0x6bc: return n + shift
    if n <= 0x6dd: return n + shift - 1
    if n <= 0x700: return n + shift
    return n + shift + 1
opnames = {'%x' % x86_op(int(k, 16)): v for k, v in base27054['opnames'].items()}
opnames.update({'%x' % x86_op(0x6da): 'OPINLINEARGS',    # `<- 0 0 _tex`: the arguments of an inlined call (17.00 order: RET, PHI, RHO, INLINEARGS, ADD)
                '%x' % x86_op(0x6e7): 'OPDIVREM'})       # two results `q r <- a b`, lowers to div
for i, nm in enumerate(('OPEQ', 'OPNE', 'OPLT', 'OPGT', 'OPLE', 'OPGE')):   # 17.00 order after OPCMP; value-producing compares [I]
    opnames.setdefault('%x' % (x86_op(0x6f9) + 1 + i), nm)
for k in ('ehop', 'ulabop'):
    dllk[k] = '%x' % x86_op(int(base27054['dll'][k], 16))

t = {
    'version': '19.16.27030-x86',
    'c2_sha256': sha,
    'image_base': '10000000',
    'patch': patch,
    'dll_build': None,
    'arch': 'x86',
    'gen17': True,
    'partial': True,
    'setup': {'from': '../lab-clwine/msvc_27030', 'sdk': '../../../Library/Application Support/CrossOver/Bottles/labclwine/drive_c/Program Files (x86)/Windows Kits/10', 'sal': ''},
    'dll': dllk,
    'globals': gl,
    'functions': functions,
    'hooks': hooks,
    'regnames': regnames,
    'absent_functions': sorted(set(absent)),
    'kinds': base27054['kinds'],
    'tls': {'_CurFunc': CURFUNC},
    'opnames': opnames,
    'note': ('cl 19.16.27030.1 x86 (VS 2017 15.9.11, toolset 14.16.27023, Hostx86/x86), the compiler of the ro-lab reconstruction. '
             '[C] sha256, patch (pe_campos_1916x86.py), RegName (%d entries) and Opcode_name (%d = 0x%x entries, _last = 0x%x) read off the '
             'image; functions (%d of %d; sizes = gap to the next public) and globals from Microsoft\'s public PDB of this exact build. '
             '[C] _CurFunc = TLS+0x%s (stored by dop2_GetInitialTuples at 10199045). '
             '[I] dll offsets, kinds, and opnames/ehop/ulabop shifted by +0x%x (OPARG..OPSPADJUST by one less, the 17.00 x86/x64 pattern; OPARG, OPASSIGN, OPLOAD, OPENTERLOAD, OPRET, OPADD, OPBRANCH, OPGOTO seen live) (the x86 machine opcode table is longer than '
             'x64\'s) are carried from 19.16.27054-x64 and must be pinned live (C2TRACE_ILRAW) before trusting them; absent_functions: '
             '%d names with no public symbol in x86 (NColMd*, MdmAlignmentWins, Lsra*) or x64-only (PData, AVX-512 upper regs, Schmd*).'
             % (len(regnames), opcount, opcount, opcount - 1, len(functions), len(base27054['functions']), CURFUNC, shift, len(set(absent)))),
}
json.dump(t, open(out, 'w'), indent=1)
print('wrote', out, 'functions', len(functions), 'absent', len(set(absent)), 'regnames', len(regnames), 'opcount 0x%x shift +0x%x' % (opcount, shift))
print('globals', gl); print('patch', patch)
