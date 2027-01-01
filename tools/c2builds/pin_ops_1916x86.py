#!/usr/bin/env python3
"""Pin the IL pseudo-opcode numbers of a c2 build from an `il` dump: tuples keep their address across passes, so the
opcode a tuple carries before Lower (opNNN) and the machine opcode it lowers to (mov, add, lea, call, ...) pair up.
Prints, per pseudo-opcode, the machine opcodes its tuples turned into and the shapes (dst/src counts) it was seen with.
usage: pin_ops_1916x86.py DUMP.txt"""
import collections, re, sys

dump = open(sys.argv[1], encoding='utf-8', errors='replace').read().split('\n')
passes = []   # (hook, [(tuple, op, ndst, nsrc, text)])
cur = None
for l in dump:
    if l.startswith('== '):
        cur = (l.split()[1], []); passes.append(cur)
    elif cur and l.startswith('  I '):
        m = re.match(r'  I ([0-9a-f]+) (\S+) (\d+) (\d+) \| (.*)', l)
        if m:
            dst, _, src = m.group(5).partition('<-')
            cur[1].append((m.group(1), m.group(2), len(dst.split()), len(src.split()), m.group(5)[:70]))
print('passes:', ' '.join('%s(%d)' % (h, len(t)) for h, t in passes))
# first occurrence of each tuple with a pseudo-op (pre-Lower) and the last machine op it shows
first, last = {}, {}
for h, tups in passes:
    for tid, op, nd, ns, txt in tups:
        pseudo = op.startswith('op') or op.startswith('OP')
        if pseudo and tid not in first: first[tid] = (op, nd, ns, txt)
        if not pseudo: last[tid] = op
by = collections.defaultdict(lambda: [collections.Counter(), collections.Counter(), []])
for tid, (op, nd, ns, txt) in first.items():
    by[op][0][last.get(tid, '(gone)')] += 1
    by[op][1]['%dd%ds' % (nd, ns)] += 1
    if len(by[op][2]) < 2: by[op][2].append(txt)
for op in sorted(by, key=lambda o: int(o[2:], 16) if o.startswith('op') else sum(by[o][0].values())):
    m, sh, ex = by[op]
    print('%s n=%4d  lowers to: %-40s shapes: %-22s e.g. %s' % (op, sum(m.values()), ' '.join('%s:%d' % kv for kv in m.most_common(4)),
          ' '.join('%s:%d' % kv for kv in sh.most_common(3)), ' | '.join(ex)))
