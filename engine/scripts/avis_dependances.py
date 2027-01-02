#!/usr/bin/env python3
"""Compare les dependances REELLEMENT compilees aux avis RustSec. Usage : avis_dependances.py <sortie de cargo tree --prefix none> <copie de advisory-db>"""
import glob, re, sys
v = lambda s: tuple(int(x) for x in (re.findall(r'\d+', s.split('-')[0].split('+')[0]) + ['0', '0'])[:3])
def tient(r, x):
    for c in r.split(','):
        m = re.match(r'\s*(>=|<=|>|<|=|\^|~)?\s*(\S+)', c); o, w = m.group(1) or '^', v(m.group(2)); n = len(re.findall(r'\d+', m.group(2).split('-')[0]))
        if o == '^': i = next((k for k in range(3) if w[k]), n - 1); h = w[:i] + (w[i] + 1,) + (0,) * (2 - i); ok = w <= x < h
        elif o == '~': i = min(n - 1, 1); h = w[:i] + (w[i] + 1,) + (0,) * (2 - i); ok = w <= x < h
        else: ok = {'>=': x >= w, '<=': x <= w, '>': x > w, '<': x < w, '=': x == w}[o]
        if not ok: return False
    return True
P = sorted({(m.group(1), m.group(2)) for l in open(sys.argv[1]) if (m := re.match(r'(\S+) v(\S+)', l))}); lus = 0; t = 0
for n, w in P:
    for f in sorted(glob.glob(f'{sys.argv[2]}/crates/{n}/*.md')):
        s = open(f).read(); lus += 1; L = lambda k: re.findall(r'"([^"]+)"', (re.search(rf'^{k}\s*=\s*\[(.*?)\]', s, re.M | re.S) or [0, ''])[1])
        if 'withdrawn' in s.split('```')[1] or any(tient(r, v(w)) for r in L('patched') + L('unaffected')): continue
        t += 1; print(n, w, f.split('/')[-1][:-3], (re.search(r'informational\s*=\s*"(\w+)"', s) or [0, 'faille'])[1], '|', re.search(r'^# (.*)', s, re.M)[1])
print(f'{len(P)} paquets, {lus} avis les concernant lus, {t} a examiner')
