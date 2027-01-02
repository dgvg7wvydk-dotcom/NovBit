#!/usr/bin/env python3
"""Compare aux sorties Rust (`campagne01 vecteurs`) la difficulte, le travail, la recompense et l'emission recalcules par l'oracle."""
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oracle_novbit import ajuster, cible, recompense, asert, UNIT, MAX
n, ko = {'D': 0, 'R': 0, 'A': 0}, 0
def emise(h): # hauteurs 1 a h ; la hauteur 0 ne paie rien, la premiere periode compte donc 209 999 recompenses
    return sum((min(h, (k + 1) * 210_000 - 1) - max(1, k * 210_000) + 1) * ((50 * UNIT) >> k) for k in range(64) if h >= max(1, k * 210_000))
for l in open(sys.argv[1]):
    g, *v = l.split() or ['']
    if g not in n: continue
    n[g] += 1
    if g == 'D': b, d, r = map(int, v[:3]); ko += ajuster(b, d) != r or 2**256 // (cible(b) + 1) != int(v[3], 16)
    elif g == 'A': *q, r = map(int, v); ko += asert(*q) != r
    else: h, r, s = map(int, v); ko += recompense(h) != r or emise(h) != s or s > MAX
print(f"REGLES : {n['D']} ajustements de difficulte, {n['R']} hauteurs de recompense, {n['A']} cibles ASERT ; {ko} ecarts ; emission finale {emise(64 * 210_000)} unites, plafond {MAX}"); sys.exit(bool(ko))
