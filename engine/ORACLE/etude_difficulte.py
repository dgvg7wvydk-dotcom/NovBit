#!/usr/bin/env python3
"""Etude de la regle de difficulte actuelle (10 blocs, facteur 4, cible 600 s). Temps moyens, avec la regle recalculee par l'oracle.
1 difficulte de depart ; 2 depart soudain de mineurs ; 3 horodatages trafiques. Aucune regle n'est modifiee."""
import sys, os, random; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oracle_novbit import ajuster, cible, compact, LIMITE
essais = lambda b: 2**256 / (cible(b) + 1); pour = lambda w: min(LIMITE, compact(int(2**256 / w)), key=lambda c: cible(c))
def lancement(w0, H):
    b, reel, h, deb, n, vite = pour(w0), 0., 0., 0., 0, 0
    for _ in range(400):
        d = essais(b) / H; t0 = reel
        for _ in range(10): reel += d; h = max(h + 1, reel); reel = max(reel, h - 120); n += 1
        if (reel - t0) / 10 < 300: vite = n
        nb = ajuster(b, max(1, round(h - deb))); deb = h
        if 400 < d < 900: return n, vite, reel / 3600
        b = nb
    return n, vite, reel / 3600
print('1. Depart : blocs mines avant la zone normale (400-900 s) | dont trop rapides (<300 s) | heures ; par difficulte de depart et puissance totale (essais/s)')
P = (1e7, 1e8, 1e9, 1e10, 1e12); print('   depart  ' + ''.join(f'{p:>22.0e}' for p in P))
for e in (8, 28, 32, 34, 36, 38, 40): print(f'   2^{e:<6} ' + ''.join('{:>8} |{:>4} |{:>6.0f} h'.format(*lancement(2.**e, p)) for p in P))
print('2. Une part des mineurs s en va d un coup : duree avant le retour a moins de 900 s par bloc')
for f in (2, 4, 10, 50, 100, 1000):
    b, t, H = pour(6e11), 0., 1e9 / f; pire = essais(b) / H
    while essais(b) / H > 900: d = essais(b) / H * 10; t += d; b = ajuster(b, round(d))
    print(f'   puissance divisee par {f:<5} premier bloc apres {pire / 3600:7.1f} h ; retour en {t / 86400:7.1f} jours')
print('3. Horodatages : un mineur avec la part p pousse ses blocs au maximum (+120 s) ou au minimum (+1 s) ; hasard fixe, 200 000 blocs')
for p in (0.1, 0.3, 0.5):
    for nom in ('honnete', 'avance +120', 'recule +1'):
        r = random.Random(5); b, reel, h, deb, t = pour(6e11), 0., 0., 0., 0.; S = 0.
        for i in range(1, 200001):
            reel += r.expovariate(1e9 / essais(b)); m = r.random() < p; h = max(h + 1, reel) if not m or nom == 'honnete' else (max(h + 1, reel + 120) if nom[0] == 'a' else h + 1)
            if h > reel + 120: reel = h - 120
            if i % 10 == 0: b = ajuster(b, max(1, round(h - deb))); deb = h
        print(f'   part {p:.0%} {nom:12} : {reel / 200000:6.1f} s par bloc en moyenne')
