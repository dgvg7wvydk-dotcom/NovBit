#!/usr/bin/env python3
"""Choix de la difficulte de depart, avec la regle ASERT etudiee (demi-vie 4 h, bloc vise 600 s). Tirages exponentiels, graine fixe.
Puissances : 22,8 Mh/s par coeur MESURES sur notre machine d'essai ; carte graphique 20 Gh/s : ordre de grandeur NON mesure."""
import math, random, statistics as st
R = random.Random(20261229); DEMI = 14400; T = 600; COEUR = 22.8e6
P = [('1 PC, 8 coeurs', 8 * COEUR), ('10 PC', 80 * COEUR), ('100 PC', 800 * COEUR), ('1 carte graphique *', 20e9), ('10 cartes *', 200e9), ('100 cartes *', 2e12)]
def essai(k, h):
    t = 0.0; n = 0; prem = jour = regime = None
    while t < 7 * 86400:
        d = max(2.0**8, 2.0**k * 2 ** ((T * n - t) / DEMI)); t2 = t + max(R.expovariate(h / d), 1e-3)
        if jour is None and t2 > 86400: jour = n
        t = t2; n += 1
        if prem is None: prem = t
        if regime is None and 480 <= d / h <= 720: regime = t
    return prem, jour if jour is not None else n, regime if regime is not None else 7 * 86400, n
print('* non mesure. Rythme prevu : 144 blocs = 7 200 NVB par jour. Mediane de 300 tirages (et 95e centile du 1er bloc).')
print(f'{"depart":>6} {"puissance reelle":22} {"1er bloc":>9} {"95 %":>9} {"rythme normal":>14} {"NVB en 24 h":>12} {"ecart a 7 jours":>16}')
for k in (32, 36, 38, 40, 42, 44):
    for nom, h in P:
        v = [essai(k, h) for _ in range(300)]; m = [st.median(x[i] for x in v) for i in range(4)]; q = sorted(x[0] for x in v)[284]
        print(f'  2^{k} {nom:22} {m[0] / 60:6.1f} min {q / 60:5.0f} min {m[2] / 3600:12.1f} h {m[1] * 50:12.0f} {(m[3] - 1008) * 50:+12.0f} NVB')
