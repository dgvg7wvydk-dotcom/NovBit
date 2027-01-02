#!/usr/bin/env python3
"""Que se passe-t-il si le mainnet part a la difficulte minimale actuelle (256 essais par bloc) ? Temps moyens, vraie regle d'ajustement.
Un horodatage doit croitre d'au moins 1 s et ne pas depasser l'horloge de 120 s : un mineur seul peut donc produire presque 1 bloc par seconde."""
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oracle_novbit import ajuster, cible, LIMITE
def simuler(puissance, depart=LIMITE):
    b, reel, horo, deb, n = depart, 0.0, 0.0, 0.0, 0
    while True:
        d = 2**256 / (cible(b) + 1) / puissance
        for _ in range(10): reel += d; horo = max(horo + 1, reel); reel = max(reel, horo - 120); n += 1
        b2 = ajuster(b, max(1, round(horo - deb))); deb = horo
        if d > 400: return n, reel
        b = b2
print('puissance (essais/s)   blocs avant un rythme normal   duree   NVB emis')
for p, nom in ((1e6, 'un processeur, environ'), (1e9, 'une carte graphique, environ'), (1e12, 'mille cartes, environ')): n, t = simuler(p); print(f'{p:8.0e} {nom:30} {n:6} blocs   {t / 60:6.1f} min   {n * 50}')
