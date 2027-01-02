#!/usr/bin/env python3
"""Verifie des blocs entiers, avec leurs signatures, a leur vraie place dans la chaine allegee.
La chaine allegee est rejouee (controle monetaire) ; a chaque hauteur fournie, le bloc entier remplace le bloc allege et passe TOUTES les regles :
en-tete identique, racine de Merkle, identifiant de recompense, proprietaires, Ed25519 et ML-DSA-65.
Usage : controle_blocs.py <ALLEGEE_LAB4.dat, decompressee> <dossier contenant bloc_<hauteur>.bin>"""
import glob, os, re, sys; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oracle_novbit as O, oracle_hybride01 as Y
F = {int(re.search(r'bloc_(\d+)\.bin$', f)[1]): open(f, 'rb').read() for f in glob.glob(sys.argv[2] + '/bloc_*.bin')}; assert F, 'aucun bloc'
s, act = O.chaine(open(sys.argv[1], 'rb').read()); e = O.Etat(s); e.sig = e.ml = 0; vus = tt = ts = 0
for a in act[:max(F) - O.BASE_H]:
    b = F.get(e.h + 1); Y.ALLEGE = b is None
    if b is None: Y.bloc(a, e); continue
    if b[:137] != a[:137] or len(b) != len(a): sys.exit(f'REFUS hauteur {e.h + 1} : en-tete ou longueur differents de la chaine allegee')
    n, m = len(e.tx), e.ml
    try: Y.bloc(b, e)
    except O.Refus as x: sys.exit(f'REFUS hauteur {e.h + 1} : {x}')
    vus += 1; tt += len(e.tx) - n; ts += e.ml - m; print(f'hauteur {e.h} : en-tete identique, Merkle exact, {len(e.tx) - n} transactions, {e.ml - m} doubles signatures valides')
assert vus == len(F); print(f'{vus} BLOCS AUTHENTIQUES : {tt} transactions, {ts} doubles signatures valides')
