#!/usr/bin/env python3
"""Rejoue une vraie chaine avec l'oracle Python et compare, APRES CHAQUE BLOC, l'etat interne de difficulte ecrit par le Rust.
Usage : controle_asert.py <chain.dat> <etats.csv>"""
import csv, sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oracle_novbit as O, oracle_hybride01 as Y
s, act = O.chaine(open(sys.argv[1], 'rb').read()); e = O.Etat(s); e.sig = e.ml = 0; L = list(csv.DictReader(open(sys.argv[2]))); assert len(L) == len(act), (len(L), len(act)); cibles = set()
for b, l in zip(act, L):
    v, bits = int.from_bytes(b[9:13], 'little'), e.bits; Y.bloc(b, e); r = getattr(e, 'repere', None) or (0, 0, 0)
    moi = [e.h, e.sommet.hex(), v, e.t, bits, e.bits, e.t, e.debut, e.k, *r, e.travail.to_bytes(40, 'big').hex()]; lui = [int(x) if x.isdigit() and len(x) < 21 else x for x in l.values()]
    assert [str(x) for x in moi] == [str(x) for x in l.values()], (e.h, moi, lui); cibles.add(e.bits)
print(f'ACCORD EXACT apres chacun des {len(act)} blocs, hauteurs 94 a {e.h} ; {len(cibles)} difficultes differentes ; repere ASERT {e.repere} ; {len(e.tx)} transactions, {e.ml} doubles signatures')
