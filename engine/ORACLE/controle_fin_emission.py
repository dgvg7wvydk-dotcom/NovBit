#!/usr/bin/env python3
"""Fin de l'emission, vue par l'oracle : vrais blocs mines par le Rust aux hauteurs 6 929 999 a 6 930 002, dont deux SANS recompense.
L'etat de depart est fabrique pour l'essai (depart.json) ; les blocs, eux, sont complets et passent toutes les regles. Usage : controle_fin_emission.py <dossier>"""
import json, os, sys; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oracle_novbit as O, oracle_hybride01 as Y
d = sys.argv[1]; x = json.load(open(d + '/depart.json')); y = json.load(open(d + '/arrivee.json')); O.BASE_H = x['hauteur']; O.DEPART = open(d + '/chain.dat', 'rb').read(72)[40:] # depart fabrique, voir plus haut
s, act = O.chaine(open(d + '/chain.dat', 'rb').read())
def etat():
    e = O.Etat(s); e.h, e.t, e.bits, e.debut, e.k, e.repere, e.travail, e.emis = x['hauteur'], x['date'], x['bits'], x['debut'], x['k'], tuple(x['repere']), x['travail'], x['emission']; i, o, v = x['piece']; e.utxo[bytes.fromhex(i)] = (bytes.fromhex(o), v); e.connus.add(bytes.fromhex(i)); e.sig = e.ml = 0; return e
e = etat()
for b in act: a = e.emis; Y.bloc(b, e); print(f'hauteur {e.h} : recompense {O.recompense(e.h)}, recompense ecrite : {"oui" if e.nes and max(e.nes.values()) == e.h else "non"}, emission +{e.emis - a}')
assert (e.h, e.sommet.hex(), e.emis, len(e.utxo)) == (y['hauteur'], y['sommet'], y['emission'], y['utxo']); f = etat(); O.recompense, vrai = (lambda h: vrai(h) or 1), O.recompense; Y.recompense = O.recompense
try: [Y.bloc(b, f) for b in act]; sys.exit('un bloc sans recompense a ete accepte alors que la regle en exige une')
except O.Refus as r: assert f.h == 6_929_999; print(f'temoin : avec une regle qui exigerait une recompense, refus a la hauteur {f.h + 1} ({r})')
print('ACCORD EXACT AVEC LE NOEUD')
