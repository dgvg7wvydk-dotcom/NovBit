#!/usr/bin/env python3
"""O-01 : le noeud Rust et l'oracle Python jugent-ils pareil les memes journaux chain.dat, vrais ou truques ?
Les fichiers et les verdicts de Rust viennent de l'essai `essais::lab6::o01_banc` (NOVBIT_BANC=<dossier>). Usage : controle_journal.py <dossier> [dossier d'un autre oracle]"""
import csv, os, sys
sys.path.insert(0, os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(__file__)))
import oracle_novbit as O
O.NET = os.environ.get('NOVBIT_RESEAU', '').encode() or __import__('oracle_hybride01').O.NET
d = sys.argv[1]; L = list(csv.DictReader(open(d + '/verdicts.csv'))); faux, oui = [], 0
for x in L:
    try: s, act = O.chaine(open(f"{d}/{x['fichier']}", 'rb').read()); v = (str(len(act)), O.H(b'NOVBIT-BLOCK-HEADER-V1' + act[-1][9:137]).hex() if act else s.hex()); oui += 1
    except O.Refus as e: v = ('refus', str(e))
    except Exception as e: v = ('PLANTAGE', repr(e)) # un oracle qui tombe n'a pas juge
    if (v[0] != x['blocs']) or (v[0] != 'refus' and v[1] != x['sommet']): faux.append((x['cas'], x['fichier'], 'Rust ' + x['blocs'], 'Python ' + v[0], v[1][:60]))
for f in faux[:25]: print('DESACCORD', *f, sep=' | ')
print(f'{len(L)} journaux compares, {oui} acceptes par Python, {len(L) - oui} refuses ; {len(faux)} desaccords'); sys.exit(bool(faux))
