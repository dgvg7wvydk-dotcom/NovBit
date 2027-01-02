#!/usr/bin/env python3
"""L'oracle doit refuser une chaine fausse meme si preuve de travail, Merkle et sommes de controle du fichier sont refaits. Usage : <chain.dat>"""
import sys, os, copy, random; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oracle_novbit as O
s, act = O.chaine(open(sys.argv[1], 'rb').read()); e = O.Etat(s); r = random.Random(1); k = next(i for i, b in enumerate(act) if len(b) > 60_000)
for b in act[:k]: O.bloc(b, e)
bon = act[k]; ok = 0; motifs = {}
for i in [r.randrange(len(bon)) for _ in range(400)]:
    x = bytearray(bon); x[i] ^= 1 << r.randrange(8); y = copy.deepcopy(e)
    try: O.bloc(bytes(x), y); motifs['ACCEPTE'] = motifs.get('ACCEPTE', 0) + 1
    except (O.Refus, Exception) as z: motifs[str(z)[:40]] = motifs.get(str(z)[:40], 0) + 1; ok += 1
O.bloc(bon, copy.deepcopy(e)); print(f'SENSIBILITE : {ok}/400 octets modifies refuses ; bloc original accepte ;', motifs); sys.exit(ok != 400)
