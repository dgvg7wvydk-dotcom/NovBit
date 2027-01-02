#!/usr/bin/env python3
"""Valeurs attendues d'un rejeu B-05. Les champs communs doivent d'abord etre identiques entre Rust et Python : sinon, rien n'est ecrit.
Usage : preparer_attendu.py <chain.dat> <rapport Rust.json> <sortie de oracle_hybride01.py --mode=complet> <SHA256SUMS.txt des sources> <ATTENDU.json>"""
import hashlib, json, os, re, sys; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); from comparer_rapport import lire
C, R, P, S, X = sys.argv[1:]
def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        while b := f.read(1 << 22): h.update(b)
    return h.hexdigest()
r = dict(lire(open(R).read())); t = open(P).read(); o = json.loads(t.splitlines()[0]); m = re.search(r'MODE COMPLET : (\d+) blocs, (\d+) transactions distinctes ; (\d+) doubles signatures', t); assert m and 'ACCORD EXACT AVEC LE NOEUD' in t
for k in o:
    if k in r: assert r[k] == json.dumps(o[k]), k
assert r['blocs'] == m[1] and r['queue_retiree'] == '0' and r['rapport'] == 'true'; variables = ['relecture_s']
json.dump({'chaine': {'sha256': sha(C), 'octets': os.path.getsize(C)}, 'sources_sha256': sha(S), 'blocs': int(m[1]), 'transactions': int(m[2]), 'doubles_signatures': int(m[3]), 'connus_sha256': o['connus_sha256'], 'champs_variables': variables, 'rapport_rust': {k: v for k, v in r.items() if k not in variables}}, open(X, 'w'), indent=1); print(sha(X), X)
