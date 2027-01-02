#!/usr/bin/env python3
"""Oracle de NOVBIT, profil d'etude HYBRIDE01 : memes regles que `oracle_novbit.py`, plus les DEUX signatures et la conservation en nombres entiers.
ML-DSA-65 est verifie par OpenSSL (module cryptography), une autre implementation que le Rust. Ici, rien n'est laisse de cote : tout le bloc est recalcule.
DEUX MODES, jamais confondus :
  complet (par defaut) : tout est recalcule. Une signature a zero, une seule, fait refuser la chaine.
  allege : pour les fichiers de `chaine_allegee.py`, ou les signatures sont remplacees par des zeros et les sommes des enregistrements du journal
           recalculees. Controle MONETAIRE seulement : signatures, racine de Merkle et identifiants de recompense n'y sont PAS verifiables.
           Une seule signature non nulle fait refuser le fichier : un melange n'est ni l'un ni l'autre.
Usage : oracle_hybride01.py [--mode=complet|allege] <chain.dat> [rapport.json du noeud]"""
import json, struct, sys, time, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oracle_novbit as O
from oracle_novbit import H, u32, u64, lp, exige, Refus, Lecteur, cible, ajuster, recompense, UNIT, MAX
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as PK
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey as MPK
NET = b'NOVBIT-TESTNET-V1/2bfc17d2dbaf023cdb6effd470cd8d1e2ffef240edd690b5ec54e52872db31b1'; ALLEGE = False; O.NET = NET
R = 4 + len(NET); O.MAX_BLOC = 9 + 128 + R + 4 + 64 * (R + 4 + 4 + 32 * 64 + 4 + 41 * 64 + 8 + 4 + 32 * 64 + 4) + 512 * 5357 + 4 + 32 * 64 + 1 + 32 + 41 # 64 transactions de 64 entrees et 64 sorties, 512 autorisations
h = lambda *c: H(b''.join(map(lp, c)))
def verifier(e, pub, msg, sig):
    if ALLEGE:
        if any(sig): raise Refus('signature non nulle dans une chaine presentee comme allegee')
        e.sig += 1; return
    if not any(sig[:64]) or not any(sig[64:]): raise Refus('signature a zero : refusee en mode complet. Fichier de chaine_allegee.py ? Alors --mode=allege, controle monetaire seulement')
    kid = H(b'NOVBIT-HYBRID-KEY-ID-V1' + pub); m = b'NOVBIT-HYBRID-SIGNATURE-EXPERIMENTAL-V1' + kid + u64(len(msg)) + msg; e.sig += 1
    try:
        PK.from_public_bytes(pub[:32]).verify(sig[:64], m)
        MPK.from_public_bytes(pub[32:]).verify(sig[64:], m, b'NOVBIT-QUANTUM-V1'); e.ml += 1
    except (InvalidSignature, ValueError): raise Refus('signature hybride')
proprietaire = lambda pub: h(b'NOVBIT-HYBRIDE01-PROPRIETAIRE', NET, b'\1', H(b'NOVBIT-HYBRID-KEY-ID-V1' + pub))
def sortie(r): o = r.n(32); g = r.n(1); v = r.u8(); exige(g == b'\1' and 0 < v <= MAX and o != bytes(32), 'sortie'); return o, v, o + g + u64(v), g + u64(v)
def transaction(r, e):
    exige(r.f() == NET and r.u4() == 8, 'reseau ou version'); ent = r.ids(); ns = r.u4(); exige(0 < len(ent) <= 64 and 0 < ns <= 64 and len(set(ent)) == len(ent) and bytes(32) not in ent, 'structure'); so = [sortie(r) for _ in range(ns)]; frais = r.u8(); exige(frais <= MAX, 'frais'); oid = r.ids(); na = r.u4(); exige(0 < na <= len(ent), 'nombre d autorisations'); aut = [r.n(5357) for _ in range(na)]
    intent = lp(b'NOVBIT-TRANSACTION-INTENT-V1') + lp(NET) + u32(8) + u64(len(ent)) + b''.join(ent) + u64(ns) + b''.join(x[2] for x in so) + u64(frais); iid = H(intent)
    exige(oid == [O.identifiant(b'NOVBIT-TRANSACTION-OUTPUT-V1', iid, lp(u32(i)), x[0], x[3]) for i, x in enumerate(so)], 'identifiants'); g, total = {}, 0
    for k, i in enumerate(ent):
        exige(i in e.utxo, 'entree absente ou depensee'); o, v = e.utxo.pop(i); n = e.nes.pop(i, None); exige(n is None or e.h + 1 - n >= 100, 'recompense immature'); g.setdefault(o, []).append((k, i)); total += v
    exige(len(g) == na, 'groupes'); exige(total == sum(x[1] for x in so) + frais, 'conservation')
    for (o, l), a in zip(g.items(), aut): exige(proprietaire(a[:1984]) == o, 'proprietaire'); verifier(e, a[:1984], h(b'NOVBIT-HYBRIDE01-DEPENSE', NET, u32(8), b'\1', o, u32(len(l)), b''.join(u32(k) + i for k, i in l), iid), a[1984:])
    for i, x in zip(oid, so): exige(i not in e.connus, 'identifiant deja connu'); e.connus.add(i); e.utxo[i] = (x[0], x[1])
    exige(iid not in e.tx, 'transaction en double'); e.tx.add(iid); return frais, na, lp(intent) + u64(len(oid)) + b''.join(oid) + u64(na) + b''.join(aut)
def bloc(b, e):
    r = Lecteur(b); exige(r.n(9) == b'NOVBHYB1\x05', 'format'); tete = r.n(128); ver, rid, ht, prec, racine, t, bits, nonce = struct.unpack('<I32sQ32s32sQIQ', tete); vb = 8 if ht < 2000 else 10 # calendrier de laboratoire
    exige(ver in (vb, vb + 1) and rid == H(lp(b'NOVBIT-NETWORK-ID-V1') + lp(NET)), 'entete')
    exige(ht == e.h + 1 and prec == e.sommet and t > e.t and bits == e.bits, 'enchainement ou difficulte'); hb = H(b'NOVBIT-BLOCK-HEADER-V1' + tete); exige(int.from_bytes(hb, 'big') <= cible(bits), 'preuve de travail'); exige(r.f() == NET, 'reseau'); n = r.u4(); exige(n <= 64, 'nombre'); frais, na, corps = 0, 0, []
    for _ in range(n): f, k, c = transaction(r, e); frais += f; na += k; corps.append(c)
    exige(na <= 512, 'budget'); anc = r.ids(); exige(anc == sorted(set(anc)) and len(anc) <= 64 and (ver == vb + 1 or not anc), 'ancres'); a = lp(b'NOVBIT-CORE-BLOCK-ANCHORS-V4') + u64(len(anc)) + b''.join(anc) if ver == vb + 1 else b''
    du = recompense(ht) + frais; exige(r.n(1) == (b'\1' if du else b'\0'), 'presence de la recompense')
    if du: cid = r.n(32); o, v, cb, cv = sortie(r); exige(v == du, 'montant de la recompense')
    exige(r.i == len(b), 'fin de bloc')
    if du: ctx = H(lp(b'NOVBIT-CORE-COINBASE-CONTEXT-V1') + lp(NET) + u32(ver) + u64(ht) + prec + u64(t) + u32(bits) + u64(n) + b''.join(corps) + a + cb); exige(ALLEGE or cid == O.identifiant(b'NOVBIT-COINBASE-OUTPUT-V1', ctx, lp(u64(ht)) + lp(u32(0)), o, cv), 'identifiant de recompense')
    f = [H(b'\0C\1' + cid + cb) if du else H(b'\0C\0'), H(b'\0A' + u32(ver) + a)] + [H(b'\0T' + y) for y in corps]; nf = len(f)
    while len(f) > 1: f = [H(b'\1' + f[i] + f[i + 1]) if i + 1 < len(f) else f[i] for i in range(0, len(f), 2)]
    exige(ALLEGE or racine == H(lp(b'NOVBIT-MERKLE-ROOT-V1') + u64(nf) + f[0]), 'racine de Merkle'); 
    if du: exige(cid not in e.connus, 'recompense en double'); e.connus.add(cid); e.utxo[cid] = (o, v); e.nes[cid] = ht
    e.h, e.sommet, e.t, e.emis, e.frais = ht, hb, t, e.emis + recompense(ht), e.frais + frais; e.travail += 2**256 // (cible(bits) + 1); e.k += 1; exige(e.emis <= MAX, 'plafond')
    if e.k == 10: e.bits = ajuster(e.bits, t - e.debut); e.debut, e.k = t, 0
    if ht >= 1999:
        if ht == 1999: e.repere = (ht, t, e.bits)
        e.bits = O.asert(*e.repere, ht, t)
def resume(e): u = e.utxo; e.utxo = {i: (o, b'\1' + u64(v)) for i, (o, v) in u.items()}; x = O.resume(e); e.utxo = u; return x
def rejouer(act, e):
    for b in act:
        try: bloc(b, e)
        except Refus as x: print(f'ORACLE REFUSE le bloc de hauteur {e.h + 1} : {x}'); sys.exit(1)
if __name__ == '__main__':
    A = [a for a in sys.argv[1:] if not a.startswith('--')]; M = [a for a in sys.argv[1:] if a.startswith('--')]; assert all(m in ('--mode=complet', '--mode=allege') for m in M) and len(M) < 2, __doc__; ALLEGE = M == ['--mode=allege']
    t0 = time.time(); s, act = O.chaine(open(A[0], 'rb').read()); e = O.Etat(s); e.sig = e.ml = 0
    for i in range(0, len(act), 100): rejouer(act[i:i + 100], e); exige(sum(v for _, v in e.utxo.values()) + O.BASE_EMIS == e.emis, 'somme publique')
    tot = sum(v for _, v in e.utxo.values()); v = resume(e); print(json.dumps(v))
    if ALLEGE: print(f'MODE ALLEGE, CONTROLE MONETAIRE SEULEMENT : {len(act)} blocs, {len(e.tx)} transactions ; {e.sig} signatures ABSENTES, NON VERIFIEES, comme Merkle et les identifiants de recompense')
    else: assert e.ml == e.sig; print(f'MODE COMPLET : {len(act)} blocs, {len(e.tx)} transactions distinctes ; {e.sig} doubles signatures Ed25519 et ML-DSA-65, toutes verifiees')
    print(f'somme des pieces {tot} + 4 650 NVB non attribues = emission {e.emis} ; {time.time() - t0:.0f} s')
    if len(A) > 1: w = json.load(open(A[1])); ko = [z for z in v if z in w and v[z] != w[z]]; print(('ACCORD EXACT AVEC LE NOEUD' + (' SUR LA MONNAIE' if ALLEGE else '')) if not ko else f'DESACCORD : {ko}'); sys.exit(bool(ko))
