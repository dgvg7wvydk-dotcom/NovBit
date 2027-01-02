#!/usr/bin/env python3
"""Recalcule hors de Rust les cles, adresses et sauvegarde du portefeuille. Usage : verifier_portefeuille.py <sortie de `cargo test vecteurs_portefeuille -- --nocapture`>"""
import hashlib, hmac, struct, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as E
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey as M
NET = b'NOVBIT-TESTNET-V1/2bfc17d2dbaf023cdb6effd470cd8d1e2ffef240edd690b5ec54e52872db31b1'; A = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'; u = lambda n: struct.pack('<I', n); lp = lambda b: struct.pack('<Q', len(b)) + b; S = lambda b: hashlib.sha256(b).digest()
def poly(v):
    c = 1
    for x in v:
        t = c >> 25; c = (c & 0x1ffffff) << 5 ^ x
        for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)): c ^= g if t >> i & 1 else 0
    return c
def b32(p, d):
    n = int.from_bytes(d, 'big') << (-len(d) * 8) % 5; k = (len(d) * 8 + 4) // 5; v = [n >> 5 * (k - 1 - i) & 31 for i in range(k)]; e = [ord(c) >> 5 for c in p] + [0] + [ord(c) & 31 for c in p]; c = poly(e + v + [0] * 6) ^ 0x2bc830a3
    return p + '1' + ''.join(A[x] for x in v + [c >> 5 * (5 - i) & 31 for i in range(6)])
V = dict(l.split('VECTEUR ', 1)[1].strip().split(' = ') for l in open(sys.argv[1]) if 'VECTEUR ' in l); g = bytes(range(32)); prk = hmac.new(b'NOVBIT-PORTEFEUILLE01', g, hashlib.sha256).digest(); ko = []
if V.pop('sauvegarde') != b32('novlabseed', b'\1' + g): ko.append('sauvegarde')
for q, x in V.items():
    c, i = map(int, q.split('/')); t = lambda w: hmac.new(prk, u(len(NET)) + NET + u(c) + u(i) + w + b'\1', hashlib.sha256).digest(); ed = E.from_private_bytes(t(b'ed25519')).public_key().public_bytes_raw(); ml = M.from_seed_bytes(t(b'ml-dsa-65')).public_key().public_bytes_raw()
    kid = S(b'NOVBIT-HYBRID-KEY-ID-V1' + ed + ml); o = S(b''.join(map(lp, (b'NOVBIT-HYBRIDE01-PROPRIETAIRE', NET, b'\1', kid))))
    if x.split() != [ed.hex(), S(ml).hex(), b32('novlab', b'\1' + o)]: ko.append(q)
print(f'PORTEFEUILLE : {len(V)} cles et adresses, 1 sauvegarde ; ecarts {ko}'); sys.exit(bool(ko or len(V) != 4))
