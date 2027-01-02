#!/usr/bin/env python3
"""Independent check of hybrid_negative_vectors.json: each half alone, then the rule. Writes nothing."""
import hashlib, json, sys
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
p = 2**255 - 19; d = -121665 * pow(121666, -1, p) % p
def point(b):
    n = int.from_bytes(b, 'little'); s, y = n >> 255, n & (1 << 255) - 1
    if y >= p: return None
    a = (y * y - 1) * pow(d * y * y + 1, -1, p) % p; x = pow(a, (p + 3) // 8, p)
    if x * x % p != a: x = x * pow(2, (p - 1) // 4, p) % p
    if x * x % p != a or (x == 0 and s): return None
    return (p - x if x & 1 != s else x, y)
def add(P, Q): (a, b), (c, e) = P, Q; k = d * a * c * b * e % p; return ((a * e + b * c) * pow(1 + k, -1, p) % p, (b * e + a * c) * pow(1 - k, -1, p) % p)
def small(b):
    P = point(b)
    if P is None: return True
    for _ in range(3): P = add(P, P)
    return P == (0, 1)
def ok(f):
    try: f(); return True
    except (InvalidSignature, ValueError): return False
def check(v):
    g = {k: bytes.fromhex(v[k]) for k in ('ed25519_public', 'mldsa65_public', 'message', 'ed25519_signature', 'mldsa65_signature')}; m = g['message']
    b = b"NOVBIT-HYBRID-SIGNATURE-EXPERIMENTAL-V1" + hashlib.sha256(b"NOVBIT-HYBRID-KEY-ID-V1" + g['ed25519_public'] + g['mldsa65_public']).digest() + len(m).to_bytes(8, 'little') + m
    e = not small(g['ed25519_public']) and not small(g['ed25519_signature'][:32]) and ok(lambda: Ed25519PublicKey.from_public_bytes(g['ed25519_public']).verify(g['ed25519_signature'], b)); q = ok(lambda: MLDSA65PublicKey.from_public_bytes(g['mldsa65_public']).verify(g['mldsa65_signature'], b, b"NOVBIT-QUANTUM-V1")); return e, q
if __name__ == '__main__':
    J = json.load(open(sys.argv[1])); bad = 0
    for v in J['vectors']:
        e, q = check(v); r = (e and q) == (v['expected'] == 'accept') and v['ed25519_alone'] in (None, e) and v['mldsa65_alone'] in (None, q); bad += not r; print('OK  ' if r else 'FAIL', f"{v['id']:2} {v['name']:38} ed25519={'valid' if e else 'invalid':8} ml-dsa-65={'valid' if q else 'invalid':8} -> {'accept' if e and q else 'reject'}")
    print('ALL AS EXPECTED' if not bad else f'{bad} DIFFERENCES'); sys.exit(bad != 0)
