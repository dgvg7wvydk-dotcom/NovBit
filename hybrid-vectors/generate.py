#!/usr/bin/env python3
"""Negative vectors for the NOVBIT hybrid signature rule (profile hybride01). Generated WITHOUT the NOVBIT code.
Needs Python `cryptography` with ML-DSA (50.0.1 used). Test seed is public: never use these keys."""
import hashlib, hmac, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
NET = b"NOVBIT-TESTNET-V1/2bfc17d2dbaf023cdb6effd470cd8d1e2ffef240edd690b5ec54e52872db31b1"; CTX = b"NOVBIT-QUANTUM-V1"; L = 2**252 + 27742317777372353535851937790883648493
def hkdf(seed, info): return hmac.new(hmac.new(b"NOVBIT-PORTEFEUILLE01", seed, 'sha256').digest(), info + b"\1", 'sha256').digest()
def keys(seed, account, index):
    f = lambda u: hkdf(seed, len(NET).to_bytes(4, 'little') + NET + account.to_bytes(4, 'little') + index.to_bytes(4, 'little') + u)
    e, q = Ed25519PrivateKey.from_private_bytes(f(b"ed25519")), MLDSA65PrivateKey.from_seed_bytes(f(b"ml-dsa-65")); return e, q, e.public_key().public_bytes_raw(), q.public_key().public_bytes_raw()
def payload(pe, pq, m): return b"NOVBIT-HYBRID-SIGNATURE-EXPERIMENTAL-V1" + hashlib.sha256(b"NOVBIT-HYBRID-KEY-ID-V1" + pe + pq).digest() + len(m).to_bytes(8, 'little') + m
SEED = bytes(range(32)); e, q, pe, pq = keys(SEED, 0, 0); e2, q2, pe2, pq2 = keys(SEED, 0, 1); M = hashlib.sha256(b"NOVBIT negative vectors 1").digest(); M2 = hashlib.sha256(b"another message").digest(); P = payload(pe, pq, M); se, sq = e.sign(P), q.sign(P, CTX)
flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]; V = []
def add(name, ok, why, a=pe, b=pq, m=M, s=se, t=sq): V.append(dict(id=len(V) + 1, name=name, expected='accept' if ok else 'reject', ed25519_alone=None, mldsa65_alone=None, why=why, ed25519_public=a.hex(), mldsa65_public=b.hex(), message=m.hex(), ed25519_signature=s.hex(), mldsa65_signature=t.hex()))
add('both-valid', True, 'control'); add('both-valid-second-key', True, 'control', pe2, pq2, s=e2.sign(payload(pe2, pq2, M)), t=q2.sign(payload(pe2, pq2, M), CTX))
for n, i in (('first', 0), ('middle', 1500), ('last', 3308)): add(f'ed-valid-mldsa-bit-flipped-{n}-byte', False, 'one bit of the ML-DSA-65 signature changed', t=flip(sq, i))
add('ed-valid-mldsa-all-zero', False, 'ML-DSA-65 signature is 3309 zero bytes', t=bytes(3309)); add('ed-valid-mldsa-all-ff', False, 'malformed ML-DSA-65 signature', t=b'\xff' * 3309)
add('ed-valid-mldsa-of-other-message', False, 'genuine ML-DSA-65 signature by the same key, other message', t=q.sign(payload(pe, pq, M2), CTX)); add('ed-valid-mldsa-of-other-key', False, 'genuine ML-DSA-65 signature of the same bytes by another key', t=q2.sign(P, CTX))
add('ed-valid-mldsa-empty-context', False, 'ML-DSA-65 signature made with an empty context', t=q.sign(P, b'')); add('ed-valid-mldsa-raw-message', False, 'ML-DSA-65 signs the bare message instead of the bound payload', t=q.sign(M, CTX))
add('mldsa-valid-ed-bit-flipped', False, 'one bit of the Ed25519 signature changed', s=flip(se, 0)); add('mldsa-valid-ed-all-zero', False, 'Ed25519 signature is 64 zero bytes', s=bytes(64)); add('mldsa-valid-ed-of-other-message', False, 'genuine Ed25519 signature, other message', s=e.sign(payload(pe, pq, M2))); add('mldsa-valid-ed-of-other-key', False, 'genuine Ed25519 signature by another key', s=e2.sign(P))
add('mldsa-valid-ed-s-plus-l', False, 'non canonical S = S + L (malleability)', s=se[:32] + (int.from_bytes(se[32:], 'little') + L).to_bytes(32, 'little')); add('both-invalid', False, 'both signatures changed', s=flip(se, 0), t=flip(sq, 0))
add('keys-mixed-ed1-mldsa2', False, 'both halves are genuine keys and both sign the same bytes, but those bytes name another pair', pe, pq2, t=q2.sign(P, CTX))
i = (1).to_bytes(32, 'little'); add('weak-ed-key-identity', False, 'small order Ed25519 key with R = identity, S = 0; ML-DSA-65 is valid for this pair', i, pq, s=i + bytes(32), t=q.sign(payload(i, pq, M), CTX))
add('message-changed', False, 'message changed after signing', m=M2)
json.dump(dict(profile='hybride01', rule='accept only if BOTH signatures verify over the same payload', payload='"NOVBIT-HYBRID-SIGNATURE-EXPERIMENTAL-V1" || SHA256("NOVBIT-HYBRID-KEY-ID-V1" || ed25519_public || mldsa65_public) || u64le(len(message)) || message', mldsa_context=CTX.decode(), ed25519='strict: canonical S, no small order key or R (ed25519-dalek is_weak + verify_strict)', mldsa='FIPS 204, pure (not pre-hashed)', test_seed=SEED.hex(), note='PUBLIC TEST KEYS. Laboratory only.', vectors=V), open('hybrid_negative_vectors.json', 'w'), indent=1); print(len(V), 'vectors')
