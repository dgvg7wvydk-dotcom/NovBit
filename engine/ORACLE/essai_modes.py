#!/usr/bin/env python3
"""Les deux modes ne se confondent jamais. Usage : essai_modes.py <vraie chain.dat avec des paiements> <dossier neuf>"""
import hashlib, os, struct, subprocess, sys
ici = os.path.dirname(os.path.abspath(__file__)); V, W = map(os.path.abspath, sys.argv[1:3]); os.mkdir(W); L = W + '/allegee.dat'; subprocess.run([sys.executable, ici + '/chaine_allegee.py', 'alleger', V, L], check=True)
def oracle(f, m): r = subprocess.run([sys.executable, ici + '/oracle_hybride01.py', *([f'--mode={m}'] if m else []), f], capture_output=True, text=True); return r.returncode, r.stdout.strip().splitlines()[-1 if r.returncode else 1]
def autorisations(b):
    i, u = 80, lambda i: struct.unpack_from('<I', b, i)[0]
    while i < len(b):
        l = struct.unpack_from('<Q', b, i + 1)[0]; j = i + 41 + 137; j += 4 + u(j); n = u(j); j += 4
        for _ in range(n):
            j += 4 + u(j) + 4; j += 4 + 32 * u(j); j += 4 + 41 * u(j) + 8; j += 4 + 32 * u(j); a = u(j); j += 4
            for _ in range(a): yield i, l, j + 1984; j += 5357
        i += 41 + l
def changer(src, n, f): b = bytearray(open(src, 'rb').read()); i, l, s = list(autorisations(b))[n]; f(b, s); b[i + 9:i + 41] = hashlib.sha256(b[i:i + 9] + b[i + 41:i + 41 + l]).digest(); p = W + '/cas.dat'; open(p, 'wb').write(b); return p
def zero(a, z):
    def f(b, s): b[s + a:s + z] = bytes(z - a)
    return f
vraie = open(V, 'rb').read(); nb = len(list(autorisations(vraie))); i, l, s = list(autorisations(vraie))[nb // 2]; remise = lambda b, k: b.__setitem__(slice(s, s + 3373), vraie[s:s + 3373])
C = [('vraie chaine, mode par defaut', V, None, 0), ('vraie chaine, mode complet', V, 'complet', 0), ('vraie chaine, mode allege', V, 'allege', 1), ('chaine allegee, mode par defaut', L, None, 1), ('chaine allegee, mode complet', L, 'complet', 1), ('chaine allegee, mode allege', L, 'allege', 0)]
ko = 0
def cas(nom, f, m, attendu): global ko; c, t = oracle(f, m); ok = c == attendu; ko += not ok; print(('OK   ' if ok else 'ECHEC'), nom, ':', t[:230])
for c in C: cas(*c)
for nom, a, z in (('Ed25519 a zero', 0, 64), ('ML-DSA-65 a zero', 64, 3373), ('les deux a zero', 0, 3373)): cas(f'vraie chaine, une seule autorisation sur {nb} : {nom}', changer(V, nb // 2, zero(a, z)), 'complet', 1)
cas('chaine allegee, une vraie signature remise', changer(L, nb // 2, remise), 'allege', 1); print('LES DEUX MODES SONT DISTINCTS' if not ko else f'{ko} ECHECS'); sys.exit(ko > 0)
