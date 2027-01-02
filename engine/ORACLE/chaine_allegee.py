#!/usr/bin/env python3
"""Rend une chaine transportable. `alleger` REMPLACE LES SIGNATURES PAR DES ZEROS (3 373 octets chacune) et RECALCULE la somme de controle des
enregistrements concernes du journal. Le resultat n'est PAS une chaine valide : tout noeud et le mode complet de l'oracle le refusent.
en-tetes, preuve de travail, identifiants, montants et cles restent les vrais. Le contre-oracle monetaire lit le fichier tel quel ; les signatures et la racine de Merkle n'y sont PLUS verifiables.
`couper` / `joindre` : la vraie chaine en morceaux, avec empreinte. Usage : alleger|couper|joindre <entree> <sortie> [Mio par morceau]"""
import hashlib, struct, sys, glob
H = lambda b: hashlib.sha256(b).digest()
def bloc(b):
    b = bytearray(b); i = 9 + 128; u = lambda i: struct.unpack_from('<I', b, i)[0]; i += 4 + u(i); n = u(i); i += 4
    for _ in range(n):
        i += 4 + u(i) + 4; i += 4 + 32 * u(i); i += 4 + 41 * u(i) + 8; i += 4 + 32 * u(i); a = u(i); i += 4
        for _ in range(a): b[i + 1984:i + 5357] = bytes(3373); i += 5357
    return bytes(b)
def alleger(e, s):
    with open(e, 'rb') as f, open(s, 'wb') as g:
        g.write(f.read(80))
        while (t := f.read(41)):
            k, l = struct.unpack('<BQ', t[:9]); c = f.read(l); assert H(t[:9] + c) == t[9:]
            if k in (0, 2): c = bloc(c)
            elif k in (3, 4): pass
            else:
                n = struct.unpack_from('<I', c, 8)[0]; o = [c[:12]]; j = 12
                for _ in range(n): m = struct.unpack_from('<I', c, j)[0]; o += [c[j:j + 4], bloc(c[j + 4:j + 4 + m])]; j += 4 + m
                c = b''.join(o)
            assert len(c) == l; g.write(t[:9] + H(t[:9] + c) + c)
m, e, s = sys.argv[1:4]
if m == 'alleger': alleger(e, s)
elif m == 'couper':
    with open(e, 'rb') as f:
        for i in range(10**6):
            d = f.read(int(sys.argv[4]) << 20)
            if not d: break
            open(f'{s}.{i:02d}', 'wb').write(d)
else:
    with open(s, 'wb') as g: [g.write(open(p, 'rb').read()) for p in sorted(glob.glob(e + '.[0-9][0-9]'))]
    print(hashlib.sha256(open(s, 'rb').read()).hexdigest())
