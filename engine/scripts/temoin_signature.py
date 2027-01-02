#!/usr/bin/env python3
"""Temoin d'un rejeu : change UN octet d'une signature dans le dernier bloc qui porte des paiements et refait la somme de l'enregistrement. La chaine obtenue DOIT etre refusee.
Usage : temoin_signature.py <chain.dat, modifie sur place>"""
import hashlib, os, struct, sys
with open(sys.argv[1], 'r+b') as f:
    n = os.path.getsize(sys.argv[1]); i, vu, petit = 80, None, None
    while i < n:
        f.seek(i); t = f.read(41); g, l = struct.unpack('<BQ', t[:9]); vu = (i, l) if g == 0 and l > 60_000 else vu; petit = (i, l) if g == 0 and l > 5_000 else petit; i += 41 + l  # une paire de signatures et ses cles font plus de 5 000 octets
    vu = vu or petit; assert vu, 'aucun bloc avec paiement'; i, l = vu; f.seek(i); t = f.read(9); f.seek(i + 41); c = bytearray(f.read(l)); c[l - 300] ^= 1; f.seek(i + 9); f.write(hashlib.sha256(t + c).digest()); f.write(c); print(f'octet {i + 41 + l - 300} modifie')
