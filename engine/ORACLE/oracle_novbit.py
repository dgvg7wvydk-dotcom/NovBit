#!/usr/bin/env python3
"""Oracle de NOVBIT, profil AGREG01 : relit les OCTETS d'une chaine et recalcule tout SANS une ligne de Rust.
Recalcule : structure, identifiants, racine de Merkle, preuve de travail, difficulte, horodatages, signatures Ed25519, doubles depenses, maturite,
conservation de chaque transaction (points Ristretto, libsodium), montant exact de chaque recompense, emission, travail cumule, ensemble des sorties.
NE VERIFIE PAS les preuves de montant Bulletproofs : une valeur negative cachee ne serait pas vue ici.
Usage : oracle_novbit.py <chain.dat> [rapport.json du noeud]"""
import ctypes, ctypes.util, hashlib, json, struct, sys, time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as PK
Z = ctypes.CDLL(ctypes.util.find_library('sodium') or 'libsodium.so.23'); assert Z.sodium_init() >= 0
H = lambda b: hashlib.sha256(b).digest(); u32 = lambda n: struct.pack('<I', n); u64 = lambda n: struct.pack('<Q', n); lp = lambda b: u64(len(b)) + b
UNIT, MAX = 10**8, 21_000_000 * 10**8; NET = b'NOVBIT-TESTNET-V1/cc7c383e153bb8adaf7e37b1060ad4e649c08494e383ec4094af218aaa9f5a42'
BASE_H, BASE_EMIS, BASE_T, LIMITE = 93, 4650 * UNIT, 100_000, 0x2000ffff
class Refus(Exception): pass
def exige(c, m):
    if not c: raise Refus(m)
# --- groupe Ristretto : generateur de valeur = point de base ; generateur de masque = SHA3-512 du point de base compresse (convention bulletproofs)
def op(f, a, b):
    o = ctypes.create_string_buffer(32); exige(f(o, a, b) == 0, 'point invalide'); return o.raw
plus = lambda a, b: op(Z.crypto_core_ristretto255_add, a, b); moins = lambda a, b: op(Z.crypto_core_ristretto255_sub, a, b)
def base(n):
    if n == 0: return bytes(32)
    o = ctypes.create_string_buffer(32); Z.crypto_scalarmult_ristretto255_base(o, n.to_bytes(32, 'little')); return o.raw
_o = ctypes.create_string_buffer(32); Z.crypto_core_ristretto255_from_hash(_o, hashlib.sha3_512(base(1)).digest()); MASQUE = _o.raw; L = 2**252 + 27742317777372353535851937790883648493
def fois(n, p):
    if n == 0: return bytes(32)
    o = ctypes.create_string_buffer(32); exige(Z.crypto_scalarmult_ristretto255(o, n.to_bytes(32, 'little'), p) == 0, 'produit'); return o.raw
# --- difficulte
def cible(c):
    e, m = c >> 24, c & 0x7fffff; exige(not c & 0x800000 and m and 0 < e <= 33, 'cible compacte'); t = m >> 8 * (3 - e) if e <= 3 else m << 8 * (e - 3); exige(t < 2**256 and compact(t) == c, 'cible non canonique'); return t
def compact(t):
    e = (t.bit_length() + 7) // 8; m = t << 8 * (3 - e) if e <= 3 else t >> 8 * (e - 3)
    if m & 0x800000: m >>= 8; e += 1
    return e << 24 | m
def ajuster(c, duree):
    t = cible(c); bas = -(-t // 4); n = min(max(t * min(max(duree, 1500), 24000) // 6000, bas), 2**256 - 1); k = compact(n)
    if cible(k) < bas:
        k = compact(bas)
        if cible(k) < bas: e, m = k >> 24, k & 0x7fffff; k = (e + 1) << 24 | 0x8000 if m == 0x7fffff else k + 1
    return k if cible(k) <= cible(LIMITE) else LIMITE
def asert(h0, t0, c0, h, t): # demi-vie 14 400 s ; bloc suivant (h, t)
    e = ((t - t0 - 600 * (h - h0)) * 65536) // 14400; d, f = e >> 16, e & 0xffff; x = cible(c0) * (65536 + ((195766423245049 * f + 971821376 * f * f + 5127 * f ** 3 + 2 ** 47) >> 48))
    x = 2 ** 300 if d > 300 else x << d - 16 if d >= 16 else x >> min(16 - d, 600); return LIMITE if x > cible(LIMITE) else compact(max(1, x))
recompense = lambda h: (50 * UNIT) >> h // 210_000 if 0 < h < 64 * 210_000 else 0 # la hauteur 210 000 est deja reduite de moitie
class Lecteur:
    def __init__(s, b): s.b, s.i = b, 0
    def n(s, k): exige(s.i + k <= len(s.b), 'tronque'); r = s.b[s.i:s.i + k]; s.i += k; return r
    def u4(s): return struct.unpack('<I', s.n(4))[0]
    def u8(s): return struct.unpack('<Q', s.n(8))[0]
    def f(s, m=65536): k = s.u4(); exige(k <= m, 'champ'); return s.n(k)
    def ids(s): k = s.u4(); exige(k <= 1024, 'nombre'); return [s.n(32) for _ in range(k)]
palier = lambda k: 1 << (2 * k - 1).bit_length(); taille_preuve = lambda k: 672 + 64 * (palier(k).bit_length() - 1)
identifiant = lambda dom, ctx, milieu, o, c: H(lp(NET) + lp(dom) + lp(ctx) + milieu + lp(o) + lp(c))
class Etat:
    def __init__(s, sommet): s.h, s.emis, s.t, s.sommet, s.travail, s.bits, s.debut, s.k = BASE_H, BASE_EMIS, BASE_T, sommet, 0, LIMITE, BASE_T, 0; s.utxo, s.connus, s.nes, s.tx, s.frais = {}, set(), {}, set(), 0
def transaction(r, e):
    exige(r.f() == NET and r.u4() == 6, 'reseau ou version'); ent = r.ids(); ns = r.u4(); exige(0 < len(ent) <= 64 and 0 < ns <= 64 and len(set(ent)) == len(ent) and bytes(32) not in ent, 'structure'); so = [(r.n(32), r.n(32)) for _ in range(ns)]; pr = r.f(); exige(len(pr) == taille_preuve(ns), 'longueur de preuve'); frais = r.u8(); exige(frais <= MAX, 'frais'); oid = r.ids(); sig = [r.n(64) for _ in range(r.u4())]
    intent = lp(b'NOVBIT-TRANSACTION-INTENT-V1') + lp(NET) + u32(6) + u64(len(ent)) + b''.join(ent) + u64(ns) + b''.join(o + c for o, c in so) + lp(pr) + u64(frais); iid = H(intent)
    exige(oid == [identifiant(b'NOVBIT-TRANSACTION-OUTPUT-V1', iid, lp(u32(i)), *x) for i, x in enumerate(so)], 'identifiants'); exige(len(sig) == len(ent), 'signatures'); message = lp(SIGNE) + iid + u64(ns) + b''.join(oid); somme = bytes(32)
    for i, g in zip(ent, sig):
        exige(i in e.utxo, 'entree absente ou depensee'); o, c = e.utxo.pop(i); n = e.nes.pop(i, None); exige(n is None or e.h + 1 - n >= 100, 'recompense immature')
        try: PK.from_public_bytes(o).verify(g, message)
        except (InvalidSignature, ValueError): raise Refus('signature')
        somme = plus(somme, c)
    for i, (o, c) in zip(oid, so): exige(i not in e.connus, 'identifiant deja connu'); e.connus.add(i); e.utxo[i] = (o, c); somme = moins(somme, c)
    exige(somme == base(frais), 'conservation'); exige(iid not in e.tx, 'transaction en double'); e.tx.add(iid)
    return frais, palier(ns), lp(intent) + u64(len(oid)) + b''.join(oid) + u64(len(sig)) + b''.join(sig)
def bloc(b, e):
    r = Lecteur(b); exige(r.n(9) == b'NOVBAGR1\x04', 'format'); tete = r.n(128); ver, rid, h, prec, racine, t, bits, nonce = struct.unpack('<I32sQ32s32sQIQ', tete); exige(ver in (6, 7) and rid == H(lp(b'NOVBIT-NETWORK-ID-V1') + lp(NET)), 'entete')
    exige(h == e.h + 1 and prec == e.sommet and t > e.t and bits == e.bits, 'enchainement ou difficulte'); hb = H(b'NOVBIT-BLOCK-HEADER-V1' + tete); exige(int.from_bytes(hb, 'big') <= cible(bits), 'preuve de travail')
    exige(r.f() == NET, 'reseau'); n = r.u4(); exige(n <= 64, 'nombre de transactions'); frais, budget, corps = 0, 0, []
    for _ in range(n): f, m, c = transaction(r, e); frais += f; budget += m; corps.append(c)
    anc = r.ids(); exige(anc == sorted(set(anc)) and len(anc) <= 64 and (ver == 7 or not anc), 'ancres'); a = lp(b'NOVBIT-CORE-BLOCK-ANCHORS-V4') + u64(len(anc)) + b''.join(anc) if ver == 7 else b''; du = recompense(h) + frais; ecrit = r.n(1); exige(ecrit == b'\1', 'recompense absente')
    cid, o, c, pr, x = r.n(32), r.n(32), r.n(32), r.f(), r.n(32); exige(len(pr) == 672 + 64 and r.i == len(b) and budget + 2 <= 4096, 'fin de bloc'); m = int.from_bytes(x, 'little'); exige(m < L, 'masque'); exige(c == plus(base(du), fois(m, MASQUE)), 'montant de la recompense')
    cb = o + c + lp(pr) + x; ctx = H(lp(b'NOVBIT-CORE-COINBASE-CONTEXT-V1') + lp(NET) + u32(ver) + u64(h) + prec + u64(t) + u32(bits) + u64(n) + b''.join(corps) + a + cb); exige(cid == identifiant(b'NOVBIT-COINBASE-OUTPUT-V1', ctx, lp(u64(h)) + lp(u32(0)), o, c), 'identifiant de recompense')
    f = [H(b'\0C\1' + cid + cb), H(b'\0A' + u32(ver) + a)] + [H(b'\0T' + y) for y in corps]; nf = len(f)
    while len(f) > 1: f = [H(b'\1' + f[i] + f[i + 1]) if i + 1 < len(f) else f[i] for i in range(0, len(f), 2)]
    exige(racine == H(lp(b'NOVBIT-MERKLE-ROOT-V1') + u64(nf) + f[0]), 'racine de Merkle'); exige(cid not in e.connus, 'recompense en double'); e.connus.add(cid); e.utxo[cid] = (o, c); e.nes[cid] = h
    e.h, e.sommet, e.t, e.emis, e.frais = h, hb, t, e.emis + recompense(h), e.frais + frais; e.travail += 2**256 // (cible(bits) + 1); e.k += 1; exige(e.emis <= MAX, 'plafond')
    if e.k == 10: e.bits = ajuster(e.bits, t - e.debut); e.debut, e.k = t, 0
MAX_BLOC, MAX_REORG = 667_468, 512 << 20 # longueurs maximales : un bloc de ce profil (HYBRIDE01 a la sienne) ; une reorganisation de genre 1
DEPART = None # empreinte du point de depart ; None : celle que le nom du reseau engage
def depart(sommet):
    """Le nom du reseau contient l'empreinte de l'empreinte du point de depart : on le recalcule, on ne croit pas le fichier."""
    if DEPART is not None: return sommet == DEPART
    return NET == b'NOVBIT-TESTNET-V1/' + H(lp(b'NOVBIT-TEST-CHAIN-ID-V1') + sommet).hex().encode()
def borne(g, l):
    m = {0: MAX_BLOC, 1: MAX_REORG, 2: MAX_BLOC, 3: 44, 4: 8}.get(g); exige(m is not None, 'genre inconnu'); exige(0 < l <= m, 'longueur d enregistrement')
HAUT, PREC, BITS = 36, 44, 116 # places dans l'en-tete de 128 octets
def entete(c):
    """Empreinte et travail d'un bloc stocke ; sa preuve de travail est reelle. Le corps est verifie ensuite, par bloc()."""
    exige(len(c) >= 137, 'bloc court'); t = c[9:137]; h = H(b'NOVBIT-BLOCK-HEADER-V1' + t); bits, = struct.unpack('<I', t[BITS:BITS + 4]); x = cible(bits)
    exige(x <= cible(LIMITE) and int.from_bytes(h, 'big') <= x, 'preuve de travail stockee'); return h, t[PREC:PREC + 32], struct.unpack('<Q', t[HAUT:HAUT + 8])[0], 2**256 // (x + 1)
def chaine(d):
    """Lecture du journal chain.dat, memes regles que le noeud : sommes, enchainement, fourche annoncee, et STRICTEMENT plus de travail pour chaque
    reorganisation, sous sa forme ancienne (genre 1) comme sous la nouvelle (genres 4, 2, 3)."""
    exige(len(d) >= 80 and d[:8] == b'NVBNODE1' and d[8:40] == H(lp(b'NOVBIT-NETWORK-ID-V1') + lp(NET)), 'fichier'); sommet = d[40:72]; exige(struct.unpack('<Q', d[72:80])[0] == BASE_H and depart(sommet), 'point de depart'); i, act, att, annonce = 80, [], [], None
    vus = [] # (empreinte, travail cumule) des blocs actifs
    def poser(f, l, reorg):
        k = f - BASE_H; exige(0 <= k <= len(act) and (not reorg or k < len(act)) and l, 'point de fourche'); avant, w = vus[k - 1] if k else (sommet, 0); neufs = []
        for j, c in enumerate(l):
            h, p, n, t = entete(c); exige(p == avant and n == f + 1 + j, 'enchainement stocke'); w += t; avant = h; neufs.append((h, w))
        exige(not reorg or w > vus[-1][1], 'reorganisation sans strictement plus de travail'); act[k:], vus[k:] = l, neufs
    while i < len(d):
        exige(len(d) - i >= 41, 'enregistrement incomplet'); g, l = struct.unpack('<BQ', d[i:i + 9]); borne(g, l); c = d[i + 41:i + 41 + l]; exige(len(c) == l and H(d[i:i + 9] + c) == d[i + 9:i + 41], 'enregistrement'); i += 41 + l
        if g == 0: poser(BASE_H + len(act), [c], False)
        elif g == 2: entete(c); att.append(c) # bloc d'une branche concurrente, sans effet avant l'enregistrement 3
        elif g == 4: exige(l == 8, 'debut de branche'); annonce, att = struct.unpack('<Q', c)[0], [] # une branche abandonnee est oubliee
        elif g == 3:
            exige(l == 44, 'bascule'); f, n = struct.unpack('<QI', c[:12]); exige(annonce in (None, f), 'fourche differente de celle annoncee'); exige(att and n == len(att) and entete(att[-1])[0] == c[12:], 'bascule'); poser(f, att, True); att, annonce = [], None
        else:
            exige(g == 1 and l >= 12, 'genre'); f, n = struct.unpack('<QI', c[:12]); j, v = 12, []
            for _ in range(n): exige(j + 4 <= l, 'reorganisation'); k = struct.unpack('<I', c[j:j + 4])[0]; exige(k <= MAX_BLOC, 'longueur d enregistrement'); exige(j + 4 + k <= l, 'reorganisation'); v.append(c[j + 4:j + 4 + k]); j += 4 + k
            exige(j == l, 'reorganisation'); poser(f, v, True)
    return sommet, act # des blocs en attente a la fin : branche jamais activee
SIGNE = b"NOVBIT-SIGNED-TRANSACTION-V1"
def resume(e):
    a = hashlib.sha256()
    for i in sorted(e.utxo): o, c = e.utxo[i]; a.update(i + o + c + u64(e.nes.get(i, 0)))
    return dict(hauteur=e.h, sommet=e.sommet.hex(), travail=e.travail.to_bytes(40, 'big').hex(), emission=e.emis, utxo=len(e.utxo), connus=len(e.connus), bits=e.bits, utxo_sha256=a.hexdigest(), connus_sha256=H(b''.join(sorted(e.connus))).hex())
if __name__ == '__main__':
    t0 = time.time(); s, act = chaine(open(sys.argv[1], 'rb').read()); e = Etat(s)
    for k, b in enumerate(act):
        try: bloc(b, e)
        except Refus as x: print(f'ORACLE REFUSE le bloc de hauteur {e.h + 1} : {x}'); sys.exit(1)
    v = resume(e); print(json.dumps(v)); print(f'ORACLE : {len(act)} blocs, {len(e.tx)} transactions distinctes, frais {e.frais} ; {time.time() - t0:.0f} s')
    if len(sys.argv) > 2:
        w = json.load(open(sys.argv[2])); ko = [z for z in v if v[z] != w[z]]; print('ACCORD EXACT AVEC LE NOEUD' if not ko else f'DESACCORD : {ko}'); sys.exit(bool(ko))
