#!/usr/bin/env python3
# =============================================================================
# OBSOLETE - historical teaching prototype, December 2026. NOT the NOVBIT engine.
# It signs with ECDSA (secp256k1) only: no Ed25519, no ML-DSA-65, NOT quantum-resistant.
# Its monetary rules also differ (halving every 100 blocks). Current code: ../engine
# OBSOLETE - prototype pedagogique historique. Ce n'est PAS le moteur NOVBIT.
# =============================================================================
"""
NOVBIT - une blockchain façon Bitcoin des débuts.
Python 3.8+, aucune bibliothèque à installer.

  python novbit.py demo                         # tout voir en 1 minute, en local
  python novbit.py wallet                       # créer / afficher ton portefeuille
  python novbit.py node --port 5000 --mine      # lancer un nœud qui mine
  python novbit.py node --port 5001 --peer http://localhost:5000 --mine
  python novbit.py balance --node http://localhost:5000
  python novbit.py send <adresse> <montant> --node http://localhost:5000

Ce n'est PAS sécurisé pour de l'argent réel : c'est un outil pédagogique.
"""
import argparse, hashlib, json, os, secrets, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ----------------------------------------------------------------------------
# Paramètres de la monnaie (change-les, c'est TA crypto)
# ----------------------------------------------------------------------------
COIN_NAME        = "NOVBIT"
GENESIS_MESSAGE  = "20/12/2026 - Naissance de NOVBIT"
INITIAL_REWARD   = 50          # récompense par bloc, comme Bitcoin
HALVING_INTERVAL = 100         # la récompense est divisée par 2 tous les N blocs
TARGET_BLOCK_SEC = 10          # temps visé entre deux blocs
ADJUST_INTERVAL  = 10          # on réajuste la difficulté tous les N blocs
START_BITS       = 16          # difficulté de départ (nb de bits à zéro en tête du hash)

def sha256(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()

# ----------------------------------------------------------------------------
# Cryptographie : signatures ECDSA sur la courbe secp256k1 (celle de Bitcoin)
# ----------------------------------------------------------------------------
P  = 2**256 - 2**32 - 977
N  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G  = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def _add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    if a == b: l = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:      l = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (l * l - a[0] - b[0]) % P
    return (x, (l * (a[0] - x) - a[1]) % P)

def _mul(k, pt=G):
    r = None
    while k:
        if k & 1: r = _add(r, pt)
        pt = _add(pt, pt); k >>= 1
    return r

def new_keys():
    priv = secrets.randbelow(N - 1) + 1
    pub = _mul(priv)
    return hex(priv), f"{pub[0]:064x}{pub[1]:064x}"

def address_of(pub_hex: str) -> str:
    return "NOV" + sha256(pub_hex)[:37]

def sign(priv_hex: str, msg: str) -> str:
    z, d = int(sha256(msg), 16), int(priv_hex, 16)
    while True:
        k = secrets.randbelow(N - 1) + 1
        r = _mul(k)[0] % N
        s = pow(k, -1, N) * (z + r * d) % N
        if r and s: return f"{r:064x}{s:064x}"

def verify(pub_hex: str, msg: str, sig_hex: str) -> bool:
    try:
        pub = (int(pub_hex[:64], 16), int(pub_hex[64:], 16))
        r, s = int(sig_hex[:64], 16), int(sig_hex[64:], 16)
        if not (0 < r < N and 0 < s < N): return False
        w = pow(s, -1, N)
        pt = _add(_mul(int(sha256(msg), 16) * w % N), _mul(r * w % N, pub))
        return pt is not None and pt[0] % N == r
    except Exception:
        return False

# ----------------------------------------------------------------------------
# Transactions
# ----------------------------------------------------------------------------
def tx_payload(tx):  # ce qui est signé
    return json.dumps({k: tx[k] for k in ("sender", "to", "amount", "time")}, sort_keys=True)

def tx_id(tx):
    return sha256(tx_payload(tx) + tx.get("sig", ""))

def make_tx(wallet, to, amount):
    tx = {"sender": wallet["public"], "to": to, "amount": amount, "time": time.time()}
    tx["sig"] = sign(wallet["private"], tx_payload(tx))
    return tx

def coinbase(to, amount, height):
    return {"sender": "COINBASE", "to": to, "amount": amount, "time": height, "sig": ""}

# ----------------------------------------------------------------------------
# Blocs et chaîne
# ----------------------------------------------------------------------------
def block_header(b):
    return json.dumps({k: b[k] for k in ("index", "time", "prev", "bits", "nonce", "txs")}, sort_keys=True)

def block_hash(b):
    return sha256(block_header(b))

def meets_target(h, bits):
    return int(h, 16) < 2 ** (256 - bits)

def reward_at(height):
    return INITIAL_REWARD / (2 ** (height // HALVING_INTERVAL))

def genesis():
    b = {"index": 0, "time": 1766188800, "prev": "0" * 64, "bits": 0, "nonce": 0,
         "txs": [], "message": GENESIS_MESSAGE}
    b["prev"] = sha256(GENESIS_MESSAGE)  # le message est gravé dans le bloc 0
    b["hash"] = block_hash(b)
    return b

def next_bits(chain):
    """Ajuste la difficulté pour garder ~TARGET_BLOCK_SEC entre les blocs."""
    tip = chain[-1]
    if len(chain) < ADJUST_INTERVAL + 1 or len(chain) % ADJUST_INTERVAL:
        return tip["bits"] or START_BITS
    took = tip["time"] - chain[-ADJUST_INTERVAL]["time"]
    want = TARGET_BLOCK_SEC * ADJUST_INTERVAL
    if took < want / 2: return tip["bits"] + 1      # trop rapide -> plus dur
    if took > want * 2: return max(1, tip["bits"] - 1)  # trop lent -> plus facile
    return tip["bits"]

def balances(chain):
    bal = {}
    for b in chain:
        for tx in b["txs"]:
            if tx["sender"] != "COINBASE":
                a = address_of(tx["sender"]); bal[a] = bal.get(a, 0) - tx["amount"]
            bal[tx["to"]] = bal.get(tx["to"], 0) + tx["amount"]
    return bal

def check_tx(tx, bal, seen):
    """Vérifie une transaction normale et met à jour bal/seen si elle est valide."""
    if tx_id(tx) in seen: return "transaction déjà incluse"
    if not isinstance(tx.get("amount"), (int, float)) or tx["amount"] <= 0: return "montant invalide"
    if not verify(tx["sender"], tx_payload(tx), tx["sig"]): return "signature invalide"
    a = address_of(tx["sender"])
    if bal.get(a, 0) < tx["amount"]: return "solde insuffisant"
    bal[a] = bal.get(a, 0) - tx["amount"]; bal[tx["to"]] = bal.get(tx["to"], 0) + tx["amount"]
    seen.add(tx_id(tx))
    return None

def valid_chain(chain):
    if not chain or chain[0] != genesis(): return False
    bal, seen = {}, set()
    for i in range(1, len(chain)):
        b, prev = chain[i], chain[i - 1]
        if b["index"] != i or b["prev"] != prev["hash"]: return False
        if b["bits"] != next_bits(chain[:i]): return False
        if b["hash"] != block_hash(b) or not meets_target(b["hash"], b["bits"]): return False
        if b["time"] < prev["time"] - 60 or b["time"] > time.time() + 120: return False
        if not b["txs"] or b["txs"][0]["sender"] != "COINBASE": return False
        cb = b["txs"][0]
        if cb["amount"] != reward_at(i) or cb["time"] != i: return False
        bal[cb["to"]] = bal.get(cb["to"], 0) + cb["amount"]
        for tx in b["txs"][1:]:
            if tx["sender"] == "COINBASE" or check_tx(tx, bal, seen): return False
    return True

def mine_block(chain, mempool, miner_addr, stop=lambda: False):
    """Preuve de travail : on cherche un nonce tel que le hash soit sous la cible."""
    bal, seen = balances(chain), {tx_id(t) for b in chain for t in b["txs"]}
    txs = [coinbase(miner_addr, reward_at(len(chain)), len(chain))]
    for tx in mempool:
        if not check_tx(tx, bal, seen): txs.append(tx)
    b = {"index": len(chain), "time": time.time(), "prev": chain[-1]["hash"],
         "bits": next_bits(chain), "nonce": 0, "txs": txs}
    while True:
        h = block_hash(b)
        if meets_target(h, b["bits"]):
            b["hash"] = h; return b
        b["nonce"] += 1
        if b["nonce"] % 20000 == 0 and stop(): return None

# ----------------------------------------------------------------------------
# Portefeuille
# ----------------------------------------------------------------------------
def load_wallet(path="wallet.json"):
    if os.path.exists(path):
        with open(path) as f: w = json.load(f)
        w["address"] = address_of(w["public"])  # toujours recalculée
        return w
    priv, pub = new_keys()
    w = {"private": priv, "public": pub, "address": address_of(pub)}
    with open(path, "w") as f: json.dump(w, f, indent=2)
    print(f"Nouveau portefeuille créé dans {path} (garde-le secret !)")
    return w

# ----------------------------------------------------------------------------
# Nœud réseau (HTTP tout simple)
# ----------------------------------------------------------------------------
def http(url, data=None):
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r: return json.loads(r.read())

class Node:
    def __init__(self, port, peers, wallet):
        self.me = f"http://localhost:{port}"
        self.chain, self.mempool, self.peers = [genesis()], [], set(peers)
        self.wallet, self.lock, self.changed = wallet, threading.Lock(), False
        self.file = f"chain_{port}.json"   # la chaîne est sauvegardée ici
        if os.path.exists(self.file):
            with open(self.file) as f: saved = json.load(f)
            if valid_chain(saved):
                self.chain = saved
                print(f"Chaîne rechargée depuis {self.file} : {len(saved)-1} blocs")
            else:
                print(f"{self.file} invalide, on repart du bloc genesis")

    def save(self):
        tmp = self.file + ".tmp"
        with open(tmp, "w") as f: json.dump(self.chain, f)
        os.replace(tmp, self.file)

    def broadcast(self, path, data):
        for p in list(self.peers):
            threading.Thread(target=lambda p=p: self._try(p + path, data), daemon=True).start()

    def _try(self, url, data=None):
        try: return http(url, data)
        except Exception: return None

    def sync(self):
        for p in list(self.peers):
            other = self._try(p + "/chain")
            if other: self.offer_chain(other)

    def offer_chain(self, other):
        with self.lock:
            if len(other) > len(self.chain) and valid_chain(other):
                self.chain, self.changed = other, True
                self.save()
                ids = {tx_id(t) for b in other for t in b["txs"]}
                self.mempool = [t for t in self.mempool if tx_id(t) not in ids]
                print(f"[sync] chaîne remplacée, hauteur {len(other)-1}")
                return True
        return False

    def add_block(self, b, source=None):
        with self.lock:
            if b["index"] == len(self.chain) and valid_chain(self.chain + [b]):
                self.chain.append(b); self.changed = True
                self.save()
                ids = {tx_id(t) for t in b["txs"]}
                self.mempool = [t for t in self.mempool if tx_id(t) not in ids]
                ok = True
            else: ok = False
        if ok: self.broadcast("/block", b)
        elif b["index"] >= len(self.chain) and source:  # on est en retard : on récupère tout
            other = self._try(source + "/chain")
            if other: self.offer_chain(other)
        return ok

    def add_tx(self, tx):
        with self.lock:
            bal, seen = balances(self.chain), {tx_id(t) for b in self.chain for t in b["txs"]}
            for t in self.mempool: check_tx(t, bal, seen)
            err = check_tx(tx, bal, seen)
            if not err: self.mempool.append(tx)
        if not err: self.broadcast("/tx", tx)
        return err

    def miner(self):
        while True:
            with self.lock:
                chain, pool, self.changed = list(self.chain), list(self.mempool), False
            b = mine_block(chain, pool, self.wallet["address"], stop=lambda: self.changed)
            if b and self.add_block(b):
                print(f"[mine] bloc #{b['index']} trouvé ! +{b['txs'][0]['amount']} {COIN_NAME} "
                      f"(difficulté {b['bits']} bits, nonce {b['nonce']})")

    def serve(self, port, mine):
        node = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def reply(self, obj, code=200):
                body = json.dumps(obj).encode()
                self.send_response(code); self.send_header("Content-Type", "application/json")
                self.end_headers(); self.wfile.write(body)
            def do_GET(self):
                if self.path == "/chain": return self.reply(node.chain)
                if self.path.startswith("/balance/"):
                    return self.reply({"balance": balances(node.chain).get(self.path[9:], 0)})
                if self.path == "/info":
                    return self.reply({"coin": COIN_NAME, "height": len(node.chain) - 1,
                                       "peers": sorted(node.peers), "mempool": len(node.mempool)})
                self.reply({"error": "inconnu"}, 404)
            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path == "/tx":
                    err = node.add_tx(data); return self.reply({"ok": not err, "error": err})
                if self.path == "/block":
                    src = data.pop("_from", None)
                    return self.reply({"ok": node.add_block(data, src)})
                if self.path == "/peers":
                    if data["url"] != node.me: node.peers.add(data["url"])
                    return self.reply({"peers": sorted(node.peers)})
                self.reply({"error": "inconnu"}, 404)

        for p in list(self.peers): self._try(p + "/peers", {"url": self.me})
        self.sync()
        threading.Thread(target=lambda: [time.sleep(15) or self.sync() for _ in iter(int, 1)],
                         daemon=True).start()
        if mine: threading.Thread(target=self.miner, daemon=True).start()
        print(f"{COIN_NAME} : nœud sur {self.me} | adresse de minage {self.wallet['address']}")
        ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()

# ----------------------------------------------------------------------------
# Démo locale : tout le cycle de vie d'une crypto en une minute
# ----------------------------------------------------------------------------
def demo():
    global START_BITS
    START_BITS = 12  # plus facile pour que la démo aille vite
    alice = dict(zip(("private", "public"), new_keys())); alice["address"] = address_of(alice["public"])
    bob   = dict(zip(("private", "public"), new_keys()));   bob["address"] = address_of(bob["public"])
    chain = [genesis()]
    print(f"=== {COIN_NAME} ===\nBloc genesis : « {GENESIS_MESSAGE} »\nhash {chain[0]['hash'][:20]}...\n")
    print(f"Alice : {alice['address']}\nBob   : {bob['address']}\n")

    for _ in range(3):
        t = time.time(); b = mine_block(chain, [], alice["address"]); chain.append(b)
        print(f"Alice mine le bloc #{b['index']} en {time.time()-t:.2f}s (nonce {b['nonce']}, "
              f"hash {b['hash'][:16]}...) -> +{b['txs'][0]['amount']}")

    tx = make_tx(alice, bob["address"], 30)
    print(f"\nAlice signe un paiement de 30 {COIN_NAME} vers Bob")
    chain.append(mine_block(chain, [tx], alice["address"]))
    print(f"Le bloc #{len(chain)-1} l'inclut.  Soldes : {fmt(balances(chain), alice, bob)}")

    fake = make_tx(bob, alice["address"], 1000)
    print(f"\nBob tente d'envoyer 1000 alors qu'il a 30 -> {check_tx(fake, balances(chain), set())}")
    forged = dict(make_tx(alice, bob["address"], 5)); forged["amount"] = 500
    print(f"Quelqu'un modifie une transaction signée -> {check_tx(forged, balances(chain), set())}")

    print(f"\nChaîne valide ? {valid_chain(chain)}")
    chain[2]["txs"][0]["amount"] = 1_000_000
    print(f"On truque le bloc #2 pour se donner 1 000 000... chaîne valide ? {valid_chain(chain)}")
    print("-> Modifier un bloc casse son hash et tous les suivants : c'est ça, une blockchain.")

def fmt(bal, a, b):
    return f"Alice {bal.get(a['address'], 0)} | Bob {bal.get(b['address'], 0)}"

# ----------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description=f"{COIN_NAME} - mini-blockchain pédagogique")
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("demo")
    w = sp.add_parser("wallet"); w.add_argument("--file", default="wallet.json")
    n = sp.add_parser("node"); n.add_argument("--port", type=int, default=5000)
    n.add_argument("--peer", action="append", default=[]); n.add_argument("--mine", action="store_true")
    n.add_argument("--wallet", default="wallet.json")
    b = sp.add_parser("balance"); b.add_argument("address", nargs="?")
    b.add_argument("--node", default="http://localhost:5000"); b.add_argument("--wallet", default="wallet.json")
    s = sp.add_parser("send"); s.add_argument("to"); s.add_argument("amount", type=float)
    s.add_argument("--node", default="http://localhost:5000"); s.add_argument("--wallet", default="wallet.json")
    a = ap.parse_args()

    if a.cmd == "demo": demo()
    elif a.cmd == "wallet":
        w = load_wallet(a.file); print(f"Ton adresse : {w['address']}")
    elif a.cmd == "node": Node(a.port, a.peer, load_wallet(a.wallet)).serve(a.port, a.mine)
    elif a.cmd == "balance":
        addr = a.address or load_wallet(a.wallet)["address"]
        print(f"{addr} : {http(f'{a.node}/balance/{addr}')['balance']} {COIN_NAME}")
    elif a.cmd == "send":
        r = http(f"{a.node}/tx", make_tx(load_wallet(a.wallet), a.to, a.amount))
        print("Transaction envoyée, elle sera dans le prochain bloc." if r["ok"] else f"Refusée : {r['error']}")

if __name__ == "__main__":
    main()
