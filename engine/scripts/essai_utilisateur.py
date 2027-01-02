#!/usr/bin/env python3
"""Parcours complet d'un utilisateur, avec les vrais programmes : noeud, mineur, deux portefeuilles.
Usage : essai_utilisateur.py <dossier des programmes> <dossier neuf> [prefixe, ex. wine] [suffixe, ex. .exe]"""
import json, os, re, signal, subprocess, sys, time
B, W = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]); PRE = sys.argv[3].split() if len(sys.argv) > 3 else []; EXE = sys.argv[4] if len(sys.argv) > 4 else ''; os.mkdir(W); os.chdir(W); M = 'un mot de passe de laboratoire\n'; env = {**os.environ, 'WINEDEBUG': '-all'}; n = 0
P = lambda x: PRE + [f'{B}/novbit_{x}{EXE}']
def pf(*a, entree=M, ok=True):
    r = subprocess.run(P('portefeuille') + list(a) + ['password=stdin', 'yes'], input=entree, capture_output=True, text=True, env=env, timeout=120); assert (r.returncode == 0) == ok, (a, r.returncode, r.stdout[-600:], r.stderr[-600:]); return (r.stdout + r.stderr).replace('\r', '')
import signal; signal.signal(signal.SIGTERM, lambda *_: sys.exit(1)); import atexit; vivants = []; atexit.register(lambda: [p.kill() for p in vivants])
def noeud():
    p = subprocess.Popen(P('node01') + ['run', 'N', '127.0.0.1:7601', '3000', 'clock=lab'], stdout=open('noeud.txt', 'a'), stderr=subprocess.STDOUT, env=env); vivants.append(p); t = time.time()
    while True:
        try: pf('balance', 'alice.nov', 'N') if os.path.exists('alice.nov') else open('N/access.txt'); return p
        except (AssertionError, OSError): assert time.time() - t < 90, open('noeud.txt').read()[-500:]; time.sleep(0.5)
def miner(adr, k): r = subprocess.run(P('mineur') + ['mine', 'N', adr, f'blocks={k}', 'threads=2'], capture_output=True, text=True, env=env, timeout=600); assert r.returncode == 0 and r.stdout.count(' FOUND ') == k, r.stdout[-500:] + r.stderr[-500:]
val = lambda t, k: re.search(rf'^{k} (.*)$', t, re.M).group(1); solde = lambda f: '\n'.join(l for l in pf('balance', f, 'N').splitlines() if not l.startswith('Searching ')) # cette ligne n'apparait qu'a la premiere recherche apres une restauration
def dit(x):
    global n; n += 1; print(f'{n:2} {x}', flush=True)
subprocess.run(P('node01') + ['init', 'N'], check=True, capture_output=True, env=env); a = val(pf('create', 'alice.nov'), 'ADDRESS'); b = val(pf('create', 'bob.nov'), 'ADDRESS'); dit('deux portefeuilles crees')
assert 'already exists' in pf('create', 'alice.nov', ok=False); assert 'wrong password' in pf('address', 'alice.nov', entree='mauvais mot de passe\n', ok=False); pf('check', b); dit('fichier existant protege, mauvais mot de passe refuse')
x = list(b); x[20] = 'q' if x[20] != 'q' else 'p'; assert 'typing error' in pf('check', ''.join(x), ok=False); p = noeud(); r = subprocess.run(P('mineur') + ['mine', 'N', ''.join(x), 'blocks=1'], capture_output=True, text=True, env=env); assert r.returncode == 1; dit('adresse avec une faute refusee par le portefeuille et par le mineur')
miner(a, 102); s = solde('alice.nov'); assert (val(s, 'AVAILABLE'), val(s, 'IMMATURE REWARDS')) == ('150.00000000', '4950.00000000'), s; dit('102 blocs mines par le vrai mineur ; 3 recompenses depensables, 99 en attente de maturite')
assert 'not enough' in pf('send', 'alice.nov', 'N', b, '150', ok=False); pf('send', 'alice.nov', 'N', ''.join(x), '1', ok=False); pf('send', 'alice.nov', 'N', b, '1e3', ok=False); dit('depassement, mauvaise adresse et montant mal ecrit refuses, rien envoye')
t = pf('send', 'alice.nov', 'N', b, '62.5'); assert 'accepted by the node' in t, t; f = val(t, 'FEE   ').split()[0]; s = solde('bob.nov'); assert val(s, 'NOT YET MINED') == '62.50000000' and val(s, 'AVAILABLE') == '0.00000000'; miner(b, 1); assert val(solde('bob.nov'), 'AVAILABLE') == '62.50000000'; dit(f'62.5 NVB envoyes, mines, recus ; frais {f}')
assert re.search('confirmed 1 time', pf('follow', 'alice.nov', 'N')); s = solde('alice.nov'); assert float(val(s, 'AVAILABLE')) == round(150 + 50 - 62.5 - float(f), 8), s; dit('confirmation suivie ; monnaie rendue exacte')
p.kill(); p.wait(); [subprocess.run(['pkill', '-f', 'novbit_node01.*7601'])] ; time.sleep(1); t = pf('send', 'bob.nov', 'N', a, '10', ok=False); p = noeud(); t = pf('send', 'bob.nov', 'N', a, '10'); assert 'accepted' in t; p.kill(); p.wait(); subprocess.run(['pkill', '-f', 'novbit_node01.*7601']); time.sleep(1); p = noeud(); assert 'waiting for a block' in pf('follow', 'bob.nov', 'N'); dit('noeud tue juste apres l envoi : le paiement attend toujours apres le redemarrage')
p.kill(); p.wait(); subprocess.run(['pkill', '-f', 'novbit_node01.*7601']); time.sleep(1); os.remove('N/mempool.dat'); p = noeud(); assert 'accepted by the node' in pf('follow', 'bob.nov', 'N'); miner(b, 1); dit('mempool detruit : `follow` propose le paiement de nouveau, il est mine')
sv = pf('backup', 'alice.nov').strip().splitlines()[-1]; avant = solde('alice.nov'); os.rename('alice.nov', 'perdu.nov'); assert 'typing error' in pf('restore', 'alice.nov', entree=M + sv[:-1] + ('q' if sv[-1] != 'q' else 'p') + '\n', ok=False); pf('restore', 'alice.nov', entree=M + sv + '\n'); assert solde('alice.nov') == avant; dit('portefeuille perdu puis restaure depuis le texte : meme solde')
q = pf('address', 'alice.nov', 'new').strip().splitlines()[-1]; assert q != a; pf('send', 'bob.nov', 'N', q, '1'); miner(b, 1); assert solde('alice.nov') != avant; dit('nouvelle adresse apres restauration : paiement recu')
p.kill(); p.wait(); subprocess.run(['pkill', '-f', 'novbit_node01.*7601']); time.sleep(1); v = json.loads(subprocess.run(P('node01') + ['report', 'N'], capture_output=True, text=True, env=env, check=True).stdout.splitlines()[-1]); assert v['emission'] == (4650 + 50 * v['blocs']) * 10**8
g = sv.encode(); assert not any(g in open(os.path.join(d, z), 'rb').read() for d, _, fs in os.walk('.') for z in fs); dit(f"rejeu complet : {v['blocs']} blocs, emission exacte ; graine absente de tous les fichiers"); print('PARCOURS UTILISATEUR REUSSI')
