#!/usr/bin/env python3
"""Le comparateur strict refuse-t-il vraiment tout ce qu'il doit refuser ? Usage : essai_comparer.py <rapport.json> <ATTENDU.json>"""
import json, re, sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); from comparer_rapport import comparer, lire
R = open(sys.argv[1]).read().strip(); A = json.load(open(sys.argv[2])); ko = 0; n = 0
def juge(x):
    try: return not comparer(x, A)
    except (ValueError, SystemExit): return False
def essai(nom, x, bon=False):
    global ko, n; n += 1; r = juge(x)
    if r != bon: ko += 1; print('DEFAUT', nom)
essai('rapport vrai', R, True); essai('autre duree', re.sub(r'"relecture_s":[0-9.]+', '"relecture_s":1.5', R), True); v = lire(R); refaire = lambda l: '{' + ','.join(f'"{k}":{x}' for k, x in l) + '}'
for i, (k, x) in enumerate(v):
    essai('sans ' + k, refaire(v[:i] + v[i + 1:])); essai('double ' + k, refaire(v + [(k, x)]))
    if k in A['champs_variables']: essai('duree en texte', refaire(v[:i] + [(k, '"1"')] + v[i + 1:])); continue
    y = x.strip('"'); essai('type ' + k, refaire(v[:i] + [(k, y if x[0] == '"' and y.isdigit() else f'"{y}"' if x[0] != '"' else '0')] + v[i + 1:])); z = '"' + ('1' if y[0] == '0' else '0') + y[1:] + '"' if x[0] == '"' else {'true': 'false'}.get(x) or str(int(x) + 1); essai('valeur ' + k, refaire(v[:i] + [(k, z)] + v[i + 1:]))
    if x.isdigit(): essai('decimal ' + k, refaire(v[:i] + [(k, x + '.0')] + v[i + 1:]))
essai('champ ajoute', refaire(v + [('extra', '1')])); essai('vide', ''); essai('objet vide', '{}'); essai('coupe', R[:-20]); essai('deux rapports', R + R); essai('texte en plus', R + ' x'); essai('liste', '[' + R + ']'); essai('casse', R.replace('"hauteur"', '"Hauteur"'))
print(f'{n} rapports essayes, {ko} defauts du comparateur'); sys.exit(bool(ko))
