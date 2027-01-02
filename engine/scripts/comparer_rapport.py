#!/usr/bin/env python3
"""B-05 : comparaison STRICTE du rapport du noeud Rust avec les valeurs attendues.
Meme liste de champs, ni plus ni moins, aucun en double ; chaque valeur est comparee telle qu'elle est ecrite : 1, 1.0 et "1" sont trois valeurs differentes.
Usage : comparer_rapport.py <rapport.json> <ATTENDU.json>        code 0 seulement si tout est identique"""
import json, re, sys
def lire(texte):
    """Objet plat -> [(champ, valeur telle qu'ecrite)]. Refuse tout ce qui n'est pas un seul objet JSON plat et complet."""
    texte = texte.strip(); json.loads(texte, parse_constant=lambda c: sys.exit('valeur interdite ' + c)); v, i = [], 1
    if texte[:1] != '{' or texte[-1:] != '}': raise ValueError('pas un objet')
    m = re.compile(r'\s*"([^"\\]+)"\s*:\s*("[^"\\]*"|-?[0-9][0-9.eE+-]*|true|false|null)\s*(,|\}$)')
    while i < len(texte):
        k = m.match(texte, i)
        if not k: raise ValueError(f'illisible a la position {i}')
        v.append((k[1], k[2])); i = k.end()
        if k[3] == '}' and i != len(texte): raise ValueError('suite inattendue')
    return v
def comparer(rapport, attendu):
    ko = []; v = lire(rapport); noms = [k for k, _ in v]; r = dict(v); a = attendu['rapport_rust']; libres = attendu['champs_variables']
    ko += [f'champ en double : {k}' for k in sorted({k for k in noms if noms.count(k) > 1})]; ko += [f'champ manquant : {k}' for k in [*a, *libres] if k not in r]; ko += [f'champ inattendu : {k}' for k in r if k not in a and k not in libres]
    ko += [f'{k} : obtenu {r[k]}, attendu {a[k]}' for k in a if k in r and r[k] != a[k]]; ko += [f'{k} : nombre positif attendu, obtenu {r[k]}' for k in libres if k in r and not re.fullmatch(r'[0-9]+(\.[0-9]+)?', r[k])]
    return ko
if __name__ == '__main__':
    A = json.load(open(sys.argv[2], encoding='utf-8'))
    try: ko = comparer(open(sys.argv[1], encoding='utf-8').read(), A)
    except ValueError as e: ko = [f'rapport incomplet ou illisible : {e}']
    print('\n'.join(ko) if ko else f"RAPPORT IDENTIQUE : {len(A['rapport_rust'])} champs compares, {len(A['champs_variables'])} champ variable present"); sys.exit(bool(ko))
