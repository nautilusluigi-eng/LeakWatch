# Plan de travail (environ 2 heures)

Objectif : comprendre chaque ligne du projet et y ajouter ta propre amélioration, pour pouvoir en parler sereinement en entretien.

## 1. Installer et lancer (15 min)
- Installer Python 3.10 ou plus, puis `pip install -r requirements.txt`
- Lancer l'outil sur `sample_data` et ouvrir `rapport.json` et `rapport.csv`
- Lancer les tests avec `python -m pytest`

## 2. Comprendre le code (45 min)
Lire `leakwatch.py` dans l'ordre des sections :
1. Les expressions régulières : modifier `sample_data/paste_dump.txt` pour voir ce qui est détecté ou non
2. `mask_password` et `hash_password` : pourquoi on ne garde jamais le mot de passe en clair
3. `matching_domain` : pourquoi `vpn.acme.example` correspond à `acme.example`
4. `analyse_text` : pourquoi on traite les logs d'infostealers en premier (pour éviter les doublons)
5. `fetch_url` : le rôle de `socks5h` (la résolution DNS passe aussi par Tor)

Questions à savoir expliquer en entretien :
- Qu'est-ce qu'un infostealer, et pourquoi une fuite sur un VPN est-elle critique ?
- Pourquoi masquer et hacher les mots de passe ?
- Pourquoi `socks5h` plutôt que `socks5` ?

## 3. Ajouter ta propre amélioration (45 min)
Au choix, la plus simple d'abord :
- **Facile** : ajouter un mot-clé sensible (ex. `gitlab`, `jira`) et un test correspondant
- **Moyen** : option `--compare ancien_rapport.json` qui n'affiche que les nouvelles fuites (comparer les couples identifiant + empreinte)
- **Moyen** : détecter les clés d'API (ex. motif `AKIA[0-9A-Z]{16}` pour AWS)

## 4. Publier sur GitHub (15 min)
- Créer un dépôt public `leakwatch`, y pousser le code
- Vérifier que le README s'affiche bien
- Ajouter le lien sur ton CV et ton profil LinkedIn (section « Sélection »)
