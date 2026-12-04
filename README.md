# LeakWatch – détecteur de fuites d'identifiants

Petit outil en Python qui recherche, dans des fichiers ou des pages web (y compris des adresses `.onion` via Tor), les identifiants qui concernent une liste de domaines à surveiller. Il classe les expositions par gravité et produit un rapport JSON et CSV.

C'est une version simplifiée de ce que font les solutions de surveillance du dark web : repérer les fuites **avant** qu'un attaquant ne les utilise.

## Ce que l'outil détecte

| Type | Exemple | Gravité |
|---|---|---|
| Log d'infostealer sur un service d'accès (VPN, SSO, messagerie…) | `URL: https://vpn.acme.example` + identifiant + mot de passe | CRITIQUE |
| Log d'infostealer sur un autre service | `URL: https://shop.acme.example` + identifiant + mot de passe | ÉLEVÉE |
| Combolist `email:motdepasse` | `alice@acme.example:Soleil2024!` | ÉLEVÉE |
| Adresse e-mail seule | `rh@acme.example` | FAIBLE |

## Choix de sécurité

- **Aucun mot de passe n'est stocké en clair** : le rapport contient une version masquée (`So*********`) et une empreinte SHA-256 tronquée, qui permet de dédoublonner sans révéler le secret.
- **Vérification Tor** : avec `--tor`, l'outil vérifie que le trafic passe bien par Tor avant toute requête, et s'arrête sinon.
- **Les données d'exemple sont fictives** et utilisent des domaines `.example`, réservés aux tests.

## Installation

```bash
pip install -r requirements.txt
```

## Utilisation

Analyser les données d'exemple :

```bash
python leakwatch.py --watchlist sample_data/watchlist.txt --path sample_data
```

Analyser une page via Tor (Tor doit tourner en local sur le port 9050) :

```bash
python leakwatch.py --watchlist sample_data/watchlist.txt --url http://adresse.onion --tor
```

Lancer les tests :

```bash
python -m pytest
```

## Cadre éthique

Cet outil est un projet d'apprentissage. Il ne doit être utilisé que sur des sources légales et sur des domaines pour lesquels on est autorisé à surveiller les fuites. Il ne télécharge ni n'achète aucune donnée volée.

## Pistes d'amélioration

- Explorer plusieurs pages à la suite (crawler) en suivant les liens d'un site
- Comparer deux rapports pour n'alerter que sur les **nouvelles** fuites
- Envoyer une alerte (e-mail, webhook) pour les expositions critiques
- Stocker l'historique dans une base SQLite
- Détecter d'autres secrets : clés d'API, jetons d'accès, numéros de carte (avec vérification de Luhn)
