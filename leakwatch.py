"""
LeakWatch – détecteur de fuites d'identifiants
==============================================

Analyse des fichiers texte (dumps, logs d'infostealers) ou une page web
(y compris une adresse .onion via Tor) pour repérer les identifiants qui
concernent une liste de domaines à surveiller, puis produit un rapport
classé par gravité.

Principe de sécurité : les mots de passe trouvés ne sont JAMAIS stockés
en clair. Le rapport ne contient qu'une version masquée et une empreinte
(hash SHA-256) qui permet de dédoublonner sans révéler le secret.
"""

import argparse
import csv
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

# --------------------------------------------------------------------------
# 1. Expressions régulières de détection
# --------------------------------------------------------------------------

EMAIL = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"

# « combolist » : email:motdepasse (séparateurs fréquents : ':' ';' '|')
COMBO_RE = re.compile(rf"(?P<email>{EMAIL})\s*[:;|]\s*(?P<pwd>[^\s:;|]+)")

# Bloc typique d'un log d'infostealer :
#   URL: https://vpn.acme.example/login
#   Username: j.dupont@acme.example
#   Password: ********
STEALER_RE = re.compile(
    r"URL:\s*(?P<url>\S+)\s*\n\s*(?:USER(?:NAME)?|LOGIN):\s*(?P<user>\S+)\s*\n\s*PASS(?:WORD)?:\s*(?P<pwd>\S+)",
    re.IGNORECASE,
)

EMAIL_RE = re.compile(EMAIL)

# Sous-domaines qui donnent un accès direct au réseau de l'entreprise :
# une fuite sur ces services est la plus dangereuse.
SENSITIVE_KEYWORDS = ("vpn", "sso", "citrix", "remote", "rdp", "admin", "intranet", "mail", "owa")

SEVERITY_ORDER = {"CRITIQUE": 0, "ÉLEVÉE": 1, "FAIBLE": 2}


# --------------------------------------------------------------------------
# 2. Fonctions utilitaires
# --------------------------------------------------------------------------

def mask_password(pwd: str) -> str:
    """Garde les 2 premiers caractères et remplace le reste par des étoiles."""
    if len(pwd) <= 2:
        return "*" * len(pwd)
    return pwd[:2] + "*" * (len(pwd) - 2)


def hash_password(pwd: str) -> str:
    """Empreinte SHA-256 (tronquée) : permet de comparer sans révéler le mot de passe."""
    return hashlib.sha256(pwd.encode("utf-8")).hexdigest()[:16]


def matching_domain(value: str, watchlist: list[str]) -> str | None:
    """Renvoie le domaine surveillé concerné par un e-mail ou une URL, sinon None."""
    if "@" in value:
        host = value.split("@", 1)[1].lower()
    else:
        host = (urlparse(value).hostname or "").lower()
    for domain in watchlist:
        if host == domain or host.endswith("." + domain):
            return domain
    return None


def line_number(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


# --------------------------------------------------------------------------
# 3. Analyse d'un texte
# --------------------------------------------------------------------------

def analyse_text(text: str, source: str, watchlist: list[str]) -> list[dict]:
    findings = []
    seen_emails = set()  # e-mails déjà signalés avec un mot de passe

    # a) Logs d'infostealers (les plus graves : URL + identifiant + mot de passe)
    for m in STEALER_RE.finditer(text):
        url, user, pwd = m.group("url"), m.group("user"), m.group("pwd")
        domain = matching_domain(url, watchlist) or matching_domain(user, watchlist)
        if not domain:
            continue
        host = (urlparse(url).hostname or "").lower()
        sensitive = any(k in host.split(".")[0] for k in SENSITIVE_KEYWORDS)
        findings.append({
            "gravite": "CRITIQUE" if sensitive else "ÉLEVÉE",
            "type": "log_infostealer",
            "identifiant": user,
            "domaine": domain,
            "url": url,
            "mot_de_passe_masque": mask_password(pwd),
            "empreinte_mdp": hash_password(pwd),
            "source": source,
            "ligne": line_number(text, m.start()),
        })
        seen_emails.add(user.lower())

    # b) Combolists email:motdepasse
    for m in COMBO_RE.finditer(text):
        email, pwd = m.group("email"), m.group("pwd")
        if email.lower() in seen_emails:
            continue
        domain = matching_domain(email, watchlist)
        if not domain:
            continue
        findings.append({
            "gravite": "ÉLEVÉE",
            "type": "combolist",
            "identifiant": email,
            "domaine": domain,
            "url": "",
            "mot_de_passe_masque": mask_password(pwd),
            "empreinte_mdp": hash_password(pwd),
            "source": source,
            "ligne": line_number(text, m.start()),
        })
        seen_emails.add(email.lower())

    # c) E-mails seuls (exposition faible : phishing ciblé possible)
    for m in EMAIL_RE.finditer(text):
        email = m.group(0)
        if email.lower() in seen_emails:
            continue
        domain = matching_domain(email, watchlist)
        if not domain:
            continue
        findings.append({
            "gravite": "FAIBLE",
            "type": "email_expose",
            "identifiant": email,
            "domaine": domain,
            "url": "",
            "mot_de_passe_masque": "",
            "empreinte_mdp": "",
            "source": source,
            "ligne": line_number(text, m.start()),
        })
        seen_emails.add(email.lower())

    return findings


# --------------------------------------------------------------------------
# 4. Collecte des sources
# --------------------------------------------------------------------------

def read_local(path: Path) -> list[tuple[str, str]]:
    """Lit un fichier ou tous les .txt d'un dossier."""
    files = [path] if path.is_file() else sorted(path.rglob("*.txt"))
    return [(str(f), f.read_text(encoding="utf-8", errors="ignore")) for f in files]


def fetch_url(url: str, use_tor: bool) -> tuple[str, str]:
    """Télécharge une page, éventuellement via Tor (proxy SOCKS local sur le port 9050)."""
    import requests  # importé ici pour que l'analyse locale marche sans requests

    proxies = None
    if use_tor:
        # socks5h : la résolution DNS se fait aussi via Tor (indispensable pour les .onion)
        proxies = {"http": "socks5h://127.0.0.1:9050", "https": "socks5h://127.0.0.1:9050"}
        check = requests.get("https://check.torproject.org/api/ip", proxies=proxies, timeout=30).json()
        if not check.get("IsTor"):
            sys.exit("Erreur : le trafic ne passe pas par Tor. Arrêt par sécurité.")
    headers = {"User-Agent": "Mozilla/5.0 (LeakWatch – projet étudiant)"}
    r = requests.get(url, proxies=proxies, headers=headers, timeout=60)
    r.raise_for_status()
    return url, r.text


# --------------------------------------------------------------------------
# 5. Rapport
# --------------------------------------------------------------------------

def write_reports(findings: list[dict], out_prefix: str) -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for f in findings:
        f["detecte_le"] = now
    Path(out_prefix + ".json").write_text(json.dumps(findings, ensure_ascii=False, indent=2), encoding="utf-8")
    if findings:
        with open(out_prefix + ".csv", "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(findings[0].keys()))
            writer.writeheader()
            writer.writerows(findings)


def print_summary(findings: list[dict]) -> None:
    print(f"\n{len(findings)} exposition(s) détectée(s)\n")
    for sev in SEVERITY_ORDER:
        n = sum(1 for f in findings if f["gravite"] == sev)
        print(f"  {sev:<9} {n}")
    print()
    for f in findings:
        extra = f" via {f['url']}" if f["url"] else ""
        mdp = f" | mdp : {f['mot_de_passe_masque']}" if f["mot_de_passe_masque"] else ""
        print(f"[{f['gravite']}] {f['identifiant']}{extra}{mdp}  ({f['source']}, ligne {f['ligne']})")


# --------------------------------------------------------------------------
# 6. Programme principal
# --------------------------------------------------------------------------

def main() -> None:
    p = argparse.ArgumentParser(description="LeakWatch – détection de fuites d'identifiants")
    p.add_argument("--watchlist", required=True, help="fichier contenant un domaine surveillé par ligne")
    p.add_argument("--path", help="fichier ou dossier de fichiers .txt à analyser")
    p.add_argument("--url", help="page à analyser (http, https ou .onion)")
    p.add_argument("--tor", action="store_true", help="passer par Tor (obligatoire pour les .onion)")
    p.add_argument("--out", default="rapport", help="préfixe des fichiers de rapport (défaut : rapport)")
    args = p.parse_args()

    watchlist = [l.strip().lower() for l in Path(args.watchlist).read_text().splitlines()
                 if l.strip() and not l.startswith("#")]

    sources = []
    if args.path:
        sources += read_local(Path(args.path))
    if args.url:
        if ".onion" in args.url and not args.tor:
            sys.exit("Erreur : une adresse .onion nécessite l'option --tor.")
        sources.append(fetch_url(args.url, args.tor))
    if not sources:
        sys.exit("Rien à analyser : indiquez --path et/ou --url.")

    findings = []
    for name, text in sources:
        findings += analyse_text(text, name, watchlist)
    findings.sort(key=lambda f: SEVERITY_ORDER[f["gravite"]])

    print_summary(findings)
    write_reports(findings, args.out)
    print(f"\nRapports enregistrés : {args.out}.json et {args.out}.csv")


if __name__ == "__main__":
    main()
