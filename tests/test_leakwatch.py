import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from leakwatch import analyse_text, mask_password

WATCH = ["acme.example"]

def test_combo_detecte():
    f = analyse_text("x@acme.example:secret", "t", WATCH)
    assert f[0]["type"] == "combolist" and f[0]["gravite"] == "ÉLEVÉE"

def test_mot_de_passe_jamais_en_clair():
    f = analyse_text("x@acme.example:secret", "t", WATCH)
    assert "secret" not in str(f)

def test_vpn_critique():
    log = "URL: https://vpn.acme.example\nUsername: a@acme.example\nPassword: p4ss"
    assert analyse_text(log, "t", WATCH)[0]["gravite"] == "CRITIQUE"

def test_domaine_non_surveille_ignore():
    assert analyse_text("x@autre.example:secret", "t", WATCH) == []

def test_masquage():
    assert mask_password("Soleil") == "So****"
