#!/usr/bin/env python3
"""
Outil de signature de licences guard — USAGE ÉDITEUR UNIQUEMENT.

⚠️  Ce fichier et la clé privée qu'il manipule NE DOIVENT JAMAIS entrer dans
    l'image guard distribuée aux clients. Gardez-les hors du contexte de build
    (voir .dockerignore). Seule la clé PUBLIQUE est embarquée dans l'image.

Dépendance : cryptography  (pip install cryptography)

Sous-commandes :
  keygen   génère une paire de clés Ed25519 ; affiche la clé publique à embarquer
  issue    émet et signe une licence (guard-license.json)
  verify   vérifie une licence avec la clé publique (contrôle avant envoi)
  inspect  affiche le contenu d'une licence sans la vérifier

Exemples :
  python tools/sign_license.py keygen --out-private editeur.key
  python tools/sign_license.py issue --key editeur.key \\
      --customer "ACME Corp" --plan enterprise --days 365 \\
      --clusters a1b2c3d4-...,e5f6... --out guard-license.json
  python tools/sign_license.py verify guard-license.json --pubkey <base64>
"""
from __future__ import annotations

import argparse
import base64
import json
import secrets
import sys
from datetime import datetime, timedelta, timezone

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey,
    )
except ImportError:
    sys.exit("Erreur : installez la dépendance « cryptography » "
             "(pip install cryptography).")


# --- doit rester IDENTIQUE à entrypoint._canonical côté guard ---------------
def canonical(license_obj: dict) -> bytes:
    """Forme canonique signée : JSON trié, compact, UTF-8."""
    return json.dumps(license_obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def unb64(value: str) -> bytes:
    value = value.strip()
    return base64.b64decode(value + "=" * (-len(value) % 4))


def load_private(path: str) -> Ed25519PrivateKey:
    with open(path, encoding="utf-8") as fh:
        return Ed25519PrivateKey.from_private_bytes(unb64(fh.read()))


# --- sous-commandes ---------------------------------------------------------
def cmd_keygen(a: argparse.Namespace) -> int:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_b64 = b64(priv.private_bytes_raw())
    pub_b64 = b64(pub.public_bytes_raw())
    with open(a.out_private, "w", encoding="utf-8") as fh:
        fh.write(priv_b64 + "\n")
    try:  # durcir les permissions quand l'OS le permet (POSIX)
        import os
        os.chmod(a.out_private, 0o600)
    except OSError:
        pass
    print(f"Clé privée écrite dans {a.out_private} (À GARDER SECRÈTE).")
    print("\nClé publique à embarquer dans l'image guard")
    print("(variable GUARD_LICENSE_PUBKEY ou en dur dans entrypoint.py) :\n")
    print(f"  {pub_b64}\n")
    return 0


def cmd_issue(a: argparse.Namespace) -> int:
    priv = load_private(a.key)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    clusters: str | list[str]
    if a.clusters in (None, "*"):
        clusters = "*"
    else:
        clusters = [c.strip() for c in a.clusters.split(",") if c.strip()]

    license_obj = {
        "customer": a.customer,
        "plan": a.plan,
        "clusters": clusters,
        "issued_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(days=a.days)).isoformat().replace("+00:00", "Z"),
        "nonce": secrets.token_hex(8),
    }
    # Mode « online » (optionnel) : activation + quota auprès du serveur éditeur.
    # Sans --mode online, la licence reste 100 % hors-ligne (air-gap).
    if a.mode == "online":
        if not a.server:
            sys.exit("Erreur : --server est requis avec --mode online.")
        license_obj["mode"] = "online"
        license_obj["server"] = a.server.rstrip("/")
        license_obj["daily_quota"] = a.daily_quota
        license_obj["on_unreachable"] = a.on_unreachable
    # Mode hors-ligne : un quota > 0 est décompté localement par guard
    # (compteur journalier). 0 = illimité (champ omis).
    elif a.daily_quota and a.daily_quota > 0:
        license_obj["daily_quota"] = a.daily_quota

    signature = b64(priv.sign(canonical(license_obj)))
    doc = {"license": license_obj, "signature": signature}
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

    print(f"Licence émise : {a.out}")
    print(f"  client   : {license_obj['customer']}")
    print(f"  plan     : {license_obj['plan']}")
    print(f"  clusters : {clusters if clusters == '*' else len(clusters)} "
          f"{'(illimité)' if clusters == '*' else 'autorisé(s)'}")
    print(f"  valable  : {license_obj['issued_at']} → {license_obj['expires_at']}")
    if a.mode == "online":
        print(f"  mode     : online (serveur {license_obj['server']}, "
              f"quota {license_obj['daily_quota']}/j, "
              f"injoignable → {license_obj['on_unreachable']})")
    else:
        q = license_obj.get("daily_quota")
        print(f"  mode     : offline (quota {q}/j)" if q else "  mode     : offline (illimité)")
    return 0


def cmd_verify(a: argparse.Namespace) -> int:
    with open(a.file, encoding="utf-8") as fh:
        doc = json.load(fh)
    pub = Ed25519PublicKey.from_public_bytes(unb64(a.pubkey))
    try:
        pub.verify(unb64(doc["signature"]), canonical(doc["license"]))
    except InvalidSignature:
        print("INVALIDE : signature incorrecte.")
        return 1
    exp = datetime.fromisoformat(doc["license"]["expires_at"].replace("Z", "+00:00"))
    expired = datetime.now(timezone.utc) > exp
    print(f"VALIDE (signature OK){' — mais EXPIRÉE' if expired else ''}.")
    return 1 if expired else 0


def cmd_inspect(a: argparse.Namespace) -> int:
    with open(a.file, encoding="utf-8") as fh:
        print(json.dumps(json.load(fh)["license"], indent=2, ensure_ascii=False))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="sign_license.py",
                                 description="Signature de licences guard (éditeur).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("keygen", help="générer une paire de clés Ed25519")
    g.add_argument("--out-private", default="editeur.key",
                   help="fichier de la clé privée (défaut : editeur.key)")
    g.set_defaults(func=cmd_keygen)

    i = sub.add_parser("issue", help="émettre et signer une licence")
    i.add_argument("--key", required=True, help="fichier de la clé privée")
    i.add_argument("--customer", required=True, help="nom du client")
    i.add_argument("--plan", default="enterprise", help="nom du plan")
    i.add_argument("--days", type=int, default=365, help="durée de validité en jours")
    i.add_argument("--clusters", default="*",
                   help="UID(s) kube-system autorisés, séparés par des virgules "
                        "(défaut « * » = illimité)")
    i.add_argument("--out", default="guard-license.json", help="fichier de sortie")
    i.add_argument("--mode", choices=["offline", "online"], default="offline",
                   help="offline (défaut, air-gap) ou online (activation + quota)")
    i.add_argument("--server", help="URL du serveur de licence (mode online)")
    i.add_argument("--daily-quota", type=int, default=5,
                   help="exécutions autorisées par 24 h (online : imposé par le serveur ; "
                        "offline : décompté localement par guard ; 0 = illimité ; défaut 5)")
    i.add_argument("--on-unreachable", choices=["offline", "deny"], default="offline",
                   help="serveur injoignable : offline = repli autorisé, deny = refus")
    i.set_defaults(func=cmd_issue)

    v = sub.add_parser("verify", help="vérifier une licence avec la clé publique")
    v.add_argument("file")
    v.add_argument("--pubkey", required=True, help="clé publique base64")
    v.set_defaults(func=cmd_verify)

    s = sub.add_parser("inspect", help="afficher le contenu d'une licence")
    s.add_argument("file")
    s.set_defaults(func=cmd_inspect)

    a = ap.parse_args()
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
