#!/usr/bin/env python3
"""guard — admin de la base du serveur de licence (autorité centrale).

À exécuter LÀ OÙ VIT LA BASE (dans le pod serveur : `kubectl exec ... -- python
/app/admin.py ...`). Opère directement sur le fichier SQLite partagé avec server.py.

Commandes :
  register  --nonce N --customer C --valid-until YYYY-MM-DD
  extend    --nonce N --valid-until YYYY-MM-DD      (prolonge/raccourcit)
  revoke    --nonce N
  unrevoke  --nonce N
  delete    --nonce N
  list

La licence (fichier signé) est émise à part avec sign_license.py ; ici on
n'enregistre QUE son nonce et sa validité côté serveur. Une licence dont le
nonce n'est pas enregistré est refusée par le serveur.
"""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from datetime import datetime, timezone

DB_PATH = os.environ.get("GUARD_LS_DB", "/data/licenses.db")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS licenses("
        "nonce TEXT PRIMARY KEY, customer TEXT, valid_until TEXT, "
        "revoked INTEGER DEFAULT 0, registered_at TEXT)")
    conn.commit()
    return conn


def _check_date(value: str) -> str:
    try:
        datetime.fromisoformat(value).date()
    except ValueError:
        sys.exit(f"date invalide (attendu YYYY-MM-DD) : {value!r}")
    return value


def cmd_register(a: argparse.Namespace) -> None:
    _check_date(a.valid_until)
    conn = connect()
    exists = conn.execute("SELECT 1 FROM licenses WHERE nonce=?", (a.nonce,)).fetchone()
    if exists:
        sys.exit(f"nonce déjà enregistré : {a.nonce} (utiliser extend/revoke)")
    conn.execute(
        "INSERT INTO licenses(nonce, customer, valid_until, revoked, registered_at) "
        "VALUES(?,?,?,0,?)",
        (a.nonce, a.customer, a.valid_until, datetime.now(timezone.utc).isoformat()))
    conn.commit()
    conn.close()
    print(f"OK — licence enregistrée : {a.customer} valable jusqu'au {a.valid_until}")


def cmd_extend(a: argparse.Namespace) -> None:
    _check_date(a.valid_until)
    conn = connect()
    cur = conn.execute("UPDATE licenses SET valid_until=? WHERE nonce=?",
                       (a.valid_until, a.nonce))
    conn.commit()
    conn.close()
    if cur.rowcount == 0:
        sys.exit(f"nonce inconnu : {a.nonce}")
    print(f"OK — validité portée au {a.valid_until}")


def _set_revoked(nonce: str, value: int) -> None:
    conn = connect()
    cur = conn.execute("UPDATE licenses SET revoked=? WHERE nonce=?", (value, nonce))
    conn.commit()
    conn.close()
    if cur.rowcount == 0:
        sys.exit(f"nonce inconnu : {nonce}")
    print("OK — licence " + ("révoquée" if value else "réactivée"))


def cmd_revoke(a: argparse.Namespace) -> None:
    _set_revoked(a.nonce, 1)


def cmd_unrevoke(a: argparse.Namespace) -> None:
    _set_revoked(a.nonce, 0)


def cmd_delete(a: argparse.Namespace) -> None:
    conn = connect()
    cur = conn.execute("DELETE FROM licenses WHERE nonce=?", (a.nonce,))
    conn.commit()
    conn.close()
    if cur.rowcount == 0:
        sys.exit(f"nonce inconnu : {a.nonce}")
    print("OK — licence supprimée")


def cmd_list(_a: argparse.Namespace) -> None:
    conn = connect()
    rows = conn.execute(
        "SELECT nonce, customer, valid_until, revoked, registered_at "
        "FROM licenses ORDER BY registered_at").fetchall()
    conn.close()
    if not rows:
        print("(aucune licence enregistrée)")
        return
    today = datetime.now(timezone.utc).date()
    print(f"{'NONCE':<34} {'CLIENT':<18} {'VALABLE_JUSQU':<12} ÉTAT")
    for nonce, customer, valid_until, revoked, _reg in rows:
        if revoked:
            state = "RÉVOQUÉE"
        else:
            try:
                state = "EXPIRÉE" if datetime.fromisoformat(str(valid_until)).date() < today else "active"
            except ValueError:
                state = "date?!"
        print(f"{nonce:<34} {str(customer):<18} {str(valid_until):<12} {state}")


def main() -> int:
    parser = argparse.ArgumentParser(description="admin du serveur de licence guard")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("register", help="enregistrer une licence (nonce + validité)")
    p.add_argument("--nonce", required=True)
    p.add_argument("--customer", required=True)
    p.add_argument("--valid-until", required=True, help="YYYY-MM-DD (fin d'abonnement)")
    p.set_defaults(func=cmd_register)

    p = sub.add_parser("extend", help="changer la date de fin d'abonnement")
    p.add_argument("--nonce", required=True)
    p.add_argument("--valid-until", required=True, help="YYYY-MM-DD")
    p.set_defaults(func=cmd_extend)

    p = sub.add_parser("revoke", help="révoquer une licence")
    p.add_argument("--nonce", required=True)
    p.set_defaults(func=cmd_revoke)

    p = sub.add_parser("unrevoke", help="réactiver une licence révoquée")
    p.add_argument("--nonce", required=True)
    p.set_defaults(func=cmd_unrevoke)

    p = sub.add_parser("delete", help="supprimer une licence de la base")
    p.add_argument("--nonce", required=True)
    p.set_defaults(func=cmd_delete)

    p = sub.add_parser("list", help="lister les licences")
    p.set_defaults(func=cmd_list)

    args = parser.parse_args()
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
