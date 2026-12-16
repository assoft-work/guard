#!/usr/bin/env python3
"""
Serveur de licence guard — USAGE ÉDITEUR UNIQUEMENT (mode « online »).

⚠️  Nécessite la clé PRIVÉE de l'éditeur : à héberger sur VOTRE infrastructure,
    jamais dans l'image guard. Les clients connectés contactent ce serveur à
    chaque exécution pour obtenir un jeton d'exécution (valide 15 min) et faire
    décompter un crédit de leur quota journalier. Les clients air-gapped
    utilisent des licences « offline » et ne touchent jamais ce serveur.

Implémentation de référence : http.server + sqlite3 (aucune dépendance au-delà
de « cryptography »). Pour la production, placez-la derrière un reverse proxy
TLS et remplacez éventuellement SQLite par une base partagée.

Dépendance : cryptography. Réutilise tools/sign_license.py (même dossier).

Exemple :
  python tools/license_server.py --key editeur.key --port 8080
  # endpoints : POST /authorize , GET /health
"""
from __future__ import annotations

import argparse
import json
import secrets
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

# Réutilise les helpers de l'outil de signature (même forme canonique que guard)
import sign_license as sl

TOKEN_TTL_MINUTES = 15
QUOTA_WINDOW_HOURS = 24


def now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


class Store:
    """Compteur d'exécutions (fenêtre glissante de 24 h) par (client, cluster)."""

    def __init__(self, path: str):
        self.db = sqlite3.connect(path)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS usage "
            "(customer TEXT, cluster TEXT, ts TEXT)")
        self.db.commit()

    def count_recent(self, customer: str, cluster: str) -> int:
        since = iso(now_utc() - timedelta(hours=QUOTA_WINDOW_HOURS))
        cur = self.db.execute(
            "SELECT COUNT(*) FROM usage WHERE customer=? AND cluster=? AND ts>?",
            (customer, cluster, since))
        return cur.fetchone()[0]

    def record(self, customer: str, cluster: str) -> None:
        self.db.execute("INSERT INTO usage VALUES (?,?,?)",
                        (customer, cluster, iso(now_utc())))
        self.db.commit()


class Handler(BaseHTTPRequestHandler):
    # injectés par make_server
    priv = None
    store: Store = None

    def _send(self, code: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):  # journalisation concise
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def do_GET(self):
        if self.path == "/health":
            return self._send(200, {"ok": True})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/authorize":
            return self._send(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            doc = req["license"]
            license_obj = doc["license"]
        except (ValueError, KeyError, TypeError):
            return self._send(400, {"error": "requête mal formée"})

        # 1. Authenticité de la licence présentée (signée par nous)
        try:
            self.priv.public_key().verify(
                sl.unb64(doc["signature"]), sl.canonical(license_obj))
        except Exception:
            return self._send(400, {"error": "licence non reconnue (signature)"})

        # 2. Expiration
        try:
            exp = datetime.fromisoformat(
                license_obj["expires_at"].replace("Z", "+00:00"))
        except (KeyError, ValueError):
            return self._send(400, {"error": "licence sans date d'expiration valide"})
        if now_utc() > exp:
            return self._send(403, {"error": "licence expirée"})

        # 3. Quota journalier par (client, cluster)
        customer = str(license_obj.get("customer", "?"))
        cluster = str(req.get("cluster") or "sans-cluster")
        quota = int(license_obj.get("daily_quota", 5))
        used = self.store.count_recent(customer, cluster)
        if used >= quota:
            return self._send(429, {
                "error": f"quota journalier atteint ({used}/{quota})",
                "remaining": 0})
        self.store.record(customer, cluster)
        remaining = quota - (used + 1)

        # 4. Jeton d'exécution signé (valide 15 min)
        token = {
            "customer": customer,
            "cluster": cluster,
            "exp": iso(now_utc() + timedelta(minutes=TOKEN_TTL_MINUTES)),
            "remaining": remaining,
            "nonce": secrets.token_hex(8),
        }
        signature = sl.b64(self.priv.sign(sl.canonical(token)))
        self._send(200, {"token": token, "signature": signature})


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Serveur de licence guard (mode online, éditeur).")
    ap.add_argument("--key", required=True, help="fichier de la clé privée Ed25519")
    ap.add_argument("--db", default="license_quota.db", help="base SQLite du quota")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()

    Handler.priv = sl.load_private(a.key)
    Handler.store = Store(a.db)
    srv = HTTPServer((a.host, a.port), Handler)
    print(f"Serveur de licence sur http://{a.host}:{a.port} "
          f"(quota {QUOTA_WINDOW_HOURS} h, jeton {TOKEN_TTL_MINUTES} min, db {a.db})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
