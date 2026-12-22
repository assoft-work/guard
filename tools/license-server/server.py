#!/usr/bin/env python3
"""guard — serveur de licence (mode online : autorité centrale « jours + révocation »).

⚠️  USAGE ÉDITEUR. Ce service détient la clé PRIVÉE de l'éditeur (il signe les
    jetons d'exécution). À héberger côté éditeur. Pour un homelab où l'on est son
    propre éditeur, le faire tourner sur le cluster audité est acceptable ; ce ne
    le serait pas pour de vrais clients.

Modèle : le fichier de licence (signé) porte l'identité ; le SERVEUR est l'autorité
sur la validité. Une licence est acceptée seulement si son nonce est enregistré,
non révoqué, et si sa date de fin d'abonnement (côté serveur) n'est pas dépassée.
Une licence inconnue est refusée. On peut donc prolonger/annuler un abonnement
sans réémettre le fichier de licence.

Protocole (voir entrypoint._online_authorize côté guard) :
  POST /authorize  {"license": <doc signé>, "cluster": "<uid|null>"}
      -> 200 {"token": {...,"exp":"...Z","remaining":<jours>}, "signature":"<b64>"}
      -> 4xx {"error": "..."}   (mal formée / signature / inconnue / révoquée / expirée)
  GET  /healthz    -> 200 {"status":"ok"}

Le jeton est signé avec la clé privée éditeur sur la forme canonique (identique à
entrypoint._canonical / sign_license.canonical). guard le vérifie avec la clé
publique embarquée et contrôle « exp ».

Variables d'environnement :
  GUARD_LS_DB         base SQLite          (défaut /data/licenses.db)
  GUARD_LS_KEY        clé privée éditeur   (défaut /keys/editor.key, base64 brut)
  GUARD_LS_PORT       port d'écoute        (défaut 8080)
  GUARD_LS_TOKEN_TTL  durée du jeton (s)   (défaut 900 = 15 min)
"""
from __future__ import annotations

import base64
import json
import os
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DB_PATH = os.environ.get("GUARD_LS_DB", "/data/licenses.db")
KEY_PATH = os.environ.get("GUARD_LS_KEY", "/keys/editor.key")
PORT = int(os.environ.get("GUARD_LS_PORT", "8080"))
TOKEN_TTL = int(os.environ.get("GUARD_LS_TOKEN_TTL", "900"))


# --- doit rester IDENTIQUE à entrypoint._canonical / sign_license.canonical ---
def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def unb64(value: str) -> bytes:
    value = value.strip()
    return base64.b64decode(value + "=" * (-len(value) % 4))


def connect_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS licenses("
        "nonce TEXT PRIMARY KEY, customer TEXT, valid_until TEXT, "
        "revoked INTEGER DEFAULT 0, registered_at TEXT)")
    conn.commit()
    return conn


def load_private_key() -> Ed25519PrivateKey:
    with open(KEY_PATH, encoding="utf-8") as fh:
        return Ed25519PrivateKey.from_private_bytes(unb64(fh.read()))


PRIV = load_private_key()
PUB = PRIV.public_key()


class Handler(BaseHTTPRequestHandler):
    server_version = "guard-license/1.0"

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            try:
                connect_db().close()
                self._send(200, {"status": "ok"})
            except sqlite3.Error as exc:
                self._send(503, {"status": "error", "detail": str(exc)})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path != "/authorize":
            return self._send(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            doc = req["license"]
            license_obj = doc["license"]
            signature = unb64(doc["signature"])
            cluster = req.get("cluster")
        except (ValueError, KeyError, TypeError):
            return self._send(400, {"error": "requête mal formée"})

        # 1. Authenticité : la licence a bien été signée par l'éditeur.
        try:
            PUB.verify(signature, canonical(license_obj))
        except InvalidSignature:
            return self._send(403, {"error": "signature de licence invalide"})

        nonce = license_obj.get("nonce")
        if not nonce:
            return self._send(403, {"error": "licence sans nonce"})

        # 2. Autorité centrale : enregistrée ? révoquée ? abonnement encore valide ?
        conn = connect_db()
        try:
            row = conn.execute(
                "SELECT customer, valid_until, revoked FROM licenses WHERE nonce=?",
                (nonce,)).fetchone()
        finally:
            conn.close()
        if row is None:
            return self._send(403, {"error": "licence non enregistrée auprès du serveur"})
        _customer, valid_until, revoked = row
        if revoked:
            return self._send(403, {"error": "licence révoquée"})
        today = datetime.now(timezone.utc).date()
        try:
            vu = datetime.fromisoformat(str(valid_until)).date()
        except ValueError:
            return self._send(500, {"error": "date de validité serveur invalide"})
        if today > vu:
            return self._send(403, {"error": f"abonnement expiré le {vu}"})

        # 3. Jeton d'exécution signé, valable TOKEN_TTL secondes.
        now = datetime.now(timezone.utc)
        token = {
            "nonce": nonce,
            "cluster": cluster,
            "exp": (now + timedelta(seconds=TOKEN_TTL)).isoformat().replace("+00:00", "Z"),
            "remaining": (vu - today).days,
        }
        self._send(200, {"token": token, "signature": b64(PRIV.sign(canonical(token)))})


def main() -> int:
    connect_db().close()  # crée la base/table au démarrage
    print(f"guard license server — écoute sur 0.0.0.0:{PORT}, base {DB_PATH}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
