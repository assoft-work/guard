#!/usr/bin/env python3
"""
guard – point d'entrée : choisit le ou les scanners à lancer.

Usage :
  guard <produit> [options du scanner]        un seul produit, toutes ses options
  guard <p1>,<p2> [options communes]          plusieurs produits
  guard all [options communes]                tous les produits
  guard list                                  liste des produits disponibles

Produits : docker, kubernetes (alias k8s), openshift (alias ocp), helm, argocd (alias argo),
           terraform (alias tf).
Sans produit, le scanner docker est lancé (compatibilité).

Options communes (plusieurs produits / all) :
  --path CHEMIN         dossier à analyser (Dockerfiles, manifests, charts, code Terraform) – répétable
  --files-only          n'analyser que les fichiers (ni démon Docker, ni cluster)
  --include-system      kubernetes / openshift / helm / argocd : inclure les namespaces système
  --min-severity NIV    INFO | LOW | MEDIUM | HIGH | CRITICAL (défaut LOW)
  --fail-on NIV         code retour 1 si un problème >= NIV est trouvé
  --json FICHIER        rapport JSON fusionné (champ "product" ajouté)
  --no-color

Le démon Docker et le cluster Kubernetes sont audités automatiquement s'ils sont
joignables ; sinon seuls les fichiers (--path) sont analysés pour ce produit.
Terraform n'analyse que des fichiers : il est ignoré sans --path.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scripts")

# ---------------------------------------------------------------------------
# Vérification de licence (hors-ligne, air-gap)
# ---------------------------------------------------------------------------
# Clé PUBLIQUE de l'éditeur, encodée en base64 (32 octets Ed25519 bruts).
# La clé PRIVÉE correspondante ne quitte jamais le poste de l'éditeur.
#
# En PRODUCTION, le build remplace la valeur de _BAKED_PUBKEY par la vraie clé
# (Dockerfile.prod) : elle est alors COMPILÉE EN DUR par Nuitka et ne peut pas
# être surchargée — un client ne peut donc pas désactiver le contrôle avec
# « -e GUARD_LICENSE_PUBKEY= ». La variable d'environnement n'est consultée que
# si aucune clé n'est compilée (pratique pour les tests en développement).
# Vide partout => vérification désactivée (build de développement).
_BAKED_PUBKEY = ""  # @@PUBKEY@@ (remplacé au build de production — ne pas renommer ce marqueur)
EMBEDDED_PUBKEY = _BAKED_PUBKEY or os.environ.get("GUARD_LICENSE_PUBKEY", "")
LICENSE_PATH = os.environ.get("GUARD_LICENSE", "/license.json")
# Tolérance d'horloge : une licence émise "dans le futur" de moins de 24 h
# reste acceptée (décalages de fuseau / NTP).
CLOCK_SKEW_SECONDS = 24 * 3600


class LicenseError(Exception):
    """Licence absente, illisible, falsifiée, expirée ou hors périmètre."""


def _b64decode(value: str) -> bytes:
    return base64.b64decode(value.strip() + "=" * (-len(value.strip()) % 4))


def _canonical(license_obj: dict) -> bytes:
    """Forme canonique signée : JSON trié, compact, UTF-8.

    L'outil de signature de l'éditeur DOIT produire exactement cette forme,
    sinon la signature ne sera jamais valide.
    """
    return json.dumps(license_obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _parse_ts(value: str) -> datetime:
    """Lit un horodatage ISO 8601 (avec ou sans 'Z') en UTC."""
    ts = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def _cluster_uid() -> str | None:
    """UID du namespace kube-system : identifiant stable et unique du cluster.

    Sert de verrou matériel (node-locking). Renvoie None si le cluster n'est
    pas joignable (ex. analyse de fichiers seule)."""
    if not shutil.which("kubectl"):
        return None
    try:
        p = subprocess.run(
            ["kubectl", "get", "namespace", "kube-system", "-o",
             "jsonpath={.metadata.uid}"],
            capture_output=True, text=True, timeout=15)
        uid = p.stdout.strip()
        return uid or None
    except (OSError, subprocess.TimeoutExpired):
        return None


def verify_license() -> dict | None:
    """Vérifie la licence hors-ligne. Lève LicenseError si invalide.

    Étapes : signature Ed25519 → expiration → périmètre (UID du cluster).
    Renvoie le contenu de la licence (pour affichage), ou None si la
    vérification est désactivée (build sans clé publique).
    """
    if not EMBEDDED_PUBKEY:
        # Build de développement : aucune clé embarquée, on ne bloque pas.
        return None

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )
    except ImportError as exc:  # dépendance manquante dans l'image
        raise LicenseError(
            "le module 'cryptography' est requis pour vérifier la licence "
            "(ajoutez-le à l'image)."
        ) from exc

    # 1. Lire le fichier de licence
    if not os.path.exists(LICENSE_PATH):
        raise LicenseError(
            f"licence introuvable ({LICENSE_PATH}). Montez votre fichier :\n"
            f"  docker run ... -v /chemin/guard-license.json:{LICENSE_PATH}:ro ...")
    try:
        with open(LICENSE_PATH, encoding="utf-8") as fh:
            doc = json.load(fh)
        license_obj = doc["license"]
        signature = _b64decode(doc["signature"])
    except (OSError, ValueError, KeyError) as exc:
        raise LicenseError(f"fichier de licence illisible ou mal formé : {exc}") from exc

    # 2. Vérifier la signature (authenticité + intégrité)
    try:
        pubkey = Ed25519PublicKey.from_public_bytes(_b64decode(EMBEDDED_PUBKEY))
        pubkey.verify(signature, _canonical(license_obj))
    except (InvalidSignature, ValueError) as exc:
        raise LicenseError("signature de licence invalide (fichier falsifié "
                           "ou non émis par l'éditeur).") from exc

    # 3. Vérifier l'expiration et la date d'émission
    now = datetime.now(timezone.utc)
    try:
        expires_at = _parse_ts(license_obj["expires_at"])
        issued_at = _parse_ts(license_obj["issued_at"])
    except (KeyError, ValueError) as exc:
        raise LicenseError(f"dates de licence invalides : {exc}") from exc
    if now > expires_at:
        raise LicenseError(
            f"licence expirée le {expires_at.date()}. Contactez l'éditeur "
            "pour un renouvellement.")
    if (issued_at - now).total_seconds() > CLOCK_SKEW_SECONDS:
        raise LicenseError(
            "licence émise dans le futur : horloge du système probablement "
            "incorrecte.")

    # 4. Vérifier le périmètre (verrou au cluster)
    clusters = license_obj.get("clusters", "*")
    if clusters != "*":
        allowed = set(clusters if isinstance(clusters, list) else [clusters])
        uid = _cluster_uid()
        if uid is None:
            # Cluster injoignable : on ne peut pas prouver le périmètre.
            # Autorisé uniquement pour l'analyse de fichiers.
            raise LicenseError(
                "licence restreinte à des clusters précis mais aucun cluster "
                "joignable pour le vérifier. Montez un kubeconfig valide.")
        if uid not in allowed:
            raise LicenseError(
                "ce cluster n'est pas couvert par la licence "
                f"(UID kube-system {uid}). Contactez l'éditeur.")

    return license_obj


def enforce_license() -> None:
    """Point de contrôle : affiche un bandeau ou refuse de démarrer."""
    try:
        info = verify_license()
    except LicenseError as exc:
        print(f"\n[LICENCE] Démarrage refusé : {exc}", file=sys.stderr)
        sys.exit(3)
    if info is not None:
        exp = _parse_ts(info["expires_at"]).date()
        who = info.get("customer", "?")
        plan = info.get("plan", "?")
        print(f"[licence] {who} — plan {plan} — valable jusqu'au {exp}", flush=True)

PRODUCTS = {
    "docker": {"script": "docker.py", "skip_live": "--skip-runtime",
               "label": "Docker (Dockerfiles, démon, conteneurs, images)"},
    "kubernetes": {"script": "kubernetes.py", "skip_live": "--skip-cluster", "cluster": True,
                   "label": "Kubernetes (manifests, charts Helm rendus, cluster)"},
    "openshift": {"script": "openshift.py", "skip_live": "--skip-cluster", "cluster": True,
                  "label": "OpenShift (SCC, Routes, OAuth, configuration du cluster, builds)"},
    "helm": {"script": "helm.py", "skip_live": "--skip-cluster", "cluster": True,
             "label": "Helm (charts, releases installées et leurs objets)"},
    "argocd": {"script": "argocd.py", "skip_live": "--skip-cluster", "cluster": True,
               "label": "Argo CD (installation, projets, applications, dépôts)"},
    "terraform": {"script": "terraform.py", "skip_live": None,
                  "label": "Terraform (code IaC, variables, état, plans JSON)"},
}
ALIASES = {"k8s": "kubernetes", "argo": "argocd", "argo-cd": "argocd", "tf": "terraform",
           "ocp": "openshift", "okd": "openshift"}
SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def resolve(name: str) -> str | None:
    name = name.strip().lower()
    name = ALIASES.get(name, name)
    return name if name in PRODUCTS else None


def _self_cmd() -> list[str]:
    """Commande pour relancer guard lui-même (un produit à la fois).

    Sous Nuitka (image de production), le binaire compilé EST l'exécutable :
    sys.executable le désigne. En développement, on relance l'interpréteur
    sur ce fichier. Dans les deux cas il n'y a aucun script .py à lancer
    directement : le passage par la licence ne peut pas être contourné.
    """
    if "__compiled__" in globals():  # défini par Nuitka
        return [sys.executable]
    return [sys.executable, os.path.abspath(__file__)]


def run_single(product: str, args: list[str]) -> int:
    """Un seul produit : import du module scanner en mémoire, puis main().

    On n'exécute pas un fichier .py (pas de runpy / pas de chemin lançable) :
    le scanner est importé comme module et son main() est appelé. Le code
    retour est propagé pour que --fail-on fonctionne aussi sur un produit seul.
    """
    import importlib
    if SCRIPTS not in sys.path:
        sys.path.insert(0, SCRIPTS)
    module_name = PRODUCTS[product]["script"][:-3]  # "docker.py" -> "docker"
    scanner = importlib.import_module(module_name)
    sys.argv = [product, *args]
    return scanner.main()


def live_available(product: str) -> bool:
    """Le démon Docker / le cluster sont-ils joignables ?"""
    try:
        if product == "docker":
            if not shutil.which("docker"):
                return False
            p = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                               capture_output=True, text=True, timeout=15)
            return p.returncode == 0 and bool(p.stdout.strip())
        if PRODUCTS[product].get("cluster"):
            if not shutil.which("kubectl"):
                return False
            if os.environ.get("KUBERNETES_SERVICE_HOST"):  # exécution dans un pod
                return True
            p = subprocess.run(["kubectl", "config", "current-context"], capture_output=True, text=True, timeout=15)
            return p.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False
    return False


def run_many(products: list[str], argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="guard " + ",".join(products), add_help=True,
                                 description="Lance plusieurs scanners guard avec des options communes.")
    ap.add_argument("--path", action="append", default=[])
    ap.add_argument("--files-only", action="store_true")
    ap.add_argument("--include-system", action="store_true",
                    help="Kubernetes / Helm : inclure kube-system, kube-public, kube-node-lease")
    ap.add_argument("--min-severity", default="LOW", choices=SEVERITIES)
    ap.add_argument("--fail-on", choices=SEVERITIES)
    ap.add_argument("--json", metavar="FICHIER")
    ap.add_argument("--no-color", action="store_true")
    opts = ap.parse_args(argv)

    merged, summary, exit_code = [], [], 0
    tmpdir = tempfile.mkdtemp(prefix="guard-")
    for product in products:
        info = PRODUCTS[product]
        print(f"\n{'#' * 70}\n# {info['label']}\n{'#' * 70}", flush=True)

        files_only_product = info["skip_live"] is None  # ex. terraform : uniquement des fichiers
        live = not files_only_product and not opts.files_only and live_available(product)
        if not live and not opts.path:
            reason = ("analyse de fichiers uniquement" if files_only_product
                      else "--files-only" if opts.files_only else "démon/cluster injoignable")
            print(f"[!] Ignoré : {reason} et aucun --path fourni.", flush=True)
            summary.append((product, "ignoré", None))
            continue

        cmd = _self_cmd() + [product, "--min-severity", opts.min_severity]
        for p in opts.path:
            cmd += ["--path", p]
        if not live and not files_only_product:
            cmd.append(info["skip_live"])
            print(f"[i] {'Fichiers uniquement (--files-only)' if opts.files_only else 'Démon/cluster injoignable : fichiers uniquement'}",
                  flush=True)
        if opts.include_system and info.get("cluster"):
            cmd.append("--include-system")
        if opts.fail_on:
            cmd += ["--fail-on", opts.fail_on]
        if opts.no_color:
            cmd.append("--no-color")
        out_json = os.path.join(tmpdir, f"{product}.json")
        cmd += ["--json", out_json]

        rc = subprocess.run(cmd, env={**os.environ, "PYTHONPATH": SCRIPTS, "GUARD_MULTI": "1"}).returncode
        findings = []
        if os.path.exists(out_json):
            with open(out_json, encoding="utf-8") as fh:
                findings = json.load(fh)
            for f in findings:
                f["product"] = product
            merged += findings
        status = {0: "ok", 1: "seuil --fail-on atteint"}.get(rc, f"erreur (code {rc})")
        summary.append((product, status, findings))
        exit_code = max(exit_code, rc)

    # ---- Synthèse globale ---------------------------------------------------
    print(f"\n{'=' * 70}\nSYNTHÈSE GLOBALE\n{'=' * 70}")
    print(f"  {'Produit':<12} {'CRIT':>5} {'HIGH':>5} {'MED':>5} {'LOW':>5} {'INFO':>5}  Statut")
    for product, status, findings in summary:
        if findings is None:
            print(f"  {product:<12} {'-':>5} {'-':>5} {'-':>5} {'-':>5} {'-':>5}  {status}")
            continue
        c = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
        print(f"  {product:<12} {c['CRITICAL']:>5} {c['HIGH']:>5} {c['MEDIUM']:>5} {c['LOW']:>5} {c['INFO']:>5}  {status}")

    if opts.json:
        try:
            with open(opts.json, "w", encoding="utf-8") as fh:
                json.dump(merged, fh, indent=2, ensure_ascii=False)
            print(f"\nRapport JSON fusionné écrit dans {opts.json}")
        except PermissionError:
            print(f"\nErreur : écriture impossible dans {opts.json} (permission refusée).\n"
                  "Le conteneur tourne en UID 10001 : le dossier monté doit lui être accessible en écriture.\n"
                  "  - Linux/WSL : ajouter  -u \"$(id -u):$(id -g)\"  à docker run (+ --group-add pour docker.sock)\n"
                  "  - ou supprimer un ancien fichier créé par un autre utilisateur (ex. root).", file=sys.stderr)
            exit_code = max(exit_code, 2)
    shutil.rmtree(tmpdir, ignore_errors=True)
    if all(findings is None for _, _, findings in summary):
        print("\nErreur : aucun produit n'a pu être analysé (monter docker.sock / un kubeconfig, ou fournir --path).",
              file=sys.stderr)
        return 2
    return exit_code


def main() -> int:
    args = sys.argv[1:]
    if args and args[0] in ("-h", "--help", "help"):
        print(__doc__.strip())
        return 0
    if args and args[0] == "list":
        for name, info in PRODUCTS.items():
            print(f"  {name:<12} {info['label']}")
        return 0

    enforce_license()  # au-delà d'ici, un scan va démarrer : licence exigée

    if not args or args[0].startswith("-"):
        return run_single("docker", args)  # compatibilité : docker par défaut

    selector, rest = args[0], args[1:]
    if selector.lower() == "all":
        products = list(PRODUCTS)
    else:
        products, unknown = [], []
        for name in selector.split(","):
            p = resolve(name)
            (products if p else unknown).append(p or name)
        if unknown:
            print(f"Erreur : produit(s) inconnu(s) : {', '.join(unknown)}. "
                  f"Disponibles : {', '.join(PRODUCTS)}, all.", file=sys.stderr)
            return 2
        products = list(dict.fromkeys(products))

    if len(products) == 1 and selector.lower() != "all":
        return run_single(products[0], rest)
    return run_many(products, rest)


if __name__ == "__main__":
    sys.exit(main())
