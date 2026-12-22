#!/usr/bin/env python3
"""
guard – point d'entrée : choisit le ou les scanners à lancer.

Usage :
  guard <produit> [options du scanner]        un seul produit, toutes ses options
  guard <p1>,<p2> [options communes]          plusieurs produits
  guard all [options communes]                tous les produits
  guard list                                  liste des produits disponibles

Produits : docker, kubernetes (alias k8s), openshift (alias ocp), helm, argocd (alias argo),
           terraform (alias tf), alloy (alias promtail), ansible,
           azure-pipelines (alias azure, azp, azure-devops), circleci (alias circle, cci),
           elastic (alias elk, elasticsearch, kibana, logstash), fluxcd (alias flux),
           github-actions (alias gha, github), gitlab-ci (alias gitlab, glc),
           grafana, harness, jenkins (alias jnk, jenkinsfile), loki,
           prometheus (alias prom, alertmanager), spinnaker (alias spin),
           travis-ci (alias travis, trv).
Sans produit, le scanner docker est lancé (compatibilité).

Options communes (plusieurs produits / all) :
  --path CHEMIN         dossier à analyser (Dockerfiles, manifests, charts, code Terraform,
                       configuration Alloy, projets Ansible, pipelines) – répétable
  --files-only          n'analyser que les fichiers (ni démon Docker, ni cluster)
  --include-system      kubernetes / openshift / helm / argocd : inclure les namespaces système
  --min-severity NIV    INFO | LOW | MEDIUM | HIGH | CRITICAL (défaut LOW)
  --fail-on NIV         code retour 1 si un problème >= NIV est trouvé
  --json FICHIER        rapport JSON fusionné (champ "product" ajouté)
  --no-color

Le démon Docker et le cluster Kubernetes sont audités automatiquement s'ils sont
joignables ; sinon seuls les fichiers (--path) sont analysés pour ce produit.
Terraform, Ansible, Azure Pipelines, CircleCI, GitHub Actions, GitLab CI, Jenkins et Travis CI n'analysent que des fichiers : ils sont ignorés sans --path.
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
# Compteur de quota hors-ligne : fichier persistant (par défaut sur le volume de
# rapports). Doit survivre entre deux exécutions pour que le quota ait un sens.
QUOTA_STATE_PATH = os.environ.get("GUARD_QUOTA_STATE", "/reports/.guard-quota.json")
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


def _verify_signed(token: dict, signature: bytes) -> None:
    """Vérifie une signature Ed25519 (licence ou jeton de run) avec la clé
    publique embarquée. Lève LicenseError si elle est invalide."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(_b64decode(EMBEDDED_PUBKEY)).verify(
            signature, _canonical(token))
    except (InvalidSignature, ValueError) as exc:
        raise LicenseError("signature invalide (contenu falsifié ou non émis "
                           "par l'éditeur).") from exc


def _online_authorize(doc: dict, license_obj: dict, uid: str | None) -> None:
    """Mode « online » : demande au serveur de l'éditeur un jeton d'exécution
    (le serveur fait autorité sur la validité : abonnement en jours + révocation).

    - abonnement expiré / licence révoquée / non enregistrée : le serveur répond
      par une erreur → refus ;
    - serveur injoignable : selon `on_unreachable` (« offline » = repli autorisé
      puisque la licence hors-ligne a déjà été validée, « deny » = refus).

    En mode multi-produits / all, seul le processus parent appelle le serveur
    (GUARD_MULTI non défini) ; les relances par produit ne redemandent pas de
    jeton.
    """
    import urllib.error
    import urllib.request

    server = str(license_obj.get("server", "")).rstrip("/")
    if not server:
        raise LicenseError("licence en mode « online » sans URL de serveur "
                           "(champ « server »).")
    on_unreachable = license_obj.get("on_unreachable", "offline")
    payload = json.dumps({"license": doc, "cluster": uid}).encode("utf-8")
    req = urllib.request.Request(server + "/authorize", data=payload,
                                 headers={"Content-Type": "application/json"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:  # réponse explicite (quota, révocation)
        try:
            msg = json.loads(exc.read().decode("utf-8")).get("error", exc.reason)
        except (ValueError, OSError):
            msg = exc.reason
        raise LicenseError(f"activation refusée par le serveur : {msg}") from exc
    except (urllib.error.URLError, OSError) as exc:
        if on_unreachable == "deny":
            raise LicenseError(
                f"serveur de licence injoignable ({server}) et politique "
                "« deny » : démarrage refusé.") from exc
        print(f"[licence] serveur injoignable ({server}) — repli hors-ligne autorisé",
              file=sys.stderr, flush=True)
        return

    # Jeton de run signé par l'éditeur : signature + expiration (15 min)
    try:
        token, sig = body["token"], _b64decode(body["signature"])
    except (KeyError, TypeError) as exc:
        raise LicenseError("réponse du serveur de licence mal formée.") from exc
    _verify_signed(token, sig)
    if datetime.now(timezone.utc) > _parse_ts(token["exp"]):
        raise LicenseError("jeton d'exécution expiré (horloge décalée ?).")
    remaining = token.get("remaining")
    if remaining is not None:
        print(f"[licence] exécution autorisée en ligne — {remaining} jour(s) "
              "de validité restant(s)", flush=True)


def _offline_quota_consume(license_obj: dict, uid: str | None, quota: int) -> None:
    """Mode hors-ligne avec quota : décompte local des exécutions du jour.

    Le compteur vit sur le client (fichier persistant QUOTA_STATE_PATH), à la
    différence du mode online où un serveur de confiance tient le compte. Il
    protège contre un usage trop fréquent, pas contre un client malveillant (qui
    pourrait effacer le fichier) : c'est le compromis assumé d'une licence air-gap.

    La clé combine le nonce de la licence et l'UID du cluster : changer de licence
    ou de cluster repart d'un compteur neuf. Seul le parent appelle cette fonction
    (GUARD_MULTI non défini), donc « all » ne consomme qu'un crédit.
    """
    key = f"{license_obj.get('nonce', '?')}:{uid or '_'}"
    today = datetime.now(timezone.utc).date().isoformat()
    try:
        with open(QUOTA_STATE_PATH, encoding="utf-8") as fh:
            state = json.load(fh)
        if not isinstance(state, dict):
            state = {}
    except (OSError, ValueError):
        state = {}

    entry = state.get(key) or {}
    count = entry.get("count", 0) if entry.get("date") == today else 0
    if count >= quota:
        raise LicenseError(
            f"quota journalier de la licence atteint ({quota}/{quota} aujourd'hui). "
            "Réessayez demain, ou demandez un quota plus élevé à l'éditeur.")

    state[key] = {"date": today, "count": count + 1}
    try:
        os.makedirs(os.path.dirname(QUOTA_STATE_PATH) or ".", exist_ok=True)
        tmp = f"{QUOTA_STATE_PATH}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        os.replace(tmp, QUOTA_STATE_PATH)
    except OSError as exc:
        # Sans stockage persistant inscriptible, le quota ne peut pas être garanti.
        # On prévient mais on ne bloque pas l'audit (fail-open volontaire).
        print(f"[licence] quota non décompté — stockage non inscriptible ({exc}). "
              f"Montez un volume persistant sur {os.path.dirname(QUOTA_STATE_PATH)}.",
              file=sys.stderr, flush=True)
        return
    print(f"[licence] exécution {count + 1}/{quota} aujourd'hui (quota hors-ligne)",
          flush=True)


def verify_license() -> dict | None:
    """Vérifie la licence. Lève LicenseError si invalide.

    Étapes : signature Ed25519 → expiration → périmètre (UID du cluster) →
    (optionnel) activation en ligne + quota. Renvoie le contenu de la licence
    (pour affichage), ou None si la vérification est désactivée (build sans clé).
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

    # 4. Vérifier le périmètre (verrou au cluster) et, si besoin, préparer
    #    l'UID pour l'activation en ligne. On n'interroge le cluster que si
    #    c'est nécessaire (évite un appel kubectl inutile en air-gap pur).
    clusters = license_obj.get("clusters", "*")
    mode_online = license_obj.get("mode") == "online"
    is_parent = not os.environ.get("GUARD_MULTI")
    online = mode_online and is_parent
    quota = license_obj.get("daily_quota")
    # Offline + quota : décompte local (le mode online, lui, délègue le quota au serveur).
    offline_quota = (not mode_online) and bool(quota) and is_parent
    uid = _cluster_uid() if (clusters != "*" or online or offline_quota) else None
    if clusters != "*":
        allowed = set(clusters if isinstance(clusters, list) else [clusters])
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

    # 5. Contrôle d'exécution. En multi-produits / all, seul le parent le fait.
    #    - online  : jeton d'exécution auprès du serveur (jours + révocation) ;
    #    - offline avec quota : décompte d'un crédit du compteur journalier local.
    if online:
        _online_authorize(doc, license_obj, uid)
    elif offline_quota:
        _offline_quota_consume(license_obj, uid, int(quota))

    return license_obj


def enforce_license() -> None:
    """Point de contrôle : affiche un bandeau ou refuse de démarrer."""
    try:
        info = verify_license()
    except LicenseError as exc:
        print(f"\n[LICENCE] Démarrage refusé : {exc}", file=sys.stderr)
        sys.exit(3)
    if info is not None and not os.environ.get("GUARD_MULTI"):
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
    "alloy": {"script": "alloy.py", "skip_live": "--skip-cluster", "cluster": True,
              "label": "Grafana Alloy (collecte des logs et métriques)"},
    "ansible": {"script": "ansible.py", "skip_live": None,
                "label": "Ansible (playbooks, rôles, inventaires, ansible.cfg)"},
    "azure-pipelines": {"script": "azure-pipelines.py", "skip_live": None,
                        "label": "Azure Pipelines (azure-pipelines.yml, modèles, étapes, agents)"},
    "circleci": {"script": "circleci.py", "skip_live": None,
                 "label": "CircleCI (.circleci/config.yml, orbs, jobs, workflows)"},
    "elastic": {"script": "elastic.py", "skip_live": "--skip-cluster", "cluster": True,
                "label": "Elastic (Elasticsearch, Kibana, Logstash, Beats)"},
    "fluxcd": {"script": "fluxcd.py", "skip_live": "--skip-cluster", "cluster": True,
               "label": "Flux CD (sources, Kustomizations, HelmReleases, installation)"},
    "github-actions": {"script": "github-actions.py", "skip_live": None,
                       "label": "GitHub Actions (workflows, actions)"},
    "gitlab-ci": {"script": "gitlab-ci.py", "skip_live": None,
                  "label": "GitLab CI (pipelines, include, composants)"},
    "grafana": {"script": "grafana.py", "skip_live": "--skip-cluster", "cluster": True,
                "label": "Grafana (tableaux de bord, sources de données)"},
    "harness": {"script": "harness.py", "skip_live": "--skip-cluster", "cluster": True,
                "label": "Harness (pipelines, connecteurs, déclencheurs, delegate)"},
    "jenkins": {"script": "jenkins.py", "skip_live": None,
                "label": "Jenkins (Jenkinsfile, configuration JCasC, plugins, version)"},
    "loki": {"script": "loki.py", "skip_live": "--skip-cluster", "cluster": True,
             "label": "Loki (stockage des logs)"},
    "prometheus": {"script": "prometheus.py", "skip_live": "--skip-cluster", "cluster": True,
                   "label": "Prometheus et Alertmanager (métriques, alertes)"},
    "spinnaker": {"script": "spinnaker.py", "skip_live": "--skip-cluster", "cluster": True,
                  "label": "Spinnaker (installation, configuration, pipelines)"},
    "travis-ci": {"script": "travis-ci.py", "skip_live": None,
                  "label": "Travis CI (.travis.yml, imports, déploiements)"},
}
ALIASES = {"k8s": "kubernetes", "argo": "argocd", "argo-cd": "argocd", "tf": "terraform",
           "ocp": "openshift", "okd": "openshift", "promtail": "alloy",
           "azure": "azure-pipelines", "azp": "azure-pipelines", "azure-devops": "azure-pipelines",
           "circle": "circleci", "cci": "circleci",
           "elk": "elastic", "elasticsearch": "elastic", "kibana": "elastic", "logstash": "elastic",
           "flux": "fluxcd",
           "gha": "github-actions", "github": "github-actions",
           "gitlab": "gitlab-ci", "glc": "gitlab-ci", "gitlabci": "gitlab-ci",
           "jnk": "jenkins", "jenkinsfile": "jenkins",
           "prom": "prometheus", "alertmanager": "prometheus",
           "spin": "spinnaker",
           "travis": "travis-ci", "trv": "travis-ci"}
SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def resolve(name: str) -> str | None:
    name = name.strip().lower()
    name = ALIASES.get(name, name)
    return name if name in PRODUCTS else None


# Chemin du binaire lancé, mémorisé avant que run_single ne réécrive sys.argv.
_SELF_BINARY = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else "/app/guard"


def _self_cmd() -> list[str]:
    """Commande pour relancer guard lui-même sur un seul produit (mode plusieurs produits).

    Sous Nuitka (image de production), le binaire compilé EST l'exécutable : sys.executable
    le désigne. En développement, on relance l'interpréteur sur ce fichier. Dans les deux
    cas, aucun script .py n'est lancé directement : la licence ne peut pas être contournée.
    """
    if "__compiled__" in globals():  # défini par Nuitka
        # sys.executable vaut <dist>/python sous Nuitka standalone (fichier inexistant) :
        # on relance le binaire réellement exécuté (argv[0] mémorisé au démarrage).
        return [_SELF_BINARY]
    return [sys.executable, os.path.abspath(__file__)]


def _import_scanner(product: str):
    """Importe le module d'un scanner.

    Les fichiers à tiret (azure-pipelines.py…) ne sont pas des noms de module valides
    pour Nuitka : l'image de production les compile sous le nom à tiret bas
    (azure_pipelines), qu'on essaie en premier ; en développement, le fichier .py à
    tiret reste importable tel quel.
    """
    import importlib
    if SCRIPTS not in sys.path:
        sys.path.insert(0, SCRIPTS)
    name = PRODUCTS[product]["script"][:-3]  # "docker.py" -> "docker"
    if "-" in name:
        try:
            return importlib.import_module(name.replace("-", "_"))
        except ModuleNotFoundError:
            pass
    return importlib.import_module(name)


def run_single(product: str, args: list[str]) -> int:
    """Un seul produit : import du module scanner en mémoire, puis main().

    Pas de runpy ni de chemin .py : le binaire de production ne contient aucun script.
    Le code retour du scanner est propagé (--fail-on fonctionne sur un produit seul).
    """
    scanner = _import_scanner(product)
    sys.argv = [product, *args]
    try:
        rc = scanner.main()
    except SystemExit as exc:  # un scanner peut quitter par sys.exit()
        rc = exc.code
    if rc is None:
        return 0
    return rc if isinstance(rc, int) else 1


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
    print(f"  {'Produit':<15} {'CRIT':>5} {'HIGH':>5} {'MED':>5} {'LOW':>5} {'INFO':>5}  Statut")
    for product, status, findings in summary:
        if findings is None:
            print(f"  {product:<15} {'-':>5} {'-':>5} {'-':>5} {'-':>5} {'-':>5}  {status}")
            continue
        c = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
        print(f"  {product:<15} {c['CRITICAL']:>5} {c['HIGH']:>5} {c['MEDIUM']:>5} {c['LOW']:>5} {c['INFO']:>5}  {status}")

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


SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"


def ensure_incluster_kubeconfig() -> None:
    """Dans un pod sans kubeconfig, écrit un kubeconfig basé sur le ServiceAccount.

    kubectl ne bascule sur la configuration « in-cluster » que si AUCUNE option de
    connexion n'est passée : avec --request-timeout (utilisé par les scanners pour
    échouer vite), il vise localhost:8080. Un kubeconfig explicite lève l'ambiguïté
    pour kubectl comme pour helm. Le jeton est référencé par chemin (tokenFile) :
    sa rotation par le kubelet reste prise en compte.
    """
    host = os.environ.get("KUBERNETES_SERVICE_HOST")
    port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
    token = os.path.join(SA_DIR, "token")
    if not host or os.environ.get("KUBECONFIG") or not os.path.exists(token):
        return
    home = os.environ.get("HOME") or tempfile.gettempdir()
    if os.path.exists(os.path.join(home, ".kube", "config")):
        return  # kubeconfig monté par l'utilisateur : on le respecte
    server = f"https://[{host}]:{port}" if ":" in host else f"https://{host}:{port}"
    cfg = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [{"name": "in-cluster", "cluster": {
            "server": server, "certificate-authority": os.path.join(SA_DIR, "ca.crt")}}],
        "users": [{"name": "serviceaccount", "user": {"tokenFile": token}}],
        "contexts": [{"name": "in-cluster", "context": {"cluster": "in-cluster", "user": "serviceaccount"}}],
        "current-context": "in-cluster",
    }
    try:
        fd, path = tempfile.mkstemp(prefix="guard-kubeconfig-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)  # JSON = YAML valide pour kubectl/helm
    except OSError:
        return  # /tmp non inscriptible : on laisse kubectl tenter sa chance
    os.environ["KUBECONFIG"] = path


def main() -> int:
    args = sys.argv[1:]
    ensure_incluster_kubeconfig()  # avant la licence : elle peut lire l'UID du cluster
    if args and args[0] in ("-h", "--help", "help"):
        print(__doc__.strip())
        return 0
    if args and args[0] == "list":
        for name, info in PRODUCTS.items():
            print(f"  {name:<15} {info['label']}")
        return 0

    enforce_license()  # au-dela d'ici, un scan va demarrer : licence exigee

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
