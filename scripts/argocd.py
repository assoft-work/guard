#!/usr/bin/env python3
"""
argocd.py - Audit des vulnérabilités et mauvaises configurations Argo CD.

Familles de contrôles (liste détaillée : python argocd.py --list-checks) :
  ACD-V  Versions      : CVE connues d'Argo CD (path traversal, contournement d'authentification,
                         fuite de secrets, Redis sans mot de passe...), version non maintenue
  ACD-C  Configuration : authentification désactivée, accès anonyme, admin initial, TLS, RBAC par défaut,
                         secret SSO en clair, terminal web, kustomize sans restriction...
  ACD-E  Exposition    : argocd-server exposé (LoadBalancer / NodePort), Ingress sans TLS,
                         droits des ClusterRoles d'Argo CD
  ACD-P  Projets       : AppProject sans restriction (dépôts, destinations, ressources cluster), jetons
  ACD-A  Applications  : projet default, dépôt non chiffré, secrets dans les valeurs Helm,
                         valueFiles hors du dépôt, namespace système, application dégradée
  ACD-S  Dépôts/clusters : TLS non vérifié, dépôts HTTP (secrets argocd.argoproj.io/secret-type)

Sources analysées :
  --path DOSSIER   manifests YAML : Application, ApplicationSet, AppProject, ConfigMaps argocd-cm,
                   argocd-rbac-cm, argocd-cmd-params-cm, secrets de dépôts/clusters
  cluster          installation Argo CD via kubectl (désactivable avec --skip-cluster)

Droits nécessaires sur le cluster (lecture seule) : applications, applicationsets, appprojects
(argoproj.io), deployments, services, ingresses, clusterroles, et dans le namespace d'Argo CD :
configmaps et secrets (seuls les champs url / insecure / config des secrets sont lus, jamais affichés).

Exemples :
  python argocd.py --path ./gitops --skip-cluster     # manifests GitOps (CI, sans cluster)
  python argocd.py                                    # installation Argo CD du contexte courant
  python argocd.py --list-checks
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import sys
from dataclasses import asdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import kubernetes as k8s  # noqa: E402  (Report, YAML, affichage, détection des secrets)

yaml = k8s.yaml
SEVERITIES, SEV_RANK = k8s.SEVERITIES, k8s.SEV_RANK

# Plus ancienne version mineure encore maintenue par le projet Argo CD (3 mineures supportées ; à mettre à jour)
ARGOCD_MIN_SUPPORTED = (3, 2)

CATALOG = {
    # ---- Versions --------------------------------------------------------
    "ACD-V01": ("HIGH", "version", "Argo CD vulnérable CVE-2022-24348 (path traversal via les valeurs Helm)",
                "Mettre à jour Argo CD (>= 2.1.9 / 2.2.4 / 2.3.0)."),
    "ACD-V02": ("CRITICAL", "version", "Argo CD vulnérable CVE-2022-29165 (contournement d'authentification)",
                "Mettre à jour Argo CD (>= 2.1.15 / 2.2.9 / 2.3.4) ; désactiver l'accès anonyme."),
    "ACD-V03": ("HIGH", "version", "Argo CD vulnérable CVE-2023-40029 (identifiants de clusters exposés)",
                "Mettre à jour Argo CD (>= 2.6.15 / 2.7.14 / 2.8.3)."),
    "ACD-V04": ("CRITICAL", "version", "Argo CD vulnérable CVE-2024-31989 (Redis sans mot de passe -> admin)",
                "Mettre à jour Argo CD (>= 2.8.19 / 2.9.15 / 2.10.10 / 2.11.1)."),
    "ACD-V05": ("CRITICAL", "version", "Argo CD vulnérable CVE-2025-55190 (identifiants de dépôts via jeton de projet)",
                "Mettre à jour Argo CD (>= 2.13.9 / 2.14.16 / 3.0.14 / 3.1.2)."),
    "ACD-V06": ("MEDIUM", "version", "Version d'Argo CD ancienne (probablement plus maintenue)",
                "Mettre à jour vers une version mineure supportée."),
    "ACD-V07": ("INFO", "version", "Version d'Argo CD", "Suivre les avis de sécurité d'Argo CD."),
    # ---- Configuration ---------------------------------------------------
    "ACD-C01": ("CRITICAL", "config", "Authentification désactivée (server.disable.auth: true)",
                "Retirer server.disable.auth de argocd-cmd-params-cm."),
    "ACD-C02": ("HIGH", "config", "Accès anonyme activé (users.anonymous.enabled: true)",
                "Mettre users.anonymous.enabled à false dans argocd-cm."),
    "ACD-C03": ("HIGH", "config", "Secret argocd-initial-admin-secret toujours présent (mot de passe initial)",
                "Changer le mot de passe admin (argocd account update-password) puis supprimer le secret."),
    "ACD-C04": ("LOW", "config", "Compte admin local actif",
                "Utiliser le SSO puis mettre admin.enabled: \"false\" dans argocd-cm."),
    "ACD-C05": ("MEDIUM", "config", "TLS désactivé sur argocd-server (server.insecure: true)",
                "Activer TLS sur argocd-server, ou s'assurer que seul un Ingress TLS y accède."),
    "ACD-C06": ("CRITICAL", "config", "Rôle par défaut trop permissif (policy.default)",
                "policy.default: \"\" (aucun droit) ou role:readonly au plus, puis des rôles explicites."),
    "ACD-C07": ("MEDIUM", "config", "Politique RBAC trop large (wildcards sur toutes les ressources et actions)",
                "Restreindre la règle aux projets, ressources et actions nécessaires."),
    "ACD-C08": ("HIGH", "config", "Secret client SSO en clair dans argocd-cm (dex.config / oidc.config)",
                "Référencer le secret ($secret-name:clé ou $oidc.clientSecret) au lieu de la valeur."),
    "ACD-C09": ("MEDIUM", "config", "Terminal web activé (exec.enabled: true)",
                "Désactiver exec.enabled, ou limiter l'action exec/create à des rôles précis."),
    "ACD-C10": ("MEDIUM", "config", "Kustomize sans restriction de chargement (LoadRestrictionsNone)",
                "Retirer --load-restrictor LoadRestrictionsNone de kustomize.buildOptions."),
    "ACD-C11": ("LOW", "config", "Compte local avec jetons d'API (apiKey)",
                "Préférer le SSO ; donner une expiration aux jetons et les faire tourner."),
    "ACD-C12": ("MEDIUM", "config", "Applications acceptées dans tous les namespaces (application.namespaces: *)",
                "Lister explicitement les namespaces autorisés."),
    "ACD-C13": ("LOW", "config", "URL d'Argo CD en HTTP (argocd-cm url)", "Utiliser une URL https://."),
    # ---- Exposition ------------------------------------------------------
    "ACD-E01": ("HIGH", "exposure", "argocd-server exposé hors du cluster (LoadBalancer / NodePort)",
                "Utiliser ClusterIP + Ingress TLS, VPN, ou restreindre loadBalancerSourceRanges."),
    "ACD-E02": ("MEDIUM", "exposure", "Ingress Argo CD sans TLS", "Ajouter une section tls à l'Ingress."),
    "ACD-E03": ("MEDIUM", "exposure", "ClusterRole d'Argo CD avec tous les droits (* sur *)",
                "Limiter les droits du contrôleur aux namespaces/ressources gérés (installation namespaced)."),
    # ---- Projets ---------------------------------------------------------
    "ACD-P01": ("HIGH", "project", "AppProject sans aucune restriction (dépôts, destinations, ressources *)",
                "Restreindre sourceRepos, destinations et clusterResourceWhitelist ; ne pas utiliser default."),
    "ACD-P02": ("MEDIUM", "project", "AppProject acceptant n'importe quel dépôt (sourceRepos: *)",
                "Lister les dépôts autorisés."),
    "ACD-P03": ("MEDIUM", "project", "AppProject acceptant n'importe quelle destination (server/namespace *)",
                "Lister les clusters et namespaces autorisés."),
    "ACD-P04": ("HIGH", "project", "AppProject autorisant toutes les ressources cluster (group * / kind *)",
                "Limiter clusterResourceWhitelist (pas de ClusterRole, CRD, webhook... sans besoin)."),
    "ACD-P05": ("LOW", "project", "Jeton de projet sans expiration", "Créer les jetons avec --expires-in."),
    # ---- Applications ----------------------------------------------------
    "ACD-A01": ("LOW", "application", "Application dans le projet default", "Utiliser un AppProject restreint."),
    "ACD-A02": ("MEDIUM", "application", "Dépôt source non chiffré (http:// ou git://)",
                "Utiliser https:// ou ssh://."),
    "ACD-A03": ("HIGH", "application", "Secret en clair dans les valeurs Helm de l'Application",
                "Utiliser un secret externe (External Secrets, Sealed Secrets, plugin vault...)."),
    "ACD-A04": ("MEDIUM", "application", "valueFiles hors du dépôt (../ ou chemin absolu)",
                "Référencer des fichiers du dépôt de l'application (risque de path traversal)."),
    "ACD-A05": ("MEDIUM", "application", "Déploiement dans un namespace système",
                "Réserver kube-system & co. aux administrateurs du cluster."),
    "ACD-A06": ("LOW", "application", "Application dégradée ou désynchronisée", "Vérifier l'état dans Argo CD."),
    "ACD-A07": ("INFO", "application", "Révision suivie non figée (HEAD ou branche)",
                "Épingler un tag ou un commit pour les environnements sensibles."),
    # ---- Dépôts / clusters -----------------------------------------------
    "ACD-S01": ("MEDIUM", "repository", "Dépôt enregistré sans vérification TLS (insecure: true)",
                "Retirer insecure et ajouter le certificat de l'autorité (argocd-tls-certs-cm)."),
    "ACD-S02": ("MEDIUM", "repository", "Dépôt enregistré en HTTP", "Utiliser https:// ou ssh://."),
    "ACD-S03": ("HIGH", "repository", "Cluster cible enregistré sans vérification TLS (tlsClientConfig.insecure)",
                "Fournir caData et retirer insecure."),
    "ACD-S04": ("INFO", "repository", "Secrets Argo CD non lisibles (dépôts, clusters, admin initial non vérifiés)",
                "Accorder get/list sur les Secrets du namespace d'Argo CD au compte d'audit."),
    "ACD-I01": ("INFO", "config", "Argo CD non détecté dans le cluster", "Rien à auditer côté cluster."),
}

k8s.CATALOG.update(CATALOG)
_CATS = [("version", "VERSIONS ARGO CD"), ("config", "CONFIGURATION ARGO CD"), ("exposure", "EXPOSITION ARGO CD"),
         ("project", "PROJETS ARGO CD"), ("application", "APPLICATIONS ARGO CD"),
         ("repository", "DÉPÔTS ET CLUSTERS ARGO CD")]
for _i, (_cat, _label) in enumerate(_CATS):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
    k8s.CAT_LABEL[_cat] = _label

# (major, minor) -> premier patch corrigé ; à partir de "fixed_from", toutes les versions sont corrigées.
CVES = [
    ("ACD-V01", {(2, 1): 9, (2, 2): 4}, (2, 3)),
    ("ACD-V02", {(2, 1): 15, (2, 2): 9, (2, 3): 4}, (2, 4)),
    ("ACD-V03", {(2, 6): 15, (2, 7): 14, (2, 8): 3}, (2, 9)),
    ("ACD-V04", {(2, 8): 19, (2, 9): 15, (2, 10): 10, (2, 11): 1}, (2, 12)),
    ("ACD-V05", {(2, 13): 9, (2, 14): 16, (3, 0): 14, (3, 1): 2}, (3, 2)),
]
CONFIGMAPS = ("argocd-cm", "argocd-rbac-cm", "argocd-cmd-params-cm")
APP_KINDS = ("Application", "ApplicationSet", "AppProject")
SECRET_TYPE_LABEL = "argocd.argoproj.io/secret-type"


def truthy(value) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes")


# --------------------------------------------------------------------------- #
# Versions
# --------------------------------------------------------------------------- #
def parse_version(image: str) -> tuple[int, int, int] | None:
    _, tag, _ = k8s.split_image(image)
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", tag or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def is_vulnerable(ver: tuple[int, int, int], fixes: dict, fixed_from: tuple[int, int]) -> bool:
    branch = ver[:2]
    if branch >= fixed_from:
        return False
    if branch in fixes:
        return ver[2] < fixes[branch]
    return True  # branche plus ancienne que toutes les branches corrigées


def check_version(report: k8s.Report, image: str, target: str) -> None:
    ver = parse_version(image)
    if not ver:
        report.add("ACD-V07", target, f"{image} (version non déterminée)")
        return
    shown = "v" + ".".join(map(str, ver))
    report.add("ACD-V07", target, shown)
    for cid, fixes, fixed_from in CVES:
        if is_vulnerable(ver, fixes, fixed_from):
            report.add(cid, target, shown)
    if ver[:2] < ARGOCD_MIN_SUPPORTED:
        report.add("ACD-V06", target, f"{shown} < {ARGOCD_MIN_SUPPORTED[0]}.{ARGOCD_MIN_SUPPORTED[1]}")


# --------------------------------------------------------------------------- #
# Objets Argo CD (fichiers et cluster)
# --------------------------------------------------------------------------- #
def check_configmap(report: k8s.Report, obj: dict, target: str) -> None:
    name = k8s.meta(obj)[2]
    data = obj.get("data") or {}
    if name == "argocd-cmd-params-cm":
        if truthy(data.get("server.disable.auth")):
            report.add("ACD-C01", target)
        if truthy(data.get("server.insecure")):
            report.add("ACD-C05", target)
        namespaces = str(data.get("application.namespaces", ""))
        if "*" in [n.strip() for n in namespaces.split(",")]:
            report.add("ACD-C12", target, f"application.namespaces: {namespaces}")
    elif name == "argocd-cm":
        if truthy(data.get("users.anonymous.enabled")):
            report.add("ACD-C02", target)
        if str(data.get("admin.enabled", "true")).strip().lower() != "false":
            report.add("ACD-C04", target)
        if truthy(data.get("exec.enabled")):
            report.add("ACD-C09", target)
        if "LoadRestrictionsNone" in str(data.get("kustomize.buildOptions", "")):
            report.add("ACD-C10", target, "kustomize.buildOptions")
        if str(data.get("url", "")).startswith("http://"):
            report.add("ACD-C13", target, str(data.get("url")))
        for key, value in data.items():
            if key.startswith("accounts.") and key.count(".") == 1 and "apiKey" in str(value):
                report.add("ACD-C11", target, key)
        for key in ("dex.config", "oidc.config"):
            try:
                cfg = yaml.safe_load(str(data.get(key) or "")) or {}
            except yaml.YAMLError:
                continue
            for secret in find_client_secrets(cfg):
                report.add("ACD-C08", target, f"{key} : {secret}=****")
    elif name == "argocd-rbac-cm":
        default = str(data.get("policy.default", "")).strip()
        if default == "role:admin":
            report.add("ACD-C06", target, "policy.default: role:admin")
        elif default == "role:readonly":
            report.add("ACD-C06", target, "policy.default: role:readonly (tout utilisateur connecté voit tout)",
                       severity="MEDIUM")
        policies = "\n".join(str(v) for k, v in data.items() if k == "policy.csv" or k.startswith("policy.overlay"))
        for line in policies.splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 5 and parts[0] == "p" and parts[2] == "*" and parts[3] == "*" \
                    and parts[4] in ("*", "*/*") and (len(parts) < 6 or parts[5] == "allow"):
                report.add("ACD-C07", target, line.strip()[:120])


def find_client_secrets(node, path: str = "") -> list[str]:
    found = []
    if isinstance(node, dict):
        for k, v in node.items():
            p = f"{path}.{k}" if path else str(k)
            if isinstance(v, (dict, list)):
                found += find_client_secrets(v, p)
            elif re.search(r"secret", str(k), re.I) and isinstance(v, str) and v and not v.startswith("$"):
                found.append(p)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            found += find_client_secrets(v, f"{path}[{i}]")
    return found


def check_project(report: k8s.Report, obj: dict, target: str) -> None:
    spec = obj.get("spec") or {}
    repos = spec.get("sourceRepos") or []
    dests = spec.get("destinations") or []
    cluster_res = spec.get("clusterResourceWhitelist") or []
    any_repo = "*" in repos
    any_dest = any((d.get("server") == "*" or d.get("name") == "*") and d.get("namespace") == "*" for d in dests)
    any_res = any(r.get("group") == "*" and r.get("kind") == "*" for r in cluster_res)
    if any_repo and any_dest and any_res:
        report.add("ACD-P01", target)
    else:
        if any_repo:
            report.add("ACD-P02", target)
        if any(d.get("server") == "*" or d.get("name") == "*" or d.get("namespace") == "*" for d in dests):
            report.add("ACD-P03", target)
        if any_res:
            report.add("ACD-P04", target)
    for role in spec.get("roles") or []:
        for tok in role.get("jwtTokens") or []:
            if not tok.get("exp"):
                report.add("ACD-P05", target, f"rôle {role.get('name')}")


def app_sources(spec: dict) -> list[dict]:
    sources = list(spec.get("sources") or [])
    if spec.get("source"):
        sources.insert(0, spec["source"])
    return sources


def check_application(report: k8s.Report, obj: dict, target: str) -> None:
    kind = obj.get("kind")
    spec = obj.get("spec") or {}
    if kind == "ApplicationSet":
        spec = (spec.get("template") or {}).get("spec") or {}
    if (spec.get("project") or "default") == "default":
        report.add("ACD-A01", target)
    for src in app_sources(spec):
        repo = str(src.get("repoURL", ""))
        if repo.startswith(("http://", "git://")):
            report.add("ACD-A02", target, repo)
        rev = str(src.get("targetRevision", "HEAD") or "HEAD")
        if rev == "HEAD" or (src.get("path") is not None and not re.match(r"^(v?\d+\.\d+|[0-9a-f]{40}$)", rev)):
            report.add("ACD-A07", target, f"{repo} @ {rev}")
        helm = src.get("helm") or {}
        values = helm.get("valuesObject")
        if values is None and helm.get("values"):
            try:
                values = yaml.safe_load(str(helm["values"]))
            except yaml.YAMLError:
                values = None
        walk_secret_values(report, values or {}, "helm.values", target)
        for param in helm.get("parameters") or []:
            if k8s.is_secret_value(str(param.get("name", "")).split(".")[-1], param.get("value")):
                report.add("ACD-A03", target, f"helm.parameters {param.get('name')}=****")
        for vf in helm.get("valueFiles") or []:
            if str(vf).startswith(("/", "..")) or "/../" in str(vf):
                report.add("ACD-A04", target, str(vf))
    ns = (spec.get("destination") or {}).get("namespace")
    if ns in k8s.SYSTEM_NAMESPACES:
        report.add("ACD-A05", target, f"destination : {ns}")
    status = obj.get("status") or {}
    health = (status.get("health") or {}).get("status")
    sync = (status.get("sync") or {}).get("status")
    if health in ("Degraded", "Missing") or sync == "OutOfSync":
        report.add("ACD-A06", target, f"santé {health or '?'}, sync {sync or '?'}")


def walk_secret_values(report: k8s.Report, node, path: str, target: str) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            p = f"{path}.{k}"
            if isinstance(v, (dict, list)):
                walk_secret_values(report, v, p, target)
            elif k8s.is_secret_value(str(k), v):
                report.add("ACD-A03", target, f"{p}=****")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk_secret_values(report, v, f"{path}[{i}]", target)


def secret_field(obj: dict, key: str) -> str:
    """Lit un champ d'un Secret (stringData ou data en base64) ; seuls des champs non sensibles sont demandés."""
    sd = obj.get("stringData") or {}
    if key in sd:
        return str(sd[key])
    raw = (obj.get("data") or {}).get(key)
    if not raw:
        return ""
    try:
        return base64.b64decode(raw).decode("utf-8", "replace")
    except (ValueError, TypeError):
        return ""


def check_argocd_secret(report: k8s.Report, obj: dict, target: str) -> None:
    labels = (obj.get("metadata") or {}).get("labels") or {}
    stype = labels.get(SECRET_TYPE_LABEL)
    if stype in ("repository", "repo-creds"):
        url = secret_field(obj, "url")
        if truthy(secret_field(obj, "insecure")):
            report.add("ACD-S01", target, url)
        if url.startswith(("http://", "git://")):
            report.add("ACD-S02", target, url)
    elif stype == "cluster":
        try:
            cfg = json.loads(secret_field(obj, "config") or "{}")
        except ValueError:
            cfg = {}
        if truthy((cfg.get("tlsClientConfig") or {}).get("insecure")):
            report.add("ACD-S03", target, secret_field(obj, "server") or secret_field(obj, "name"))


def check_object(report: k8s.Report, obj: dict, where: str) -> bool:
    """Audite un objet s'il concerne Argo CD ; renvoie True dans ce cas."""
    kind, name = obj.get("kind"), k8s.meta(obj)[2]
    target = f"{where} {k8s.obj_label(obj)}"
    labels = (obj.get("metadata") or {}).get("labels") or {}
    if kind == "ConfigMap" and name in CONFIGMAPS:
        check_configmap(report, obj, target)
    elif kind == "AppProject":
        check_project(report, obj, target)
    elif kind in ("Application", "ApplicationSet"):
        check_application(report, obj, target)
    elif kind == "Secret" and SECRET_TYPE_LABEL in labels:
        check_argocd_secret(report, obj, target)
    else:
        return False
    return True


def check_files(report: k8s.Report, root: str) -> int:
    files, _ = k8s.discover(root)
    count = 0
    for path in files:
        shown = k8s.rel(path, root)
        try:
            with open(path, encoding="utf-8") as fh:
                objects = k8s.flatten(yaml.safe_load_all(fh))
        except (OSError, yaml.YAMLError):
            continue
        for obj in objects:
            count += check_object(report, obj, shown)
    return count


# --------------------------------------------------------------------------- #
# Cluster
# --------------------------------------------------------------------------- #
def kget(kubectl: list[str], *args: str) -> tuple[list[dict], str]:
    code, out, err = k8s.run([*kubectl, "get", *args, "-o", "json"], timeout=180)
    if code != 0:
        return [], err.strip()
    try:
        return k8s.flatten([json.loads(out or "{}")]), ""
    except ValueError:
        return [], "sortie illisible"


def check_cluster(report: k8s.Report, kubectl: list[str], include_system: bool) -> int:
    servers, _ = kget(kubectl, "deployments", "-A", "-l", "app.kubernetes.io/name=argocd-server")
    apps = []
    for resource in ("applications.argoproj.io", "applicationsets.argoproj.io", "appprojects.argoproj.io"):
        items, err = kget(kubectl, resource, "-A")
        apps += items
        if err and (k8s.is_unreachable(err) or "forbidden" in err.lower()):
            raise RuntimeError(err)
    if not servers and not apps:
        report.add("ACD-I01", "cluster")
        return 0

    count = 0
    for dep in servers:
        ns = k8s.meta(dep)[1]
        for c in ((dep.get("spec") or {}).get("template") or {}).get("spec", {}).get("containers") or []:
            if c.get("name") == "argocd-server" or "argocd" in str(c.get("image", "")):
                check_version(report, str(c.get("image", "")), f"cluster {k8s.obj_label(dep)}")
                break
        cms, _ = kget(kubectl, "configmap", *CONFIGMAPS, "-n", ns, "--ignore-not-found")
        for obj in cms:
            count += check_object(report, obj, "cluster")
        for obj in kget(kubectl, "services,ingresses", "-n", ns)[0]:
            label = f"cluster {k8s.obj_label(obj)}"
            if obj.get("kind") == "Service" and "argocd-server" in k8s.meta(obj)[2]:
                stype = (obj.get("spec") or {}).get("type", "ClusterIP")
                if stype in ("LoadBalancer", "NodePort"):
                    report.add("ACD-E01", label, f"type {stype}")
            elif obj.get("kind") == "Ingress" and not (obj.get("spec") or {}).get("tls"):
                backends = json.dumps(obj.get("spec") or {})
                if "argocd" in backends:
                    report.add("ACD-E02", label)
        secrets, err = kget(kubectl, "secrets", "-n", ns, "-l", SECRET_TYPE_LABEL)
        if err:
            report.add("ACD-S04", f"cluster Namespace/{ns}", err.splitlines()[-1][:140])
        else:
            for obj in secrets:
                count += check_object(report, obj, "cluster")
            code, out, _ = k8s.run([*kubectl, "get", "secret", "argocd-initial-admin-secret", "-n", ns,
                                    "--ignore-not-found", "-o", "name"])
            if code == 0 and out.strip():
                report.add("ACD-C03", f"cluster Secret/{ns}/argocd-initial-admin-secret")

    roles, _ = kget(kubectl, "clusterroles", "-l", "app.kubernetes.io/part-of=argocd")
    for role in roles:
        for rule in role.get("rules") or []:
            if "*" in (rule.get("verbs") or []) and "*" in (rule.get("resources") or []) \
                    and "*" in (rule.get("apiGroups") or ["*"]):
                report.add("ACD-E03", f"cluster {k8s.obj_label(role)}")
                break

    for obj in apps:
        if k8s.meta(obj)[1] in k8s.SYSTEM_NAMESPACES and not include_system:
            continue
        count += check_object(report, obj, "cluster")
    return count


# --------------------------------------------------------------------------- #
# Affichage / main
# --------------------------------------------------------------------------- #
def print_catalog() -> None:
    current = None
    order = [c for c, _ in _CATS]
    for cid, (sev, cat, title, _) in sorted(CATALOG.items(), key=lambda kv: (order.index(kv[1][1]), kv[0])):
        if cat != current:
            current = cat
            print(f"\n=== {k8s.CAT_LABEL[cat]} ===")
        print(f"  {cid}  {sev:<8} {title}")
    print(f"\n{len(CATALOG)} contrôles.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités Argo CD")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Dossier de manifests GitOps (Application, AppProject, ConfigMaps argocd-*). Répétable.")
    ap.add_argument("--skip-cluster", action="store_true", help="Ne pas auditer l'installation Argo CD du cluster.")
    ap.add_argument("--context", help="Contexte kubeconfig à utiliser.")
    ap.add_argument("--kubeconfig", help="Chemin du kubeconfig.")
    ap.add_argument("--include-system", action="store_true", help="Inclure les Applications des namespaces système.")
    ap.add_argument("--min-severity", default="LOW", choices=SEVERITIES, help="Sévérité minimale affichée.")
    ap.add_argument("--fail-on", choices=SEVERITIES, help="Code retour 1 si une vulnérabilité >= ce niveau est trouvée.")
    ap.add_argument("--json", metavar="FICHIER", help="Exporter le rapport en JSON.")
    ap.add_argument("--list-checks", action="store_true", help="Afficher la liste de tous les contrôles et quitter.")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    if args.list_checks:
        print_catalog()
        return 0
    if args.skip_cluster and not args.path:
        print("Erreur : --skip-cluster nécessite au moins un --path.", file=sys.stderr)
        return 2
    if yaml is None:
        print("Erreur : PyYAML est requis (pip install pyyaml).", file=sys.stderr)
        return 2

    report = k8s.Report()
    for root in args.path or []:
        if not os.path.exists(root):
            print(f"Erreur : chemin introuvable : {root}", file=sys.stderr)
            return 2
        print(f"[*] Manifests Argo CD dans {root}...", file=sys.stderr)
        print(f"    {check_files(report, root)} objet(s) Argo CD", file=sys.stderr)

    if not args.skip_cluster:
        if not shutil.which("kubectl"):
            print("Erreur : kubectl introuvable (utiliser --skip-cluster pour n'analyser que les fichiers).",
                  file=sys.stderr)
            return 2
        kubectl = ["kubectl"]
        if args.kubeconfig:
            kubectl += ["--kubeconfig", args.kubeconfig]
        if args.context:
            kubectl += ["--context", args.context]
        print("[*] Installation Argo CD du cluster...", file=sys.stderr)
        try:
            n = check_cluster(report, kubectl, args.include_system)
        except RuntimeError as exc:
            print(f"Erreur : impossible d'interroger le cluster.\n{exc}", file=sys.stderr)
            return 2
        print(f"    {n} objet(s) Argo CD analysé(s)", file=sys.stderr)

    sys.stderr.flush()
    k8s.print_report(report, args.min_severity, color=not args.no_color and sys.stdout.isatty())

    if args.json:
        try:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump([asdict(f) for f in report.findings], fh, indent=2, ensure_ascii=False)
            if not os.environ.get("GUARD_MULTI"):  # en mode multi-produits, guard fusionne les rapports
                print(f"\nRapport JSON écrit dans {args.json}")
        except PermissionError:
            print(f"\nErreur : écriture impossible dans {args.json} (permission refusée).\n"
                  "Le conteneur tourne en UID 10001 : le dossier monté doit lui être accessible en écriture.\n"
                  "  - Linux/WSL : ajouter  -u \"$(id -u):$(id -g)\"  à docker run\n"
                  "  - ou supprimer un ancien fichier créé par un autre utilisateur (ex. root).", file=sys.stderr)
            return 2

    if args.fail_on and any(SEV_RANK[f.severity] >= SEV_RANK[args.fail_on] for f in report.findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
