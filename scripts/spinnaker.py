#!/usr/bin/env python3
"""
spinnaker.py - Audit des vulnérabilités et mauvaises configurations Spinnaker.

Familles de contrôles (liste détaillée : python spinnaker.py --list-checks) :
  SPN-V  Versions       : avis de sécurité connus (exécution de code, SSRF, contrôle d'accès), version plus
                          maintenue, images non épinglées
  SPN-A  Accès          : authentification absente, autorisations (Fiat) désactivées, comptes cloud ouverts à tous,
                          OAuth sans restriction d'organisation
  SPN-E  Exposition     : Gate / Deck en LoadBalancer ou NodePort, service interne exposé, TLS absent, CORS ouvert
  SPN-D  Droits         : Clouddriver cluster-admin, compte Kubernetes sans limite de namespaces
  SPN-S  Secrets        : secrets en clair dans la configuration ou les pipelines, clé privée
  SPN-P  Pipelines      : injection par expression ${...} dans un script, production sans validation manuelle,
                          webhook déclencheur sans contrainte, appel en HTTP
  SPN-C  Configuration  : registre ou CI non chiffrés, Redis sans mot de passe, protection SSRF désactivée,
                          actuator exposé, Halyard (déprécié)

Sources analysées :
  --path DOSSIER   configuration Halyard (.hal/config), fichiers *-local.yml (gate, clouddriver, orca...), dépôt
                   Kustomize (spinnaker-kustomize), SpinnakerService (opérateur), manifests, pipelines JSON
  cluster          installation Spinnaker via kubectl (désactivable avec --skip-cluster)

Exemption : « guard:ignore SPN-P02,SPN-A03 » dans un commentaire du fichier YAML (ou la description du pipeline
JSON), valable pour tout le fichier ; annotation guard/ignore sur un objet Kubernetes.

Droits nécessaires sur le cluster (lecture seule) : deployments, services, ingresses, configmaps,
clusterrolebindings, spinnakerservices. Les Secrets ne sont jamais lus.

Exemples :
  python spinnaker.py --path . --skip-cluster     # configuration et pipelines (CI, sans cluster)
  python spinnaker.py                             # installation Spinnaker du contexte courant
  python spinnaker.py --list-checks
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from dataclasses import asdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import kubernetes as k8s  # noqa: E402  (Report, YAML, affichage, contrôles des manifests)

yaml = k8s.yaml
SEVERITIES, SEV_RANK = k8s.SEVERITIES, k8s.SEV_RANK

# Plus ancienne version mineure recevant encore des correctifs (releases GitHub, décembre 2026 ; à mettre à jour)
SPINNAKER_MIN_SUPPORTED = (2026, 2)

CATALOG = {
    # ---- Versions --------------------------------------------------------
    "SPN-V01": ("CRITICAL", "spn-version", "Spinnaker vulnérable CVE-2021-43832 (pipelines créés et exécutés sans "
                "authentification)", "Mettre à jour Spinnaker (>= 1.25.8 / 1.26.7 / 1.27.0)."),
    "SPN-V02": ("CRITICAL", "spn-version", "Spinnaker vulnérable CVE-2026-25534 (contournement de la validation des "
                "URL)", "Mettre à jour Spinnaker (>= 2025.2.4 / 2025.3.1 / 2025.4.1 / 2026.0.0)."),
    "SPN-V03": ("CRITICAL", "spn-version", "Spinnaker vulnérable CVE-2026-32604 / CVE-2026-32613 (exécution de code : "
                "artefacts gitrepo, expressions)", "Mettre à jour Spinnaker (>= 2025.3.2 / 2025.4.2 / 2026.0.1)."),
    "SPN-V04": ("HIGH", "spn-version", "Spinnaker vulnérable CVE-2026-44795 (désérialisation YAML : exécution de code)",
                "Mettre à jour Spinnaker (>= 2025.3.3 / 2025.4.4 / 2026.0.3)."),
    "SPN-V05": ("HIGH", "spn-version", "Spinnaker vulnérable CVE-2026-55175 (traitement YAML des bakes Kustomize)",
                "Mettre à jour Spinnaker (>= 2025.4.4 / 2026.0.3 / 2026.1.1)."),
    "SPN-V06": ("HIGH", "spn-version", "Spinnaker vulnérable GHSA-95wp-cx4q-h5gf (exécution de code dans Rosco si "
                "helmfile est activé)", "Mettre à jour Spinnaker (>= 2026.1.3 / 2026.2.4 / 2026.3.1)."),
    "SPN-V07": ("HIGH", "spn-version", "Spinnaker vulnérable CVE-2025-61916 (SSRF via les artefacts HTTP)",
                "Mettre à jour Spinnaker (>= 2025.1.6 / 2025.2.3 / 2025.3.0)."),
    "SPN-V08": ("MEDIUM", "spn-version", "Spinnaker vulnérable : secrets dans les journaux ou traversée de chemin "
                "(CVE-2021-39143, CVE-2022-23506, CVE-2023-39348)", "Mettre à jour Spinnaker (>= 1.32.0)."),
    "SPN-V09": ("MEDIUM", "spn-version", "Version de Spinnaker ancienne (ne reçoit plus de correctifs)",
                "Mettre à jour vers une version mineure maintenue."),
    "SPN-V10": ("MEDIUM", "spn-version", "Images Spinnaker non épinglées (latest, master-latest-unvalidated)",
                "Épingler une version publiée (newTag: 2026.x.y)."),
    "SPN-V11": ("INFO", "spn-version", "Version de Spinnaker", "Suivre les avis de sécurité de Spinnaker."),
    # ---- Accès -----------------------------------------------------------
    "SPN-A01": ("HIGH", "spn-access", "Aucune authentification configurée : accès libre à Gate et Deck",
                "Configurer OAuth 2.0, SAML, LDAP ou X.509 dans gate-local.yml."),
    "SPN-A02": ("HIGH", "spn-access", "Autorisations désactivées (Fiat) : tout utilisateur peut tout déployer",
                "Activer Fiat (services.fiat.enabled: true) et un fournisseur de rôles."),
    "SPN-A03": ("MEDIUM", "spn-access", "Compte cloud sans permissions : utilisable par tous les utilisateurs",
                "Définir permissions: READ / WRITE avec les rôles autorisés (nécessite Fiat)."),
    "SPN-A04": ("MEDIUM", "spn-access", "OAuth Google / GitHub sans restriction : tout compte public peut se connecter",
                "Ajouter userInfoRequirements (hd: domaine.com, ou type / organization pour GitHub)."),
    "SPN-A05": ("LOW", "spn-access", "Authentification locale par formulaire (basicform)",
                "Préférer un fournisseur d'identité (OAuth 2.0, SAML, LDAP)."),
    # ---- Exposition ------------------------------------------------------
    "SPN-E01": ("HIGH", "spn-exposure", "Gate ou Deck exposé hors du cluster (LoadBalancer / NodePort)",
                "Utiliser ClusterIP + Ingress TLS, un VPN, ou loadBalancerSourceRanges."),
    "SPN-E02": ("CRITICAL", "spn-exposure", "Service interne de Spinnaker exposé (API sans authentification)",
                "Seuls Gate et Deck peuvent être exposés ; remettre ClusterIP et une NetworkPolicy."),
    "SPN-E03": ("MEDIUM", "spn-exposure", "Accès à Spinnaker sans TLS (Ingress sans tls, URL http://)",
                "Activer TLS sur l'Ingress ou sur Gate et Deck, et utiliser des URL https://."),
    "SPN-E04": ("MEDIUM", "spn-exposure", "CORS ouvert à toutes les origines",
                "Limiter les origines à l'URL de Deck."),
    # ---- Droits ----------------------------------------------------------
    "SPN-D01": ("HIGH", "spn-rights", "Compte de service de Spinnaker cluster-admin",
                "Remplacer par un ClusterRole limité aux ressources et namespaces déployés."),
    "SPN-D02": ("LOW", "spn-rights", "Compte Kubernetes sans limite de namespaces",
                "Définir namespaces (ou omitNamespaces) et onlySpinnakerManaged: true."),
    # ---- Secrets ---------------------------------------------------------
    "SPN-S01": ("HIGH", "spn-secret", "Secret en clair dans la configuration Spinnaker",
                "Utiliser une référence (encrypted:..., ${VARIABLE}, fichier monté), puis faire tourner le secret."),
    "SPN-S02": ("CRITICAL", "spn-secret", "Clé privée dans un fichier de configuration ou un pipeline",
                "Retirer la clé du dépôt et la révoquer immédiatement."),
    "SPN-S03": ("HIGH", "spn-secret", "Secret en clair dans un pipeline",
                "Référencer un Secret Kubernetes ou un coffre : un pipeline est lisible par tous ses utilisateurs."),
    # ---- Pipelines -------------------------------------------------------
    "SPN-P01": ("HIGH", "spn-pipeline", "Injection de commande : expression ${...} insérée dans un script",
                "Passer la valeur par une variable d'environnement du conteneur, ou limiter le paramètre à une liste."),
    "SPN-P02": ("MEDIUM", "spn-pipeline", "Déploiement automatique en production sans validation manuelle",
                "Ajouter une étape Manual Judgment avant le déploiement."),
    "SPN-P03": ("MEDIUM", "spn-pipeline", "Déclencheur webhook sans contrainte de contenu",
                "Ajouter payloadConstraints avec un secret partagé : /webhooks de Gate n'est pas authentifié."),
    "SPN-P04": ("LOW", "spn-pipeline", "Déclencheur Docker sans filtre de tag",
                "Filtrer les tags (expression régulière) pour ne déployer que les versions prévues."),
    "SPN-P05": ("MEDIUM", "spn-pipeline", "Étape webhook appelée en HTTP", "Utiliser une URL https://."),
    # ---- Configuration ---------------------------------------------------
    "SPN-C01": ("MEDIUM", "spn-config", "Registre Docker non chiffré (http:// ou insecureRegistry: true)",
                "Utiliser https:// et fournir le certificat de l'autorité."),
    "SPN-C02": ("MEDIUM", "spn-config", "Serveur CI (Jenkins, Travis...) joint en HTTP", "Utiliser une URL https://."),
    "SPN-C03": ("LOW", "spn-config", "Redis sans mot de passe ni chiffrement",
                "Définir un mot de passe et rediss://, et limiter l'accès par NetworkPolicy."),
    "SPN-C04": ("LOW", "spn-config", "Configuration Halyard (outil déprécié)",
                "Migrer vers Kustomize (spinnaker-kustomize)."),
    "SPN-C05": ("HIGH", "spn-config", "Protection SSRF affaiblie (localhost ou adresses link-local autorisés)",
                "Laisser rejectLocalhost et rejectLinkLocal à true : sinon les identifiants cloud sont accessibles."),
    "SPN-C06": ("MEDIUM", "spn-config", "Tous les points d'administration exposés (actuator : include \"*\")",
                "Limiter management.endpoints.web.exposure.include à health et au besoin aux métriques."),
    # ---- Information -----------------------------------------------------
    "SPN-I01": ("INFO", "spn-config", "Spinnaker non détecté dans le cluster", "Rien à auditer côté cluster."),
    "SPN-I02": ("INFO", "spn-config", "Configuration de Gate non lue (Secret ou introuvable) : authentification non vérifiée",
                "Analyser la configuration source avec --path."),
}

CATEGORIES = [("spn-version", "VERSIONS SPINNAKER"), ("spn-access", "ACCÈS SPINNAKER"),
              ("spn-exposure", "EXPOSITION SPINNAKER"), ("spn-rights", "DROITS SPINNAKER"),
              ("spn-secret", "SECRETS SPINNAKER"), ("spn-pipeline", "PIPELINES SPINNAKER"),
              ("spn-config", "CONFIGURATION SPINNAKER")]
k8s.CATALOG.update(CATALOG)
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
    k8s.CAT_LABEL[_cat] = _label

# Avis officiels (github.com/spinnaker/spinnaker/security/advisories) :
# (contrôle, référence, {branche: premier correctif}, première branche entièrement corrigée)
CVES = [
    ("SPN-V01", "", {(1, 25): 8, (1, 26): 7}, (1, 27)),
    ("SPN-V02", "", {(2025, 2): 4, (2025, 3): 1, (2025, 4): 1}, (2026, 0)),
    ("SPN-V03", "", {(2025, 3): 2, (2025, 4): 2, (2026, 0): 1}, (2026, 1)),
    ("SPN-V04", "", {(2025, 3): 3, (2025, 4): 4, (2026, 0): 3}, (2026, 1)),
    ("SPN-V05", "", {(2025, 3): 4, (2025, 4): 4, (2026, 0): 3, (2026, 1): 1}, (2026, 2)),
    ("SPN-V06", "", {(2026, 1): 3, (2026, 2): 4, (2026, 3): 1}, (2026, 4)),
    ("SPN-V07", "", {(2025, 1): 6, (2025, 2): 3}, (2025, 3)),
    ("SPN-V08", "CVE-2021-39143", {(1, 24): 7, (1, 25): 7, (1, 26): 7}, (1, 27)),
    ("SPN-V08", "CVE-2022-23506", {(1, 27): 3, (1, 28): 4, (1, 29): 2}, (1, 30)),
    ("SPN-V08", "CVE-2023-39348", {(1, 28): 8, (1, 29): 6, (1, 30): 3, (1, 31): 1}, (1, 32)),
]

INTERNAL = {"clouddriver", "echo", "fiat", "front50", "igor", "kayenta", "keel", "orca", "rosco"}
PUBLIC = {"gate", "deck"}
_SVC = "|".join(sorted(INTERNAL | PUBLIC))
IMAGE = re.compile(rf"(spinnaker|armory)[\w.-]*/(?:[\w.-]+/)*({_SVC})(?=[:@]|$)", re.I)
PROFILE = re.compile(rf"^(spinnaker|{_SVC})(-local)?\.ya?ml$", re.I)
PROVIDERS = ("kubernetes", "aws", "ecs", "google", "azure", "appengine", "cloudfoundry", "cloudrun", "oracle",
             "tencentcloud", "alicloud", "lambda")
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
NOT_SECRET_KEY = re.compile(r"(id|uri|url|command|file|path|name|endpoint|enabled|expiration|ttl|type|length)$", re.I)
SECRET_REFERENCE = re.compile(r"^(\$|\{\{|encrypted(File)?:|secret://|vault:|<)|^\*+$", re.I)
PLACEHOLDER = re.compile(r"change[_-]?(me|it|this)|replace[_-]?me|example|xxxx|todo|your[_-]", re.I)
EXPRESSION = re.compile(r"\$\{[^}]*\b(parameters|trigger|execution)\b[^}]*\}")
PARAM_NAME = re.compile(r"parameters(?:\.|\[\s*['\"])([\w-]+)")
PROD = re.compile(r"(^|[^a-z])(prod|production|prd)([^a-z]|$)", re.I)
DEPLOY_STAGES = re.compile(r"^(deploy|deployManifest|deployService|patchManifest|rollingRestartManifest|cloneServerGroup"
                           r"|deployCloudFormation|runJob|runJobManifest|deployCloudrunManifest)$")
IGNORE_COMMENT = re.compile(r"guard:ignore[=: ]\s*((?:SPN|K8S)-[A-Z0-9 ,\-]+)")


def truthy(value) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes")


def falsy(value) -> bool:
    return str(value).strip().lower() in ("false", "0", "no")


def as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def as_list(value) -> list:
    return value if isinstance(value, list) else []


def flatten_keys(node, prefix: str = "") -> dict[str, object]:
    """{chemin en minuscules, sans tirets : valeur} ; accepte les clés imbriquées et pointées de Spring."""
    out: dict[str, object] = {}
    if isinstance(node, dict):
        for k, v in node.items():
            key = re.sub(r"[-_]", "", str(k)).lower()
            out.update(flatten_keys(v, f"{prefix}.{key}" if prefix else key))
        if not node and prefix:
            out[prefix] = {}
    elif isinstance(node, list):
        for i, v in enumerate(node):
            out.update(flatten_keys(v, f"{prefix}[{i}]"))
        if not node and prefix:
            out[prefix] = []
    else:
        out[prefix] = node
    return out


# --------------------------------------------------------------------------- #
# Versions
# --------------------------------------------------------------------------- #
def parse_version(tag: str) -> tuple[int, int, int] | None:
    """2026.4.3 (monorepo) ou spinnaker-1.32.0 / version Halyard 1.32.0 ; pas les versions propres aux services."""
    m = re.match(r"(?:spinnaker-(?:release-)?)?(20\d\d|1)\.(\d+)\.(\d+)", str(tag or ""))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def is_vulnerable(ver: tuple[int, int, int], fixes: dict, fixed_from: tuple[int, int]) -> bool:
    if ver[:2] >= fixed_from:
        return False
    return ver[2] < fixes[ver[:2]] if ver[:2] in fixes else True


def check_version(report, ver: tuple[int, int, int], target: str) -> None:
    shown = ".".join(map(str, ver))
    report.add("SPN-V11", target, shown)
    for cid, ref, fixes, fixed_from in CVES:
        if is_vulnerable(ver, fixes, fixed_from):
            report.add(cid, target, f"{shown} : {ref}" if ref else shown)
    if ver[:2] < SPINNAKER_MIN_SUPPORTED:
        report.add("SPN-V09", target, f"{shown} < {SPINNAKER_MIN_SUPPORTED[0]}.{SPINNAKER_MIN_SUPPORTED[1]}")


# --------------------------------------------------------------------------- #
# Secrets
# --------------------------------------------------------------------------- #
def is_plain_secret(key: str, value) -> bool:
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return False
    text = str(value).strip()
    if len(text) < 4 or SECRET_REFERENCE.search(text) or EXPRESSION.search(text):
        return False
    key = key.replace("-", "_")
    return not NOT_SECRET_KEY.search(key) and k8s.is_secret_value(key, text)


def walk_secrets(report, cid: str, node, target: str, path: str = "") -> None:
    if isinstance(node, dict):
        name = node.get("name")
        if isinstance(name, str) and "value" in node and is_plain_secret(name, node["value"]):
            add_secret(report, cid, target, f"{path}.{name}", node["value"])
        if isinstance(name, str) and "default" in node and is_plain_secret(name, node["default"]):
            add_secret(report, cid, target, f"{path}.{name}.default", node["default"])
        for k, v in node.items():
            here = f"{path}.{k}" if path else str(k)
            if is_plain_secret(str(k), v):
                add_secret(report, cid, target, here, v)
            elif str(k).lower() == "authorization" and isinstance(v, (str, list)):
                text = str(v[0] if isinstance(v, list) and v else v)
                if re.match(r"(Basic|Bearer|token)\s+(?!\$)\S{6,}", text, re.I):
                    add_secret(report, cid, target, here, text)
            else:
                walk_secrets(report, cid, v, target, here)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk_secrets(report, cid, v, target, f"{path}[{i}]")


def add_secret(report, cid: str, target: str, path: str, value) -> None:
    if PLACEHOLDER.search(str(value)):
        report.add(cid, target, f"{path} = **** (valeur d'exemple à remplacer)", "LOW")
    else:
        report.add(cid, target, f"{path} = ****")


# --------------------------------------------------------------------------- #
# Configuration (Halyard, fichiers *-local.yml, SpinnakerService)
# --------------------------------------------------------------------------- #
def new_state() -> dict:
    return {"config_seen": None, "gate": None, "auth": False, "fiat": [], "opaque": False, "exposed": False,
            "tags": {}, "kustomize_tags": {}}


def check_account(report, provider: str, acc: dict, target: str) -> None:
    name = f"{provider}/{acc.get('name', '?')}"
    perms = as_dict(acc.get("permissions"))
    if not any(perms.values()) and not acc.get("requiredGroupMembership"):
        report.add("SPN-A03", target, f"compte {name}")
    if provider == "kubernetes" and not acc.get("namespaces") and not acc.get("omitNamespaces") \
            and not truthy(acc.get("onlySpinnakerManaged")):
        report.add("SPN-D02", target, f"compte {name}")


def check_registry_accounts(report, accounts, target: str) -> None:
    for acc in as_list(accounts):
        acc = as_dict(acc)
        address = str(acc.get("address") or "")
        if address.startswith("http://") or truthy(acc.get("insecureRegistry")):
            report.add("SPN-C01", target, f"{acc.get('name', '?')} : {address}")


def check_ci(report, conf: dict, target: str) -> None:
    for system in ("jenkins", "travis", "gitlabCi", "gitlab-ci", "wercker", "concourse"):
        for master in as_list(as_dict(conf.get(system)).get("masters")):
            address = str(as_dict(master).get("address") or as_dict(master).get("baseUrl") or "")
            if address.startswith("http://"):
                report.add("SPN-C02", target, f"{system} : {address}")


def check_common(report, conf: dict, flat: dict, target: str) -> None:
    """Réglages Spring communs à la configuration Halyard et aux profils des services."""
    walk_secrets(report, "SPN-S01", conf, target)
    for key, value in flat.items():
        if re.search(r"(^|\.)(rejectlocalhost|rejectlinklocal)$", key) and falsy(value):
            report.add("SPN-C05", target, f"{key.rsplit('.', 1)[-1]}: false")
        elif re.search(r"management\.endpoints\.web\.exposure\.include(\[\d+\])?$", key) and "*" in str(value):
            report.add("SPN-C06", target)
        elif re.search(r"(cors\.allowedoriginspattern|corsaccesspattern|cors\.allowedorigins(\[\d+\])?)$", key) \
                and str(value).strip() in ("*", ".*", "^.*$"):
            report.add("SPN-E04", target, f"{key.rsplit('.', 1)[-1]}: {value}")
        elif re.search(r"(redis\.connection|redis\.baseurl)$", key):
            if re.match(r"redis://(?![^/]*@)", str(value)):
                report.add("SPN-C03", target, str(value))


def check_oauth(report, flat: dict, target: str) -> None:
    providers = {m.group(1) for k in flat
                 for m in [re.search(r"oauth2\.client\.registration\.(google|github)\.", k)] if m}
    legacy = str(next((v for k, v in flat.items() if k.endswith("authn.oauth2.provider")), "")).lower()
    if legacy in ("google", "github"):
        providers.add(legacy)
    if providers and not any("userinforequirements." in k for k in flat):
        report.add("SPN-A04", target, ", ".join(sorted(providers)))


def has_auth(flat: dict) -> bool:
    for key, value in flat.items():
        if re.search(r"security\.oauth2\.client\.(registration\.\w+\.)?clientid$", key) and value:
            return True
        if re.search(r"(^|\.)(saml|ldap|x509|iap|basicform|oauth2)\.enabled$", key) and truthy(value):
            return True
        if "spring.security.saml2." in key:
            return True
    return False


def check_hal(report, conf: dict, target: str, state: dict) -> None:
    """Une entrée deploymentConfigurations de Halyard, ou spec.spinnakerConfig.config de l'opérateur."""
    state["config_seen"] = state["config_seen"] or target
    flat = flatten_keys(conf)
    check_common(report, conf, flat, target)
    ver = parse_version(str(conf.get("version") or ""))
    if ver:
        state["tags"].setdefault(str(conf["version"]), (target, set()))
    security = as_dict(conf.get("security"))
    state["auth"] = state["auth"] or has_auth({k: v for k, v in flat.items() if k.startswith("security.authn.")})
    if "enabled" in as_dict(security.get("authz")):
        state["fiat"].append((truthy(security["authz"]["enabled"]), target))
    if truthy(as_dict(as_dict(security.get("authn")).get("oauth2")).get("enabled")):
        check_oauth(report, flat, target)
    for part in ("apiSecurity", "uiSecurity"):
        sec = as_dict(security.get(part))
        url = str(sec.get("overrideBaseUrl") or "")
        if url.startswith("http://") and not re.match(r"http://(localhost|127\.)", url):
            report.add("SPN-E03", target, f"{part}.overrideBaseUrl : {url}")
    providers = as_dict(conf.get("providers"))
    for provider in PROVIDERS:
        block = as_dict(providers.get(provider))
        if falsy(block.get("enabled")):
            continue
        for acc in as_list(block.get("accounts")):
            check_account(report, provider, as_dict(acc), target)
    if not falsy(as_dict(providers.get("dockerRegistry")).get("enabled")):
        check_registry_accounts(report, as_dict(providers.get("dockerRegistry")).get("accounts"), target)
    check_ci(report, as_dict(conf.get("ci")), target)


def check_profile(report, service: str, conf, target: str, state: dict) -> None:
    """gate(-local).yml, clouddriver(-local).yml, spinnaker(-local).yml..."""
    if service == "gate":
        state["config_seen"] = state["config_seen"] or target
    if not isinstance(conf, dict):
        return  # fichier vide ou composé uniquement de commentaires
    flat = flatten_keys(conf)
    check_common(report, conf, flat, target)
    if "services.fiat.enabled" in flat:
        state["fiat"].append((truthy(flat["services.fiat.enabled"]), target))
        state["config_seen"] = state["config_seen"] or target
    if service in ("gate", "spinnaker"):
        if has_auth(flat):
            state["auth"] = True
            check_oauth(report, flat, target)
        if truthy(flat.get("security.basicform.enabled")):
            report.add("SPN-A05", target)
    if service in ("clouddriver", "spinnaker"):
        for provider in PROVIDERS:
            block = as_dict(conf.get(provider))
            if falsy(block.get("enabled")):
                continue
            for acc in as_list(block.get("accounts")):
                check_account(report, provider, as_dict(acc), target)
        check_registry_accounts(report, as_dict(conf.get("dockerRegistry")).get("accounts"), target)
    if service in ("igor", "spinnaker"):
        check_ci(report, conf, target)


# --------------------------------------------------------------------------- #
# Objets Kubernetes
# --------------------------------------------------------------------------- #
def service_name(name: str) -> str:
    return re.sub(r"^spin-", "", str(name or "").lower())


def is_spinnaker_object(obj: dict) -> bool:
    _, ns, name = k8s.meta(obj)
    labels = as_dict(as_dict(obj.get("metadata")).get("labels"))
    return name.startswith("spin-") or "spinnaker" in ns \
        or "spinnaker" in str(labels.get("app.kubernetes.io/part-of", "")) + str(labels.get("app", ""))


def check_manifest(report, obj: dict, where: str, state: dict, accounts: set | None = None) -> None:
    ignored = k8s.ignored_ids(obj)
    report = k8s.FilteredReport(report, ignored) if ignored else report
    kind, _, name = k8s.meta(obj)
    target, spec = f"{where} {k8s.obj_label(obj)}", as_dict(obj.get("spec"))
    if kind == "SpinnakerService":
        conf = as_dict(spec.get("spinnakerConfig"))
        check_hal(report, as_dict(conf.get("config")), target, state)
        for svc, profile in as_dict(conf.get("profiles")).items():
            check_profile(report, str(svc).replace("-local", ""), profile, f"{target} profiles.{svc}", state)
        expose = as_dict(spec.get("expose"))
        stype = as_dict(expose.get("service")).get("type")
        if expose.get("type") == "service" and stype in ("LoadBalancer", "NodePort"):
            state["exposed"] = True
            report.add("SPN-E01", target, f"expose.service.type: {stype}")
    elif kind == "Deployment":
        template = as_dict(as_dict(spec.get("template")).get("spec"))
        for c in as_list(template.get("containers")):
            m = IMAGE.search(str(as_dict(c).get("image") or ""))
            if not m:
                continue
            service = m.group(2).lower()
            if service == "gate":
                state["gate"] = state["gate"] or target
            tag = k8s.split_image(str(c["image"]))[1] or ("digest" if "@" in str(c["image"]) else "latest")
            state["tags"].setdefault(tag, (target, set()))[1].add(service)
            if service == "gate" and '"secret":' in json.dumps(as_list(template.get("volumes"))):
                state["opaque"] = True
    elif kind == "Service" and spec.get("type") in ("LoadBalancer", "NodePort"):
        svc = service_name(name)
        if svc in PUBLIC:
            state["exposed"] = True
            report.add("SPN-E01", target, f"type {spec['type']}")
        elif svc in INTERNAL or (svc == "redis" and is_spinnaker_object(obj)):
            report.add("SPN-E02", target, f"type {spec['type']}")
    elif kind == "Ingress":
        backends = {service_name(n) for n in re.findall(r'"(?:name|serviceName)": "([^"]+)"', json.dumps(spec))}
        if backends & INTERNAL:
            report.add("SPN-E02", target, "Ingress vers " + ", ".join(sorted(backends & INTERNAL)))
        if backends & (PUBLIC | INTERNAL):
            state["exposed"] = True
            if not spec.get("tls"):
                report.add("SPN-E03", target, "Ingress sans tls")
    elif kind in ("ClusterRoleBinding", "RoleBinding"):
        if as_dict(obj.get("roleRef")).get("name") != "cluster-admin" or kind == "RoleBinding":
            return
        for subject in as_list(obj.get("subjects")):
            ns, sa = str(subject.get("namespace") or ""), str(subject.get("name") or "")
            known = (ns, sa) in accounts if accounts is not None else False
            if known or re.search(r"spinnaker|clouddriver|halyard", f"{ns} {sa}", re.I):
                report.add("SPN-D01", target, f"{subject.get('kind')} {ns + '/' if ns else ''}{sa}")
                break
    elif kind == "ConfigMap":
        for key, text in as_dict(obj.get("data")).items():
            m = PROFILE.match(str(key))
            if m and isinstance(text, str):
                try:
                    conf = yaml.safe_load(text)
                except yaml.YAMLError:
                    continue
                check_profile(report, m.group(1).lower(), conf, f"{target} {key}", state)


def finish(report, state: dict, where: str) -> None:
    """Contrôles qui dépendent de l'ensemble des fichiers d'une installation."""
    tags: dict[str, tuple[str, set]] = {}
    overridden = set().union(*(svcs for _, svcs in state["kustomize_tags"].values())) if state["kustomize_tags"] else set()
    for tag, (target, svcs) in state["tags"].items():
        if not svcs or svcs - overridden:
            tags[tag] = (target, svcs - overridden)
    for tag, (target, svcs) in state["kustomize_tags"].items():
        tags.setdefault(tag, (target, set()))[1].update(svcs)
    for tag, (target, svcs) in sorted(tags.items()):
        ver = parse_version(tag)
        if ver:
            check_version(report, ver, target)
        elif "latest" in tag or "unvalidated" in tag:
            report.add("SPN-V10", target, f"{tag} : {', '.join(sorted(svcs))}")
    target = state["config_seen"] or state["gate"]
    if not target:
        return
    # Configuration montée depuis un Secret, ou introuvable : ne pas conclure à une absence d'authentification
    unread = state["opaque"] or not state["config_seen"]
    fiat_on = any(on for on, _ in state["fiat"])
    if unread and not state["auth"]:
        report.add("SPN-I02", where)
    elif not state["auth"]:
        report.add("SPN-A01", target, "Gate exposé hors du cluster" if state["exposed"] else "",
                   "CRITICAL" if state["exposed"] else None)
    if not fiat_on and (state["fiat"] or not unread):
        off = next((t for _, t in state["fiat"]), None)
        report.add("SPN-A02", off or target, "services.fiat.enabled / authz.enabled : "
                                             + ("false" if off else "absent (désactivé par défaut)"))


# --------------------------------------------------------------------------- #
# Pipelines
# --------------------------------------------------------------------------- #
def pipelines_of(doc) -> list[dict]:
    """Pipelines d'un document : objet seul, liste, {pipelines: [...]} (dinghyfile) ou modèle v2."""
    if isinstance(doc, list):
        return [p for d in doc for p in pipelines_of(d)]
    if not isinstance(doc, dict):
        return []
    if isinstance(doc.get("pipelines"), list):
        return [p for d in doc["pipelines"] for p in pipelines_of(d)]
    if doc.get("schema") == "v2" and isinstance(doc.get("pipeline"), dict):
        inner = dict(doc["pipeline"])
        inner.setdefault("name", as_dict(doc.get("metadata")).get("name") or doc.get("id"))
        return pipelines_of(inner)
    stages = [s for s in as_list(doc.get("stages")) if isinstance(s, dict)]
    if any(isinstance(s.get("type"), str) and ("refId" in s or "requisiteStageRefIds" in s) for s in stages):
        return [doc]
    return []


def shell_texts(stage: dict) -> list[str]:
    """Textes exécutés par un shell : étape script, conteneurs d'un Run Job lancés par sh -c."""
    out = []
    if stage.get("type") == "script" and isinstance(stage.get("command"), str):
        out.append(stage["command"])

    def visit(node):
        if isinstance(node, dict):
            parts = [str(x) for key in ("command", "args") for x in as_list(node.get(key))]
            if "image" in node and re.search(r"(^|[/ ])(ba|da|z|a)?sh\s+(-\w+\s+)*-\w*c\b", " ".join(parts[:4])):
                out.append("\n".join(parts))
            for v in node.values():
                visit(v)
        elif isinstance(node, list):
            for v in node:
                visit(v)
    visit(stage)
    return out


def has_judgment(stage: dict, by_ref: dict) -> bool:
    """Une étape Manual Judgment précède-t-elle (directement ou non) cette étape ?"""
    todo, seen = [str(r) for r in as_list(stage.get("requisiteStageRefIds"))], set()
    while todo:
        ref = todo.pop()
        if ref in seen or ref not in by_ref:
            continue
        seen.add(ref)
        if by_ref[ref].get("type") == "manualJudgment":
            return True
        todo += [str(r) for r in as_list(by_ref[ref].get("requisiteStageRefIds"))]
    return False


def check_pipeline(report, pipe: dict, where: str) -> None:
    name = str(pipe.get("name") or "?")
    target = f"{where} pipeline « {name} »"
    stages = [s for s in as_list(pipe.get("stages")) if isinstance(s, dict)]
    by_ref = {str(s.get("refId")): s for s in stages}
    safe_params = {str(p.get("name")) for p in as_list(pipe.get("parameterConfig"))
                   if isinstance(p, dict) and truthy(p.get("hasOptions"))}
    triggers = [t for t in as_list(pipe.get("triggers")) if isinstance(t, dict) and not falsy(t.get("enabled", True))]

    walk_secrets(report, "SPN-S03", {k: v for k, v in pipe.items() if k != "stages"}, target)
    for trig in triggers:
        ttype = trig.get("type")
        if ttype == "webhook" and not trig.get("payloadConstraints"):
            report.add("SPN-P03", target, f"source : {trig.get('source', '?')}")
        elif ttype == "docker" and not trig.get("tag"):
            report.add("SPN-P04", target, str(trig.get("repository") or ""))

    for stage in stages:
        stype, sname = str(stage.get("type")), str(stage.get("name") or stage.get("type"))
        starget = f"{target} étape « {sname} »"
        walk_secrets(report, "SPN-S03", stage, starget)
        for text in shell_texts(stage):
            for m in EXPRESSION.finditer(text):
                param = PARAM_NAME.search(m.group(0))
                if param and param.group(1) in safe_params:
                    continue
                payload = "payload" in m.group(0)  # contenu envoyé par l'appelant du webhook
                report.add("SPN-P01", starget, m.group(0)[:80], None if payload else "MEDIUM")
        if stype == "webhook" and str(stage.get("url") or "").startswith("http://"):
            report.add("SPN-P05", starget, str(stage["url"])[:80])
        manifests = as_list(stage.get("manifests")) + ([stage["manifest"]] if isinstance(stage.get("manifest"), dict) else [])
        if DEPLOY_STAGES.match(stype) and triggers and not has_judgment(stage, by_ref):
            places = [stage.get("account"), stage.get("credentials"), stage.get("namespaceOverride"), name, sname]
            places += [as_dict(as_dict(m).get("metadata")).get("namespace") for m in manifests]
            places += [as_dict(c).get("account") for c in as_list(stage.get("clusters"))]
            hit = next((str(x) for x in places if x and PROD.search(str(x))), None)
            if hit:
                report.add("SPN-P02", starget, f"« {hit} », déclencheur {triggers[0].get('type', '?')}")
        for obj in k8s.flatten(manifests):
            if obj.get("kind") != "Secret":  # secrets en clair déjà couverts par SPN-S03
                k8s.check_object(k8s.FilteredReport(report, {"K8S-W12"}), obj, starget, "file")


# --------------------------------------------------------------------------- #
# Fichiers
# --------------------------------------------------------------------------- #
def zones_of(root: str):
    """Zone d'un fichier (une installation) : son dépôt Git ; sans .git, le premier sous-dossier du chemin analysé ;
    si aucun .git n'existe sous le chemin analysé, tout le chemin forme une seule zone."""
    base = os.path.normpath(root if os.path.isdir(root) else os.path.dirname(root) or ".")
    git_roots = set()
    for dirpath, dirnames, _ in os.walk(base):
        if ".git" in dirnames:
            git_roots.add(os.path.normpath(dirpath))
        dirnames[:] = [d for d in dirnames if d not in k8s.SKIP_DIRS]

    def zone(path: str) -> str:
        parts = os.path.relpath(path, base).split(os.sep)[:-1]
        for i in range(len(parts), -1, -1):
            candidate = os.path.normpath(os.path.join(base, *parts[:i]))
            if candidate in git_roots:
                return candidate
        return base if not git_roots or not parts else os.path.join(base, parts[0])
    return zone


def discover(root: str) -> list[str]:
    if os.path.isfile(root):
        return [root]
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in k8s.SKIP_DIRS)
        for f in sorted(filenames):
            path = os.path.join(dirpath, f)
            hal = f == "config" and os.path.basename(dirpath) == ".hal"
            if hal or f == "dinghyfile" or f.lower().endswith((".yml", ".yaml", ".json")):
                try:
                    if os.path.getsize(path) <= 3_000_000:
                        out.append(path)
                except OSError:
                    continue
    return out


def load(path: str) -> tuple[str, list] | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if path.lower().endswith(".json") or os.path.basename(path) == "dinghyfile":
            return (text, [json.loads(text)]) if '"stages"' in text else None
        if not PROFILE.match(os.path.basename(path)) \
                and not re.search(r"^\s*(-\s+)?(kind|stages|deploymentConfigurations|schema)\s*:", text, re.M):
            return None
        return text, list(yaml.safe_load_all(text))
    except (OSError, ValueError, RecursionError, yaml.YAMLError):
        return None


def has_evidence(path: str, text: str, docs: list) -> bool:
    m = PROFILE.match(os.path.basename(path))
    if m and m.group(2) and m.group(1).lower() != "keel":  # *-local.yml : nom propre à Spinnaker
        return True
    for doc in docs:
        if isinstance(doc, dict) and ("deploymentConfigurations" in doc or doc.get("kind") == "SpinnakerService"
                                      or "clouddriver" in as_dict(doc.get("services"))):
            return True
    return bool(re.search(r"image:|images:", text) and IMAGE.search(text))


def check_files(report, root: str) -> dict:
    zone, loaded = zones_of(root), []
    states: dict[str, dict] = {}
    for path in discover(root):
        data = load(path)
        if not data:
            continue
        text, docs = data
        loaded.append((path, text, docs))
        if has_evidence(path, text, docs):
            states.setdefault(zone(path), new_state())
    stats = {"config": 0, "pipelines": 0}
    for path, text, docs in loaded:
        shown = k8s.rel(path, root) if os.path.isdir(root) else os.path.basename(path)
        m = IGNORE_COMMENT.search(text)
        rep = k8s.FilteredReport(report, {c.strip() for c in m.group(1).split(",")}) if m else report
        found = False
        for doc in docs:
            for pipe in pipelines_of(doc):
                check_pipeline(rep, pipe, shown)
                stats["pipelines"] += 1
                found = True
        state = states.get(zone(path))
        if state is not None:
            profile = PROFILE.match(os.path.basename(path))
            for doc in docs:
                if isinstance(doc, dict) and isinstance(doc.get("deploymentConfigurations"), list):
                    rep.add("SPN-C04", shown)
                    for conf in doc["deploymentConfigurations"]:
                        label = as_dict(conf).get("name") or "default"
                        check_hal(rep, as_dict(conf), f"{shown} ({label})", state)
                    found = True
                elif isinstance(doc, dict) and doc.get("kind"):
                    for obj in k8s.flatten([doc]):
                        check_manifest(rep, obj, shown, state)
                        found = found or obj.get("kind") == "SpinnakerService"
                    for img in as_list(doc.get("images")) if doc.get("kind") == "Kustomization" else []:
                        hit = IMAGE.search(str(as_dict(img).get("newName") or as_dict(img).get("name") or ""))
                        if hit and img.get("newTag"):
                            state["kustomize_tags"].setdefault(str(img["newTag"]), (shown, set()))[1].add(
                                hit.group(2).lower())
                elif profile:
                    check_profile(rep, profile.group(1).lower(), doc, shown, state)
                    found = True
            if profile and not docs:
                check_profile(rep, profile.group(1).lower(), None, shown, state)
        stats["config"] += found and not any(pipelines_of(d) for d in docs)
        if found:
            for i, row in enumerate(text.splitlines(), 1):
                if PRIVATE_KEY.search(row):
                    rep.add("SPN-S02", f"{shown}:{i}", "motif de clé privée")
                    break
    for z in sorted(states):
        finish(report, states[z], k8s.rel(z, root) if os.path.isdir(root) else root)
    return stats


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


def check_cluster(report, kubectl: list[str]) -> int:
    deployments, err = kget(kubectl, "deployments", "-A")
    if err:
        raise RuntimeError(err)
    services, _ = kget(kubectl, "spinnakerservices.spinnaker.io", "-A")  # opérateur, absent le plus souvent
    spin = [d for d in deployments
            if any(IMAGE.search(str(as_dict(c).get("image") or "")) for c in as_list(k8s.pod_template(d)[1].get("containers")))]
    if not spin and not services:
        report.add("SPN-I01", "cluster")
        return 0
    by_ns: dict[str, list[dict]] = {}
    for obj in spin + services:
        by_ns.setdefault(k8s.meta(obj)[1], []).append(obj)
    accounts = {(k8s.meta(d)[1], str(k8s.pod_template(d)[1].get("serviceAccountName") or "default")) for d in spin}
    for obj in kget(kubectl, "clusterrolebindings")[0]:
        check_manifest(report, obj, "cluster", new_state(), accounts)
    count = 0
    for ns, objects in sorted(by_ns.items()):
        state = new_state()
        for resource in ("services", "ingresses", "configmaps"):
            objects = objects + kget(kubectl, resource, "-n", ns)[0]
        for obj in objects:
            check_manifest(report, obj, "cluster", state)
        finish(report, state, f"cluster Namespace/{ns}")
        count += len(objects)
    return count


# --------------------------------------------------------------------------- #
# Affichage / main
# --------------------------------------------------------------------------- #
def print_catalog() -> None:
    current = None
    order = [c for c, _ in CATEGORIES]
    for cid, (sev, cat, title, _) in sorted(CATALOG.items(), key=lambda kv: (order.index(kv[1][1]), kv[0])):
        if cat != current:
            current = cat
            print(f"\n=== {k8s.CAT_LABEL[cat]} ===")
        print(f"  {cid}  {sev:<8} {title}")
    print(f"\n{len(CATALOG)} contrôles Spinnaker.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités Spinnaker")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Configuration (Halyard, Kustomize, *-local.yml), manifests ou pipelines JSON. Répétable.")
    ap.add_argument("--skip-cluster", action="store_true", help="Ne pas auditer l'installation Spinnaker du cluster.")
    ap.add_argument("--context", help="Contexte kubeconfig à utiliser.")
    ap.add_argument("--kubeconfig", help="Chemin du kubeconfig.")
    ap.add_argument("--include-system", action="store_true",
                    help="Accepté pour le mode multi-produits (sans effet : Spinnaker est cherché partout).")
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
        print(f"[*] Configuration et pipelines Spinnaker dans {root}...", file=sys.stderr)
        st = check_files(report, root)
        print(f"    {st['config']} fichier(s) de configuration, {st['pipelines']} pipeline(s)", file=sys.stderr)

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
        print("[*] Installation Spinnaker du cluster...", file=sys.stderr)
        try:
            n = check_cluster(report, kubectl)
        except RuntimeError as exc:
            print(f"Erreur : impossible d'interroger le cluster.\n{exc}", file=sys.stderr)
            return 2
        print(f"    {n} objet(s) analysé(s)", file=sys.stderr)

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
