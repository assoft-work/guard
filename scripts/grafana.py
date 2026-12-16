#!/usr/bin/env python3
"""
grafana.py - Audit des vulnérabilités et mauvaises configurations Grafana (tableaux de bord, sources de données).

Familles de contrôles (liste détaillée : python grafana.py --list-checks) :
  GRF-V  Versions       : CVE connues, version plus maintenue, image non épinglée
  GRF-A  Accès          : accès anonyme, mot de passe par défaut, inscription libre, SSO ouvert, auth proxy
  GRF-E  Exposition     : Grafana ouvert et joignable hors du cluster, LoadBalancer / NodePort, TLS absent
  GRF-H  Durcissement   : intégration en iframe, HTML non filtré, plugins non signés, cookies, snapshots publics
  GRF-R  Droits         : lecture de tous les Secrets du cluster, conteneur root ou privilégié
  GRF-S  Secrets        : identifiants en clair, clé privée, clé de chiffrement par défaut
  GRF-D  Données        : sources de données sans TLS vérifié, en accès direct ou en HTTP
  GRF-K  Continuité     : base de Grafana sur un volume temporaire

Sources analysées :
  --path DOSSIER   values Helm (grafana, kube-prometheus-stack), HelmRelease Flux, Application Argo CD, grafana.ini,
                   sources de données provisionnées, ressources de l'opérateur Grafana, manifests
  cluster          installation en place via kubectl (désactivable avec --skip-cluster)

Exemption : « # guard:ignore GRF-A01,GRF-K01 » dans un commentaire du fichier, valable pour tout le fichier ;
annotation guard/ignore sur un objet Kubernetes.

Droits nécessaires sur le cluster (lecture seule) : deployments, statefulsets, daemonsets, services, ingresses,
configmaps, clusterroles, clusterrolebindings, et httproutes si la ressource existe. Les Secrets ne sont jamais lus.

Exemples :
  python grafana.py --path . --skip-cluster     # configuration versionnée (CI, sans cluster)
  python grafana.py                             # Grafana du contexte courant
  python grafana.py --list-checks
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

import kubernetes as k8s  # noqa: E402  (Report, YAML, affichage, outils communs)

yaml = k8s.yaml
SEVERITIES, SEV_RANK = k8s.SEVERITIES, k8s.SEV_RANK

# Versions de Grafana recevant encore des correctifs (décembre 2026 ; à mettre à jour)
GRAFANA_MIN, GRAFANA_LTS = (13, 0), {(12, 4)}

CATALOG = {
    # ---- Versions --------------------------------------------------------
    "GRF-V01": ("HIGH", "grf-version", "Grafana vulnérable CVE-2021-43798 (lecture de fichiers du serveur sans compte)",
                "Mettre à jour Grafana (>= 8.0.7, 8.1.8, 8.2.7 ou 8.3.1)."),
    "GRF-V02": ("CRITICAL", "grf-version", "Grafana vulnérable CVE-2023-3128 (prise de compte par Azure AD)",
                "Mettre à jour Grafana (>= 8.5.27, 9.2.20, 9.3.16, 9.4.13 ou 9.5.4) et définir allowed_groups."),
    "GRF-V03": ("HIGH", "grf-version", "Grafana vulnérable CVE-2025-4123 (XSS et redirection ouverte)",
                "Mettre à jour Grafana (>= 10.4.19, 11.2.10, 11.3.7, 11.4.5, 11.5.5, 11.6.2 ou 12.0.1)."),
    "GRF-V04": ("HIGH", "grf-version", "Grafana vulnérable CVE-2026-33382 et CVE-2026-8609 (déni de service sans compte)",
                "Mettre à jour Grafana (>= 11.6.15, 12.2.9, 12.3.7, 12.4.4 ou 13.0.2)."),
    "GRF-V05": ("HIGH", "grf-version", "Grafana vulnérable CVE-2026-9703 (un lecteur peut modifier les alertes de Loki)",
                "Mettre à jour Grafana (>= 11.6.17, 12.1.11, 12.2.11, 12.3.9, 12.4.6 ou 13.0.4)."),
    "GRF-V06": ("CRITICAL", "grf-version", "Grafana vulnérable CVE-2026-27876 (exécution de code, sqlExpressions activé)",
                "Mettre à jour Grafana (>= 11.6.14, 12.1.10, 12.2.8, 12.3.6 ou 12.4.2) ou retirer sqlExpressions."),
    "GRF-V07": ("MEDIUM", "grf-version", "Version de Grafana qui ne reçoit plus de correctifs",
                "Passer à une version mineure maintenue."),
    "GRF-V08": ("MEDIUM", "grf-version", "Image de Grafana non épinglée (latest, main ou sans tag)",
                "Épingler une version publiée."),
    "GRF-V09": ("INFO", "grf-version", "Version de Grafana", "Suivre les avis de sécurité de Grafana Labs."),
    # ---- Accès -----------------------------------------------------------
    "GRF-A01": ("HIGH", "grf-access", "Accès anonyme activé : tableaux de bord et données lisibles sans compte",
                "Définir auth.anonymous.enabled: false."),
    "GRF-A02": ("HIGH", "grf-access", "Compte administrateur avec un mot de passe par défaut ou évident",
                "Définir admin.existingSecret avec un mot de passe unique, puis changer celui du compte existant."),
    "GRF-A03": ("MEDIUM", "grf-access", "Inscription libre : chacun peut créer un compte",
                "Définir users.allow_sign_up: false."),
    "GRF-A04": ("HIGH", "grf-access", "SSO ouvert à tout compte du fournisseur (GitHub, Google, GitLab, Azure)",
                "Restreindre avec allowed_organizations, allowed_domains, allowed_groups ou hosted_domain."),
    "GRF-A05": ("HIGH", "grf-access", "Auth proxy sans liste d'adresses autorisées : identité falsifiable par un en-tête",
                "Définir auth.proxy.whitelist avec l'adresse du proxy."),
    "GRF-A06": ("MEDIUM", "grf-access", "Rôle Editor ou Admin attribué d'office aux nouveaux comptes",
                "Définir users.auto_assign_org_role: Viewer."),
    "GRF-A07": ("MEDIUM", "grf-access", "Protection contre les essais de mots de passe désactivée",
                "Retirer security.disable_brute_force_login_protection."),
    # ---- Exposition ------------------------------------------------------
    "GRF-E01": ("CRITICAL", "grf-exposure", "Grafana ouvert (anonyme ou mot de passe par défaut) et exposé hors du cluster",
                "Fermer l'accès anonyme ou changer le mot de passe, avant toute exposition."),
    "GRF-E02": ("MEDIUM", "grf-exposure", "Grafana exposé directement, sans TLS (LoadBalancer ou NodePort)",
                "Remettre ClusterIP et passer par un Ingress avec TLS."),
    "GRF-E03": ("MEDIUM", "grf-exposure", "Ingress sans TLS : mots de passe et sessions en clair",
                "Ajouter la section tls à l'Ingress."),
    # ---- Durcissement ----------------------------------------------------
    "GRF-H01": ("MEDIUM", "grf-hardening", "Intégration dans une iframe autorisée (détournement de clic)",
                "Définir security.allow_embedding: false."),
    "GRF-H02": ("MEDIUM", "grf-hardening", "HTML et scripts non filtrés dans les panneaux (XSS)",
                "Définir panels.disable_sanitize_html: false."),
    "GRF-H03": ("MEDIUM", "grf-hardening", "Plugins non signés autorisés",
                "Retirer plugins.allow_loading_unsigned_plugins ; n'utiliser que des plugins signés."),
    "GRF-H04": ("LOW", "grf-hardening", "Plugins installés sans version figée", "Écrire le nom suivi de la version (nom 1.2.3)."),
    "GRF-H05": ("LOW", "grf-hardening", "Cookie de session envoyé aussi en HTTP", "Définir security.cookie_secure: true."),
    "GRF-H06": ("LOW", "grf-hardening", "Publication d'instantanés sur un site externe autorisée",
                "Définir snapshots.external_enabled: false."),
    # ---- Droits ----------------------------------------------------------
    "GRF-R01": ("HIGH", "grf-rights", "Compte de service de Grafana autorisé à lire tous les Secrets du cluster",
                "Définir rbac.namespaced: true, ou limiter les sidecars aux ConfigMaps."),
    "GRF-R02": ("MEDIUM", "grf-rights", "Grafana exécuté en root ou en conteneur privilégié",
                "Définir runAsNonRoot: true, runAsUser: 472 et privileged: false."),
    # ---- Secrets ---------------------------------------------------------
    "GRF-S01": ("HIGH", "grf-secret", "Identifiant en clair dans la configuration de Grafana",
                "Utiliser un Secret (admin.existingSecret, envValueFrom, $__file{...}), puis changer la valeur."),
    "GRF-S02": ("CRITICAL", "grf-secret", "Clé privée ou jeton reconnaissable dans la configuration de Grafana",
                "Retirer la valeur du dépôt et la révoquer immédiatement."),
    "GRF-S03": ("MEDIUM", "grf-secret", "Clé de chiffrement par défaut (publique) pour les mots de passe des sources de données",
                "Définir security.secret_key (GF_SECURITY_SECRET_KEY depuis un Secret) avant d'ajouter des sources."),
    # ---- Données ---------------------------------------------------------
    "GRF-D01": ("MEDIUM", "grf-data", "Source de données jointe sans vérification du certificat",
                "Retirer tlsSkipVerify et fournir le certificat de l'autorité (tlsCACert)."),
    "GRF-D02": ("MEDIUM", "grf-data", "Source de données en accès direct : identifiants envoyés au navigateur",
                "Définir access: proxy."),
    "GRF-D03": ("MEDIUM", "grf-data", "Source de données externe jointe en HTTP", "Utiliser une URL https://."),
    # ---- Continuité ------------------------------------------------------
    "GRF-K01": ("MEDIUM", "grf-storage", "Base de Grafana sur un volume temporaire : comptes et tableaux perdus avec le pod",
                "Définir persistence.enabled: true, ou une base externe (database.type: postgres)."),
    # ---- Information -----------------------------------------------------
    "GRF-I01": ("INFO", "grf-version", "Grafana non détecté dans le cluster", "Rien à auditer côté cluster."),
}

CATEGORIES = [("grf-version", "VERSIONS GRAFANA"), ("grf-access", "ACCÈS GRAFANA"), ("grf-exposure", "EXPOSITION GRAFANA"),
              ("grf-hardening", "DURCISSEMENT GRAFANA"), ("grf-rights", "DROITS GRAFANA"), ("grf-secret", "SECRETS GRAFANA"),
              ("grf-data", "SOURCES DE DONNÉES GRAFANA"), ("grf-storage", "CONTINUITÉ GRAFANA")]
k8s.CATALOG.update(CATALOG)
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
    k8s.CAT_LABEL[_cat] = _label

IMAGE = re.compile(r"(?:^|/)grafana(?:-oss|-enterprise)?(?=[:@]|$)")
AUTH_NOTE = re.compile(r"auth-(url|type|secret|signin)|middlewares")

# Première version du chart « grafana » livrant chaque version de Grafana (index de grafana-community)
CHART_VERSIONS = [
    ((6, 17, 0), "8.2.1"), ((6, 17, 4), "8.2.2"), ((6, 17, 5), "8.2.3"), ((6, 17, 7), "8.2.5"),
    ((6, 18, 1), "8.3.0"), ((6, 18, 2), "8.3.1"), ((6, 19, 2), "8.3.2"), ((6, 19, 3), "8.3.3"),
    ((6, 20, 3), "8.3.4"), ((6, 21, 4), "8.3.5"), ((6, 21, 7), "8.3.6"), ((6, 23, 0), "8.4.2"),
    ((6, 26, 0), "8.4.5"), ((6, 26, 1), "8.4.6"), ((6, 26, 6), "8.5.0"), ((6, 29, 3), "8.5.2"),
    ((6, 29, 4), "8.5.3"), ((6, 31, 0), "9.0.1"), ((6, 32, 0), "9.0.2"), ((6, 32, 3), "9.0.3"),
    ((6, 32, 7), "9.0.4"), ((6, 32, 10), "9.0.5"), ((6, 33, 1), "9.1.1"), ((6, 37, 1), "9.1.2"),
    ((6, 37, 3), "9.1.4"), ((6, 38, 1), "9.1.5"), ((6, 38, 7), "9.1.6"), ((6, 40, 2), "9.1.7"),
    ((6, 40, 5), "9.2.0"), ((6, 42, 4), "9.2.1"), ((6, 43, 1), "9.2.2"), ((6, 43, 3), "9.2.3"),
    ((6, 43, 5), "9.2.4"), ((6, 44, 4), "9.2.5"), ((6, 44, 11), "9.3.0"), ((6, 47, 1), "9.3.1"),
    ((6, 50, 5), "9.3.6"), ((6, 51, 2), "9.3.8"), ((6, 52, 0), "9.4.3"), ((6, 52, 8), "9.4.7"),
    ((6, 56, 0), "9.5.1"), ((6, 56, 4), "9.5.2"), ((6, 57, 1), "9.5.3"), ((6, 57, 4), "9.5.5"),
    ((6, 58, 0), "10.0.1"), ((6, 58, 3), "10.0.2"), ((6, 58, 7), "10.0.3"), ((6, 59, 0), "10.1.0"),
    ((6, 59, 1), "10.1.1"), ((6, 59, 5), "10.1.2"), ((6, 60, 3), "10.1.4"), ((6, 60, 6), "10.1.5"),
    ((7, 0, 11), "10.2.2"), ((7, 0, 22), "10.2.3"), ((7, 3, 0), "10.3.1"), ((7, 3, 1), "10.3.3"),
    ((7, 3, 7), "10.4.0"), ((7, 3, 8), "10.4.1"), ((7, 3, 12), "10.4.3"), ((8, 0, 0), "11.0.0"),
    ((8, 2, 1), "11.1.0"), ((8, 4, 1), "11.1.3"), ((8, 4, 5), "11.1.4"), ((8, 4, 9), "11.1.5"),
    ((8, 5, 1), "11.2.0"), ((8, 5, 2), "11.2.1"), ((8, 5, 3), "11.2.2"), ((8, 5, 7), "11.2.2-security-01"),
    ((8, 5, 9), "11.3.0"), ((8, 6, 1), "11.3.1"), ((8, 7, 0), "11.4.0"), ((8, 8, 6), "11.4.1"),
    ((8, 9, 0), "11.5.1"), ((8, 10, 1), "11.5.2"), ((8, 11, 0), "11.6.0"), ((8, 13, 0), "11.6.0-security-01"),
    ((8, 13, 1), "11.6.1"), ((9, 0, 0), "12.0.0"), ((9, 1, 1), "12.0.0-security-01"), ((9, 2, 2), "12.0.1"),
    ((9, 2, 6), "12.0.1-security-01"), ((9, 2, 7), "12.0.2"), ((9, 3, 0), "12.1.0"), ((9, 4, 2), "12.1.1"),
    ((10, 1, 0), "12.2.0"), ((10, 1, 3), "12.2.1"), ((10, 1, 5), "12.3.0"), ((10, 4, 1), "12.3.1"),
    ((11, 0, 1), "12.3.2"), ((11, 1, 2), "12.3.3"), ((11, 2, 0), "12.4.0"), ((11, 3, 1), "12.4.1"),
    ((11, 3, 5), "12.4.2"), ((11, 6, 1), "12.4.3"), ((12, 0, 0), "13.0.0"), ((12, 1, 1), "13.0.1"),
    ((12, 3, 2), "13.0.1-security-01"), ((12, 4, 5), "13.0.2"), ((12, 5, 0), "13.1.0"), ((12, 7, 3), "13.1.1"),
    ((12, 10, 3), "13.1.2"), ((12, 10, 4), "13.1.3"), ((12, 11, 0), "13.2.0"), ((13, 1, 0), "13.2.1"),
    ((13, 2, 5), "13.2.2"), ((13, 2, 7), "13.2.3"), ((13, 5, 1), "13.2.4"), ((14, 2, 0), "13.3.0"),
    ((14, 4, 1), "13.3.1"), ((14, 5, 1), "13.3.2"), ((14, 8, 0), "13.4.0"),
]
STACK_PASSWORD_FIXED = (80, 0, 0)  # kube-prometheus-stack : adminPassword: prom-operator par défaut avant cette version

# Plages vulnérables : [première version, première version corrigée[
CVE_2021_43798 = [((8, 0, 0), (8, 0, 7)), ((8, 1, 0), (8, 1, 8)), ((8, 2, 0), (8, 2, 7)), ((8, 3, 0), (8, 3, 1))]
CVE_2023_3128 = [((6, 7, 0), (8, 5, 27)), ((9, 0, 0), (9, 2, 20)), ((9, 3, 0), (9, 3, 16)), ((9, 4, 0), (9, 4, 13)),
                 ((9, 5, 0), (9, 5, 4))]
CVE_2025_4123 = [((0, 0, 0), (10, 4, 19)), ((11, 0, 0), (11, 2, 10)), ((11, 3, 0), (11, 3, 7)), ((11, 4, 0), (11, 4, 5)),
                 ((11, 5, 0), (11, 5, 5)), ((11, 6, 0), (11, 6, 2)), ((12, 0, 0), (12, 0, 1))]
CVE_2026_33382 = [((11, 6, 0), (11, 6, 15)), ((12, 2, 0), (12, 2, 9)), ((12, 3, 0), (12, 3, 7)), ((12, 4, 0), (12, 4, 4)),
                  ((13, 0, 0), (13, 0, 2))]
CVE_2026_9703 = [((8, 0, 0), (11, 6, 17)), ((12, 0, 0), (12, 1, 11)), ((12, 2, 0), (12, 2, 11)), ((12, 3, 0), (12, 3, 9)),
                 ((12, 4, 0), (12, 4, 6)), ((13, 0, 0), (13, 0, 4))]
CVE_2026_27876 = [((11, 6, 0), (11, 6, 14)), ((12, 0, 0), (12, 1, 10)), ((12, 2, 0), (12, 2, 8)), ((12, 3, 0), (12, 3, 6)),
                  ((12, 4, 0), (12, 4, 2))]

WEAK_PASSWORDS = {"admin", "password", "grafana", "prom-operator", "strongpassword", "changeme", "admin123", "123456",
                  "secret", "motdepasse", "administrator"}
DEFAULT_SECRET_KEY = "SW2YcwTIb9zpOOhoPsMm"  # valeur publique du fichier defaults.ini
REF = "$secret"  # valeur fournie par un Secret ou une ConfigMap : non lue
PLACEHOLDER = re.compile(r"change[_-]?(me|it|this)|replace[_-]?(me|this)|example|xxxx|todo|your[_-]", re.I)
REFERENCE = re.compile(r"^(\$|\{\{|<|ENC\[|secret://|vault:)|^\*+$")
NOT_SECRET_KEY = re.compile(r"(ref|id|file|path|name|url|enabled|existing\w*|type|length|ttl|mount|monitor|policy)$", re.I)
IGNORE_COMMENT = re.compile(r"guard:ignore[=: ]\s*((?:GRF|K8S)-[A-Z0-9 ,\-]+)")


def truthy(value) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes")


def falsy(value) -> bool:
    return str(value).strip().lower() in ("false", "0", "no")


def as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def as_list(value) -> list:
    return value if isinstance(value, list) else []


def dig(node, path: str, default=None):
    """dig(values, "persistence.enabled") : valeur imbriquée, ou default."""
    for key in path.split("."):
        if not isinstance(node, dict) or key not in node:
            return default
        node = node[key]
    return default if node is None else node


def load_yaml(text) -> dict:
    try:
        return as_dict(yaml.safe_load(text)) if isinstance(text, str) else {}
    except yaml.YAMLError:
        return {}


def filtered(report, obj: dict):
    ignored = k8s.ignored_ids(obj)
    return k8s.FilteredReport(report, ignored) if ignored else report


# --------------------------------------------------------------------------- #
# Réglages : grafana.ini et variables GF_<SECTION>_<CLÉ>, qui l'emportent sur le fichier
# --------------------------------------------------------------------------- #
def parse_ini(text: str) -> dict[str, dict]:
    out, section = {}, ""
    for row in text.splitlines():
        row = row.strip()
        m = re.match(r"\[([^\]]+)\]$", row)
        if m:
            section = m.group(1).strip()
        elif "=" in row and row[0] not in ";#":
            key, value = row.split("=", 1)
            out.setdefault(section, {})[key.strip()] = value.strip().strip('"').strip("'")
    return out


class Settings:
    def __init__(self, ini=None, env: dict | None = None):
        self.ini = parse_ini(ini) if isinstance(ini, str) else {str(k): as_dict(v) for k, v in as_dict(ini).items()}
        self.env = {str(k).upper(): v for k, v in (env or {}).items()}

    def get(self, section: str, key: str, default=None):
        name = f"GF_{section}_{key}".upper().replace(".", "_").replace("-", "_")
        if name in self.env:
            return self.env[name]
        if name + "__FILE" in self.env:
            return REF
        value = self.ini.get(section, {}).get(key)
        return default if value is None else value

    def toggle(self, name: str) -> bool:
        return name in re.split(r"[\s,]+", str(self.get("feature_toggles", "enable", ""))) \
            or truthy(self.get("feature_toggles", name))


def container_env(container: dict) -> dict:
    return {str(e.get("name")): (e["value"] if "value" in e else REF) for e in map(as_dict, as_list(container.get("env")))}


def public_sso(conf: Settings) -> list[str]:
    """Fournisseurs où tout le monde peut créer un compte, activés sans restriction."""
    out = []
    for name, limits in (("github", ("allowed_organizations", "team_ids", "allowed_domains")),
                         ("google", ("allowed_domains", "hosted_domain", "allowed_groups")),
                         ("gitlab", ("allowed_groups", "allowed_domains", "allowed_projects")),
                         ("azuread", ("allowed_groups", "allowed_organizations", "allowed_domains"))):
        section = f"auth.{name}"
        if not truthy(conf.get(section, "enabled")) or any(conf.get(section, k) for k in limits) \
                or falsy(conf.get(section, "allow_sign_up", True)):
            continue
        url = str(conf.get(section, "auth_url", ""))
        public = {"github": not url or "//github.com" in url, "gitlab": not url or "//gitlab.com" in url, "google": True,
                  "azuread": bool(re.search(r"/(common|organizations|consumers)/", url))}
        if public[name]:
            out.append(section)
    return out


def check_settings(report, conf: Settings, target: str) -> bool:
    """Contrôle les réglages de Grafana ; renvoie True si l'accès est ouvert (anonyme ou mot de passe évident)."""
    anonymous, password = truthy(conf.get("auth.anonymous", "enabled")), conf.get("security", "admin_password")
    if anonymous:
        role = str(conf.get("auth.anonymous", "org_role", "Viewer"))
        report.add("GRF-A01", target, f"auth.anonymous : rôle {role}", "CRITICAL" if role in ("Admin", "Editor") else None)
    weak = password is not None and str(password).lower() in WEAK_PASSWORDS
    if weak:
        report.add("GRF-A02", target, "security.admin_password")
    if truthy(conf.get("users", "allow_sign_up")):
        report.add("GRF-A03", target, "users.allow_sign_up: true")
    sso = public_sso(conf)
    if sso:
        report.add("GRF-A04", target, ", ".join(sso))
    if truthy(conf.get("auth.proxy", "enabled")) and not conf.get("auth.proxy", "whitelist"):
        report.add("GRF-A05", target, "auth.proxy.whitelist absent")
    if str(conf.get("users", "auto_assign_org_role", "Viewer")) in ("Editor", "Admin"):
        report.add("GRF-A06", target, f"users.auto_assign_org_role: {conf.get('users', 'auto_assign_org_role')}")
    for cid, section, key in (("GRF-A07", "security", "disable_brute_force_login_protection"),
                              ("GRF-H01", "security", "allow_embedding"), ("GRF-H02", "panels", "disable_sanitize_html")):
        if truthy(conf.get(section, key)):
            report.add(cid, target, f"{section}.{key}: true")
    unsigned = conf.get("plugins", "allow_loading_unsigned_plugins")
    if unsigned:
        report.add("GRF-H03", target, f"plugins.allow_loading_unsigned_plugins: {str(unsigned)[:80]}")
    if str(conf.get("server", "root_url", "")).startswith("https://") and not truthy(conf.get("security", "cookie_secure")):
        report.add("GRF-H05", target, "root_url en https, cookie_secure absent ou false")
    if str(conf.get("security", "secret_key", "")) == DEFAULT_SECRET_KEY:
        report.add("GRF-S03", target, "security.secret_key : valeur publique de defaults.ini")
    return anonymous or weak


def check_defaults(report, conf: Settings, target: str) -> None:
    """Réglages dont l'absence pose problème : à n'appeler que si toute la configuration est connue."""
    if conf.get("security", "secret_key") is None:
        report.add("GRF-S03", target, "security.secret_key absent")
    if not falsy(conf.get("snapshots", "external_enabled", True)):
        report.add("GRF-H06", target, "snapshots.external_enabled: true (par défaut)")


def external_database(conf: Settings) -> bool:
    return str(conf.get("database", "type", "sqlite3")) != "sqlite3" or bool(conf.get("database", "url"))


# --------------------------------------------------------------------------- #
# Versions
# --------------------------------------------------------------------------- #
def parse_version(tag) -> tuple[int, int, int] | None:
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", str(tag or ""))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def affected(ver: tuple, ranges: list) -> bool:
    return any(first <= ver < fixed for first, fixed in ranges)


def check_version(report, version, target: str, note: str = "", conf: Settings | None = None, loki: bool = False) -> None:
    """conf : réglages connus ; loki : une source de données Loki est déclarée."""
    ver = parse_version(version)
    if not ver:
        return
    shown = ".".join(map(str, ver)) + note
    report.add("GRF-V09", target, shown)
    if affected(ver, CVE_2021_43798):
        report.add("GRF-V01", target, shown)
    if affected(ver, CVE_2023_3128):
        azure = conf and truthy(conf.get("auth.azuread", "enabled"))
        report.add("GRF-V02", target, shown + (", Azure AD utilisé" if azure else ", seulement si Azure AD est utilisé"),
                   None if azure else "LOW")
    if affected(ver, CVE_2025_4123) and "security" not in str(version):  # 11.6.1+security-01... : corrigée
        report.add("GRF-V03", target, shown)
    if affected(ver, CVE_2026_33382):
        report.add("GRF-V04", target, shown)
    if affected(ver, CVE_2026_9703):
        report.add("GRF-V05", target, shown + (", source Loki déclarée" if loki else ", seulement avec une source Loki"),
                   None if loki else "LOW")
    if conf and affected(ver, CVE_2026_27876) and conf.toggle("sqlExpressions"):
        report.add("GRF-V06", target, shown)
    if ver[:2] < GRAFANA_MIN and ver[:2] not in GRAFANA_LTS:
        report.add("GRF-V07", target, shown)


def check_image(report, image: str, target: str, conf: Settings | None = None, loki: bool = False) -> None:
    _, tag, digest = k8s.split_image(image)
    if not digest and tag in ("", "latest", "main", "master"):
        report.add("GRF-V08", target, image)
    else:
        check_version(report, tag, target, "", conf, loki)


def chart_app(version) -> str | None:
    ver = parse_version(version)
    return next((app for first, app in reversed(CHART_VERSIONS) if ver and ver >= first), None)


# --------------------------------------------------------------------------- #
# Secrets
# --------------------------------------------------------------------------- #
def check_secrets(report, node, target: str, path: str = "") -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            here, key = f"{path}.{k}" if path else str(k), str(k).replace("-", "_")
            if isinstance(v, (dict, list)):
                check_secrets(report, v, target, here)
            elif isinstance(v, (str, int)) and not isinstance(v, bool):
                text = str(v).strip()
                if len(text) < 4 or REFERENCE.search(text) or text == DEFAULT_SECRET_KEY \
                        or (re.search(r"admin_?password$", key, re.I) and text.lower() in WEAK_PASSWORDS):
                    continue  # vide, référence, ou déjà signalé
                in_url = bool(re.match(r"\w+://[^/:@\s]+:[^@\s$]{4,}@", text))
                header = bool(re.match(r"httpHeaderValue\d+$", str(k)))
                if in_url or header or (not NOT_SECRET_KEY.search(key) and k8s.is_secret_value(key, text)):
                    example = bool(PLACEHOLDER.search(text))
                    report.add("GRF-S01", target, here + (" (identifiants dans l'URL)" if in_url else " = ****")
                               + (" (valeur d'exemple à remplacer)" if example else ""), "LOW" if example else None)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            check_secrets(report, v, target, f"{path}[{i}]")


# --------------------------------------------------------------------------- #
# Sources de données
# --------------------------------------------------------------------------- #
def is_internal(url: str) -> bool:
    """URL qui ne quitte pas le cluster : nom court, service.namespace ou adresse locale."""
    host = re.sub(r"^https?://(?:[^/@]*@)?", "", url).split("/")[0].split(":")[0]
    return "." not in host or host.startswith("127.") or bool(re.search(r"\.svc(\.|$)|\.cluster\.local$", host)) \
        or bool(re.fullmatch(r"[\w-]+\.[\w-]+", host) and not re.search(r"\.(com|fr|net|org|io|eu|dev|local|lan)$", host))


def check_datasources(report, items, target: str) -> bool:
    """Renvoie True si l'une des sources est un Loki."""
    loki = False
    for ds in map(as_dict, as_list(items)):
        loki = loki or ds.get("type") == "loki"
        shown, url = f"{target} source « {ds.get('name', '?')} »", str(ds.get("url") or "")
        if truthy(dig(ds, "jsonData.tlsSkipVerify")):
            report.add("GRF-D01", shown, "jsonData.tlsSkipVerify: true")
        if ds.get("access") in ("direct", "browser"):
            report.add("GRF-D02", shown, f"access: {ds['access']}")
        if url.startswith("http://") and not is_internal(url):
            report.add("GRF-D03", shown, re.sub(r"//[^/@]*@", "//****@", url))
        check_secrets(report, ds, shown)
    return loki


# --------------------------------------------------------------------------- #
# Values Helm
# --------------------------------------------------------------------------- #
VALUE_KEYS = {"grafana.ini", "adminPassword", "dashboardProviders", "additionalDataSources", "defaultDashboardsEnabled",
              "dashboardsConfigMaps"}


def is_grafana_values(v: dict) -> bool:
    return bool(VALUE_KEYS & set(v)) or (isinstance(dig(v, "image.repository"), str)
                                         and bool(IMAGE.search(v["image"]["repository"])))


def check_grafana_values(report, v: dict, target: str, chart_version=None, complete: bool = True, stack=None) -> None:
    """stack : version de kube-prometheus-stack quand Grafana y est inclus (« ? » si elle est inconnue)."""
    env = {**as_dict(v.get("env")), **{k: REF for k in as_dict(v.get("envValueFrom"))}}
    conf = Settings(v.get("grafana.ini"), env)
    hidden = bool(v.get("envFromSecret") or v.get("envFromSecrets") or v.get("envFromConfigMaps"))  # réglages non lus
    if dig(v, "admin.existingSecret"):
        conf.env["GF_SECURITY_ADMIN_PASSWORD"] = REF
    elif v.get("adminPassword") is not None:
        conf.env["GF_SECURITY_ADMIN_PASSWORD"] = v["adminPassword"]
    elif stack and complete and (parse_version(stack) or (999,)) < STACK_PASSWORD_FIXED:
        conf.env["GF_SECURITY_ADMIN_PASSWORD"] = "prom-operator"
    opened = check_settings(report, conf, target)
    if complete and not hidden:
        check_defaults(report, conf, target)

    loki = check_datasources(report, v.get("additionalDataSources"), target)
    for doc in as_dict(v.get("datasources")).values():
        loki = check_datasources(report, as_dict(doc).get("datasources"), target) or loki
    tag = dig(v, "image.tag")
    if tag:
        check_version(report, tag, target, "", conf, loki)
    elif chart_app(chart_version):
        check_version(report, chart_app(chart_version), target, f" (chart {chart_version})", conf, loki)

    stype, ingress = dig(v, "service.type"), truthy(dig(v, "ingress.enabled"))
    direct = stype in ("LoadBalancer", "NodePort")
    guarded = bool(AUTH_NOTE.search(json.dumps(dig(v, "ingress.annotations", {}))))
    ways = ([f"service.type: {stype}"] if direct else []) + (["ingress.enabled: true"] if ingress and not guarded else []) \
        + [f"route.{n}.enabled: true" for n, r in as_dict(v.get("route")).items() if truthy(as_dict(r).get("enabled"))]
    if opened and ways:
        report.add("GRF-E01", target, ", ".join(ways))
    if direct:
        report.add("GRF-E02", target, f"service.type: {stype}")
    if ingress and not dig(v, "ingress.tls"):
        report.add("GRF-E03", target, "ingress.tls absent")

    floating = [str(p) for p in as_list(v.get("plugins")) if not re.search(r"\d+\.\d+", str(p))]
    if floating:
        report.add("GRF-H04", target, ", ".join(floating[:5]))
    sidecars = [n for n in ("alerts", "dashboards", "datasources", "plugins", "notifiers")
                if truthy(dig(v, f"sidecar.{n}.enabled", bool(stack and complete and n in ("dashboards", "datasources"))))]
    if sidecars and not truthy(dig(v, "rbac.namespaced")) and not falsy(dig(v, "rbac.create", True)):
        report.add("GRF-R01", target, f"sidecar {', '.join(sidecars)} : ClusterRole sur configmaps et secrets", "MEDIUM")
    if str(dig(v, "securityContext.runAsUser", "")) == "0" or truthy(dig(v, "containerSecurityContext.privileged")):
        report.add("GRF-R02", target)
    if complete and not truthy(dig(v, "persistence.enabled")) and not external_database(conf):
        report.add("GRF-K01", target, "persistence.enabled: false (par défaut)")
    check_secrets(report, {k: x for k, x in v.items() if k not in ("datasources", "additionalDataSources")}, target)


def check_values(report, v, target: str, chart: str = "", chart_version=None, complete: bool = True) -> bool:
    """Values du chart grafana, ou d'un chart parent qui l'embarque (clé grafana)."""
    v, sub = as_dict(v), as_dict(as_dict(v).get("grafana"))
    if is_grafana_values(v) or (chart == "grafana" and v):
        check_grafana_values(report, v, target, chart_version, complete)
        return True
    stack = chart == "kube-prometheus-stack" or bool({"prometheusOperator", "defaultRules"} & set(v)) \
        or "prometheusSpec" in as_dict(v.get("prometheus"))
    if falsy(sub.get("enabled", True)) or not (is_grafana_values(sub) or (stack and (sub or chart))):
        return False
    check_grafana_values(report, sub, f"{target} (sous-chart grafana)", None, complete,
                         (chart_version or "?") if stack else None)
    return True


def check_release(report, obj: dict, target: str) -> bool:
    """HelmRelease Flux ou Application Argo CD. Sans chart (complément Kustomize), les valeurs par défaut sont ignorées."""
    spec, found = as_dict(obj.get("spec")), False
    releases = []
    if obj.get("kind") == "HelmRelease":
        releases.append((dig(spec, "chart.spec.chart") or dig(spec, "chartRef.name") or "", dig(spec, "chart.spec.version"),
                         as_dict(spec.get("values")), bool(spec.get("valuesFrom"))))
    for src in map(as_dict, [spec.get("source"), *as_list(spec.get("sources"))]):
        if obj.get("kind") == "Application" and src.get("chart"):
            helm = as_dict(src.get("helm"))
            releases.append((src["chart"], src.get("targetRevision"), as_dict(helm.get("valuesObject"))
                             or load_yaml(helm.get("values")), bool(helm.get("valueFiles"))))
    for chart, version, values, elsewhere in releases:
        chart = str(chart).split("/")[-1]
        if check_values(report, values, target, chart, version, complete=bool(chart and values) and not elsewhere):
            found = True
        elif chart == "grafana":  # values vides ou fournies ailleurs
            check_version(report, chart_app(version), target, f" (chart {version})")
            found = True
    return found


# --------------------------------------------------------------------------- #
# Objets Kubernetes
# --------------------------------------------------------------------------- #
def grafana_container(obj: dict) -> dict:
    if obj.get("kind") in ("Deployment", "StatefulSet", "DaemonSet"):
        for c in map(as_dict, as_list(as_dict(k8s.pod_template(obj)[1]).get("containers"))):
            if IMAGE.search(str(c.get("image") or "")):
                return c
    return {}


def check_workload(report, obj: dict, container: dict, ini: str | None, target: str, loki: bool) -> bool:
    """Renvoie True si l'accès à Grafana est ouvert. ini : contenu de grafana.ini, ou None s'il n'a pas été trouvé."""
    spec, env = as_dict(k8s.pod_template(obj)[1]), container_env(container)
    conf = Settings(ini or "", env)
    check_image(report, str(container.get("image") or ""), target, conf, loki)
    opened = check_settings(report, conf, target)
    mounted = any(str(as_dict(m).get("mountPath", "")).startswith("/etc/grafana") and "provisioning" not in str(m)
                  for m in as_list(container.get("volumeMounts")))
    if not container.get("envFrom") and (ini is not None or not mounted):  # sinon, des réglages restent inconnus
        check_defaults(report, conf, target)
        if conf.get("security", "admin_password") is None and not truthy(conf.get("security", "disable_initial_admin_creation")):
            report.add("GRF-A02", target, "aucun mot de passe défini : admin / admin au premier démarrage")
            opened = True
    check_secrets(report, env, target, "env")
    sc = {**as_dict(spec.get("securityContext")), **as_dict(container.get("securityContext"))}
    if truthy(sc.get("privileged")) or str(sc.get("runAsUser", "")) == "0":
        report.add("GRF-R02", target, "privileged: true" if truthy(sc.get("privileged")) else "runAsUser: 0")
    data = str(conf.get("paths", "data", "/var/lib/grafana")).rstrip("/")
    volumes = {v.get("name"): v for v in map(as_dict, as_list(spec.get("volumes")))}
    mounts = [m for m in map(as_dict, as_list(container.get("volumeMounts"))) if str(m.get("mountPath", "")).rstrip("/") == data]
    if not external_database(conf) and (not mounts or any("emptyDir" in volumes.get(m.get("name"), {}) for m in mounts)):
        report.add("GRF-K01", target, f"{data} " + ("monté sur un emptyDir" if mounts else "sans volume"))
    return opened


def check_routes(report, where: str, objects: list[dict], workloads: list[dict], opened: bool) -> None:
    """Services, Ingress et HTTPRoutes qui mènent à Grafana hors du cluster."""
    services = {k8s.meta(o)[2]: as_dict(dig(o, "spec.selector")) for o in objects if o.get("kind") == "Service"}

    def leads(service: str) -> bool:
        selector = services.get(service)
        if not selector or not workloads:
            return bool(re.search(r"(^|-)grafana$", service))
        return any(all(as_dict(k8s.pod_template(o)[0].get("labels")).get(k) == v for k, v in selector.items())
                   for o in workloads)

    for obj in objects:
        kind, spec = obj.get("kind"), as_dict(obj.get("spec"))
        rep, target, exposed, detail = filtered(report, obj), f"{where} {k8s.obj_label(obj)}", False, ""
        if kind == "Service" and spec.get("type") in ("LoadBalancer", "NodePort") and leads(k8s.meta(obj)[2]):
            exposed, detail = True, f"type {spec['type']}"
            rep.add("GRF-E02", target, detail)
        elif kind == "Ingress" and any(map(leads, re.findall(r'"(?:name|serviceName)": "([^"]+)"', json.dumps(spec)))):
            exposed = not AUTH_NOTE.search(json.dumps(as_dict(obj.get("metadata")).get("annotations") or {}))
            detail = "Ingress sans annotation d'authentification"
            if not spec.get("tls"):
                rep.add("GRF-E03", target)
        elif kind == "HTTPRoute":
            exposed = any(leads(str(as_dict(b).get("name"))) for r in as_list(spec.get("rules"))
                          for b in as_list(as_dict(r).get("backendRefs")))
            detail = "HTTPRoute"
        if exposed and opened:
            rep.add("GRF-E01", target, detail)


def check_objects(report, where: str, objects: list[dict], live: bool) -> tuple[int, set[tuple[str, str]]]:
    """Objets d'un namespace (ou d'un dossier de manifests) : nombre d'éléments reconnus, comptes de service."""
    count, accounts, loki, opened, inis = 0, set(), False, False, {}
    workloads = [o for o in objects if grafana_container(o)]
    for obj in objects:
        rep, target = filtered(report, obj), f"{where} {k8s.obj_label(obj)}"
        if obj.get("kind") == "ConfigMap":
            for key, text in as_dict(obj.get("data")).items():
                if key == "grafana.ini":
                    inis[k8s.meta(obj)[2]] = text
                    check_secrets(rep, parse_ini(text), f"{target} {key}")
                    if not workloads:  # fichier seul : contrôlé ici, sinon avec le conteneur
                        opened = check_settings(rep, Settings(text), f"{target} {key}") or opened
                        count += 1
                elif str(key).endswith((".yaml", ".yml")):
                    doc = load_yaml(text)
                    if isinstance(doc.get("datasources"), list):
                        loki = check_datasources(rep, doc["datasources"], f"{target} {key}") or loki
                        count += 1
                    elif not live:
                        count += check_values(rep, doc, f"{target} {key}")
        elif "grafana.integreatly.org" in str(obj.get("apiVersion")):  # opérateur Grafana
            spec = as_dict(obj.get("spec"))
            if obj.get("kind") == "Grafana":
                conf, version = Settings(spec.get("config")), str(spec.get("version") or "")
                opened = check_settings(rep, conf, target) or opened
                check_secrets(rep, spec.get("config"), target)
                if version:
                    check_image(rep, version if "/" in version else f"grafana/grafana:{version}", target, conf)
                count += 1
            elif obj.get("kind") == "GrafanaDatasource":
                loki = check_datasources(rep, [spec.get("datasource")], target) or loki
                count += 1
    for obj in workloads:
        volumes = json.dumps(as_dict(k8s.pod_template(obj)[1]).get("volumes") or [])
        ini = next((text for name, text in inis.items() if f'"{name}"' in volumes), None)
        opened = check_workload(filtered(report, obj), obj, grafana_container(obj), ini,
                                f"{where} {k8s.obj_label(obj)}", loki) or opened
        accounts.add((k8s.meta(obj)[1], str(k8s.pod_template(obj)[1].get("serviceAccountName") or "default")))
        count += 1
    check_routes(report, where, objects, workloads, opened)
    return count, accounts


def check_rbac(report, where: str, objects: list[dict], accounts: set[tuple[str, str]]) -> None:
    roles = {k8s.meta(o)[2]: as_list(o.get("rules")) for o in objects if o.get("kind") == "ClusterRole"}
    for obj in objects:
        if obj.get("kind") != "ClusterRoleBinding":
            continue
        subjects = [f"{s.get('namespace')}/{s.get('name')}" for s in map(as_dict, as_list(obj.get("subjects")))
                    if (str(s.get("namespace") or ""), str(s.get("name") or "")) in accounts]
        role = str(dig(obj, "roleRef.name", ""))
        for rule in map(as_dict, roles.get(role, []) if subjects else []):
            if {"", "*"} & set(as_list(rule.get("apiGroups"))) and {"secrets", "*"} & set(as_list(rule.get("resources"))) \
                    and {"get", "list", "*"} & set(as_list(rule.get("verbs"))) and not rule.get("resourceNames"):
                filtered(report, obj).add("GRF-R01", f"{where} {k8s.obj_label(obj)}",
                                          f"ServiceAccount {', '.join(subjects)}, ClusterRole {role}")
                break


# --------------------------------------------------------------------------- #
# Fichiers
# --------------------------------------------------------------------------- #
def discover(root: str) -> list[str]:
    if os.path.isfile(root):
        return [root]
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in k8s.SKIP_DIRS)
        out += [os.path.join(dirpath, f) for f in sorted(filenames) if f.lower().endswith((".yml", ".yaml", ".ini"))]
    return out


def load(path: str) -> tuple[str, list] | None:
    try:
        if os.path.getsize(path) > 3_000_000:
            return None
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if path.lower().endswith(".ini"):
            known = {"auth.anonymous", "security", "server", "users", "database"} & set(parse_ini(text))
            return (text, []) if known and "grafana" in (os.path.basename(path) + text).lower() else None
        return (text, list(yaml.safe_load_all(text))) if re.search(r"grafana|datasources", text, re.I) else None
    except (OSError, ValueError, RecursionError, yaml.YAMLError):
        return None


def check_files(report, root: str) -> int:
    count = 0
    manifests: dict[str, list[dict]] = {}
    for path in discover(root):
        data = load(path)
        if not data:
            continue
        text, docs = data
        shown, relevant = k8s.rel(path, root), False
        m = IGNORE_COMMENT.search(text)
        rep = k8s.FilteredReport(report, {c.strip() for c in m.group(1).split(",")}) if m else report
        if path.lower().endswith(".ini"):
            check_settings(rep, Settings(text), shown)
            check_secrets(rep, parse_ini(text), shown)
            relevant = True
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            if doc.get("kind") and doc.get("apiVersion"):
                for obj in k8s.flatten([doc]):
                    if obj.get("kind") in ("HelmRelease", "Application"):
                        relevant = check_release(filtered(rep, obj), obj, f"{shown} {k8s.obj_label(obj)}") or relevant
                    elif obj.get("kind") != "CustomResourceDefinition":
                        manifests.setdefault(os.path.dirname(path), []).append(obj)
            elif isinstance(doc.get("datasources"), list):
                check_datasources(rep, doc["datasources"], shown)
                relevant = True
            else:
                relevant = check_values(rep, doc, shown) or relevant
        if relevant:
            count += 1
            for i, row in enumerate(text.splitlines(), 1):
                if k8s.PRIVATE_MATERIAL.search(row):
                    rep.add("GRF-S02", f"{shown}:{i}")
                    break
    for folder, objects in sorted(manifests.items()):
        where = k8s.rel(folder, root) if os.path.isdir(root) else os.path.basename(root)
        found, accounts = check_objects(report, where, objects, live=False)
        check_rbac(report, where, objects, accounts)
        count += found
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


def check_cluster(report, kubectl: list[str], include_system: bool) -> int:
    workloads, err = kget(kubectl, "deployments,statefulsets,daemonsets", "-A")
    if err:
        raise RuntimeError(err)
    by_ns: dict[str, list[dict]] = {}
    for obj in workloads:
        ns = k8s.meta(obj)[1]
        if grafana_container(obj) and (include_system or not ns.startswith("openshift-")):
            by_ns.setdefault(ns, []).append(obj)
    if not by_ns:
        report.add("GRF-I01", "cluster")
        return 0
    routes, err = kget(kubectl, "httproutes.gateway.networking.k8s.io", "-A")  # absente sans la Gateway API
    if err and "doesn't have a resource type" not in err:
        print(f"    httproutes non lues, contrôles associés incomplets : {err[:120]}", file=sys.stderr)
    accounts, total = set(), sum(len(v) for v in by_ns.values())
    for ns, objects in sorted(by_ns.items()):
        missing = []
        for resource in ("services", "ingresses", "configmaps"):
            items, err = kget(kubectl, resource, "-n", ns)
            objects = objects + items
            if err:
                missing.append(resource)
        if missing:
            print(f"    {ns} : non lus ({', '.join(missing)}), contrôles associés incomplets", file=sys.stderr)
        accounts |= check_objects(report, "cluster", objects + [o for o in routes if k8s.meta(o)[1] == ns], live=True)[1]
    rbac, err = kget(kubectl, "clusterroles,clusterrolebindings")
    if err:
        print(f"    RBAC non lu, GRF-R01 non vérifié : {err[:120]}", file=sys.stderr)
    check_rbac(report, "cluster", rbac, accounts)
    return total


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
    print(f"\n{len(CATALOG)} contrôles Grafana.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités Grafana")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Values Helm, grafana.ini, sources de données, HelmRelease ou manifests. Répétable.")
    ap.add_argument("--skip-cluster", action="store_true", help="Ne pas auditer l'installation du cluster.")
    ap.add_argument("--context", help="Contexte kubeconfig à utiliser.")
    ap.add_argument("--kubeconfig", help="Chemin du kubeconfig.")
    ap.add_argument("--include-system", action="store_true", help="Inclure les namespaces openshift-*.")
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
        print(f"[*] Configuration Grafana dans {root}...", file=sys.stderr)
        print(f"    {check_files(report, root)} configuration(s) Grafana", file=sys.stderr)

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
        print("[*] Grafana dans le cluster...", file=sys.stderr)
        try:
            n = check_cluster(report, kubectl, args.include_system)
        except RuntimeError as exc:
            print(f"Erreur : impossible d'interroger le cluster.\n{exc}", file=sys.stderr)
            return 2
        print(f"    {n} instance(s) de Grafana", file=sys.stderr)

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

