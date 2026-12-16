#!/usr/bin/env python3
"""
elastic.py - Audit des vulnérabilités et mauvaises configurations Elastic (Elasticsearch, Kibana, Logstash, Beats).

Familles de contrôles (liste détaillée : python elastic.py --list-checks) :
  ELK-V  Versions       : CVE connues, version plus maintenue, chart Helm abandonné, image non épinglée
  ELK-A  Accès          : sécurité désactivée, accès anonyme, superutilisateur elastic utilisé par une application
  ELK-E  Exposition     : Elasticsearch, Kibana ou Logstash joignables hors du cluster, TLS absent
  ELK-R  Droits         : conteneur root ou privilégié, accès à l'hôte, lecture de tous les Secrets
  ELK-S  Secrets        : identifiants en clair, mot de passe par défaut, clé privée
  ELK-C  Échanges       : TLS désactivé ou non vérifié, envoi en HTTP, réception sans TLS
  ELK-H  Durcissement   : CORS ouvert, clé de chiffrement de Kibana absente
  ELK-K  Continuité     : données sur volume temporaire, un seul nœud

Sources analysées :
  --path DOSSIER   elasticsearch.yml, kibana.yml, logstash.yml, pipelines Logstash (*.conf), configuration Beats,
                   values Helm (Elastic, eck-stack, Bitnami), HelmRelease Flux, Application Argo CD,
                   ressources de l'opérateur ECK, manifests
  cluster          installation en place via kubectl (désactivable avec --skip-cluster)

Exemption : « # guard:ignore ELK-A01,ELK-K01 » dans un commentaire du fichier, valable pour tout le fichier ;
annotation guard/ignore sur un objet Kubernetes.

Droits nécessaires sur le cluster (lecture seule) : deployments, statefulsets, daemonsets, services, ingresses,
configmaps, clusterroles, clusterrolebindings, et si elles existent les ressources de l'opérateur ECK
(elasticsearches, kibanas, logstashes, beats, agents). Les Secrets ne sont jamais lus.

Exemples :
  python elastic.py --path . --skip-cluster     # configuration versionnée (CI, sans cluster)
  python elastic.py                             # Elastic du contexte courant
  python elastic.py --list-checks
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

# Branches recevant encore des correctifs (décembre 2026 ; à mettre à jour)
MAINTAINED = {(8, 19), (9, 5), (9, 6)}

CATALOG = {
    # ---- Versions --------------------------------------------------------
    "ELK-V01": ("HIGH", "elk-version", "Elasticsearch vulnérable : exécution de code par un modèle de machine learning (CVE-2026-72649)",
                "Mettre à jour Elasticsearch (>= 8.19.20, 9.4.5 ou 9.5.1)."),
    "ELK-V02": ("HIGH", "elk-version", "Elasticsearch vulnérable CVE-2023-31418 (arrêt du nœud à distance, sans compte)",
                "Mettre à jour Elasticsearch (>= 7.17.13 ou 8.9.0)."),
    "ELK-V03": ("HIGH", "elk-version", "Elasticsearch ou Logstash livré avec un Log4j vulnérable (CVE-2021-44228, Log4Shell)",
                "Mettre à jour (>= 7.16.2, ou 6.8.22 sur la branche 6.8)."),
    "ELK-V04": ("HIGH", "elk-version", "Kibana vulnérable : exécution de code sur le serveur",
                "Mettre à jour Kibana (>= 8.17.6, 8.18.1 ou 9.0.1 ; 7.17.23 sur la branche 7.17)."),
    "ELK-V05": ("HIGH", "elk-version", "Kibana vulnérable par Fleet (CVE-2026-72676, CVE-2026-102406)",
                "Mettre à jour Kibana (>= 8.19.22, 9.4.7 ou 9.5.4)."),
    "ELK-V06": ("HIGH", "elk-version", "Logstash vulnérable CVE-2026-33466 (écriture de fichiers par une archive piégée)",
                "Mettre à jour Logstash (>= 8.19.14, 9.2.8 ou 9.3.3)."),
    "ELK-V07": ("MEDIUM", "elk-version", "Version qui ne reçoit plus de correctifs",
                "Passer à une branche maintenue (8.19, ou la dernière version 9)."),
    "ELK-V08": ("MEDIUM", "elk-version", "Image non épinglée (latest ou sans tag)", "Épingler une version publiée."),
    "ELK-V09": ("MEDIUM", "elk-version", "Chart Helm d'Elastic abandonné depuis 2023 (dernière version livrée : 8.5.1)",
                "Migrer vers l'opérateur ECK (charts eck-operator et eck-stack) ; en attendant, définir imageTag."),
    "ELK-V10": ("INFO", "elk-version", "Version détectée", "Suivre les avis de sécurité d'Elastic."),
    # ---- Accès -----------------------------------------------------------
    "ELK-A01": ("HIGH", "elk-access", "Sécurité d'Elasticsearch désactivée : données lisibles et supprimables sans compte",
                "Définir xpack.security.enabled: true et activer TLS."),
    "ELK-A02": ("HIGH", "elk-access", "Accès anonyme activé",
                "Retirer xpack.security.authc.anonymous et le fournisseur anonymous de Kibana."),
    "ELK-A03": ("MEDIUM", "elk-access", "Superutilisateur elastic utilisé par une application",
                "Créer un compte dédié aux droits limités, une clé d'API ou un jeton de compte de service."),
    # ---- Exposition ------------------------------------------------------
    "ELK-E01": ("HIGH", "elk-exposure", "Elasticsearch exposé hors du cluster",
                "Remettre ClusterIP : seuls Kibana et les collecteurs doivent joindre Elasticsearch."),
    "ELK-E02": ("CRITICAL", "elk-exposure", "Kibana exposé hors du cluster sans authentification",
                "Activer la sécurité d'Elasticsearch, ou placer une authentification devant Kibana."),
    "ELK-E03": ("MEDIUM", "elk-exposure", "Logstash exposé hors du cluster : faux logs possibles",
                "Remettre ClusterIP, ou exiger un certificat client (ssl_client_authentication => \"required\")."),
    "ELK-E04": ("MEDIUM", "elk-exposure", "Accès externe sans TLS : mots de passe en clair sur le réseau",
                "Ajouter la section tls à l'Ingress, ou activer server.ssl.enabled."),
    # ---- Droits ----------------------------------------------------------
    "ELK-R01": ("MEDIUM", "elk-rights", "Conteneur root ou privilégié", "Définir runAsNonRoot: true et privileged: false."),
    "ELK-R02": ("LOW", "elk-rights", "Conteneur d'initialisation privilégié (vm.max_map_count)",
                "Régler vm.max_map_count sur les nœuds et désactiver sysctlInitContainer, ou node.store.allow_mmap: false."),
    "ELK-R03": ("HIGH", "elk-rights", "Accès à l'hôte : socket du moteur de conteneurs ou système de fichiers complet",
                "Limiter les hostPath aux dossiers de logs, en lecture seule."),
    "ELK-R04": ("HIGH", "elk-rights", "Compte de service autorisé à lire tous les Secrets du cluster",
                "Retirer secrets du ClusterRole."),
    # ---- Secrets ---------------------------------------------------------
    "ELK-S01": ("HIGH", "elk-secret", "Identifiant en clair dans la configuration",
                "Utiliser un Secret (secretKeyRef) ou le keystore d'Elastic, puis changer la valeur."),
    "ELK-S02": ("CRITICAL", "elk-secret", "Clé privée ou jeton reconnaissable dans la configuration",
                "Retirer la valeur du dépôt et la révoquer immédiatement."),
    "ELK-S03": ("HIGH", "elk-secret", "Mot de passe par défaut ou trop faible (changeme, elastic...)",
                "Choisir un mot de passe long et aléatoire, stocké dans un Secret."),
    # ---- Échanges --------------------------------------------------------
    "ELK-C01": ("MEDIUM", "elk-transport", "API ou interface servie en HTTP : mots de passe en clair sur le réseau",
                "Activer TLS (xpack.security.http.ssl.enabled: true ; ECK : retirer selfSignedCertificate.disabled)."),
    "ELK-C02": ("MEDIUM", "elk-transport", "Échanges entre les nœuds Elasticsearch sans TLS",
                "Définir xpack.security.transport.ssl.enabled: true."),
    "ELK-C03": ("MEDIUM", "elk-transport", "Vérification TLS désactivée", "Fournir le certificat de l'autorité et vérifier en mode full."),
    "ELK-C04": ("MEDIUM", "elk-transport", "Connexion à Elasticsearch en HTTP", "Utiliser une URL https://."),
    "ELK-C05": ("LOW", "elk-transport", "Réception de logs par Logstash sans TLS ni authentification",
                "Définir ssl_enabled => true et ssl_client_authentication => \"required\" sur l'entrée."),
    # ---- Durcissement ----------------------------------------------------
    "ELK-H01": ("MEDIUM", "elk-hardening", "CORS ouvert à tous les sites web", "Limiter http.cors.allow-origin aux adresses connues."),
    "ELK-H02": ("LOW", "elk-hardening", "Clé de chiffrement de Kibana non définie : alertes et connecteurs inutilisables",
                "Définir xpack.encryptedSavedObjects.encryptionKey à partir d'un Secret."),
    # ---- Continuité ------------------------------------------------------
    "ELK-K01": ("MEDIUM", "elk-storage", "Données d'Elasticsearch sur un volume temporaire : perdues avec le pod",
                "Activer la persistance (persistence.enabled: true ou volumeClaimTemplates)."),
    "ELK-K02": ("LOW", "elk-storage", "Un seul nœud Elasticsearch : aucune copie des données",
                "Prévoir trois nœuds et des snapshots."),
    # ---- Information -----------------------------------------------------
    "ELK-I01": ("INFO", "elk-version", "Aucun composant Elastic détecté dans le cluster", "Rien à auditer côté cluster."),
    "ELK-I02": ("INFO", "elk-access", "Configuration non lue (stockée dans un Secret)",
                "Analyser les fichiers versionnés avec --path."),
}

CATEGORIES = [("elk-version", "VERSIONS ELASTIC"), ("elk-access", "ACCÈS ELASTIC"), ("elk-exposure", "EXPOSITION ELASTIC"),
              ("elk-rights", "DROITS ELASTIC"), ("elk-secret", "SECRETS ELASTIC"), ("elk-transport", "ÉCHANGES ELASTIC"),
              ("elk-hardening", "DURCISSEMENT ELASTIC"), ("elk-storage", "CONTINUITÉ ELASTIC")]
k8s.CATALOG.update(CATALOG)
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
    k8s.CAT_LABEL[_cat] = _label

NAMES = {"elasticsearch": "Elasticsearch", "kibana": "Kibana", "logstash": "Logstash", "filebeat": "Filebeat",
         "metricbeat": "Metricbeat", "heartbeat": "Heartbeat", "auditbeat": "Auditbeat", "packetbeat": "Packetbeat",
         "elastic-agent": "Elastic Agent", "apm-server": "APM Server"}
MAIN = ("elasticsearch", "kibana", "logstash")
IMAGE = re.compile(r"(?:^|/)(" + "|".join(NAMES) + r")(-oss|-wolfi|-ubi\d*|-complete|-full)?(?=[:@]|$)")
ECK_KINDS = {"Elasticsearch": "elasticsearch", "Kibana": "kibana", "Logstash": "logstash", "Beat": "beat",
             "Agent": "elastic-agent", "ApmServer": "apm-server"}
ELASTIC_CHARTS = ("elasticsearch", "kibana", "logstash", "filebeat", "metricbeat", "apm-server")
AUTH_NOTE = re.compile(r"auth-(url|type|secret|signin)|middlewares")
HOST_PATHS = re.compile(r"^/$|(docker|containerd|crio|podman)\.sock$|^/run/containerd$|^/var/run/?$")
EXTERNAL = ("LoadBalancer", "NodePort")

PLACEHOLDER = re.compile(r"change[_-]?(me|it|this)|replace[_-]?(me|this)|example|xxxx|todo|your[_-]", re.I)
WEAK = {"changeme", "elastic", "elasticsearch", "kibana", "logstash", "password", "passw0rd", "admin", "secret", "test",
        "123456", "12345678"}
REFERENCE = re.compile(r"^(\$|\{\{|<|%\{|ENC\[|secret://|vault:)|^\*+$")
NOT_SECRET_KEY = re.compile(r"(ref|id|file|path|paths|name|username|url|hosts?|enabled|existing\w*|type|length|ttl|timeout|expiration"
                            r"|mount|mounts|algorithm|(credential|certificate)s?_?secret)$", re.I)
ENCRYPTION_KEY = re.compile(r"encryption_?key$", re.I)
IGNORE_COMMENT = re.compile(r"guard:ignore[=: ]\s*((?:ELK|K8S)-[A-Z0-9 ,\-]+)")


def truthy(value) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes")


def falsy(value) -> bool:
    return str(value).strip().lower() in ("false", "0", "no")


def as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def as_list(value) -> list:
    return value if isinstance(value, list) else []


def dig(node, path: str, default=None):
    """dig(values, "http.tls") : valeur imbriquée, ou default."""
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
# Versions
# --------------------------------------------------------------------------- #
def parse_version(tag) -> tuple[int, int, int] | None:
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", str(tag or ""))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def check_version(report, product: str, version, target: str, note: str = "", fleet: bool = False) -> None:
    ver = parse_version(version)
    if not ver or product not in NAMES:
        return
    shown = f"{NAMES[product]} {'.'.join(map(str, ver))}{note}"
    report.add("ELK-V10", target, shown)
    if product == "elasticsearch":
        if (8, 0, 0) <= ver < (8, 19, 20) or (9, 0, 0) <= ver < (9, 4, 5) or ver == (9, 5, 0):
            report.add("ELK-V01", target, f"{shown}, par un compte autorisé à déployer un modèle")
        if ver < (7, 17, 13) or (8, 0, 0) <= ver < (8, 9, 0):
            report.add("ELK-V02", target, shown)
    if product in ("elasticsearch", "logstash") and ((5, 0, 0) <= ver < (6, 8, 22) or (7, 0, 0) <= ver < (7, 16, 2)):
        report.add("ELK-V03", target, shown)
    if product == "kibana":
        cves = [cve for cve, hit in (
            ("CVE-2025-25014", (8, 3, 0) <= ver < (8, 17, 6) or ver in ((8, 18, 0), (9, 0, 0))),
            ("CVE-2025-25015", (8, 15, 0) <= ver < (8, 16, 6) or (8, 17, 0) <= ver < (8, 17, 3)),
            ("CVE-2024-37287", (7, 7, 0) <= ver < (7, 17, 23) or (8, 0, 0) <= ver < (8, 14, 2)),
            ("CVE-2024-37285", (8, 10, 0) <= ver <= (8, 15, 0))) if hit]
        if cves:
            report.add("ELK-V04", target, f"{shown} : {', '.join(cves)}")
        if (8, 5, 0) <= ver < (8, 19, 22) or (9, 0, 0) <= ver < (9, 4, 7) or (9, 5, 0) <= ver < (9, 5, 4):
            report.add("ELK-V05", target, f"{shown}, Fleet " + ("configuré" if fleet else "à vérifier"),
                       None if fleet else "MEDIUM")
    if product == "logstash" and ((8, 0, 0) <= ver < (8, 19, 14) or (9, 0, 0) <= ver < (9, 2, 8) or (9, 3, 0) <= ver < (9, 3, 3)):
        report.add("ELK-V06", target, shown)
    if ver[:2] not in MAINTAINED and ver[:2] < max(MAINTAINED):
        report.add("ELK-V07", target, shown)


def check_image(report, image: str, target: str, fleet: bool = False) -> None:
    m = IMAGE.search(image)
    _, tag, digest = k8s.split_image(image)
    if not digest and tag in ("", "latest"):
        report.add("ELK-V08", target, image)
    elif m:
        check_version(report, m.group(1), tag, target, "", fleet)


# --------------------------------------------------------------------------- #
# Secrets
# --------------------------------------------------------------------------- #
def add_secret(report, target: str, path: str, value) -> None:
    text = str(value).strip()
    if text.lower() in WEAK:
        report.add("ELK-S03", target, f"{path} = ****")
        return
    example = bool(PLACEHOLDER.search(text))
    report.add("ELK-S01", target, f"{path} = ****" + (" (valeur d'exemple à remplacer)" if example else ""),
               "LOW" if example else None)


def check_secrets(report, node, target: str, path: str = "") -> None:
    if isinstance(node, dict):
        if "name" in node and "value" in node:  # variable d'environnement
            node = {**{k: v for k, v in node.items() if k not in ("name", "value")}, str(node["name"]): node["value"]}
        for k, v in node.items():
            here, key = f"{path}.{k}" if path else str(k), str(k).replace("-", "_").split(".")[-1]
            if isinstance(v, (dict, list)):
                check_secrets(report, v, target, here)
            elif isinstance(v, (str, int)) and not isinstance(v, bool):
                text = str(v).strip()
                if len(text) < 4 or REFERENCE.search(text) or "\n" in text:
                    continue
                if re.match(r"https?://[^/:@\s]+:[^@\s$]{4,}@", text):
                    report.add("ELK-S01", target, f"{here} (identifiants dans l'URL)")
                elif ENCRYPTION_KEY.search(key) or (not NOT_SECRET_KEY.search(key) and k8s.is_secret_value(key, text)):
                    add_secret(report, target, here, text)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            check_secrets(report, v, target, f"{path}[{i}]")


# --------------------------------------------------------------------------- #
# Configuration d'Elasticsearch, Kibana, Logstash et Beats
# --------------------------------------------------------------------------- #
def flat(node, prefix: str = "") -> dict:
    """{"xpack": {"security.enabled": x}} -> {"xpack.security.enabled": x} (clés en minuscules)."""
    out = {}
    for k, v in as_dict(node).items():
        key = f"{prefix}{k}".lower()
        out.update(flat(v, key + ".") if isinstance(v, dict) else {key: v})
    return out


def env_config(env, product: str) -> dict:
    """Réglages passés par variables d'environnement (xpack.security.enabled, ES_SETTING_*, ELASTICSEARCH_HOSTS...)."""
    out = {}
    for e in map(as_dict, as_list(env)):
        name = str(e.get("name") or "")
        value = e["value"] if e.get("value") is not None else "<référence>"
        if "." in name:
            out[name.lower()] = value
        elif name.startswith("ES_SETTING_"):
            out[name[11:].lower().replace("__", "\0").replace("_", ".").replace("\0", "_")] = value
        elif product != "elasticsearch" and re.fullmatch(r"[A-Z0-9_]+", name):
            out[name.lower().replace("_", ".")] = value
    return out


def identify(conf: dict, filename: str = "") -> str | None:
    """Produit auquel appartient une configuration (clés aplaties par flat())."""
    def has(*prefixes: str) -> bool:
        return any(k.startswith(prefixes) for k in conf)

    base = os.path.basename(filename).lower()
    for product in (*MAIN, "filebeat", "metricbeat", "heartbeat"):
        if re.fullmatch(product + r"\.ya?ml(\.j2)?", base) and any("." in k for k in conf):
            return product
    if has("output.elasticsearch.", "output.logstash.", "filebeat.", "metricbeat."):
        return "beat"
    if has("elasticsearch.hosts", "elasticsearch.username", "elasticsearch.ssl.", "xpack.encryptedsavedobjects.",
           "server.publicbaseurl"):
        return "kibana"
    if has("xpack.monitoring.elasticsearch.", "path.config", "pipeline.workers", "api.http.host"):
        return "logstash"
    if has("xpack.security.", "discovery.seed_hosts", "discovery.type", "cluster.initial_master_nodes", "http.cors."):
        return "elasticsearch"
    return None


def is_internal(url: str) -> bool:
    """Adresse qui ne quitte pas le cluster : nom court, service.namespace ou adresse locale."""
    host = re.sub(r"^https?://(?:[^/@]*@)?", "", url).split("/")[0].split(":")[0]
    return "." not in host or host.startswith("127.") or bool(re.search(r"\.svc(\.|$)|\.cluster\.local$", host)) \
        or bool(re.fullmatch(r"[\w-]+\.[\w-]+", host) and not re.search(r"\.(com|fr|net|org|io|eu|dev|local|lan)$", host))


def check_http(report, url, target: str, what: str) -> None:
    url = str(url).strip()
    if not url.startswith("http://") or re.match(r"http://(localhost|127\.|\[::1\]|\$)", url):
        return
    inside = is_internal(url)
    report.add("ELK-C04", target, f"{what} : {re.sub(r'//[^/@]*@', '//****@', url)}"
               + (" (réseau interne du cluster)" if inside else ""), "LOW" if inside else None)


def check_settings(report, product: str, conf: dict, target: str, version=None, complete: bool = False,
                   secured: bool = False) -> bool:
    """Contrôle des réglages. complete : toute la configuration est connue. Renvoie True si l'accès est libre."""
    opened, ver = False, parse_version(version)
    if product == "elasticsearch":
        enabled = conf.get("xpack.security.enabled")
        if enabled is not None and falsy(enabled):
            report.add("ELK-A01", target, "xpack.security.enabled: false")
            opened = True
        elif enabled is None and complete and not secured and ver and ver < (8, 0, 0):
            report.add("ELK-A01", target, "xpack.security.enabled absent : désactivé par défaut avant la version 8")
            opened = True
        else:
            if falsy(conf.get("xpack.security.http.ssl.enabled", "")):
                report.add("ELK-C01", target, "xpack.security.http.ssl.enabled: false")
            if falsy(conf.get("xpack.security.transport.ssl.enabled", "")):
                report.add("ELK-C02", target, "xpack.security.transport.ssl.enabled: false")
        roles = conf.get("xpack.security.authc.anonymous.roles")
        if roles and not opened:
            admin = "superuser" in str(roles)
            report.add("ELK-A02", target, f"rôles : {', '.join(map(str, roles)) if isinstance(roles, list) else roles}",
                       "CRITICAL" if admin else None)
            opened = True
        if truthy(conf.get("http.cors.enabled")) and str(conf.get("http.cors.allow-origin")).strip() in ("*", "/.*/"):
            report.add("ELK-H01", target, "http.cors.allow-origin: \"*\"")
    if product == "kibana":
        if any(re.match(r"xpack\.security\.authc\.providers\.anonymous\.", k) for k in conf):
            report.add("ELK-A02", target, "xpack.security.authc.providers : anonymous")
            opened = True
        if complete and "xpack.encryptedsavedobjects.encryptionkey" not in conf:
            report.add("ELK-H02", target)
    for key, value in conf.items():
        if key.endswith("elasticsearch.hosts"):
            for url in value if isinstance(value, list) else str(value).strip("[]").split(","):
                check_http(report, str(url).strip(" \"'"), target, key)
        elif key.endswith("elasticsearch.username") and str(value) == "elastic":
            report.add("ELK-A03", target, f"{key}: elastic")
        elif re.search(r"ssl\.verification_?mode$", key) and str(value).lower() == "none":
            report.add("ELK-C03", target, f"{key}: none")
    return opened


# --------------------------------------------------------------------------- #
# Pipelines Logstash
# --------------------------------------------------------------------------- #
def is_pipeline(text) -> bool:
    return isinstance(text, str) and "=>" in text and bool(re.search(r"^\s*(input|filter|output)\s*\{", text, re.M))


def block_end(text: str, start: int) -> int:
    """Position de l'accolade qui ferme le bloc ouvert juste avant start (les chaînes sont ignorées)."""
    depth, quote, i = 1, "", start
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c in "{}":
            depth += 1 if c == "{" else -1
            if not depth:
                return i
        i += 1
    return len(text)


def plugins(text: str) -> list[tuple[str, str, str]]:
    """(section, plugin, contenu) : [("output", "elasticsearch", 'hosts => ...')]"""
    text = re.sub(r"^\s*#.*$", "", text, flags=re.M)
    out, pos = [], 0
    while m := re.compile(r"\b(input|filter|output)\s*\{").search(text, pos):
        pos = block_end(text, m.end())
        body = text[m.end():pos]
        inner = 0
        while p := re.compile(r"\b([a-z][a-z0-9_]*)\s*\{").search(body, inner):
            if p.group(1) == "else":
                inner = p.end()
                continue
            inner = block_end(body, p.end())
            out.append((m.group(1), p.group(1), body[p.end():inner]))
    return out


def check_pipeline(report, text: str, target: str) -> None:
    for section, name, body in plugins(text):
        what = f"{section} {name}"
        options = {m.group(1): m.group(2) if m.group(2) is not None else m.group(3)
                   for m in re.finditer(r"\b(\w+)\s*=>\s*(?:\"([^\"]*)\"|'([^']*)')", body)}
        for key, value in options.items():
            if len(value) >= 4 and not REFERENCE.search(value) and not NOT_SECRET_KEY.search(key) \
                    and (k8s.is_secret_value(key, value) or key == "cloud_auth"):
                add_secret(report, target, f"{what} : {key}", value)
        tls = bool(re.search(r"\bssl(_enabled)?\s*=>\s*\"?true", body))
        if re.search(r"\bssl_certificate_verification\s*=>\s*\"?false", body) or options.get("ssl_verification_mode") == "none":
            report.add("ELK-C03", target, what)
        if name == "elasticsearch":
            if options.get("user") == "elastic":
                report.add("ELK-A03", target, f"{what} : user => \"elastic\"")
            m = re.search(r"\bhosts\s*=>\s*(\[[^\]]*\]|\"[^\"]*\"|'[^']*')", body)
            for host in re.findall(r"[\"']([^\"']+)[\"']", m.group(1)) if m else []:
                if "://" in host or not (tls or host.startswith("$")):
                    check_http(report, host if "://" in host else f"http://{host}", target, what)
        if section == "input" and name in ("beats", "elastic_agent", "tcp", "http") and not tls:
            port = re.search(r"\bport\s*=>\s*\"?(\w+)", body)
            report.add("ELK-C05", target, what + (f", port {port.group(1)}" if port else ""))


# --------------------------------------------------------------------------- #
# Values Helm
# --------------------------------------------------------------------------- #
def reads_secrets(rules) -> bool:
    return any({"", "*"} & set(as_list(r.get("apiGroups"))) and {"secrets", "*"} & set(as_list(r.get("resources")))
               and {"get", "list", "*"} & set(as_list(r.get("verbs"))) and not r.get("resourceNames")
               for r in map(as_dict, as_list(rules)))


def check_external(report, product: str, opened: bool, target: str, detail: str, tls: bool | None) -> None:
    """Accès externe à un composant. tls : True, False, ou None si l'information manque."""
    if product == "elasticsearch":
        report.add("ELK-E01", target, detail + (", sans authentification" if opened else ""), "CRITICAL" if opened else None)
    elif product == "kibana" and opened:
        report.add("ELK-E02", target, detail)
    elif product == "logstash":
        report.add("ELK-E03", target, detail)
    if tls is False and product in ("elasticsearch", "kibana"):
        report.add("ELK-E04", target, detail)


def check_security_context(report, product: str, sc: dict, target: str) -> None:
    beat = product not in MAIN  # les Beats lisent les logs de l'hôte : root souvent nécessaire
    if truthy(sc.get("privileged")):
        report.add("ELK-R01", target, "privileged: true")
    elif str(sc.get("runAsUser", "")) == "0":
        report.add("ELK-R01", target, "runAsUser: 0", "LOW" if beat else None)


def check_host_paths(report, volumes, target: str, mounted=None) -> None:
    for v in map(as_dict, as_list(volumes)):
        path = str(dig(v, "hostPath.path", ""))
        if HOST_PATHS.search(path) and (mounted is None or v.get("name") in mounted):
            report.add("ELK-R03", target, f"hostPath {path}")


def chart_product(v: dict) -> str | None:
    """Produit d'après les clés propres aux charts d'Elastic."""
    if {"esConfig", "esMajorVersion", "esJavaOpts"} & set(v):
        return "elasticsearch"
    if "kibanaConfig" in v or "elasticsearchHosts" in v:
        return "kibana"
    if {"logstashConfig", "logstashPipeline"} & set(v):
        return "logstash"
    for beat in ("filebeat", "metricbeat"):
        if f"{beat}Config" in v or dig(v, f"daemonset.{beat}Config") or dig(v, f"deployment.{beat}Config"):
            return beat
    return None


def check_elastic_values(report, v: dict, product: str, target: str, chart_version=None, complete: bool = True) -> None:
    """Charts historiques d'Elastic (elasticsearch, kibana, logstash, filebeat, metricbeat)."""
    report.add("ELK-V09", target, f"chart {product}" + (f" {chart_version}" if chart_version else ""))
    conf, env = {}, v.get("extraEnvs")
    holders = [v, as_dict(v.get("daemonset")), as_dict(v.get("deployment"))]
    for key in ("esConfig", "kibanaConfig", "logstashConfig", "filebeatConfig", "metricbeatConfig"):
        for name, text in [kv for h in holders for kv in as_dict(h.get(key)).items()]:
            doc = load_yaml(text)
            check_secrets(report, doc, f"{target} {name}")
            conf.update(flat(doc))
    conf.update(env_config(env, product))
    for name, text in as_dict(v.get("logstashPipeline")).items():
        if is_pipeline(text):
            check_pipeline(report, text, f"{target} {name}")
    if product == "kibana" and v.get("elasticsearchHosts"):
        conf.setdefault("elasticsearch.hosts", v["elasticsearchHosts"])
    version = v.get("imageTag") or chart_version
    if v.get("imageTag"):
        check_image(report, f"{v.get('image') or product}:{v['imageTag']}" if IMAGE.search(str(v.get("image") or ""))
                    else f"{product}:{v['imageTag']}", target, "xpack.fleet" in json.dumps(conf))
    else:
        check_version(report, product, chart_version, target, f" (chart {chart_version})", "xpack.fleet" in json.dumps(conf))
    known = complete and not v.get("envFrom")
    opened = check_settings(report, product, conf, target, version, known)
    ver = parse_version(version)
    if product == "elasticsearch":
        if not opened and ver and ver >= (8, 0, 0) and v.get("protocol") == "http" \
                and "xpack.security.http.ssl.enabled" not in conf:
            report.add("ELK-C01", target, "protocol: http")
        if falsy(dig(v, "persistence.enabled", "")):
            report.add("ELK-K01", target, "persistence.enabled: false")
        if str(v.get("replicas")) == "1":
            report.add("ELK-K02", target, "replicas: 1")
        if falsy(dig(v, "sysctlInitContainer.enabled", "")):
            pass
        elif complete or dig(v, "sysctlInitContainer.enabled"):
            report.add("ELK-R02", target, "sysctlInitContainer.enabled: true")
    server_tls = truthy(conf.get("server.ssl.enabled")) or v.get("protocol") == "https"
    if dig(v, "service.type") in EXTERNAL:
        check_external(report, product, opened, target, f"service.type: {dig(v, 'service.type')}",
                       server_tls if product == "kibana" else None)
    if truthy(dig(v, "ingress.enabled")):
        authed = AUTH_NOTE.search(json.dumps(dig(v, "ingress.annotations", {})))
        check_external(report, product, opened and not authed, target, "ingress.enabled: true", bool(dig(v, "ingress.tls")))
    for path in ("securityContext", "podSecurityContext", "daemonset.securityContext"):
        check_security_context(report, product, as_dict(dig(v, path)), target)
    check_host_paths(report, as_list(v.get("extraVolumes")) + as_list(dig(v, "daemonset.extraVolumes")), target)
    texts = ("esConfig", "kibanaConfig", "logstashConfig", "logstashPipeline", "filebeatConfig", "metricbeatConfig")
    check_secrets(report, {k: x for k, x in v.items() if k not in texts}, target)


def is_bitnami_values(v: dict) -> bool:
    security = as_dict(v.get("security"))
    return bool({"elasticPassword", "tls", "existingSecret", "enabled"} & set(security)) \
        and bool({"master", "data", "ingest", "coordinating", "clusterName", "kibanaEnabled"} & (set(v) | set(as_dict(v.get("global")))))


def check_bitnami_values(report, v: dict, target: str, complete: bool) -> None:
    """Chart elasticsearch de Bitnami : la sécurité y est désactivée par défaut."""
    tag = dig(v, "image.tag")
    if tag:
        check_image(report, f"bitnami/elasticsearch:{tag}", target)
    enabled = dig(v, "security.enabled")
    opened = falsy(enabled) if enabled is not None else complete
    if opened:
        report.add("ELK-A01", target, "security.enabled: false" + ("" if enabled is not None else " (valeur par défaut du chart)"))
    elif falsy(dig(v, "security.tls.restEncryption", "")):
        report.add("ELK-C01", target, "security.tls.restEncryption: false")
    for role in ("master", "data"):
        if falsy(dig(v, f"{role}.persistence.enabled", "")):
            report.add("ELK-K01", target, f"{role}.persistence.enabled: false")
    if complete and not falsy(dig(v, "sysctlImage.enabled", "")):
        report.add("ELK-R02", target, "sysctlImage.enabled: true")
    if dig(v, "service.type") in EXTERNAL:
        check_external(report, "elasticsearch", opened, target, f"service.type: {dig(v, 'service.type')}", None)
    if truthy(dig(v, "ingress.enabled")):
        authed = AUTH_NOTE.search(json.dumps(dig(v, "ingress.annotations", {})))
        check_external(report, "elasticsearch", opened and not authed, target, "ingress.enabled: true", truthy(dig(v, "ingress.tls")))
    check_secrets(report, v, target)


def check_eck(report, product: str, spec: dict, target: str, live: bool = False) -> bool:
    """Ressource de l'opérateur ECK, ou values d'un chart eck-* (mêmes champs). Renvoie True si l'accès est libre."""
    node_sets = [as_dict(n) for n in as_list(spec.get("nodeSets"))]
    if isinstance(spec.get("nodeSets"), dict):  # forme « dictionnaire » acceptée par le chart
        node_sets = [as_dict(n) for n in spec["nodeSets"].values()]
    configs = [as_dict(n.get("config")) for n in node_sets] if product == "elasticsearch" else [as_dict(spec.get("config"))]
    kind = str(spec.get("type") or "") if product == "beat" else product
    check_version(report, kind, spec.get("version"), target, "", "xpack.fleet" in json.dumps(configs))
    opened = False
    for i, conf in enumerate(configs):
        name = f"{target} nodeSet {node_sets[i].get('name') or i}" if len(configs) > 1 else target
        check_secrets(report, conf, name)
        opened = check_settings(report, product, flat(conf), name) or opened
    for pipe in map(as_dict, as_list(spec.get("pipelines"))):
        if is_pipeline(pipe.get("config.string")):
            check_pipeline(report, pipe["config.string"], f"{target} pipeline {pipe.get('pipeline.id') or ''}".rstrip())
    plain = truthy(dig(spec, "http.tls.selfSignedCertificate.disabled")) and not dig(spec, "http.tls.certificate.secretName")
    if plain and product in MAIN and not opened:
        report.add("ELK-C01", target, "http.tls.selfSignedCertificate.disabled: true")
    stype = dig(spec, "http.service.spec.type")
    if stype in EXTERNAL and not live:
        check_external(report, product, opened, target, f"http.service.spec.type: {stype}", False if plain else None)
    for i, svc in enumerate(map(as_dict, as_list(spec.get("services")))):  # Logstash
        if dig(svc, "service.spec.type") in EXTERNAL and not live:
            check_external(report, product, opened, target, f"services[{i}] : type {dig(svc, 'service.spec.type')}", None)
    if product == "elasticsearch" and node_sets and all(str(n.get("count", 1)).isdigit() for n in node_sets) \
            and sum(int(n.get("count", 1)) for n in node_sets) == 1:
        report.add("ELK-K02", target, "count: 1")
    templates = [n.get("podTemplate") for n in node_sets] + [spec.get("podTemplate")] \
        + [dig(spec, f"{x}.podTemplate") for x in ("daemonSet", "deployment", "statefulSet")]
    for pod in [as_dict(dig(as_dict(t), "spec")) for t in templates if t]:
        for c in map(as_dict, as_list(pod.get("initContainers"))):
            if truthy(dig(c, "securityContext.privileged")):
                report.add("ELK-R02", target, f"initContainer {c.get('name')}")
        check_security_context(report, product, as_dict(pod.get("securityContext")), target)
        for c in map(as_dict, as_list(pod.get("containers"))):
            check_security_context(report, product, as_dict(c.get("securityContext")), target)
            check_secrets(report, as_list(c.get("env")), target, "env")
        for vol in map(as_dict, as_list(pod.get("volumes"))):
            if vol.get("name") == "elasticsearch-data" and "emptyDir" in vol:
                report.add("ELK-K01", target, "elasticsearch-data : emptyDir")
        check_host_paths(report, pod.get("volumes"), target)
    return opened


def check_values(report, v, target: str, chart: str = "", chart_version=None, complete: bool = True, bitnami: bool = False) -> bool:
    """Values d'un chart Elastic, eck-stack, Bitnami, ou d'un chart parent qui les contient."""
    v = as_dict(v)
    if chart.startswith("eck-") and chart[4:] in (*MAIN, "beats", "agent", "apm-server", "fleet-server"):
        product = {"beats": "beat", "agent": "elastic-agent", "fleet-server": "elastic-agent"}.get(chart[4:], chart[4:])
        check_eck(report, product, {**v, **as_dict(v.get("spec"))}, target)
        return True
    if bitnami or is_bitnami_values(v):
        if chart in ("", "elasticsearch"):
            check_bitnami_values(report, v, target, complete and bool(chart))
            return True
        return False
    product = chart_product(v) or (chart if chart in ELASTIC_CHARTS and v else None)
    if product:
        check_elastic_values(report, v, product, target, chart_version, complete and bool(chart))
        return True
    found = False
    for key, sub in v.items():  # chart parent
        if not isinstance(sub, dict) or falsy(sub.get("enabled", "")):
            continue
        if str(key).startswith("eck-"):
            found = check_values(report, sub, f"{target} ({key})", str(key)) or found
        elif re.search("|".join(ELASTIC_CHARTS), str(key)) and (chart_product(sub) or is_bitnami_values(sub)):
            found = check_values(report, sub, f"{target} ({key})", complete=False) or found
    return found


def check_release(report, obj: dict, target: str) -> bool:
    """HelmRelease Flux ou Application Argo CD."""
    spec, found, releases = as_dict(obj.get("spec")), False, []
    if obj.get("kind") == "HelmRelease":
        releases.append((dig(spec, "chart.spec.chart") or dig(spec, "chartRef.name") or "", dig(spec, "chart.spec.version"),
                         as_dict(spec.get("values")), bool(spec.get("valuesFrom")),
                         json.dumps([spec.get("chart"), spec.get("chartRef")])))
    for src in map(as_dict, [spec.get("source"), *as_list(spec.get("sources"))]):
        if obj.get("kind") == "Application" and src.get("chart"):
            helm = as_dict(src.get("helm"))
            releases.append((src["chart"], src.get("targetRevision"), as_dict(helm.get("valuesObject"))
                             or load_yaml(helm.get("values")), bool(helm.get("valueFiles")), str(src.get("repoURL"))))
    for chart, version, values, elsewhere, source in releases:
        chart, ver = str(chart).split("/")[-1], parse_version(version)
        bitnami = "bitnami" in source or (chart in MAIN and bool(ver) and ver > (8, 5, 1))
        if check_values(report, values, target, chart, version, not elsewhere, bitnami):
            found = True
        elif chart in ELASTIC_CHARTS and not bitnami:  # values vides
            check_elastic_values(report, {}, chart, target, version, not elsewhere)
            found = True
    return found


# --------------------------------------------------------------------------- #
# Objets Kubernetes
# --------------------------------------------------------------------------- #
def component(obj: dict) -> tuple[str | None, dict]:
    """(produit, conteneur) d'un Deployment, StatefulSet ou DaemonSet."""
    if obj.get("kind") in ("Deployment", "StatefulSet", "DaemonSet"):
        for c in map(as_dict, as_list(as_dict(k8s.pod_template(obj)[1]).get("containers"))):
            m = IMAGE.search(str(c.get("image") or ""))
            if m:
                return m.group(1), c
    return None, {}


def is_eck(obj: dict) -> bool:
    return any(str(k).startswith("common.k8s.elastic.co/") for k in as_dict(as_dict(obj.get("metadata")).get("labels")))


def temporary_data(obj: dict, container: dict) -> str:
    """Raison pour laquelle les données d'Elasticsearch ne sont pas conservées, ou chaîne vide."""
    spec = as_dict(k8s.pod_template(obj)[1])
    claims = {k8s.meta(as_dict(t))[2] for t in as_list(dig(obj, "spec.volumeClaimTemplates"))}
    volumes = {as_dict(v).get("name"): as_dict(v) for v in as_list(spec.get("volumes"))}
    mounts = [as_dict(m).get("name") for m in as_list(container.get("volumeMounts"))
              if re.match(r"/usr/share/elasticsearch/?(data.*)?$|/bitnami/elasticsearch", str(as_dict(m).get("mountPath")))]
    if not mounts:
        return "aucun volume pour les données"
    if any(name in claims or (name in volumes and "emptyDir" not in volumes[name]) for name in mounts):
        return ""
    return "volume emptyDir" if any(name in volumes for name in mounts) else ""


def check_workload(report, obj: dict, product: str, container: dict, configs: dict, target: str, live: bool, alone: bool) -> tuple:
    """Renvoie (accès libre, TLS de Kibana : True, False ou None si inconnu)."""
    spec, image = as_dict(k8s.pod_template(obj)[1]), str(container.get("image") or "")
    bitnami, env = "bitnami" in image, {as_dict(e).get("name"): as_dict(e).get("value") for e in as_list(container.get("env"))}
    volumes = {as_dict(v).get("name"): as_dict(v) for v in as_list(spec.get("volumes"))}
    names = {dig(v, "configMap.name") for v in volumes.values()}
    names |= {dig(as_dict(s), "configMap.name") for v in volumes.values() for s in as_list(dig(v, "projected.sources"))}
    conf = {}
    for name in names & set(configs):
        conf.update(configs[name].get(product, {}))
    conf.update(env_config(container.get("env"), product))
    secret_config = [m for m in map(as_dict, as_list(container.get("volumeMounts")))
                     if "secret" in volumes.get(m.get("name"), {})
                     and re.search(r"(elasticsearch|kibana|logstash)\.yml$|/pipeline/?|/config/?$", str(m.get("mountPath")))]
    if secret_config and live:
        report.add("ELK-I02", target, f"{secret_config[0]['mountPath']}")
    missing = {n for n in names if n and n not in configs}
    complete = not secret_config and not container.get("envFrom") and (live or not missing) and not bitnami

    check_image(report, image, target, "xpack.fleet" in json.dumps(conf))
    check_secrets(report, as_list(container.get("env")), target, "env")
    labels = as_dict(as_dict(obj.get("metadata")).get("labels"))
    if re.fullmatch(r"(" + "|".join(ELASTIC_CHARTS) + r")(-[678]\.[\d.]+)?", str(labels.get("chart"))) and labels.get("heritage"):
        report.add("ELK-V09", target, f"chart {labels['chart']}")
    _, tag, _ = k8s.split_image(image)
    if product == "elasticsearch" and bitnami:
        opened = not truthy(env.get("ELASTICSEARCH_ENABLE_SECURITY"))
        if opened:
            report.add("ELK-A01", target, "ELASTICSEARCH_ENABLE_SECURITY différent de true")
    elif product == "elasticsearch" and IMAGE.search(image).group(2) == "-oss":
        report.add("ELK-A01", target, "image -oss : aucune authentification disponible")
        opened = True
    else:
        opened = check_settings(report, product, conf, target, tag, complete)

    mounted = {as_dict(m).get("name") for m in as_list(container.get("volumeMounts"))}
    check_security_context(report, product, {**as_dict(spec.get("securityContext")), **as_dict(container.get("securityContext"))}, target)
    check_host_paths(report, spec.get("volumes"), target, mounted)
    for c in map(as_dict, as_list(spec.get("initContainers"))):
        if truthy(dig(c, "securityContext.privileged")):
            report.add("ELK-R02", target, f"initContainer {c.get('name')}")
    if product == "elasticsearch":
        reason = temporary_data(obj, container)
        if reason:
            report.add("ELK-K01", target, reason)
        if alone and str(dig(obj, "spec.replicas", 1)) == "1":
            report.add("ELK-K02", target, "replicas: 1")
    tls = truthy(conf.get("server.ssl.enabled")) or (False if complete else None)
    return opened, tls


def check_routes(report, where: str, objects: list[dict], workloads: list[tuple], opened: bool, kibana_tls: bool | None) -> None:
    services = {k8s.meta(o)[2]: as_dict(o.get("spec")) for o in objects if o.get("kind") == "Service"}

    def leads(service: str) -> str | None:
        selector = as_dict(as_dict(services.get(service)).get("selector"))
        for o, product, _ in workloads if selector else ():
            labels = as_dict(k8s.pod_template(o)[0].get("labels"))
            if all(labels.get(k) == v for k, v in selector.items()):
                return product
        if selector and workloads:
            return None
        m = re.search(r"(^|-)(elasticsearch|kibana|logstash)(-master|-es-http|-kb-http|-ls-api|-logstash|-kibana)?$", service)
        return m.group(2) if m else None

    for obj in objects:
        kind, spec = obj.get("kind"), as_dict(obj.get("spec"))
        rep, target = filtered(report, obj), f"{where} {k8s.obj_label(obj)}"
        if kind == "Service" and spec.get("type") in EXTERNAL:
            product = leads(k8s.meta(obj)[2])
            if product:
                check_external(rep, product, opened, target, f"type {spec['type']}", kibana_tls if product == "kibana" else None)
        elif kind == "Ingress":
            names = [str(dig(as_dict(p), "backend.service.name", "")) for r in as_list(spec.get("rules"))
                     for p in as_list(dig(as_dict(r), "http.paths"))] + [str(dig(spec, "defaultBackend.service.name", ""))]
            authed = AUTH_NOTE.search(json.dumps(as_dict(obj.get("metadata")).get("annotations") or {}))
            for product in sorted({p for p in map(leads, names) if p}):
                check_external(rep, product, opened and not authed, target, f"Ingress vers {NAMES[product]}", bool(spec.get("tls")))


def check_objects(report, where: str, objects: list[dict], live: bool) -> tuple[int, set[tuple[str, str]]]:
    """Objets d'un namespace (ou d'un dossier de manifests) : nombre d'éléments reconnus, comptes de service."""
    count, accounts, opened, kibana_tls, configs = 0, set(), False, None, {}
    workloads = [(o, *component(o)) for o in objects if component(o)[0]]
    resources = [o for o in objects if o.get("kind") in ECK_KINDS and "k8s.elastic.co" in str(o.get("apiVersion"))]
    found = []  # (objet, cible, produit, configuration)
    for obj in objects:
        if obj.get("kind") != "ConfigMap":
            continue
        rep, name = filtered(report, obj), k8s.meta(obj)[2]
        configs[name] = {}
        for key, text in as_dict(obj.get("data")).items():
            target = f"{where} {k8s.obj_label(obj)} {key}"
            if is_pipeline(text):
                check_pipeline(rep, text, target)
                count += 1
                continue
            doc = load_yaml(text) if str(key).endswith((".yaml", ".yml")) else {}
            conf = flat(doc)
            product = identify(conf, str(key))
            if product:
                check_secrets(rep, doc, target)
                configs[name].setdefault(product, {}).update(conf)
                found.append((obj, target, product, conf))
                count += 1
            elif doc and not live:
                count += check_values(rep, doc, target)
    for obj in resources:
        opened = check_eck(filtered(report, obj), ECK_KINDS[obj["kind"]], as_dict(obj.get("spec")),
                           f"{where} {k8s.obj_label(obj)}", live) or opened
        count += 1
    used = set()
    single = sum(1 for _, product, _ in workloads if product == "elasticsearch") == 1
    for obj, product, container in workloads:
        accounts.add((k8s.meta(obj)[1], str(k8s.pod_template(obj)[1].get("serviceAccountName") or "default")))
        count += 1
        if resources and is_eck(obj):  # déjà contrôlé par la ressource ECK
            continue
        volumes = json.dumps(as_dict(k8s.pod_template(obj)[1]).get("volumes") or [])
        used |= {(name, product) for name in configs if f'"{name}"' in volumes}
        free, tls = check_workload(filtered(report, obj), obj, product, container, configs,
                                   f"{where} {k8s.obj_label(obj)}", live, single)
        opened = opened or free
        kibana_tls = tls if product == "kibana" else kibana_tls
    for obj, target, product, conf in found:  # configuration qu'aucun composant connu ne monte
        if (k8s.meta(obj)[2], product) not in used:
            opened = check_settings(filtered(report, obj), product, conf, target) or opened
    check_routes(report, where, objects, workloads, opened, kibana_tls)
    return count, accounts


def check_rbac(report, where: str, objects: list[dict], accounts: set[tuple[str, str]]) -> None:
    roles = {k8s.meta(o)[2]: as_list(o.get("rules")) for o in objects if o.get("kind") == "ClusterRole"}
    for obj in objects:
        if obj.get("kind") != "ClusterRoleBinding":
            continue
        subjects = [f"{s.get('namespace')}/{s.get('name')}" for s in map(as_dict, as_list(obj.get("subjects")))
                    if (str(s.get("namespace") or ""), str(s.get("name") or "")) in accounts]
        role = str(dig(obj, "roleRef.name", ""))
        if subjects and (reads_secrets(roles.get(role)) or role == "cluster-admin"):
            filtered(report, obj).add("ELK-R04", f"{where} {k8s.obj_label(obj)}",
                                      f"ServiceAccount {', '.join(subjects)}, ClusterRole {role}")


# --------------------------------------------------------------------------- #
# Fichiers
# --------------------------------------------------------------------------- #
def discover(root: str) -> list[str]:
    if os.path.isfile(root):
        return [root]
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in k8s.SKIP_DIRS)
        out += [os.path.join(dirpath, f) for f in sorted(filenames) if f.lower().endswith((".yml", ".yaml", ".conf"))]
    return out


def load(path: str) -> tuple[str, list] | None:
    try:
        if os.path.getsize(path) > 3_000_000:
            return None
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if path.lower().endswith(".conf"):
            return (text, []) if is_pipeline(text) else None
        wanted = re.search(r"elastic|kibana|logstash|filebeat|metricbeat|xpack|eck-|discovery\.|http\.cors", text, re.I)
        return (text, list(yaml.safe_load_all(text))) if wanted else None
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
        if path.lower().endswith(".conf"):
            check_pipeline(rep, text, shown)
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
            elif check_values(rep, doc, shown):
                relevant = True
            else:
                conf = flat(doc)
                product = identify(conf, path)
                if product:
                    check_secrets(rep, doc, shown)
                    check_settings(rep, product, conf, shown)
                    relevant = True
        if relevant:
            count += 1
            for i, row in enumerate(text.splitlines(), 1):
                if k8s.PRIVATE_MATERIAL.search(row):
                    rep.add("ELK-S02", f"{shown}:{i}")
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
    resources = []
    for plural in ("elasticsearches.elasticsearch", "kibanas.kibana", "logstashes.logstash", "beats.beat", "agents.agent"):
        items, err = kget(kubectl, f"{plural}.k8s.elastic.co", "-A")
        resources += items
        if err and "doesn't have a resource type" not in err:
            print(f"    {plural} non lus : {err[:120]}", file=sys.stderr)
    by_ns: dict[str, list[dict]] = {}
    for obj in workloads + resources:
        ns = k8s.meta(obj)[1]
        if (component(obj)[0] or obj.get("kind") in ECK_KINDS) and (include_system or not ns.startswith("openshift-")):
            by_ns.setdefault(ns, []).append(obj)
    if not by_ns:
        report.add("ELK-I01", "cluster")
        return 0
    total, accounts = sum(1 for v in by_ns.values() for o in v if component(o)[0]), set()
    for ns, objects in sorted(by_ns.items()):
        missing = []
        for resource in ("services", "ingresses", "configmaps"):
            items, err = kget(kubectl, resource, "-n", ns)
            objects = objects + items
            if err:
                missing.append(resource)
        if missing:
            print(f"    {ns} : non lus ({', '.join(missing)}), contrôles associés incomplets", file=sys.stderr)
        accounts |= check_objects(report, "cluster", objects, live=True)[1]
    rbac, err = kget(kubectl, "clusterroles,clusterrolebindings")
    if err:
        print(f"    RBAC non lu, ELK-R04 non vérifié : {err[:120]}", file=sys.stderr)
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
    print(f"\n{len(CATALOG)} contrôles Elastic.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités Elastic (Elasticsearch, Kibana, Logstash, Beats)")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Configuration Elastic, pipelines, values Helm, HelmRelease ou manifests. Répétable.")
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
        print(f"[*] Configuration Elastic dans {root}...", file=sys.stderr)
        print(f"    {check_files(report, root)} configuration(s) Elastic", file=sys.stderr)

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
        print("[*] Elastic dans le cluster...", file=sys.stderr)
        try:
            n = check_cluster(report, kubectl, args.include_system)
        except RuntimeError as exc:
            print(f"Erreur : impossible d'interroger le cluster.\n{exc}", file=sys.stderr)
            return 2
        print(f"    {n} composant(s) Elastic", file=sys.stderr)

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
