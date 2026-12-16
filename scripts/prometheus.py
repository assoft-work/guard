#!/usr/bin/env python3
"""
prometheus.py - Audit des vulnérabilités et mauvaises configurations Prometheus et Alertmanager (métriques, alertes).

Familles de contrôles (liste détaillée : python prometheus.py --list-checks) :
  PRM-V  Versions       : CVE connues de Prometheus et d'Alertmanager, version plus maintenue, image non épinglée
  PRM-A  Accès          : absence d'authentification, API d'administration, réception de métriques, API lifecycle
  PRM-E  Exposition     : Prometheus, Alertmanager, Pushgateway ou exporters joignables hors du cluster, TLS absent
  PRM-R  Droits         : lecture de tous les Secrets, nodes/proxy, conteneur root ou privilégié
  PRM-S  Secrets        : identifiants en clair (scrape, remote_write, SMTP, Slack...), clé privée
  PRM-C  Échanges       : TLS non vérifié, envoi en HTTP, lecture de fichiers par un ServiceMonitor
  PRM-K  Continuité     : métriques ou silences sur volume temporaire, alertes envoyées à personne

Sources analysées :
  --path DOSSIER   values Helm (kube-prometheus-stack, prometheus), HelmRelease Flux, Application Argo CD,
                   prometheus.yml, alertmanager.yml, ressources de l'opérateur Prometheus, manifests
  cluster          installation en place via kubectl (désactivable avec --skip-cluster)

Exemption : « # guard:ignore PRM-A01,PRM-K01 » dans un commentaire du fichier, valable pour tout le fichier ;
annotation guard/ignore sur un objet Kubernetes.

Droits nécessaires sur le cluster (lecture seule) : deployments, statefulsets, daemonsets, services, ingresses,
networkpolicies, configmaps, clusterroles, clusterrolebindings, et si elles existent les ressources prometheuses,
alertmanagers, servicemonitors, podmonitors et httproutes. Les Secrets ne sont jamais lus.

Exemples :
  python prometheus.py --path . --skip-cluster     # configuration versionnée (CI, sans cluster)
  python prometheus.py                             # Prometheus du contexte courant
  python prometheus.py --list-checks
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

# Versions de Prometheus recevant encore des correctifs (décembre 2026 ; à mettre à jour) : LTS et dernières mineures
PROMETHEUS_LTS = {(3, 13)}
PROMETHEUS_MIN = (3, 16)

CATALOG = {
    # ---- Versions --------------------------------------------------------
    "PRM-V01": ("HIGH", "prm-version", "Prometheus vulnérable (déni de service CVE-2026-42154, secret Azure CVE-2026-42151)",
                "Mettre à jour Prometheus (>= 3.5.3 sur la branche 3.5, sinon >= 3.11.3)."),
    "PRM-V02": ("HIGH", "prm-version", "Prometheus vulnérable CVE-2022-46146 (contournement de l'authentification basique)",
                "Mettre à jour Prometheus (>= 2.37.4 ou 2.40.4)."),
    "PRM-V03": ("HIGH", "prm-version", "Alertmanager vulnérable GHSA-w5g2-x24w-p3fq (un site web peut créer des silences)",
                "Mettre à jour Alertmanager (>= 0.34.2) ou placer une authentification devant."),
    "PRM-V04": ("MEDIUM", "prm-version", "Version de Prometheus qui ne reçoit plus de correctifs",
                "Passer à la version LTS ou à la dernière version mineure."),
    "PRM-V05": ("MEDIUM", "prm-version", "Image non épinglée (latest, main ou sans tag)", "Épingler une version publiée."),
    "PRM-V06": ("INFO", "prm-version", "Version détectée", "Suivre les avis de sécurité du projet Prometheus."),
    # ---- Accès -----------------------------------------------------------
    "PRM-A01": ("MEDIUM", "prm-access", "Prometheus ouvert à tout le cluster, sans authentification ni NetworkPolicy",
                "Ajouter une NetworkPolicy, un proxy d'authentification, ou --web.config.file (basic_auth_users, TLS)."),
    "PRM-A02": ("MEDIUM", "prm-access", "Alertmanager ouvert à tout le cluster : création de silences sans authentification",
                "Ajouter une NetworkPolicy ou un proxy d'authentification."),
    "PRM-A03": ("HIGH", "prm-access", "API d'administration activée : suppression et copie des métriques",
                "Retirer enableAdminAPI / --web.enable-admin-api."),
    "PRM-A04": ("LOW", "prm-access", "API lifecycle activée : arrêt et rechargement à distance",
                "Retirer --web.enable-lifecycle, ou filtrer l'accès par une NetworkPolicy."),
    "PRM-A05": ("MEDIUM", "prm-access", "Réception de métriques ouverte (remote write) : fausses métriques possibles",
                "Retirer enableRemoteWriteReceiver / --web.enable-remote-write-receiver, ou authentifier les émetteurs."),
    # ---- Exposition ------------------------------------------------------
    "PRM-E01": ("HIGH", "prm-exposure", "Prometheus exposé hors du cluster sans authentification",
                "Remettre ClusterIP, ou placer une authentification (oauth2-proxy, auth-url) devant l'accès externe."),
    "PRM-E02": ("HIGH", "prm-exposure", "Alertmanager exposé hors du cluster sans authentification",
                "Remettre ClusterIP, ou placer une authentification : chacun peut sinon faire taire les alertes."),
    "PRM-E03": ("MEDIUM", "prm-exposure", "Exporter ou Pushgateway exposé hors du cluster",
                "Remettre ClusterIP : les métriques décrivent l'infrastructure et n'ont pas d'authentification."),
    "PRM-E04": ("MEDIUM", "prm-exposure", "Ingress sans TLS", "Ajouter la section tls à l'Ingress."),
    # ---- Droits ----------------------------------------------------------
    "PRM-R01": ("HIGH", "prm-rights", "Compte de service autorisé à lire tous les Secrets du cluster",
                "kube-state-metrics : retirer secrets de collectors ; opérateur : limiter ses namespaces (namespaces.additional)."),
    "PRM-R02": ("HIGH", "prm-rights", "Accès nodes/proxy : exécution de commandes dans les pods via le kubelet",
                "Retirer nodes/proxy du ClusterRole ; nodes/metrics suffit pour les métriques."),
    "PRM-R03": ("MEDIUM", "prm-rights", "Composant de supervision exécuté en root ou en conteneur privilégié",
                "Définir runAsNonRoot: true et privileged: false."),
    # ---- Secrets ---------------------------------------------------------
    "PRM-S01": ("HIGH", "prm-secret", "Identifiant en clair dans la configuration de Prometheus ou d'Alertmanager",
                "Utiliser un Secret monté (password_file, credentials_file, slack_api_url_file), puis changer la valeur."),
    "PRM-S02": ("CRITICAL", "prm-secret", "Clé privée ou jeton reconnaissable dans la configuration",
                "Retirer la valeur du dépôt et la révoquer immédiatement."),
    # ---- Échanges --------------------------------------------------------
    "PRM-C01": ("MEDIUM", "prm-transport", "Vérification TLS désactivée",
                "Retirer insecure_skip_verify / insecureSkipVerify et fournir le certificat de l'autorité."),
    "PRM-C02": ("MEDIUM", "prm-transport", "Métriques ou alertes envoyées en HTTP", "Utiliser une URL https://."),
    "PRM-C03": ("MEDIUM", "prm-transport", "Alertes envoyées par e-mail sans TLS", "Définir smtp_require_tls: true."),
    "PRM-C04": ("LOW", "prm-transport", "Un ServiceMonitor peut faire lire à Prometheus ses propres fichiers (dont son jeton)",
                "Définir arbitraryFSAccessThroughSMs (deny: true)."),
    # ---- Continuité ------------------------------------------------------
    "PRM-K01": ("MEDIUM", "prm-storage", "Métriques stockées sur un volume temporaire : historique perdu avec le pod",
                "Définir storageSpec.volumeClaimTemplate, ou persistentVolume.enabled: true."),
    "PRM-K02": ("LOW", "prm-storage", "Alertmanager sur un volume temporaire : silences perdus avec le pod",
                "Définir alertmanagerSpec.storage, ou persistence.enabled: true."),
    "PRM-K03": ("MEDIUM", "prm-storage", "Aucun destinataire configuré : les alertes ne préviennent personne",
                "Ajouter un receiver réel (e-mail, Slack, webhook...) et l'utiliser dans route."),
    # ---- Information -----------------------------------------------------
    "PRM-I01": ("INFO", "prm-version", "Ni Prometheus ni Alertmanager détecté dans le cluster", "Rien à auditer côté cluster."),
    "PRM-I02": ("INFO", "prm-storage", "Configuration d'Alertmanager non lue (stockée dans un Secret)",
                "Analyser les fichiers versionnés avec --path."),
}

CATEGORIES = [("prm-version", "VERSIONS PROMETHEUS"), ("prm-access", "ACCÈS PROMETHEUS"),
              ("prm-exposure", "EXPOSITION PROMETHEUS"), ("prm-rights", "DROITS PROMETHEUS"),
              ("prm-secret", "SECRETS PROMETHEUS"), ("prm-transport", "ÉCHANGES PROMETHEUS"),
              ("prm-storage", "CONTINUITÉ DES MÉTRIQUES ET DES ALERTES")]
k8s.CATALOG.update(CATALOG)
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
    k8s.CAT_LABEL[_cat] = _label

COMPONENT = r"(prometheus|alertmanager|pushgateway|node-exporter|kube-state-metrics|prometheus-operator)"
IMAGE = re.compile(r"(?:^|/)" + COMPONENT + r"(?=[:@]|$)")
SERVICE_NAMES = [("alertmanager", r"alertmanager"), ("pushgateway", r"pushgateway"), ("node-exporter", r"node-exporter"),
                 ("kube-state-metrics", r"kube-state-metrics"),
                 ("prometheus", r"(^|-)prometheus(-server|-operated|-k8s)?$")]
NAMES = {"prometheus": "Prometheus", "alertmanager": "Alertmanager"}
AUTH_PROXY = re.compile(r"oauth2?-proxy|kube-rbac-proxy|openshift/oauth-proxy|pomerium|authelia")
AUTH_NOTE = re.compile(r"auth-(url|type|secret|signin)|middlewares")
MONITOR_KINDS = ("ServiceMonitor", "PodMonitor", "Probe", "ScrapeConfig")

# Première version de chart livrant chaque version de l'application (index de prometheus-community)
PROMETHEUS_CHART = [
    ((15, 0, 0), "2.31.1"), ((15, 5, 4), "2.34.0"), ((15, 10, 4), "2.36.2"), ((15, 15, 0), "2.39.1"),
    ((19, 0, 0), "2.40.5"), ((19, 1, 0), "2.41.0"), ((20, 0, 2), "2.43.0"), ((22, 3, 0), "2.43.1"),
    ((22, 6, 0), "2.44.0"), ((22, 6, 7), "2.45.0"), ((23, 2, 0), "2.46.0"), ((24, 4, 0), "2.47.0"),
    ((25, 4, 0), "2.47.2"), ((25, 8, 0), "2.48.0"), ((25, 8, 2), "2.48.1"), ((25, 9, 0), "2.49.1"),
    ((25, 14, 0), "2.50.0"), ((25, 15, 0), "2.50.1"), ((25, 18, 0), "2.51.0"), ((25, 19, 0), "2.51.1"),
    ((25, 20, 0), "2.51.2"), ((25, 21, 0), "2.52.0"), ((25, 22, 0), "2.53.0"), ((25, 24, 0), "2.53.1"),
    ((25, 26, 0), "2.54.0"), ((25, 27, 0), "2.54.1"), ((25, 28, 0), "2.55.0"), ((25, 30, 0), "2.55.1"),
    ((26, 0, 0), "3.0.0"), ((26, 0, 1), "3.0.1"), ((26, 1, 0), "3.1.0"), ((27, 5, 0), "3.2.0"),
    ((27, 5, 1), "3.2.1"), ((27, 11, 0), "3.3.0"), ((27, 12, 0), "3.3.1"), ((27, 16, 0), "3.4.0"),
    ((27, 18, 0), "3.4.1"), ((27, 22, 1), "3.4.2"), ((27, 25, 0), "3.5.0"), ((27, 39, 0), "3.6.0"),
    ((27, 41, 0), "3.7.0"), ((27, 41, 1), "3.7.1"), ((27, 41, 2), "3.7.2"), ((27, 42, 1), "3.7.3"),
    ((27, 49, 0), "3.8.0"), ((27, 51, 0), "3.8.1"), ((28, 2, 0), "3.9.0"), ((28, 2, 1), "3.9.1"),
    ((28, 10, 0), "3.10.0"), ((28, 15, 0), "3.11.0"), ((29, 0, 0), "3.10.0"), ((29, 1, 0), "3.11.1"),
    ((29, 2, 1), "3.11.2"), ((29, 3, 0), "3.11.3"), ((29, 9, 0), "3.12.0"), ((29, 14, 0), "3.13.0"),
    ((29, 15, 0), "3.13.1"), ((29, 20, 1), "3.13.2"), ((29, 26, 0), "3.14.0"), ((29, 33, 1), "3.15.0"),
    ((29, 37, 1), "3.15.1"), ((29, 42, 0), "3.16.0"), ((31, 2, 0), "3.17.0"),
]
# kube-prometheus-stack : (version du chart, Prometheus, Alertmanager)
STACK_CHART = [
    ((45, 0, 0), "2.42.0", "0.25.0"), ((46, 0, 0), "2.44.0", "0.25.0"), ((48, 0, 0), "2.45.0", "0.25.0"),
    ((49, 0, 0), "2.46.0", "0.26.0"), ((51, 0, 0), "2.47.0", "0.26.0"), ((52, 0, 0), "2.47.1", "0.26.0"),
    ((53, 0, 0), "2.47.2", "0.26.0"), ((55, 0, 0), "2.48.0", "0.26.0"), ((56, 0, 0), "2.49.1", "0.26.0"),
    ((57, 0, 0), "2.50.1", "0.27.0"), ((58, 0, 0), "2.51.1", "0.27.0"), ((59, 0, 0), "2.52.0", "0.27.0"),
    ((61, 0, 0), "2.53.0", "0.27.0"), ((62, 0, 0), "2.54.0", "0.27.0"), ((63, 0, 0), "2.54.1", "0.27.0"),
    ((66, 0, 0), "2.55.0", "0.27.0"), ((67, 0, 0), "3.0.1", "0.27.0"), ((68, 0, 0), "3.1.0", "0.27.0"),
    ((69, 0, 0), "3.1.0", "0.28.0"), ((70, 0, 0), "3.2.1", "0.28.1"), ((71, 0, 0), "3.3.0", "0.28.1"),
    ((72, 0, 0), "3.3.1", "0.28.1"), ((73, 0, 0), "3.4.1", "0.28.1"), ((76, 0, 0), "3.5.0", "0.28.1"),
    ((78, 0, 0), "3.6.0", "0.28.1"), ((79, 0, 0), "3.7.2", "0.28.1"), ((80, 0, 0), "3.8.0", "0.29.0"),
    ((81, 0, 0), "3.9.1", "0.30.1"), ((82, 0, 0), "3.9.1", "0.31.1"), ((82, 4, 1), "3.10.0", "0.31.1"),
    ((82, 16, 2), "3.11.0", "0.31.1"), ((83, 0, 1), "3.11.1", "0.31.1"), ((83, 3, 0), "3.11.1", "0.32.0"),
    ((83, 4, 1), "3.11.2", "0.32.0"), ((84, 3, 0), "3.11.3", "0.32.0"), ((84, 5, 0), "3.11.3", "0.32.1"),
    ((87, 0, 0), "3.12.0", "0.33.0"), ((88, 0, 0), "3.13.1", "0.33.1"), ((89, 0, 0), "3.14.0", "0.34.0"),
    ((91, 5, 0), "3.14.0", "0.34.1"), ((91, 5, 3), "3.15.0", "0.34.1"), ((92, 14, 0), "3.15.1", "0.34.1"),
    ((92, 15, 0), "3.15.1", "0.34.2"), ((92, 21, 1), "3.16.0", "0.34.2"), ((93, 1, 2), "3.16.0", "0.35.0"),
    ((93, 10, 1), "3.16.0", "0.35.1"), ((96, 2, 0), "3.17.0", "0.35.1"),
]

PLACEHOLDER = re.compile(r"change[_-]?(me|it|this)|replace[_-]?(me|this)|example|xxxx|todo|your[_-]", re.I)
REFERENCE = re.compile(r"^(\$|\{\{|<|ENC\[|secret://|vault:)|^\*+$")
NOT_SECRET_KEY = re.compile(r"(ref|id|file|path|name|url|enabled|existing\w*|type|length|ttl|mount|monitor)$", re.I)
RECEIVER_KEY = re.compile(r"^(routing|service|user|integration)_key$")  # PagerDuty, Pushover
SECRET_URL = re.compile(r"hooks\.slack\.com/services/\w|webhook\.office\.com/\w|discord(app)?\.com/api/webhooks/\d"
                        r"|^https?://[^/:@\s]+:[^@\s$]{4,}@")
IGNORE_COMMENT = re.compile(r"guard:ignore[=: ]\s*((?:PRM|K8S)-[A-Z0-9 ,\-]+)")


def truthy(value) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes")


def falsy(value) -> bool:
    return str(value).strip().lower() in ("false", "0", "no")


def as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def as_list(value) -> list:
    return value if isinstance(value, list) else []


def dig(node, path: str, default=None):
    """dig(values, "prometheus.prometheusSpec") : valeur imbriquée, ou default."""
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


def check_version(report, product: str, version, target: str, note: str = "") -> None:
    ver = parse_version(version)
    if not ver or product not in NAMES:
        return
    shown = f"{NAMES[product]} {'.'.join(map(str, ver))}{note}"
    report.add("PRM-V06", target, shown)
    if product == "alertmanager":
        if (0, 17, 0) <= ver < (0, 34, 2):
            report.add("PRM-V03", target, shown + (", et CVE-2023-40577 (XSS)" if ver == (0, 25, 0) else ""))
        return
    if ver < (3, 5, 3) or (3, 6, 0) <= ver < (3, 11, 3):
        report.add("PRM-V01", target, shown)
    if (2, 24, 1) <= ver < (2, 37, 4) or (2, 38, 0) <= ver < (2, 40, 4):
        report.add("PRM-V02", target, shown)
    if ver[:2] < PROMETHEUS_MIN and ver[:2] not in PROMETHEUS_LTS:
        report.add("PRM-V04", target, shown)


def check_image(report, image: str, target: str) -> None:
    m = IMAGE.search(image)
    if not m:
        return
    _, tag, digest = k8s.split_image(image)
    if not digest and tag in ("", "latest", "main", "master"):
        report.add("PRM-V05", target, image)
    else:
        check_version(report, m.group(1), tag, target)


def check_chart_version(report, chart: str, version, target: str, products=("prometheus", "alertmanager")) -> None:
    """Versions déduites de celle du chart, quand aucun tag d'image n'est indiqué."""
    ver = parse_version(version)
    table = [(v, p, "") for v, p in PROMETHEUS_CHART] if chart == "prometheus" else STACK_CHART
    row = next((r for r in reversed(table) if ver and ver >= r[0]), None) \
        if chart in ("prometheus", "kube-prometheus-stack") else None
    if row:
        for product, app in (("prometheus", row[1]), ("alertmanager", row[2])):
            if product in products:
                check_version(report, product, app, target, f" (chart {version})")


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
                if len(text) < 4 or REFERENCE.search(text):
                    continue
                in_url = bool(SECRET_URL.search(text))
                if in_url or RECEIVER_KEY.search(key) \
                        or (not NOT_SECRET_KEY.search(key) and k8s.is_secret_value(key, text)):
                    example = bool(PLACEHOLDER.search(text))
                    report.add("PRM-S01", target, here + (" (adresse contenant un secret)" if in_url else " = ****")
                               + (" (valeur d'exemple à remplacer)" if example else ""), "LOW" if example else None)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            check_secrets(report, v, target, f"{path}[{i}]")


# --------------------------------------------------------------------------- #
# Configuration de Prometheus et d'Alertmanager
# --------------------------------------------------------------------------- #
def is_prometheus_config(doc) -> bool:
    return isinstance(doc, dict) and isinstance(doc.get("scrape_configs"), list) \
        and not {"clients", "positions"} & set(doc)  # configuration de Promtail


def is_alertmanager_config(doc) -> bool:
    return isinstance(doc, dict) and isinstance(doc.get("receivers"), list) and "receiver" in as_dict(doc.get("route"))


def is_internal(url: str) -> bool:
    """URL qui ne quitte pas le cluster : nom court, service Kubernetes ou adresse locale."""
    host = re.sub(r"^https?://(?:[^/@]*@)?", "", url).split("/")[0].split(":")[0]
    return "." not in host or host.startswith("127.") or bool(re.search(r"\.svc(\.|$)|\.cluster\.local$", host))


def skips_tls(block: dict) -> bool:
    tls = as_dict(block.get("tls_config") or block.get("tlsConfig"))
    return truthy(tls.get("insecure_skip_verify") or tls.get("insecureSkipVerify"))


def check_http(report, url, target: str, what: str) -> None:
    if str(url).startswith("http://") and not re.match(r"http://(localhost|127\.)", str(url)):
        inside = is_internal(str(url))
        report.add("PRM-C02", target, f"{what} : {re.sub(r'//[^/@]*@', '//****@', str(url))}"
                   + (" (réseau interne du cluster)" if inside else ""), "LOW" if inside else None)


def check_remotes(report, conf: dict, target: str) -> None:
    """remote_write et remote_read, dans prometheus.yml ou dans une ressource de l'opérateur."""
    for key in ("remote_write", "remoteWrite", "remote_read", "remoteRead"):
        for block in map(as_dict, as_list(conf.get(key))):
            check_http(report, block.get("url"), target, key)
            if skips_tls(block):
                report.add("PRM-C01", target, f"{key} : {re.sub(r'//[^/@]*@', '//****@', str(block.get('url', '')))}")


def report_scrape_tls(report, target: str, names: list[str]) -> None:
    if names:
        shown = ", ".join(names[:5]) + (f" et {len(names) - 5} autres" if len(names) > 5 else "")
        report.add("PRM-C01", target, f"collecte : {shown}", "LOW")


def check_prometheus_config(report, conf: dict, target: str) -> None:
    check_remotes(report, conf, target)
    report_scrape_tls(report, target, [str(s.get("job_name", "?")) for s in map(as_dict, as_list(conf.get("scrape_configs")))
                                       if skips_tls(s)])
    check_secrets(report, conf, target)


def check_alertmanager_config(report, conf: dict, target: str) -> None:
    receivers = [as_dict(r) for r in as_list(conf.get("receivers"))]
    if not any(v for r in receivers for k, v in r.items() if k.endswith("_configs")):
        report.add("PRM-K03", target, "receivers : " + (", ".join(str(r.get("name")) for r in receivers) or "aucun"))
    no_tls = falsy(dig(conf, "global.smtp_require_tls", True))
    for r in receivers:
        for mail in map(as_dict, as_list(r.get("email_configs"))):
            no_tls = no_tls or falsy(mail.get("require_tls", True))
        for key, blocks in r.items():
            for block in map(as_dict, as_list(blocks) if key.endswith("_configs") else []):
                check_http(report, block.get("url") or block.get("api_url"), target, f"receiver {r.get('name')}")
                if skips_tls(block) or skips_tls(as_dict(block.get("http_config"))):
                    report.add("PRM-C01", target, f"receiver {r.get('name')}")
    if no_tls:
        report.add("PRM-C03", target)
    check_secrets(report, conf, target)


# --------------------------------------------------------------------------- #
# Réglages communs : ressources de l'opérateur (Prometheus, Alertmanager) et prometheusSpec / alertmanagerSpec
# --------------------------------------------------------------------------- #
def spec_authenticated(spec: dict) -> bool:
    """Écoute locale, proxy d'authentification en sidecar, ou certificat client exigé."""
    images = " ".join(str(as_dict(c).get("image")) for c in as_list(spec.get("containers")))
    client = str(dig(spec, "web.tlsConfig.clientAuthType") or dig(spec, "web.tlsConfig.client_auth_type") or "")
    return truthy(spec.get("listenLocal")) or bool(AUTH_PROXY.search(images)) or client == "RequireAndVerifyClientCert"


def check_spec(report, spec: dict, target: str, component: str, complete: bool) -> None:
    """complete : les réglages absents ont leur valeur par défaut (faux pour un simple complément de values)."""
    image = spec.get("image")
    if isinstance(image, str):
        check_image(report, image, target)
    if str(dig(spec, "securityContext.runAsUser", "")) == "0":
        report.add("PRM-R03", target, f"{component} : securityContext.runAsUser: 0")
    if component == "alertmanager":
        if complete and not as_dict(spec.get("storage")):
            report.add("PRM-K02", target, "storage absent")
        return
    if truthy(spec.get("enableAdminAPI")):
        report.add("PRM-A03", target, "enableAdminAPI: true")
    if truthy(spec.get("enableRemoteWriteReceiver")):
        report.add("PRM-A05", target, "enableRemoteWriteReceiver: true")
    check_remotes(report, spec, target)
    if complete and not as_dict(spec.get("storageSpec") or spec.get("storage")):
        report.add("PRM-K01", target, "storageSpec absent")
    deny = spec.get("arbitraryFSAccessThroughSMs")
    if complete and not truthy(deny.get("deny") if isinstance(deny, dict) else deny):
        # Tous les ServiceMonitors de tous les namespaces : n'importe quelle équipe peut exploiter ce réglage
        everyone = falsy(spec.get("serviceMonitorSelectorNilUsesHelmValues", True)) \
            or (spec.get("serviceMonitorSelector") == {} and spec.get("serviceMonitorNamespaceSelector") == {})
        report.add("PRM-C04", target, "ServiceMonitors acceptés de tous les namespaces, sans filtre" if everyone else "",
                   "MEDIUM" if everyone else None)


def check_flags(report, flags: str, target: str) -> None:
    for cid, flag in (("PRM-A03", "web.enable-admin-api"), ("PRM-A04", "web.enable-lifecycle"),
                      ("PRM-A05", "web.enable-remote-write-receiver")):
        if re.search(re.escape(flag) + r"(?!=false)(\s|=|$)", flags):
            report.add(cid, target, f"--{flag}")


# --------------------------------------------------------------------------- #
# Values Helm
# --------------------------------------------------------------------------- #
EXPOSURE_ID = {"prometheus": "PRM-E01", "alertmanager": "PRM-E02"}


def check_exposure(report, block: dict, target: str, where: str, component: str, admin: bool = False) -> None:
    cid, severity = EXPOSURE_ID.get(component, "PRM-E03"), "CRITICAL" if admin else None
    extra = ", API d'administration ouverte" if admin else ""
    stype = dig(block, "service.type")
    if stype in ("LoadBalancer", "NodePort"):
        report.add(cid, target, f"{where}.service.type: {stype}{extra}", severity)
    if truthy(dig(block, "ingress.enabled")):
        if not AUTH_NOTE.search(json.dumps(dig(block, "ingress.annotations", {}))):
            report.add(cid, target, f"{where}.ingress.enabled: true{extra}", severity)
        if not dig(block, "ingress.tls"):
            report.add("PRM-E04", target, f"{where}.ingress.tls absent")
    for name, route in as_dict(block.get("route")).items():
        if truthy(as_dict(route).get("enabled")) and not re.search(r"auth", json.dumps(as_dict(route).get("filters") or [])):
            report.add(cid, target, f"{where}.route.{name}.enabled: true (Gateway API){extra}", severity)


def is_stack_values(v: dict) -> bool:
    return "prometheusSpec" in as_dict(v.get("prometheus")) or "alertmanagerSpec" in as_dict(v.get("alertmanager")) \
        or bool({"prometheusOperator", "defaultRules", "additionalPrometheusRulesMap"} & set(v))


def is_server_values(v: dict) -> bool:
    return bool({"serverFiles", "extraScrapeConfigs", "prometheus-pushgateway"} & set(v)) \
        or (isinstance(v.get("server"), dict) and bool({"tsdb", "extraFlags", "remoteWrite"} & set(v["server"])))


def check_stack_values(report, v: dict, target: str, chart_version, complete: bool) -> None:
    """Chart kube-prometheus-stack."""
    missing = []
    for component, key in (("prometheus", "prometheusSpec"), ("alertmanager", "alertmanagerSpec")):
        block = as_dict(v.get(component))
        spec = as_dict(block.get(key))
        if falsy(block.get("enabled", True)):
            continue
        tag = dig(spec, "image.tag")
        if tag:
            check_version(report, component, tag, target)
        else:
            missing.append(component)
        check_spec(report, {k: x for k, x in spec.items() if k != "image"}, target, component, complete)
        if not spec_authenticated(spec):
            check_exposure(report, block, target, component, component, truthy(spec.get("enableAdminAPI")))
            if complete and not truthy(dig(block, "networkPolicy.enabled")):
                report.add("PRM-A01" if component == "prometheus" else "PRM-A02", target,
                           f"{component}.networkPolicy.enabled: false (par défaut)")
    check_chart_version(report, "kube-prometheus-stack", chart_version, target, missing)
    alert = as_dict(v.get("alertmanager"))
    if isinstance(alert.get("config"), dict) and is_alertmanager_config(alert["config"]):
        check_alertmanager_config(report, alert["config"], target)
    elif complete and not falsy(alert.get("enabled", True)) and not alert.get("stringConfig") \
            and not {"useExistingSecret", "configSecret", "alertmanagerConfiguration",
                     "alertmanagerConfigSelector"} & set(as_dict(alert.get("alertmanagerSpec"))):
        report.add("PRM-K03", target, "alertmanager.config absent : receiver « null » par défaut")
    for scrape in [as_list(dig(v, "prometheus.prometheusSpec.additionalScrapeConfigs"))]:
        report_scrape_tls(report, target, [str(as_dict(s).get("job_name", "?")) for s in scrape if skips_tls(as_dict(s))])


def check_server_values(report, v: dict, target: str, chart_version, complete: bool) -> None:
    """Chart prometheus (sans opérateur)."""
    server, alert = as_dict(v.get("server")), as_dict(v.get("alertmanager"))
    alert_on = not falsy(alert.get("enabled", True))
    tag = dig(server, "image.tag")
    if tag:
        check_version(report, "prometheus", tag, target)
    else:
        check_chart_version(report, "prometheus", chart_version, target)
    if alert_on and dig(alert, "image.tag"):
        check_version(report, "alertmanager", dig(alert, "image.tag"), target)
    flags = server.get("extraFlags")
    shown = " ".join(map(str, as_list(flags))) if flags is not None else ("web.enable-lifecycle" if complete else "")
    check_flags(report, shown + " " + " ".join(as_dict(server.get("extraArgs"))), target)
    if falsy(dig(server, "persistentVolume.enabled", True)):
        report.add("PRM-K01", target, "server.persistentVolume.enabled: false")
    if alert_on and falsy(dig(alert, "persistence.enabled", True)):
        report.add("PRM-K02", target, "alertmanager.persistence.enabled: false")
    if str(dig(server, "securityContext.runAsUser", "")) == "0":
        report.add("PRM-R03", target, "server.securityContext.runAsUser: 0")
    if complete and not truthy(dig(v, "networkPolicy.enabled")):
        report.add("PRM-A01", target, "networkPolicy.enabled: false (par défaut)")
    check_exposure(report, server, target, "server", "prometheus", "web.enable-admin-api" in shown)
    if alert_on:
        check_exposure(report, alert, target, "alertmanager", "alertmanager")
        if is_alertmanager_config(alert.get("config")):
            check_alertmanager_config(report, alert["config"], target)
        elif complete:
            report.add("PRM-K03", target, "alertmanager.config absent : « default-receiver » vide par défaut")
    check_exposure(report, as_dict(v.get("prometheus-pushgateway")), target, "prometheus-pushgateway", "pushgateway")
    check_remotes(report, server, target)
    for conf in (as_dict(dig(v, "serverFiles")).get("prometheus.yml"), {"scrape_configs": yaml_list(v.get("extraScrapeConfigs"))}):
        names = [str(as_dict(s).get("job_name", "?")) for s in as_list(as_dict(conf).get("scrape_configs")) if skips_tls(as_dict(s))]
        report_scrape_tls(report, target, names)


def yaml_list(text) -> list:
    try:
        return as_list(yaml.safe_load(text)) if isinstance(text, str) else []
    except yaml.YAMLError:
        return []


def check_values(report, v, target: str, chart: str = "", chart_version=None, complete: bool = True) -> bool:
    """Values de kube-prometheus-stack ou du chart prometheus, éventuellement dans un chart parent."""
    v = as_dict(v)
    nested = [(n, as_dict(v.get(n)), f"{target} (sous-chart {n})") for n in ("kube-prometheus-stack", "prometheus")]
    for name, node, shown in [(chart, v, target), *nested]:
        if not node:
            continue
        if is_stack_values(node) or (node is v and chart == "kube-prometheus-stack"):
            check_stack_values(report, node, shown, chart_version, complete)
        elif is_server_values(node) or (node is v and chart == "prometheus"):
            check_server_values(report, node, shown, chart_version, complete)
        else:
            continue
        others = {k: x for k, x in node.items() if k != "grafana"}  # Grafana : audité par son propre scanner
        for path in ("alertmanager",):  # déjà vu par check_alertmanager_config
            if is_alertmanager_config(dig(others, f"{path}.config")):
                others[path] = {k: x for k, x in others[path].items() if k != "config"}
        check_secrets(report, others, shown)
        for doc in (yaml_list(node.get("extraScrapeConfigs")), load_yaml(dig(node, "alertmanager.stringConfig"))):
            check_secrets(report, doc, shown, "configuration")
        return True
    return False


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
        elif chart in ("kube-prometheus-stack", "prometheus"):  # values vides ou fournies ailleurs
            check_chart_version(report, chart, version, target)
            found = True
    return found


# --------------------------------------------------------------------------- #
# Objets Kubernetes
# --------------------------------------------------------------------------- #
def component_of(obj: dict) -> tuple[str | None, dict]:
    """(composant, conteneur principal) d'un Deployment, StatefulSet ou DaemonSet."""
    if obj.get("kind") in ("Deployment", "StatefulSet", "DaemonSet"):
        for c in map(as_dict, as_list(as_dict(k8s.pod_template(obj)[1]).get("containers"))):
            m = IMAGE.search(str(c.get("image") or ""))
            if m:
                return m.group(1), c
    return None, {}


def check_workload(report, obj: dict, component: str, container: dict, target: str, managed: bool) -> bool:
    """Renvoie True si une authentification protège le composant. managed : réglages portés par l'opérateur."""
    spec = as_dict(k8s.pod_template(obj)[1])
    check_image(report, str(container.get("image") or ""), target)
    sc = {**as_dict(spec.get("securityContext")), **as_dict(container.get("securityContext"))}
    if truthy(sc.get("privileged")) or str(sc.get("runAsUser", "")) == "0":
        report.add("PRM-R03", target, "privileged: true" if truthy(sc.get("privileged")) else "runAsUser: 0")
    args = " ".join(map(str, as_list(container.get("command")) + as_list(container.get("args"))))
    if component == "prometheus":
        check_flags(k8s.FilteredReport(report, {"PRM-A03", "PRM-A05"}) if managed else report, args, target)
    if component in ("prometheus", "alertmanager") and not managed:
        m = re.search(r"--storage(?:\.tsdb)?\.path=(\S+)", args)
        data = (m.group(1) if m else "/" + component).rstrip("/")
        volumes = {v.get("name"): v for v in map(as_dict, as_list(spec.get("volumes")))}
        mounts = [m for m in map(as_dict, as_list(container.get("volumeMounts")))
                  if data == str(m.get("mountPath", "")).rstrip("/") or data.startswith(str(m.get("mountPath", "")).rstrip("/") + "/")]
        if not mounts or any("emptyDir" in volumes.get(m.get("name"), {}) for m in mounts):
            report.add("PRM-K01" if component == "prometheus" else "PRM-K02", target,
                       f"{data} " + ("monté sur un emptyDir" if mounts else "sans volume"))
    web = re.search(r"--web\.config\.file=(\S+)", args)
    return bool(AUTH_PROXY.search(json.dumps(spec.get("containers")))
                or re.search(r"--web\.listen-address=(127\.|localhost)", args)
                or (web and "/web_config/" not in web.group(1)))  # /web_config/ : toujours présent avec l'opérateur


def check_routes(report, where: str, objects: list[dict], components: list[tuple[dict, str]],
                 protected: set[str], admin: bool) -> None:
    """Services, Ingress et HTTPRoutes qui mènent à un composant de supervision hors du cluster."""
    services = {k8s.meta(o)[2]: as_dict(dig(o, "spec.selector")) for o in objects if o.get("kind") == "Service"}

    def target_of(service: str) -> str | None:
        selector = services.get(service)
        for obj, component in components if selector else []:
            labels = as_dict(k8s.pod_template(obj)[0].get("labels"))
            if all(labels.get(k) == v for k, v in selector.items()):
                return component
        return next((c for c, pattern in SERVICE_NAMES if re.search(pattern, service)), None)

    for obj in objects:
        kind, spec = obj.get("kind"), as_dict(obj.get("spec"))
        rep, target, found, authenticated, detail = filtered(report, obj), f"{where} {k8s.obj_label(obj)}", set(), False, ""
        if kind == "Service" and spec.get("type") in ("LoadBalancer", "NodePort"):
            found, detail = {target_of(k8s.meta(obj)[2])}, f"type {spec['type']}"
        elif kind == "Ingress":
            found = {target_of(n) for n in re.findall(r'"(?:name|serviceName)": "([^"]+)"', json.dumps(spec))}
            authenticated = bool(AUTH_NOTE.search(json.dumps(as_dict(obj.get("metadata")).get("annotations") or {})))
            detail = "Ingress sans annotation d'authentification"
            if found - {None} and not spec.get("tls"):
                rep.add("PRM-E04", target)
        elif kind == "HTTPRoute":
            rules = [as_dict(r) for r in as_list(spec.get("rules"))]
            found = {target_of(str(as_dict(b).get("name"))) for r in rules for b in as_list(r.get("backendRefs"))}
            authenticated = bool(re.search(r"auth", json.dumps([r.get("filters") or [] for r in rules])))
            detail = "HTTPRoute sans filtre d'authentification"
        for component in sorted(found - {None} - protected) if not authenticated else []:
            critical = admin and component == "prometheus"
            rep.add(EXPOSURE_ID.get(component, "PRM-E03"), target,
                    detail + (", API d'administration ouverte" if critical else ""), "CRITICAL" if critical else None)


def check_objects(report, where: str, objects: list[dict], live: bool) -> tuple[int, set[tuple[str, str]]]:
    """Objets d'un namespace (ou d'un dossier de manifests) : nombre d'éléments reconnus, comptes de service."""
    count, components, protected, accounts, alert_config = 0, [], set(), set(), False
    crs = [o for o in objects if o.get("kind") in ("Prometheus", "Alertmanager")
           and "monitoring.coreos.com" in str(o.get("apiVersion"))]
    admin = any(truthy(dig(o, "spec.enableAdminAPI")) for o in crs)
    for obj in objects:
        rep, target = filtered(report, obj), f"{where} {k8s.obj_label(obj)}"
        if obj.get("kind") == "ConfigMap":
            for key, text in as_dict(obj.get("data")).items():
                doc = load_yaml(text) if str(key).endswith((".yaml", ".yml")) else {}
                if is_prometheus_config(doc):
                    check_prometheus_config(rep, doc, f"{target} {key}")
                    count += 1
                elif is_alertmanager_config(doc):
                    check_alertmanager_config(rep, doc, f"{target} {key}")
                    alert_config = True
                    count += 1
                elif not live:
                    count += check_values(rep, doc, f"{target} {key}")
        elif obj in crs:
            component, spec = obj["kind"].lower(), as_dict(obj.get("spec"))
            check_spec(rep, spec, target, component, complete=True)
            if not spec.get("image") and spec.get("version"):
                check_version(rep, component, spec["version"], target)
            if spec_authenticated(spec):
                protected.add(component)
            count += 1
        component, container = component_of(obj)
        if component:
            owners = {as_dict(o).get("kind") for o in as_list(dig(obj, "metadata.ownerReferences"))}
            managed = bool(crs) and bool(owners & {"Prometheus", "Alertmanager"})
            if managed:
                rep = k8s.FilteredReport(rep, {"PRM-V01", "PRM-V02", "PRM-V03", "PRM-V04", "PRM-V05", "PRM-V06"})
            if check_workload(rep, obj, component, container, target, managed):
                protected.add(component)
            admin = admin or "web.enable-admin-api" in json.dumps(container.get("args") or [])
            components.append((obj, component))
            accounts.add((k8s.meta(obj)[1], str(k8s.pod_template(obj)[1].get("serviceAccountName") or "default")))
            count += 1
    monitors = [k8s.obj_label(o) for o in objects if o.get("kind") in MONITOR_KINDS
                and (skips_tls(as_dict(o.get("spec"))) or any(
                    skips_tls(as_dict(e)) for e in as_list(dig(o, "spec.endpoints")) + as_list(dig(o, "spec.podMetricsEndpoints"))))]
    report_scrape_tls(report, where, sorted(monitors))
    check_routes(report, where, objects, components, protected, admin)
    present = {c for _, c in components} - protected
    if live and present:
        ns = f"{where} Namespace/{k8s.meta(components[0][0])[1]}"
        if not any(o.get("kind") == "NetworkPolicy" for o in objects):
            for component, cid in (("prometheus", "PRM-A01"), ("alertmanager", "PRM-A02")):
                if component in present:
                    report.add(cid, ns)
        if "alertmanager" in present and not alert_config:
            report.add("PRM-I02", ns)
    return count, accounts


def check_rbac(report, where: str, objects: list[dict], accounts: set[tuple[str, str]]) -> None:
    roles = {k8s.meta(o)[2]: as_list(o.get("rules")) for o in objects if o.get("kind") == "ClusterRole"}
    for obj in objects:
        if obj.get("kind") != "ClusterRoleBinding":
            continue
        subjects = [f"{s.get('namespace')}/{s.get('name')}" for s in map(as_dict, as_list(obj.get("subjects")))
                    if (str(s.get("namespace") or ""), str(s.get("name") or "")) in accounts]
        role = str(dig(obj, "roleRef.name", ""))
        for cid, resource in (("PRM-R01", "secrets"), ("PRM-R02", "nodes/proxy")) if subjects else ():
            for rule in map(as_dict, roles.get(role, [])):
                if {"", "*"} & set(as_list(rule.get("apiGroups"))) and {resource, "*"} & set(as_list(rule.get("resources"))) \
                        and {"get", "list", "*"} & set(as_list(rule.get("verbs"))) and not rule.get("resourceNames"):
                    filtered(report, obj).add(cid, f"{where} {k8s.obj_label(obj)}",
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
        out += [os.path.join(dirpath, f) for f in sorted(filenames) if f.lower().endswith((".yml", ".yaml"))]
    return out


def load(path: str) -> tuple[str, list] | None:
    try:
        if os.path.getsize(path) > 3_000_000:
            return None
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        wanted = re.search(r"prometheus|alertmanager|scrape_configs|receivers|monitoring\.coreos\.com", text, re.I)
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
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            if doc.get("kind") and doc.get("apiVersion"):
                for obj in k8s.flatten([doc]):
                    if obj.get("kind") in ("HelmRelease", "Application"):
                        relevant = check_release(filtered(rep, obj), obj, f"{shown} {k8s.obj_label(obj)}") or relevant
                    elif obj.get("kind") != "CustomResourceDefinition":
                        manifests.setdefault(os.path.dirname(path), []).append(obj)
            elif is_prometheus_config(doc):
                check_prometheus_config(rep, doc, shown)
                relevant = True
            elif is_alertmanager_config(doc):
                check_alertmanager_config(rep, doc, shown)
                relevant = True
            else:
                relevant = check_values(rep, doc, shown) or relevant
        if relevant:
            count += 1
            for i, row in enumerate(text.splitlines(), 1):
                if k8s.PRIVATE_MATERIAL.search(row):
                    rep.add("PRM-S02", f"{shown}:{i}")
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
        if component_of(obj)[0] and (include_system or not ns.startswith("openshift-")):
            by_ns.setdefault(ns, []).append(obj)
    if not by_ns:
        report.add("PRM-I01", "cluster")
        return 0
    custom = []  # absentes sans l'opérateur Prometheus ou la Gateway API
    for resource in ("prometheuses.monitoring.coreos.com", "alertmanagers.monitoring.coreos.com",
                     "servicemonitors.monitoring.coreos.com", "podmonitors.monitoring.coreos.com",
                     "httproutes.gateway.networking.k8s.io"):
        items, err = kget(kubectl, resource, "-A")
        custom += items
        if err and "doesn't have a resource type" not in err:
            print(f"    {resource} non lu, contrôles associés incomplets : {err[:120]}", file=sys.stderr)
    accounts, total = set(), sum(len(v) for v in by_ns.values())
    for ns, objects in sorted(by_ns.items()):
        missing = []
        for resource in ("services", "ingresses", "configmaps", "networkpolicies"):
            items, err = kget(kubectl, resource, "-n", ns)
            objects = objects + items
            if err:
                missing.append(resource)
        if missing:
            print(f"    {ns} : non lus ({', '.join(missing)}), contrôles associés incomplets", file=sys.stderr)
        rep = k8s.FilteredReport(report, {"PRM-A01", "PRM-A02"}) if "networkpolicies" in missing else report
        accounts |= check_objects(rep, "cluster", objects + [o for o in custom if k8s.meta(o)[1] == ns], live=True)[1]
    rbac, err = kget(kubectl, "clusterroles,clusterrolebindings")
    if err:
        print(f"    RBAC non lu, PRM-R01 et PRM-R02 non vérifiés : {err[:120]}", file=sys.stderr)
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
    print(f"\n{len(CATALOG)} contrôles Prometheus.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités Prometheus et Alertmanager")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Values Helm, prometheus.yml, alertmanager.yml, HelmRelease ou manifests. Répétable.")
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
        print(f"[*] Configuration Prometheus dans {root}...", file=sys.stderr)
        print(f"    {check_files(report, root)} configuration(s) Prometheus", file=sys.stderr)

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
        print("[*] Prometheus dans le cluster...", file=sys.stderr)
        try:
            n = check_cluster(report, kubectl, args.include_system)
        except RuntimeError as exc:
            print(f"Erreur : impossible d'interroger le cluster.\n{exc}", file=sys.stderr)
            return 2
        print(f"    {n} composant(s) de supervision", file=sys.stderr)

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
