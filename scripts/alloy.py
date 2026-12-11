#!/usr/bin/env python3
"""
alloy.py - Audit des vulnérabilités et mauvaises configurations Grafana Alloy (collecte des logs, métriques et traces).

Promtail et Grafana Agent, les anciens collecteurs en fin de vie, sont aussi détectés.

Familles de contrôles (liste détaillée : python alloy.py --list-checks) :
  ALY-V  Versions       : CVE connue, version ancienne, collecteur en fin de vie, image non épinglée
  ALY-A  Accès          : interface ouverte, débogage en direct, réception de données sans authentification
  ALY-E  Exposition     : interface ou port de réception joignable hors du cluster, TLS absent
  ALY-R  Droits         : lecture de tous les Secrets, nodes/proxy, conteneur root ou privilégié, accès à l'hôte
  ALY-S  Secrets        : identifiants en clair, clé privée, secret rendu visible dans l'interface
  ALY-C  Échanges       : envoi en HTTP, TLS non vérifié, configuration distante non protégée, secrets non masqués

Sources analysées :
  --path DOSSIER   configuration Alloy (*.alloy, *.river), values Helm (alloy, k8s-monitoring, promtail),
                   HelmRelease Flux, Application Argo CD, ressources Alloy de l'opérateur, manifests
  cluster          installation en place via kubectl (désactivable avec --skip-cluster)

Exemption : « guard:ignore ALY-A01,ALY-C04 » dans un commentaire du fichier, valable pour tout le fichier ;
annotation guard/ignore sur un objet Kubernetes.

Droits nécessaires sur le cluster (lecture seule) : deployments, statefulsets, daemonsets, services, ingresses,
networkpolicies, configmaps, clusterroles, clusterrolebindings. Les Secrets ne sont jamais lus.

Exemples :
  python alloy.py --path . --skip-cluster     # configuration versionnée (CI, sans cluster)
  python alloy.py                             # Alloy du contexte courant
  python alloy.py --list-checks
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

# Alloy publie une version mineure toutes les six semaines environ, sans version à support long :
# seuil fixé à six mois (décembre 2026 ; à mettre à jour)
ALLOY_MIN = (1, 17)

CATALOG = {
    # ---- Versions --------------------------------------------------------
    "ALY-V01": ("HIGH", "aly-version", "Alloy vulnérable CVE-2026-75889 (vol du jeton d'Alloy par un ServiceMonitor)",
                "Mettre à jour Alloy (>= 1.19.0)."),
    "ALY-V02": ("MEDIUM", "aly-version", "Version d'Alloy de plus de six mois", "Mettre à jour vers une version récente."),
    "ALY-V03": ("MEDIUM", "aly-version", "Collecteur en fin de vie (Promtail, Grafana Agent) : plus aucun correctif",
                "Migrer vers Grafana Alloy (alloy convert)."),
    "ALY-V04": ("MEDIUM", "aly-version", "Image non épinglée (latest, main ou sans tag)", "Épingler une version publiée."),
    "ALY-V05": ("LOW", "aly-version", "Composants expérimentaux autorisés", "Définir stabilityLevel: generally-available."),
    "ALY-V06": ("INFO", "aly-version", "Version détectée", "Suivre les avis de sécurité de Grafana Labs."),
    # ---- Accès -----------------------------------------------------------
    "ALY-A01": ("MEDIUM", "aly-access", "Interface d'Alloy ouverte à tout le cluster, sans authentification",
                "Écouter sur 127.0.0.1 (listenAddr), ou filtrer le port 12345 par une NetworkPolicy."),
    "ALY-A02": ("MEDIUM", "aly-access", "Débogage en direct activé : contenu des logs visible dans l'interface",
                "Retirer le bloc livedebugging en dehors d'un diagnostic."),
    "ALY-A03": ("LOW", "aly-access", "Réception de données sans authentification : faux logs, métriques ou traces possibles",
                "Écouter sur 127.0.0.1, ajouter une authentification (auth, api_key) ou une NetworkPolicy."),
    # ---- Exposition ------------------------------------------------------
    "ALY-E01": ("HIGH", "aly-exposure", "Interface d'Alloy exposée hors du cluster, sans authentification",
                "Remettre ClusterIP et retirer l'Ingress : l'interface montre la configuration et les cibles."),
    "ALY-E02": ("MEDIUM", "aly-exposure", "Port de réception de données exposé hors du cluster",
                "Exiger une authentification (api_key pour Faro) et limiter le débit."),
    "ALY-E03": ("MEDIUM", "aly-exposure", "Ingress sans TLS", "Ajouter la section tls à l'Ingress."),
    # ---- Droits ----------------------------------------------------------
    "ALY-R01": ("HIGH", "aly-rights", "Compte de service d'Alloy autorisé à lire tous les Secrets du cluster",
                "Définir rbac.rules sans secrets, ou rbac.namespaces pour limiter la portée."),
    "ALY-R02": ("HIGH", "aly-rights", "Accès nodes/proxy : exécution de commandes dans les pods via le kubelet",
                "Retirer nodes/proxy du ClusterRole ; nodes/metrics suffit pour les métriques."),
    "ALY-R03": ("MEDIUM", "aly-rights", "Alloy exécuté en root ou en conteneur privilégié",
                "Définir alloy.securityContext : runAsNonRoot: true, runAsUser: 473, privileged: false."),
    "ALY-R04": ("HIGH", "aly-rights", "Accès à l'hôte : socket du moteur de conteneurs ou système de fichiers complet",
                "Lire les logs par l'API Kubernetes (loki.source.kubernetes) ou monter /var/log en lecture seule."),
    # ---- Secrets ---------------------------------------------------------
    "ALY-S01": ("HIGH", "aly-secret", "Identifiant en clair dans la configuration du collecteur",
                "Utiliser un Secret (sys.env, local.file avec is_secret, remote.kubernetes.secret), puis changer la valeur."),
    "ALY-S02": ("CRITICAL", "aly-secret", "Clé privée ou jeton reconnaissable dans la configuration",
                "Retirer la valeur du dépôt et la révoquer immédiatement."),
    "ALY-S03": ("MEDIUM", "aly-secret", "Secret converti en texte simple : visible dans l'interface d'Alloy",
                "Retirer convert.nonsensitive et passer le secret directement au composant."),
    # ---- Échanges --------------------------------------------------------
    "ALY-C01": ("MEDIUM", "aly-transport", "Données envoyées en HTTP", "Utiliser une URL https://, ou retirer tls { insecure }."),
    "ALY-C02": ("MEDIUM", "aly-transport", "Vérification TLS désactivée",
                "Retirer insecure_skip_verify et fournir le certificat de l'autorité (ca_file)."),
    "ALY-C03": ("HIGH", "aly-transport", "Configuration distante chargée sans protection : prise de contrôle du collecteur possible",
                "Charger la configuration en https://, avec vérification du certificat."),
    "ALY-C04": ("LOW", "aly-transport", "Aucun masquage des secrets dans les logs collectés",
                "Ajouter loki.secretfilter, ou stage.replace dans loki.process, avant loki.write."),
    # ---- Information -----------------------------------------------------
    "ALY-I01": ("INFO", "aly-version", "Alloy non détecté dans le cluster", "Rien à auditer côté cluster."),
    "ALY-I02": ("INFO", "aly-access", "Configuration d'Alloy non lue (stockée dans un Secret ou introuvable)",
                "Analyser les fichiers versionnés avec --path."),
}

CATEGORIES = [("aly-version", "VERSIONS ALLOY"), ("aly-access", "ACCÈS ALLOY"), ("aly-exposure", "EXPOSITION ALLOY"),
              ("aly-rights", "DROITS ALLOY"), ("aly-secret", "SECRETS ALLOY"), ("aly-transport", "ÉCHANGES ALLOY")]
k8s.CATALOG.update(CATALOG)
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
    k8s.CAT_LABEL[_cat] = _label

IMAGE = re.compile(r"(?:^|/)grafana/(alloy|promtail|agent)(?=[:@]|$)")
AUTH_NOTE = re.compile(r"auth-(url|type|secret|signin)|middlewares")
HOST_PATHS = re.compile(r"^/$|(docker|containerd|crio|podman)\.sock$|^/run/containerd$|^/var/run/?$")
OLD_CHARTS = ("promtail", "grafana-agent", "loki-stack")

# Première version du chart « alloy » livrant chaque version d'Alloy (index de grafana.github.io/helm-charts)
CHART_VERSIONS = [
    ((0, 1, 0), "1.0.0"), ((0, 3, 0), "1.1.0"), ((0, 3, 2), "1.1.1"), ((0, 4, 0), "1.2.0"), ((0, 5, 1), "1.2.1"),
    ((0, 6, 0), "1.3.0"), ((0, 6, 1), "1.3.1"), ((0, 8, 0), "1.4.0"), ((0, 8, 1), "1.4.1"), ((0, 9, 1), "1.4.2"),
    ((0, 9, 2), "1.4.3"), ((0, 10, 0), "1.5.0"), ((0, 10, 1), "1.5.1"), ((0, 11, 0), "1.6.1"), ((0, 12, 0), "1.7.0"),
    ((0, 12, 1), "1.7.1"), ((0, 12, 2), "1.7.2"), ((0, 12, 4), "1.7.3"), ((0, 12, 5), "1.7.4"),
    ((0, 12, 6), "1.7.5"), ((1, 0, 0), "1.8.0"), ((1, 0, 1), "1.8.1"), ((1, 0, 2), "1.8.2"), ((1, 0, 3), "1.8.3"),
    ((1, 1, 0), "1.9.0"), ((1, 1, 1), "1.9.1"), ((1, 1, 2), "1.9.2"), ((1, 2, 0), "1.10.0"), ((1, 2, 1), "1.10.1"),
    ((1, 3, 0), "1.11.0"), ((1, 3, 1), "1.11.2"), ((1, 4, 0), "1.11.3"), ((1, 5, 0), "1.12.0"),
    ((1, 5, 1), "1.12.1"), ((1, 5, 2), "1.12.2"), ((1, 6, 0), "1.13.0"), ((1, 6, 1), "1.13.2"),
    ((1, 6, 2), "1.14.0"), ((1, 7, 0), "1.15.0"), ((1, 8, 0), "1.16.0"), ((1, 8, 1), "1.16.1"),
    ((1, 9, 0), "1.16.3"), ((1, 10, 0), "1.17.0"), ((1, 10, 1), "1.17.1"), ((1, 11, 0), "1.18.0"),
    ((1, 11, 1), "1.18.1"), ((1, 12, 0), "1.19.0"), ((1, 12, 1), "1.19.2"), ((1, 13, 0), "1.20.0"),
    ((1, 13, 1), "1.20.1"), ((1, 14, 0), "1.21.0"), ((1, 14, 1), "1.21.1"), ((1, 14, 3), "1.21.2"),
    ((1, 14, 4), "1.21.3"), ((1, 16, 0), "1.22.0"), ((1, 16, 1), "1.22.1"),
]

PLACEHOLDER = re.compile(r"change[_-]?(me|it|this)|replace[_-]?(me|this)|example|xxxx|todo|your[_-]", re.I)
REFERENCE = re.compile(r"^(\$|\{\{|<|ENC\[|secret://|vault:)|^\*+$")
NOT_SECRET_KEY = re.compile(r"(ref|id|file|path|name|url|enabled|existing\w*|type|length|ttl|mount|monitor|policy)$", re.I)
IGNORE_COMMENT = re.compile(r"guard:ignore[=: ]\s*((?:ALY|K8S)-[A-Z0-9 ,\-]+)")

# Langage d'Alloy : chaînes (conservées) et commentaires (retirés)
TOKEN = re.compile(r'"(?:\\.|[^"\\\n])*"|`[^`]*`|//[^\n]*|/\*.*?\*/', re.S)
BLOCK = re.compile(r'(?m)^[ \t]*([a-z][\w.]*)(?:[ \t]+"([^"]*)")?[ \t]*\{')
ALLOY_SECRET = re.compile(r'\b(password|bearer_token|credentials|client_secret|secret_key|secret_access_key|api_key|auth_token|token'
                          r'|sasl_password)\s*=\s*"([^"]+)"')
WRITERS = re.compile(r"^(loki\.write|prometheus\.(remote_write|write\.queue)|otelcol\.exporter\.|pyroscope\.write)")
RECEIVERS = re.compile(r"^(loki\.source\.(api|syslog|gelf|heroku|awsfirehose|gcplog)|faro\.receiver|prometheus\.receive_http"
                       r"|pyroscope\.receive_http|otelcol\.receiver\.(otlp|jaeger|zipkin|opencensus|influxdb|syslog|fluentforward))$")
REMOTE_CONFIG = ("remotecfg", "import.http", "import.git")


def truthy(value) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes")


def falsy(value) -> bool:
    return str(value).strip().lower() in ("false", "0", "no")


def as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def as_list(value) -> list:
    return value if isinstance(value, list) else []


def dig(node, path: str, default=None):
    """dig(values, "alloy.configMap") : valeur imbriquée, ou default."""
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


def check_version(report, version, target: str, note: str = "", config: str | None = None) -> None:
    """config : configuration d'Alloy si elle est connue (la CVE dépend d'un de ses composants)."""
    ver = parse_version(version)
    if not ver:
        return
    shown = ".".join(map(str, ver)) + note
    report.add("ALY-V06", target, f"Alloy {shown}")
    if (1, 0, 0) <= ver < (1, 19, 0):
        used = config and "prometheus.operator.servicemonitors" in clean_config(config)
        report.add("ALY-V01", target, f"{shown}, composant prometheus.operator.servicemonitors "
                   + ("utilisé" if used else "non utilisé" if config else "à vérifier"),
                   None if used else "LOW" if config else "MEDIUM")
    if ver[:2] < ALLOY_MIN:
        report.add("ALY-V02", target, f"{shown} < {ALLOY_MIN[0]}.{ALLOY_MIN[1]}")


def check_image(report, image: str, target: str, config: str | None = None) -> None:
    m = IMAGE.search(image)
    _, tag, digest = k8s.split_image(image)
    if m and m.group(1) != "alloy":
        report.add("ALY-V03", target, image)
    elif not digest and tag in ("", "latest", "main"):
        report.add("ALY-V04", target, image)
    else:
        check_version(report, tag, target, "", config)


def chart_app(version) -> str | None:
    ver = parse_version(version)
    return next((app for first, app in reversed(CHART_VERSIONS) if ver and ver >= first), None)


# --------------------------------------------------------------------------- #
# Secrets
# --------------------------------------------------------------------------- #
def add_secret(report, target: str, path: str, value) -> None:
    example = bool(PLACEHOLDER.search(str(value)))
    report.add("ALY-S01", target, f"{path} = ****" + (" (valeur d'exemple à remplacer)" if example else ""),
               "LOW" if example else None)


def check_secrets(report, node, target: str, path: str = "") -> None:
    if isinstance(node, dict):
        if "name" in node and "value" in node:  # variable d'environnement
            node = {**{k: v for k, v in node.items() if k not in ("name", "value")}, str(node["name"]): node["value"]}
        for k, v in node.items():
            here, key = f"{path}.{k}" if path else str(k), str(k).replace("-", "_")
            if isinstance(v, (dict, list)):
                check_secrets(report, v, target, here)
            elif isinstance(v, (str, int)) and not isinstance(v, bool):
                text = str(v).strip()
                if len(text) < 4 or REFERENCE.search(text) or "\n" in text:
                    continue
                if re.match(r"https?://[^/:@\s]+:[^@\s$]{4,}@", text):
                    report.add("ALY-S01", target, f"{here} (identifiants dans l'URL)")
                elif not NOT_SECRET_KEY.search(key) and k8s.is_secret_value(key, text):
                    add_secret(report, target, here, text)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            check_secrets(report, v, target, f"{path}[{i}]")


# --------------------------------------------------------------------------- #
# Configuration d'Alloy
# --------------------------------------------------------------------------- #
def clean_config(text: str) -> str:
    return TOKEN.sub(lambda m: m.group(0) if m.group(0)[0] in '"`' else "", text)


def blocks(text: str, start: int = 0) -> list[tuple[str, str, str]]:
    """Composants de premier niveau : (type, nom, contenu). Les accolades des chaînes sont ignorées."""
    out, hidden, pos = [], TOKEN.sub(lambda m: re.sub(r"[^\n]", "_", m.group(0)), text), start
    while True:
        m = BLOCK.search(text, pos)
        if not m:
            return out
        depth, i = 1, m.end()
        while i < len(hidden) and depth:
            depth += {"{": 1, "}": -1}.get(hidden[i], 0)
            i += 1
        out.append((m.group(1), m.group(2) or "", text[m.end():i - 1]))
        pos = i


def is_internal(url: str) -> bool:
    """Adresse qui ne quitte pas le cluster : nom court, service.namespace ou adresse locale."""
    host = re.sub(r"^https?://(?:[^/@]*@)?", "", url).split("/")[0].split(":")[0]
    return "." not in host or host.startswith("127.") or bool(re.search(r"\.svc(\.|$)|\.cluster\.local$", host)) \
        or bool(re.fullmatch(r"[\w-]+\.[\w-]+", host) and not re.search(r"\.(com|fr|net|org|io|eu|dev|local|lan)$", host))


def check_http(report, url: str, target: str, what: str) -> None:
    if re.match(r"(https?://)?(localhost|127\.|\[::1\])", url):
        return
    inside = is_internal(url)
    report.add("ALY-C01", target, f"{what} : {re.sub(r'//[^/@]*@', '//****@', url)}"
               + (" (réseau interne du cluster)" if inside else ""), "LOW" if inside else None)


def check_config(report, text: str, target: str) -> bool:
    """Contrôle une configuration Alloy ; renvoie True si le débogage en direct est activé."""
    text = clean_config(text)
    components, live = blocks(text), False
    # Les modules (declare) contiennent eux-mêmes des composants
    components += [c for kind, _, body in components if kind == "declare" for c in blocks(body)]
    for kind, label, body in components:
        name = f'{kind} "{label}"' if label else kind
        no_tls = bool(re.search(r"\binsecure_skip_verify\s*=\s*true", body))
        if kind in REMOTE_CONFIG:
            m = re.search(r'\b(?:url|repository)\s*=\s*"(http://[^"]+)"', body)
            if no_tls or (m and not re.match(r"http://(localhost|127\.)", m.group(1))):
                report.add("ALY-C03", target, name + (" : " + re.sub(r"//[^/@]*@", "//****@", m.group(1)) if m else
                                                      " : insecure_skip_verify = true"))
        elif WRITERS.search(kind):
            for url in re.findall(r'\b(?:url|endpoint)\s*=\s*"(http://[^"]+)"', body):
                check_http(report, url, target, name)
            m = re.search(r'\bendpoint\s*=\s*"([^"/]+)"', body)
            if m and re.search(r"\binsecure\s*=\s*true", body):  # otelcol.exporter : TLS coupé
                check_http(report, m.group(1), target, name)
            if no_tls:
                report.add("ALY-C02", target, name)
        elif no_tls:
            report.add("ALY-C02", target, f"{name} (collecte)", "LOW")
        if RECEIVERS.search(kind) and not re.search(r"\b(auth|api_key|basic_auth|client_ca_file)\s*(=|\{)", body) \
                and not re.search(r'\b(listen_address|address|endpoint)\s*=\s*"(127\.|localhost)', body):
            report.add("ALY-A03", target, name)
        if kind == "livedebugging" and re.search(r"\benabled\s*=\s*true", body):
            report.add("ALY-A02", target, "livedebugging : enabled = true")
            live = True
        for m in ALLOY_SECRET.finditer(body):
            if not REFERENCE.search(m.group(2)):
                add_secret(report, target, f"{name} : {m.group(1)}", m.group(2))
        for m in re.finditer(r'=\s*"(https?://[^/:@\s"]+:[^@\s$"]{4,}@)', body):
            report.add("ALY-S01", target, f"{name} (identifiants dans l'URL)")
    if re.search(r"\b(convert\.)?nonsensitive\s*\(", text):
        report.add("ALY-S03", target, "nonsensitive(...)")
    sources = [k for k, _, _ in components if k.startswith("loki.source.")]
    if sources and not re.search(r"\bstage\.replace\b|\bloki\.secretfilter\b", text):
        report.add("ALY-C04", target, ", ".join(sorted(set(sources))))
    return live


def is_promtail_config(doc: dict) -> bool:
    return isinstance(doc.get("scrape_configs"), list) and bool({"clients", "positions", "client"} & set(doc))


def is_agent_config(doc: dict) -> bool:  # Grafana Agent (mode statique)
    return isinstance(doc.get("metrics"), dict) and isinstance(dig(doc, "metrics.configs"), list)


def check_old_config(report, doc: dict, target: str) -> None:
    """Promtail et Grafana Agent : fin de vie, identifiants et envois en HTTP."""
    report.add("ALY-V03", target, "configuration Promtail" if is_promtail_config(doc) else "configuration Grafana Agent")
    for client in map(as_dict, as_list(doc.get("clients"))):
        if str(client.get("url")).startswith("http://"):
            check_http(report, client["url"], target, "clients")
        if truthy(dig(client, "tls_config.insecure_skip_verify")):
            report.add("ALY-C02", target, "clients")
    check_secrets(report, doc, target)


# --------------------------------------------------------------------------- #
# Values Helm
# --------------------------------------------------------------------------- #
def is_alloy_values(v: dict) -> bool:
    return isinstance(v.get("alloy"), dict) and bool(
        {"configMap", "listenAddr", "stabilityLevel", "mounts", "clustering", "storagePath", "extraPorts"} & set(v["alloy"]))


def reads_secrets(rules, resource: str = "secrets") -> bool:
    return any({"", "*"} & set(as_list(r.get("apiGroups"))) and {resource, "*"} & set(as_list(r.get("resources")))
               and {"get", "list", "*"} & set(as_list(r.get("verbs"))) and not r.get("resourceNames")
               for r in map(as_dict, as_list(rules)))


def check_alloy_values(report, v: dict, target: str, chart_version=None, complete: bool = True) -> None:
    alloy = as_dict(v.get("alloy"))
    content, tag = dig(alloy, "configMap.content"), dig(v, "image.tag")
    content = content if isinstance(content, str) and content.strip() else None
    if tag:
        check_image(report, f"grafana/alloy:{tag}", target, content)
    elif chart_app(chart_version):
        check_version(report, chart_app(chart_version), target, f" (chart {chart_version})", content)
    live = check_config(report, content, target) if content else False
    if alloy.get("stabilityLevel") == "experimental":
        report.add("ALY-V05", target, "alloy.stabilityLevel: experimental")

    stype = dig(v, "service.type")
    if stype in ("LoadBalancer", "NodePort"):
        report.add("ALY-E01", target, f"service.type: {stype}" + (", débogage en direct activé" if live else ""),
                   "CRITICAL" if live else None)
    if truthy(dig(v, "ingress.enabled")):  # l'Ingress du chart mène au port Faro, pas à l'interface
        ui = str(dig(v, "ingress.faroPort", 12347)) == str(alloy.get("listenPort", 12345))
        if not AUTH_NOTE.search(json.dumps(dig(v, "ingress.annotations", {}))):
            report.add("ALY-E01" if ui else "ALY-E02", target, f"ingress.enabled: true, port {dig(v, 'ingress.faroPort', 12347)}",
                       "CRITICAL" if ui and live else None)
        if not dig(v, "ingress.tls"):
            report.add("ALY-E03", target, "ingress.tls absent")
    listen = str(alloy.get("listenAddr") or "0.0.0.0")
    if not listen.startswith(("127.", "localhost")) and not truthy(dig(v, "networkPolicy.enabled")) \
            and (complete or "listenAddr" in alloy):
        report.add("ALY-A01", target, f"listenAddr: {listen}, networkPolicy.enabled: false")

    rules = as_list(dig(v, "rbac.rules")) + as_list(dig(v, "rbac.clusterRules"))
    if not falsy(dig(v, "rbac.create", True)) and not dig(v, "rbac.namespaces"):
        if reads_secrets(rules) or (complete and not dig(v, "rbac.rules")):
            report.add("ALY-R01", target, "rbac.rules" + ("" if dig(v, "rbac.rules") else " par défaut") + " : configmaps et secrets",
                       "MEDIUM")
        if reads_secrets(rules, "nodes/proxy"):
            report.add("ALY-R02", target, "rbac.rules")
    sc = {**as_dict(dig(v, "global.podSecurityContext")), **as_dict(alloy.get("securityContext"))}
    check_security_context(report, sc, target, complete)
    paths = [str(dig(as_dict(x), "hostPath.path")) for x in as_list(dig(v, "controller.volumes.extra"))]
    for path in [p for p in paths if HOST_PATHS.search(p)]:
        report.add("ALY-R04", target, f"hostPath {path}")
    others = {**v, "alloy": {k: x for k, x in alloy.items() if k != "configMap"}}
    check_secrets(report, others, target)


def check_security_context(report, sc: dict, target: str, complete: bool) -> None:
    if truthy(sc.get("privileged")):
        report.add("ALY-R03", target, "privileged: true")
    elif str(sc.get("runAsUser", "")) == "0":
        report.add("ALY-R03", target, "runAsUser: 0")
    elif complete and "runAsUser" not in sc and not truthy(sc.get("runAsNonRoot")):
        report.add("ALY-R03", target, "runAsUser absent : l'image d'Alloy démarre en root", "LOW")


def check_values(report, v, target: str, chart: str = "", chart_version=None, complete: bool = True) -> bool:
    """Values du chart alloy, de k8s-monitoring (plusieurs Alloy), de promtail, ou d'un chart parent."""
    v = as_dict(v)
    if chart in OLD_CHARTS and (chart != "loki-stack" or not falsy(dig(v, "promtail.enabled", True))):
        report.add("ALY-V03", target, f"chart {chart}")
        check_secrets(report, v, target)
        return True
    if is_alloy_values(v) or (chart == "alloy" and v):
        check_alloy_values(report, v, target, chart_version, complete)
        return True
    if isinstance(dig(v, "config.clients"), list) and "snippets" in as_dict(v.get("config")):
        report.add("ALY-V03", target, "values du chart promtail")
        check_secrets(report, v, target)
        return True
    found = False
    for key, sub in v.items():
        if re.match(r"alloy(-|$)", str(key)) and isinstance(sub, dict) and is_alloy_values(sub) \
                and not falsy(sub.get("enabled", True)):
            check_alloy_values(report, sub, f"{target} ({key})", None, complete=False)
            found = True
    if chart == "k8s-monitoring" or (found and "destinations" in v):
        for dest in map(as_dict, as_list(v.get("destinations"))):
            if str(dest.get("url")).startswith("http://"):
                check_http(report, dest["url"], target, f"destination {dest.get('name')}")
        check_secrets(report, {"destinations": v.get("destinations")}, target)
        found = True
    return found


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
        elif chart == "alloy":  # values vides ou fournies ailleurs
            check_version(report, chart_app(version), target, f" (chart {version})")
            found = True
    return found


# --------------------------------------------------------------------------- #
# Objets Kubernetes
# --------------------------------------------------------------------------- #
def collector(obj: dict) -> tuple[str | None, dict]:
    """(produit, conteneur) d'un Deployment, StatefulSet ou DaemonSet : alloy, promtail ou agent."""
    if obj.get("kind") in ("Deployment", "StatefulSet", "DaemonSet"):
        for c in map(as_dict, as_list(as_dict(k8s.pod_template(obj)[1]).get("containers"))):
            m = IMAGE.search(str(c.get("image") or ""))
            if m:
                return m.group(1), c
    return None, {}


def check_workload(report, obj: dict, product: str, container: dict, config: str | None, target: str) -> bool:
    """Renvoie True si l'interface d'Alloy écoute sur le réseau."""
    spec = as_dict(k8s.pod_template(obj)[1])
    check_image(report, str(container.get("image") or ""), target, config)
    check_secrets(report, as_list(container.get("env")), target, "env")
    check_security_context(report, {**as_dict(spec.get("securityContext")), **as_dict(container.get("securityContext"))},
                           target, complete=product == "alloy")
    mounted = {as_dict(m).get("name") for m in as_list(container.get("volumeMounts"))}
    for v in map(as_dict, as_list(spec.get("volumes"))):
        path = str(dig(v, "hostPath.path", ""))
        if v.get("name") in mounted and HOST_PATHS.search(path):
            report.add("ALY-R04", target, f"hostPath {path}")
    args = " ".join(map(str, as_list(container.get("command")) + as_list(container.get("args"))))
    if re.search(r"--stability\.level[= ]experimental", args):
        report.add("ALY-V05", target, "--stability.level=experimental")
    m = re.search(r"--server\.http\.listen-addr[= ](\S+)", args)
    return product == "alloy" and bool(m) and not m.group(1).startswith(("127.", "localhost"))


def check_routes(report, where: str, objects: list[dict], workloads: list[tuple], live: bool) -> None:
    """Services et Ingress qui mènent à Alloy hors du cluster : interface (12345) ou port de réception."""
    services = {k8s.meta(o)[2]: as_dict(o.get("spec")) for o in objects if o.get("kind") == "Service"}

    def leads(service: str) -> bool:
        selector = as_dict(as_dict(services.get(service)).get("selector"))
        if not selector or not workloads:
            return bool(re.search(r"(^|-)alloy$", service))
        return any(all(as_dict(k8s.pod_template(o)[0].get("labels")).get(k) == v for k, v in selector.items())
                   for o, product, _ in workloads if product == "alloy")

    def is_ui(port: dict) -> bool:
        return port.get("port") == 12345 or port.get("targetPort") in (12345, "http-metrics")

    for obj in objects:
        kind, spec = obj.get("kind"), as_dict(obj.get("spec"))
        rep, target = filtered(report, obj), f"{where} {k8s.obj_label(obj)}"
        if kind == "Service" and spec.get("type") in ("LoadBalancer", "NodePort") and leads(k8s.meta(obj)[2]):
            ui = any(is_ui(as_dict(p)) for p in as_list(spec.get("ports")))
            rep.add("ALY-E01" if ui else "ALY-E02", target, f"type {spec['type']}" + (", débogage en direct activé" if ui and live else ""),
                    "CRITICAL" if ui and live else None)
        elif kind == "Ingress":
            backends = [as_dict(as_dict(as_dict(p).get("backend")).get("service")) for r in as_list(spec.get("rules"))
                        for p in as_list(dig(as_dict(r), "http.paths"))] + [as_dict(dig(spec, "defaultBackend.service"))]
            backends = [b for b in backends if leads(str(b.get("name") or ""))]
            if not backends:
                continue
            ui = False
            for b in backends:
                ports = [as_dict(p) for p in as_list(as_dict(services.get(b["name"])).get("ports"))]
                wanted = as_dict(b.get("port"))
                chosen = [p for p in ports if (wanted.get("number") is not None and p.get("port") == wanted["number"])
                          or (wanted.get("name") and p.get("name") == wanted["name"])]
                ui = ui or any(map(is_ui, chosen)) or wanted.get("number") == 12345
            if not AUTH_NOTE.search(json.dumps(as_dict(obj.get("metadata")).get("annotations") or {})):
                rep.add("ALY-E01" if ui else "ALY-E02", target, "Ingress sans annotation d'authentification",
                        "CRITICAL" if ui and live else None)
            if not spec.get("tls"):
                rep.add("ALY-E03", target)


def check_objects(report, where: str, objects: list[dict], live: bool) -> tuple[int, set[tuple[str, str]]]:
    """Objets d'un namespace (ou d'un dossier de manifests) : nombre d'éléments reconnus, comptes de service."""
    count, accounts, debugging, opened, configs = 0, set(), False, None, {}
    workloads = [(o, *collector(o)) for o in objects if collector(o)[0]]
    for obj in objects:
        rep, target = filtered(report, obj), f"{where} {k8s.obj_label(obj)}"
        if obj.get("kind") == "ConfigMap":
            for key, text in as_dict(obj.get("data")).items():
                if str(key).endswith((".alloy", ".river")):
                    configs[k8s.meta(obj)[2]] = configs.get(k8s.meta(obj)[2], "") + text + "\n"
                    debugging = check_config(rep, text, f"{target} {key}") or debugging
                    count += 1
                elif str(key).endswith((".yaml", ".yml")):
                    doc = load_yaml(text)
                    if is_promtail_config(doc) or (is_agent_config(doc) and not live):
                        check_old_config(rep, doc, f"{target} {key}")
                        count += 1
                    elif not live:
                        count += check_values(rep, doc, f"{target} {key}")
        elif obj.get("kind") == "Alloy" and "grafana.com" in str(obj.get("apiVersion")):  # opérateur Alloy
            check_alloy_values(rep, as_dict(obj.get("spec")), target)
            count += 1
    for obj, product, container in workloads:
        volumes = json.dumps(as_dict(k8s.pod_template(obj)[1]).get("volumes") or [])
        config = next((text for name, text in configs.items() if f'"{name}"' in volumes), None)
        rep, target = filtered(report, obj), f"{where} {k8s.obj_label(obj)}"
        if check_workload(rep, obj, product, container, config, target):
            opened = opened or target
        if live and product == "alloy" and config is None:
            rep.add("ALY-I02", target)
        accounts.add((k8s.meta(obj)[1], str(k8s.pod_template(obj)[1].get("serviceAccountName") or "default")))
        count += 1
    if live and opened and not any(o.get("kind") == "NetworkPolicy" for o in objects):
        report.add("ALY-A01", opened, "écoute sur le réseau, aucune NetworkPolicy dans le namespace")
    check_routes(report, where, objects, workloads, debugging)
    return count, accounts


def check_rbac(report, where: str, objects: list[dict], accounts: set[tuple[str, str]]) -> None:
    roles = {k8s.meta(o)[2]: as_list(o.get("rules")) for o in objects if o.get("kind") == "ClusterRole"}
    for obj in objects:
        if obj.get("kind") != "ClusterRoleBinding":
            continue
        subjects = [f"{s.get('namespace')}/{s.get('name')}" for s in map(as_dict, as_list(obj.get("subjects")))
                    if (str(s.get("namespace") or ""), str(s.get("name") or "")) in accounts]
        role = str(dig(obj, "roleRef.name", ""))
        for cid, resource in (("ALY-R01", "secrets"), ("ALY-R02", "nodes/proxy")) if subjects else ():
            if reads_secrets(roles.get(role), resource):
                filtered(report, obj).add(cid, f"{where} {k8s.obj_label(obj)}",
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
        out += [os.path.join(dirpath, f) for f in sorted(filenames)
                if f.lower().endswith((".yml", ".yaml", ".alloy", ".river"))]
    return out


def load(path: str) -> tuple[str, list] | None:
    try:
        if os.path.getsize(path) > 3_000_000:
            return None
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if path.lower().endswith((".alloy", ".river")):
            return text, []
        wanted = re.search(r"alloy|promtail|grafana-agent|scrape_configs|k8s-monitoring|grafana/agent", text, re.I)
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
        if path.lower().endswith((".alloy", ".river")):
            check_config(rep, text, shown)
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
            elif is_promtail_config(doc) or is_agent_config(doc):
                check_old_config(rep, doc, shown)
                relevant = True
            else:
                relevant = check_values(rep, doc, shown) or relevant
        if relevant:
            count += 1
            for i, row in enumerate(text.splitlines(), 1):
                if k8s.PRIVATE_MATERIAL.search(row):
                    rep.add("ALY-S02", f"{shown}:{i}")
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
        if collector(obj)[0] and (include_system or not ns.startswith("openshift-")):
            by_ns.setdefault(ns, []).append(obj)
    if not by_ns:
        report.add("ALY-I01", "cluster")
        return 0
    accounts = set()
    for ns, objects in sorted(by_ns.items()):
        missing = []
        for resource in ("services", "ingresses", "configmaps", "networkpolicies"):
            items, err = kget(kubectl, resource, "-n", ns)
            objects = objects + items
            if err:
                missing.append(resource)
        if missing:
            print(f"    {ns} : non lus ({', '.join(missing)}), contrôles associés incomplets", file=sys.stderr)
        rep = k8s.FilteredReport(report, {"ALY-A01"}) if "networkpolicies" in missing else report
        accounts |= check_objects(rep, "cluster", objects, live=True)[1]
    rbac, err = kget(kubectl, "clusterroles,clusterrolebindings")
    if err:
        print(f"    RBAC non lu, ALY-R01 et ALY-R02 non vérifiés : {err[:120]}", file=sys.stderr)
    check_rbac(report, "cluster", rbac, accounts)
    return sum(len(v) for v in by_ns.values())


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
    print(f"\n{len(CATALOG)} contrôles Alloy.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités Grafana Alloy")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Configuration Alloy, values Helm, HelmRelease ou manifests. Répétable.")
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
        print(f"[*] Configuration Alloy dans {root}...", file=sys.stderr)
        print(f"    {check_files(report, root)} configuration(s) Alloy", file=sys.stderr)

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
        print("[*] Alloy dans le cluster...", file=sys.stderr)
        try:
            n = check_cluster(report, kubectl, args.include_system)
        except RuntimeError as exc:
            print(f"Erreur : impossible d'interroger le cluster.\n{exc}", file=sys.stderr)
            return 2
        print(f"    {n} collecteur(s)", file=sys.stderr)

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

