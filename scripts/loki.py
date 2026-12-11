#!/usr/bin/env python3
"""
loki.py - Audit des vulnérabilités et mauvaises configurations Grafana Loki (stockage des logs).

Familles de contrôles (liste détaillée : python loki.py --list-checks) :
  LOK-V  Versions       : CVE connue, version plus maintenue, image non épinglée
  LOK-A  Accès          : Loki sans authentification, API de suppression et des règles ouvertes, NetworkPolicy absente
  LOK-E  Exposition     : LoadBalancer, NodePort ou Ingress sans authentification, TLS absent
  LOK-R  Droits         : lecture de tous les Secrets du cluster, conteneur root ou privilégié
  LOK-S  Secrets        : identifiants en clair (S3, gateway), clé privée, identifiants MinIO par défaut
  LOK-K  Conservation   : logs sur volume temporaire, rétention absente, stockage objet non chiffré, schéma de test

Sources analysées :
  --path DOSSIER   values Helm, HelmRelease Flux, Application Argo CD, manifests et ConfigMaps, configuration Loki
  cluster          installation en place via kubectl (désactivable avec --skip-cluster)

Exemption : « # guard:ignore LOK-A01,LOK-K02 » dans un commentaire du fichier, valable pour tout le fichier ;
annotation guard/ignore sur un objet Kubernetes.

Droits nécessaires sur le cluster (lecture seule) : deployments, statefulsets, daemonsets, services, ingresses,
networkpolicies, configmaps, clusterroles, clusterrolebindings. Les Secrets ne sont jamais lus.

Exemples :
  python loki.py --path . --skip-cluster     # configuration versionnée (CI, sans cluster)
  python loki.py                             # Loki du contexte courant
  python loki.py --list-checks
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

# Plus ancienne version mineure recevant encore des correctifs (releases GitHub, décembre 2026 ; à mettre à jour)
LOKI_MIN_SUPPORTED = (3, 6)

CATALOG = {
    # ---- Versions --------------------------------------------------------
    "LOK-V01": ("MEDIUM", "lok-version", "Loki vulnérable CVE-2021-36156 (traversée de chemin par X-Scope-OrgID)",
                "Mettre à jour Loki (>= 2.3.0)."),
    "LOK-V02": ("MEDIUM", "lok-version", "Version de Loki ancienne (ne reçoit plus de correctifs)",
                "Mettre à jour vers une version mineure maintenue."),
    "LOK-V03": ("MEDIUM", "lok-version", "Image de Loki non épinglée (latest, main ou sans tag)",
                "Épingler une version publiée (grafana/loki:3.x.y)."),
    "LOK-V04": ("INFO", "lok-version", "Version de Loki", "Suivre les avis de sécurité de Grafana Labs."),
    # ---- Accès -----------------------------------------------------------
    "LOK-A01": ("MEDIUM", "lok-access", "Loki sans authentification : lecture et écriture des logs ouvertes",
                "Placer une authentification devant Loki (gateway.basicAuth, proxy OIDC, mTLS) et limiter l'accès réseau."),
    "LOK-A02": ("MEDIUM", "lok-access", "API de suppression des logs ouverte sans authentification",
                "Définir limits_config.deletion_mode: disabled, ou protéger /loki/api/v1/delete."),
    "LOK-A03": ("LOW", "lok-access", "API des règles d'alerte ouverte sans authentification",
                "Définir ruler.enable_api: false si les règles viennent de fichiers, ou protéger l'API."),
    "LOK-A04": ("MEDIUM", "lok-access", "Aucune NetworkPolicy dans le namespace de Loki",
                "N'autoriser que Grafana et les collecteurs à joindre Loki (port 3100)."),
    # ---- Exposition ------------------------------------------------------
    "LOK-E01": ("HIGH", "lok-exposure", "Loki exposé hors du cluster sans authentification",
                "Remettre ClusterIP ; si l'exposition est voulue, passer par un Ingress avec TLS et authentification."),
    "LOK-E02": ("MEDIUM", "lok-exposure", "Ingress sans TLS vers Loki", "Ajouter la section tls à l'Ingress."),
    # ---- Droits ----------------------------------------------------------
    "LOK-R01": ("HIGH", "lok-rights", "Compte de service de Loki autorisé à lire tous les Secrets du cluster",
                "Désactiver sidecar.rules si inutile, ou définir rbac.namespaced: true."),
    "LOK-R02": ("MEDIUM", "lok-rights", "Loki exécuté en root ou en conteneur privilégié",
                "Définir runAsNonRoot: true, runAsUser: 10001 et privileged: false."),
    # ---- Secrets ---------------------------------------------------------
    "LOK-S01": ("HIGH", "lok-secret", "Identifiant en clair dans la configuration de Loki",
                "Utiliser un Secret (existingSecret, ou ${VARIABLE} avec -config.expand-env), puis changer la valeur."),
    "LOK-S02": ("CRITICAL", "lok-secret", "Clé privée ou jeton reconnaissable dans la configuration de Loki",
                "Retirer la valeur du dépôt et la révoquer immédiatement."),
    "LOK-S03": ("HIGH", "lok-secret", "MinIO intégré avec les identifiants par défaut du chart (publics)",
                "Définir minio.existingSecret, ou utiliser un stockage objet externe."),
    # ---- Conservation ----------------------------------------------------
    "LOK-K01": ("HIGH", "lok-storage", "Logs stockés sur un volume temporaire : perdus à chaque recréation du pod",
                "Activer singleBinary.persistence (PVC) ou un stockage objet (S3, GCS, Azure)."),
    "LOK-K02": ("MEDIUM", "lok-storage", "Aucune durée de rétention appliquée",
                "Définir compactor.retention_enabled: true, delete_request_store et limits_config.retention_period."),
    "LOK-K03": ("MEDIUM", "lok-storage", "Stockage objet joint sans chiffrement (HTTP ou TLS non vérifié)",
                "Utiliser https://, insecure: false et le certificat de l'autorité."),
    "LOK-K04": ("LOW", "lok-storage", "Schéma de test utilisé (useTestSchema: true)",
                "Définir loki.schemaConfig : le schéma de test n'est pas prévu pour la production."),
    # ---- Information -----------------------------------------------------
    "LOK-I01": ("INFO", "lok-version", "Loki non détecté dans le cluster", "Rien à auditer côté cluster."),
    "LOK-I02": ("INFO", "lok-access", "Configuration de Loki non lue (stockée dans un Secret ou introuvable)",
                "Analyser les values versionnées avec --path."),
}

CATEGORIES = [("lok-version", "VERSIONS LOKI"), ("lok-access", "ACCÈS LOKI"), ("lok-exposure", "EXPOSITION LOKI"),
              ("lok-rights", "DROITS LOKI"), ("lok-secret", "SECRETS LOKI"), ("lok-storage", "CONSERVATION DES LOGS")]
k8s.CATALOG.update(CATALOG)
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
    k8s.CAT_LABEL[_cat] = _label

IMAGE = re.compile(r"(?:^|/)grafana/loki(?=[:@]|$)", re.I)
# Première version du chart « loki » livrant chaque version de Loki (index de grafana.github.io/helm-charts)
CHART_VERSIONS = [((2, 9, 0), "2.4.2"), ((2, 11, 0), "2.5.0"), ((2, 13, 0), "2.6.0"), ((3, 6, 0), "2.7.0"),
                  ((5, 0, 0), "2.8.0"), ((5, 17, 0), "2.9.0"), ((6, 0, 0), "3.0.0"), ((6, 7, 1), "3.1.0"),
                  ((6, 18, 0), "3.2.0"), ((6, 21, 0), "3.3.0"), ((6, 26, 0), "3.4.0"), ((6, 27, 0), "3.4.2"),
                  ((6, 30, 0), "3.5.0"), ((6, 48, 0), "3.6.2"), ((7, 1, 0), "3.6.8")]
LOKI_VALUE_KEYS = {"commonConfig", "schemaConfig", "storage", "limits_config", "auth_enabled", "useTestSchema",
                   "structuredConfig", "compactor", "storage_config", "config"}

PLACEHOLDER = re.compile(r"change[_-]?(me|it|this)|replace[_-]?(me|this)|example|xxxx|todo|your[_-]", re.I)
REFERENCE = re.compile(r"^(\$|\{\{|<|ENC\[|secret://|vault:)|^\*+$")
NOT_SECRET_KEY = re.compile(r"(ref|id|file|path|name|url|enabled|existing\w*|type|length|ttl|mount)$", re.I)
IGNORE_COMMENT = re.compile(r"guard:ignore[=: ]\s*((?:LOK|K8S)-[A-Z0-9 ,\-]+)")


def truthy(value) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes")


def falsy(value) -> bool:
    return str(value).strip().lower() in ("false", "0", "no")


def as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def as_list(value) -> list:
    return value if isinstance(value, list) else []


def dig(node, path: str, default=None):
    """dig(values, "loki.storage.type") : valeur imbriquée, ou default."""
    for key in path.split("."):
        if not isinstance(node, dict) or key not in node:
            return default
        node = node[key]
    return default if node is None else node


def merge(base: dict, extra: dict) -> dict:
    out = dict(base)
    for k, v in extra.items():
        out[k] = merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load_yaml(text) -> dict:
    try:
        return as_dict(yaml.safe_load(text)) if isinstance(text, str) else {}
    except yaml.YAMLError:
        return {}


# --------------------------------------------------------------------------- #
# Versions
# --------------------------------------------------------------------------- #
def parse_version(tag) -> tuple[int, int, int] | None:
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", str(tag or ""))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def check_version(report, version, target: str, note: str = "") -> None:
    ver = parse_version(version)
    if not ver:
        return
    shown = ".".join(map(str, ver)) + note
    report.add("LOK-V04", target, shown)
    if ver < (2, 3, 0):
        report.add("LOK-V01", target, shown)
    if ver[:2] < LOKI_MIN_SUPPORTED:
        report.add("LOK-V02", target, f"{shown} < {LOKI_MIN_SUPPORTED[0]}.{LOKI_MIN_SUPPORTED[1]}")


def check_chart_version(report, version, target: str) -> None:
    """Version de Loki déduite de celle du chart, quand aucun tag d'image n'est indiqué."""
    ver = parse_version(version)
    app = next((app for first, app in reversed(CHART_VERSIONS) if ver and ver >= first), None)
    if app:
        check_version(report, app, target, f" (chart {version})")


def check_image(report, image: str, target: str) -> None:
    _, tag, digest = k8s.split_image(image)
    if not digest and tag in ("", "latest", "main"):
        report.add("LOK-V03", target, image)
    else:
        check_version(report, tag, target)


# --------------------------------------------------------------------------- #
# Secrets
# --------------------------------------------------------------------------- #
def add_secret(report, target: str, path: str, value) -> None:
    example = bool(PLACEHOLDER.search(str(value)))
    report.add("LOK-S01", target, f"{path} = ****" + (" (valeur d'exemple à remplacer)" if example else ""),
               "LOW" if example else None)


def check_secrets(report, node, target: str, path: str = "") -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            here, key = f"{path}.{k}" if path else str(k), str(k).replace("-", "_")
            if isinstance(v, (dict, list)):
                check_secrets(report, v, target, here)
            elif isinstance(v, (str, int)) and not isinstance(v, bool):
                text = str(v).strip()
                if len(text) >= 4 and not REFERENCE.search(text) and not NOT_SECRET_KEY.search(key) \
                        and k8s.is_secret_value(key, text):
                    add_secret(report, target, here, text)
                elif re.match(r"(s3|https?)://[^/:@\s]+:[^@\s$]{4,}@", text):
                    add_secret(report, target, f"{here} (identifiants dans l'URL)", "")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            check_secrets(report, v, target, f"{path}[{i}]")


# --------------------------------------------------------------------------- #
# Configuration de Loki
# --------------------------------------------------------------------------- #
def is_loki_config(doc) -> bool:
    return isinstance(doc, dict) and "schema_config" in doc \
        and bool({"limits_config", "storage_config", "common", "server", "ingester", "auth_enabled"} & set(doc))


def check_object_storage(report, conf: dict, target: str) -> None:
    """Accès S3 / Swift en HTTP, ou certificat non vérifié, à n'importe quel niveau de la configuration."""
    found = set()

    def visit(node, path):
        if isinstance(node, dict):
            storage = re.search(r"(^|\.)(s3|aws|swift|object_store|storage)(\.|$)", path)
            for k, v in node.items():
                if storage and k in ("endpoint", "s3") and str(v).startswith("http://"):
                    found.add(f"{k} : {re.sub(r'//[^/@]*@', '//****@', str(v))}")
                elif storage and k in ("insecure", "insecure_skip_verify") and truthy(v):
                    found.add(f"{k}: true")
                visit(v, f"{path}.{k}" if path else str(k))
        elif isinstance(node, list):
            for v in node:
                visit(v, path)
    visit(conf, "")
    if found:
        report.add("LOK-K03", target, ", ".join(sorted(found)))


def check_loki_config(report, conf: dict, target: str) -> bool:
    """Contrôle une configuration Loki effective ; renvoie True si auth_enabled vaut false (défaut : true)."""
    open_access = falsy(conf.get("auth_enabled", True))
    retention = truthy(dig(conf, "compactor.retention_enabled"))
    if open_access:
        report.add("LOK-A01", target, "auth_enabled: false")
        if retention and str(dig(conf, "limits_config.deletion_mode", "")) != "disabled":
            report.add("LOK-A02", target, "/loki/api/v1/delete")
        if "ruler" in conf and truthy(dig(conf, "ruler.enable_api", True)):
            report.add("LOK-A03", target, "/loki/api/v1/rules")
    if not truthy(dig(conf, "table_manager.retention_deletes_enabled")):  # ancien mode de rétention
        if not retention:
            report.add("LOK-K02", target, "compactor.retention_enabled absent ou false")
        elif str(dig(conf, "limits_config.retention_period", "")) in ("", "0", "0s"):
            report.add("LOK-K02", target, "limits_config.retention_period absent")
    check_object_storage(report, conf, target)
    return open_access


# --------------------------------------------------------------------------- #
# Values Helm
# --------------------------------------------------------------------------- #
def is_loki_values(v: dict) -> bool:
    known = LOKI_VALUE_KEYS & set(as_dict(v.get("loki")))
    return bool(known) and (len(known) >= 2 or bool({"deploymentMode", "singleBinary", "gateway", "write"} & set(v)))


def check_exposure(report, block: dict, target: str, where: str, severity: str | None) -> None:
    stype = dig(block, "service.type")
    if stype in ("LoadBalancer", "NodePort"):
        report.add("LOK-E01", target, f"{where}service.type: {stype}", severity)
    if truthy(dig(block, "ingress.enabled")):
        report.add("LOK-E01", target, f"{where}ingress.enabled: true", severity)


def check_loki_values(report, v: dict, target: str, chart_version=None) -> None:
    tag = dig(v, "loki.image.tag") or dig(v, "global.image.tag")
    if tag:
        check_image(report, f"grafana/loki:{tag}", target)
    else:
        check_chart_version(report, chart_version, target)
    # Configuration effective : clés du chart, loki.structuredConfig, puis loki.config s'il est complet
    conf = merge(as_dict(v["loki"]), as_dict(dig(v, "loki.structuredConfig")))
    raw = dig(v, "loki.config")
    if isinstance(raw, dict) or (isinstance(raw, str) and "{{" not in raw):
        conf = merge(conf, raw if isinstance(raw, dict) else load_yaml(raw))
    severity = "CRITICAL" if check_loki_config(report, conf, target) else None

    gateway = as_dict(v.get("gateway"))
    if not falsy(gateway.get("enabled", True)):
        if not truthy(dig(gateway, "basicAuth.enabled")):
            check_exposure(report, gateway, target, "gateway.", severity)
        if truthy(dig(gateway, "ingress.enabled")) and not dig(gateway, "ingress.tls"):
            report.add("LOK-E02", target, "gateway.ingress.tls absent")
    if truthy(dig(v, "ingress.enabled")) and not dig(v, "ingress.tls"):
        report.add("LOK-E02", target, "ingress.tls absent")
    check_exposure(report, v, target, "", severity)
    check_exposure(report, as_dict(v.get("singleBinary")), target, "singleBinary.", severity)

    if str(v.get("deploymentMode") or "").startswith("SingleBinary") and dig(v, "loki.storage.type") == "filesystem" \
            and falsy(dig(v, "singleBinary.persistence.enabled", True)):
        period = dig(conf, "limits_config.retention_period")
        report.add("LOK-K01", target, "singleBinary.persistence.enabled: false"
                   + (f", alors que retention_period vaut {period}" if period else ""))
    if truthy(dig(v, "loki.useTestSchema")):
        report.add("LOK-K04", target)
    if truthy(dig(v, "minio.enabled")) and not dig(v, "minio.existingSecret") \
            and dig(v, "minio.rootPassword") in (None, "", "supersecretpassword"):
        report.add("LOK-S03", target, "minio.rootPassword : valeur par défaut du chart")
    if not truthy(dig(v, "rbac.namespaced")) and not falsy(dig(v, "sidecar.rules.enabled", True)):
        report.add("LOK-R01", target, "sidecar.rules activé (par défaut) : ClusterRole sur configmaps et secrets", "MEDIUM")
    if truthy(dig(v, "loki.containerSecurityContext.privileged")) \
            or str(dig(v, "loki.podSecurityContext.runAsUser", "")) == "0":
        report.add("LOK-R02", target)
    check_secrets(report, {k: x for k, x in v.items() if k != "minio"}, target)
    minio = {k: x for k, x in as_dict(v.get("minio")).items() if x != "supersecretpassword"}
    if truthy(minio.get("enabled")):
        check_secrets(report, minio, target, "minio")


def check_values(report, v, target: str, chart_version=None) -> bool:
    """Values du chart loki, ou d'un chart parent qui l'embarque (clé loki)."""
    for node, shown in ((v, target), (as_dict(v).get("loki"), f"{target} (sous-chart loki)")):
        if isinstance(node, dict) and is_loki_values(node):
            check_loki_values(report, node, shown, chart_version)
            return True
    return False


def check_release(report, obj: dict, target: str) -> bool:
    """HelmRelease Flux ou Application Argo CD qui installe le chart loki."""
    spec = as_dict(obj.get("spec"))
    releases = []
    if obj.get("kind") == "HelmRelease":
        releases.append((dig(spec, "chart.spec.chart") or dig(spec, "chartRef.name"), dig(spec, "chart.spec.version"),
                         as_dict(spec.get("values"))))
    for src in map(as_dict, [spec.get("source"), *as_list(spec.get("sources"))]):
        if obj.get("kind") == "Application" and src.get("chart"):
            helm = as_dict(src.get("helm"))
            releases.append((src["chart"], src.get("targetRevision"),
                             as_dict(helm.get("valuesObject")) or load_yaml(helm.get("values"))))
    found = False
    for chart, version, values in releases:
        if check_values(report, values, target, version):
            found = True
        elif str(chart or "").split("/")[-1] == "loki":  # values fournies ailleurs (valuesFrom)
            check_chart_version(report, version, target)
            found = True
    return found


# --------------------------------------------------------------------------- #
# Objets Kubernetes
# --------------------------------------------------------------------------- #
def loki_containers(obj: dict) -> list[dict]:
    if obj.get("kind") not in ("Deployment", "StatefulSet", "DaemonSet"):
        return []
    containers = as_list(as_dict(k8s.pod_template(obj)[1]).get("containers"))
    return [c for c in map(as_dict, containers) if IMAGE.search(str(c.get("image") or ""))]


def filtered(report, obj: dict):
    ignored = k8s.ignored_ids(obj)
    return k8s.FilteredReport(report, ignored) if ignored else report


def check_workload(report, obj: dict, target: str) -> None:
    spec = as_dict(k8s.pod_template(obj)[1])
    volumes = {v.get("name"): v for v in map(as_dict, as_list(spec.get("volumes")))}
    for c in loki_containers(obj):
        check_image(report, str(c["image"]), target)
        sc = {**as_dict(spec.get("securityContext")), **as_dict(c.get("securityContext"))}
        if truthy(sc.get("privileged")) or str(sc.get("runAsUser", "")) == "0":
            report.add("LOK-R02", target, "privileged: true" if truthy(sc.get("privileged")) else "runAsUser: 0")
        for m in map(as_dict, as_list(c.get("volumeMounts"))):
            path = str(m.get("mountPath", "")).rstrip("/")
            if path in ("/var/loki", "/loki") and "emptyDir" in volumes.get(m.get("name"), {}):
                report.add("LOK-K01", target, f"{path} monté sur un emptyDir")


def targets_loki(service: str, objects: list[dict], workloads: list[dict]) -> bool:
    """Le Service mène-t-il à un pod Loki (par son sélecteur), ou à sa gateway (par son nom) ?"""
    for svc in objects:
        if svc.get("kind") == "Service" and k8s.meta(svc)[2] == service:
            selector = as_dict(dig(svc, "spec.selector"))
            for obj in workloads:
                labels = as_dict(k8s.pod_template(obj)[0].get("labels"))
                if selector and all(labels.get(k) == v for k, v in selector.items()):
                    return True
    return bool(re.search(r"(^|-)loki(-gateway)?$", service))


def check_namespace(report, where: str, objects: list[dict], live: bool) -> set[tuple[str, str]]:
    """Objets d'un namespace (ou d'un dossier de manifests) ; renvoie les comptes de service de Loki."""
    workloads = [o for o in objects if loki_containers(o)]
    if not workloads:
        return set()
    configs, open_access, object_storage = 0, False, False
    for obj in objects:
        for key, text in as_dict(obj.get("data")).items() if obj.get("kind") == "ConfigMap" else []:
            doc = load_yaml(text) if str(key).endswith((".yaml", ".yml")) else {}
            if is_loki_config(doc):
                rep, target = filtered(report, obj), f"{where} {k8s.obj_label(obj)} {key}"
                configs += 1
                open_access = check_loki_config(rep, doc, target) or open_access
                check_secrets(rep, doc, target)
                stores = {str(as_dict(c).get("object_store")) for c in as_list(dig(doc, "schema_config.configs"))}
                object_storage = bool(stores) and "filesystem" not in stores
    for obj in workloads:
        # Avec un stockage objet, le volume local ne contient que des données de travail
        rep = k8s.FilteredReport(filtered(report, obj), {"LOK-K01"}) if object_storage else filtered(report, obj)
        check_workload(rep, obj, f"{where} {k8s.obj_label(obj)}")
    if live:
        ns = f"{where} Namespace/{k8s.meta(workloads[0])[1]}"
        if not configs:
            report.add("LOK-I02", ns)
        if not any(o.get("kind") == "NetworkPolicy" for o in objects):
            report.add("LOK-A04", ns)
    for obj in objects:
        rep, target, spec = filtered(report, obj), f"{where} {k8s.obj_label(obj)}", as_dict(obj.get("spec"))
        severity = "CRITICAL" if open_access else None
        if obj.get("kind") == "Service" and spec.get("type") in ("LoadBalancer", "NodePort"):
            if targets_loki(k8s.meta(obj)[2], objects, workloads):
                rep.add("LOK-E01", target, f"type {spec['type']}", severity)
        elif obj.get("kind") == "Ingress":
            names = re.findall(r'"(?:name|serviceName)": "([^"]+)"', json.dumps(spec))
            if any(targets_loki(n, objects, workloads) for n in names):
                notes = json.dumps(as_dict(obj.get("metadata")).get("annotations") or {})
                if not re.search(r"auth-(url|type|secret|signin)|middlewares", notes):
                    rep.add("LOK-E01", target, "Ingress sans annotation d'authentification", severity)
                if not spec.get("tls"):
                    rep.add("LOK-E02", target)
    return {(k8s.meta(o)[1], str(k8s.pod_template(o)[1].get("serviceAccountName") or "default")) for o in workloads}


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
                filtered(report, obj).add("LOK-R01", f"{where} {k8s.obj_label(obj)}",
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
        return (text, list(yaml.safe_load_all(text))) if re.search(r"loki|schema_config", text, re.I) else None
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
                    else:
                        manifests.setdefault(os.path.dirname(path), []).append(obj)
            elif is_loki_config(doc):
                check_loki_config(rep, doc, shown)
                check_secrets(rep, doc, shown)
                relevant = True
            else:
                relevant = check_values(rep, doc, shown) or relevant
        if relevant:
            count += 1
            for i, row in enumerate(text.splitlines(), 1):
                if k8s.PRIVATE_MATERIAL.search(row):
                    rep.add("LOK-S02", f"{shown}:{i}")
                    break
    for folder, objects in sorted(manifests.items()):
        where = k8s.rel(folder, root) if os.path.isdir(root) else os.path.basename(root)
        accounts = check_namespace(report, where, objects, live=False)
        if accounts:
            count += 1
            check_rbac(report, where, objects, accounts)
            continue
        for obj in objects:  # ConfigMap seule : configuration ou values de Loki
            for key, text in as_dict(obj.get("data")).items() if obj.get("kind") == "ConfigMap" else []:
                doc = load_yaml(text) if str(key).endswith((".yaml", ".yml")) else {}
                rep, target = filtered(report, obj), f"{where} {k8s.obj_label(obj)} {key}"
                if is_loki_config(doc):
                    check_loki_config(rep, doc, target)
                    check_secrets(rep, doc, target)
                    count += 1
                else:
                    count += check_values(rep, doc, target)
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


def check_cluster(report, kubectl: list[str]) -> int:
    workloads, err = kget(kubectl, "deployments,statefulsets,daemonsets", "-A")
    if err:
        raise RuntimeError(err)
    by_ns: dict[str, list[dict]] = {}
    for obj in workloads:
        if loki_containers(obj):
            by_ns.setdefault(k8s.meta(obj)[1], []).append(obj)
    if not by_ns:
        report.add("LOK-I01", "cluster")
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
        rep = k8s.FilteredReport(report, {"LOK-A04"}) if "networkpolicies" in missing else report
        accounts |= check_namespace(rep, "cluster", objects, live=True)
    rbac, err = kget(kubectl, "clusterroles,clusterrolebindings")
    if err:
        print(f"    RBAC non lu, LOK-R01 non vérifié : {err[:120]}", file=sys.stderr)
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
    print(f"\n{len(CATALOG)} contrôles Loki.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités Grafana Loki")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Values Helm, HelmRelease, manifests ou configuration Loki. Répétable.")
    ap.add_argument("--skip-cluster", action="store_true", help="Ne pas auditer l'installation du cluster.")
    ap.add_argument("--context", help="Contexte kubeconfig à utiliser.")
    ap.add_argument("--kubeconfig", help="Chemin du kubeconfig.")
    ap.add_argument("--include-system", action="store_true",
                    help="Accepté pour le mode multi-produits (sans effet : Loki est cherché partout).")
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
        print(f"[*] Configuration Loki dans {root}...", file=sys.stderr)
        print(f"    {check_files(report, root)} configuration(s) Loki", file=sys.stderr)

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
        print("[*] Loki dans le cluster...", file=sys.stderr)
        try:
            n = check_cluster(report, kubectl)
        except RuntimeError as exc:
            print(f"Erreur : impossible d'interroger le cluster.\n{exc}", file=sys.stderr)
            return 2
        print(f"    {n} composant(s) Loki", file=sys.stderr)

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
