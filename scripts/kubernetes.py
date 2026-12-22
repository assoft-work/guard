#!/usr/bin/env python3
"""
kubernetes.py - Audit des vulnérabilités et mauvaises configurations Kubernetes.

Familles de contrôles (liste détaillée : python kubernetes.py --list-checks) :
  K8S-W  Workloads     : privileged, root, escalade de privilèges, hostPath, host namespaces,
                         capabilities, seccomp/AppArmor, limites, secrets en clair, images...
  K8S-R  RBAC          : cluster-admin, wildcards, lecture des secrets, escalate/bind/impersonate,
                         pods/exec, accès anonyme, ServiceAccount default...
  K8S-N  Réseau        : namespaces sans NetworkPolicy, NodePort/LoadBalancer, Ingress sans TLS
  K8S-S  Secrets       : Secret versionné dans un manifest, ConfigMap avec secret, clés privées
  K8S-H  Helm          : rendu des charts (helm template) pour auditer les objets générés.
                         Contrôles propres à Helm (chart, releases, Tiller) : scripts/helm.py
  K8S-C  Cluster       : version, Pod Security Admission, workloads dans default

Sources analysées :
  --path DOSSIER   manifests YAML (multi-documents, List) et charts Helm (rendus via `helm template`)
  cluster          via kubectl et le kubeconfig courant (désactivable avec --skip-cluster)

Dépendances : PyYAML ; `helm` pour les charts ; `kubectl` pour l'audit du cluster.

Exemples :
  python kubernetes.py --path ./k8s --skip-cluster      # manifests + charts (CI, sans cluster)
  python kubernetes.py                                  # cluster du contexte kubectl courant
  python kubernetes.py --context prod --path ./charts   # cluster "prod" + charts
  python kubernetes.py --list-checks
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

try:  # réutilise la détection d'images en fin de vie du scanner Docker
    from docker import eol_reason, split_image
except Exception:  # pragma: no cover
    eol_reason = None

    def split_image(ref: str) -> tuple[str, str, str]:
        ref, _, digest = ref.partition("@")
        if ":" in ref.split("/")[-1]:
            repo, _, tag = ref.rpartition(":")
        else:
            repo, tag = ref, ""
        return repo, tag, digest

SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Version mineure minimale encore maintenue par le projet Kubernetes (à mettre à jour)
K8S_MIN_SUPPORTED = (1, 35)

# --------------------------------------------------------------------------- #
# Catalogue des contrôles : id -> (sévérité, catégorie, titre, remédiation)
# --------------------------------------------------------------------------- #
CATALOG: dict[str, tuple[str, str, str, str]] = {
    # ---- Workloads -------------------------------------------------------
    "K8S-W01": ("CRITICAL", "workload", "Conteneur privilégié (privileged: true)",
                "Retirer privileged et n'ajouter que les capabilities nécessaires."),
    "K8S-W02": ("HIGH", "workload", "Escalade de privilèges autorisée (allowPrivilegeEscalation)",
                "securityContext.allowPrivilegeEscalation: false"),
    "K8S-W03": ("MEDIUM", "workload", "Exécution en root non interdite (runAsNonRoot absent)",
                "securityContext.runAsNonRoot: true et runAsUser > 0."),
    "K8S-W04": ("HIGH", "workload", "Conteneur exécuté explicitement en root (runAsUser: 0)",
                "Utiliser un UID non-root (ex. 10001)."),
    "K8S-W05": ("HIGH", "workload", "Namespace partagé avec le nœud (hostNetwork/hostPID/hostIPC)",
                "Retirer hostNetwork, hostPID et hostIPC."),
    "K8S-W06": ("HIGH", "workload", "Volume hostPath (accès au système de fichiers du nœud)",
                "Utiliser des volumes PVC, configMap, secret ou emptyDir."),
    "K8S-W07": ("HIGH", "workload", "Capabilities dangereuses ajoutées",
                "capabilities.drop: [ALL] puis add minimal."),
    "K8S-W08": ("LOW", "workload", "Capabilities non retirées (drop: [ALL] absent)", "capabilities.drop: [ALL]"),
    "K8S-W09": ("LOW", "workload", "Système de fichiers racine en écriture",
                "readOnlyRootFilesystem: true (+ emptyDir pour les répertoires inscriptibles)."),
    "K8S-W10": ("LOW", "workload", "Limites de ressources absentes", "resources.limits.memory et cpu."),
    "K8S-W11": ("MEDIUM", "workload", "Profil seccomp absent ou désactivé",
                "securityContext.seccompProfile.type: RuntimeDefault"),
    "K8S-W12": ("HIGH", "workload", "Secret en clair dans une variable d'environnement",
                "Utiliser valueFrom.secretKeyRef."),
    "K8S-W13": ("LOW", "workload", "Image sans version (latest ou sans tag)",
                "Épingler une version précise, idéalement un digest."),
    "K8S-W14": ("MEDIUM", "workload", "hostPort utilisé", "Exposer via un Service plutôt qu'un hostPort."),
    "K8S-W15": ("LOW", "workload", "Jeton du ServiceAccount monté automatiquement",
                "automountServiceAccountToken: false si l'API n'est pas utilisée."),
    "K8S-W16": ("INFO", "workload", "Aucune sonde liveness/readiness", "Ajouter livenessProbe et readinessProbe."),
    "K8S-W17": ("HIGH", "workload", "Image en fin de vie (EOL)", "Migrer vers une version supportée."),
    "K8S-W18": ("HIGH", "workload", "AppArmor désactivé (Unconfined)", "Retirer le profil Unconfined."),
    "K8S-W19": ("HIGH", "workload", "procMount Unmasked", "Utiliser procMount: Default."),
    "K8S-W20": ("MEDIUM", "workload", "sysctl non sûr", "Retirer le sysctl concerné."),
    # ---- RBAC ------------------------------------------------------------
    "K8S-R01": ("CRITICAL", "rbac", "Liaison au rôle cluster-admin", "Accorder un rôle limité au strict nécessaire."),
    "K8S-R02": ("HIGH", "rbac", "Wildcard (*) dans les verbes ou ressources", "Lister explicitement verbes et ressources."),
    "K8S-R03": ("HIGH", "rbac", "Lecture des Secrets autorisée", "Restreindre get/list/watch sur secrets."),
    "K8S-R04": ("HIGH", "rbac", "Verbes d'escalade (escalate, bind, impersonate)", "Retirer ces verbes."),
    "K8S-R05": ("HIGH", "rbac", "Accès pods/exec ou pods/attach", "Réserver l'exec aux administrateurs."),
    "K8S-R06": ("CRITICAL", "rbac", "Droits accordés aux utilisateurs anonymes / non authentifiés",
                "Retirer system:anonymous et system:unauthenticated des liaisons."),
    "K8S-R07": ("MEDIUM", "rbac", "Droits accordés au ServiceAccount default",
                "Créer un ServiceAccount dédié par application."),
    "K8S-R08": ("MEDIUM", "rbac", "Création de pods / workloads autorisée (escalade possible)",
                "Limiter la création de pods aux contrôleurs et administrateurs."),
    "K8S-R09": ("HIGH", "rbac", "Accès nodes/proxy (contourne l'audit, accès kubelet)", "Retirer nodes/proxy."),
    # ---- Réseau ----------------------------------------------------------
    "K8S-N01": ("MEDIUM", "network", "Namespace sans NetworkPolicy (trafic non filtré)",
                "Ajouter une NetworkPolicy deny-all par défaut puis des règles explicites."),
    "K8S-N02": ("MEDIUM", "network", "Service exposé hors du cluster (NodePort / LoadBalancer)",
                "Utiliser ClusterIP + Ingress, ou restreindre loadBalancerSourceRanges."),
    "K8S-N03": ("MEDIUM", "network", "Ingress sans TLS", "Ajouter une section tls (cert-manager...)."),
    # ---- Secrets ---------------------------------------------------------
    "K8S-S01": ("HIGH", "secret", "Secret Kubernetes versionné dans un manifest",
                "Utiliser Sealed Secrets, External Secrets ou SOPS ; révoquer les valeurs exposées."),
    "K8S-S02": ("HIGH", "secret", "Secret potentiel dans une ConfigMap", "Déplacer la valeur dans un Secret."),
    "K8S-S03": ("CRITICAL", "secret", "Clé privée ou jeton d'accès dans un fichier YAML",
                "Retirer la clé et la révoquer immédiatement."),
    # ---- Helm ------------------------------------------------------------
    "K8S-H01": ("INFO", "helm", "helm non installé : charts ignorés", "Installer helm."),
    "K8S-H02": ("INFO", "helm", "Échec du rendu du chart (helm template)", "Vérifier le chart et ses dépendances."),
    # ---- Cluster ---------------------------------------------------------
    "K8S-C01": ("INFO", "cluster", "Version du cluster", "Maintenir Kubernetes à jour."),
    "K8S-C02": ("MEDIUM", "cluster", "Version de Kubernetes ancienne (probablement plus maintenue)",
                "Mettre à jour vers une version supportée."),
    "K8S-C03": ("MEDIUM", "cluster", "Pod Security Admission absent ou permissif sur le namespace",
                "Ajouter le label pod-security.kubernetes.io/enforce: restricted (ou baseline)."),
    "K8S-C04": ("LOW", "cluster", "Workload déployé dans le namespace default", "Utiliser un namespace dédié."),
    "K8S-C05": ("INFO", "cluster", "PyYAML non installé : manifests ignorés", "pip install pyyaml"),
    "K8S-C06": ("INFO", "cluster", "Fichier YAML illisible ou invalide", "Vérifier la syntaxe YAML."),
}

SECRET_KEY = re.compile(r"(PASS(WORD|WD)?|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL)", re.I)
# Clés qui désignent une référence vers un secret, pas sa valeur (existingSecret, secretName, passwordKey...)
SECRET_REF_KEY = re.compile(r"(^existing|(name|ref|file|path|enabled|length|ttl|type|mode|policy|annotations)$"
                            r"|(password|token|secret)_?key$|secret_?key_?(name|ref)$)", re.I)
PRIVATE_MATERIAL = re.compile(
    r"-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36}\b"
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bglpat-[A-Za-z0-9_-]{20}\b")
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH",
                  "SYS_RAWIO", "SYS_BOOT", "SYS_TIME", "MAC_ADMIN", "MAC_OVERRIDE", "BPF", "PERFMON", "NET_RAW"}
SAFE_SYSCTLS = {"kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.tcp_syncookies",
                "net.ipv4.ping_group_range", "net.ipv4.ip_unprivileged_port_start",
                "net.ipv4.ip_local_reserved_ports", "net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_fin_timeout",
                "net.ipv4.tcp_keepalive_intvl", "net.ipv4.tcp_keepalive_probes"}
CRITICAL_HOSTPATHS = ("/", "/var/run/docker.sock", "/run/containerd/containerd.sock", "/var/run/crio/crio.sock",
                      "/run/containerd", "/var/run", "/run")
SENSITIVE_HOSTPATHS = ("/etc", "/proc", "/sys", "/root", "/var/lib/kubelet", "/var/lib/docker",
                       "/var/lib/containerd", "/boot", "/dev", "/var/log", "/home")
SENSITIVE_PORTS = {22: "SSH", 2375: "Docker API", 2379: "etcd", 3306: "MySQL", 5432: "PostgreSQL",
                   6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 5601: "Kibana", 10250: "Kubelet",
                   1433: "SQL Server", 9092: "Kafka", 15672: "RabbitMQ admin", 8200: "Vault", 6443: "API Kubernetes"}
SYSTEM_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease"}
WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob",
                  "ReplicationController"}
DEFAULT_ROLES = {"cluster-admin", "admin", "edit", "view"}


@dataclass
class Finding:
    id: str
    severity: str
    category: str
    target: str
    title: str
    detail: str = ""
    remediation: str = ""


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    _seen: set = field(default_factory=set, repr=False)

    def add(self, cid: str, target: str, detail: str = "", severity: str | None = None) -> None:
        key = (cid, target, detail)
        if key in self._seen:
            return
        self._seen.add(key)
        sev, cat, ttl, rem = CATALOG[cid]
        self.findings.append(Finding(cid, severity or sev, cat, target, ttl, detail, rem))


def run(cmd: list[str], timeout: int = 120) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"commande introuvable : {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"délai dépassé : {' '.join(cmd)}"


# Messages d'erreur kubectl/helm signalant que l'API du cluster est INJOIGNABLE
# (réseau, API down, kubeconfig cassé) — à distinguer d'un refus de droits
# (« forbidden »), qui lui est un simple manque de permissions. Un cluster
# injoignable doit faire ÉCHOUER le scan (sinon faux négatif : « 0 objet, OK »),
# pas être confondu avec un cluster réellement vide.
_UNREACHABLE_RE = re.compile(
    r"unable to connect to the server|cluster unreachable|was refused|"
    r"connection refused|no route to host|i/o timeout|no such host|dial tcp|"
    r"tls handshake timeout|context deadline exceeded|"
    r"couldn't get current server api",
    re.I)


def is_unreachable(err: str) -> bool:
    """Vrai si le message d'erreur kubectl/helm indique un cluster injoignable."""
    return bool(err and _UNREACHABLE_RE.search(err) and "forbidden" not in err.lower())


def timeout_seconds(value: str) -> int | None:
    """Convertit une durée kubectl ('15s', '1m', '2h', '0') en secondes ; None = illimité."""
    if not value or value == "0":
        return None
    m = re.fullmatch(r"(\d+)(s|m|h)?", value.strip())
    if not m:
        return None
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600}[m.group(2) or "s"]


def is_secret_value(key: str, value) -> bool:
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return False
    value = str(value).strip()
    if not value or key.upper().endswith("_FILE") or value.startswith(("$", "{{")):
        return False
    # Valeur booléenne / directive, pas un secret : MARIADB_RANDOM_ROOT_PASSWORD=yes,
    # ALLOW_EMPTY_PASSWORD=true, ONETIME_PASSWORD=1… (drapeaux des images MySQL/MariaDB).
    if value.lower() in {"true", "false", "yes", "no", "on", "off", "0", "1"}:
        return False
    # Paramètres *à propos* d'un secret (durée de vie, taille, liste d'audiences…) :
    # tokenExpirationSeconds, passwordLength, TOKEN_AUDIENCES…
    if re.search(r"(seconds|secs|ttl|expiry|expiration|timeout|length|size|count|enabled|audiences)$", key, re.I):
        return False
    if SECRET_REF_KEY.search(key) and not re.search(r"(secret_?key|api_?key|private_?key|access_?key)$", key, re.I):
        return False
    return bool(SECRET_KEY.search(key))


# --------------------------------------------------------------------------- #
# Objets Kubernetes
# --------------------------------------------------------------------------- #
def meta(obj: dict) -> tuple[str, str, str]:
    md = obj.get("metadata") or {}
    return obj.get("kind", "?"), md.get("namespace") or "", md.get("name") or "?"


def obj_label(obj: dict) -> str:
    kind, ns, name = meta(obj)
    return f"{kind}/{ns + '/' if ns else ''}{name}"


def pod_template(obj: dict) -> tuple[dict, dict]:
    """Renvoie (metadata du pod, spec du pod) pour tous les types de workloads."""
    kind, spec = obj.get("kind"), obj.get("spec") or {}
    if kind == "Pod":
        return obj.get("metadata") or {}, spec
    if kind == "CronJob":
        spec = ((spec.get("jobTemplate") or {}).get("spec") or {})
    tpl = spec.get("template") or {}
    return tpl.get("metadata") or {}, tpl.get("spec") or {}


def check_workload(report: Report, obj: dict, where: str) -> None:
    pmeta, ps = pod_template(obj)
    base = f"{where} {obj_label(obj)}"
    psc = ps.get("securityContext") or {}
    annotations = pmeta.get("annotations") or {}

    for key in ("hostNetwork", "hostPID", "hostIPC"):
        if ps.get(key):
            report.add("K8S-W05", base, f"{key}: true")
    if ps.get("automountServiceAccountToken") is not False:
        report.add("K8S-W15", base)

    for vol in ps.get("volumes") or []:
        hp = (vol.get("hostPath") or {}).get("path")
        if not hp:
            continue
        norm = hp.rstrip("/") or "/"
        if norm in CRITICAL_HOSTPATHS or norm.endswith(".sock"):
            sev = "CRITICAL"
        elif norm.startswith(SENSITIVE_HOSTPATHS):
            sev = "HIGH"
        else:
            sev = "MEDIUM"
        report.add("K8S-W06", base, f"{vol.get('name')} -> {hp}", severity=sev)

    unsafe = [s.get("name") for s in psc.get("sysctls") or [] if s.get("name") not in SAFE_SYSCTLS]
    if unsafe:
        report.add("K8S-W20", base, ", ".join(map(str, unsafe)))

    containers = [("init", c) for c in ps.get("initContainers") or []] + \
                 [("", c) for c in ps.get("containers") or []] + \
                 [("ephemeral", c) for c in ps.get("ephemeralContainers") or []]
    for ctype, c in containers:
        t = f"{base} [{c.get('name', '?')}]"
        csc = c.get("securityContext") or {}

        def eff(k):
            return csc.get(k, psc.get(k))

        privileged = bool(csc.get("privileged"))
        if privileged:
            report.add("K8S-W01", t)
        elif csc.get("allowPrivilegeEscalation") is not False:
            report.add("K8S-W02", t)

        uid = eff("runAsUser")
        if uid == 0:
            report.add("K8S-W04", t)
        elif not eff("runAsNonRoot") and not (isinstance(uid, int) and uid > 0):
            report.add("K8S-W03", t)

        caps = csc.get("capabilities") or {}
        added = {str(x).upper().removeprefix("CAP_") for x in caps.get("add") or []}
        if added & DANGEROUS_CAPS:
            report.add("K8S-W07", t, ", ".join(sorted(added & DANGEROUS_CAPS)))
        if not privileged and "ALL" not in {str(x).upper() for x in caps.get("drop") or []}:
            report.add("K8S-W08", t)

        if not csc.get("readOnlyRootFilesystem"):
            report.add("K8S-W09", t)

        if ctype != "ephemeral":
            limits = (c.get("resources") or {}).get("limits") or {}
            missing = [r for r in ("memory", "cpu") if r not in limits]
            if missing:
                report.add("K8S-W10", t, "manquant : " + ", ".join(missing))

        seccomp = (eff("seccompProfile") or {}).get("type")
        if seccomp == "Unconfined":
            report.add("K8S-W11", t, "Unconfined", severity="HIGH")
        elif not seccomp and annotations.get("seccomp.security.alpha.kubernetes.io/pod") not in (
                "runtime/default", "docker/default"):
            report.add("K8S-W11", t, "non défini")

        apparmor = (eff("appArmorProfile") or {}).get("type")
        legacy = annotations.get(f"container.apparmor.security.beta.kubernetes.io/{c.get('name')}")
        if apparmor == "Unconfined" or legacy == "unconfined":
            report.add("K8S-W18", t)
        if csc.get("procMount") == "Unmasked":
            report.add("K8S-W19", t)

        for env in c.get("env") or []:
            if "value" in env and is_secret_value(str(env.get("name", "")), env.get("value")):
                report.add("K8S-W12", t, f"{env.get('name')}=****")

        image = str(c.get("image") or "")
        if image and "{{" not in image:
            _, tag, digest = split_image(image)
            if not digest and (not tag or tag == "latest"):
                report.add("K8S-W13", t, image)
            reason = eol_reason(image) if eol_reason else None
            if reason:
                report.add("K8S-W17", t, reason)

        for port in c.get("ports") or []:
            if port.get("hostPort"):
                report.add("K8S-W14", t, f"hostPort {port['hostPort']}")

        if ctype == "" and not c.get("livenessProbe") and not c.get("readinessProbe") \
                and obj.get("kind") not in ("Job", "CronJob"):
            report.add("K8S-W16", t)


def check_role(report: Report, obj: dict, where: str) -> None:
    t = f"{where} {obj_label(obj)}"
    for rule in obj.get("rules") or []:
        verbs = {str(v).lower() for v in rule.get("verbs") or []}
        resources = {str(r).lower() for r in rule.get("resources") or []}
        if "*" in verbs or "*" in resources:
            report.add("K8S-R02", t, f"verbs={sorted(verbs)} resources={sorted(resources)}")
        all_res = "*" in resources
        if (all_res or "secrets" in resources) and verbs & {"get", "list", "watch", "*"}:
            report.add("K8S-R03", t)
        if verbs & {"escalate", "bind", "impersonate"}:
            report.add("K8S-R04", t, ", ".join(sorted(verbs & {"escalate", "bind", "impersonate"})))
        if (all_res or resources & {"pods/exec", "pods/attach"}) and verbs & {"create", "get", "*"}:
            report.add("K8S-R05", t)
        if all_res or "nodes/proxy" in resources:
            if "nodes/proxy" in resources or "*" in verbs:
                report.add("K8S-R09", t)
        workloads = {"pods", "deployments", "daemonsets", "statefulsets", "jobs", "cronjobs", "replicasets"}
        if (all_res or resources & workloads) and verbs & {"create", "*"}:
            report.add("K8S-R08", t)


def check_binding(report: Report, obj: dict, where: str) -> None:
    t = f"{where} {obj_label(obj)}"
    ref = (obj.get("roleRef") or {}).get("name", "")
    subjects = obj.get("subjects") or []
    names = [f"{s.get('kind')}:{s.get('name')}" for s in subjects]
    if ref == "cluster-admin":
        report.add("K8S-R01", t, " ; ".join(names))
    for s in subjects:
        if s.get("name") in ("system:anonymous", "system:unauthenticated"):
            report.add("K8S-R06", t, f"{s.get('name')} -> {ref}")
        if s.get("kind") == "ServiceAccount" and s.get("name") == "default":
            report.add("K8S-R07", t, f"{s.get('namespace') or ''}/default -> {ref}")


def check_service(report: Report, obj: dict, where: str) -> None:
    spec = obj.get("spec") or {}
    stype = spec.get("type", "ClusterIP")
    if stype not in ("NodePort", "LoadBalancer"):
        return
    ports = []
    for p in spec.get("ports") or []:
        for k in ("port", "targetPort"):
            if isinstance(p.get(k), int):
                ports.append(p[k])
    sensitive = sorted({SENSITIVE_PORTS[p] for p in ports if p in SENSITIVE_PORTS})
    detail = f"type {stype}, ports {sorted(set(ports))}"
    if stype == "LoadBalancer" and not spec.get("loadBalancerSourceRanges"):
        detail += ", sans loadBalancerSourceRanges"
    if sensitive:
        detail += " – " + ", ".join(sensitive)
    report.add("K8S-N02", f"{where} {obj_label(obj)}", detail, severity="HIGH" if sensitive else None)


def is_builtin_binding(obj: dict) -> bool:
    """Liaisons créées par Kubernetes / kubeadm, présentes dans tout cluster."""
    name = meta(obj)[2]
    if name.startswith(("system:", "kubeadm:")):
        return True
    subjects = obj.get("subjects") or []
    return name == "cluster-admin" and bool(subjects) and all(
        str(s.get("name", "")).startswith("system:") for s in subjects)


IGNORE_ANNOTATION = "guard/ignore"


def ignored_ids(obj: dict) -> set[str]:
    """Contrôles exemptés sur un objet : annotation guard/ignore: "K8S-R03,K8S-W15" (à justifier)."""
    value = ((obj.get("metadata") or {}).get("annotations") or {}).get(IGNORE_ANNOTATION) or ""
    return {c.strip().upper() for c in str(value).split(",") if c.strip()}


class FilteredReport:
    """Vue d'un rapport qui ignore les contrôles exemptés par annotation."""

    def __init__(self, report: Report, ignored: set[str]):
        self.report, self.ignored = report, ignored

    def add(self, cid: str, *args, **kwargs) -> None:
        if cid not in self.ignored:
            self.report.add(cid, *args, **kwargs)


def check_object(report: Report, obj: dict, where: str, source: str) -> None:
    """source : 'file', 'helm' ou 'cluster'."""
    ignored = ignored_ids(obj)
    if ignored:
        report = FilteredReport(report, ignored)
    kind = obj.get("kind")
    if kind in WORKLOAD_KINDS:
        check_workload(report, obj, where)
    elif kind in ("Role", "ClusterRole"):
        name = meta(obj)[2]
        if source == "cluster" and (name.startswith("system:") or name in DEFAULT_ROLES):
            return
        check_role(report, obj, where)
    elif kind in ("RoleBinding", "ClusterRoleBinding"):
        if source == "cluster" and is_builtin_binding(obj):
            return
        check_binding(report, obj, where)
    elif kind == "Service":
        check_service(report, obj, where)
    elif kind == "Ingress":
        if not (obj.get("spec") or {}).get("tls"):
            report.add("K8S-N03", f"{where} {obj_label(obj)}")
    elif kind == "Secret" and source == "file":
        data = {**(obj.get("data") or {}), **(obj.get("stringData") or {})}
        if data:
            report.add("K8S-S01", f"{where} {obj_label(obj)}", "clés : " + ", ".join(sorted(data))[:120])
    elif kind == "ConfigMap":
        for k, v in (obj.get("data") or {}).items():
            if is_secret_value(str(k), v):
                report.add("K8S-S02", f"{where} {obj_label(obj)}", f"{k}=****")
    elif kind == "Namespace" and meta(obj)[2] not in SYSTEM_NAMESPACES:
        labels = (obj.get("metadata") or {}).get("labels") or {}
        enforce = labels.get("pod-security.kubernetes.io/enforce")
        if not enforce:
            report.add("K8S-C03", f"{where} {obj_label(obj)}")
        elif enforce == "privileged":
            report.add("K8S-C03", f"{where} {obj_label(obj)}", "enforce: privileged", severity="HIGH")


def check_netpol_coverage(report: Report, objects: list[tuple[dict, str]]) -> None:
    """Signale les namespaces déclarés (fichiers) ou existants (cluster) sans aucune NetworkPolicy."""
    namespaces = {meta(o)[2]: where for o, where in objects
                  if o.get("kind") == "Namespace" and "K8S-N01" not in ignored_ids(o)}
    covered = {meta(o)[1] for o, _ in objects if o.get("kind") == "NetworkPolicy"}
    for ns in sorted(set(namespaces) - covered - SYSTEM_NAMESPACES):
        report.add("K8S-N01", f"{namespaces[ns]} Namespace/{ns}")


def flatten(docs) -> list[dict]:
    out = []
    for d in docs:
        if not isinstance(d, dict):
            continue
        if d.get("kind", "").endswith("List") and isinstance(d.get("items"), list):
            out += [i for i in d["items"] if isinstance(i, dict)]
        elif d.get("kind"):
            out.append(d)
    return out


# --------------------------------------------------------------------------- #
# Fichiers : manifests YAML et charts Helm
# --------------------------------------------------------------------------- #
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".terraform", ".idea", ".vscode", "vendor"}


def rel(path: str, root: str) -> str:
    base = root if os.path.isdir(root) else os.path.dirname(root)
    return os.path.relpath(path, base).replace("\\", "/")


def discover(root: str) -> tuple[list[str], list[str]]:
    """Renvoie (fichiers YAML hors charts, répertoires de charts Helm)."""
    if os.path.isfile(root):
        return [root], []
    files, charts = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        if "Chart.yaml" in filenames:
            charts.append(dirpath)
            dirnames[:] = []  # le chart est rendu par helm, sans descendre dedans
            continue
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        files += [os.path.join(dirpath, f) for f in sorted(filenames) if f.lower().endswith((".yaml", ".yml"))]
    return files, charts


def scan_raw_secrets(report: Report, path: str, shown: str) -> None:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                if PRIVATE_MATERIAL.search(line):
                    report.add("K8S-S03", f"{shown}:{i}", "motif de clé ou de jeton détecté")
    except OSError:
        pass


def check_chart(report: Report, chart_dir: str, root: str) -> list[tuple[dict, str]]:
    """Rend le chart et audite les objets Kubernetes générés (le chart lui-même : scripts/helm.py)."""
    shown = rel(chart_dir, root) or "."
    if not shutil.which("helm"):
        report.add("K8S-H01", shown)
        return []
    code, out, err = run(["helm", "template", "guard-scan", chart_dir, "--namespace", "guard-scan"], timeout=180)
    if code != 0:
        report.add("K8S-H02", shown, (err.strip().splitlines() or ["erreur inconnue"])[-1][:160])
        return []
    try:
        objects = flatten(yaml.safe_load_all(out))
    except yaml.YAMLError as exc:
        report.add("K8S-H02", shown, str(exc).splitlines()[0][:160])
        return []
    label = f"{shown} (helm)"
    for obj in objects:
        check_object(report, obj, label, "helm")
    return [(o, label) for o in objects]


def check_files(report: Report, root: str) -> tuple[int, int]:
    if yaml is None:
        report.add("K8S-C05", root)
        return 0, 0
    files, charts = discover(root)
    all_objects: list[tuple[dict, str]] = []
    for path in files:
        shown = rel(path, root)
        scan_raw_secrets(report, path, shown)
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                objects = flatten(yaml.safe_load_all(fh))
        except yaml.YAMLError as exc:
            report.add("K8S-C06", shown, str(exc).splitlines()[0][:140])
            continue
        for obj in objects:
            check_object(report, obj, shown, "file")
        all_objects += [(o, shown) for o in objects]
    for chart in charts:
        all_objects += check_chart(report, chart, root)
    check_netpol_coverage(report, all_objects)
    return len(files), len(charts)


# --------------------------------------------------------------------------- #
# Cluster (kubectl)
# --------------------------------------------------------------------------- #
CLUSTER_KINDS = ("namespaces,pods,deployments,statefulsets,daemonsets,jobs,cronjobs,services,ingresses,"
                 "networkpolicies,roles,rolebindings,clusterroles,clusterrolebindings")


def check_cluster(report: Report, kubectl: list[str], include_system: bool,
                  timeout_s: int | None = None) -> int:
    probe_to = (timeout_s + 5) if timeout_s else 300
    # La récupération des objets sert aussi de test de connectivité décisif : elle
    # exige un aller-retour serveur (contrairement à `kubectl version`, qui renvoie
    # la version client même hors ligne). Un délai dépassé = cluster injoignable.
    code, out, err = run([*kubectl, "get", CLUSTER_KINDS, "-A", "-o", "json"], timeout=probe_to)
    if code == 124:
        raise RuntimeError(
            f"cluster injoignable (pas de réponse en {probe_to}s) ; "
            "vérifiez le réseau, l'adresse du serveur et le kubeconfig.")
    if code != 0:
        raise RuntimeError(err.strip() or "kubectl get a échoué")
    items = flatten([json.loads(out)])

    # Version du serveur (informatif) : le cluster est déjà joignable à ce stade.
    vcode, vout, _ = run([*kubectl, "version", "-o", "json"], timeout=probe_to)
    try:
        sv = (json.loads(vout) if vcode == 0 else {}).get("serverVersion") or {}
        git_version = sv.get("gitVersion", "?")
        report.add("K8S-C01", "cluster", git_version)
        m = re.match(r"v?(\d+)\.(\d+)", git_version)
        if m and (int(m.group(1)), int(m.group(2))) < K8S_MIN_SUPPORTED:
            report.add("K8S-C02", "cluster", f"{git_version} < {K8S_MIN_SUPPORTED[0]}.{K8S_MIN_SUPPORTED[1]}")
    except ValueError:
        pass

    objects = []
    for obj in items:
        kind, ns, name = meta(obj)
        if ns in SYSTEM_NAMESPACES and not include_system:
            continue
        # pods/jobs gérés par un contrôleur : déjà couverts par leur Deployment/CronJob...
        if kind in ("Pod", "Job") and (obj.get("metadata") or {}).get("ownerReferences"):
            continue
        objects.append(obj)
        check_object(report, obj, "cluster", "cluster")
        if kind in WORKLOAD_KINDS and ns == "default":
            report.add("K8S-C04", f"cluster {obj_label(obj)}")
    check_netpol_coverage(report, [(o, "cluster") for o in objects])
    return len(objects)


# --------------------------------------------------------------------------- #
# Affichage
# --------------------------------------------------------------------------- #
COLORS = {"CRITICAL": "\033[1;31m", "HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[36m", "INFO": "\033[37m"}
RESET = "\033[0m"
CAT_ORDER = ["workload", "rbac", "network", "secret", "helm", "cluster"]
CAT_LABEL = {"workload": "WORKLOADS", "rbac": "RBAC", "network": "RÉSEAU", "secret": "SECRETS",
             "helm": "HELM", "cluster": "CLUSTER"}


def print_catalog() -> None:
    current = None
    for cid, (sev, cat, title, _) in sorted(CATALOG.items(), key=lambda kv: (CAT_ORDER.index(kv[1][1]), kv[0])):
        if cat != current:
            current = cat
            print(f"\n=== {CAT_LABEL[cat]} ===")
        print(f"  {cid}  {sev:<8} {title}")
    print(f"\n{len(CATALOG)} contrôles.")


def print_report(report: Report, min_sev: str, color: bool) -> None:
    items = sorted((f for f in report.findings if SEV_RANK[f.severity] >= SEV_RANK[min_sev]),
                   key=lambda f: (CAT_ORDER.index(f.category), -SEV_RANK[f.severity], f.id, f.target))
    current = None
    for f in items:
        if f.category != current:
            current = f.category
            print(f"\n=== {CAT_LABEL[current]} ===")
        sev = f"{COLORS[f.severity]}{f.severity:<8}{RESET}" if color else f"{f.severity:<8}"
        print(f"[{sev}] {f.id} {f.target}: {f.title}")
        if f.detail:
            print(f"           ↳ {f.detail}")
        if f.remediation:
            print(f"           ✔ {f.remediation}")
    counts = {s: sum(1 for f in report.findings if f.severity == s) for s in SEVERITIES}
    print("\n--- Résumé ---")
    print("  " + "  ".join(f"{s}: {counts[s]}" for s in reversed(SEVERITIES)))


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités Kubernetes")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Dossier ou fichier de manifests / charts Helm à analyser. Répétable.")
    ap.add_argument("--skip-cluster", action="store_true", help="Ne pas auditer le cluster (kubectl non requis).")
    ap.add_argument("--context", help="Contexte kubeconfig à utiliser.")
    ap.add_argument("--kubeconfig", help="Chemin du kubeconfig.")
    ap.add_argument("--request-timeout", default="15s", metavar="DURÉE",
                    help="Délai maximal par requête kubectl (ex. 15s, 1m ; 0 = illimité). "
                         "Évite un blocage si le cluster est injoignable.")
    ap.add_argument("--include-system", action="store_true", help="Inclure kube-system, kube-public, kube-node-lease.")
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

    report = Report()
    for root in args.path or []:
        if not os.path.exists(root):
            print(f"Erreur : chemin introuvable : {root}", file=sys.stderr)
            return 2
        print(f"[*] Manifests et charts dans {root}...", file=sys.stderr)
        n_files, n_charts = check_files(report, root)
        print(f"    {n_files} fichier(s) YAML, {n_charts} chart(s) Helm", file=sys.stderr)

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
        if args.request_timeout and args.request_timeout != "0":
            kubectl += [f"--request-timeout={args.request_timeout}"]
        print("[*] Cluster...", file=sys.stderr)
        try:
            n = check_cluster(report, kubectl, args.include_system,
                              timeout_seconds(args.request_timeout))
        except RuntimeError as exc:
            print(f"Erreur : impossible d'interroger le cluster.\n{exc}", file=sys.stderr)
            return 2
        print(f"    {n} objet(s) analysé(s)", file=sys.stderr)

    sys.stderr.flush()
    print_report(report, args.min_severity, color=not args.no_color and sys.stdout.isatty())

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
