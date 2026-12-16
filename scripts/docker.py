#!/usr/bin/env python3
"""
docker.py - Audit complet des vulnérabilités et mauvaises configurations Docker.

Familles de contrôles (liste détaillée : python docker.py --list-checks) :
  DKR-D  Démon Docker      : rootless, seccomp, AppArmor/SELinux, registres HTTP,
                             API TCP exposée, daemon.json, ICC, identifiants en clair...
  DKR-V  Versions / CVE    : runc, Engine, BuildKit, containerd, noyau (Dirty Pipe...)
  DKR-C  Conteneurs        : privileged, root, namespaces de l'hôte, capabilities,
                             montages sensibles, devices, limites, ports, secrets, sshd...
  DKR-I  Images            : tag latest, root, secrets (ENV + historique de build),
                             curl | sh, chmod 777, image obsolète, OS en fin de vie...
  DKR-F  Dockerfiles       : USER root, image non épinglée, secrets, clés privées,
                             curl | sh, TLS désactivé, COPY de fichiers sensibles...

Aucune dépendance Python externe ; la CLI `docker` n'est requise que pour l'audit runtime.

Exemples :
  python docker.py                                   # audit runtime (démon, conteneurs, images)
  python docker.py --path ./mon-projet               # runtime + Dockerfiles du projet
  python docker.py --path ./mon-projet --skip-runtime  # fichiers seulement (CI, pas de Docker requis)
  python docker.py --list-checks
  python docker.py --json rapport.json --fail-on HIGH
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# --------------------------------------------------------------------------- #
# Catalogue des contrôles : id -> (sévérité, catégorie, titre, remédiation)
# --------------------------------------------------------------------------- #
CATALOG: dict[str, tuple[str, str, str, str]] = {
    # ---- Démon -----------------------------------------------------------
    "DKR-D01": ("INFO", "daemon", "Version du serveur Docker", "Maintenir Docker à jour."),
    "DKR-D02": ("MEDIUM", "daemon", "Le démon s'exécute en root (pas de mode rootless)",
                "Envisager Docker rootless ou userns-remap."),
    "DKR-D03": ("LOW", "daemon", "User namespace remapping désactivé",
                'Ajouter "userns-remap": "default" dans daemon.json.'),
    "DKR-D04": ("HIGH", "daemon", "Seccomp non actif sur le démon",
                "Activer le profil seccomp par défaut."),
    "DKR-D05": ("HIGH", "daemon", "Registres non sécurisés (HTTP) configurés",
                "Utiliser uniquement des registres en TLS."),
    "DKR-D06": ("LOW", "daemon", "Mode debug activé sur le démon", "Désactiver debug en production."),
    "DKR-D07": ("LOW", "daemon", "live-restore désactivé", 'Ajouter "live-restore": true dans daemon.json.'),
    "DKR-D08": ("LOW", "daemon", "Fonctionnalités expérimentales activées", "Désactiver experimental en production."),
    "DKR-D09": ("CRITICAL", "daemon", "Socket Docker accessible en écriture par tous",
                "chmod 660 /var/run/docker.sock"),
    "DKR-D10": ("MEDIUM", "daemon", "Aucun driver de logs (log-driver=none)",
                "Configurer un driver de logs (json-file, journald, syslog...)."),
    "DKR-D11": ("LOW", "daemon", "Storage driver obsolète", "Utiliser overlay2."),
    "DKR-D12": ("LOW", "daemon", "cgroup v1 utilisé", "Migrer vers cgroup v2."),
    "DKR-D13": ("LOW", "daemon", "Docker Content Trust désactivé (images non signées acceptées)",
                "export DOCKER_CONTENT_TRUST=1"),
    "DKR-D14": ("INFO", "daemon", "Aucun plugin d'autorisation configuré",
                "Envisager un plugin d'autorisation (ex. OPA) pour contrôler l'accès à l'API."),
    "DKR-D15": ("INFO", "daemon", "Swarm actif", "Activer l'autolock et la rotation des certificats Swarm."),
    "DKR-D16": ("MEDIUM", "daemon", "Communication inter-conteneurs (ICC) activée sur le bridge par défaut",
                'Ajouter "icc": false dans daemon.json et utiliser des réseaux dédiés.'),
    "DKR-D17": ("CRITICAL", "daemon", "API Docker exposée en TCP sans TLS (port 2375)",
                "Désactiver l'écoute TCP ou activer TLS mutuel (port 2376)."),
    "DKR-D18": ("CRITICAL", "daemon", "daemon.json : écoute TCP sans TLS",
                'Ajouter "tlsverify": true avec certificats, ou retirer tcp:// de "hosts".'),
    "DKR-D19": ("LOW", "daemon", "userland-proxy activé", 'Ajouter "userland-proxy": false dans daemon.json.'),
    "DKR-D20": ("LOW", "daemon", "no-new-privileges non activé par défaut sur le démon",
                'Ajouter "no-new-privileges": true dans daemon.json.'),
    "DKR-D21": ("HIGH", "daemon", "Identifiants de registre stockés en clair (~/.docker/config.json)",
                "Utiliser un credential helper (credsStore)."),
    "DKR-D22": ("LOW", "daemon", "Ni AppArmor ni SELinux actif", "Activer AppArmor ou SELinux sur l'hôte."),
    "DKR-D23": ("INFO", "daemon", "daemon.json introuvable ou illisible",
                "Passer --daemon-config <chemin> pour auditer la configuration du démon."),
    # ---- Versions / CVE --------------------------------------------------
    "DKR-V01": ("CRITICAL", "version", "runc vulnérable CVE-2019-5736 (évasion de conteneur)",
                "Mettre à jour runc (>= 1.0.0-rc7) / Docker."),
    "DKR-V02": ("HIGH", "version", "runc vulnérable CVE-2024-21626 'Leaky Vessels' (évasion de conteneur)",
                "Mettre à jour runc >= 1.1.12 (Docker >= 25.0.2)."),
    "DKR-V03": ("HIGH", "version", "runc vulnérable CVE-2025-31133 / 52565 / 52881 (évasion de conteneur)",
                "Mettre à jour runc >= 1.2.8 ou >= 1.3.3."),
    "DKR-V04": ("CRITICAL", "version", "Docker vulnérable CVE-2019-14271 (docker cp)",
                "Mettre à jour Docker >= 19.03.1."),
    "DKR-V05": ("CRITICAL", "version", "Docker vulnérable CVE-2024-41110 (contournement des plugins AuthZ)",
                "Mettre à jour Docker (23.0.15 / 25.0.6 / 26.1.5 / 27.1.1 ou plus)."),
    "DKR-V06": ("HIGH", "version", "BuildKit vulnérable CVE-2024-23651/23652/23653 'Leaky Vessels'",
                "Mettre à jour Docker >= 25.0.2."),
    "DKR-V07": ("MEDIUM", "version", "containerd vulnérable CVE-2024-40635 (UID/GID overflow -> root)",
                "Mettre à jour containerd (1.6.38 / 1.7.27 / 2.0.4 ou plus)."),
    "DKR-V08": ("MEDIUM", "version", "Version de Docker Engine ancienne (probablement plus maintenue)",
                "Mettre à jour vers une version supportée."),
    "DKR-V09": ("HIGH", "version", "Noyau vulnérable CVE-2022-0847 'Dirty Pipe' (élévation de privilèges)",
                "Mettre à jour le noyau (5.10.102 / 5.15.25 / 5.16.11 ou plus)."),
    "DKR-V10": ("HIGH", "version", "Noyau vulnérable CVE-2016-5195 'Dirty COW' (à vérifier selon les backports)",
                "Mettre à jour le noyau."),
    # ---- Conteneurs ------------------------------------------------------
    "DKR-C01": ("CRITICAL", "container", "Conteneur en mode --privileged",
                "Retirer --privileged et n'ajouter que les capabilities nécessaires."),
    "DKR-C02": ("MEDIUM", "container", "Le conteneur s'exécute en root", "Définir USER ou --user."),
    "DKR-C03": ("HIGH", "container", "Namespace partagé avec l'hôte", "Ne pas utiliser --net/--pid/--ipc/--uts/--userns=host."),
    "DKR-C04": ("HIGH", "container", "Capabilities dangereuses ajoutées", "--cap-drop=ALL puis ajouter le strict minimum."),
    "DKR-C05": ("LOW", "container", "Aucune capability retirée (cap-drop vide)", "Utiliser --cap-drop=ALL."),
    "DKR-C06": ("HIGH", "container", "Profil seccomp/AppArmor désactivé (unconfined)", "Retirer l'option unconfined."),
    "DKR-C07": ("LOW", "container", "no-new-privileges non défini", "--security-opt no-new-privileges:true"),
    "DKR-C08": ("CRITICAL", "container", "Socket Docker monté dans le conteneur",
                "Équivaut à un accès root sur l'hôte : à éviter."),
    "DKR-C09": ("HIGH", "container", "Répertoire sensible de l'hôte monté en écriture", "Monter en lecture seule ou éviter."),
    "DKR-C10": ("MEDIUM", "container", "Répertoire sensible de l'hôte monté en lecture", "Éviter de monter des répertoires système."),
    "DKR-C11": ("MEDIUM", "container", "Propagation de montage 'shared' activée", "Utiliser la propagation private par défaut."),
    "DKR-C12": ("HIGH", "container", "Périphériques de l'hôte exposés au conteneur", "Retirer --device si non indispensable."),
    "DKR-C13": ("LOW", "container", "Système de fichiers racine en écriture", "Utiliser --read-only (+ --tmpfs)."),
    "DKR-C14": ("LOW", "container", "Aucune limite mémoire", "Définir --memory."),
    "DKR-C15": ("LOW", "container", "Aucune limite CPU", "Définir --cpus ou --cpu-shares."),
    "DKR-C16": ("LOW", "container", "Aucune limite de processus (pids)", "Définir --pids-limit."),
    "DKR-C17": ("MEDIUM", "container", "OOM killer désactivé", "Ne pas utiliser --oom-kill-disable."),
    "DKR-C18": ("MEDIUM", "container", "Port exposé sur toutes les interfaces", "Lier à 127.0.0.1 si l'accès externe n'est pas requis."),
    "DKR-C19": ("HIGH", "container", "Service sensible exposé sur toutes les interfaces",
                "Ne pas exposer les bases de données / API d'administration publiquement."),
    "DKR-C20": ("HIGH", "container", "Secret potentiel dans les variables d'environnement",
                "Utiliser Docker secrets ou un coffre (Vault)."),
    "DKR-C21": ("MEDIUM", "container", "sysctl non namespacé / dangereux", "Retirer le --sysctl concerné."),
    "DKR-C22": ("LOW", "container", "Politique de redémarrage on-failure sans limite", "Utiliser --restart on-failure:5."),
    "DKR-C23": ("LOW", "container", "Conteneur sur le réseau bridge par défaut", "Utiliser un réseau utilisateur dédié."),
    "DKR-C24": ("MEDIUM", "container", "Serveur SSH en cours d'exécution dans le conteneur", "Utiliser docker exec au lieu de sshd."),
    "DKR-C25": ("INFO", "container", "Aucun HEALTHCHECK défini", "Ajouter HEALTHCHECK."),
    "DKR-C26": ("MEDIUM", "container", "Conteneur en état unhealthy", "Analyser les logs du conteneur."),
    "DKR-C27": ("LOW", "container", "Logs désactivés pour le conteneur (log-driver none)", "Configurer un driver de logs."),
    # ---- Images ----------------------------------------------------------
    "DKR-I01": ("LOW", "image", "Image utilisant le tag 'latest'", "Épingler une version précise ou un digest."),
    "DKR-I02": ("MEDIUM", "image", "L'image s'exécute en root par défaut", "Ajouter une instruction USER non-root."),
    "DKR-I03": ("HIGH", "image", "Secret potentiel dans les variables d'environnement (ENV)",
                "Ne jamais mettre de secret dans ENV ; utiliser des secrets au runtime."),
    "DKR-I04": ("HIGH", "image", "Secret potentiel dans l'historique de build (RUN/ARG)",
                "Utiliser RUN --mount=type=secret ; reconstruire et révoquer le secret."),
    "DKR-I05": ("MEDIUM", "image", "Script distant exécuté directement (curl | sh)",
                "Télécharger, vérifier le checksum, puis exécuter."),
    "DKR-I06": ("MEDIUM", "image", "Téléchargement sans vérification TLS (-k / --no-check-certificate)",
                "Ne pas désactiver la vérification des certificats."),
    "DKR-I07": ("MEDIUM", "image", "Permissions 777 appliquées dans l'image", "Appliquer des permissions minimales."),
    "DKR-I08": ("LOW", "image", "ADD depuis une URL distante", "Utiliser COPY ou curl avec vérification du checksum."),
    "DKR-I09": ("MEDIUM", "image", "Port SSH (22) exposé par l'image", "Ne pas embarquer de serveur SSH."),
    "DKR-I10": ("MEDIUM", "image", "Image non reconstruite depuis plus de 180 jours",
                "Reconstruire régulièrement pour intégrer les correctifs."),
    "DKR-I11": ("HIGH", "image", "Image de base / runtime en fin de vie (EOL)", "Migrer vers une version supportée."),
    "DKR-I12": ("INFO", "image", "Aucun HEALTHCHECK dans l'image", "Ajouter HEALTHCHECK au Dockerfile."),
    "DKR-I13": ("LOW", "image", "Images orphelines (dangling) présentes", "docker image prune"),
    "DKR-I14": ("LOW", "image", "sudo installé dans l'image", "Ne pas installer sudo dans un conteneur."),
    # ---- Dockerfiles -----------------------------------------------------
    "DKR-F01": ("HIGH", "dockerfile", "L'étape finale s'exécute explicitement en root (USER root)",
                "Terminer le Dockerfile par USER <utilisateur non-root>."),
    "DKR-F02": ("MEDIUM", "dockerfile", "Aucune instruction USER dans l'étape finale",
                "Ajouter USER <utilisateur non-root> (sinon l'utilisateur de l'image de base, souvent root)."),
    "DKR-F03": ("LOW", "dockerfile", "Image de base sans version (latest ou sans tag)",
                "Épingler une version précise : FROM python:3.12-slim."),
    "DKR-F04": ("INFO", "dockerfile", "Image de base non épinglée par digest",
                "FROM image:tag@sha256:... pour des builds reproductibles."),
    "DKR-F05": ("HIGH", "dockerfile", "Secret codé en dur dans ENV ou ARG",
                "Utiliser RUN --mount=type=secret ou injecter le secret au runtime."),
    "DKR-F06": ("HIGH", "dockerfile", "Secret codé en dur dans une commande RUN",
                "Utiliser RUN --mount=type=secret et révoquer le secret exposé."),
    "DKR-F07": ("CRITICAL", "dockerfile", "Clé privée ou jeton d'accès présent dans le Dockerfile",
                "Retirer la clé et la révoquer immédiatement."),
    "DKR-F08": ("MEDIUM", "dockerfile", "Script distant exécuté directement (curl | sh)",
                "Télécharger, vérifier le checksum, puis exécuter."),
    "DKR-F09": ("MEDIUM", "dockerfile", "Téléchargement ou dépôt de paquets sans vérification (TLS/GPG)",
                "Ne pas désactiver la vérification des certificats ni des signatures."),
    "DKR-F10": ("MEDIUM", "dockerfile", "Permissions 777 appliquées", "Appliquer des permissions minimales."),
    "DKR-F11": ("LOW", "dockerfile", "ADD utilisé à la place de COPY",
                "Utiliser COPY (ADD télécharge des URL et extrait les archives implicitement)."),
    "DKR-F12": ("MEDIUM", "dockerfile", "Port SSH (22) exposé", "Ne pas embarquer de serveur SSH."),
    "DKR-F13": ("LOW", "dockerfile", "sudo installé ou utilisé", "Ne pas utiliser sudo dans un conteneur."),
    "DKR-F14": ("MEDIUM", "dockerfile", "Copie de tout le contexte de build sans .dockerignore",
                "Créer un .dockerignore excluant .git, .env, clés, node_modules..."),
    "DKR-F15": ("HIGH", "dockerfile", "Fichier sensible copié dans l'image",
                "Ne pas copier .env, clés SSH, certificats privés ou identifiants dans l'image."),
    "DKR-F16": ("HIGH", "dockerfile", "Image de base en fin de vie (EOL)", "Migrer vers une version supportée."),
    "DKR-F17": ("INFO", "dockerfile", "Aucun HEALTHCHECK dans l'étape finale", "Ajouter HEALTHCHECK."),
}

SENSITIVE_MOUNTS = {"/", "/etc", "/proc", "/sys", "/boot", "/dev", "/root", "/var/lib/docker",
                    "/usr", "/lib", "/var/run", "/run", "/home"}
SENSITIVE_PORTS = {"22": "SSH", "2375": "Docker API", "2376": "Docker API TLS", "2379": "etcd",
                   "3306": "MySQL", "5432": "PostgreSQL", "6379": "Redis", "27017": "MongoDB",
                   "9200": "Elasticsearch", "5601": "Kibana", "11211": "Memcached", "5984": "CouchDB",
                   "8500": "Consul", "10250": "Kubelet", "1433": "SQL Server", "9092": "Kafka",
                   "15672": "RabbitMQ admin", "8200": "Vault"}
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH",
                  "SYS_RAWIO", "SYS_BOOT", "SYS_TIME", "MAC_ADMIN", "MAC_OVERRIDE", "BPF", "PERFMON"}
SAFE_SYSCTL_PREFIXES = ("net.", "kernel.shm", "kernel.msg", "kernel.sem", "fs.mqueue.")

SECRET_KEY = re.compile(r"(PASS(WORD|WD)?|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL)", re.I)
SECRET_IN_CMD = re.compile(
    r"(?i)\b[\w-]*(password|passwd|secret|token|api[_-]?key|access[_-]?key)(?!_file)[\w-]*\s*[=:]\s*[\"']?([^\s\"'$]{4,})")
CURL_PIPE_SH = re.compile(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b")
INSECURE_DL = re.compile(
    r"(curl\s[^|;&]*(\s-k\b|--insecure))|(wget\s[^|;&]*--no-check-certificate)"
    r"|--trusted-host|(--index-url|--extra-index-url|\s-i)\s+http://|strict-ssl\s+false|sslVerify\s+false"
    r"|--allow-unauthenticated|--nogpgcheck|--allow-untrusted|gpgcheck=0")
PRIVATE_MATERIAL = re.compile(
    r"-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36}\b"
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bglpat-[A-Za-z0-9_-]{20}\b")
SENSITIVE_FILE = re.compile(
    r"(^|/)(\.env(\.[\w-]+)?|id_rsa|id_ecdsa|id_ed25519|[^/]*\.pem|[^/]*\.key|[^/]*\.p12|[^/]*\.pfx"
    r"|credentials(\.json)?|\.npmrc|\.pypirc|\.git-credentials|\.netrc|\.aws|\.ssh|\.kube|kubeconfig)/?$", re.I)
SAFE_EXAMPLE = re.compile(r"\.(example|sample|template|dist|tpl)$", re.I)
CHMOD_777 = re.compile(r"chmod\s+(-R\s+)?0?777\b")
ADD_URL = re.compile(r"\bADD\b[^\n]*https?://")
SUDO_INSTALL = re.compile(r"(apt-get|apt|apk|yum|dnf|microdnf)\s+(add|install)\b[^;&|]*\bsudo\b")

# Images officielles en fin de vie au moment de l'écriture (version minimale supportée)
EOL_MIN = {"python": (3, 11), "node": (22,), "alpine": (3, 22), "ubuntu": (22, 4), "debian": (12,),
           "postgres": (14,), "mysql": (8, 4), "php": (8, 2), "ruby": (3, 3), "mongo": (7,)}
EOL_ALWAYS = {"centos": "CentOS est en fin de vie", "openjdk": "Image openjdk dépréciée (utiliser eclipse-temurin)"}
CODENAMES = {"debian": {"stretch": (9,), "buster": (10,), "bullseye": (11,), "bookworm": (12,), "trixie": (13,)},
             "ubuntu": {"xenial": (16, 4), "bionic": (18, 4), "focal": (20, 4), "jammy": (22, 4), "noble": (24, 4)}}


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

    def add(self, cid: str, target: str, detail: str = "", severity: str | None = None,
            title: str | None = None, remediation: str | None = None) -> None:
        sev, cat, ttl, rem = CATALOG[cid]
        self.findings.append(Finding(cid, severity or sev, cat, target, title or ttl, detail,
                                     rem if remediation is None else remediation))


# --------------------------------------------------------------------------- #
# Utilitaires
# --------------------------------------------------------------------------- #
def run(cmd: list[str], timeout: int = 120) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"commande introuvable : {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"délai dépassé : {' '.join(cmd)}"


def docker_json(args: list[str]):
    code, out, err = run(["docker", *args])
    if code != 0:
        raise RuntimeError(err.strip() or f"échec : docker {' '.join(args)}")
    return json.loads(out) if out.strip() else None


def parse_version(s: str | None) -> tuple[tuple[int, ...], bool] | None:
    """'v1.1.12' -> ((1,1,12), False) ; '1.0.0-rc6' -> ((1,0,0), True)."""
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", s or "")
    if not m:
        return None
    nums = tuple(int(x) for x in m.groups(default="0"))
    return nums, bool(re.search(r"-rc|-beta|-alpha", s or "", re.I))


def lt(v: tuple[tuple[int, ...], bool], ref: tuple[int, ...]) -> bool:
    nums, pre = v
    return nums < ref or (nums == ref and pre)


def port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=1) as s:
            s.sendall(b"GET /version HTTP/1.0\r\n\r\n")
            return b"ApiVersion" in s.recv(4096)
    except OSError:
        return False


# --------------------------------------------------------------------------- #
# 1. Démon Docker
# --------------------------------------------------------------------------- #
def check_daemon(report: Report, info: dict, daemon_config: str | None) -> None:
    t = "docker-daemon"
    report.add("DKR-D01", t, info.get("ServerVersion", "?"))

    sec = " ".join(info.get("SecurityOptions") or [])
    rootless = "rootless" in sec
    if not rootless:
        report.add("DKR-D02", t)
        if "userns" not in sec:
            report.add("DKR-D03", t)
    if "seccomp" not in sec:
        report.add("DKR-D04", t)
    if "apparmor" not in sec and "selinux" not in sec:
        report.add("DKR-D22", t, sec or "aucune option de sécurité")

    insecure = (info.get("RegistryConfig") or {}).get("InsecureRegistryCIDRs") or []
    insecure = [r for r in insecure if not r.startswith("127.") and r != "::1/128"]
    if insecure:
        report.add("DKR-D05", t, ", ".join(insecure))

    if info.get("Debug"):
        report.add("DKR-D06", t)
    if not info.get("LiveRestoreEnabled"):
        report.add("DKR-D07", t)
    if info.get("ExperimentalBuild"):
        report.add("DKR-D08", t)
    if info.get("LoggingDriver") == "none":
        report.add("DKR-D10", t)
    if info.get("Driver") in ("aufs", "devicemapper", "overlay", "btrfs"):
        report.add("DKR-D11", t, info.get("Driver"))
    if str(info.get("CgroupVersion")) == "1":
        report.add("DKR-D12", t)
    if os.environ.get("DOCKER_CONTENT_TRUST") != "1":
        report.add("DKR-D13", t)
    if not (info.get("Plugins") or {}).get("Authorization"):
        report.add("DKR-D14", t)
    if (info.get("Swarm") or {}).get("LocalNodeState") == "active":
        report.add("DKR-D15", t)

    # Socket Docker (Linux)
    sock = "/var/run/docker.sock"
    if os.name == "posix" and os.path.exists(sock) and os.stat(sock).st_mode & stat.S_IWOTH:
        report.add("DKR-D09", sock, oct(os.stat(sock).st_mode & 0o777))

    # ICC sur le bridge par défaut
    try:
        br = docker_json(["network", "inspect", "bridge"])[0]
        if (br.get("Options") or {}).get("com.docker.network.bridge.enable_icc", "true") == "true":
            report.add("DKR-D16", "network:bridge")
    except Exception:
        pass

    # API exposée en TCP sans TLS
    dh = os.environ.get("DOCKER_HOST", "")
    if dh.startswith("tcp://") and os.environ.get("DOCKER_TLS_VERIFY") != "1":
        report.add("DKR-D17", t, f"DOCKER_HOST={dh} sans DOCKER_TLS_VERIFY")
    for host in ("127.0.0.1", "host.docker.internal"):
        if port_open(host, 2375):
            report.add("DKR-D17", f"{host}:2375", "L'API répond sans authentification")

    # daemon.json
    candidates = [daemon_config] if daemon_config else [
        "/etc/docker/daemon.json", os.path.expanduser("~/.docker/daemon.json"),
        os.path.join(os.environ.get("ProgramData", "C:/ProgramData"), "docker", "config", "daemon.json")]
    cfg = None
    for path in filter(None, candidates):
        try:
            with open(path, encoding="utf-8") as fh:
                cfg, cfg_path = json.load(fh), path
            break
        except (OSError, ValueError):
            continue
    if cfg is None:
        report.add("DKR-D23", t)
    else:
        tcp = [h for h in cfg.get("hosts", []) if h.startswith("tcp://")]
        if tcp and not cfg.get("tlsverify"):
            report.add("DKR-D18", cfg_path, ", ".join(tcp))
        if cfg.get("icc", True) and "DKR-D16" not in {f.id for f in report.findings}:
            report.add("DKR-D16", cfg_path, '"icc" non défini à false')
        if cfg.get("userland-proxy", True):
            report.add("DKR-D19", cfg_path)
        if not cfg.get("no-new-privileges"):
            report.add("DKR-D20", cfg_path)

    # Identifiants en clair dans la config du client
    cli_cfg = os.path.expanduser("~/.docker/config.json")
    try:
        with open(cli_cfg, encoding="utf-8") as fh:
            c = json.load(fh)
        clear = [reg for reg, v in (c.get("auths") or {}).items() if isinstance(v, dict) and v.get("auth")]
        if clear and not c.get("credsStore"):
            report.add("DKR-D21", cli_cfg, ", ".join(clear))
    except (OSError, ValueError):
        pass


# --------------------------------------------------------------------------- #
# 2. Versions vulnérables (Engine, runc, containerd, BuildKit, noyau)
# --------------------------------------------------------------------------- #
def check_versions(report: Report, info: dict) -> None:
    try:
        server = docker_json(["version", "--format", "{{json .Server}}"]) or {}
    except Exception:
        server = {}
    comps = {c.get("Name", "").lower(): c.get("Version", "") for c in server.get("Components") or []}
    # Docker Desktop peut afficher la version de containerd pour runc : la vraie
    # version est dans le GitCommit (ex. "v1.1.13-0-g58aa920").
    runc_commit = next((str((c.get("Details") or {}).get("GitCommit", "")) for c in server.get("Components") or []
                        if c.get("Name", "").lower() == "runc"), "") or (info.get("RuncCommit") or {}).get("ID", "")
    rv = runc_commit if re.match(r"v?\d+\.\d+", runc_commit or "") else comps.get("runc", "")
    engine = parse_version(server.get("Version") or info.get("ServerVersion"))
    runc = parse_version(rv)
    ctrd = parse_version(comps.get("containerd"))

    if runc:
        if lt(runc, (1, 0, 0)):
            report.add("DKR-V01", "runc", rv)
        if lt(runc, (1, 1, 12)):
            report.add("DKR-V02", "runc", rv)
        if lt(runc, (1, 2, 8)) or (runc[0][:2] == (1, 3) and lt(runc, (1, 3, 3))):
            report.add("DKR-V03", "runc", rv)

    if engine:
        ev = server.get("Version") or info.get("ServerVersion")
        if lt(engine, (19, 3, 1)):
            report.add("DKR-V04", "docker-engine", ev)
        fixed = {23: (23, 0, 15), 25: (25, 0, 6), 26: (26, 1, 5), 27: (27, 1, 1)}
        major = engine[0][0]
        authz_vuln = major < 28 and (major not in fixed or lt(engine, fixed[major]))
        if authz_vuln:
            has_authz = bool((info.get("Plugins") or {}).get("Authorization"))
            report.add("DKR-V05", "docker-engine", ev + ("" if has_authz else " (exploitable seulement avec un plugin AuthZ)"),
                       severity=None if has_authz else "LOW")
        if lt(engine, (25, 0, 2)):
            report.add("DKR-V06", "docker-engine", ev)
        if major < 28:
            report.add("DKR-V08", "docker-engine", ev)

    if ctrd:
        cv = comps.get("containerd", "")
        n = ctrd[0]
        vuln = (lt(ctrd, (1, 6, 38)) or (n[:2] == (1, 7) and lt(ctrd, (1, 7, 27)))
                or (n[:2] == (2, 0) and lt(ctrd, (2, 0, 4))))
        if vuln:
            report.add("DKR-V07", "containerd", cv)

    kv = parse_version(info.get("KernelVersion"))
    if kv:
        k = kv[0]
        ktxt = info.get("KernelVersion")
        dirty_pipe = ((5, 8, 0) <= k < (5, 16, 11) and not ((5, 10, 102) <= k < (5, 11, 0))
                      and not ((5, 15, 25) <= k < (5, 16, 0)))
        if dirty_pipe:
            report.add("DKR-V09", "kernel", ktxt)
        if (2, 6, 22) <= k < (4, 8, 3):
            report.add("DKR-V10", "kernel", ktxt)


# --------------------------------------------------------------------------- #
# 3. Conteneurs
# --------------------------------------------------------------------------- #
def check_env(report: Report, cid: str, target: str, env: list[str]) -> None:
    for e in env:
        key, _, value = e.partition("=")
        if key.upper().endswith("_FILE"):  # chemin vers un fichier secret : bonne pratique
            continue
        if SECRET_KEY.search(key) and value:
            report.add(cid, target, f"{key}=****")


def check_containers(report: Report) -> None:
    _, out, _ = run(["docker", "ps", "-q"])
    ids = out.split()
    # Quand le scanner tourne lui-même dans un conteneur, on l'exclut du rapport
    self_id = os.environ.get("HOSTNAME", "") if os.path.exists("/.dockerenv") else ""
    ids = [i for i in ids if not (self_id and i.startswith(self_id[:12]))]
    if not ids:
        return

    for c in docker_json(["inspect", *ids]):
        name = c.get("Name", "").lstrip("/") or c["Id"][:12]
        hc = c.get("HostConfig") or {}
        cfg = c.get("Config") or {}
        secopt = hc.get("SecurityOpt") or []

        if hc.get("Privileged"):
            report.add("DKR-C01", name)
        if (cfg.get("User") or "") in ("", "0", "root", "0:0", "root:root"):
            report.add("DKR-C02", name)

        for ns, flag in (("NetworkMode", "--network"), ("PidMode", "--pid"), ("IpcMode", "--ipc"),
                         ("UTSMode", "--uts"), ("UsernsMode", "--userns")):
            if hc.get(ns) == "host":
                report.add("DKR-C03", name, f"{flag}=host")
        if hc.get("CgroupnsMode") == "host":
            report.add("DKR-C03", name, "--cgroupns=host", severity="LOW")

        bad = set(hc.get("CapAdd") or []) & DANGEROUS_CAPS
        if bad:
            report.add("DKR-C04", name, ", ".join(sorted(bad)))
        if not hc.get("CapDrop") and not hc.get("Privileged"):
            report.add("DKR-C05", name)

        for opt in secopt:
            if "unconfined" in opt:
                report.add("DKR-C06", name, opt)
        if not any(o.startswith("no-new-privileges") and not o.endswith("false") for o in secopt):
            report.add("DKR-C07", name)

        for m in c.get("Mounts") or []:
            src = m.get("Source", "")
            if src.endswith("docker.sock"):
                report.add("DKR-C08", name, src)
                continue
            if m.get("Type") == "bind" and (src.rstrip("/") or "/") in SENSITIVE_MOUNTS:
                report.add("DKR-C09" if m.get("RW") else "DKR-C10", name, f"{src} -> {m.get('Destination')}")
            if m.get("Propagation") in ("shared", "rshared"):
                report.add("DKR-C11", name, f"{src} ({m.get('Propagation')})")

        devices = [d.get("PathOnHost") for d in hc.get("Devices") or []] + (hc.get("DeviceCgroupRules") or [])
        if devices:
            report.add("DKR-C12", name, ", ".join(map(str, devices)))

        if not hc.get("ReadonlyRootfs"):
            report.add("DKR-C13", name)
        if not hc.get("Memory"):
            report.add("DKR-C14", name)
        if not (hc.get("NanoCpus") or hc.get("CpuQuota") or hc.get("CpuShares") not in (0, 1024, None)):
            report.add("DKR-C15", name)
        if not hc.get("PidsLimit") or hc.get("PidsLimit", 0) <= 0:
            report.add("DKR-C16", name)
        if hc.get("OomKillDisable"):
            report.add("DKR-C17", name)

        for port, binds in (hc.get("PortBindings") or {}).items():
            for b in binds or []:
                if b.get("HostIp") in ("", "0.0.0.0", "::"):
                    cport = port.split("/")[0]
                    hport = b.get("HostPort", "")
                    svc = SENSITIVE_PORTS.get(cport) or SENSITIVE_PORTS.get(hport)
                    if svc:
                        report.add("DKR-C19", name, f"{svc} : hôte {hport} -> conteneur {port}")
                    else:
                        report.add("DKR-C18", name, f"hôte {hport} -> conteneur {port}")

        check_env(report, "DKR-C20", name, cfg.get("Env") or [])

        bad_sysctls = [k for k in (hc.get("Sysctls") or {}) if not k.startswith(SAFE_SYSCTL_PREFIXES)]
        if bad_sysctls:
            report.add("DKR-C21", name, ", ".join(bad_sysctls))

        rp = hc.get("RestartPolicy") or {}
        if rp.get("Name") == "on-failure" and not rp.get("MaximumRetryCount"):
            report.add("DKR-C22", name)

        if "bridge" in ((c.get("NetworkSettings") or {}).get("Networks") or {}):
            report.add("DKR-C23", name)

        _, top, _ = run(["docker", "top", c["Id"]])
        if re.search(r"\bsshd\b", top):
            report.add("DKR-C24", name)

        if not cfg.get("Healthcheck"):
            report.add("DKR-C25", name)
        if ((c.get("State") or {}).get("Health") or {}).get("Status") == "unhealthy":
            report.add("DKR-C26", name)
        if (hc.get("LogConfig") or {}).get("Type") == "none":
            report.add("DKR-C27", name)


# --------------------------------------------------------------------------- #
# 4. Images
# --------------------------------------------------------------------------- #
def list_images() -> list[str]:
    _, out, _ = run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"])
    return sorted({i for i in out.split() if "<none>" not in i})


def split_image(ref: str) -> tuple[str, str, str]:
    """'reg:5000/app:1.2@sha256:..' -> ('reg:5000/app', '1.2', 'sha256:..')."""
    ref, _, digest = ref.partition("@")
    if ":" in ref.split("/")[-1]:
        repo, _, tag = ref.rpartition(":")
    else:
        repo, tag = ref, ""
    return repo, tag, digest


def eol_reason(img: str) -> str | None:
    repo, tag, _ = split_image(img)
    tag = tag or "latest"
    parts = repo.split("/")
    if len(parts) > 2 or (len(parts) == 2 and parts[0] != "library"):
        return None  # seulement les images officielles
    name = parts[-1]
    if name in EOL_ALWAYS:
        return EOL_ALWAYS[name]
    if name not in EOL_MIN or tag == "latest":
        return None
    version = CODENAMES.get(name, {}).get(tag.split("-")[0])
    if version is None:
        m = re.match(r"(\d+)(?:\.(\d+))?", tag)
        if not m:
            return None
        version = tuple(int(x) for x in m.groups() if x is not None)
    if version < EOL_MIN[name][:len(version)]:
        return f"{name} {tag} < {'.'.join(map(str, EOL_MIN[name]))} (minimum supporté)"
    return None


def check_eol(report: Report, img: str) -> None:
    reason = eol_reason(img)
    if reason:
        report.add("DKR-I11", img, reason)


def check_images(report: Report, images: list[str]) -> None:
    _, dangling, _ = run(["docker", "images", "-f", "dangling=true", "-q"])
    if dangling.split():
        report.add("DKR-I13", "-", f"{len(set(dangling.split()))} image(s)")

    now = datetime.now(timezone.utc)
    for img in images:
        if img.endswith(":latest"):
            report.add("DKR-I01", img)
        try:
            data = docker_json(["image", "inspect", img])[0]
        except Exception:
            continue
        cfg = data.get("Config") or {}
        if (cfg.get("User") or "") in ("", "0", "root"):
            report.add("DKR-I02", img)
        check_env(report, "DKR-I03", img, cfg.get("Env") or [])
        if "22/tcp" in (cfg.get("ExposedPorts") or {}):
            report.add("DKR-I09", img)
        if not cfg.get("Healthcheck"):
            report.add("DKR-I12", img)

        created = (data.get("Created") or "")[:19]
        try:
            age = (now - datetime.strptime(created, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)).days
            if age > 180:
                report.add("DKR-I10", img, f"créée il y a {age} jours")
        except ValueError:
            pass

        check_eol(report, img)

        _, hist, _ = run(["docker", "history", "--no-trunc", "--format", "{{.CreatedBy}}", img])
        seen: set[tuple[str, str]] = set()
        for line in hist.splitlines():
            if re.search(r"\bENV\b", line):
                continue  # déjà couvert par DKR-I03
            checks = [
                ("DKR-I05", CURL_PIPE_SH), ("DKR-I06", INSECURE_DL), ("DKR-I07", CHMOD_777),
                ("DKR-I08", ADD_URL), ("DKR-I14", SUDO_INSTALL),
            ]
            for cid, rx in checks:
                if rx.search(line) and (cid, img) not in seen:
                    seen.add((cid, img))
                    report.add(cid, img, line.strip()[:140])
            for m in SECRET_IN_CMD.finditer(line):
                if m.group(0).upper().startswith("NOPASSWD"):  # directive sudoers, pas un secret
                    continue
                key = (f"DKR-I04:{m.group(0)[:40]}", img)
                if key not in seen:
                    seen.add(key)
                    report.add("DKR-I04", img, m.group(0).split("=")[0].split(":")[0] + "=****")


# --------------------------------------------------------------------------- #
# 5. Analyse statique des Dockerfiles
# --------------------------------------------------------------------------- #
DOCKERFILE_NAME = re.compile(r"^(Dockerfile|Containerfile)([.-][\w.-]+)?$|^.+\.(dockerfile|containerfile)$", re.I)
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".terraform", ".idea", ".vscode", "vendor"}


def discover_dockerfiles(root: str) -> list[str]:
    if os.path.isfile(root):
        return [root]
    dockerfiles = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        dockerfiles += [os.path.join(dirpath, n) for n in sorted(filenames) if DOCKERFILE_NAME.match(n)]
    return dockerfiles


def display_path(path: str, root: str) -> str:
    base = root if os.path.isdir(root) else os.path.dirname(root)
    return os.path.relpath(path, base).replace("\\", "/")


def parse_dockerfile(text: str) -> list[tuple[int, str, str]]:
    """Renvoie [(ligne, INSTRUCTION, arguments)] en gérant continuations et commentaires."""
    escape = "\\"
    m = re.match(r"\s*#\s*escape\s*=\s*(\S)", text)
    if m:
        escape = m.group(1)
    out, buf, start = [], [], None
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue  # ligne vide ou commentaire (y compris au milieu d'une continuation)
        if start is None:
            start = i
        if s.endswith(escape):
            buf.append(s[:-1])
            continue
        buf.append(s)
        mm = re.match(r"(\S+)\s*(.*)", " ".join(buf), re.S)
        if mm:
            out.append((start, mm.group(1).upper(), mm.group(2).strip()))
        buf, start = [], None
    if buf:
        mm = re.match(r"(\S+)\s*(.*)", " ".join(buf), re.S)
        if mm:
            out.append((start or 0, mm.group(1).upper(), mm.group(2).strip()))
    return out


def split_kv(args: str, legacy_env: bool) -> list[tuple[str, str]]:
    """Analyse 'K=V K2="V 2"' (ou 'K V' pour l'ancien format ENV)."""
    try:
        tokens = shlex.split(args, posix=True)
    except ValueError:
        tokens = args.split()
    if legacy_env and tokens and "=" not in tokens[0]:
        return [(tokens[0], " ".join(tokens[1:]))]
    return [tuple(t.split("=", 1)) if "=" in t else (t, "") for t in tokens]  # type: ignore[misc]


def is_secret_assignment(key: str, value: str) -> bool:
    if not value or key.upper().endswith("_FILE") or value.startswith("$"):
        return False
    return bool(SECRET_KEY.search(key))


def copy_sources(args: str) -> tuple[list[str], bool]:
    """Sources d'un COPY/ADD (hors options et destination) ; bool = copie depuis une autre étape/image."""
    if args.startswith("["):
        try:
            tokens = json.loads(args)
        except ValueError:
            tokens = args.strip("[]").replace('"', "").split(",")
    else:
        try:
            tokens = shlex.split(args, posix=True)
        except ValueError:
            tokens = args.split()
    from_other = any(t.startswith("--from") for t in tokens)
    tokens = [t.strip() for t in tokens if not t.startswith("--")]
    return tokens[:-1], from_other


def check_dockerfile(report: Report, path: str, root: str) -> None:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return
    shown = display_path(path, root)
    ctx_dir = os.path.dirname(path)
    has_dockerignore = (os.path.exists(os.path.join(ctx_dir, ".dockerignore"))
                        or os.path.exists(path + ".dockerignore"))

    # Clés privées / jetons dans le texte brut
    for i, line in enumerate(text.splitlines(), 1):
        if PRIVATE_MATERIAL.search(line):
            report.add("DKR-F07", f"{shown}:{i}", "motif de clé ou de jeton détecté")

    stages: list[dict] = []
    stage_names: set[str] = set()
    for lineno, instr, args in parse_dockerfile(text):
        where = f"{shown}:{lineno}"
        if instr == "FROM":
            tokens = [t for t in args.split() if not t.startswith("--")]
            image = tokens[0] if tokens else ""
            if len(tokens) >= 3 and tokens[1].upper() == "AS":
                stage_names.add(tokens[2].lower())
            stages.append({"user": None, "healthcheck": None, "line": lineno})
            if not image or image.lower() == "scratch" or image.lower() in stage_names or "$" in image:
                continue
            _, tag, digest = split_image(image)
            if not digest and (not tag or tag == "latest"):
                report.add("DKR-F03", where, image)
            if not digest:
                report.add("DKR-F04", where, image)
            reason = eol_reason(image)
            if reason:
                report.add("DKR-F16", where, reason)
        elif instr == "USER" and stages:
            stages[-1]["user"] = args.split(":")[0].strip()
        elif instr == "HEALTHCHECK" and stages:
            stages[-1]["healthcheck"] = not args.upper().startswith("NONE")
        elif instr in ("ENV", "ARG"):
            for key, value in split_kv(args, legacy_env=(instr == "ENV")):
                if is_secret_assignment(key, value):
                    report.add("DKR-F05", where, f"{instr} {key}=****")
        elif instr == "RUN":
            for cid, rx in (("DKR-F08", CURL_PIPE_SH), ("DKR-F09", INSECURE_DL), ("DKR-F10", CHMOD_777)):
                if rx.search(args):
                    report.add(cid, where, args[:140])
            if SUDO_INSTALL.search(args) or re.search(r"(^|[;&|]\s*)sudo\s", args):
                report.add("DKR-F13", where, args[:140])
            for m in SECRET_IN_CMD.finditer(args):
                if not m.group(0).upper().startswith("NOPASSWD"):
                    report.add("DKR-F06", where, m.group(0).split("=")[0].split(":")[0] + "=****")
        elif instr in ("COPY", "ADD"):
            sources, from_other = copy_sources(args)
            if instr == "ADD":
                remote = any(re.match(r"https?://|git@", s) for s in sources)
                archive = all(re.search(r"\.(tar|tgz|gz|bz2|xz|zst)$", s) for s in sources) if sources else False
                if remote or not archive:
                    report.add("DKR-F11", where, "ADD depuis une URL distante" if remote else args[:140])
            if from_other:
                continue
            if any(s in (".", "./", "*", "./*") for s in sources) and not has_dockerignore:
                report.add("DKR-F14", where, f"{instr} {args[:100]}")
            for s in sources:
                if SENSITIVE_FILE.search(s.rstrip("/")) and not SAFE_EXAMPLE.search(s):
                    report.add("DKR-F15", where, s)
        elif instr == "EXPOSE":
            if any(p.split("/")[0] == "22" for p in args.split()):
                report.add("DKR-F12", where)

    if stages:
        final = stages[-1]
        target = f"{shown}:{final['line']}"
        if final["user"] is None:
            report.add("DKR-F02", target, "étape finale")
        elif final["user"].lower() in ("root", "0"):
            report.add("DKR-F01", target)
        if not final["healthcheck"]:
            report.add("DKR-F17", target)


def check_files(report: Report, root: str) -> int:
    dockerfiles = discover_dockerfiles(root)
    for path in dockerfiles:
        check_dockerfile(report, path, root)
    return len(dockerfiles)


# --------------------------------------------------------------------------- #
# Affichage
# --------------------------------------------------------------------------- #
COLORS = {"CRITICAL": "\033[1;31m", "HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[36m", "INFO": "\033[37m"}
RESET = "\033[0m"
CAT_ORDER = ["dockerfile", "daemon", "version", "container", "image"]
CAT_LABEL = {"dockerfile": "DOCKERFILES", "daemon": "DÉMON DOCKER",
             "version": "VERSIONS VULNÉRABLES", "container": "CONTENEURS", "image": "IMAGES"}


def print_catalog() -> None:
    current = None
    for cid, (sev, cat, title, rem) in sorted(CATALOG.items(), key=lambda kv: (CAT_ORDER.index(kv[1][1]), kv[0])):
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
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités Docker")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Dossier ou Dockerfile à analyser. Répétable.")
    ap.add_argument("--skip-runtime", action="store_true",
                    help="Ne pas auditer le démon, les conteneurs ni les images (Docker non requis).")
    ap.add_argument("--image", action="append", help="Image à auditer (répétable). Par défaut : toutes les images locales.")
    ap.add_argument("--daemon-config", metavar="CHEMIN", help="Chemin du daemon.json à auditer.")
    ap.add_argument("--min-severity", default="LOW", choices=SEVERITIES, help="Sévérité minimale affichée.")
    ap.add_argument("--fail-on", choices=SEVERITIES, help="Code retour 1 si une vulnérabilité >= ce niveau est trouvée.")
    ap.add_argument("--json", metavar="FICHIER", help="Exporter le rapport en JSON.")
    ap.add_argument("--list-checks", action="store_true", help="Afficher la liste de tous les contrôles et quitter.")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    if args.list_checks:
        print_catalog()
        return 0

    if args.skip_runtime and not args.path:
        print("Erreur : --skip-runtime nécessite au moins un --path.", file=sys.stderr)
        return 2

    report = Report()

    for root in args.path or []:
        if not os.path.exists(root):
            print(f"Erreur : chemin introuvable : {root}", file=sys.stderr)
            return 2
        print(f"[*] Fichiers dans {root}...", file=sys.stderr)
        n = check_files(report, root)
        print(f"    {n} Dockerfile(s) analysé(s)", file=sys.stderr)

    if not args.skip_runtime:
        if not shutil.which("docker"):
            print("Erreur : la CLI docker est introuvable (utiliser --skip-runtime pour n'analyser que les fichiers).",
                  file=sys.stderr)
            return 2
        try:
            info = docker_json(["info", "--format", "{{json .}}"])
        except RuntimeError as exc:
            info = {"ServerErrors": [str(exc)]}
        if info.get("ServerErrors") or not info.get("ServerVersion"):
            errors = "\n".join(info.get("ServerErrors") or ["réponse vide"])
            print(f"Erreur : impossible de joindre le démon Docker.\n{errors}", file=sys.stderr)
            if "permission denied" in errors:
                print("Astuce : ajouter --group-add <GID du socket> (0 sur Docker Desktop).", file=sys.stderr)
            return 2

        images = args.image or list_images()
        print("[*] Démon Docker...", file=sys.stderr)
        check_daemon(report, info, args.daemon_config)
        print("[*] Versions vulnérables...", file=sys.stderr)
        check_versions(report, info)
        print("[*] Conteneurs...", file=sys.stderr)
        check_containers(report)
        print(f"[*] {len(images)} image(s)...", file=sys.stderr)
        check_images(report, images)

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
                  "  - Linux/WSL : ajouter  -u \"$(id -u):$(id -g)\"  à docker run (+ --group-add pour docker.sock)\n"
                  "  - ou supprimer un ancien fichier créé par un autre utilisateur (ex. root).", file=sys.stderr)
            return 2

    if args.fail_on and any(SEV_RANK[f.severity] >= SEV_RANK[args.fail_on] for f in report.findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
