#!/usr/bin/env python3
"""
ansible.py - Audit des vulnérabilités et mauvaises configurations Ansible (analyse statique).

Familles de contrôles (liste détaillée : python ansible.py --list-checks) :
  ANS-C  Configuration : vérification des clés d'hôte SSH désactivée, fichier de mot de passe Vault
                         dans le dépôt, fichiers temporaires lisibles par tous, certificats Galaxy
                         non vérifiés, journal d'exécution
  ANS-S  Secrets       : mots de passe de connexion et secrets en clair (inventaire, group_vars,
                         host_vars, defaults, vars, playbooks, tâches), fichiers « vault » non chiffrés,
                         clés privées, secrets sans no_log, secrets affichés par debug
  ANS-T  Tâches        : curl | sh, validate_certs désactivé, téléchargements HTTP ou sans checksum,
                         signature des paquets ignorée, permissions 0777, sudo NOPASSWD: ALL,
                         SELinux / pare-feu désactivés, SSH affaibli, injection shell, state: latest
  ANS-I  Inventaire    : connexion en root, WinRM sans TLS vérifié
  ANS-D  Dépendances   : rôles et collections non épinglés ou téléchargés en HTTP (requirements.yml)

Sources analysées (--path, récursif) : ansible.cfg, playbooks, rôles (tasks, handlers, defaults, vars),
group_vars / host_vars, inventaires INI et YAML, requirements.yml. Les fichiers chiffrés par
Ansible Vault ($ANSIBLE_VAULT) et les valeurs !vault sont considérés comme protégés.

Exemption : commentaire « # guard:ignore ANS-T06,ANS-S06 » sur la tâche (ou la ligne au-dessus), à justifier.

Dépendance : PyYAML. Aucun accès aux hôtes, aucun binaire ansible requis.

Exemples :
  python ansible.py --path ./ansible
  python ansible.py --path . --fail-on HIGH
  python ansible.py --list-checks
"""

from __future__ import annotations

import argparse
import configparser
import json
import os
import re
import shlex
import sys
from dataclasses import asdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import kubernetes as k8s  # noqa: E402  (Report, affichage, motifs de secrets)

yaml = k8s.yaml
SEVERITIES, SEV_RANK = k8s.SEVERITIES, k8s.SEV_RANK

CATALOG = {
    # ---- Configuration -----------------------------------------------------
    "ANS-C01": ("HIGH", "ans-config", "Vérification des clés d'hôte SSH désactivée",
                "Garder host_key_checking = True et distribuer les clés d'hôte (known_hosts) ; "
                "ne pas utiliser StrictHostKeyChecking=no ni accept_hostkey."),
    "ANS-C02": ("CRITICAL", "ans-config", "Fichier de mot de passe Ansible Vault présent dans le dépôt",
                "Retirer le fichier du dépôt et de l'historique, changer le mot de passe Vault (rekey) ; "
                "le fournir par la CI, un gestionnaire de secrets ou un script client."),
    "ANS-C03": ("MEDIUM", "ans-config", "Fichiers temporaires des modules lisibles par tous",
                "Retirer allow_world_readable_tmpfiles / world_readable_temp (utiliser become avec ACL)."),
    "ANS-C04": ("MEDIUM", "ans-config", "Certificats Galaxy non vérifiés",
                "Retirer ignore_certs / validate_certs = False et fournir l'AC du serveur Galaxy."),
    "ANS-C05": ("LOW", "ans-config", "Journal d'exécution activé (log_path)",
                "Le journal contient les sorties des tâches (secrets sans no_log compris) : protéger le "
                "fichier (droits 600, rotation) ou désactiver log_path."),
    "ANS-C06": ("INFO", "ans-config", "Fichier Ansible illisible (YAML ou INI invalide)",
                "Corriger le fichier (ansible-playbook --syntax-check, ansible-lint)."),
    # ---- Secrets -------------------------------------------------------------
    "ANS-S01": ("HIGH", "ans-secret", "Mot de passe de connexion ou de become en clair",
                "Chiffrer avec ansible-vault encrypt_string, ou utiliser des clés SSH / un gestionnaire de secrets."),
    "ANS-S02": ("HIGH", "ans-secret", "Secret en clair dans une variable",
                "Chiffrer avec ansible-vault (fichier ou encrypt_string) ou utiliser un lookup vers un "
                "gestionnaire de secrets, puis faire tourner le secret exposé."),
    "ANS-S03": ("HIGH", "ans-secret", "Secret en clair dans une tâche",
                "Passer le secret par une variable chiffrée (Vault) et ajouter no_log: true."),
    "ANS-S04": ("CRITICAL", "ans-secret", "Clé privée ou jeton d'accès dans un fichier Ansible",
                "Retirer la clé du dépôt (ou la chiffrer avec ansible-vault) et la révoquer."),
    "ANS-S05": ("HIGH", "ans-secret", "Fichier de secrets non chiffré par Ansible Vault",
                "ansible-vault encrypt <fichier> (le nom indique qu'il contient des secrets)."),
    "ANS-S06": ("MEDIUM", "ans-secret", "Tâche manipulant un secret sans no_log: true",
                "Ajouter no_log: true : sinon le secret apparaît dans la sortie, les journaux et l'AWX/Tower."),
    "ANS-S07": ("MEDIUM", "ans-secret", "Secret affiché par le module debug",
                "Ne pas afficher les secrets (supprimer la tâche ou masquer la valeur)."),
    # ---- Tâches -------------------------------------------------------------
    "ANS-T01": ("HIGH", "ans-task", "Script distant exécuté directement (curl | sh)",
                "Télécharger avec get_url + checksum, vérifier, puis exécuter ; ou utiliser un paquet signé."),
    "ANS-T02": ("MEDIUM", "ans-task", "Vérification TLS désactivée (validate_certs: false)",
                "Retirer validate_certs: false et fournir l'AC (ca_path) si nécessaire."),
    "ANS-T03": ("MEDIUM", "ans-task", "Téléchargement en HTTP non chiffré",
                "Utiliser https:// (le contenu peut être modifié en transit)."),
    "ANS-T04": ("LOW", "ans-task", "Téléchargement sans somme de contrôle (get_url sans checksum)",
                "Ajouter checksum: sha256:<empreinte>."),
    "ANS-T05": ("HIGH", "ans-task", "Signature des paquets non vérifiée",
                "Retirer disable_gpg_check / allow_unauthenticated / gpgcheck: false / --trusted-host."),
    "ANS-T06": ("MEDIUM", "ans-task", "Fichier ou répertoire modifiable par tous (mode o+w)",
                "Utiliser un mode restrictif (0644, 0640, 0755...) entre guillemets."),
    "ANS-T07": ("HIGH", "ans-task", "Droits sudo sans mot de passe sur toutes les commandes (NOPASSWD: ALL)",
                "Limiter la règle sudoers aux commandes nécessaires, valider avec visudo -cf %s."),
    "ANS-T08": ("MEDIUM", "ans-task", "Protection du système désactivée (SELinux, pare-feu)",
                "Garder SELinux en enforcing et le pare-feu actif ; ouvrir uniquement les ports nécessaires."),
    "ANS-T09": ("MEDIUM", "ans-task", "Configuration SSH affaiblie (root, mot de passe, mot de passe vide)",
                "PermitRootLogin no, PasswordAuthentication no, PermitEmptyPasswords no."),
    "ANS-T10": ("LOW", "ans-task", "Variable insérée dans une commande shell sans | quote",
                "Utiliser le filtre | quote, ou le module command / un module dédié (injection de commande)."),
    "ANS-T11": ("LOW", "ans-task", "Paquet installé en state: latest (version non maîtrisée)",
                "Épingler la version (name: paquet=1.2.3) ou utiliser state: present."),
    # ---- Inventaire / connexion -----------------------------------------
    "ANS-I01": ("LOW", "ans-inventory", "Connexion SSH directe en root",
                "Se connecter avec un compte nominatif ou de service puis utiliser become."),
    "ANS-I02": ("MEDIUM", "ans-inventory", "WinRM sans TLS vérifié (HTTP, basic ou certificat ignoré)",
                "ansible_winrm_scheme: https, transport kerberos / ntlm / credssp, cert_validation: validate."),
    # ---- Dépendances --------------------------------------------------------
    "ANS-D01": ("LOW", "ans-dep", "Rôle ou collection non épinglé (requirements.yml)",
                "Indiquer une version exacte (version: 1.2.3 ou un tag / commit pour git)."),
    "ANS-D02": ("HIGH", "ans-dep", "Rôle, collection ou serveur Galaxy en HTTP non chiffré",
                "Utiliser https:// (le code téléchargé est exécuté sur les hôtes)."),
}

CATEGORIES = [("ans-config", "CONFIGURATION ANSIBLE"), ("ans-secret", "SECRETS"), ("ans-task", "TÂCHES"),
              ("ans-inventory", "INVENTAIRE ET CONNEXION"), ("ans-dep", "DÉPENDANCES")]
# Les rapports et l'affichage de kubernetes.py servent aussi pour Ansible : on y déclare les contrôles ANS.
k8s.CATALOG.update(CATALOG)
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
        k8s.CAT_LABEL[_cat] = _label

VAULT = "!vault"  # valeur chiffrée en ligne (!vault |)
CONN_PASSWORD = re.compile(r"^ansible_(\w+_)?(pass|password)$", re.I)
NOT_SECRET_KEY = re.compile(r"^(update|no|generate|reset|return|check)_password$|password_(lock|expire\w*|hash\w*"
                            r"|length|policy|min\w*|max\w*|file|prompt)$|^(validate|use)_|_(salt|encrypt\w*)$", re.I)
NOT_SECRET_VALUE = {"always", "on_create", "yes", "no", "true", "false", "none", "null", "present", "absent",
                    "changeme_in_vault"}
SHELL_MODULES = {"shell", "command", "raw", "script", "win_shell", "win_command"}
PACKAGE_MODULES = {"apt", "yum", "dnf", "package", "pip", "zypper", "apk", "pacman", "homebrew", "win_chocolatey",
                   "snap", "gem", "npm"}
MODE_MODULES = {"file", "copy", "template", "get_url", "unarchive", "assemble", "lineinfile", "blockinfile",
                "replace", "uri", "git", "archive"}
TASK_KEYWORDS = {"name", "when", "register", "become", "become_user", "become_method", "become_flags", "become_exe",
                 "tags", "notify", "loop", "loop_control", "vars", "environment", "args", "ignore_errors",
                 "ignore_unreachable", "changed_when", "failed_when", "no_log", "delegate_to", "delegate_facts",
                 "run_once", "until", "retries", "delay", "check_mode", "diff", "any_errors_fatal", "async", "poll",
                 "throttle", "timeout", "listen", "connection", "collections", "module_defaults", "debugger",
                 "remote_user", "port", "block", "rescue", "always"}
CURL_PIPE = re.compile(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+(-\S+\s+)*)?(ba|z|da|k)?sh\b|(ba)?sh\s+<\(\s*(curl|wget)", re.I)
CMD_SECRET = re.compile(r"(--?(password|passwd|pass|token|api[-_]?key|secret)[= ]|\bIDENTIFIED BY\s+|"
                        r"\b\w*(PASSWORD|TOKEN|SECRET)\w*=)['\"]?(?!\{\{|\$)([^\s'\"]{4,})", re.I)
SECRET_EXPR = re.compile(r"\{\{[^}]*(password|passwd|secret|token|api_?key|private_?key)[^}]*\}\}", re.I)
NOPASSWD_ALL = re.compile(r"NOPASSWD\s*:\s*ALL\b", re.I)
WEAK_SSHD = re.compile(r"^\s*(PermitRootLogin\s+yes|PasswordAuthentication\s+yes|PermitEmptyPasswords\s+yes)",
                       re.I | re.M)
DISABLE_PROTECTION_CMD = re.compile(r"\bsetenforce\s+0\b|\biptables\s+(-F|--flush)\b|\bufw\s+disable\b"
                                    r"|\bsystemctl\s+(stop|disable|mask)\s+(firewalld|ufw|nftables|iptables)\b", re.I)
PLACEHOLDER = re.compile(r"change[_-]?(me|it|this)|replace[_-]?me|example|xxxx|todo|^<.*>$|^(password|secret|token)$",
                         re.I)
AUTH_HEADER = re.compile(r"^(Bearer|Basic|token)\s+(?!\{\{)[A-Za-z0-9._~+/=-]{8,}$", re.I)
HOSTKEY_OFF = re.compile(r"StrictHostKeyChecking\s*=\s*no|UserKnownHostsFile\s*=\s*/dev/null", re.I)
FIREWALL_SERVICES = {"firewalld", "ufw", "iptables", "nftables", "apparmor"}
VAULT_PASS_NAMES = {".vault_pass", ".vault_pass.txt", "vault_pass.txt", ".vault-pass", ".vault_password",
                    ".vault-password", "vault-password.txt", "vault_password.txt", ".vaultpass"}
SECRET_FILE_NAME = re.compile(r"(^|[_.-])(vault|secrets?|credentials?)([_.-]|$)", re.I)
INVENTORY_DIRS = {"inventory", "inventories"}
TEXT_EXT = (".yml", ".yaml", ".ini", ".cfg", ".j2", ".sh", ".txt", ".pem", ".key", ".conf", ".json", ".env")
IGNORE_COMMENT = re.compile(r"guard:ignore[=: ]\s*([A-Z0-9 ,\-]+)", re.I)


# --------------------------------------------------------------------------- #
# Lecture YAML avec numéros de ligne et tags Ansible (!vault, !unsafe)
# --------------------------------------------------------------------------- #
if yaml is not None:
    class AnsibleLoader(yaml.SafeLoader):
        pass

    def _mapping(loader, node):
        loader.flatten_mapping(node)
        data, lines = {}, {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=True)
            try:
                hash(key)
            except TypeError:
                key = str(key)
            data[key] = loader.construct_object(value_node, deep=True)
            lines[key] = key_node.start_mark.line + 1
        data["__line__"] = node.start_mark.line + 1
        data["__lines__"] = lines
        return data

    AnsibleLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)
    AnsibleLoader.add_constructor("!vault", lambda loader, node: VAULT)
    AnsibleLoader.add_constructor("!unsafe", lambda loader, node: loader.construct_scalar(node))


def load_yaml(text: str):
    return yaml.load(text, Loader=AnsibleLoader)  # noqa: S506 (SafeLoader + constructeurs ajoutés)


def items(d: dict):
    return ((k, v) for k, v in d.items() if not str(k).startswith("__"))


def line(d: dict, key=None) -> int:
    if not isinstance(d, dict):
        return 1
    if key is not None:
        return (d.get("__lines__") or {}).get(key, d.get("__line__", 1))
    return d.get("__line__", 1)


def is_true(v) -> bool:
    return v is True or (isinstance(v, str) and v.strip().lower() in ("true", "yes", "on", "1"))


def is_false(v) -> bool:
    return v is False or (isinstance(v, str) and v.strip().lower() in ("false", "no", "off", "0"))


def is_secret_literal(key, value) -> bool:
    if isinstance(value, bool) or value is None or value == VAULT:
        return False
    v = str(value).strip()
    if len(v) < 4 or "{{" in v or "{%" in v or v.startswith(("$", "!")) or v.lower() in NOT_SECRET_VALUE:
        return False
    key = str(key)
    if NOT_SECRET_KEY.search(key):
        return False
    return k8s.is_secret_value(key, value)


def is_secret_key(key) -> bool:
    key = str(key)
    if NOT_SECRET_KEY.search(key) or not k8s.SECRET_KEY.search(key):
        return False
    return not (k8s.SECRET_REF_KEY.search(key)
                and not re.search(r"(secret_?key|api_?key|private_?key|access_?key)$", key, re.I))


def ignored_near(lines: list[str], start: int) -> set[str]:
    """Identifiants exemptés par « # guard:ignore » sur la ligne au-dessus ou dans la tâche."""
    if not lines or start < 1:
        return set()
    ids: set[str] = set()
    first = lines[start - 1] if start - 1 < len(lines) else ""
    indent = len(first) - len(first.lstrip(" -"))
    for i in range(max(start - 2, 0), min(start + 40, len(lines))):
        ln = lines[i]
        if i >= start and ln.strip() and len(ln) - len(ln.lstrip()) < indent:
            break  # fin de la tâche
        if i >= start and ln.lstrip().startswith("- ") and len(ln) - len(ln.lstrip()) <= indent - 2:
            break  # tâche suivante
        m = IGNORE_COMMENT.search(ln)
        if m:
            ids |= {c.strip().upper() for c in m.group(1).split(",") if c.strip()}
    return ids


# --------------------------------------------------------------------------- #
# Variables (group_vars, host_vars, defaults, vars, inventaires YAML, vars de play)
# --------------------------------------------------------------------------- #
def check_vars(report, node, shown: str, path: str = "") -> None:
    if isinstance(node, list):
        for i, v in enumerate(node):
            check_vars(report, v, shown, f"{path}[{i}]")
        return
    if not isinstance(node, dict):
        return
    for key, value in items(node):
        p = f"{path}.{key}" if path else str(key)
        target = f"{shown}:{line(node, key)}"
        if isinstance(value, (dict, list)):
            check_vars(report, value, shown, p)
            continue
        check_var(report, str(key), value, target, p)


def check_var(report, key: str, value, target: str, path: str) -> None:
    k = key.lower()
    if CONN_PASSWORD.match(key) and value not in (None, "", VAULT) and is_secret_literal("password", value):
        report.add("ANS-S01", target, f"{path} = ****")
    elif is_secret_literal(key, value):
        if PLACEHOLDER.search(str(value)):
            report.add("ANS-S02", target, f"{path} = **** (valeur d'exemple à remplacer)", "LOW")
        else:
            report.add("ANS-S02", target, f"{path} = ****")
    elif isinstance(value, str) and AUTH_HEADER.match(value.strip()):
        report.add("ANS-S02", target, f"{path} = {value.split()[0]} ****")
    if k in ("ansible_user", "ansible_ssh_user", "remote_user") and str(value).strip() == "root":
        report.add("ANS-I01", target, f"{path} = root")
    if k in ("ansible_ssh_common_args", "ansible_ssh_extra_args", "ansible_ssh_args") and HOSTKEY_OFF.search(str(value)):
        report.add("ANS-C01", target, f"{path} : {HOSTKEY_OFF.search(str(value)).group(0)}")
    if k in ("ansible_host_key_checking", "ansible_ssh_host_key_checking") and is_false(value):
        report.add("ANS-C01", target, f"{path} = {value}")
    if k == "ansible_winrm_server_cert_validation" and str(value).lower() == "ignore":
        report.add("ANS-I02", target, f"{path} = ignore")
    if k == "ansible_winrm_scheme" and str(value).lower() == "http":
        report.add("ANS-I02", target, f"{path} = http")
    if k == "ansible_winrm_transport" and "basic" in str(value).lower():
        report.add("ANS-I02", target, f"{path} = {value}")


# --------------------------------------------------------------------------- #
# Tâches
# --------------------------------------------------------------------------- #
def find_module(task: dict) -> tuple[str | None, object]:
    for key in ("action", "local_action"):
        if key in task:
            v = task[key]
            if isinstance(v, dict):
                mod = v.get("module")
                return (str(mod) if mod else None), {k: x for k, x in v.items() if k != "module"}
            parts = str(v).split(None, 1)
            return (parts[0] if parts else None), (parts[1] if len(parts) > 1 else "")
    for key, value in items(task):
        if key in TASK_KEYWORDS or str(key).startswith("with_"):
            continue
        return str(key), value
    return None, None


def normalize_args(module: str, raw, task: dict) -> dict:
    args: dict = {}
    if isinstance(raw, dict):
        args.update({k: v for k, v in items(raw)})
    elif raw is not None:
        text = str(raw)
        args["_raw"] = text
        if module not in SHELL_MODULES:
            try:
                for tok in shlex.split(text):
                    if "=" in tok:
                        k, _, v = tok.partition("=")
                        args.setdefault(k, v)
            except ValueError:
                pass
    if isinstance(task.get("args"), dict):
        for k, v in items(task["args"]):
            args.setdefault(k, v)
    return args


def octal_mode(mode) -> int | None:
    if isinstance(mode, bool) or mode is None:
        return None
    if isinstance(mode, int):
        return mode  # YAML : 0777 -> 511 (octal)
    s = str(mode).strip()
    if re.fullmatch(r"0?[0-7]{3,4}", s):
        return int(s, 8)
    return None


def world_writable(mode) -> str | None:
    m = octal_mode(mode)
    if m is not None:
        if m & 0o002 and not m & 0o1000:  # répertoire à sticky bit (type /tmp) toléré
            return f"{m:04o}"
        return None
    s = str(mode)
    if re.search(r"(^|,)\s*[ao]*[ao][ao]*[+=][rwxXst]*w", s):
        return s
    return None


def task_label(task: dict, module: str) -> str:
    name = task.get("name")
    return f"tâche « {str(name)[:70]} »" if name else f"tâche {module}"


def check_task(report, task: dict, shown: str, inherited_no_log: bool) -> None:
    module_full, raw = find_module(task)
    if not module_full:
        return
    module = module_full.split(".")[-1]
    args = normalize_args(module, raw, task)
    target = f"{shown}:{line(task)} {task_label(task, module)}"
    no_log = inherited_no_log or is_true(task.get("no_log"))
    cmd = ""
    if module in SHELL_MODULES:
        cmd = str(args.get("_raw") or args.get("cmd") or " ".join(map(str, args.get("argv") or [])))

    # ---- Secrets ------------------------------------------------------------
    secret_args = []
    for key, value in args.items():
        if key == "_raw":
            continue
        if isinstance(value, (dict, list)):
            check_vars(_Prefixed(report, "ANS-S02", "ANS-S03"), value, shown, f"{module}.{key}")
            continue
        if is_secret_key(key) and value not in (None, ""):
            secret_args.append(key)
        if is_secret_literal(key, value):
            report.add("ANS-S03", target, f"{module}.{key} = ****")
    m = CMD_SECRET.search(cmd) if cmd else None
    if m:
        report.add("ANS-S03", target, f"{module} : {m.group(1).strip()}****")
    for key, value in items(task.get("environment") or {}) if isinstance(task.get("environment"), dict) else []:
        if is_secret_literal(key, value):
            report.add("ANS-S03", target, f"environment.{key} = ****")
    if isinstance(task.get("vars"), dict):
        check_vars(report, task["vars"], shown, "vars")
    if module == "debug":
        shown_var = str(args.get("var", ""))
        if is_secret_key(shown_var.split(".")[-1].split("[")[0]) or SECRET_EXPR.search(str(args.get("msg", ""))):
            report.add("ANS-S07", target, f"debug {('var=' + shown_var) if shown_var else 'msg'}")
    elif module not in ("assert", "fail", "set_fact", "include_vars", "include_tasks", "import_tasks",
                        "include_role", "import_role") and secret_args and not no_log:
        report.add("ANS-S06", target, f"{module} : {', '.join(secret_args)}")

    # ---- Exécution de commandes --------------------------------------------
    if cmd:
        if CURL_PIPE.search(cmd):
            report.add("ANS-T01", target, cmd.strip().splitlines()[0][:120])
        if DISABLE_PROTECTION_CMD.search(cmd):
            report.add("ANS-T08", target, DISABLE_PROTECTION_CMD.search(cmd).group(0))
        m = re.search(r"--(nogpgcheck|allow-unauthenticated|no-gpg-checks|trusted-host)\b", cmd)
        if m:
            report.add("ANS-T05", target, m.group(0))
        if HOSTKEY_OFF.search(cmd):
            report.add("ANS-C01", target, HOSTKEY_OFF.search(cmd).group(0))
        if module in ("shell", "raw", "win_shell"):
            unquoted = [e for e in re.findall(r"\{\{(.*?)\}\}", cmd) if "quote" not in e]
            if unquoted:
                report.add("ANS-T10", target, "{{" + unquoted[0].strip()[:60] + "}}")

    # ---- TLS, téléchargements, signatures ---------------------------------
    if is_false(args.get("validate_certs")):
        report.add("ANS-T02", target, f"{module} : validate_certs = {args.get('validate_certs')}")
    for key in ("url", "src", "repo", "baseurl", "key", "mirrorlist", "metalink"):
        v = args.get(key)
        if isinstance(v, str) and v.startswith("http://") and not re.match(r"http://(localhost|127\.)", v):
            if module == "apt_repository":
                continue  # dépôts APT signés : HTTP toléré (la signature protège)
            report.add("ANS-T03", target, f"{module}.{key} = {v[:100]}")
    if module == "get_url" and not args.get("checksum"):
        report.add("ANS-T04", target, str(args.get("url", ""))[:100])
    if is_true(args.get("disable_gpg_check")) or is_true(args.get("allow_unauthenticated")) \
            or (module == "yum_repository" and is_false(args.get("gpgcheck"))) \
            or (module == "pip" and "trusted-host" in str(args.get("extra_args", ""))):
        report.add("ANS-T05", target, module)
    if module == "git" and is_true(args.get("accept_hostkey")):
        report.add("ANS-C01", target, "git accept_hostkey: true")
    if module == "git" and HOSTKEY_OFF.search(str(args.get("ssh_opts", ""))):
        report.add("ANS-C01", target, "git ssh_opts StrictHostKeyChecking=no")

    # ---- Fichiers, sudo, SSH, protections ----------------------------------
    if module in MODE_MODULES:
        ww = world_writable(args.get("mode"))
        if ww:
            report.add("ANS-T06", target, f"mode = {ww}", "HIGH" if ww.endswith("777") else None)
    content = "\n".join(str(args.get(k, "")) for k in ("line", "content", "block", "replace"))
    if NOPASSWD_ALL.search(content):
        report.add("ANS-T07", target, NOPASSWD_ALL.search(content).group(0))
    if WEAK_SSHD.search(content):
        report.add("ANS-T09", target, WEAK_SSHD.search(content).group(1))
    if module == "selinux" and str(args.get("state", "")).lower() in ("disabled", "permissive"):
        report.add("ANS-T08", target, f"selinux state = {args.get('state')}")
    if module == "ufw" and str(args.get("state", "")).lower() == "disabled":
        report.add("ANS-T08", target, "ufw state = disabled")
    if module in ("service", "systemd", "systemd_service", "sysvinit") and \
            str(args.get("name", "")).split(".")[0] in FIREWALL_SERVICES and \
            (str(args.get("state", "")).lower() == "stopped" or is_false(args.get("enabled"))):
        report.add("ANS-T08", target, f"{args.get('name')} : state={args.get('state', '-')}, enabled={args.get('enabled', '-')}")
    if module in PACKAGE_MODULES and str(args.get("state", "")).lower() == "latest":
        report.add("ANS-T11", target, f"{module} : {str(args.get('name', args.get('pkg', '?')))[:80]}")


class _Prefixed:
    """Redirige un contrôle vers un autre (secrets dans les arguments imbriqués d'une tâche)."""

    def __init__(self, report, src: str, dst: str):
        self.report, self.src, self.dst = report, src, dst

    def add(self, cid: str, *args, **kwargs) -> None:
        self.report.add(self.dst if cid == self.src else cid, *args, **kwargs)


def check_tasks(report, tasks, shown: str, lines: list[str], no_log: bool = False) -> int:
    n = 0
    for task in tasks if isinstance(tasks, list) else []:
        if not isinstance(task, dict):
            continue
        ids = ignored_near(lines, line(task))
        r = k8s.FilteredReport(report, ids) if ids else report
        task_no_log = no_log or is_true(task.get("no_log"))
        if any(k in task for k in ("block", "rescue", "always")):
            for k in ("block", "rescue", "always"):
                n += check_tasks(r, task.get(k), shown, lines, task_no_log)
            continue
        check_task(r, task, shown, no_log)
        n += 1
    return n


def check_playbook(report, plays: list, shown: str, lines: list[str]) -> int:
    n = 0
    for play in plays:
        if not isinstance(play, dict) or "hosts" not in play:
            continue
        if str(play.get("remote_user", "")).strip() == "root":
            report.add("ANS-I01", f"{shown}:{line(play, 'remote_user')}", f"play « {play.get('name', play['hosts'])} »")
        if isinstance(play.get("vars"), dict):
            check_vars(report, play["vars"], shown, "vars")
        if isinstance(play.get("environment"), dict):
            check_vars(report, play["environment"], shown, "environment")
        no_log = is_true(play.get("no_log"))
        for section in ("pre_tasks", "tasks", "post_tasks", "handlers"):
            n += check_tasks(report, play.get(section), shown, lines, no_log)
        for role in play.get("roles") or []:
            if isinstance(role, dict):
                params = {k: v for k, v in items(role) if k not in ("role", "name", "tags", "when", "become")}
                params["__lines__"] = role.get("__lines__")
                check_vars(report, params, shown, f"roles[{role.get('role') or role.get('name')}]")
    return n


def is_playbook(data) -> bool:
    return isinstance(data, list) and any(
        isinstance(p, dict) and ("hosts" in p or any(str(k).endswith("import_playbook") for k in p)) for p in data)


# --------------------------------------------------------------------------- #
# ansible.cfg, inventaires INI, requirements.yml
# --------------------------------------------------------------------------- #
def line_of(lines: list[str], key: str) -> int:
    pat = re.compile(rf"^\s*{re.escape(key)}\s*[=:]", re.I)
    return next((i for i, ln in enumerate(lines, 1) if pat.search(ln)), 1)


def check_cfg(report, path: str, shown: str) -> None:
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    lines = text.splitlines()
    cp = configparser.ConfigParser(interpolation=None, strict=False, inline_comment_prefixes=(";", "#"),
                                   allow_no_value=True)
    try:
        cp.read_string(text)
    except configparser.Error as exc:
        report.add("ANS-C06", shown, str(exc).splitlines()[0][:160])
        return
    for section in cp.sections():
        for key, value in cp.items(section):
            value = (value or "").strip()
            target = f"{shown}:{line_of(lines, key)}"
            k = key.lower()
            if k == "host_key_checking" and is_false(value):
                report.add("ANS-C01", target, f"[{section}] host_key_checking = {value}")
            if k in ("ssh_args", "ssh_common_args", "ssh_extra_args") and HOSTKEY_OFF.search(value):
                report.add("ANS-C01", target, f"[{section}] {key} : {HOSTKEY_OFF.search(value).group(0)}")
            if k in ("vault_password_file", "vault_identity_list") and value:
                for part in value.split(","):
                    vp = part.split("@", 1)[-1].strip()
                    full = os.path.normpath(os.path.join(os.path.dirname(path), os.path.expanduser(vp)))
                    if os.path.isfile(full) and not is_script(full):
                        report.add("ANS-C02", target, f"{key} = {vp}")
            if k in ("allow_world_readable_tmpfiles", "world_readable_temp") and is_true(value):
                report.add("ANS-C03", target, f"[{section}] {key} = {value}")
            if (k == "ignore_certs" and is_true(value)) or (k == "validate_certs" and is_false(value)):
                report.add("ANS-C04", target, f"[{section}] {key} = {value}")
            if k in ("server", "url") and value.startswith("http://") and "galaxy" in section:
                report.add("ANS-D02", target, f"[{section}] {key} = {value}")
            if k == "log_path" and value:
                report.add("ANS-C05", target, f"log_path = {value}")
            if k == "remote_user" and value == "root":
                report.add("ANS-I01", target, "remote_user = root")
            if k in ("become_password", "remote_password") or CONN_PASSWORD.match(k):
                if is_secret_literal("password", value):
                    report.add("ANS-S01", target, f"[{section}] {key} = ****")


def is_script(path: str) -> bool:
    """Un script de mot de passe Vault (client) est acceptable : il ne contient pas le mot de passe."""
    try:
        with open(path, "rb") as fh:
            return fh.read(2) == b"#!"
    except OSError:
        return False


def check_ini_inventory(report, path: str, shown: str) -> None:
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()
    section = ""
    for i, raw in enumerate(lines, 1):
        ln = raw.strip()
        if not ln or ln.startswith(("#", ";")):
            continue
        m = re.match(r"^\[([^\]]+)\]", ln)
        if m:
            section = m.group(1)
            continue
        if section.endswith(":children"):
            continue
        try:
            tokens = shlex.split(ln, comments=True)
        except ValueError:
            tokens = ln.split()
        if not tokens:
            continue
        pairs = tokens if section.endswith(":vars") else tokens[1:]
        host = "" if section.endswith(":vars") else tokens[0]
        for tok in pairs:
            if "=" not in tok:
                continue
            key, _, value = tok.partition("=")
            path_label = f"[{section}] {host + ' ' if host else ''}{key}".strip()
            check_var(report, key.strip(), value, f"{shown}:{i}", path_label)


def looks_like_ini_inventory(path: str) -> bool:
    name = os.path.basename(path).lower()
    parent = os.path.basename(os.path.dirname(path)).lower()
    if name in ("ansible.cfg", ".ansible.cfg") or name.endswith((".yml", ".yaml", ".json", ".py", ".sh", ".md")):
        return False
    return name in ("hosts", "inventory", "hosts.ini", "inventory.ini") or \
        (parent in INVENTORY_DIRS and (name.endswith(".ini") or "." not in name)) or \
        (name.endswith(".ini") and ("host" in name or "inventor" in name))


def check_requirements(report, data, shown: str) -> None:
    entries = []
    if isinstance(data, list):
        entries = [("rôle", e) for e in data]
    elif isinstance(data, dict):
        entries = [("rôle", e) for e in data.get("roles") or []] + \
                  [("collection", e) for e in data.get("collections") or []]
    for kind, e in entries:
        if isinstance(e, str):
            e = {"name": e, "__line__": None}
        if not isinstance(e, dict):
            continue
        name = str(e.get("name") or e.get("src") or e.get("source") or "?")
        src = str(e.get("src") or e.get("source") or (name if "://" in name else ""))
        target = f"{shown}:{line(e)}"
        if src.startswith("http://") or "git+http://" in src:
            report.add("ANS-D02", target, f"{kind} {name} : {src[:100]}")
        version = e.get("version")
        is_git = e.get("scm") == "git" or src.startswith(("git+", "git@")) or src.endswith(".git") or e.get("type") == "git"
        if not version or str(version).strip() in ("*", "latest"):
            report.add("ANS-D01", target, f"{kind} {name} : version absente", "MEDIUM" if is_git else None)
        elif is_git and str(version) in ("main", "master", "develop", "dev", "HEAD", "trunk"):
            report.add("ANS-D01", target, f"{kind} {name} : version = {version} (branche)", "MEDIUM")
        elif re.search(r"[><*]", str(version)) and not is_git:
            report.add("ANS-D01", target, f"{kind} {name} : version = {version} (plage)")


# --------------------------------------------------------------------------- #
# Découverte des fichiers
# --------------------------------------------------------------------------- #
def scan_private_material(report, path: str, shown: str) -> None:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for i, ln in enumerate(fh, 1):
                if k8s.PRIVATE_MATERIAL.search(ln):
                    report.add("ANS-S04", f"{shown}:{i}", "motif de clé ou de jeton détecté")
    except OSError:
        pass


def is_vault_encrypted(path: str) -> bool:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(14) == "$ANSIBLE_VAULT"
    except OSError:
        return False


def classify(rel_parts: list[str], name: str) -> str | None:
    """Rôle d'un fichier YAML d'après son emplacement."""
    parts = [p.lower() for p in rel_parts]
    if "group_vars" in parts or "host_vars" in parts:
        return "vars"
    if len(parts) >= 2 and parts[-2] in ("defaults", "vars"):
        return "vars"
    if "tasks" in parts or "handlers" in parts:
        return "tasks"
    if name.lower() in ("requirements.yml", "requirements.yaml") or \
            (len(parts) >= 2 and parts[-2] in ("collections", "roles") and name.lower().startswith("requirements")):
        return "requirements"
    if "meta" in parts or "molecule" in parts:
        return None
    return "other"


def check_files(report, root: str) -> dict:
    stats = {"playbooks": 0, "tasks": 0, "files": 0}
    ansible_files: list[tuple[str, str]] = []  # fichiers reconnus comme Ansible (pour la recherche de clés)
    candidates: list[tuple[str, str]] = []     # fichiers texte des projets Ansible (files/, templates/...)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in k8s.SKIP_DIRS and d not in ("ansible_collections",))
        for f in sorted(filenames):
            path = os.path.join(dirpath, f)
            shown = k8s.rel(path, root) or f
            rel_parts = os.path.relpath(path, root).replace("\\", "/").split("/")
            low = f.lower()

            if low in VAULT_PASS_NAMES and not is_script(path):
                report.add("ANS-C02", shown, "fichier de mot de passe Vault")
                stats["files"] += 1
                continue
            if is_vault_encrypted(path):
                continue  # chiffré par Ansible Vault
            if low in ("ansible.cfg", ".ansible.cfg"):
                check_cfg(report, path, shown)
                ansible_files.append((path, shown))
                stats["files"] += 1
                continue
            if low.endswith((".yml", ".yaml")):
                kind = classify(rel_parts[:-1] + [f], f)
                if kind is None:
                    continue
                try:
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                    data = load_yaml(text)
                except yaml.YAMLError as exc:
                    if kind != "other" or re.search(r"^\s*-?\s*(hosts|import_playbook)\s*:", text, re.M):
                        report.add("ANS-C06", shown, str(exc).splitlines()[0][:160])
                    continue
                except (OSError, RecursionError):
                    continue
                lines = text.splitlines()
                if kind == "vars":
                    check_vars(report, data, shown)
                    if SECRET_FILE_NAME.search(os.path.splitext(f)[0]):
                        report.add("ANS-S05", shown, "nom de fichier de secrets, contenu en clair")
                elif kind == "tasks":
                    stats["tasks"] += check_tasks(report, data, shown, lines)
                elif kind == "requirements":
                    check_requirements(report, data, shown)
                elif is_playbook(data):
                    stats["playbooks"] += 1
                    stats["tasks"] += check_playbook(report, data, shown, lines)
                elif isinstance(data, dict) and isinstance(data.get("all"), dict) and \
                        any(k in data["all"] for k in ("hosts", "children", "vars")):
                    check_vars(report, data, shown)  # inventaire YAML
                else:
                    continue
                ansible_files.append((path, shown))
                stats["files"] += 1
                continue
            if looks_like_ini_inventory(path):
                check_ini_inventory(report, path, shown)
                ansible_files.append((path, shown))
                stats["files"] += 1
                continue
            if (low.endswith(TEXT_EXT) or "." not in f) and any(p in ("files", "templates", "group_vars", "host_vars", "roles",
                                                    *INVENTORY_DIRS) for p in rel_parts[:-1]):
                candidates.append((path, shown))

    if stats["files"]:  # projet Ansible : recherche de clés privées et jetons
        for path, shown in ansible_files + candidates:
            scan_private_material(report, path, shown)
    return stats


# --------------------------------------------------------------------------- #
# Affichage / main
# --------------------------------------------------------------------------- #
def print_catalog() -> None:
    order = [c for c, _ in CATEGORIES]
    current = None
    for cid, (sev, cat, title, _) in sorted(CATALOG.items(), key=lambda kv: (order.index(kv[1][1]), kv[0])):
        if cat != current:
            current = cat
            print(f"\n=== {k8s.CAT_LABEL[cat]} ===")
        print(f"  {cid}  {sev:<8} {title}")
    print(f"\n{len(CATALOG)} contrôles Ansible.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités Ansible (analyse statique)")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Dossier contenant des playbooks, rôles, inventaires, ansible.cfg. Répétable.")
    ap.add_argument("--min-severity", default="LOW", choices=SEVERITIES, help="Sévérité minimale affichée.")
    ap.add_argument("--fail-on", choices=SEVERITIES, help="Code retour 1 si une vulnérabilité >= ce niveau est trouvée.")
    ap.add_argument("--json", metavar="FICHIER", help="Exporter le rapport en JSON.")
    ap.add_argument("--list-checks", action="store_true", help="Afficher la liste de tous les contrôles et quitter.")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    if args.list_checks:
        print_catalog()
        return 0
    if not args.path:
        print("Erreur : indiquer au moins un --path (projet Ansible).", file=sys.stderr)
        return 2
    if yaml is None:
        print("Erreur : PyYAML est requis (pip install pyyaml).", file=sys.stderr)
        return 2

    report = k8s.Report()
    for root in args.path:
        if not os.path.exists(root):
            print(f"Erreur : chemin introuvable : {root}", file=sys.stderr)
            return 2
        print(f"[*] Projet Ansible dans {root}...", file=sys.stderr)
        st = check_files(report, root)
        print(f"    {st['files']} fichier(s) Ansible, {st['playbooks']} playbook(s), {st['tasks']} tâche(s)",
              file=sys.stderr)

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
