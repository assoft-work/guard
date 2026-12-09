#!/usr/bin/env python3
"""
travis-ci.py - Audit des vulnérabilités des pipelines Travis CI (.travis.yml, analyse statique).

Familles de contrôles (liste détaillée : python travis-ci.py --list-checks) :
  TRV-T  Déclencheurs   : donnée contrôlée par l'utilisateur ($TRAVIS_COMMIT_MESSAGE, branche de la PR...)
                          évaluée ou non protégée dans une commande, déploiement depuis toutes les branches
  TRV-S  Secrets        : secrets en clair (env, deploy, addons, notifications), clés privées, secrets affichés,
                          fichiers sensibles publiés, jeton dans une URL git
  TRV-D  Dépendances    : configuration importée non épinglée, téléchargement en HTTP, distribution en fin de vie,
                          fournisseur de déploiement en version de développement (edge)
  TRV-R  Exécution      : curl | sh, TLS désactivé, --privileged / docker.sock, analyse de sécurité non bloquante,
                          webhook en HTTP, YAML invalide
  TRV-C  Pipeline       : aucune analyse de sécurité

Fichiers analysés (--path, récursif) : .travis.yml et les YAML du dossier .travis/ (configurations importées).

Exemption : commentaire « # guard:ignore TRV-D03,TRV-R04 » sur la ligne concernée ou la ligne au-dessus.

Dépendance : PyYAML. Aucun accès à Travis CI.

Exemples :
  python travis-ci.py --path .
  python travis-ci.py --path . --fail-on HIGH
  python travis-ci.py --list-checks
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import kubernetes as k8s  # noqa: E402  (Report, affichage, motifs de secrets)

yaml = k8s.yaml
SEVERITIES, SEV_RANK = k8s.SEVERITIES, k8s.SEV_RANK

CATALOG = {
    # ---- Déclencheurs et injection ------------------------------------------
    "TRV-T01": ("HIGH", "trv-trigger", "Injection de commande : donnée contrôlée par l'utilisateur évaluée par le shell",
                "Ne jamais passer $TRAVIS_COMMIT_MESSAGE, $TRAVIS_PULL_REQUEST_BRANCH... à eval / sh -c : les "
                "utiliser comme simples variables, entre guillemets (\"$TRAVIS_BRANCH\")."),
    "TRV-T02": ("MEDIUM", "trv-trigger", "Déploiement depuis toutes les branches (on: all_branches: true)",
                "Restreindre le déploiement : on: branch: main (ou tags: true)."),
    # ---- Secrets ---------------------------------------------------------------
    "TRV-S01": ("HIGH", "trv-secret", "Secret en clair dans .travis.yml",
                "Chiffrer le secret (travis encrypt → secure:) ou le déclarer dans les paramètres du dépôt, "
                "puis le faire tourner."),
    "TRV-S02": ("CRITICAL", "trv-secret", "Clé privée ou jeton d'accès dans un fichier de configuration",
                "Retirer la clé du dépôt et la révoquer immédiatement (travis encrypt-file pour un fichier)."),
    "TRV-S03": ("MEDIUM", "trv-secret", "Secret ou environnement complet affiché dans les journaux",
                "Ne pas afficher les secrets (journaux publics pour les dépôts publics) ni l'environnement."),
    "TRV-S04": ("MEDIUM", "trv-secret", "Fichier sensible publié (artefacts, déploiement : .env, tfstate, clé...)",
                "Ne pas publier ces fichiers ; vérifier local_dir / file / paths."),
    "TRV-S05": ("LOW", "trv-secret", "Jeton inséré dans une URL git (https://$TOKEN@...)",
                "Utiliser un credential helper ou une clé de déploiement ; une erreur git peut afficher l'URL."),
    # ---- Dépendances -----------------------------------------------------------
    "TRV-D01": ("MEDIUM", "trv-dep", "Configuration importée non épinglée (import: sans @ref ou sur une branche)",
                "Épingler l'import : depot/config.yml@<sha ou tag>."),
    "TRV-D02": ("MEDIUM", "trv-dep", "Paquets ou dépôts téléchargés en HTTP",
                "Utiliser HTTPS pour les sources apt, les registres npm / pip et les téléchargements."),
    "TRV-D03": ("LOW", "trv-dep", "Distribution de l'environnement en fin de vie (dist)",
                "Passer à une distribution supportée (dist: jammy ou noble)."),
    "TRV-D04": ("LOW", "trv-dep", "Fournisseur de déploiement en version de développement (edge: true)",
                "Retirer edge: true pour utiliser la version stable du fournisseur."),
    # ---- Exécution -------------------------------------------------------------
    "TRV-R01": ("HIGH", "trv-run", "Script distant exécuté directement (curl | sh)",
                "Télécharger, vérifier la somme de contrôle ou la signature, puis exécuter."),
    "TRV-R02": ("MEDIUM", "trv-run", "Vérification TLS désactivée",
                "Retirer -k / --insecure / GIT_SSL_NO_VERIFY / NODE_TLS_REJECT_UNAUTHORIZED=0 et fournir l'AC."),
    "TRV-R03": ("HIGH", "trv-run", "Conteneur privilégié ou socket Docker de l'hôte utilisé",
                "Éviter --privileged et le montage de /var/run/docker.sock dans un conteneur."),
    "TRV-R04": ("LOW", "trv-run", "Analyse de sécurité non bloquante (allow_failures, || true)",
                "Rendre l'analyse bloquante, au moins sur la branche principale."),
    "TRV-R05": ("LOW", "trv-run", "Notification envoyée en HTTP (webhook non chiffré)",
                "Utiliser une URL https:// pour les webhooks."),
    "TRV-R06": ("INFO", "trv-run", "Fichier de configuration illisible (YAML invalide)", "Corriger la syntaxe du fichier."),
    # ---- Pipeline --------------------------------------------------------------
    "TRV-C01": ("LOW", "trv-pipeline", "Aucune analyse de sécurité dans la pipeline",
                "Ajouter une analyse (addon SonarCloud, Snyk, ou un outil comme gitleaks, trivy, semgrep, guard)."),
}

CATEGORIES = [("trv-trigger", "DÉCLENCHEURS ET INJECTION"), ("trv-secret", "SECRETS"), ("trv-dep", "DÉPENDANCES"),
              ("trv-run", "EXÉCUTION"), ("trv-pipeline", "PIPELINE")]
k8s.CATALOG.update(CATALOG)
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
        k8s.CAT_LABEL[_cat] = _label

PHASES = ("before_install", "install", "before_script", "script", "after_success", "after_failure", "after_script",
          "before_deploy", "after_deploy", "before_cache")
USER_VAR = re.compile(r"\$\{?(TRAVIS_COMMIT_MESSAGE|TRAVIS_PULL_REQUEST_BRANCH|TRAVIS_PULL_REQUEST_SLUG"
                      r"|TRAVIS_BRANCH|TRAVIS_TAG)\b\}?")
EVALUATED = re.compile(r"\beval\b|\b(ba|z|da)?sh\s+-c\b|\bsource\s+<\(")
CURL_PIPE = re.compile(r"\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+(-\S+\s+)*)?(ba|z|da|k)?sh\b|(ba)?sh\s+<\(\s*(curl|wget)"
                       r"|\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(iex|Invoke-Expression)\b",
                       re.I)
TLS_OFF = re.compile(r"\bcurl\b[^\n|;]*\s(-k|--insecure)\b|--no-check-certificate|sslVerify\s*=?\s*false"
                     r"|GIT_SSL_NO_VERIFY\s*=\s*['\"]?(1|true)|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|--trusted-host"
                     r"|strict-ssl\s+false|--tls-verify\s*=\s*false|--insecure-skip-tls-verify"
                     r"|PYTHONHTTPSVERIFY\s*=\s*0", re.I)
PRIVILEGED = re.compile(r"--privileged\b|-v\s+/var/run/docker\.sock")
CMD_SECRET = re.compile(r"(--?(password|passwd|pass|token|api[-_]?key|secret)[= ]|\b[A-Z_]*(PASSWORD|TOKEN|SECRET)[A-Z_]*=)"
                        r"['\"]?(?![$%{(])([^\s'\"]{4,})", re.I)
ECHO_SECRET = re.compile(r"\b(echo|printf)\b[^\n]*\$\{?\w*(PASSWORD|PASSWD|TOKEN|SECRET|API_?KEY)\w*", re.I)
ENV_DUMP = re.compile(r"(^|[;&|]\s*)(env|printenv|export\s+-p)\s*($|\||;|>)", re.M)
TOKEN_URL = re.compile(r"https://[^\s/@'\"]*\$\{?\w*(TOKEN|PASSWORD|KEY|PAT)\w*\}?[^\s/@'\"]*@", re.I)
HTTP_SOURCE = re.compile(r"(--index-url|--extra-index-url|-i)\s+http://|registry\s+http://|registry=http://"
                         r"|deb\s+http://(?!ppa)|apt-key\s+adv\s+--keyserver\s+hkp://|\b(curl|wget)\b[^\n]*\shttp://", re.I)
SENSITIVE_FILE = re.compile(r"(^|[/\\])\.env(\.\w+)?$|\.tfstate|tfplan|kubeconfig|\.kube([/\\]|$)|id_rsa|id_ed25519"
                            r"|\.pem$|\.key$|\.p12$|\.pfx$|\.jks$|credentials|secrets?\.(json|ya?ml|env)$|\.npmrc$"
                            r"|\.pypirc$|\.netrc$|^~?/?\.ssh", re.I)
SECURITY_TOOL = re.compile(r"\b(snyk|sonar\w*|gitleaks|trufflehog|trivy|grype|semgrep|bandit|checkov|kics|tfsec"
                           r"|osv-scanner|npm audit|pip-audit|safety|dependency-check|guard:\d)", re.I)
NOT_BLOCKING = re.compile(r"\|\|\s*(true|:|exit 0)\b|;\s*exit 0\s*$", re.M)
SECURITY_MARKERS = re.compile(r"\b(snyk|sonarcloud|sonarqube|sonar-scanner|gitleaks|trufflehog|trivy|grype|semgrep"
                              r"|bandit|checkov|kics|tfsec|osv-scanner|dependency-check|pip-audit|npm audit|safety)\b"
                              r"|\bguard:\d", re.I)
EOL_DIST = {"precise": "Ubuntu 12.04", "trusty": "Ubuntu 14.04", "xenial": "Ubuntu 16.04", "bionic": "Ubuntu 18.04"}
SECRET_DEPLOY_KEYS = re.compile(r"api_?key|password|token|secret|access_key$|private_key", re.I)
ENV_PAIR = re.compile(r"""\b([A-Za-z_]\w*)=("[^"]*"|'[^']*'|[^\s]+)""")
PLACEHOLDER = re.compile(r"change[_-]?(me|it|this)|replace[_-]?me|example|xxxx|todo|^<.*>$", re.I)
IGNORE_COMMENT = re.compile(r"guard:ignore[=: ]\s*([A-Z0-9 ,\-]+)", re.I)


# --------------------------------------------------------------------------- #
# Lecture YAML avec numéros de ligne
# --------------------------------------------------------------------------- #
if yaml is not None:
    class LineLoader(yaml.SafeLoader):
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

    LineLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def items(d):
    return ((k, v) for k, v in d.items() if not str(k).startswith("__")) if isinstance(d, dict) else iter(())


def line(d, key=None) -> int:
    if not isinstance(d, dict):
        return 1
    if key is not None:
        return (d.get("__lines__") or {}).get(key, d.get("__line__", 1))
    return d.get("__line__", 1)


def as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def is_true(v) -> bool:
    return v is True or (isinstance(v, str) and v.strip().lower() in ("true", "yes", "1", "on"))


class FileReport:
    """Résultats d'un fichier : cible « fichier:ligne », exemptions par commentaire guard:ignore."""

    def __init__(self, report, shown: str, lines: list[str]):
        self.report, self.shown, self.lines = report, shown, lines

    def add(self, cid: str, ln: int | None, detail: str = "", severity: str | None = None, label: str = "") -> None:
        if ln:
            for i in (ln - 2, ln - 1):
                if 0 <= i < len(self.lines):
                    m = IGNORE_COMMENT.search(self.lines[i])
                    if m and cid in {c.strip().upper() for c in m.group(1).split(",")}:
                        return
        target = f"{self.shown}:{ln}" if ln else self.shown
        self.report.add(cid, f"{target} {label}".strip(), detail, severity)

    def find(self, needle: str, start: int) -> int:
        """Ligne d'un extrait (start : ligne de la clé qui le contient)."""
        needle = needle.strip()[:60]
        for i in range(max(start - 1, 0), min(start + 400, len(self.lines))):
            if needle and needle in self.lines[i]:
                return i + 1
        return start


# --------------------------------------------------------------------------- #
# Contrôles
# --------------------------------------------------------------------------- #
def secret_literal(key, value) -> bool:
    if isinstance(value, bool) or value is None or isinstance(value, (dict, list)):
        return False  # {secure: ...} : valeur chiffrée
    v = str(value).strip().strip("\"'")
    if len(v) < 4 or v.startswith(("$", "{{")):
        return False
    if re.search(r"(_id|id|_name|name|_ref|_file|_path|_url|_user|_username|_region|bucket)$", str(key), re.I):
        return False
    return k8s.is_secret_value(str(key), v)


def report_secret(fr: FileReport, ln, key: str, value, label: str = "") -> None:
    if PLACEHOLDER.search(str(value)):
        fr.add("TRV-S01", ln, f"{key} = **** (valeur d'exemple à remplacer)", "LOW", label=label)
    else:
        fr.add("TRV-S01", ln, f"{key} = ****", label=label)


def check_env(fr: FileReport, env, start: int, label: str) -> None:
    """env: chaîne, liste de « A=b C=d » / {secure: ...}, ou {global: [...], jobs: [...], matrix: [...]}."""
    if isinstance(env, dict) and not ("secure" in env):
        for key in ("global", "jobs", "matrix"):
            if key in env:
                check_env(fr, env[key], line(env, key), label)
        return
    for entry in as_list(env):
        if not isinstance(entry, str):
            continue
        ln = fr.find(entry, start)
        for m in ENV_PAIR.finditer(entry):
            k, v = m.group(1), m.group(2)
            if secret_literal(k, v):
                report_secret(fr, ln, k, v, label)
            if TLS_OFF.search(f"{k}={v}"):
                fr.add("TRV-R02", ln, f"{k}={v}", label=label)


def check_command(fr: FileReport, text: str, ln: int, label: str) -> None:
    if not isinstance(text, str) or not text.strip():
        return

    def at(m):
        return fr.find(m.group(0), ln)

    for row in text.splitlines():
        if USER_VAR.search(row) and EVALUATED.search(row):
            branch_only = all(x.group(1) in ("TRAVIS_BRANCH", "TRAVIS_TAG") for x in USER_VAR.finditer(row))
            fr.add("TRV-T01", fr.find(row, ln), row.strip()[:90], "MEDIUM" if branch_only else None, label=label)
    for regex, cid in ((CURL_PIPE, "TRV-R01"), (TLS_OFF, "TRV-R02"), (PRIVILEGED, "TRV-R03"), (HTTP_SOURCE, "TRV-D02"),
                       (TOKEN_URL, "TRV-S05")):
        m = regex.search(text)
        if m:
            fr.add(cid, at(m), m.group(0).strip()[:100], label=label)
    m = CMD_SECRET.search(text)
    if m:
        fr.add("TRV-S01", at(m), f"{m.group(1).strip()}****", label=label)
    shown = [x for x in text.splitlines() if ECHO_SECRET.search(x) and not re.search(r"\|(?!\|)|>", x)]
    if shown:
        fr.add("TRV-S03", fr.find(shown[0], ln), ECHO_SECRET.search(shown[0]).group(0)[:80], label=label)
    elif ENV_DUMP.search(text):
        fr.add("TRV-S03", fr.find(ENV_DUMP.search(text).group(0), ln),
               "environnement complet affiché (env / printenv)", "LOW", label=label)
    for row in text.splitlines():
        if SECURITY_TOOL.search(row) and NOT_BLOCKING.search(row):
            fr.add("TRV-R04", fr.find(row, ln), row.strip()[:90], label=label)
            break


def check_deploy(fr: FileReport, deploy, label: str) -> None:
    for dep in as_list(deploy):
        if not isinstance(dep, dict):
            continue
        provider = str(dep.get("provider", "?"))
        dlabel = f"{label} deploy {provider}".strip()
        for k, v in items(dep):
            if SECRET_DEPLOY_KEYS.search(str(k)) and secret_literal(k, v):
                report_secret(fr, line(dep, k), f"deploy.{k}", v, dlabel)
            elif isinstance(v, dict) and SECRET_DEPLOY_KEYS.search(str(k)):  # api_key: {secure: ...} ou par branche
                for bk, bv in items(v):
                    if bk != "secure" and secret_literal(k, bv):
                        report_secret(fr, line(v, bk), f"deploy.{k}.{bk}", bv, dlabel)
        on_key = "on" if "on" in dep else True  # YAML 1.1 : la clé « on » est lue comme le booléen True
        on = dep.get(on_key) if isinstance(dep.get(on_key), dict) else {}
        if is_true(on.get("all_branches")) and not is_true(on.get("tags")):
            fr.add("TRV-T02", line(dep, on_key), f"provider: {provider}", label=dlabel)
        if is_true(dep.get("edge")) or isinstance(dep.get("edge"), dict):
            fr.add("TRV-D04", line(dep, "edge"), f"provider: {provider}", label=dlabel)
        for key in ("local_dir", "file", "local-dir", "glob"):
            for f in as_list(dep.get(key)):
                if isinstance(f, str) and SENSITIVE_FILE.search(f.strip()):
                    fr.add("TRV-S04", line(dep, key), f"{key}: {f}", label=dlabel)


def check_job(fr: FileReport, node: dict, label: str) -> None:
    """Racine du fichier ou entrée de jobs.include : env, phases, deploy, addons."""
    if "env" in node:
        check_env(fr, node["env"], line(node, "env"), label)
    for phase in PHASES:
        start = line(node, phase)
        for cmd in as_list(node.get(phase)):
            if isinstance(cmd, str):
                check_command(fr, cmd, fr.find(cmd.splitlines()[0] if cmd.strip() else cmd, start), label)
    if "deploy" in node:
        check_deploy(fr, node["deploy"], label)
    addons = node.get("addons") if isinstance(node.get("addons"), dict) else {}
    for name, cfg in items(addons):
        for k, v in items(cfg):
            if SECRET_DEPLOY_KEYS.search(str(k)) and secret_literal(k, v):
                report_secret(fr, line(cfg, k), f"addons.{name}.{k}", v, label)
        if name == "artifacts" and isinstance(cfg, dict):
            for p in as_list(cfg.get("paths")):
                if isinstance(p, str) and SENSITIVE_FILE.search(p.strip()):
                    fr.add("TRV-S04", fr.find(p, line(cfg, "paths")), f"artifacts: {p}", label=label)
        if name == "apt" and isinstance(cfg, dict):
            for src in as_list(cfg.get("sources")):
                text = json.dumps(clean(src))
                if re.search(r"deb\s+http://|key_url\"?:\s*\"http://", text):
                    fr.add("TRV-D02", line(cfg, "sources"), text[:100], label=label)


def clean(node):
    if isinstance(node, dict):
        return {str(k): clean(v) for k, v in items(node)}
    if isinstance(node, list):
        return [clean(v) for v in node]
    return node


def check_notifications(fr: FileReport, notif) -> None:
    for channel, cfg in items(notif):
        values = []
        if isinstance(cfg, (str, list)):
            values = [(v, line(notif, channel)) for v in as_list(cfg)]
        elif isinstance(cfg, dict):
            for k, v in items(cfg):
                if k in ("rooms", "urls", "url"):
                    values += [(x, line(cfg, k)) for x in as_list(v)]
        for v, ln in values:
            if not isinstance(v, str):
                continue
            if channel == "webhooks" and v.strip().startswith("http://"):
                fr.add("TRV-R05", fr.find(v, ln), v[:80])
            elif channel in ("slack", "hipchat", "flowdock", "campfire") and re.match(r"^[\w.-]+:\w{8,}", v.strip()):
                fr.add("TRV-S01", fr.find(v, ln), f"notifications.{channel} = {v.split(':')[0]}:****")
            elif channel == "webhooks" and re.search(r"[?&](token|key|secret)=\w{8,}", v, re.I):
                fr.add("TRV-S01", fr.find(v, ln), "notifications.webhooks : jeton dans l'URL")


def check_config(fr: FileReport, doc: dict) -> None:
    check_job(fr, doc, "")
    jobs = doc.get("jobs") or doc.get("matrix")
    jobs = jobs if isinstance(jobs, dict) else {"include": jobs} if isinstance(jobs, list) else {}
    allowed = as_list(jobs.get("allow_failures"))
    for i, job in enumerate(as_list(jobs.get("include"))):
        if not isinstance(job, dict):
            continue
        name = str(job.get("name") or job.get("stage") or f"#{i + 1}")
        check_job(fr, job, f"job « {name[:50]} »")
        text = json.dumps(clean(job))
        if SECURITY_TOOL.search(text) and any(
                isinstance(a, dict) and any(str(job.get(k)) == str(v) for k, v in items(a)) for a in allowed):
            fr.add("TRV-R04", line(job), f"job « {name} » dans allow_failures")
    dist = str(doc.get("dist", "")).strip().lower()
    if dist in EOL_DIST:
        fr.add("TRV-D03", line(doc, "dist"), f"dist: {dist} ({EOL_DIST[dist]}, fin de vie)")
    for imp in as_list(doc.get("import")):
        src = imp.get("source") if isinstance(imp, dict) else imp
        if not isinstance(src, str):
            continue
        ln = line(imp, "source") if isinstance(imp, dict) else fr.find(src, line(doc, "import"))
        if ":" not in src.split("@")[0]:
            continue  # fichier du même dépôt (chemin sans « dépôt: ») : versionné avec lui
        ref = src.split("@", 1)[1] if "@" in src else ""
        if not ref:
            fr.add("TRV-D01", ln, f"{src} (branche par défaut)")
        elif not re.fullmatch(r"[0-9a-f]{40}|v?\d+(\.\d+)*", ref):
            fr.add("TRV-D01", ln, f"{src} (branche)")
    check_notifications(fr, doc.get("notifications"))


# --------------------------------------------------------------------------- #
# Découverte des fichiers
# --------------------------------------------------------------------------- #
TRAVIS_KEYS = {"language", "script", "install", "before_install", "env", "deploy", "jobs", "matrix", "import", "dist",
               "os", "addons", "services", "before_script", "after_success"}


def check_files(report, root: str) -> dict:
    stats = {"configs": 0}
    root_dir = root if os.path.isdir(root) else os.path.dirname(root)
    paths = [root] if os.path.isfile(root) else []
    for dirpath, dirnames, filenames in os.walk(root_dir) if not paths else ():
        dirnames[:] = sorted(d for d in dirnames if d not in k8s.SKIP_DIRS and d not in (".github", ".gitlab"))
        paths += [os.path.join(dirpath, f) for f in sorted(filenames) if f.lower().endswith((".yml", ".yaml"))]
    for path in paths:
        parts = os.path.relpath(path, root_dir).replace("\\", "/").lower().split("/")
        main = parts[-1] == ".travis.yml"
        if not main and ".travis" not in parts[:-1]:
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        shown = k8s.rel(path, root) or os.path.basename(path)
        fr = FileReport(report, shown, text.splitlines())
        try:
            doc = yaml.load(text, Loader=LineLoader)  # noqa: S506 (SafeLoader + numéros de ligne)
        except yaml.YAMLError as exc:
            fr.add("TRV-R06", None, str(exc).splitlines()[0][:160])
            continue
        if not isinstance(doc, dict) or not ({str(k) for k, _ in items(doc)} & TRAVIS_KEYS):
            continue
        stats["configs"] += 1
        check_config(fr, doc)
        for i, ln_text in enumerate(text.splitlines(), 1):
            if k8s.PRIVATE_MATERIAL.search(ln_text):
                fr.add("TRV-S02", i, "motif de clé ou de jeton détecté")
        if main and not SECURITY_MARKERS.search(text):
            report.add("TRV-C01", shown, "ni analyse de code, ni détection de secrets, ni analyse des dépendances")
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
    print(f"\n{len(CATALOG)} contrôles Travis CI.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités des pipelines Travis CI (analyse statique)")
    ap.add_argument("--path", action="append", metavar="CHEMIN", help="Dépôt contenant .travis.yml. Répétable.")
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
        print("Erreur : indiquer au moins un --path (dépôt contenant .travis.yml).", file=sys.stderr)
        return 2
    if yaml is None:
        print("Erreur : PyYAML est requis (pip install pyyaml).", file=sys.stderr)
        return 2

    report = k8s.Report()
    for root in args.path:
        if not os.path.exists(root):
            print(f"Erreur : chemin introuvable : {root}", file=sys.stderr)
            return 2
        print(f"[*] Configurations Travis CI dans {root}...", file=sys.stderr)
        st = check_files(report, root)
        print(f"    {st['configs']} fichier(s) de configuration analysé(s)", file=sys.stderr)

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
