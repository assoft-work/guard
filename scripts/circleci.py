#!/usr/bin/env python3
"""
circleci.py - Audit des vulnérabilités des pipelines CircleCI (.circleci/config.yml, analyse statique).

Familles de contrôles (liste détaillée : python circleci.py --list-checks) :
  CCI-T  Déclencheurs   : donnée contrôlée par l'utilisateur (<< pipeline.git.branch >>, message de commit...)
                          insérée dans une commande, paramètre libre << parameters.x >> dans une commande,
                          déploiement non restreint à la branche principale ni soumis à approbation
  CCI-S  Secrets        : secrets en clair, clés privées, secrets affichés, fichiers sensibles en artefact
  CCI-P  Clés/contextes : add_ssh_keys sans empreinte, contexte (secrets partagés) sans filtre de branche
  CCI-D  Dépendances    : orbs non épinglés (volatile, dev:, sans version), images non épinglées
  CCI-R  Exécution      : runner auto-hébergé, curl | sh, TLS désactivé, --privileged / docker.sock,
                          analyse de sécurité non bloquante (|| true)
  CCI-C  Pipeline       : aucune analyse de sécurité

Fichiers analysés (--path, récursif) : YAML du dossier .circleci/ (config.yml, configurations dynamiques) et
tout YAML ayant la structure d'une configuration CircleCI (version + jobs / workflows / orbs).

Exemption : commentaire « # guard:ignore CCI-D02,CCI-R01 » sur la ligne concernée ou la ligne au-dessus.

Dépendance : PyYAML. Aucun accès à CircleCI.

Exemples :
  python circleci.py --path .
  python circleci.py --path . --fail-on HIGH
  python circleci.py --list-checks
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
    "CCI-T01": ("HIGH", "cci-trigger", "Injection de commande : donnée contrôlée par l'utilisateur insérée par << >>",
                "Passer la valeur par environment: puis l'utiliser entre guillemets (\"$BRANCHE\") : << ... >> est "
                "remplacé dans le texte de la commande avant son exécution."),
    "CCI-T02": ("MEDIUM", "cci-trigger", "Paramètre libre inséré dans une commande (<< parameters.x >>)",
                "Utiliser un paramètre de type enum / boolean / integer, ou le passer par environment:."),
    "CCI-T03": ("MEDIUM", "cci-trigger", "Déploiement non restreint à la branche principale ni soumis à approbation",
                "filters: branches: only: main (ou tags uniquement) et un job type: approval avant le déploiement."),
    # ---- Secrets ---------------------------------------------------------------
    "CCI-S01": ("HIGH", "cci-secret", "Secret en clair dans la configuration",
                "Stocker le secret dans les variables du projet ou un contexte, puis le faire tourner."),
    "CCI-S02": ("CRITICAL", "cci-secret", "Clé privée ou jeton d'accès dans un fichier de configuration",
                "Retirer la clé du dépôt et la révoquer immédiatement."),
    "CCI-S03": ("MEDIUM", "cci-secret", "Secret ou environnement complet affiché dans les journaux",
                "Ne pas afficher les secrets (le masquage ne couvre pas les valeurs transformées) ni "
                "l'environnement (env, printenv)."),
    "CCI-S04": ("MEDIUM", "cci-secret", "Fichier sensible stocké en artefact (.env, tfstate, kubeconfig, clé...)",
                "Ne pas stocker ces fichiers : les artefacts sont lisibles par tous ceux qui voient le projet."),
    # ---- Clés et contextes ---------------------------------------------------
    "CCI-P01": ("LOW", "cci-keys", "add_ssh_keys sans empreinte : toutes les clés SSH du projet sont ajoutées",
                "Limiter aux clés nécessaires : add_ssh_keys: fingerprints: [\"SHA256:...\"]."),
    "CCI-P02": ("LOW", "cci-keys", "Contexte (secrets partagés) utilisé sans filtre de branche",
                "Restreindre le job (filters: branches: only) et le contexte (groupes de sécurité, "
                "restrictions par projet ou par expression)."),
    # ---- Dépendances -----------------------------------------------------------
    "CCI-D01": ("MEDIUM", "cci-dep", "Orb non épinglé (volatile, dev:, sans version ou version partielle)",
                "Épingler une version complète (namespace/orb@1.2.3) et limiter les orbs tiers non certifiés."),
    "CCI-D02": ("MEDIUM", "cci-dep", "Image non épinglée (latest, sans tag ou tag flottant current / edge)",
                "Épingler une version précise, idéalement par digest (@sha256:...)."),
    # ---- Exécution -------------------------------------------------------------
    "CCI-R01": ("LOW", "cci-run", "Runner auto-hébergé sans filtre de branche",
                "Ne pas exécuter le code des forks / PR sur un runner auto-hébergé ; filtrer les branches."),
    "CCI-R02": ("HIGH", "cci-run", "Script distant exécuté directement (curl | sh)",
                "Télécharger, vérifier la somme de contrôle ou la signature, puis exécuter."),
    "CCI-R03": ("MEDIUM", "cci-run", "Vérification TLS désactivée",
                "Retirer -k / --insecure / GIT_SSL_NO_VERIFY / NODE_TLS_REJECT_UNAUTHORIZED=0 et fournir l'AC."),
    "CCI-R04": ("HIGH", "cci-run", "Conteneur privilégié ou socket Docker de l'hôte utilisé",
                "Éviter --privileged et /var/run/docker.sock (préférer setup_remote_docker)."),
    "CCI-R05": ("LOW", "cci-run", "Analyse de sécurité non bloquante (|| true, exit 0)",
                "Rendre l'analyse bloquante, au moins sur la branche principale."),
    "CCI-R06": ("INFO", "cci-run", "Fichier de configuration illisible (YAML invalide)", "Corriger la syntaxe du fichier."),
    # ---- Pipeline --------------------------------------------------------------
    "CCI-C01": ("LOW", "cci-pipeline", "Aucune analyse de sécurité dans la pipeline",
                "Ajouter une analyse (orb Snyk, SonarCloud, ou un outil comme gitleaks, trivy, semgrep, guard)."),
}

CATEGORIES = [("cci-trigger", "DÉCLENCHEURS ET INJECTION"), ("cci-secret", "SECRETS"),
              ("cci-keys", "CLÉS ET CONTEXTES"), ("cci-dep", "DÉPENDANCES"), ("cci-run", "EXÉCUTION"),
              ("cci-pipeline", "PIPELINE")]
k8s.CATALOG.update(CATALOG)
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
        k8s.CAT_LABEL[_cat] = _label

USER_DATA = re.compile(r"<<\s*pipeline\.(git\.(branch|tag)|trigger_parameters\.[\w.]+)\s*>>")
USER_TEXT = re.compile(r"commit|message|title|body|subject|author", re.I)
PARAM_REF = re.compile(r"<<\s*(pipeline\.)?parameters\.([\w-]+)\s*>>")
CURL_PIPE = re.compile(r"\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+(-\S+\s+)*)?(ba|z|da|k)?sh\b|(ba)?sh\s+<\(\s*(curl|wget)"
                       r"|\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(iex|Invoke-Expression)\b",
                       re.I)
TLS_OFF = re.compile(r"\bcurl\b[^\n|;]*\s(-k|--insecure)\b|--no-check-certificate|sslVerify\s*=?\s*false"
                     r"|GIT_SSL_NO_VERIFY\s*=\s*['\"]?(1|true)|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|--trusted-host"
                     r"|strict-ssl\s+false|--tls-verify\s*=\s*false|--insecure-skip-tls-verify|-SkipCertificateCheck"
                     r"|PYTHONHTTPSVERIFY\s*=\s*0", re.I)
PRIVILEGED = re.compile(r"--privileged\b|/var/run/docker\.sock")
CMD_SECRET = re.compile(r"(--?(password|passwd|pass|token|api[-_]?key|secret)[= ]|\b[A-Z_]*(PASSWORD|TOKEN|SECRET)[A-Z_]*=)"
                        r"['\"]?(?![$%{(<])([^\s'\"]{4,})", re.I)
ECHO_SECRET = re.compile(r"\b(echo|printf|Write-Host)\b[^\n]*\$\{?\w*(PASSWORD|PASSWD|TOKEN|SECRET|API_?KEY)\w*", re.I)
ENV_DUMP = re.compile(r"(^|[;&|]\s*)(env|printenv|export\s+-p|set)\s*($|\||;|>)", re.M)
SENSITIVE_FILE = re.compile(r"(^|[/\\])\.env(\.\w+)?$|\.tfstate|tfplan|kubeconfig|\.kube([/\\]|$)|id_rsa|id_ed25519"
                            r"|\.pem$|\.key$|\.p12$|\.pfx$|\.jks$|credentials|secrets?\.(json|ya?ml|env)$|\.npmrc$"
                            r"|\.pypirc$|\.netrc$|^~?/?\.ssh", re.I)
SECURITY_TOOL = re.compile(r"\b(snyk|sonar\w*|gitleaks|trufflehog|trivy|grype|semgrep|bandit|checkov|kics|tfsec"
                           r"|osv-scanner|npm audit|pip-audit|safety|dependency-check|guard:\d)", re.I)
NOT_BLOCKING = re.compile(r"\|\|\s*(true|:|exit 0)\b|;\s*exit 0\s*$", re.M)
SECURITY_MARKERS = re.compile(r"\b(snyk|sonarcloud|sonarqube|sonar-scanner|gitleaks|trufflehog|trivy|grype|semgrep"
                              r"|bandit|checkov|kics|tfsec|osv-scanner|dependency-check|anchore|pip-audit|npm audit)\b"
                              r"|\bguard:\d", re.I)
DEPLOY_JOB = re.compile(r"deploy|release|publish|prod|promote|rollout", re.I)
PROD = re.compile(r"\b(prod|production|prd|live|release)\b", re.I)
MAIN_BRANCH = re.compile(r"^(main|master|release.*|/\^?\(?(main|master|release)\b.*/)$")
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
        """Ligne d'un extrait dans un bloc de commande (start : ligne de la clé)."""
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
        return False
    v = str(value).strip()
    if len(v) < 4 or v.startswith(("$", "<<", "{{")):
        return False
    if re.search(r"(_id|id|_name|name|_ref|_file|_path|_url|_user|_username|context)$", str(key), re.I):
        return False
    return k8s.is_secret_value(str(key), v)


def report_secret(fr: FileReport, ln, key: str, value, label: str) -> None:
    if PLACEHOLDER.search(str(value)):
        fr.add("CCI-S01", ln, f"{key} = **** (valeur d'exemple à remplacer)", "LOW", label=label)
    else:
        fr.add("CCI-S01", ln, f"{key} = ****", label=label)


def check_env(fr: FileReport, env, label: str) -> None:
    for k, v in items(env):
        if secret_literal(k, v):
            report_secret(fr, line(env, k), f"environment.{k}", v, label)
        if str(k).upper() in ("GIT_SSL_NO_VERIFY", "NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY") \
                and str(v).strip().lower() in (("0",) if k.upper() != "GIT_SSL_NO_VERIFY" else ("1", "true")):
            fr.add("CCI-R03", line(env, k), f"{k}: {v}", label=label)
    for row in env if isinstance(env, list) else []:  # forme liste « - NOM=valeur »
        if isinstance(row, str) and "=" in row:
            k, v = row.split("=", 1)
            if secret_literal(k, v):
                report_secret(fr, None, f"environment.{k}", v, label)


def free_params_of(params) -> set[str]:
    """Paramètres de type string (sans liste de valeurs autorisées)."""
    return {str(k) for k, p in items(params)
            if isinstance(p, dict) and str(p.get("type", "string")).lower() == "string"}


def check_command(fr: FileReport, text, ln: int, label: str, free: set[str], pipeline_free: set[str]) -> None:
    if not isinstance(text, str) or not text.strip():
        return

    def at(m):
        return fr.find(m.group(0), ln)

    for m in USER_DATA.finditer(text):
        fr.add("CCI-T01", at(m), m.group(0), None if USER_TEXT.search(m.group(0)) else "MEDIUM", label=label)
    for m in PARAM_REF.finditer(text):
        if (m.group(2) in pipeline_free) if m.group(1) else (m.group(2) in free):
            fr.add("CCI-T02", at(m), m.group(0) + (" (déclenchable par l'API)" if m.group(1) else ""), label=label)
    for regex, cid in ((CURL_PIPE, "CCI-R02"), (TLS_OFF, "CCI-R03"), (PRIVILEGED, "CCI-R04")):
        m = regex.search(text)
        if m:
            fr.add(cid, at(m), m.group(0).strip()[:100], label=label)
    m = CMD_SECRET.search(text)
    if m:
        fr.add("CCI-S01", at(m), f"{m.group(1).strip()}****", label=label)
    shown = [x for x in text.splitlines() if ECHO_SECRET.search(x) and not re.search(r"\|(?!\|)|>", x)]
    if shown:
        fr.add("CCI-S03", fr.find(shown[0], ln), ECHO_SECRET.search(shown[0]).group(0)[:80], label=label)
    elif ENV_DUMP.search(text):
        fr.add("CCI-S03", fr.find(ENV_DUMP.search(text).group(0), ln),
               "environnement complet affiché (env / printenv)", "LOW", label=label)
    for row in text.splitlines():
        if SECURITY_TOOL.search(row) and NOT_BLOCKING.search(row):
            fr.add("CCI-R05", fr.find(row, ln), row.strip()[:90], label=label)
            break


def image_issue(ref: str) -> str | None:
    ref = ref.strip()
    if not ref or "$" in ref or "<<" in ref or "@sha256:" in ref:
        return None
    last = ref.split("/")[-1]
    if ":" not in last or last.endswith(":latest"):
        return "MEDIUM"
    return None if re.search(r"\d", last.rsplit(":", 1)[1]) else "LOW"


def check_executor(fr: FileReport, node: dict, label: str) -> None:
    """docker / machine / resource_class / environment d'un job ou d'un executor."""
    for img in as_list(node.get("docker")):
        if not isinstance(img, dict):
            continue
        ref = img.get("image")
        if isinstance(ref, str):
            sev = image_issue(ref)
            if sev:
                fr.add("CCI-D02", line(img, "image"), ref[:100] + (" (tag flottant)" if sev == "LOW" else ""),
                       sev, label=label)
        auth = img.get("auth")
        if isinstance(auth, dict) and secret_literal("password", auth.get("password")):
            report_secret(fr, line(auth, "password"), "docker.auth.password", auth.get("password"), label)
        check_env(fr, img.get("environment"), label)
    machine = node.get("machine")
    if machine is True:
        fr.add("CCI-D02", line(node, "machine"), "machine: true (image par défaut, non épinglée)", "LOW", label=label)
    elif isinstance(machine, dict) and isinstance(machine.get("image"), str):
        ref = machine["image"]
        if "<<" not in ref and re.search(r":(current|default|edge|stable)$|^default$", ref):
            fr.add("CCI-D02", line(machine, "image"), f"{ref} (image machine flottante)", "LOW", label=label)
    check_env(fr, node.get("environment"), label)


def step_parts(step):
    """(nom de la commande, paramètres) d'une étape : « checkout » ou {run: ...}."""
    if isinstance(step, str):
        return step, None
    if isinstance(step, dict):
        for k, v in items(step):
            return str(k), v
    return "", None


def check_steps(fr: FileReport, steps, label: str, free: set[str], pipeline_free: set[str], start: int = 1) -> None:
    for step in as_list(steps):
        name, body = step_parts(step)
        if name in ("when", "unless") and isinstance(body, dict):
            check_steps(fr, body.get("steps"), label, free, pipeline_free, line(body, "steps"))
            continue
        if name == "run":
            if isinstance(body, str):
                check_command(fr, body, line(step, "run"), label, free, pipeline_free)
            elif isinstance(body, dict):
                slabel = f"{label} étape « {str(body.get('name') or 'run')[:50]} »".strip()
                check_command(fr, body.get("command"), line(body, "command"), slabel, free, pipeline_free)
                check_env(fr, body.get("environment"), slabel)
        elif name == "add_ssh_keys" and not (isinstance(body, dict) and body.get("fingerprints")):
            fr.add("CCI-P01", line(step) if isinstance(step, dict) else fr.find("add_ssh_keys", start), label=label)
        elif name == "store_artifacts" and isinstance(body, dict):
            path = str(body.get("path") or "").strip()
            if SENSITIVE_FILE.search(path):
                fr.add("CCI-S04", line(body, "path"), path[:80], label=label)
        elif name == "setup_remote_docker" or not isinstance(body, dict):
            continue
        else:  # commande d'orb ou commande réutilisable : paramètres littéraux
            for k, v in items(body):
                if secret_literal(k, v):
                    report_secret(fr, line(body, k), f"{name}.{k}", v, label)


def check_orbs(fr: FileReport, orbs) -> None:
    for name, ref in items(orbs):
        if not isinstance(ref, str) or "<<" in ref:
            continue  # orb défini en ligne
        ln = line(orbs, name)
        if "@" not in ref:
            fr.add("CCI-D01", ln, f"{name}: {ref} (sans version)")
            continue
        version = ref.split("@", 1)[1]
        if version.startswith("dev:"):
            fr.add("CCI-D01", ln, f"{name}: {ref} (version de développement modifiable)", "HIGH")
        elif version == "volatile":
            fr.add("CCI-D01", ln, f"{name}: {ref} (dernière version publiée)")
        elif not re.fullmatch(r"\d+\.\d+\.\d+", version):
            fr.add("CCI-D01", ln, f"{name}: {ref} (version partielle)", "LOW")


def branch_restricted(entry: dict, workflow: dict) -> bool:
    filters = entry.get("filters") if isinstance(entry.get("filters"), dict) else {}
    branches = filters.get("branches") if isinstance(filters.get("branches"), dict) else {}
    only = [str(b) for b in as_list(branches.get("only"))]
    if only and all(MAIN_BRANCH.match(b) for b in only):
        return True
    if any(str(b) in ("/.*/", "/.+/") for b in as_list(branches.get("ignore"))):
        return True  # tags uniquement
    cond = json.dumps(clean(workflow.get("when"))) if workflow.get("when") is not None else ""
    return bool(re.search(r"pipeline\.git\.(branch|tag)", cond))


def clean(node):
    if isinstance(node, dict):
        return {str(k): clean(v) for k, v in items(node)}
    if isinstance(node, list):
        return [clean(v) for v in node]
    return node


def check_workflows(fr: FileReport, workflows, jobs: dict) -> None:
    runners = {n for n, j in items(jobs) if isinstance(j, dict) and "/" in str(j.get("resource_class", ""))}
    for wname, wf in items(workflows):
        if not isinstance(wf, dict):
            continue
        entries = []
        for e in as_list(wf.get("jobs")):
            jname, body = step_parts(e)
            entries.append((jname, body if isinstance(body, dict) else {}, e))
        approval = {str(b.get("name") or j) for j, b, _ in entries if b.get("type") == "approval"}
        for jname, body, raw in entries:
            if body.get("type") == "approval":
                continue
            shown = str(body.get("name") or jname)
            ln = line(raw) if isinstance(raw, dict) else fr.find(f"- {jname}", line(wf, "jobs"))
            restricted = branch_restricted(body, wf)
            approved = bool(set(map(str, as_list(body.get("requires")))) & approval)
            label = f"workflow {wname} job {shown}"
            contexts = [str(c) for c in as_list(body.get("context"))]
            deploy = DEPLOY_JOB.search(f"{jname} {shown}") or any(PROD.search(c) for c in contexts)
            if deploy and not restricted and not approved:
                fr.add("CCI-T03", ln, "ni filtre sur la branche principale, ni job d'approbation", label=label)
            elif contexts and not restricted:
                prod = any(PROD.search(c) for c in contexts)
                fr.add("CCI-P02", line(body, "context"), "context: " + ", ".join(contexts),
                       "MEDIUM" if prod else None, label=label)
            if jname in runners and not restricted:
                fr.add("CCI-R01", ln, f"resource_class: {jobs[jname].get('resource_class')}", label=label)


def check_config(fr: FileReport, doc: dict) -> None:
    pipeline_free = free_params_of(doc.get("parameters"))
    check_orbs(fr, doc.get("orbs"))
    for ename, ex in items(doc.get("executors")):
        if isinstance(ex, dict):
            check_executor(fr, ex, f"executor {ename}")
    for cname, cmd in items(doc.get("commands")):
        if isinstance(cmd, dict):
            check_steps(fr, cmd.get("steps"), f"command {cname}", free_params_of(cmd.get("parameters")),
                        pipeline_free, line(cmd, "steps"))
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
    for jname, job in items(jobs):
        if isinstance(job, dict):
            check_executor(fr, job, f"job {jname}")
            check_steps(fr, job.get("steps"), f"job {jname}", free_params_of(job.get("parameters")), pipeline_free,
                        line(job, "steps"))
    check_workflows(fr, doc.get("workflows"), jobs)


# --------------------------------------------------------------------------- #
# Découverte des fichiers
# --------------------------------------------------------------------------- #
def looks_like_config(doc, in_circleci_dir: bool) -> bool:
    if not isinstance(doc, dict):
        return False
    keys = {str(k) for k, _ in items(doc)}
    if "on" in keys or True in doc or "apiVersion" in keys or "stages" in keys or "trigger" in keys:
        return False
    if in_circleci_dir:
        return bool(keys & {"jobs", "workflows", "orbs", "commands", "executors"})
    return "version" in keys and bool(keys & {"workflows", "orbs"}) or (
        "version" in keys and isinstance(doc.get("jobs"), dict)
        and any(isinstance(j, dict) and ({"docker", "machine", "macos", "executor"} & set(j))
                for _, j in items(doc["jobs"])))


def check_files(report, root: str) -> dict:
    stats = {"configs": 0}
    root_dir = root if os.path.isdir(root) else os.path.dirname(root)
    paths = [root] if os.path.isfile(root) else []
    for dirpath, dirnames, filenames in os.walk(root_dir) if not paths else ():
        dirnames[:] = sorted(d for d in dirnames if d not in k8s.SKIP_DIRS and d not in (".github", ".gitlab"))
        paths += [os.path.join(dirpath, f) for f in sorted(filenames) if f.lower().endswith((".yml", ".yaml"))]
    for path in paths:
        parts = os.path.relpath(path, root_dir).replace("\\", "/").lower().split("/")
        in_dir = ".circleci" in parts[:-1]
        name = parts[-1]
        if name.startswith((".gitlab-ci", "docker-compose", "compose", "azure-pipelines")) or name == "action.yml":
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        if not in_dir and not re.search(r"^(workflows|orbs)\s*:", text, re.M):
            continue  # YAML sans structure CircleCI : ignoré sans le lire
        shown = k8s.rel(path, root) or os.path.basename(path)
        fr = FileReport(report, shown, text.splitlines())
        try:
            doc = yaml.load(text, Loader=LineLoader)  # noqa: S506 (SafeLoader + numéros de ligne)
        except yaml.YAMLError as exc:
            if in_dir:
                fr.add("CCI-R06", None, str(exc).splitlines()[0][:160])
            continue
        if not looks_like_config(doc, in_dir):
            continue
        stats["configs"] += 1
        check_config(fr, doc)
        for i, ln_text in enumerate(text.splitlines(), 1):
            if k8s.PRIVATE_MATERIAL.search(ln_text):
                fr.add("CCI-S02", i, "motif de clé ou de jeton détecté")
        if doc.get("workflows") and not SECURITY_MARKERS.search(text):
            report.add("CCI-C01", shown, "ni analyse de code, ni détection de secrets, ni analyse des dépendances")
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
    print(f"\n{len(CATALOG)} contrôles CircleCI.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités des pipelines CircleCI (analyse statique)")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Dépôt contenant .circleci/config.yml. Répétable.")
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
        print("Erreur : indiquer au moins un --path (dépôt contenant .circleci/config.yml).", file=sys.stderr)
        return 2
    if yaml is None:
        print("Erreur : PyYAML est requis (pip install pyyaml).", file=sys.stderr)
        return 2

    report = k8s.Report()
    for root in args.path:
        if not os.path.exists(root):
            print(f"Erreur : chemin introuvable : {root}", file=sys.stderr)
            return 2
        print(f"[*] Configurations CircleCI dans {root}...", file=sys.stderr)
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
