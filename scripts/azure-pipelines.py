#!/usr/bin/env python3
"""
azure-pipelines.py - Audit des vulnérabilités des pipelines Azure DevOps (Azure Pipelines, analyse statique).

Familles de contrôles (liste détaillée : python azure-pipelines.py --list-checks) :
  AZP-T  Déclencheurs   : donnée contrôlée par l'utilisateur ($(Build.SourceVersionMessage), nom de branche...)
                          insérée par macro dans un script, paramètre libre ${{ parameters.x }} dans un script,
                          déploiement en production non restreint à la branche principale
  AZP-S  Secrets        : secrets en clair, clés privées, secrets affichés, fichiers sensibles publiés en artefact
  AZP-P  Jeton          : jeton persisté par checkout (persistCredentials), System.AccessToken envoyé hors
                          d'Azure DevOps
  AZP-D  Dépendances    : dépôt de modèles (resources.repositories) non épinglé, images non épinglées
  AZP-R  Exécution      : agent auto-hébergé sur des pull requests, curl | sh, TLS désactivé, --privileged /
                          docker.sock, analyse de sécurité non bloquante (continueOnError)
  AZP-C  Pipeline       : aucune analyse de sécurité

Fichiers analysés (--path, récursif) : azure-pipelines*.yml, fichiers YAML des dossiers .azure-pipelines/,
.azuredevops/, .pipelines/, pipelines/, et tout YAML contenant des étapes Azure Pipelines (task:, script:,
bash:, pwsh:...), y compris les modèles (templates) locaux.

Exemption : commentaire « # guard:ignore AZP-D02,AZP-R01 » sur la ligne concernée ou la ligne au-dessus.

Dépendance : PyYAML. Aucun accès à Azure DevOps.

Exemples :
  python azure-pipelines.py --path .
  python azure-pipelines.py --path . --fail-on HIGH
  python azure-pipelines.py --list-checks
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
    "AZP-T01": ("HIGH", "azp-trigger", "Injection de script : donnée contrôlée par l'utilisateur insérée par macro",
                "Passer la valeur par env: (MSG: $(Build.SourceVersionMessage)) et l'utiliser entre guillemets "
                "(\"$MSG\") : la macro $(...) est remplacée dans le texte du script avant son exécution."),
    "AZP-T02": ("MEDIUM", "azp-trigger", "Paramètre libre inséré dans un script (${{ parameters.x }})",
                "Restreindre le paramètre (values: [...], type boolean / number) ou le passer par env:."),
    "AZP-T03": ("MEDIUM", "azp-trigger", "Déploiement en production non restreint à la branche principale",
                "condition: eq(variables['Build.SourceBranch'], 'refs/heads/main') et approbations sur "
                "l'environnement."),
    # ---- Secrets ---------------------------------------------------------------
    "AZP-S01": ("HIGH", "azp-secret", "Secret en clair dans la pipeline",
                "Déclarer une variable secrète (interface, groupe de variables, Azure Key Vault), puis faire "
                "tourner le secret."),
    "AZP-S02": ("CRITICAL", "azp-secret", "Clé privée ou jeton d'accès dans un fichier de pipeline",
                "Retirer la clé du dépôt et la révoquer immédiatement."),
    "AZP-S03": ("MEDIUM", "azp-secret", "Secret ou environnement complet affiché dans les journaux",
                "Ne pas afficher les secrets (le masquage ne couvre pas les valeurs transformées) ni "
                "l'environnement (env, printenv, Get-ChildItem env:)."),
    "AZP-S04": ("MEDIUM", "azp-secret", "Fichier sensible publié en artefact (.env, tfstate, kubeconfig, clé...)",
                "Ne pas publier ces fichiers : les artefacts sont lisibles par tous ceux qui voient la pipeline."),
    # ---- Jeton -----------------------------------------------------------------
    "AZP-P01": ("LOW", "azp-token", "Jeton persisté par checkout (persistCredentials: true)",
                "Retirer persistCredentials si le job ne pousse pas sur le dépôt."),
    "AZP-P02": ("MEDIUM", "azp-token", "Jeton System.AccessToken envoyé hors d'Azure DevOps",
                "N'utiliser System.AccessToken qu'avec $(System.CollectionUri) / dev.azure.com."),
    # ---- Dépendances -----------------------------------------------------------
    "AZP-D01": ("MEDIUM", "azp-dep", "Dépôt de modèles ou de code externe non épinglé (resources.repositories)",
                "ref: refs/tags/vX.Y.Z (ou un SHA) ; protéger le dépôt de modèles (extends + vérification "
                "« Required template »)."),
    "AZP-D02": ("MEDIUM", "azp-dep", "Image de conteneur non épinglée (latest, sans tag ou tag flottant)",
                "Épingler une version précise, idéalement par digest (@sha256:...)."),
    # ---- Exécution et agents ---------------------------------------------------
    "AZP-R01": ("MEDIUM", "azp-run", "Agent auto-hébergé exécutant des pull requests",
                "Utiliser des agents hébergés par Microsoft ou éphémères pour le code des PR ; pr: none sinon."),
    "AZP-R02": ("HIGH", "azp-run", "Script distant exécuté directement (curl | sh)",
                "Télécharger, vérifier la somme de contrôle ou la signature, puis exécuter."),
    "AZP-R03": ("MEDIUM", "azp-run", "Vérification TLS désactivée",
                "Retirer -k / --insecure / -SkipCertificateCheck / GIT_SSL_NO_VERIFY et fournir l'AC."),
    "AZP-R04": ("HIGH", "azp-run", "Conteneur privilégié ou socket Docker de l'hôte utilisé",
                "Éviter --privileged et /var/run/docker.sock (accès root à l'agent)."),
    "AZP-R05": ("LOW", "azp-run", "Analyse de sécurité non bloquante (continueOnError: true)",
                "Rendre l'analyse bloquante, au moins sur la branche principale."),
    "AZP-R06": ("INFO", "azp-run", "Fichier de pipeline illisible (YAML invalide)", "Corriger la syntaxe du fichier."),
    # ---- Pipeline --------------------------------------------------------------
    "AZP-C01": ("LOW", "azp-pipeline", "Aucune analyse de sécurité dans la pipeline",
                "Ajouter une analyse (Microsoft Security DevOps, GitHub Advanced Security for Azure DevOps, "
                "CredScan, ou un outil comme gitleaks, trivy, semgrep, guard)."),
}

CATEGORIES = [("azp-trigger", "DÉCLENCHEURS ET INJECTION"), ("azp-secret", "SECRETS"), ("azp-token", "JETON"),
              ("azp-dep", "DÉPENDANCES"), ("azp-run", "EXÉCUTION ET AGENTS"), ("azp-pipeline", "PIPELINE")]
k8s.CATALOG.update(CATALOG)
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
        k8s.CAT_LABEL[_cat] = _label

SCRIPT_KEYS = ("script", "bash", "pwsh", "powershell")
SCRIPT_INPUTS = ("script", "inlineScript", "Inline", "inline", "arguments", "scriptArguments")
STEP_KEYS = {"task", "script", "bash", "pwsh", "powershell", "checkout", "download", "publish", "template",
             "downloadBuild", "getPackage", "restoreCache", "reviewApp"}
USER_MACRO = re.compile(r"\$\(\s*(Build\.SourceVersionMessage|Build\.RequestedFor(Email)?|Build\.SourceBranch(Name)?"
                        r"|System\.PullRequest\.SourceBranch|System\.PullRequest\.SourceRepositoryURI"
                        r"|System\.PullRequest\.targetBranchName|Build\.SourceVersionAuthor)\s*\)"
                        r"|\$\{\{\s*variables\[\s*'(Build\.SourceVersionMessage|Build\.SourceBranch(Name)?"
                        r"|System\.PullRequest\.SourceBranch)'\s*\]\s*\}\}", re.I)
PARAM_REF = re.compile(r"\$\{\{\s*parameters\.([\w-]+)")
CURL_PIPE = re.compile(r"\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+(-\S+\s+)*)?(ba|z|da|k)?sh\b|(ba)?sh\s+<\(\s*(curl|wget)"
                       r"|\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(iex|Invoke-Expression)\b",
                       re.I)
TLS_OFF = re.compile(r"\bcurl\b[^\n|;]*\s(-k|--insecure)\b|--no-check-certificate|sslVerify\s*=?\s*false"
                     r"|GIT_SSL_NO_VERIFY\s*=\s*['\"]?(1|true)|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|--trusted-host"
                     r"|strict-ssl\s+false|--tls-verify\s*=\s*false|--insecure-skip-tls-verify|-SkipCertificateCheck"
                     r"|ServerCertificateValidationCallback\s*=\s*\{\s*\$true|PYTHONHTTPSVERIFY\s*=\s*0", re.I)
PRIVILEGED = re.compile(r"--privileged\b|/var/run/docker\.sock")
CMD_SECRET = re.compile(r"(--?(password|passwd|pass|token|api[-_]?key|secret)[= ]|\b[A-Z_]*(PASSWORD|TOKEN|SECRET)[A-Z_]*=)"
                        r"['\"]?(?![$%{(])([^\s'\"]{4,})", re.I)
ECHO_SECRET = re.compile(r"\b(echo|printf|Write-Host|Write-Output)\b[^\n]*(\$\(\s*\w*(password|passwd|token|secret"
                         r"|apikey|api_key|key)\w*\s*\)|\$\{?\w*(PASSWORD|PASSWD|TOKEN|SECRET|API_?KEY)\w*)", re.I)
ENV_DUMP = re.compile(r"(^|[;&|]\s*)(env|printenv|export\s+-p|Get-ChildItem\s+env:|gci\s+env:|dir\s+env:)\s*($|\||;|>)",
                      re.M | re.I)
ACCESS_TOKEN = re.compile(r"System\.AccessToken|SYSTEM_ACCESSTOKEN", re.I)
INTERNAL_URL = re.compile(r"System\.(CollectionUri|TeamFoundationCollectionUri)|SYSTEM_(COLLECTIONURI|TEAMFOUNDATION)"
                          r"|dev\.azure\.com|visualstudio\.com|pkgs\.dev\.azure\.com", re.I)
EXTERNAL_URL = re.compile(r"https?://(?!\$)[^\s'\"]+")
SENSITIVE_FILE = re.compile(r"(^|[/\\])\.env(\.\w+)?$|\.tfstate|tfplan|kubeconfig|\.kube[/\\]|id_rsa|id_ed25519|\.pem$"
                            r"|\.key$|\.p12$|\.pfx$|\.jks$|credentials|secrets?\.(json|ya?ml|env)$|\.npmrc$|\.pypirc$"
                            r"|\.netrc$", re.I)
SECURITY_STEP = re.compile(r"sast|codeql|credscan|secret|scan|security|audit|guard|trivy|grype|snyk|sonar|gitleaks"
                           r"|semgrep|dependency|checkov|kics|bandit|MicrosoftSecurityDevOps|AdvancedSecurity", re.I)
SECURITY_MARKERS = re.compile(r"MicrosoftSecurityDevOps|AdvancedSecurity-|CredScan|ComponentGovernance|SonarQube|"
                              r"SonarCloud|Snyk|WhiteSource|Mend|dependency-check|\b(gitleaks|trufflehog|trivy|grype"
                              r"|semgrep|bandit|checkov|kics|tfsec|osv-scanner)\b|\bguard:\d", re.I)
PROD_ENV = re.compile(r"\b(prod|production|prd|live)\b", re.I)
RESTRICTED = re.compile(r"refs/heads/(main|master|release)|refs/tags|SourceBranch(Name)?'\]\s*,\s*'(main|master)"
                        r"|isMain|Build\.Reason'\]\s*,\s*'(Manual|IndividualCI)", re.I)
PLACEHOLDER = re.compile(r"change[_-]?(me|it|this)|replace[_-]?me|example|xxxx|todo|^<.*>$", re.I)
IGNORE_COMMENT = re.compile(r"guard:ignore[=: ]\s*([A-Z0-9 ,\-]+)", re.I)
PIPELINE_DIRS = {".azure-pipelines", ".azuredevops", ".pipelines", "pipelines", ".ado"}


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


def clean(node):
    """Copie sans les métadonnées de ligne (pour json.dumps)."""
    if isinstance(node, dict):
        return {str(k): clean(v) for k, v in items(node)}
    if isinstance(node, list):
        return [clean(v) for v in node]
    return node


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
        """Ligne d'un extrait dans un bloc de script (start : ligne de la clé)."""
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
    if len(v) < 4 or v.startswith(("$", "%", "{{")):
        return False
    if re.search(r"(_id|id|_name|name|_ref|_file|_path|_url|_user|_username|connection|serviceconnection)$",
                 str(key), re.I):
        return False
    return k8s.is_secret_value(str(key).replace(".", "_"), v)


def report_secret(fr: FileReport, ln, key: str, value, label: str) -> None:
    if PLACEHOLDER.search(str(value)):
        fr.add("AZP-S01", ln, f"{key} = **** (valeur d'exemple à remplacer)", "LOW", label=label)
    else:
        fr.add("AZP-S01", ln, f"{key} = ****", label=label)


def check_variables(fr: FileReport, variables, label: str) -> None:
    if isinstance(variables, dict):
        for k, v in items(variables):
            if secret_literal(k, v):
                report_secret(fr, line(variables, k), str(k), v, label)
            if str(k).upper() in ("GIT_SSL_NO_VERIFY",) and is_true(v):
                fr.add("AZP-R03", line(variables, k), f"{k}: {v}", label=label)
    for var in variables if isinstance(variables, list) else []:
        if isinstance(var, dict) and "name" in var and secret_literal(var.get("name"), var.get("value")):
            report_secret(fr, line(var), str(var["name"]), var.get("value"), label)


def check_env(fr: FileReport, env, label: str) -> None:
    for k, v in items(env):
        if secret_literal(k, v):
            report_secret(fr, line(env, k), f"env.{k}", v, label)


def check_script(fr: FileReport, text: str, ln: int, label: str, free_params: set[str]) -> None:
    if not isinstance(text, str) or not text.strip():
        return

    def at(m):
        return fr.find(m.group(0), ln)

    for m in USER_MACRO.finditer(text):
        branch = "Branch" in m.group(0) or "RequestedFor" in m.group(0) or "Author" in m.group(0)
        fr.add("AZP-T01", at(m), m.group(0)[:80], "MEDIUM" if branch else None, label=label)
    for m in PARAM_REF.finditer(text):
        if m.group(1) in free_params:
            fr.add("AZP-T02", at(m), f"${{{{ parameters.{m.group(1)} }}}}", label=label)
    for regex, cid in ((CURL_PIPE, "AZP-R02"), (TLS_OFF, "AZP-R03"), (PRIVILEGED, "AZP-R04")):
        m = regex.search(text)
        if m:
            fr.add(cid, at(m), m.group(0).strip()[:100], label=label)
    m = CMD_SECRET.search(text)
    if m:
        fr.add("AZP-S01", at(m), f"{m.group(1).strip()}****", label=label)
    for row in text.splitlines():
        if ACCESS_TOKEN.search(row) and EXTERNAL_URL.search(row) and not INTERNAL_URL.search(row):
            fr.add("AZP-P02", fr.find(row, ln), row.strip()[:90], label=label)
            break
    shown = [x for x in text.splitlines() if ECHO_SECRET.search(x) and not re.search(r"\|(?!\|)|>", x)]
    if shown:
        fr.add("AZP-S03", fr.find(shown[0], ln), ECHO_SECRET.search(shown[0]).group(0)[:80], label=label)
    elif ENV_DUMP.search(text):
        fr.add("AZP-S03", fr.find(ENV_DUMP.search(text).group(0), ln),
               "environnement complet affiché (env / printenv)", "LOW", label=label)


def image_issue(ref: str) -> str | None:
    ref = ref.strip()
    if not ref or "$" in ref or "@sha256:" in ref:
        return None
    last = ref.split("/")[-1]
    if ":" not in last or last.endswith(":latest"):
        return "MEDIUM"
    return None if re.search(r"\d", last.rsplit(":", 1)[1]) else "LOW"


def check_image(fr: FileReport, ref, ln: int, label: str) -> None:
    if isinstance(ref, dict):
        opts = str(ref.get("options", ""))
        if PRIVILEGED.search(opts):
            fr.add("AZP-R04", ln, PRIVILEGED.search(opts).group(0), label=label)
        ref = ref.get("image")
    if isinstance(ref, str):
        sev = image_issue(ref)
        if sev:
            fr.add("AZP-D02", ln, ref[:100] + (" (tag flottant)" if sev == "LOW" else ""), sev, label=label)


def check_step(fr: FileReport, step: dict, label: str, free: set[str]) -> None:
    kind = next((k for k in ("checkout", "template", "publish", "download") + SCRIPT_KEYS if k in step), "script")
    name = str(step.get("displayName") or step.get("task") or step.get("name")
               or (f"{kind}: {step[kind]}" if kind in ("checkout", "template") else kind))[:50]
    slabel = f"{label} étape « {name} »".strip()
    for key in SCRIPT_KEYS:
        if key in step:
            check_script(fr, step[key], line(step, key), slabel, free)
    inputs = step.get("inputs") if isinstance(step.get("inputs"), dict) else {}
    for key in SCRIPT_INPUTS:
        if isinstance(inputs.get(key), str):
            check_script(fr, inputs[key], line(inputs, key), slabel, free)
    for k, v in items(inputs):
        if k not in SCRIPT_INPUTS and secret_literal(k, v):
            report_secret(fr, line(inputs, k), f"inputs.{k}", v, slabel)
    check_env(fr, step.get("env"), slabel)
    if "checkout" in step and is_true(step.get("persistCredentials")):
        fr.add("AZP-P01", line(step, "persistCredentials"), label=slabel)
    task = str(step.get("task", ""))
    paths = [step.get("publish")] if "publish" in step else []
    if re.match(r"(PublishPipelineArtifact|PublishBuildArtifacts|CopyFiles)@", task):
        paths += [inputs.get(k) for k in ("targetPath", "path", "PathtoPublish", "Contents")]
    for p in paths:
        for part in str(p or "").splitlines():
            if part.strip() and SENSITIVE_FILE.search(part.strip()):
                fr.add("AZP-S04", line(step), part.strip()[:80], label=slabel)
    if is_true(step.get("continueOnError")) and SECURITY_STEP.search(f"{name} {task}"):
        fr.add("AZP-R05", line(step, "continueOnError"), label=slabel)


def is_step(node) -> bool:
    return isinstance(node, dict) and bool(STEP_KEYS & {str(k) for k, _ in items(node)})


def free_params_of(doc: dict) -> set[str]:
    """Paramètres de type chaîne sans liste de valeurs autorisées."""
    out = set()
    for p in as_list(doc.get("parameters")):
        if isinstance(p, dict) and p.get("name") and str(p.get("type", "string")).lower() == "string" \
                and not p.get("values"):
            out.add(str(p["name"]))
    return out


def deployment_unrestricted(job: dict, conditions: str) -> str | None:
    env = job.get("environment")
    env_name = env.get("name") if isinstance(env, dict) else env
    if not isinstance(env_name, str) or not PROD_ENV.search(env_name):
        return None
    if RESTRICTED.search(f"{conditions} {job.get('condition', '')}"):
        return None
    return env_name


def walk(fr: FileReport, node, label: str, free: set[str], conditions: str, ctx: dict) -> None:
    """Parcourt stages / jobs / steps (y compris les stratégies de déploiement)."""
    if isinstance(node, list):
        for n in node:
            if is_step(n):
                check_step(fr, n, label, free)
            else:
                walk(fr, n, label, free, conditions, ctx)
        return
    if not isinstance(node, dict):
        return
    for kind in ("stage", "job", "deployment"):
        if kind in node:
            label = f"{kind} {node[kind]}"
            break
    conditions = f"{conditions} {node.get('condition', '')}"
    if "deployment" in node:
        env = deployment_unrestricted(node, conditions)
        if env:
            fr.add("AZP-T03", line(node), f"environment: {env}, sans condition sur la branche principale "
                                          "(vérifier les approbations de l'environnement)", label=label)
    if "variables" in node:
        check_variables(fr, node["variables"], label)
    if "container" in node:
        check_image(fr, node["container"], line(node, "container"), label)
    for svc_name, svc in items(node.get("services") if isinstance(node.get("services"), dict) else None):
        check_image(fr, svc, line(node["services"], svc_name), f"{label} service {svc_name}")
    pool = node.get("pool")
    if pool is not None:
        name = pool if isinstance(pool, str) else (pool.get("name") if isinstance(pool, dict) else None)
        hosted = isinstance(pool, dict) and pool.get("vmImage")
        if name and not hosted and str(name).strip().lower() != "azure pipelines" and ctx["pr"]:
            fr.add("AZP-R01", line(node, "pool"), f"pool: {name} ; {ctx['pr']}",
                   "MEDIUM" if ctx["pr_explicit"] else "LOW", label=label)
    for key, value in items(node):
        if key in ("stages", "jobs", "steps", "strategy", "runOnce", "rolling", "canary", "deploy", "preDeploy",
                   "routeTraffic", "postRouteTraffic", "on", "failure", "success"):
            walk(fr, value, label, free, conditions, ctx)


def check_resources(fr: FileReport, resources) -> None:
    if not isinstance(resources, dict):
        return
    for repo in as_list(resources.get("repositories")):
        if not isinstance(repo, dict) or str(repo.get("repository")) == "self":
            continue
        ref = str(repo.get("ref") or "")
        name = f"{repo.get('type', 'git')}:{repo.get('name', '?')}"
        if not ref:
            fr.add("AZP-D01", line(repo), f"{name} (sans ref : branche par défaut)")
        elif not re.match(r"refs/tags/|[0-9a-f]{40}$", ref):
            sev = "MEDIUM" if repo.get("type") in ("github", "githubenterprise", "bitbucket") else "LOW"
            fr.add("AZP-D01", line(repo, "ref"), f"{name}@{ref}", sev)
    for c in as_list(resources.get("containers")):
        if isinstance(c, dict):
            check_image(fr, c, line(c, "image"), f"container {c.get('container', '?')}")


def pr_trigger(doc: dict) -> tuple[str, bool]:
    """(description du déclencheur pr, déclaré explicitement)."""
    if "pr" not in doc:
        return "déclencheur pr non désactivé (actif par défaut pour GitHub / Bitbucket)", False
    pr = doc["pr"]
    if pr in ("none", False) or (isinstance(pr, list) and not pr):
        return "", True
    return "déclencheur pr actif", True


def check_pipeline(fr: FileReport, doc) -> None:
    if not isinstance(doc, dict):
        return
    free = free_params_of(doc)
    pr_text, explicit = pr_trigger(doc)
    ctx = {"pr": pr_text, "pr_explicit": explicit}
    check_resources(fr, doc.get("resources"))
    check_variables(fr, doc.get("variables"), "")
    walk(fr, doc, "", free, "", ctx)
    ext = doc.get("extends")
    if isinstance(ext, dict):
        for k, v in items(ext.get("parameters")):
            if secret_literal(k, v):
                report_secret(fr, line(ext.get("parameters"), k), f"extends.parameters.{k}", v, "")
        walk(fr, ext.get("parameters"), "extends", free, "", ctx)


# --------------------------------------------------------------------------- #
# Découverte des fichiers
# --------------------------------------------------------------------------- #
def looks_like_pipeline(doc) -> bool:
    """YAML Azure Pipelines : pas un workflow GitHub ni une pipeline GitLab, et contient des étapes Azure."""
    if not isinstance(doc, dict):
        return False
    keys = {str(k) for k, _ in items(doc)}
    if "on" in keys or True in doc or "apiVersion" in keys or "kind" in keys:
        return False
    if not keys & {"steps", "jobs", "stages", "extends", "pool", "trigger", "pr", "resources"}:
        return False
    found = []

    def scan(n):
        if found:
            return
        if is_step(n):
            found.append(n)
        elif isinstance(n, dict):
            for _, v in items(n):
                scan(v)
        elif isinstance(n, list):
            for v in n:
                scan(v)
    scan(doc)
    return bool(found) or "extends" in keys


def check_files(report, root: str) -> dict:
    stats = {"pipelines": 0}
    root_dir = root if os.path.isdir(root) else os.path.dirname(root)
    paths = [root] if os.path.isfile(root) else []
    for dirpath, dirnames, filenames in os.walk(root_dir) if not paths else ():
        dirnames[:] = sorted(d for d in dirnames if d not in k8s.SKIP_DIRS and d not in (".github", ".gitlab"))
        paths += [os.path.join(dirpath, f) for f in sorted(filenames) if f.lower().endswith((".yml", ".yaml"))]
    repos: dict[str, str] = {}
    templates: list[str] = []
    for path in paths:
        name = os.path.basename(path).lower()
        parts = set(os.path.relpath(path, root_dir).replace("\\", "/").lower().split("/")[:-1])
        named = name.startswith("azure-pipelines") or bool(parts & PIPELINE_DIRS)
        if name.startswith((".gitlab-ci", "docker-compose", "compose")) or name == "action.yml":
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        if not named and not re.search(r"^\s*-\s*(task|script|bash|pwsh|powershell)\s*:", text, re.M):
            continue  # YAML sans étape Azure Pipelines : ignoré
        shown = k8s.rel(path, root) or os.path.basename(path)
        fr = FileReport(report, shown, text.splitlines())
        try:
            doc = yaml.load(text, Loader=LineLoader)  # noqa: S506 (SafeLoader + numéros de ligne)
        except yaml.YAMLError as exc:
            if named:
                fr.add("AZP-R06", None, str(exc).splitlines()[0][:160])
            continue
        if not looks_like_pipeline(doc):
            continue
        check_pipeline(fr, doc)
        stats["pipelines"] += 1
        for i, ln_text in enumerate(text.splitlines(), 1):
            if k8s.PRIVATE_MATERIAL.search(ln_text):
                fr.add("AZP-S02", i, "motif de clé ou de jeton détecté")
        if name.startswith("azure-pipelines") or "trigger" in doc or "pr" in doc:
            repos[shown] = text
        else:  # modèle : rattaché aux pipelines du même dépôt pour la recherche d'analyses de sécurité
            templates.append(text)
    shared = "\n".join(templates)
    for shown, text in sorted(repos.items()):
        if not SECURITY_MARKERS.search(text + shared):
            report.add("AZP-C01", shown, "ni analyse de code, ni détection de secrets, ni analyse des dépendances")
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
    print(f"\n{len(CATALOG)} contrôles Azure Pipelines.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités des pipelines Azure DevOps (analyse statique)")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Dépôt contenant azure-pipelines.yml (ou des modèles). Répétable.")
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
        print("Erreur : indiquer au moins un --path (dépôt contenant azure-pipelines.yml).", file=sys.stderr)
        return 2
    if yaml is None:
        print("Erreur : PyYAML est requis (pip install pyyaml).", file=sys.stderr)
        return 2

    report = k8s.Report()
    for root in args.path:
        if not os.path.exists(root):
            print(f"Erreur : chemin introuvable : {root}", file=sys.stderr)
            return 2
        print(f"[*] Pipelines Azure DevOps dans {root}...", file=sys.stderr)
        st = check_files(report, root)
        print(f"    {st['pipelines']} fichier(s) de pipeline analysé(s)", file=sys.stderr)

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
