#!/usr/bin/env python3
"""
gitlab-ci.py - Audit des vulnérabilités des pipelines GitLab CI/CD (analyse statique du dépôt).

Familles de contrôles (liste détaillée : python gitlab-ci.py --list-checks) :
  GLC-T  Déclencheurs   : donnée contrôlée par l'utilisateur (message de commit, titre de MR, nom de branche)
                          évaluée par eval / sh -c, entrée $[[ inputs ]] libre interpolée dans un script,
                          déploiement en production non restreint à la branche principale
  GLC-S  Secrets        : secrets en clair, clés privées, secrets affichés, CI_DEBUG_TRACE, artefacts
                          sensibles (.env, tfstate, kubeconfig, clés), CI_JOB_TOKEN envoyé hors de GitLab
  GLC-D  Dépendances    : include remote (HTTP, sans integrity), include project / component non épinglé,
                          images non épinglées
  GLC-R  Exécution      : Docker-in-Docker (runner privilégié), curl | sh, TLS désactivé, --privileged /
                          docker.sock, analyse de sécurité non bloquante (allow_failure)
  GLC-C  Pipeline       : aucune analyse de sécurité (SAST, détection de secrets, dépendances, conteneurs)

Fichiers analysés (--path, récursif) : .gitlab-ci.yml, *.gitlab-ci.yml, fichiers YAML du dossier .gitlab/,
fichiers inclus en local (include: local), composants CI/CD (templates/ avec un en-tête spec).

Exemption : commentaire « # guard:ignore GLC-D03,GLC-R01 » sur la ligne concernée ou la ligne au-dessus.

Dépendance : PyYAML. Aucun accès à GitLab.

Exemples :
  python gitlab-ci.py --path .
  python gitlab-ci.py --path . --fail-on HIGH
  python gitlab-ci.py --list-checks
"""

from __future__ import annotations

import argparse
import fnmatch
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
    "GLC-T01": ("HIGH", "glc-trigger", "Injection de commande : donnée contrôlée par l'utilisateur évaluée (eval, sh -c)",
                "Ne jamais évaluer $CI_COMMIT_MESSAGE, $CI_MERGE_REQUEST_TITLE, $CI_COMMIT_REF_NAME... : "
                "les utiliser entre guillemets comme données (\"$VAR\")."),
    "GLC-T02": ("MEDIUM", "glc-trigger", "Entrée de pipeline libre interpolée dans un script ($[[ inputs ]])",
                "Restreindre l'entrée (options, regex, type) ou la passer par une variable entre guillemets."),
    "GLC-T03": ("MEDIUM", "glc-trigger", "Déploiement en production non restreint à la branche principale ou aux tags",
                "rules: - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH (ou tags) et environnement protégé."),
    # ---- Secrets ---------------------------------------------------------------
    "GLC-S01": ("HIGH", "glc-secret", "Secret en clair dans la pipeline",
                "Déclarer le secret en variable CI/CD protégée et masquée (ou coffre externe), puis le faire tourner."),
    "GLC-S02": ("CRITICAL", "glc-secret", "Clé privée ou jeton d'accès dans un fichier de pipeline",
                "Retirer la clé du dépôt et la révoquer immédiatement."),
    "GLC-S03": ("MEDIUM", "glc-secret", "Secret ou environnement complet affiché dans les journaux",
                "Ne pas afficher les secrets (echo) ni l'environnement (env, printenv)."),
    "GLC-S04": ("HIGH", "glc-secret", "Mode debug activé (CI_DEBUG_TRACE) : toutes les variables, secrets compris, "
                "écrites dans les journaux", "Retirer CI_DEBUG_TRACE / CI_DEBUG_SERVICES ; l'activer ponctuellement."),
    "GLC-S05": ("MEDIUM", "glc-secret", "Fichier sensible publié en artefact (.env, tfstate, kubeconfig, clé...)",
                "Ne pas publier ces fichiers, ou restreindre l'accès (artifacts:access: none / developer)."),
    "GLC-S06": ("MEDIUM", "glc-secret", "Jeton CI_JOB_TOKEN envoyé hors de l'instance GitLab",
                "N'utiliser CI_JOB_TOKEN qu'avec $CI_API_V4_URL / $CI_SERVER_URL / $CI_REGISTRY."),
    # ---- Dépendances -----------------------------------------------------------
    "GLC-D01": ("MEDIUM", "glc-dep", "Configuration distante incluse sans contrôle d'intégrité (include: remote)",
                "Copier le fichier dans le dépôt, ou ajouter integrity: sha256-... ; jamais en http://."),
    "GLC-D02": ("MEDIUM", "glc-dep", "Configuration d'un autre projet ou composant non épinglé (include project / component)",
                "Épingler ref: sur un tag ou un SHA, et une version précise du composant (pas ~latest ni une branche)."),
    "GLC-D03": ("MEDIUM", "glc-dep", "Image de conteneur non épinglée (latest, sans tag ou tag flottant)",
                "Épingler une version précise, idéalement par digest (@sha256:...)."),
    # ---- Exécution et runners --------------------------------------------------
    "GLC-R01": ("MEDIUM", "glc-run", "Docker-in-Docker (le runner doit tourner en mode privilégié)",
                "Construire les images sans privilèges (Kaniko, Buildah, BuildKit rootless)."),
    "GLC-R02": ("HIGH", "glc-run", "Script distant exécuté directement (curl | sh)",
                "Télécharger, vérifier la somme de contrôle ou la signature, puis exécuter."),
    "GLC-R03": ("MEDIUM", "glc-run", "Vérification TLS désactivée",
                "Retirer -k / --insecure / GIT_SSL_NO_VERIFY / DOCKER_TLS_CERTDIR vide et fournir l'AC."),
    "GLC-R04": ("HIGH", "glc-run", "Conteneur privilégié ou socket Docker de l'hôte utilisé",
                "Éviter --privileged et /var/run/docker.sock (accès root au runner)."),
    "GLC-R05": ("LOW", "glc-run", "Analyse de sécurité non bloquante (allow_failure: true)",
                "Rendre le job d'analyse bloquant, au moins sur la branche principale."),
    "GLC-R06": ("INFO", "glc-run", "Fichier de pipeline illisible (YAML invalide)", "Corriger la syntaxe du fichier."),
    # ---- Pipeline --------------------------------------------------------------
    "GLC-C01": ("LOW", "glc-pipeline", "Aucune analyse de sécurité dans la pipeline",
                "Inclure les modèles GitLab (Jobs/SAST, Jobs/Secret-Detection, Jobs/Dependency-Scanning) "
                "ou un outil équivalent (gitleaks, trivy, semgrep, guard)."),
}

CATEGORIES = [("glc-trigger", "DÉCLENCHEURS ET INJECTION"), ("glc-secret", "SECRETS"), ("glc-dep", "DÉPENDANCES"),
              ("glc-run", "EXÉCUTION ET RUNNERS"), ("glc-pipeline", "PIPELINE")]
# Les rapports et l'affichage de kubernetes.py servent aussi pour GitLab CI : on y déclare les contrôles GLC.
k8s.CATALOG.update(CATALOG)
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
        k8s.CAT_LABEL[_cat] = _label

RESERVED = {"default", "include", "stages", "variables", "workflow", "image", "services", "cache", "before_script",
            "after_script", "spec", "pages:deploy"}
USER_VARS = (r"CI_COMMIT_(MESSAGE|TITLE|DESCRIPTION|TAG_MESSAGE|BRANCH|REF_NAME|REF_SLUG|AUTHOR)"
             r"|CI_MERGE_REQUEST_(TITLE|DESCRIPTION|SOURCE_BRANCH_NAME)|CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME")
INJECTION = re.compile(r"(\beval\b|\b(ba|z|da)?sh\s+-c\b|\bpython3?\s+-c\b|\bnode\s+-e\b|\b(perl|ruby)\s+-e\b)"
                       rf"[^\n]*\$\{{?({USER_VARS})\b")
INPUT_REF = re.compile(r"\$\[\[\s*inputs\.([\w-]+)")
CURL_PIPE = re.compile(r"\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+(-\S+\s+)*)?(ba|z|da|k)?sh\b|(ba)?sh\s+<\(\s*(curl|wget)",
                       re.I)
TLS_OFF = re.compile(r"\bcurl\b[^\n|;]*\s(-k|--insecure)\b|--no-check-certificate|sslVerify\s*=?\s*false"
                     r"|GIT_SSL_NO_VERIFY\s*=\s*['\"]?(1|true)|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|--trusted-host"
                     r"|strict-ssl\s+false|--tls-verify\s*=\s*false|--insecure-skip-tls-verify|PYTHONHTTPSVERIFY\s*=\s*0"
                     r"|--skip-tls-verify|--insecure-registry", re.I)
PRIVILEGED = re.compile(r"--privileged\b|/var/run/docker\.sock")
CMD_SECRET = re.compile(r"(--?(password|passwd|pass|token|api[-_]?key|secret)[= ]|\b[A-Z_]*(PASSWORD|TOKEN|SECRET)[A-Z_]*=)"
                        r"['\"]?(?![$%{(])([^\s'\"]{4,})", re.I)
ECHO_SECRET = re.compile(r"\b(echo|printf|Write-Host|cat)\b[^\n]*\$\{?\w*(PASSWORD|PASSWD|TOKEN|SECRET|API_?KEY"
                         r"|PRIVATE_?KEY)\w*", re.I)
ENV_DUMP = re.compile(r"(^|[;&|]\s*)(env|printenv|export\s+-p|set)\s*($|\||;|>)", re.M)
JOB_TOKEN_OUT = re.compile(r"CI_JOB_TOKEN[^\n]*https?://(?!\$|\{)|https?://(?!\$|\{)[^\s'\"]*[^\n]*CI_JOB_TOKEN")
SENSITIVE_ARTIFACT = re.compile(r"(^|/)\.env(\.\w+)?$|\.tfstate|tfplan|kubeconfig|\.kube/|id_rsa|id_ed25519|\.pem$"
                                r"|\.key$|\.p12$|\.pfx$|\.jks$|credentials|secrets?\.(json|ya?ml|env)$|\.npmrc$|\.pypirc$"
                                r"|\.docker/config\.json|\.netrc$|\.vault-token", re.I)
SECURITY_JOB = re.compile(r"sast|secret|scan|security|audit|guard|trivy|grype|snyk|sonar|gitleaks|semgrep|dependency"
                          r"|container_scanning|dast|checkov|kics|bandit", re.I)
SECURITY_MARKERS = re.compile(r"Security/|Jobs/(SAST|Secret-Detection|Dependency-Scanning|Container-Scanning)"
                              r"|components/(sast|secret-detection|dependency-scanning|container-scanning)"
                              r"|\b(gitleaks|trufflehog|trivy|grype|semgrep|sonar-scanner|snyk|guard:|bandit|checkov"
                              r"|kics|tfsec|osv-scanner|dependency-check)\b", re.I)
PROD_ENV = re.compile(r"\b(prod|production|prd|live)\b", re.I)
RESTRICTED = re.compile(r"CI_DEFAULT_BRANCH|CI_COMMIT_TAG|CI_COMMIT_REF_PROTECTED|\b(main|master|tags)\b|release")
BRANCH_REFS = {"main", "master", "develop", "dev", "trunk", "head", "latest", "stable", "release"}
PLACEHOLDER = re.compile(r"change[_-]?(me|it|this)|replace[_-]?me|example|xxxx|todo|^<.*>$", re.I)
IGNORE_COMMENT = re.compile(r"guard:ignore[=: ]\s*([A-Z0-9 ,\-]+)", re.I)


# --------------------------------------------------------------------------- #
# Lecture YAML avec numéros de ligne (et la balise GitLab !reference)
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

    def _reference(loader, node):  # !reference [.job, script] : référence, pas du code
        return {"__reference__": loader.construct_sequence(node, deep=True), "__line__": node.start_mark.line + 1}

    LineLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)
    LineLoader.add_constructor("!reference", _reference)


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


def script_lines(v) -> list[str]:
    """script / before_script / after_script : chaîne ou liste (éventuellement imbriquée)."""
    if isinstance(v, str):
        return [v]
    out = []
    for x in as_list(v):
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, list):
            out += script_lines(x)
    return out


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
        """Ligne d'une commande dans un bloc script (start : ligne de la clé script)."""
        first = needle.strip().splitlines()[0][:60] if needle.strip() else ""
        for i in range(max(start - 1, 0), min(start + 400, len(self.lines))):
            if first and first in self.lines[i]:
                return i + 1
        return start


# --------------------------------------------------------------------------- #
# Contrôles
# --------------------------------------------------------------------------- #
def is_secret_literal(key, value) -> bool:
    if isinstance(value, dict):  # variables: X: {value: ..., description: ...}
        value = value.get("value")
    if isinstance(value, bool) or value is None:
        return False
    v = str(value).strip()
    if len(v) < 4 or v.startswith(("$", "%", "{{")):
        return False
    if re.search(r"(_id|id|_name|name|_ref|_file|_path|_url|_arn|_user|_username)$", str(key), re.I):
        return False
    return k8s.is_secret_value(str(key), v)


def check_variables(fr: FileReport, variables, label: str) -> None:
    for k, v in items(variables):
        val = v.get("value") if isinstance(v, dict) else v
        ln = line(variables, k)
        if k in ("CI_DEBUG_TRACE", "CI_DEBUG_SERVICES") and is_true(val):
            fr.add("GLC-S04", ln, f"{k}: {val}", label=label)
        if k == "GIT_SSL_NO_VERIFY" and is_true(val):
            fr.add("GLC-R03", ln, f"{k}: {val}", label=label)
        if k == "DOCKER_TLS_CERTDIR" and str(val).strip() == "":
            fr.add("GLC-R03", ln, "DOCKER_TLS_CERTDIR vide : Docker-in-Docker sans TLS", label=label)
        if k == "DOCKER_HOST":
            if "docker.sock" in str(val):
                fr.add("GLC-R04", ln, f"DOCKER_HOST: {val}", label=label)
            elif str(val).startswith("tcp://") and str(val).rstrip("/").endswith(":2375"):
                fr.add("GLC-R03", ln, f"DOCKER_HOST: {val} (port Docker sans TLS)", label=label)
        if is_secret_literal(k, v):
            if PLACEHOLDER.search(str(val)):
                fr.add("GLC-S01", ln, f"{k} = **** (valeur d'exemple à remplacer)", "LOW", label=label)
            else:
                fr.add("GLC-S01", ln, f"{k} = ****", label=label)


def check_script(fr: FileReport, cmds: list[str], ln: int, label: str, free_inputs: set[str]) -> None:
    for cmd in cmds:
        cl = fr.find(cmd, ln)
        m = INJECTION.search(cmd)
        if m:
            fr.add("GLC-T01", cl, m.group(0)[:100], label=label)
        for name in INPUT_REF.findall(cmd):
            if name in free_inputs:
                fr.add("GLC-T02", cl, f"$[[ inputs.{name} ]]", label=label)
        m = CURL_PIPE.search(cmd)
        if m:
            fr.add("GLC-R02", cl, m.group(0)[:100], label=label)
        m = TLS_OFF.search(cmd)
        if m:
            fr.add("GLC-R03", cl, m.group(0).strip()[:80], label=label)
        m = PRIVILEGED.search(cmd)
        if m:
            fr.add("GLC-R04", cl, m.group(0), label=label)
        m = CMD_SECRET.search(cmd)
        if m:
            fr.add("GLC-S01", cl, f"{m.group(1).strip()}****", label=label)
        if re.search(r"CI_DEBUG_TRACE\s*=\s*['\"]?true", cmd, re.I):
            fr.add("GLC-S04", cl, "CI_DEBUG_TRACE=true", label=label)
        if JOB_TOKEN_OUT.search(cmd) and not re.search(r"CI_(API_V4_URL|SERVER_URL|REGISTRY|PROJECT_URL|API_GRAPHQL_URL)"
                                                         r"|CI_SERVER_(HOST|FQDN)", cmd):
            fr.add("GLC-S06", cl, cmd.strip().splitlines()[0][:90], label=label)
        # echo d'un secret affiché : sauf s'il est redirigé vers un fichier ou un programme (> fichier, | base64 -d)
        shown = [x for x in cmd.splitlines() if ECHO_SECRET.search(x) and not re.search(r"\|(?!\|)|>", x)]
        if shown:
            fr.add("GLC-S03", cl, ECHO_SECRET.search(shown[0]).group(0)[:80], label=label)
        elif ENV_DUMP.search(cmd):
            fr.add("GLC-S03", cl, "environnement complet affiché (env / printenv)", "LOW", label=label)


def image_issue(ref: str) -> str | None:
    ref = ref.strip()
    if not ref or "$" in ref or "@sha256:" in ref:
        return None
    last = ref.split("/")[-1]
    if ":" not in last or last.endswith(":latest"):
        return "MEDIUM"
    tag = last.rsplit(":", 1)[1]
    return None if re.search(r"\d", tag) else "LOW"  # tag flottant : dind, lts, edge, slim...


def image_name(v) -> str:
    if isinstance(v, dict):
        v = v.get("name")
    return v if isinstance(v, str) else ""


def check_images(fr: FileReport, node: dict, label: str) -> None:
    img = image_name(node.get("image"))
    sev = image_issue(img)
    if sev:
        fr.add("GLC-D03", line(node, "image"), img[:100] + (" (tag flottant)" if sev == "LOW" else ""), sev,
               label=label)
    for svc in as_list(node.get("services")):
        name = image_name(svc)
        if not name:
            continue
        ln = line(svc) if isinstance(svc, dict) else line(node, "services")
        if re.search(r"(^|/)docker:[^/]*dind", name) or name.endswith("docker:dind"):
            fr.add("GLC-R01", ln, name, label=label)
        sev = image_issue(name)
        if sev:
            fr.add("GLC-D03", ln, name[:100] + (" (tag flottant)" if sev == "LOW" else ""), sev, label=label)
        if isinstance(svc, dict) and PRIVILEGED.search(" ".join(map(str, as_list(svc.get("command"))))):
            fr.add("GLC-R04", ln, "service lancé avec --privileged", label=label)


def check_includes(fr: FileReport, include) -> list[str]:
    """Contrôle les include et renvoie les chemins locaux à analyser."""
    local = []
    for inc in as_list(include):
        if isinstance(inc, str):
            inc = {"remote": inc} if inc.startswith(("http://", "https://")) else {"local": inc}
            ln = 1
        elif isinstance(inc, dict):
            ln = line(inc)
        else:
            continue
        if inc.get("local"):
            local.append(str(inc["local"]))
        if inc.get("remote"):
            url = str(inc["remote"])
            if url.startswith("http://"):
                fr.add("GLC-D01", ln, f"{url} (HTTP)", "HIGH")
            elif not inc.get("integrity"):
                fr.add("GLC-D01", ln, url[:120])
        if inc.get("project"):
            ref = str(inc.get("ref") or "")
            files = ", ".join(map(str, as_list(inc.get("file"))))[:60]
            if not ref:
                fr.add("GLC-D02", ln, f"{inc['project']} {files} (sans ref : branche par défaut)")
            elif ref.lower() in BRANCH_REFS or not re.match(r"v?\d|[0-9a-f]{40}$", ref):
                fr.add("GLC-D02", ln, f"{inc['project']}@{ref} (branche)")
        if inc.get("component"):
            comp = str(inc["component"])
            version = comp.rpartition("@")[2] if "@" in comp else ""
            if not version or version in ("~latest",) or version.lower() in BRANCH_REFS \
                    or not re.match(r"v?\d|[0-9a-f]{40}$", version):
                fr.add("GLC-D02", ln, f"{comp} (version non figée)")
    return local


def is_job(name, node) -> bool:
    if not isinstance(node, dict) or str(name) in RESERVED:
        return False
    return any(k in node for k in ("script", "trigger", "extends", "run", "stage", "image", "before_script"))


def deploy_unrestricted(job: dict, workflow_text: str) -> str | None:
    env = job.get("environment")
    env_name = env.get("name") if isinstance(env, dict) else env
    if not isinstance(env_name, str) or not PROD_ENV.search(env_name):
        return None
    if job.get("extends") or RESTRICTED.search(workflow_text):
        return None  # règles héritées ou pipeline déjà restreinte : non vérifiable ici
    rules_text = json.dumps([job.get("rules"), job.get("only"), job.get("except")], default=str)
    if RESTRICTED.search(rules_text):
        return None
    return env_name


def free_inputs_of(spec) -> set[str]:
    """Entrées de type chaîne sans options ni regex (valeur libre)."""
    out = set()
    for name, inp in items((spec or {}).get("inputs") if isinstance(spec, dict) else None):
        inp = inp if isinstance(inp, dict) else {}
        if inp.get("type", "string") == "string" and not inp.get("options") and not inp.get("regex"):
            out.add(str(name))
    return out


def check_pipeline(fr: FileReport, docs: list) -> list[str]:
    """Audite un fichier (un ou deux documents : en-tête spec puis configuration). Renvoie les include locaux."""
    spec, config = None, None
    for d in docs:
        if isinstance(d, dict) and "spec" in d and len([k for k, _ in items(d)]) == 1:
            spec = d["spec"]
        elif isinstance(d, dict):
            config = d
    if not isinstance(config, dict):
        return []
    free = free_inputs_of(spec)
    local = check_includes(fr, config.get("include"))
    check_variables(fr, config.get("variables"), "")
    check_images(fr, config, "")
    workflow_text = json.dumps((config.get("workflow") or {}).get("rules") if isinstance(config.get("workflow"), dict)
                               else None, default=str)
    default = config.get("default") if isinstance(config.get("default"), dict) else {}
    if default:
        check_images(fr, default, "default")
    for key in ("before_script", "after_script"):
        for node, lbl in ((config, ""), (default, "default")):
            if node.get(key):
                check_script(fr, script_lines(node[key]), line(node, key), lbl, free)
    for name, job in items(config):
        if not is_job(name, job):
            continue
        label = f"job {name}"
        check_variables(fr, job.get("variables"), label)
        check_images(fr, job, label)
        for key in ("before_script", "script", "after_script"):
            if job.get(key):
                check_script(fr, script_lines(job[key]), line(job, key), label, free)
        env = deploy_unrestricted(job, workflow_text)
        if env:
            fr.add("GLC-T03", line(job), f"environment: {env}, sans rules limitant aux branches protégées",
                   label=label)
        artifacts = job.get("artifacts") if isinstance(job.get("artifacts"), dict) else {}
        restricted = artifacts.get("public") is False or str(artifacts.get("access", "")).lower() in ("none", "developer")
        if not restricted:
            for p in as_list(artifacts.get("paths")):
                if isinstance(p, str) and SENSITIVE_ARTIFACT.search(p):
                    fr.add("GLC-S05", line(artifacts, "paths"), p, label=label)
        allow = job.get("allow_failure")
        if (is_true(allow) or isinstance(allow, dict)) and SECURITY_JOB.search(
                f"{name} {json.dumps(job.get('extends'), default=str)} {' '.join(script_lines(job.get('script')))[:200]}"):
            fr.add("GLC-R05", line(job, "allow_failure"), label=label)
    return local


# --------------------------------------------------------------------------- #
# Découverte des fichiers
# --------------------------------------------------------------------------- #
def is_pipeline_file(rel_path: str) -> bool:
    low = rel_path.lower()
    name = low.split("/")[-1]
    if not name.endswith((".yml", ".yaml")):
        return False
    return name in (".gitlab-ci.yml", ".gitlab-ci.yaml") or name.endswith((".gitlab-ci.yml", ".gitlab-ci.yaml")) \
        or "/.gitlab/" in f"/{low}"


def is_component(path: str) -> bool:
    """Composant CI/CD : templates/*.yml commençant par un en-tête spec."""
    if "/templates/" not in path.replace("\\", "/"):
        return False
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            head = fh.read(2000)
    except OSError:
        return False
    return bool(re.search(r"^spec:\s*$", head, re.M)) and "\n---" in head + "\n"


def check_files(report, root: str) -> dict:
    stats = {"files": 0, "pipelines": 0}
    root_dir = root if os.path.isdir(root) else os.path.dirname(root)
    todo, seen = [], set()
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in k8s.SKIP_DIRS)
        for f in sorted(filenames):
            path = os.path.join(dirpath, f)
            relp = os.path.relpath(path, root_dir).replace("\\", "/")
            if is_pipeline_file(relp) or (f.lower().endswith((".yml", ".yaml")) and is_component(path)):
                todo.append(path)

    repos = {}  # dossier du .gitlab-ci.yml -> texte de la pipeline (fichier + include locaux)
    while todo:
        path = os.path.normpath(todo.pop(0))
        if path in seen or not os.path.isfile(path):
            continue
        seen.add(path)
        shown = k8s.rel(path, root) or os.path.basename(path)
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        stats["files"] += 1
        fr = FileReport(report, shown, text.splitlines())
        try:
            docs = list(yaml.load_all(text, Loader=LineLoader))  # noqa: S506 (SafeLoader + numéros de ligne)
        except yaml.YAMLError as exc:
            fr.add("GLC-R06", None, str(exc).splitlines()[0][:160])
            continue
        local = check_pipeline(fr, docs)
        for i, ln in enumerate(text.splitlines(), 1):
            if k8s.PRIVATE_MATERIAL.search(ln):
                fr.add("GLC-S02", i, "motif de clé ou de jeton détecté")

        # Racine du projet : dossier du .gitlab-ci.yml (les include local sont relatifs à cette racine)
        base = os.path.dirname(path)
        if os.path.basename(path).lower() in (".gitlab-ci.yml", ".gitlab-ci.yaml"):
            stats["pipelines"] += 1
            repos[base] = repos.get(base, "") + text
        else:
            for repo in repos:
                if path.startswith(repo + os.sep):
                    repos[repo] += text
                    base = repo
        for pattern in local:
            pattern = pattern.lstrip("/")
            if any(c in pattern for c in "*?["):
                for dirpath, _, filenames in os.walk(base):
                    for f in filenames:
                        cand = os.path.relpath(os.path.join(dirpath, f), base).replace("\\", "/")
                        if fnmatch.fnmatch(cand, pattern):
                            todo.append(os.path.join(dirpath, f))
            else:
                todo.append(os.path.join(base, pattern))
    for repo, text in sorted(repos.items()):
        if not SECURITY_MARKERS.search(text):
            report.add("GLC-C01", k8s.rel(os.path.join(repo, ".gitlab-ci.yml"), root) or ".gitlab-ci.yml",
                       "ni SAST, ni détection de secrets, ni analyse des dépendances")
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
    print(f"\n{len(CATALOG)} contrôles GitLab CI.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités des pipelines GitLab CI/CD (analyse statique)")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Dépôt contenant .gitlab-ci.yml (ou un dossier de composants). Répétable.")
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
        print("Erreur : indiquer au moins un --path (dépôt contenant .gitlab-ci.yml).", file=sys.stderr)
        return 2
    if yaml is None:
        print("Erreur : PyYAML est requis (pip install pyyaml).", file=sys.stderr)
        return 2

    report = k8s.Report()
    for root in args.path:
        if not os.path.exists(root):
            print(f"Erreur : chemin introuvable : {root}", file=sys.stderr)
            return 2
        print(f"[*] Pipelines GitLab CI dans {root}...", file=sys.stderr)
        st = check_files(report, root)
        print(f"    {st['pipelines']} pipeline(s), {st['files']} fichier(s) analysé(s)", file=sys.stderr)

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
