#!/usr/bin/env python3
"""
jenkins.py - Audit des vulnérabilités Jenkins : pipelines, configuration et version (analyse statique du dépôt).

Familles de contrôles (liste détaillée : python jenkins.py --list-checks) :
  JNK-P  Pipelines      : secret interpolé par Groovy dans sh, injection du titre / de la branche d'une PR ou
                          d'un paramètre, évaluation dynamique de Groovy, accès aux API internes de Jenkins
  JNK-S  Secrets        : secrets en clair (Jenkinsfile, JCasC, values Helm), clés privées, secrets affichés,
                          fichiers sensibles archivés
  JNK-A  Agents         : build sur le contrôleur, conteneur privilégié / docker.sock, curl | sh,
                          TLS désactivé, analyse de sécurité non bloquante
  JNK-D  Dépendances    : bibliothèque partagée sur une branche ou chargée dynamiquement, images non épinglées,
                          @Grab, plugins sans version
  JNK-C  Configuration  : sécurité désactivée, droits anonymes, inscription libre, exécuteurs sur le contrôleur,
                          contrôle agent -> contrôleur désactivé, Job DSL sans sandbox, signatures dangereuses
                          approuvées, HTML brut (Configuration as Code)
  JNK-V  Versions       : CVE-2024-23897 (lecture de fichiers via la CLI), CVE-2024-43044 (agents),
                          version ancienne

Fichiers analysés (--path, récursif) : Jenkinsfile*, *.jenkinsfile, *.groovy (bibliothèques partagées),
configuration JCasC (YAML avec une clé jenkins:), values du chart Helm jenkins (controller.JCasC...),
plugins.txt, Dockerfile / YAML référençant l'image jenkins/jenkins.

Exemption : commentaire « // guard:ignore JNK-A01 » (ou « # guard:ignore ... » en YAML) sur la ligne
concernée ou la ligne au-dessus.

Dépendance : PyYAML. Aucun accès à Jenkins.

Exemples :
  python jenkins.py --path .
  python jenkins.py --path . --fail-on HIGH
  python jenkins.py --list-checks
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

# Plus ancienne ligne LTS de Jenkins considérée comme récente (à mettre à jour : Jenkins ne corrige que la LTS courante)
JENKINS_MIN_SUPPORTED = (2, 528)

CATALOG = {
    # ---- Pipelines -------------------------------------------------------------
    "JNK-P01": ("HIGH", "jnk-pipeline", "Secret interpolé par Groovy dans une commande (sh \"...${PASSWORD}...\")",
                "Utiliser des guillemets simples : sh 'cmd \"$PASSWORD\"' (le shell lit la variable, le secret "
                "n'apparaît ni dans la ligne de commande ni dans les journaux)."),
    "JNK-P02": ("HIGH", "jnk-pipeline", "Injection de commande : titre, auteur ou branche d'une PR interpolé dans sh",
                "Guillemets simples et variable d'environnement : sh 'echo \"$CHANGE_TITLE\"'."),
    "JNK-P03": ("MEDIUM", "jnk-pipeline", "Paramètre du build interpolé par Groovy dans une commande (params.X)",
                "Guillemets simples (sh 'cmd \"$X\"') ou validation stricte du paramètre (choice, regex)."),
    "JNK-P04": ("MEDIUM", "jnk-pipeline", "Évaluation dynamique de code Groovy (evaluate, GroovyShell, Eval)",
                "Ne pas évaluer de code construit à l'exécution ; utiliser des étapes ou une bibliothèque versionnée."),
    "JNK-P05": ("MEDIUM", "jnk-pipeline", "Accès aux API internes de Jenkins (Jenkins.instance, rawBuild)",
                "Éviter ces accès (approbation de script, contournement du bac à sable) ; utiliser les étapes prévues."),
    # ---- Secrets ---------------------------------------------------------------
    "JNK-S01": ("HIGH", "jnk-secret", "Secret en clair dans la configuration ou le pipeline",
                "Utiliser le magasin d'identifiants Jenkins (credentials(), withCredentials) ou ${VAR} en JCasC, "
                "puis faire tourner le secret."),
    "JNK-S02": ("CRITICAL", "jnk-secret", "Clé privée ou jeton d'accès dans un fichier",
                "Retirer la clé du dépôt et la révoquer immédiatement."),
    "JNK-S03": ("MEDIUM", "jnk-secret", "Secret ou environnement complet affiché dans les journaux",
                "Ne pas afficher les secrets (echo) ni l'environnement (env, printenv)."),
    "JNK-S04": ("MEDIUM", "jnk-secret", "Fichier sensible archivé avec le build (.env, kubeconfig, tfstate, clé...)",
                "Ne pas archiver ces fichiers (archiveArtifacts) : ils sont lisibles par tous ceux qui voient le job."),
    # ---- Agents et exécution ---------------------------------------------------
    "JNK-A01": ("HIGH", "jnk-agent", "Build exécuté sur le contrôleur Jenkins (master / built-in)",
                "Exécuter les builds sur des agents ; le contrôleur donne accès à JENKINS_HOME et à tous les secrets."),
    "JNK-A02": ("HIGH", "jnk-agent", "Conteneur privilégié ou socket Docker de l'hôte monté",
                "Éviter --privileged et /var/run/docker.sock (accès root à l'agent) ; utiliser Kaniko ou Buildah."),
    "JNK-A03": ("HIGH", "jnk-agent", "Script distant exécuté directement (curl | sh)",
                "Télécharger, vérifier la somme de contrôle ou la signature, puis exécuter."),
    "JNK-A04": ("MEDIUM", "jnk-agent", "Vérification TLS désactivée",
                "Retirer -k / --insecure / --no-check-certificate / GIT_SSL_NO_VERIFY et fournir l'AC."),
    "JNK-A05": ("LOW", "jnk-agent", "Analyse de sécurité non bloquante (|| true, catchError SUCCESS)",
                "Laisser l'analyse faire échouer le build, au moins sur la branche principale."),
    # ---- Dépendances -----------------------------------------------------------
    "JNK-D01": ("MEDIUM", "jnk-dep", "Bibliothèque partagée sur une branche ou chargée dynamiquement depuis un dépôt",
                "Épingler @Library('lib@v1.2.3') (tag ou SHA) et déclarer la bibliothèque côté administrateur."),
    "JNK-D02": ("MEDIUM", "jnk-dep", "Image de conteneur non épinglée (latest, sans tag ou tag flottant)",
                "Épingler une version précise, idéalement par digest (@sha256:...)."),
    "JNK-D03": ("LOW", "jnk-dep", "Dépendance téléchargée à l'exécution (@Grab)",
                "Fournir la dépendance dans une bibliothèque partagée ou une image d'agent maîtrisée."),
    "JNK-D04": ("LOW", "jnk-dep", "Plugin sans version figée (plugins.txt / installPlugins)",
                "Indiquer une version précise (nom:version) et la mettre à jour régulièrement."),
    # ---- Configuration (Jenkins Configuration as Code) -------------------------
    "JNK-C01": ("CRITICAL", "jnk-config", "Sécurité désactivée ou tout utilisateur administrateur",
                "authorizationStrategy : matrice de droits ou role-based ; jamais unsecured / loggedInUsersCanDoAnything."),
    "JNK-C02": ("HIGH", "jnk-config", "Droits accordés aux utilisateurs anonymes ou à tous les utilisateurs connectés",
                "Retirer anonymous / authenticated des permissions (au plus Overall/Read si nécessaire)."),
    "JNK-C03": ("HIGH", "jnk-config", "Contrôle d'accès agent -> contrôleur désactivé (remotingSecurity)",
                "remotingSecurity.enabled: true (un agent compromis ne doit pas agir sur le contrôleur)."),
    "JNK-C04": ("HIGH", "jnk-config", "Exécuteurs sur le contrôleur (numExecutors > 0)",
                "jenkins.numExecutors: 0 et builds sur des agents."),
    "JNK-C05": ("HIGH", "jnk-config", "Scripts Job DSL exécutés sans bac à sable (useScriptSecurity: false)",
                "security.globalJobDslSecurityConfiguration.useScriptSecurity: true."),
    "JNK-C06": ("HIGH", "jnk-config", "Inscription libre des utilisateurs (allowsSignup: true)",
                "allowsSignup: false, ou un annuaire (LDAP, OIDC)."),
    "JNK-C07": ("MEDIUM", "jnk-config", "HTML brut autorisé dans les descriptions (markupFormatter rawHtml)",
                "markupFormatter: plainText (ou safe HTML) : le HTML brut permet une XSS stockée."),
    "JNK-C08": ("HIGH", "jnk-config", "Signature dangereuse approuvée dans Script Security (exécution de commandes, "
                "accès à Jenkins)", "Retirer l'approbation (Runtime.exec, String.execute, Jenkins.getInstance, File...)."),
    "JNK-C09": ("LOW", "jnk-config", "URL de Jenkins en HTTP (unclassified.location.url)",
                "Servir Jenkins en HTTPS (reverse proxy TLS)."),
    # ---- Versions --------------------------------------------------------------
    "JNK-V01": ("CRITICAL", "jnk-version", "Jenkins vulnérable CVE-2024-23897 (lecture de fichiers via la CLI, "
                "jusqu'à l'exécution de code)", "Mettre à jour Jenkins (>= 2.442 ou LTS 2.426.3)."),
    "JNK-V02": ("CRITICAL", "jnk-version", "Jenkins vulnérable CVE-2024-43044 (lecture de fichiers du contrôleur "
                "par un agent)", "Mettre à jour Jenkins (>= 2.471, LTS 2.452.4 ou 2.462.1)."),
    "JNK-V03": ("MEDIUM", "jnk-version", "Version de Jenkins ancienne (plus de correctifs de sécurité)",
                "Mettre à jour vers la LTS courante."),
    "JNK-V04": ("INFO", "jnk-version", "Version de Jenkins", "Suivre les avis de sécurité Jenkins."),
    "JNK-X01": ("INFO", "jnk-config", "Fichier illisible (YAML invalide)", "Corriger la syntaxe du fichier."),
}

CATEGORIES = [("jnk-pipeline", "PIPELINES JENKINS"), ("jnk-secret", "SECRETS"), ("jnk-agent", "AGENTS ET EXÉCUTION"),
              ("jnk-dep", "DÉPENDANCES"), ("jnk-config", "CONFIGURATION JENKINS"), ("jnk-version", "VERSIONS JENKINS")]
k8s.CATALOG.update(CATALOG)
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
        k8s.CAT_LABEL[_cat] = _label

# (contrôle, première version hebdomadaire corrigée, versions LTS corrigées par ligne)
CVES = [("JNK-V01", (2, 442), {(2, 426): 3}),
        ("JNK-V02", (2, 471), {(2, 452): 4, (2, 462): 1})]

SHELL_STEP = re.compile(r"\b(sh|bat|powershell|pwsh)\b\s*\(?\s*(?:script\s*:\s*)?(\"\"\"|'''|\"|')")
CRED_VAR = re.compile(r"\b(?:variable|passwordVariable|keyFileVariable|passphraseVariable|tokenVariable|"
                      r"secretVariable|sshUserPrivateKeyVariable)\s*:\s*['\"](\w+)['\"]")
ENV_CRED = re.compile(r"^\s*(\w+)\s*=\s*credentials\s*\(", re.M)
INTERP = re.compile(r"(?<!\\)\$\{?\s*(?:env\.)?(\w+)")
PR_VARS = {"CHANGE_TITLE", "CHANGE_BRANCH", "CHANGE_AUTHOR", "CHANGE_AUTHOR_DISPLAY_NAME", "CHANGE_AUTHOR_EMAIL",
           "CHANGE_URL", "GIT_COMMIT_MESSAGE"}
BRANCH_VARS = {"BRANCH_NAME", "GIT_BRANCH", "TAG_NAME", "CHANGE_TARGET", "GIT_LOCAL_BRANCH"}
PARAMS = re.compile(r"(?<!\\)\$\{\s*params\.(\w+)|(?<!\\)\$params\.(\w+)")
GROOVY_ECHO = re.compile(r"\becho\s*\(?\s*\"([^\"\n]*)\"")
EVAL = re.compile(r"\bevaluate\s*\(|\bnew\s+GroovyShell\b|\bEval\.(me|x|xy|xyz)\s*\(")
INTERNALS = re.compile(r"\bJenkins\.(instance|get\(\)|getInstance\(\))|\bHudson\.instance\b|\bjenkins\.model\.Jenkins\b"
                       r"|\.getRawBuild\(\)|\brawBuild\b")
SECRET_ASSIGN = re.compile(r"^\s*(?:def\s+|String\s+|final\s+)?(\w+)\s*=\s*(['\"])([^'\"$\n]{4,})\2", re.M)
WITHENV_SECRET = re.compile(r"['\"](\w+)=([^'\"$\n]{4,})['\"]")
AGENT_CONTROLLER = re.compile(r"\bagent\s*\{\s*(?:node\s*\{\s*)?label\s*:?\s*['\"](master|built-in|controller)['\"]"
                              r"|\bnode\s*\(\s*['\"](master|built-in|controller)['\"]")
AGENT_ANY = re.compile(r"\bagent\s+any\b")
IMAGE_REF = re.compile(r"\bimage\s*:?\s*['\"]([^'\"\s]+)['\"]|^\s*-?\s*image:\s*([^\s'\"#]+)|docker\.image\(\s*['\"]([^'\"]+)",
                       re.M)
LIBRARY = re.compile(r"@Library\s*\(\s*\[?([^)\]]+)\]?\s*\)|\blibrary\s*\(?\s*(?:identifier\s*:\s*)?['\"]([^'\"]+)['\"]")
DYN_LIBRARY = re.compile(r"\blibrary\s*\(?[^\n]*retriever\s*:")
GRAB = re.compile(r"@Grab\s*\(")
ARCHIVE = re.compile(r"archiveArtifacts\s*\(?\s*(?:artifacts\s*:\s*)?['\"]([^'\"]+)['\"]")
SENSITIVE_FILE = re.compile(r"\.env\b|\.tfstate|tfplan|kubeconfig|\.kube/|id_rsa|id_ed25519|\.pem\b|\.key\b|\.p12\b"
                            r"|\.pfx\b|\.jks\b|credentials|secrets?\.(json|ya?ml|env)|\.npmrc|\.pypirc|\.netrc", re.I)
SCANNERS = r"(trivy|grype|gitleaks|trufflehog|semgrep|snyk|sonar-scanner|dependency-check|bandit|checkov|kics|guard)"
NONBLOCKING = re.compile(rf"\b{SCANNERS}\b[^\n]*\|\|\s*true|catchError\s*\([^)]*buildResult\s*:\s*['\"]SUCCESS", re.I)
CURL_PIPE = re.compile(r"\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+(-\S+\s+)*)?(ba|z|da|k)?sh\b|(ba)?sh\s+<\(\s*(curl|wget)",
                       re.I)
TLS_OFF = re.compile(r"\bcurl\b[^\n|;]*\s(-k|--insecure)\b|--no-check-certificate|sslVerify\s*=?\s*false"
                     r"|GIT_SSL_NO_VERIFY\s*=\s*['\"]?(1|true)|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|--trusted-host"
                     r"|strict-ssl\s+false|--tls-verify\s*=\s*false|--insecure-skip-tls-verify|PYTHONHTTPSVERIFY\s*=\s*0"
                     r"|--skip-tls-verify|-Dmaven\.wagon\.http\.ssl\.insecure=true", re.I)
PRIVILEGED = re.compile(r"--privileged\b|/var/run/docker\.sock|privileged\s*:\s*true")
CMD_SECRET = re.compile(r"(--?(password|passwd|pass|token|api[-_]?key|secret)[= ]|\b[A-Z_]*(PASSWORD|TOKEN|SECRET)[A-Z_]*=)"
                        r"['\"]?(?![$%{(\\])([^\s'\"]{4,})", re.I)
ECHO_SECRET = re.compile(r"\b(echo|printf|Write-Host)\b[^\n]*\$\{?\w*(PASSWORD|PASSWD|TOKEN|SECRET|API_?KEY"
                         r"|PRIVATE_?KEY|_PSW)\w*", re.I)
ENV_DUMP = re.compile(r"(^|[;&|]\s*)(env|printenv|set|export\s+-p)\s*($|\||;|>)", re.M)
IMAGE_LINE = re.compile(r"^\s*FROM\s|^\s*-?\s*['\"]?image['\"]?\s*:", re.I)
JENKINS_IMAGE = re.compile(r"(?<![\w/-])(?:docker\.io/)?jenkins/jenkins(?::([\w.\-]+))?(?:@sha256:[0-9a-f]+)?(?![\w/-])")
DANGEROUS_SIGNATURES = re.compile(r"Runtime\s+exec|java\.lang\.ProcessBuilder|DefaultGroovyMethods\s+execute"
                                  r"|jenkins\.model\.Jenkins\s+getInstance|hudson\.model\.Hudson|new\s+java\.io\.File"
                                  r"|java\.lang\.Class\s+forName|GroovyShell|getRawBuild|ScriptApproval", re.I)
ENCRYPTED = re.compile(r"^\{[A-Za-z0-9+/=]{20,}\}$")
PLACEHOLDER = re.compile(r"change[_-]?(me|it|this)|replace[_-]?me|example|xxxx|todo|^<.*>$", re.I)
IGNORE_COMMENT = re.compile(r"guard:ignore[=: ]\s*([A-Z0-9 ,\-]+)", re.I)
BRANCH_REFS = {"main", "master", "develop", "dev", "trunk", "head", "latest", "stable", "release"}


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

    def __init__(self, report, shown: str, lines: list[str], fixed_line: int | None = None):
        self.report, self.shown, self.lines, self.fixed_line = report, shown, lines, fixed_line

    def at(self, fixed_line: int) -> "FileReport":
        """Vue dont tous les résultats pointent une ligne donnée (YAML imbriqué dans une chaîne)."""
        return FileReport(self.report, self.shown, self.lines, fixed_line)

    def add(self, cid: str, ln: int | None, detail: str = "", severity: str | None = None, label: str = "") -> None:
        ln = self.fixed_line or ln
        if ln:
            for i in (ln - 2, ln - 1):
                if 0 <= i < len(self.lines):
                    m = IGNORE_COMMENT.search(self.lines[i])
                    if m and cid in {c.strip().upper() for c in m.group(1).split(",")}:
                        return
        target = f"{self.shown}:{ln}" if ln else self.shown
        self.report.add(cid, f"{target} {label}".strip(), detail, severity)


def secret_literal(key, value) -> bool:
    if isinstance(value, bool) or value is None or isinstance(value, (dict, list)):
        return False
    v = str(value).strip()
    if len(v) < 4 or v.startswith(("$", "%", "{{")) or ENCRYPTED.match(v):
        return False
    if re.search(r"(_id|id|_name|name|_ref|_file|_path|_url|_user|_username|variable|description)$", str(key), re.I):
        return False
    return k8s.is_secret_value(str(key), v)


def report_secret(fr: FileReport, ln, key: str, value, label: str = "") -> None:
    if PLACEHOLDER.search(str(value)):
        fr.add("JNK-S01", ln, f"{key} = **** (valeur d'exemple à remplacer)", "LOW", label=label)
    else:
        fr.add("JNK-S01", ln, f"{key} = ****", label=label)


def image_issue(ref: str) -> str | None:
    ref = ref.strip()
    if not ref or "$" in ref or "@sha256:" in ref:
        return None
    last = ref.split("/")[-1]
    if ":" not in last or last.endswith(":latest"):
        return "MEDIUM"
    return None if re.search(r"\d", last.rsplit(":", 1)[1]) else "LOW"


# --------------------------------------------------------------------------- #
# Versions de Jenkins
# --------------------------------------------------------------------------- #
def parse_jenkins_tag(tag: str) -> tuple[int, ...] | None:
    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?(?![\d.])", tag or "")
    if not m:
        return None
    return tuple(int(x) for x in m.groups() if x is not None)


def vulnerable(ver: tuple[int, ...], weekly_fix: tuple[int, int], lts_fixes: dict) -> bool:
    if len(ver) == 2:  # version hebdomadaire
        return ver < weekly_fix
    line_ = ver[:2]
    if line_ in lts_fixes:
        return ver[2] < lts_fixes[line_]
    return line_ < max(lts_fixes)


def check_version(fr: FileReport, ln: int, image: str, tag: str | None) -> None:
    ver = parse_jenkins_tag(tag or "")
    if ver is None:
        fr.add("JNK-D02", ln, f"{image} (version de Jenkins non figée)")
        return
    shown = ".".join(map(str, ver))
    fr.add("JNK-V04", ln, f"Jenkins {shown} ({'LTS' if len(ver) == 3 else 'hebdomadaire'})")
    for cid, weekly_fix, lts_fixes in CVES:
        if vulnerable(ver, weekly_fix, lts_fixes):
            fr.add(cid, ln, f"Jenkins {shown}")
    if ver[:2] < JENKINS_MIN_SUPPORTED:
        fr.add("JNK-V03", ln, f"Jenkins {shown} < {JENKINS_MIN_SUPPORTED[0]}.{JENKINS_MIN_SUPPORTED[1]}")


def scan_jenkins_images(fr: FileReport, text: str) -> None:
    for i, ln_text in enumerate(text.splitlines(), 1):
        if ln_text.lstrip().startswith(("#", "//")) or not IMAGE_LINE.search(ln_text):
            continue  # seules les lignes FROM (Dockerfile) et image: (YAML) déploient une image
        for m in JENKINS_IMAGE.finditer(ln_text):
            check_version(fr, i, m.group(0), m.group(1))


# --------------------------------------------------------------------------- #
# Pipelines (Jenkinsfile, Groovy)
# --------------------------------------------------------------------------- #
def strip_comments(text: str) -> str:
    """Remplace les commentaires Groovy par des espaces (positions et numéros de ligne conservés)."""
    out, i, n = [], 0, len(text)
    quote = None
    while i < n:
        c = text[i]
        if quote:
            if text.startswith(quote, i) and (len(quote) == 3 or text[i - 1] != "\\"):
                out.append(quote)
                i += len(quote)
                quote = None
                continue
            out.append(c)
            i += 1
            continue
        for q in ('"""', "'''", '"', "'"):
            if text.startswith(q, i):
                quote = q
                break
        if quote:
            out.append(quote)
            i += len(quote)
            continue
        if text.startswith("//", i) and (i == 0 or text[i - 1] != ":"):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
            continue
        out.append(c)
        i += 1
    return "".join(out)


def shell_strings(text: str):
    """(étape, guillemet, contenu, position du contenu) pour chaque sh / bat / powershell."""
    for m in SHELL_STEP.finditer(text):
        q, start = m.group(2), m.end()
        if len(q) == 3:
            end = text.find(q, start)
        else:
            end, j = -1, start
            while j < len(text) and text[j] != "\n":
                if text[j] == q and text[j - 1] != "\\":
                    end = j
                    break
                j += 1
        if end < 0:
            continue
        yield m.group(1), q, text[start:end], start


def lineno(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def check_groovy(fr: FileReport, raw: str) -> None:
    text = strip_comments(raw)
    creds = set(CRED_VAR.findall(text))
    for name in ENV_CRED.findall(text):
        creds |= {name, f"{name}_PSW"}

    groovy_only = list(text)  # texte Groovy sans le contenu des commandes shell (pour les echo Groovy)
    for step, q, content, pos in shell_strings(text):
        groovy_only[pos:pos + len(content)] = re.sub(r"[^\n]", " ", content)
        interpolated = q in ('"', '"""')
        if interpolated:
            for m in INTERP.finditer(content):
                var = m.group(1)
                ln = lineno(text, pos + m.start())
                if var in creds:
                    fr.add("JNK-P01", ln, f"{step} {q}...${{{var}}}...{q}")
                elif var in PR_VARS:
                    fr.add("JNK-P02", ln, f"${{{var}}} dans {step}")
                elif var in BRANCH_VARS:
                    fr.add("JNK-P02", ln, f"${{{var}}} dans {step} (nom de branche)", "MEDIUM")
            for m in PARAMS.finditer(content):
                fr.add("JNK-P03", lineno(text, pos + m.start()), f"params.{m.group(1) or m.group(2)} dans {step}")
        for regex, cid in ((CURL_PIPE, "JNK-A03"), (TLS_OFF, "JNK-A04")):
            m = regex.search(content)
            if m:
                fr.add(cid, lineno(text, pos + m.start()), m.group(0).strip()[:100])
        m = CMD_SECRET.search(content)
        if m:
            fr.add("JNK-S01", lineno(text, pos + m.start()), f"{m.group(1).strip()}****")
        shown = [x for x in content.splitlines() if ECHO_SECRET.search(x) and not re.search(r"\|(?!\|)|>", x)]
        if shown:
            fr.add("JNK-S03", lineno(text, pos + content.find(shown[0])), ECHO_SECRET.search(shown[0]).group(0)[:80])
        elif ENV_DUMP.search(content):
            fr.add("JNK-S03", lineno(text, pos + ENV_DUMP.search(content).start()),
                   "environnement complet affiché (env / printenv)", "LOW")

    for m in GROOVY_ECHO.finditer("".join(groovy_only)):
        for v in INTERP.finditer(m.group(1)):
            if v.group(1) in creds:
                fr.add("JNK-S03", lineno(text, m.start()), f"echo \"...${{{v.group(1)}}}...\"")
    for regex, cid in ((EVAL, "JNK-P04"), (INTERNALS, "JNK-P05"), (AGENT_CONTROLLER, "JNK-A01"),
                       (PRIVILEGED, "JNK-A02"), (NONBLOCKING, "JNK-A05"), (DYN_LIBRARY, "JNK-D01"), (GRAB, "JNK-D03")):
        for m in regex.finditer(text):
            fr.add(cid, lineno(text, m.start()), m.group(0).strip()[:90])
    for m in AGENT_ANY.finditer(text):
        fr.add("JNK-A01", lineno(text, m.start()), "agent any : le build peut tourner sur le contrôleur", "LOW")

    for m in SECRET_ASSIGN.finditer(text):
        if secret_literal(m.group(1), m.group(3)):
            report_secret(fr, lineno(text, m.start(1)), m.group(1), m.group(3))
    for m in re.finditer(r"withEnv\s*\(\s*\[([^\]]*)\]", text):
        for e in WITHENV_SECRET.finditer(m.group(1)):
            if secret_literal(e.group(1), e.group(2)):
                report_secret(fr, lineno(text, m.start()), e.group(1), e.group(2))

    for m in IMAGE_REF.finditer(text):
        ref = m.group(1) or m.group(2) or m.group(3)
        sev = image_issue(ref)
        if sev and not JENKINS_IMAGE.search(ref):
            fr.add("JNK-D02", lineno(text, m.start()), ref + (" (tag flottant)" if sev == "LOW" else ""), sev)
    for m in LIBRARY.finditer(text):
        for lib in re.findall(r"['\"]([^'\"]+)['\"]", m.group(1)) if m.group(1) else [m.group(2)]:
            name, _, version = lib.partition("@")
            if version and (version.lower() in BRANCH_REFS or not re.match(r"v?\d|[0-9a-f]{40}$", version)):
                fr.add("JNK-D01", lineno(text, m.start()), f"{lib} (branche)")
    for m in ARCHIVE.finditer(text):
        if SENSITIVE_FILE.search(m.group(1)):
            fr.add("JNK-S04", lineno(text, m.start()), m.group(1))


# --------------------------------------------------------------------------- #
# Configuration as Code (JCasC) et values du chart Helm
# --------------------------------------------------------------------------- #
def walk_secrets(fr: FileReport, node, path: str = "") -> None:
    if isinstance(node, dict):
        for k, v in items(node):
            p = f"{path}.{k}" if path else str(k)
            if isinstance(v, (dict, list)):
                walk_secrets(fr, v, p)
            elif secret_literal(k, v):
                report_secret(fr, line(node, k), p, v)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk_secrets(fr, v, f"{path}[{i}]")


def permission_entries(matrix) -> list[tuple[str, str, int]]:
    """Normalise les deux formats de matrice : « Perm:sid » / « TYPE:Perm:sid » et entries: [{user: {...}}]."""
    out = []
    if not isinstance(matrix, dict):
        return out
    for p in as_list(matrix.get("permissions")):
        parts = str(p).split(":")
        if len(parts) >= 2:
            out.append((parts[-2], parts[-1], line(matrix, "permissions")))
    for e in as_list(matrix.get("entries")):
        for kind, body in items(e):
            if isinstance(body, dict):
                for perm in as_list(body.get("permissions")):
                    out.append((str(perm), str(body.get("name", "")), line(e)))
    return out


def check_casc(fr: FileReport, doc: dict) -> None:
    jenkins = doc.get("jenkins") if isinstance(doc.get("jenkins"), dict) else {}
    auth = jenkins.get("authorizationStrategy")
    ln_auth = line(jenkins, "authorizationStrategy")
    if auth == "unsecured" or (isinstance(auth, dict) and "unsecured" in auth):
        fr.add("JNK-C01", ln_auth, "authorizationStrategy: unsecured (aucune authentification)")
    elif isinstance(auth, dict) and "loggedInUsersCanDoAnything" in auth:
        anon = is_true((auth.get("loggedInUsersCanDoAnything") or {}).get("allowAnonymousRead"))
        fr.add("JNK-C01", ln_auth, "loggedInUsersCanDoAnything" + (" + allowAnonymousRead" if anon else ""),
               None if anon else "HIGH")
    for key in ("globalMatrix", "projectMatrix"):
        for perm, sid, ln in permission_entries(auth.get(key) if isinstance(auth, dict) else None):
            if sid not in ("anonymous", "authenticated"):
                continue
            if perm.endswith("Administer"):
                fr.add("JNK-C02", ln, f"{perm} : {sid}", "CRITICAL")
            elif perm not in ("Overall/Read", "Job/Read", "View/Read"):
                fr.add("JNK-C02", ln, f"{perm} : {sid}")
            elif sid == "anonymous" and perm == "Overall/Read":
                fr.add("JNK-C02", ln, "lecture anonyme (Overall/Read : anonymous)", "LOW")
    realm = jenkins.get("securityRealm")
    local = realm.get("local") if isinstance(realm, dict) else None
    if isinstance(local, dict) and is_true(local.get("allowsSignup")):
        fr.add("JNK-C06", line(local, "allowsSignup"))
    executors = jenkins.get("numExecutors")
    if isinstance(executors, int) and executors > 0:
        fr.add("JNK-C04", line(jenkins, "numExecutors"), f"numExecutors: {executors}")
    remoting = jenkins.get("remotingSecurity")
    if isinstance(remoting, dict) and remoting.get("enabled") is False:
        fr.add("JNK-C03", line(remoting, "enabled"))
    fmt = jenkins.get("markupFormatter")
    if fmt == "rawHtml" or (isinstance(fmt, dict) and "rawHtml" in fmt):
        fr.add("JNK-C07", line(jenkins, "markupFormatter"))

    security = doc.get("security") if isinstance(doc.get("security"), dict) else {}
    dsl = security.get("globalJobDslSecurityConfiguration")
    if isinstance(dsl, dict) and dsl.get("useScriptSecurity") is False:
        fr.add("JNK-C05", line(dsl, "useScriptSecurity"))
    approval = security.get("scriptApproval")
    if isinstance(approval, dict):
        for sig in as_list(approval.get("approvedSignatures")):
            if DANGEROUS_SIGNATURES.search(str(sig)):
                fr.add("JNK-C08", line(approval, "approvedSignatures"), str(sig)[:100])

    location = ((doc.get("unclassified") or {}).get("location") if isinstance(doc.get("unclassified"), dict) else None)
    if isinstance(location, dict) and str(location.get("url", "")).startswith("http://"):
        fr.add("JNK-C09", line(location, "url"), location["url"])
    walk_secrets(fr, doc)


def is_casc(doc) -> bool:
    return isinstance(doc, dict) and (isinstance(doc.get("jenkins"), dict)
                                      or (isinstance(doc.get("security"), dict) and "unclassified" in doc))


def jenkins_controller(doc) -> dict | None:
    """Section controller des values du chart Helm jenkins (jenkinsci/helm-charts)."""
    ctl = doc.get("controller") if isinstance(doc, dict) else None
    if not isinstance(ctl, dict):
        return None
    markers = ("JCasC", "installPlugins", "adminPassword", "adminUser", "jenkinsUrl", "numExecutors")
    image = json.dumps(ctl.get("image"), default=str) + str(ctl.get("repository", ""))
    return ctl if any(k in ctl for k in markers) or "jenkins" in image else None


def check_plugin_list(fr: FileReport, plugins, ln: int) -> None:
    for p in as_list(plugins):
        p = str(p).strip()
        if not p or p.startswith("#"):
            continue
        name, _, version = p.partition(":")
        if not version or version.lower() in ("latest", "experimental") or version.startswith("incrementals"):
            fr.add("JNK-D04", ln, p)


def load_nested(fr: FileReport, text: str, ln: int):
    try:
        return yaml.load(text, Loader=LineLoader)  # noqa: S506
    except yaml.YAMLError as exc:
        fr.add("JNK-X01", ln, f"JCasC imbriqué : {str(exc).splitlines()[0][:120]}")
        return None


def check_helm_values(fr: FileReport, ctl: dict) -> None:
    if secret_literal("adminPassword", ctl.get("adminPassword")):
        report_secret(fr, line(ctl, "adminPassword"), "controller.adminPassword", ctl["adminPassword"])
    for key in ("installPlugins", "additionalPlugins"):
        if isinstance(ctl.get(key), list):
            check_plugin_list(fr, ctl[key], line(ctl, key))
    image = ctl.get("image") if isinstance(ctl.get("image"), dict) else {}
    tag = image.get("tag", ctl.get("tag"))
    repo = str(image.get("repository", ctl.get("image") if isinstance(ctl.get("image"), str) else "jenkins/jenkins"))
    if tag is not None and "jenkins/jenkins" in repo:
        check_version(fr, line(image, "tag") if image else line(ctl, "tag"), f"{repo}:{tag}", str(tag))
    executors = ctl.get("numExecutors")
    if isinstance(executors, int) and executors > 0:
        fr.add("JNK-C04", line(ctl, "numExecutors"), f"controller.numExecutors: {executors}")
    jcasc = ctl.get("JCasC") if isinstance(ctl.get("JCasC"), dict) else {}
    for name, script in items(jcasc.get("configScripts")):
        if isinstance(script, str):
            ln = line(jcasc.get("configScripts"), name)
            sub = load_nested(fr, script, ln)
            if isinstance(sub, dict):
                check_casc(fr.at(ln), sub)
    for key in ("securityRealm", "authorizationStrategy"):
        if isinstance(jcasc.get(key), str):
            ln = line(jcasc, key)
            sub = load_nested(fr, jcasc[key], ln)
            if sub is not None:
                check_casc(fr.at(ln), {"jenkins": {key: sub}})


# --------------------------------------------------------------------------- #
# Découverte des fichiers
# --------------------------------------------------------------------------- #
def file_kind(name: str) -> str | None:
    low = name.lower()
    if low.startswith("jenkinsfile") or low.endswith((".jenkinsfile", ".groovy", ".gvy")):
        return "groovy"
    if low == "plugins.txt":
        return "plugins"
    if low.endswith((".yml", ".yaml")):
        return "yaml"
    if low.startswith(("dockerfile", "containerfile")) or low.endswith(".dockerfile"):
        return "docker"
    return None


def check_files(report, root: str) -> dict:
    stats = {"pipelines": 0, "casc": 0, "other": 0}
    root_dir = root if os.path.isdir(root) else os.path.dirname(root)
    paths = [root] if os.path.isfile(root) else []
    for dirpath, dirnames, filenames in os.walk(root_dir) if not paths else ():
        dirnames[:] = sorted(d for d in dirnames if d not in k8s.SKIP_DIRS)
        paths += [os.path.join(dirpath, f) for f in sorted(filenames)]
    for path in paths:
        kind = file_kind(os.path.basename(path))
        if kind is None:
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        shown = k8s.rel(path, root) or os.path.basename(path)
        fr = FileReport(report, shown, text.splitlines())
        if kind == "groovy":
            check_groovy(fr, text)
            stats["pipelines"] += 1
        elif kind == "plugins":
            for i, ln_text in enumerate(text.splitlines(), 1):
                check_plugin_list(fr, [ln_text], i)
            stats["other"] += 1
        elif kind == "docker":
            scan_jenkins_images(fr, text)
        else:
            if "jenkins" not in text.lower():
                continue  # YAML sans rapport avec Jenkins : ignoré sans lecture
            try:
                docs = list(yaml.load_all(text, Loader=LineLoader))  # noqa: S506
            except yaml.YAMLError as exc:
                if re.search(r"^\s*jenkins\s*:", text, re.M):
                    fr.add("JNK-X01", None, str(exc).splitlines()[0][:160])
                continue
            matched = False
            for doc in docs:
                if is_casc(doc):
                    check_casc(fr, doc)
                    matched = True
                ctl = jenkins_controller(doc)
                if ctl:
                    check_helm_values(fr, ctl)
                    matched = True
            if matched:
                stats["casc"] += 1
            else:
                scan_jenkins_images(fr, text)
        for i, ln_text in enumerate(text.splitlines(), 1):
            if kind in ("groovy", "yaml") and k8s.PRIVATE_MATERIAL.search(ln_text):
                fr.add("JNK-S02", i, "motif de clé ou de jeton détecté")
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
    print(f"\n{len(CATALOG)} contrôles Jenkins.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités Jenkins (pipelines, JCasC, version)")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Dépôt contenant des Jenkinsfile, une configuration JCasC ou des values Helm. Répétable.")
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
        print("Erreur : indiquer au moins un --path (dépôt contenant un Jenkinsfile ou une configuration JCasC).",
              file=sys.stderr)
        return 2
    if yaml is None:
        print("Erreur : PyYAML est requis (pip install pyyaml).", file=sys.stderr)
        return 2

    report = k8s.Report()
    for root in args.path:
        if not os.path.exists(root):
            print(f"Erreur : chemin introuvable : {root}", file=sys.stderr)
            return 2
        print(f"[*] Jenkins dans {root}...", file=sys.stderr)
        st = check_files(report, root)
        print(f"    {st['pipelines']} pipeline(s) / fichier(s) Groovy, {st['casc']} configuration(s) JCasC / Helm",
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
