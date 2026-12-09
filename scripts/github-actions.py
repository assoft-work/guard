#!/usr/bin/env python3
"""
github-actions.py - Audit des vulnérabilités des workflows GitHub Actions (analyse statique du dépôt).

Familles de contrôles (liste détaillée : python github-actions.py --list-checks) :
  GHA-T  Déclencheurs   : pull_request_target / workflow_run avec checkout du code de la PR, injection de
                          ${{ github.event... }} dans run, commandes de workflow non sécurisées
  GHA-P  Permissions    : GITHUB_TOKEN write-all ou non déclaré, jeton persisté par actions/checkout
  GHA-S  Secrets        : secrets en clair, clés privées, secrets affichés dans les journaux,
                          toJSON(secrets), secrets: inherit
  GHA-D  Dépendances    : actions et workflows réutilisables non épinglés sur un SHA, images non épinglées,
                          mises à jour des actions non automatisées (Dependabot)
  GHA-R  Exécution      : runner auto-hébergé sur des PR, curl | sh, TLS désactivé, conteneur privilégié /
                          docker.sock, analyse de sécurité non bloquante

Fichiers analysés (--path, récursif) : .github/workflows/*.yml, action.yml (actions composites / Docker),
.github/dependabot.yml.

Exemption : commentaire « # guard:ignore GHA-D01,GHA-P02 » sur la ligne concernée ou la ligne au-dessus.

Dépendance : PyYAML. Aucun accès à GitHub.

Exemples :
  python github-actions.py --path .
  python github-actions.py --path . --fail-on HIGH
  python github-actions.py --list-checks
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
    "GHA-T01": ("CRITICAL", "gha-trigger", "pull_request_target / workflow_run avec checkout du code de la PR",
                "Ne pas exécuter le code de la PR dans un workflow privilégié : utiliser pull_request, ou séparer "
                "en deux workflows (un sans secrets qui construit, un privilégié qui ne fait que publier)."),
    "GHA-T02": ("LOW", "gha-trigger", "Déclencheur privilégié sur du code externe (pull_request_target / workflow_run)",
                "Vérifier qu'aucun code de la PR n'est exécuté et limiter les permissions du workflow."),
    "GHA-T03": ("HIGH", "gha-trigger", "Injection de script : donnée contrôlée par l'utilisateur dans run",
                "Passer la valeur par une variable d'environnement (env: TITLE: ${{ ... }}) puis utiliser \"$TITLE\"."),
    "GHA-T04": ("HIGH", "gha-trigger", "Commandes de workflow non sécurisées autorisées (ACTIONS_ALLOW_UNSECURE_COMMANDS)",
                "Retirer la variable (set-env / add-path permettent l'injection de variables)."),
    # ---- Permissions -----------------------------------------------------------
    "GHA-P01": ("MEDIUM", "gha-perm", "Permissions du GITHUB_TOKEN : write-all",
                "Déclarer les permissions minimales (permissions: contents: read, puis par job)."),
    "GHA-P02": ("LOW", "gha-perm", "Permissions du GITHUB_TOKEN non déclarées",
                "Ajouter permissions: contents: read au niveau du workflow (sinon droits par défaut du dépôt)."),
    "GHA-P03": ("LOW", "gha-perm", "Jeton persisté par actions/checkout (persist-credentials)",
                "with: persist-credentials: false si le job ne pousse pas sur le dépôt."),
    # ---- Secrets ---------------------------------------------------------------
    "GHA-S01": ("HIGH", "gha-secret", "Secret en clair dans le workflow",
                "Utiliser un secret GitHub (${{ secrets.NOM }}) ou un fournisseur OIDC, puis faire tourner le secret."),
    "GHA-S02": ("CRITICAL", "gha-secret", "Clé privée ou jeton d'accès dans un fichier de workflow",
                "Retirer la clé du dépôt et la révoquer immédiatement."),
    "GHA-S03": ("MEDIUM", "gha-secret", "Secret ou environnement complet affiché dans les journaux",
                "Ne pas afficher les secrets (echo) ni l'environnement (env, printenv)."),
    "GHA-S04": ("HIGH", "gha-secret", "Tous les secrets sérialisés (toJSON(secrets))",
                "Référencer uniquement les secrets nécessaires."),
    "GHA-S05": ("LOW", "gha-secret", "Tous les secrets transmis au workflow réutilisable (secrets: inherit)",
                "Ne transmettre que les secrets nécessaires."),
    # ---- Dépendances -----------------------------------------------------------
    "GHA-D01": ("MEDIUM", "gha-dep", "Action non épinglée sur un SHA de commit",
                "uses: owner/action@<SHA de 40 caractères> # vX.Y (un tag peut être déplacé par l'éditeur)."),
    "GHA-D02": ("MEDIUM", "gha-dep", "Image de conteneur non épinglée (latest, sans tag ou sans digest)",
                "Épingler une version précise, idéalement par digest (@sha256:...)."),
    "GHA-D03": ("LOW", "gha-dep", "Mises à jour des actions non automatisées (Dependabot)",
                "Ajouter package-ecosystem: github-actions dans .github/dependabot.yml (ou Renovate)."),
    # ---- Exécution et runners --------------------------------------------------
    "GHA-R01": ("MEDIUM", "gha-run", "Runner auto-hébergé exécutant des pull requests",
                "Utiliser des runners hébergés par GitHub ou éphémères pour le code non fiable."),
    "GHA-R02": ("HIGH", "gha-run", "Script distant exécuté directement (curl | sh)",
                "Télécharger, vérifier la somme de contrôle ou la signature, puis exécuter ; ou utiliser une action épinglée."),
    "GHA-R03": ("MEDIUM", "gha-run", "Vérification TLS désactivée dans une commande",
                "Retirer -k / --insecure / --no-check-certificate / sslVerify=false et fournir l'AC."),
    "GHA-R04": ("HIGH", "gha-run", "Conteneur privilégié ou socket Docker monté",
                "Éviter --privileged et /var/run/docker.sock (accès root au runner) : utiliser buildx sans privilèges."),
    "GHA-R05": ("LOW", "gha-run", "Analyse de sécurité non bloquante (continue-on-error: true)",
                "Rendre l'étape d'analyse bloquante, au moins sur la branche principale."),
    "GHA-R06": ("INFO", "gha-run", "Fichier de workflow illisible (YAML invalide)", "Corriger la syntaxe du fichier."),
}

CATEGORIES = [("gha-trigger", "DÉCLENCHEURS ET INJECTION"), ("gha-perm", "PERMISSIONS"), ("gha-secret", "SECRETS"),
              ("gha-dep", "DÉPENDANCES"), ("gha-run", "EXÉCUTION ET RUNNERS")]
# Les rapports et l'affichage de kubernetes.py servent aussi pour GitHub Actions : on y déclare les contrôles GHA.
k8s.CATALOG.update(CATALOG)
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
        k8s.CAT_LABEL[_cat] = _label

CURL_PIPE = re.compile(r"\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+(-\S+\s+)*)?(ba|z|da|k)?sh\b|(ba)?sh\s+<\(\s*(curl|wget)",
                       re.I)
TLS_OFF = re.compile(r"\bcurl\b[^\n|;]*\s(-k|--insecure)\b|--no-check-certificate|sslVerify\s*=?\s*false"
                     r"|GIT_SSL_NO_VERIFY\s*=\s*(1|true)|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|--trusted-host"
                     r"|strict-ssl\s+false|--tls-verify\s*=\s*false|--insecure-skip-tls-verify|PYTHONHTTPSVERIFY\s*=\s*0",
                     re.I)
PRIVILEGED = re.compile(r"--privileged\b|/var/run/docker\.sock")
CMD_SECRET = re.compile(r"(--?(password|passwd|pass|token|api[-_]?key|secret)[= ]|\b[A-Z_]*(PASSWORD|TOKEN|SECRET)[A-Z_]*=)"
                        r"['\"]?(?![$%{(])([^\s'\"]{4,})", re.I)
ECHO_SECRET = re.compile(r"\b(echo|printf|Write-Host)\b[^\n]*(\$\{\{\s*secrets\.|\$\{?\w*(PASSWORD|PASSWD|TOKEN|SECRET"
                         r"|API_?KEY|PRIVATE_?KEY)\w*)", re.I)
ENV_DUMP = re.compile(r"(^|[;&|]\s*|\n\s*)(env|printenv|export\s+-p)\s*($|\n|\||;|>)", re.M)
INJECTION = re.compile(
    r"\$\{\{\s*(github\.event\.(issue\.(title|body)|pull_request\.(title|body|head\.ref|head\.label"
    r"|head\.repo\.default_branch)|comment\.body|review\.body|review_comment\.body|discussion\.(title|body)"
    r"|pages\.[^}]*page_name|commits\.[^}]*\.(message|author\.(email|name))|head_commit\.(message|author\.(email|name))"
    r"|workflow_run\.(head_branch|head_commit\.message|display_title))|github\.head_ref)[^}]*\}\}")
PR_HEAD_REF = re.compile(r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs/pull/"
                         r"|github\.event\.workflow_run\.head_(sha|branch)")
BRANCH_REFS = {"main", "master", "develop", "dev", "trunk", "head", "latest", "stable", "release"}
SECURITY_STEP = re.compile(r"sast|codeql|secret|scan|security|audit|guard|trivy|grype|snyk|sonar|zizmor|gitleaks", re.I)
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


# --------------------------------------------------------------------------- #
# Contrôles
# --------------------------------------------------------------------------- #
def is_secret_literal(key, value) -> bool:
    if isinstance(value, bool) or value is None:
        return False
    v = str(value).strip()
    if len(v) < 4 or "${{" in v or v.startswith(("$", "%", "{{")):
        return False
    if re.search(r"(_id|id|_name|name|_ref|_file|_path|_url|_arn)$", str(key), re.I):
        return False
    return k8s.is_secret_value(str(key), value)


def report_secret(fr: FileReport, ln, path: str, value, label: str) -> None:
    if PLACEHOLDER.search(str(value)):
        fr.add("GHA-S01", ln, f"{path} = **** (valeur d'exemple à remplacer)", "LOW", label=label)
    else:
        fr.add("GHA-S01", ln, f"{path} = ****", label=label)


def check_env(fr: FileReport, env, label: str) -> None:
    for k, v in items(env):
        if k == "ACTIONS_ALLOW_UNSECURE_COMMANDS" and is_true(v):
            fr.add("GHA-T04", line(env, k), f"{k}: {v}", label=label)
        if is_secret_literal(k, v):
            report_secret(fr, line(env, k), str(k), v, label)


def check_script(fr: FileReport, text: str, ln: int, label: str) -> None:
    if not text:
        return
    m = INJECTION.search(text)
    if m:
        fr.add("GHA-T03", ln, m.group(0)[:100], label=label)
    if re.search(r"toJSON\(\s*secrets\s*\)", text, re.I):
        fr.add("GHA-S04", ln, "toJSON(secrets)", label=label)
    m = CURL_PIPE.search(text)
    if m:
        fr.add("GHA-R02", ln, m.group(0)[:100], label=label)
    m = TLS_OFF.search(text)
    if m:
        fr.add("GHA-R03", ln, m.group(0).strip()[:80], label=label)
    m = PRIVILEGED.search(text)
    if m:
        fr.add("GHA-R04", ln, m.group(0), label=label)
    m = CMD_SECRET.search(text)
    if m:
        fr.add("GHA-S01", ln, f"{m.group(1).strip()}****", label=label)
    # echo d'un secret affiché : sauf s'il est redirigé vers un fichier ou un programme (> fichier, | base64 -d)
    shown = [x for x in text.splitlines() if ECHO_SECRET.search(x) and not re.search(r"\|(?!\|)|>", x)]
    if shown:
        fr.add("GHA-S03", ln, ECHO_SECRET.search(shown[0]).group(0)[:80], label=label)
    elif ENV_DUMP.search(text):
        fr.add("GHA-S03", ln, "environnement complet affiché (env / printenv)", "LOW", label=label)


def image_unpinned(ref: str) -> bool:
    ref = ref.strip()
    if not ref or "$" in ref or "@sha256:" in ref:
        return False
    last = ref.split("/")[-1]
    return ":" not in last or last.endswith(":latest")


def check_image(fr: FileReport, ref, ln: int, label: str) -> None:
    if isinstance(ref, dict):
        ref = ref.get("image")
    if isinstance(ref, str) and image_unpinned(ref):
        fr.add("GHA-D02", ln, ref[:100], label=label)


def check_uses(fr: FileReport, uses: str, ln: int, label: str) -> None:
    uses = uses.strip()
    if uses.startswith("./") or not uses:
        return
    if uses.startswith("docker://"):
        if "@sha256:" not in uses:
            fr.add("GHA-D02", ln, f"{uses} (image sans digest)", label=label)
        return
    name, _, ref = uses.partition("@")
    if re.fullmatch(r"[0-9a-f]{40}", ref):
        return
    owner = name.split("/")[0].lower()
    if not ref or ref.lower() in BRANCH_REFS or not re.match(r"v?\d", ref):
        fr.add("GHA-D01", ln, f"{uses} (branche)", "HIGH", label=label)
    else:
        fr.add("GHA-D01", ln, uses, "LOW" if owner in ("actions", "github") else None, label=label)


def triggers(wf: dict) -> set[str]:
    on = wf.get("on", wf.get(True))  # YAML 1.1 : la clé « on » est lue comme True
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(x) for x in on}
    if isinstance(on, dict):
        return {str(k) for k, _ in items(on)}
    return set()


def check_steps(fr: FileReport, steps, label: str, privileged: set[str]) -> None:
    for step in as_list(steps):
        if not isinstance(step, dict):
            continue
        ln = line(step)
        slabel = f"{label} étape « {str(step.get('name') or step.get('uses') or 'run')[:50]} »".strip()
        uses = step.get("uses")
        with_ = step.get("with") if isinstance(step.get("with"), dict) else {}
        if isinstance(uses, str):
            check_uses(fr, uses, line(step, "uses"), slabel)
            action = uses.split("@")[0].lower()
            if action == "actions/checkout":
                ref = f"{with_.get('ref', '')} {with_.get('repository', '')}"
                if privileged and PR_HEAD_REF.search(ref):
                    fr.add("GHA-T01", ln, f"ref: {with_.get('ref')}", label=slabel)
                if str(with_.get("persist-credentials", "true")).lower() != "false":
                    fr.add("GHA-P03", ln, label=slabel)
            if action == "actions/github-script":
                check_script(fr, str(with_.get("script", "")), ln, slabel)
        if isinstance(step.get("run"), str):
            check_script(fr, step["run"], line(step, "run"), slabel)
        check_env(fr, step.get("env"), slabel)
        for k, v in items(with_):
            if is_secret_literal(k, v):
                report_secret(fr, line(with_, k), f"with.{k}", v, slabel)
        if is_true(step.get("continue-on-error")) and SECURITY_STEP.search(f"{step.get('name', '')} {uses or ''}"):
            fr.add("GHA-R05", line(step, "continue-on-error"), label=slabel)


def check_workflow(fr: FileReport, wf: dict) -> None:
    if not isinstance(wf, dict):
        return
    trig = triggers(wf)
    privileged = trig & {"pull_request_target", "workflow_run"}
    pr_triggers = trig & {"pull_request", "pull_request_target"}
    if privileged:
        fr.add("GHA-T02", line(wf, "on") if "on" in wf else line(wf, True), ", ".join(sorted(privileged)))
    wf_perms = wf.get("permissions")
    if wf_perms == "write-all":
        fr.add("GHA-P01", line(wf, "permissions"), "niveau workflow")
    check_env(fr, wf.get("env"), "")
    missing_perms = []
    for job_name, job in items(wf.get("jobs")):
        if not isinstance(job, dict):
            continue
        label = f"job {job_name}"
        if job.get("permissions") == "write-all":
            fr.add("GHA-P01", line(job, "permissions"), label=label)
        if wf_perms is None and job.get("permissions") is None:
            missing_perms.append(str(job_name))
        if isinstance(job.get("uses"), str):  # workflow réutilisable
            check_uses(fr, job["uses"], line(job, "uses"), label)
            if job.get("secrets") == "inherit":
                fr.add("GHA-S05", line(job, "secrets"), label=label)
        runs_on = " ".join(map(str, as_list(job.get("runs-on"))))
        if "self-hosted" in runs_on and pr_triggers:
            fr.add("GHA-R01", line(job, "runs-on"),
                   f"runs-on: {runs_on} ; déclencheur {', '.join(sorted(pr_triggers))}", label=label)
        check_env(fr, job.get("env"), label)
        check_image(fr, job.get("container"), line(job, "container"), label)
        if isinstance(job.get("container"), dict):
            check_env(fr, job["container"].get("env"), label)
            opts = str(job["container"].get("options", ""))
            if PRIVILEGED.search(opts):
                fr.add("GHA-R04", line(job, "container"), PRIVILEGED.search(opts).group(0), label=label)
        for svc_name, svc in items(job.get("services")):
            check_image(fr, svc, line(job.get("services"), svc_name), f"{label} service {svc_name}")
        check_steps(fr, job.get("steps"), label, privileged)
    if missing_perms:
        fr.add("GHA-P02", None, "jobs : " + ", ".join(missing_perms[:6]))


def check_action(fr: FileReport, action: dict) -> None:
    """action.yml : action composite (runs.steps) ou Docker (runs.image)."""
    runs = action.get("runs") if isinstance(action, dict) else None
    if not isinstance(runs, dict):
        return
    image = runs.get("image")
    if isinstance(image, str) and image.startswith("docker://"):
        check_uses(fr, image, line(runs, "image"), "action")
    check_steps(fr, runs.get("steps"), "action", set())


def dependabot_covers_actions(root: str) -> bool:
    for name in (".github/dependabot.yml", ".github/dependabot.yaml"):
        path = os.path.join(root, name)
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                if re.search(r"package-ecosystem\s*:\s*['\"]?github-actions", fh.read()):
                    return True
    return any(os.path.isfile(os.path.join(root, n)) for n in
               ("renovate.json", "renovate.json5", ".renovaterc", ".renovaterc.json", ".github/renovate.json"))


# --------------------------------------------------------------------------- #
# Découverte des fichiers
# --------------------------------------------------------------------------- #
def check_files(report, root: str) -> dict:
    stats = {"workflows": 0, "actions": 0}
    repos_with_workflows: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in k8s.SKIP_DIRS)
        parts = os.path.relpath(dirpath, root).replace("\\", "/").split("/")
        is_wf_dir = len(parts) >= 2 and parts[-2:] == [".github", "workflows"]
        for f in sorted(filenames):
            low = f.lower()
            if not low.endswith((".yml", ".yaml")):
                continue
            kind = "workflow" if is_wf_dir else "action" if low in ("action.yml", "action.yaml") else None
            if kind is None:
                continue
            path = os.path.join(dirpath, f)
            shown = k8s.rel(path, root) or f
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            fr = FileReport(report, shown, text.splitlines())
            try:
                doc = yaml.load(text, Loader=LineLoader)  # noqa: S506 (SafeLoader + numéros de ligne)
            except yaml.YAMLError as exc:
                fr.add("GHA-R06", None, str(exc).splitlines()[0][:160])
                continue
            if kind == "workflow":
                check_workflow(fr, doc)
                stats["workflows"] += 1
                repos_with_workflows.add(os.path.dirname(os.path.dirname(dirpath)))
            else:
                check_action(fr, doc)
                stats["actions"] += 1
            for i, ln in enumerate(text.splitlines(), 1):
                if k8s.PRIVATE_MATERIAL.search(ln):
                    fr.add("GHA-S02", i, "motif de clé ou de jeton détecté")
    for repo in sorted(repos_with_workflows):
        if not dependabot_covers_actions(repo):
            report.add("GHA-D03", k8s.rel(os.path.join(repo, ".github"), root) or ".github",
                       "dependabot.yml sans package-ecosystem: github-actions")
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
    print(f"\n{len(CATALOG)} contrôles GitHub Actions.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités des workflows GitHub Actions (analyse statique)")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Dépôt contenant .github/workflows (ou des action.yml). Répétable.")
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
        print("Erreur : indiquer au moins un --path (dépôt contenant .github/workflows).", file=sys.stderr)
        return 2
    if yaml is None:
        print("Erreur : PyYAML est requis (pip install pyyaml).", file=sys.stderr)
        return 2

    report = k8s.Report()
    for root in args.path:
        if not os.path.exists(root):
            print(f"Erreur : chemin introuvable : {root}", file=sys.stderr)
            return 2
        print(f"[*] Workflows GitHub Actions dans {root}...", file=sys.stderr)
        st = check_files(report, root)
        print(f"    {st['workflows']} workflow(s), {st['actions']} action(s)", file=sys.stderr)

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
