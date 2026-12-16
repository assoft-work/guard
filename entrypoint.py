#!/usr/bin/env python3
"""
guard – point d'entrée : choisit le ou les scanners à lancer.

Usage :
  guard <produit> [options du scanner]        un seul produit, toutes ses options
  guard <p1>,<p2> [options communes]          plusieurs produits
  guard all [options communes]                tous les produits
  guard list                                  liste des produits disponibles

Produits : docker, kubernetes (alias k8s), openshift (alias ocp), helm, argocd (alias argo),
           terraform (alias tf), alloy (alias promtail), ansible,
           azure-pipelines (alias azure, azp, azure-devops), circleci (alias circle, cci),
           elastic (alias elk, elasticsearch, kibana, logstash), fluxcd (alias flux),
           github-actions (alias gha, github), gitlab-ci (alias gitlab, glc),
           grafana, harness, jenkins (alias jnk, jenkinsfile), loki,
           prometheus (alias prom, alertmanager), spinnaker (alias spin),
           travis-ci (alias travis, trv).
Sans produit, le scanner docker est lancé (compatibilité).

Options communes (plusieurs produits / all) :
  --path CHEMIN         dossier à analyser (Dockerfiles, manifests, charts, code Terraform,
                       configuration Alloy, projets Ansible, pipelines) – répétable
  --files-only          n'analyser que les fichiers (ni démon Docker, ni cluster)
  --include-system      kubernetes / openshift / helm / argocd : inclure les namespaces système
  --min-severity NIV    INFO | LOW | MEDIUM | HIGH | CRITICAL (défaut LOW)
  --fail-on NIV         code retour 1 si un problème >= NIV est trouvé
  --json FICHIER        rapport JSON fusionné (champ "product" ajouté)
  --no-color

Le démon Docker et le cluster Kubernetes sont audités automatiquement s'ils sont
joignables ; sinon seuls les fichiers (--path) sont analysés pour ce produit.
Terraform, Ansible, Azure Pipelines, CircleCI, GitHub Actions, GitLab CI, Jenkins et Travis CI n'analysent que des fichiers : ils sont ignorés sans --path.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scripts")
PRODUCTS = {
    "docker": {"script": "docker.py", "skip_live": "--skip-runtime",
               "label": "Docker (Dockerfiles, démon, conteneurs, images)"},
    "kubernetes": {"script": "kubernetes.py", "skip_live": "--skip-cluster", "cluster": True,
                   "label": "Kubernetes (manifests, charts Helm rendus, cluster)"},
    "openshift": {"script": "openshift.py", "skip_live": "--skip-cluster", "cluster": True,
                  "label": "OpenShift (SCC, Routes, OAuth, configuration du cluster, builds)"},
    "helm": {"script": "helm.py", "skip_live": "--skip-cluster", "cluster": True,
             "label": "Helm (charts, releases installées et leurs objets)"},
    "argocd": {"script": "argocd.py", "skip_live": "--skip-cluster", "cluster": True,
               "label": "Argo CD (installation, projets, applications, dépôts)"},
    "terraform": {"script": "terraform.py", "skip_live": None,
                  "label": "Terraform (code IaC, variables, état, plans JSON)"},
    "alloy": {"script": "alloy.py", "skip_live": "--skip-cluster", "cluster": True,
              "label": "Grafana Alloy (collecte des logs et métriques)"},
    "ansible": {"script": "ansible.py", "skip_live": None,
                "label": "Ansible (playbooks, rôles, inventaires, ansible.cfg)"},
    "azure-pipelines": {"script": "azure-pipelines.py", "skip_live": None,
                        "label": "Azure Pipelines (azure-pipelines.yml, modèles, étapes, agents)"},
    "circleci": {"script": "circleci.py", "skip_live": None,
                 "label": "CircleCI (.circleci/config.yml, orbs, jobs, workflows)"},
    "elastic": {"script": "elastic.py", "skip_live": "--skip-cluster", "cluster": True,
                "label": "Elastic (Elasticsearch, Kibana, Logstash, Beats)"},
    "fluxcd": {"script": "fluxcd.py", "skip_live": "--skip-cluster", "cluster": True,
               "label": "Flux CD (sources, Kustomizations, HelmReleases, installation)"},
    "github-actions": {"script": "github-actions.py", "skip_live": None,
                       "label": "GitHub Actions (workflows, actions)"},
    "gitlab-ci": {"script": "gitlab-ci.py", "skip_live": None,
                  "label": "GitLab CI (pipelines, include, composants)"},
    "grafana": {"script": "grafana.py", "skip_live": "--skip-cluster", "cluster": True,
                "label": "Grafana (tableaux de bord, sources de données)"},
    "harness": {"script": "harness.py", "skip_live": "--skip-cluster", "cluster": True,
                "label": "Harness (pipelines, connecteurs, déclencheurs, delegate)"},
    "jenkins": {"script": "jenkins.py", "skip_live": None,
                "label": "Jenkins (Jenkinsfile, configuration JCasC, plugins, version)"},
    "loki": {"script": "loki.py", "skip_live": "--skip-cluster", "cluster": True,
             "label": "Loki (stockage des logs)"},
    "prometheus": {"script": "prometheus.py", "skip_live": "--skip-cluster", "cluster": True,
                   "label": "Prometheus et Alertmanager (métriques, alertes)"},
    "spinnaker": {"script": "spinnaker.py", "skip_live": "--skip-cluster", "cluster": True,
                  "label": "Spinnaker (installation, configuration, pipelines)"},
    "travis-ci": {"script": "travis-ci.py", "skip_live": None,
                  "label": "Travis CI (.travis.yml, imports, déploiements)"},
}
ALIASES = {"k8s": "kubernetes", "argo": "argocd", "argo-cd": "argocd", "tf": "terraform",
           "ocp": "openshift", "okd": "openshift", "promtail": "alloy",
           "azure": "azure-pipelines", "azp": "azure-pipelines", "azure-devops": "azure-pipelines",
           "circle": "circleci", "cci": "circleci",
           "elk": "elastic", "elasticsearch": "elastic", "kibana": "elastic", "logstash": "elastic",
           "flux": "fluxcd",
           "gha": "github-actions", "github": "github-actions",
           "gitlab": "gitlab-ci", "glc": "gitlab-ci", "gitlabci": "gitlab-ci",
           "jnk": "jenkins", "jenkinsfile": "jenkins",
           "prom": "prometheus", "alertmanager": "prometheus",
           "spin": "spinnaker",
           "travis": "travis-ci", "trv": "travis-ci"}
SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def resolve(name: str) -> str | None:
    name = name.strip().lower()
    name = ALIASES.get(name, name)
    return name if name in PRODUCTS else None


def run_single(product: str, args: list[str]) -> None:
    """Un seul produit : on passe la main au script avec toutes ses options."""
    import runpy
    script = os.path.join(SCRIPTS, PRODUCTS[product]["script"])
    sys.path.insert(0, SCRIPTS)
    sys.argv = [script, *args]
    runpy.run_path(script, run_name="__main__")


def live_available(product: str) -> bool:
    """Le démon Docker / le cluster sont-ils joignables ?"""
    try:
        if product == "docker":
            if not shutil.which("docker"):
                return False
            p = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                               capture_output=True, text=True, timeout=15)
            return p.returncode == 0 and bool(p.stdout.strip())
        if PRODUCTS[product].get("cluster"):
            if not shutil.which("kubectl"):
                return False
            if os.environ.get("KUBERNETES_SERVICE_HOST"):  # exécution dans un pod
                return True
            p = subprocess.run(["kubectl", "config", "current-context"], capture_output=True, text=True, timeout=15)
            return p.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False
    return False


def run_many(products: list[str], argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="guard " + ",".join(products), add_help=True,
                                 description="Lance plusieurs scanners guard avec des options communes.")
    ap.add_argument("--path", action="append", default=[])
    ap.add_argument("--files-only", action="store_true")
    ap.add_argument("--include-system", action="store_true",
                    help="Kubernetes / Helm : inclure kube-system, kube-public, kube-node-lease")
    ap.add_argument("--min-severity", default="LOW", choices=SEVERITIES)
    ap.add_argument("--fail-on", choices=SEVERITIES)
    ap.add_argument("--json", metavar="FICHIER")
    ap.add_argument("--no-color", action="store_true")
    opts = ap.parse_args(argv)

    merged, summary, exit_code = [], [], 0
    tmpdir = tempfile.mkdtemp(prefix="guard-")
    for product in products:
        info = PRODUCTS[product]
        print(f"\n{'#' * 70}\n# {info['label']}\n{'#' * 70}", flush=True)

        files_only_product = info["skip_live"] is None  # ex. terraform : uniquement des fichiers
        live = not files_only_product and not opts.files_only and live_available(product)
        if not live and not opts.path:
            reason = ("analyse de fichiers uniquement" if files_only_product
                      else "--files-only" if opts.files_only else "démon/cluster injoignable")
            print(f"[!] Ignoré : {reason} et aucun --path fourni.", flush=True)
            summary.append((product, "ignoré", None))
            continue

        cmd = [sys.executable, os.path.join(SCRIPTS, info["script"]), "--min-severity", opts.min_severity]
        for p in opts.path:
            cmd += ["--path", p]
        if not live and not files_only_product:
            cmd.append(info["skip_live"])
            print(f"[i] {'Fichiers uniquement (--files-only)' if opts.files_only else 'Démon/cluster injoignable : fichiers uniquement'}",
                  flush=True)
        if opts.include_system and info.get("cluster"):
            cmd.append("--include-system")
        if opts.fail_on:
            cmd += ["--fail-on", opts.fail_on]
        if opts.no_color:
            cmd.append("--no-color")
        out_json = os.path.join(tmpdir, f"{product}.json")
        cmd += ["--json", out_json]

        rc = subprocess.run(cmd, env={**os.environ, "PYTHONPATH": SCRIPTS, "GUARD_MULTI": "1"}).returncode
        findings = []
        if os.path.exists(out_json):
            with open(out_json, encoding="utf-8") as fh:
                findings = json.load(fh)
            for f in findings:
                f["product"] = product
            merged += findings
        status = {0: "ok", 1: "seuil --fail-on atteint"}.get(rc, f"erreur (code {rc})")
        summary.append((product, status, findings))
        exit_code = max(exit_code, rc)

    # ---- Synthèse globale ---------------------------------------------------
    print(f"\n{'=' * 70}\nSYNTHÈSE GLOBALE\n{'=' * 70}")
    print(f"  {'Produit':<15} {'CRIT':>5} {'HIGH':>5} {'MED':>5} {'LOW':>5} {'INFO':>5}  Statut")
    for product, status, findings in summary:
        if findings is None:
            print(f"  {product:<15} {'-':>5} {'-':>5} {'-':>5} {'-':>5} {'-':>5}  {status}")
            continue
        c = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
        print(f"  {product:<15} {c['CRITICAL']:>5} {c['HIGH']:>5} {c['MEDIUM']:>5} {c['LOW']:>5} {c['INFO']:>5}  {status}")

    if opts.json:
        try:
            with open(opts.json, "w", encoding="utf-8") as fh:
                json.dump(merged, fh, indent=2, ensure_ascii=False)
            print(f"\nRapport JSON fusionné écrit dans {opts.json}")
        except PermissionError:
            print(f"\nErreur : écriture impossible dans {opts.json} (permission refusée).\n"
                  "Le conteneur tourne en UID 10001 : le dossier monté doit lui être accessible en écriture.\n"
                  "  - Linux/WSL : ajouter  -u \"$(id -u):$(id -g)\"  à docker run (+ --group-add pour docker.sock)\n"
                  "  - ou supprimer un ancien fichier créé par un autre utilisateur (ex. root).", file=sys.stderr)
            exit_code = max(exit_code, 2)
    shutil.rmtree(tmpdir, ignore_errors=True)
    if all(findings is None for _, _, findings in summary):
        print("\nErreur : aucun produit n'a pu être analysé (monter docker.sock / un kubeconfig, ou fournir --path).",
              file=sys.stderr)
        return 2
    return exit_code


def main() -> int:
    args = sys.argv[1:]
    if args and args[0] in ("-h", "--help", "help"):
        print(__doc__.strip())
        return 0
    if args and args[0] == "list":
        for name, info in PRODUCTS.items():
            print(f"  {name:<15} {info['label']}")
        return 0

    if not args or args[0].startswith("-"):
        run_single("docker", args)  # compatibilité : docker par défaut
        return 0

    selector, rest = args[0], args[1:]
    if selector.lower() == "all":
        products = list(PRODUCTS)
    else:
        products, unknown = [], []
        for name in selector.split(","):
            p = resolve(name)
            (products if p else unknown).append(p or name)
        if unknown:
            print(f"Erreur : produit(s) inconnu(s) : {', '.join(unknown)}. "
                  f"Disponibles : {', '.join(PRODUCTS)}, all.", file=sys.stderr)
            return 2
        products = list(dict.fromkeys(products))

    if len(products) == 1 and selector.lower() != "all":
        run_single(products[0], rest)
        return 0
    return run_many(products, rest)


if __name__ == "__main__":
    sys.exit(main())
