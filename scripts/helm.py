#!/usr/bin/env python3
"""
helm.py - Audit des vulnérabilités Helm : charts (fichiers) et releases installées (cluster).

Familles de contrôles (liste détaillée : python helm.py --list-checks) :
  HLM-C  Charts    : dépendances HTTP / non épinglées / sans Chart.lock, secrets dans values.yaml,
                     clés privées dans le chart, format Helm 2, chart déprécié, helm lint
  HLM-R  Releases  : inventaire, release en échec ou bloquée, secrets dans les valeurs de la release,
                     release ancienne, Helm v2 (Tiller)
  K8S-*  Objets    : chaque objet installé par une release (helm get manifest) est audité avec les
                     contrôles Kubernetes (privileged, root, hostPath, RBAC, Service exposé...),
                     le résultat indiquant la release responsable.

Sources analysées :
  --path DOSSIER   charts Helm (répertoires contenant un Chart.yaml)
  cluster          releases Helm 3 via helm et le kubeconfig courant (désactivable avec --skip-cluster)

Droits nécessaires sur le cluster : Helm 3 stocke les releases dans des Secrets (type helm.sh/release.v1),
la lecture (get/list) des Secrets est donc indispensable pour auditer les releases.

Exemples :
  python helm.py --path ./charts --skip-cluster       # charts uniquement (CI, sans cluster)
  python helm.py                                      # releases du contexte kubectl courant
  python helm.py --context prod --path ./charts       # releases du cluster "prod" + charts
  python helm.py --list-checks
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
import sys
from dataclasses import asdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import kubernetes as k8s  # noqa: E402  (contrôles des objets Kubernetes, Report, affichage)

yaml = k8s.yaml
SEVERITIES, SEV_RANK = k8s.SEVERITIES, k8s.SEV_RANK
RELEASE_STALE_DAYS = 365

CATALOG = {
    # ---- Charts ----------------------------------------------------------
    "HLM-C01": ("MEDIUM", "chart", "Dépendance de chart via un dépôt HTTP", "Utiliser un dépôt HTTPS ou OCI."),
    "HLM-C02": ("LOW", "chart", "Version de dépendance non épinglée", "Épingler une version exacte."),
    "HLM-C03": ("HIGH", "chart", "Secret en clair dans values.yaml",
                "Laisser la valeur vide et l'injecter au déploiement (existingSecret, secret externe)."),
    "HLM-C04": ("CRITICAL", "chart", "Clé privée ou jeton d'accès dans un fichier du chart",
                "Retirer la clé du chart et la révoquer immédiatement."),
    "HLM-C05": ("MEDIUM", "chart", "Chart au format Helm 2 (apiVersion: v1)",
                "Passer à apiVersion: v2 (Helm 3) ; Helm 2 n'est plus maintenu."),
    "HLM-C06": ("LOW", "chart", "Dépendances sans Chart.lock (versions non figées)",
                "Exécuter helm dependency update et versionner Chart.lock."),
    "HLM-C07": ("LOW", "chart", "Chart marqué comme déprécié (deprecated: true)",
                "Migrer vers le chart de remplacement maintenu."),
    "HLM-C08": ("LOW", "chart", "helm lint signale des erreurs", "Corriger les erreurs remontées par helm lint."),
    "HLM-C09": ("INFO", "chart", "helm non installé : lint et releases ignorés", "Installer helm."),
    "HLM-C10": ("INFO", "chart", "Aucun values.schema.json (valeurs non validées)",
                "Ajouter un values.schema.json pour refuser les valeurs invalides ou dangereuses."),
    # ---- Releases --------------------------------------------------------
    "HLM-R01": ("INFO", "release", "Releases Helm du cluster non auditées",
                "Accorder get/list sur les Secrets (stockage des releases Helm 3) au compte utilisé."),
    "HLM-R02": ("INFO", "release", "Release Helm installée", "Vérifier que le chart est maintenu et à jour."),
    "HLM-R03": ("MEDIUM", "release", "Release Helm en échec ou bloquée (failed / pending)",
                "helm history puis helm rollback, ou corriger et relancer helm upgrade."),
    "HLM-R04": ("HIGH", "release", "Secret en clair dans les valeurs d'une release",
                "Les valeurs (--set, -f) sont stockées dans la release : utiliser existingSecret ou un secret "
                "externe, puis faire tourner le secret exposé."),
    "HLM-R05": ("LOW", "release", f"Release non mise à jour depuis plus de {RELEASE_STALE_DAYS} jours",
                "Mettre à jour le chart (correctifs de sécurité) ou désinstaller la release inutilisée."),
    "HLM-R06": ("CRITICAL", "release", "Helm v2 (Tiller) déployé dans le cluster",
                "Migrer vers Helm 3 (plugin helm-2to3) et supprimer Tiller."),
    "HLM-R07": ("INFO", "release", "Manifest de la release illisible", "Vérifier la release avec helm get manifest."),
}

# Les rapports et l'affichage de kubernetes.py servent aussi pour Helm : on y déclare les contrôles HLM.
k8s.CATALOG.update(CATALOG)
for _cat, _label in (("chart", "CHARTS HELM"), ("release", "RELEASES HELM")):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(0, _cat)
        k8s.CAT_LABEL[_cat] = _label
k8s.CAT_ORDER.sort(key=lambda c: c not in ("chart", "release"))  # Helm d'abord, puis les objets

CLUSTER_SCOPED = {"Namespace", "ClusterRole", "ClusterRoleBinding", "CustomResourceDefinition",
                  "PersistentVolume", "StorageClass", "PriorityClass", "IngressClass", "APIService",
                  "MutatingWebhookConfiguration", "ValidatingWebhookConfiguration", "RuntimeClass"}


def walk_values(report: k8s.Report, node, path: str, target: str, cid: str) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            p = f"{path}.{k}" if path else str(k)
            if isinstance(v, (dict, list)):
                walk_values(report, v, p, target, cid)
            elif k8s.is_secret_value(str(k), v):
                report.add(cid, target, f"{p}=****")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk_values(report, v, f"{path}[{i}]", target, cid)


# --------------------------------------------------------------------------- #
# Charts (fichiers)
# --------------------------------------------------------------------------- #
def scan_private_material(report: k8s.Report, chart_dir: str, shown: str) -> None:
    for dirpath, dirnames, filenames in os.walk(chart_dir):
        dirnames[:] = [d for d in dirnames if d not in k8s.SKIP_DIRS]
        for f in filenames:
            if f.endswith((".tgz", ".png", ".jpg", ".gif", ".ico")):
                continue
            path = os.path.join(dirpath, f)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    for i, line in enumerate(fh, 1):
                        if k8s.PRIVATE_MATERIAL.search(line):
                            report.add("HLM-C04", f"{shown}/{os.path.relpath(path, chart_dir)}:{i}",
                                       "motif de clé ou de jeton détecté")
            except OSError:
                pass


def check_chart(report: k8s.Report, chart_dir: str, root: str) -> None:
    shown = k8s.rel(chart_dir, root) or "."
    scan_private_material(report, chart_dir, shown)
    try:
        with open(os.path.join(chart_dir, "Chart.yaml"), encoding="utf-8") as fh:
            chart = yaml.safe_load(fh) or {}
    except (OSError, yaml.YAMLError) as exc:
        report.add("K8S-C06", f"{shown}/Chart.yaml", str(exc).splitlines()[0][:140])
        chart = {}

    if str(chart.get("apiVersion", "")) == "v1":
        report.add("HLM-C05", f"{shown}/Chart.yaml")
    if chart.get("deprecated") is True:
        report.add("HLM-C07", f"{shown}/Chart.yaml", f"{chart.get('name')} {chart.get('version')}")
    deps = chart.get("dependencies") or []
    if not deps and os.path.exists(os.path.join(chart_dir, "requirements.yaml")):  # format Helm 2
        try:
            with open(os.path.join(chart_dir, "requirements.yaml"), encoding="utf-8") as fh:
                deps = (yaml.safe_load(fh) or {}).get("dependencies") or []
        except (OSError, yaml.YAMLError):
            pass
    for dep in deps:
        repo, ver = str(dep.get("repository") or ""), str(dep.get("version") or "")
        if repo.startswith("http://"):
            report.add("HLM-C01", f"{shown}/Chart.yaml", f"{dep.get('name')} : {repo}")
        if not ver or re.search(r"[\^~*xX><|]", ver):
            report.add("HLM-C02", f"{shown}/Chart.yaml", f"{dep.get('name')} : '{ver or 'aucune'}'")
    remote = [d for d in deps if not str(d.get("repository") or "").startswith("file://")]
    if remote and not any(os.path.exists(os.path.join(chart_dir, f)) for f in ("Chart.lock", "requirements.lock")):
        report.add("HLM-C06", f"{shown}/Chart.yaml", ", ".join(str(d.get("name")) for d in remote)[:120])

    try:
        with open(os.path.join(chart_dir, "values.yaml"), encoding="utf-8") as fh:
            walk_values(report, yaml.safe_load(fh) or {}, "", f"{shown}/values.yaml", "HLM-C03")
    except OSError:
        pass
    except yaml.YAMLError as exc:
        report.add("K8S-C06", f"{shown}/values.yaml", str(exc).splitlines()[0][:140])
    if not os.path.exists(os.path.join(chart_dir, "values.schema.json")):
        report.add("HLM-C10", shown)

    if not shutil.which("helm"):
        report.add("HLM-C09", shown)
        return
    code, out, err = k8s.run(["helm", "lint", chart_dir], timeout=180)
    if code != 0:
        errors = [ln.strip() for ln in (out + err).splitlines() if "[ERROR]" in ln or ln.startswith("Error")]
        report.add("HLM-C08", shown, (errors or ["erreur inconnue"])[0][:160])


def check_files(report: k8s.Report, root: str) -> int:
    _, charts = k8s.discover(root)
    for chart in charts:
        check_chart(report, chart, root)
    return len(charts)


# --------------------------------------------------------------------------- #
# Releases (cluster)
# --------------------------------------------------------------------------- #
def check_tiller(report: k8s.Report, kubectl: list[str]) -> None:
    code, out, _ = k8s.run([*kubectl, "get", "deployments", "-A", "-o", "json"], timeout=120)
    if code != 0:
        return
    try:
        items = json.loads(out).get("items") or []
    except ValueError:
        return
    for obj in items:
        md = obj.get("metadata") or {}
        labels = md.get("labels") or {}
        if md.get("name") == "tiller-deploy" or (labels.get("app") == "helm" and labels.get("name") == "tiller"):
            report.add("HLM-R06", f"cluster {k8s.obj_label(obj)}")


def audit_release_objects(report: k8s.Report, helm: list[str], name: str, ns: str, target: str) -> int:
    """Audite les objets installés par la release avec les contrôles Kubernetes."""
    code, out, err = k8s.run([*helm, "get", "manifest", name, "-n", ns], timeout=120)
    if code != 0:
        report.add("HLM-R07", target, (err.strip().splitlines() or ["erreur inconnue"])[-1][:160])
        return 0
    try:
        objects = k8s.flatten(yaml.safe_load_all(out))
    except yaml.YAMLError as exc:
        report.add("HLM-R07", target, str(exc).splitlines()[0][:160])
        return 0
    where = f"release {ns}/{name}"
    for obj in objects:
        if not isinstance(obj.get("metadata"), dict):
            obj["metadata"] = {}
        md = obj["metadata"]
        if not md.get("namespace") and obj.get("kind") not in CLUSTER_SCOPED:
            md["namespace"] = ns  # objets rendus sans namespace : installés dans celui de la release
        k8s.check_object(report, obj, where, "helm")
    return len(objects)


def check_releases(report: k8s.Report, helm: list[str], include_system: bool) -> tuple[int, int]:
    code, out, err = k8s.run([*helm, "list", "-A", "--all", "--max", "100000", "-o", "json"], timeout=180)
    if code != 0:
        msg = err.strip().splitlines()[-1] if err.strip() else "helm list a échoué"
        # Cluster injoignable : ÉCHOUER le scan plutôt que faire croire « 0 release ».
        if k8s.is_unreachable(err):
            raise RuntimeError(f"cluster injoignable : {msg}")
        if "forbidden" in msg.lower():
            msg = "droits insuffisants : get/list sur les Secrets requis"
        report.add("HLM-R01", "cluster", msg[:160])
        return 0, 0
    try:
        releases = json.loads(out or "[]") or []
    except ValueError:
        report.add("HLM-R01", "cluster", "sortie de helm list illisible")
        return 0, 0

    now = datetime.datetime.now(datetime.timezone.utc)
    n_releases = n_objects = 0
    for r in releases:
        name, ns = r.get("name", "?"), r.get("namespace", "")
        if ns in k8s.SYSTEM_NAMESPACES and not include_system:
            continue
        n_releases += 1
        target = f"cluster HelmRelease/{ns}/{name}"
        status = str(r.get("status", ""))
        report.add("HLM-R02", target, f"chart {r.get('chart', '?')}, app {r.get('app_version') or '?'}, "
                                      f"révision {r.get('revision', '?')}, {status}")
        if status in ("failed", "uninstalling") or status.startswith("pending"):
            report.add("HLM-R03", target, f"statut : {status}")
        m = re.match(r"(\d{4}-\d{2}-\d{2})", str(r.get("updated", "")))
        if m:
            updated = datetime.datetime.strptime(m.group(1), "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc)
            if (now - updated).days > RELEASE_STALE_DAYS:
                report.add("HLM-R05", target, f"dernière mise à jour le {m.group(1)}")
        # Valeurs effectives (défauts du chart + --set / -f), stockées en clair dans la release
        code, vout, _ = k8s.run([*helm, "get", "values", name, "-n", ns, "--all", "-o", "json"], timeout=60)
        if code == 0:
            try:
                walk_values(report, json.loads(vout or "{}") or {}, "", target, "HLM-R04")
            except ValueError:
                pass
        n_objects += audit_release_objects(report, helm, name, ns, target)
    return n_releases, n_objects


# --------------------------------------------------------------------------- #
# Affichage / main
# --------------------------------------------------------------------------- #
def print_catalog() -> None:
    current = None
    for cid, (sev, cat, title, _) in sorted(CATALOG.items()):
        if cat != current:
            current = cat
            print(f"\n=== {k8s.CAT_LABEL[cat]} ===")
        print(f"  {cid}  {sev:<8} {title}")
    print(f"\n{len(CATALOG)} contrôles Helm, plus les contrôles Kubernetes (K8S-*) appliqués aux objets "
          "installés par chaque release (voir kubernetes --list-checks).")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités Helm (charts et releases)")
    ap.add_argument("--path", action="append", metavar="CHEMIN", help="Dossier contenant des charts Helm. Répétable.")
    ap.add_argument("--skip-cluster", action="store_true", help="Ne pas auditer les releases du cluster.")
    ap.add_argument("--context", help="Contexte kubeconfig à utiliser.")
    ap.add_argument("--kubeconfig", help="Chemin du kubeconfig.")
    ap.add_argument("--include-system", action="store_true", help="Inclure les releases de kube-system, kube-public...")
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
    if yaml is None:
        print("Erreur : PyYAML est requis (pip install pyyaml).", file=sys.stderr)
        return 2

    report = k8s.Report()
    for root in args.path or []:
        if not os.path.exists(root):
            print(f"Erreur : chemin introuvable : {root}", file=sys.stderr)
            return 2
        print(f"[*] Charts Helm dans {root}...", file=sys.stderr)
        print(f"    {check_files(report, root)} chart(s)", file=sys.stderr)

    if not args.skip_cluster:
        if not shutil.which("helm"):
            print("Erreur : helm introuvable (utiliser --skip-cluster pour n'analyser que les charts).",
                  file=sys.stderr)
            return 2
        helm, kubectl = ["helm"], ["kubectl"]
        if args.kubeconfig:
            helm += ["--kubeconfig", args.kubeconfig]
            kubectl += ["--kubeconfig", args.kubeconfig]
        if args.context:
            helm += ["--kube-context", args.context]
            kubectl += ["--context", args.context]
        print("[*] Releases Helm du cluster...", file=sys.stderr)
        try:
            n_rel, n_obj = check_releases(report, helm, args.include_system)
            if shutil.which("kubectl"):
                check_tiller(report, kubectl)
        except RuntimeError as exc:
            print(f"Erreur : impossible d'interroger le cluster.\n{exc}", file=sys.stderr)
            return 2
        print(f"    {n_rel} release(s), {n_obj} objet(s) installé(s) analysé(s)", file=sys.stderr)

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
