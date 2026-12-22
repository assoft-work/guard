#!/usr/bin/env python3
"""
fluxcd.py - Audit des vulnérabilités et mauvaises configurations Flux CD (GitOps).

Familles de contrôles (liste détaillée : python fluxcd.py --list-checks) :
  FLX-V  Versions       : Flux antérieur aux correctifs de sécurité, version plus maintenue
  FLX-R  Sources        : dépôt Git / Helm / OCI / Bucket non chiffré, référence mobile sans vérification de
                          signature, identifiants transmis à des hôtes tiers (passCredentials)
  FLX-K  Déploiements   : Kustomization / HelmRelease sans compte de service (droits cluster-admin du contrôleur),
                          namespace système, force, source d'un autre namespace, suspendu, en échec
  FLX-S  Secrets        : secret en clair dans les values / postBuild, Secret non chiffré (SOPS) dans le dépôt,
                          clé privée, URL de webhook secrète en clair
  FLX-A  Automatisation : mises à jour d'images poussées sur la branche suivie, politique d'image acceptant
                          toute version, notification en HTTP, Receiver sans signature
  FLX-D  Dépendances    : chart Helm sans version figée, artefact OCI latest ou sans référence
  FLX-C  Installation   : verrouillage multi-locataires absent, kubeconfig distant non sécurisé, récepteur de
                          webhooks exposé sans TLS

Sources analysées :
  --path DOSSIER   dépôt GitOps : GitRepository, OCIRepository, HelmRepository, Bucket, Kustomization,
                   HelmRelease, ImageUpdateAutomation, ImagePolicy, Receiver, Provider, Secrets,
                   et les composants de flux-system (gotk-components.yaml)
  cluster          installation Flux via kubectl (désactivable avec --skip-cluster)

Exemption : annotation « guard/ignore: "FLX-K01,FLX-R02" » sur l'objet concerné (à justifier).

Droits nécessaires sur le cluster (lecture seule) : objets des API *.toolkit.fluxcd.io, deployments,
services, ingresses, namespaces.

Exemples :
  python fluxcd.py --path ./clusters --skip-cluster     # dépôt GitOps (CI, sans cluster)
  python fluxcd.py                                      # installation Flux du contexte courant
  python fluxcd.py --list-checks
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import sys
from dataclasses import asdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import kubernetes as k8s  # noqa: E402  (Report, YAML, affichage, détection des secrets)

yaml = k8s.yaml
SEVERITIES, SEV_RANK = k8s.SEVERITIES, k8s.SEV_RANK

# Plus ancienne version mineure de Flux encore maintenue (à mettre à jour à chaque version mineure)
FLUX_MIN_SUPPORTED = (2, 6)

CATALOG = {
    # ---- Versions --------------------------------------------------------
    "FLX-V01": ("CRITICAL", "flx-version", "Flux antérieur à v0.29.0 (CVE-2022-24817 / 24877 / 24878 : exécution de "
                "code et lecture de fichiers via kustomize-controller)", "Mettre à jour Flux (flux install / bootstrap)."),
    "FLX-V02": ("MEDIUM", "flx-version", "Version de Flux ancienne (probablement plus maintenue)",
                "Mettre à jour vers une version mineure supportée."),
    "FLX-V03": ("INFO", "flx-version", "Version de Flux", "Suivre les avis de sécurité de Flux."),
    # ---- Sources ---------------------------------------------------------
    "FLX-R01": ("MEDIUM", "flx-source", "Source non chiffrée (http://, git:// ou insecure: true)",
                "Utiliser https:// / ssh:// / oci:// avec TLS et retirer insecure."),
    "FLX-R02": ("LOW", "flx-source", "Source suivie sur une référence mobile sans vérification de signature",
                "Activer spec.verify (commits Git signés, signatures cosign / notation des artefacts OCI) "
                "ou épingler un tag / un digest."),
    "FLX-R03": ("MEDIUM", "flx-source", "Identifiants du dépôt Helm transmis aux autres hôtes (passCredentials: true)",
                "Retirer passCredentials : les identifiants peuvent fuiter vers les hôtes des charts."),
    # ---- Déploiements ----------------------------------------------------
    "FLX-K01": ("MEDIUM", "flx-deploy", "Kustomization / HelmRelease sans serviceAccountName (droits cluster-admin "
                "du contrôleur)", "Définir spec.serviceAccountName (compte limité au namespace) ou imposer "
                "--default-service-account aux contrôleurs."),
    "FLX-K02": ("MEDIUM", "flx-deploy", "Déploiement dans un namespace système",
                "Réserver kube-system & co. aux administrateurs du cluster."),
    "FLX-K03": ("LOW", "flx-deploy", "Application forcée (force: true) : objets supprimés puis recréés",
                "Retirer force sauf besoin ponctuel (champs immuables)."),
    "FLX-K04": ("LOW", "flx-deploy", "Source référencée dans un autre namespace",
                "Garder la source dans le namespace du locataire ; activer --no-cross-namespace-refs=true."),
    "FLX-K05": ("LOW", "flx-deploy", "Réconciliation suspendue (suspend: true)",
                "Reprendre la réconciliation (flux resume) : sinon les correctifs ne sont plus appliqués."),
    "FLX-K06": ("LOW", "flx-deploy", "Objet Flux en échec (Ready: False)", "Vérifier l'état (flux get all -A)."),
    # ---- Secrets ---------------------------------------------------------
    "FLX-S01": ("HIGH", "flx-secret", "Secret en clair dans les values Helm ou postBuild.substitute",
                "Utiliser valuesFrom / substituteFrom vers un Secret chiffré (SOPS, Sealed Secrets, "
                "External Secrets)."),
    "FLX-S02": ("HIGH", "flx-secret", "Secret Kubernetes non chiffré dans le dépôt GitOps",
                "Chiffrer avec SOPS (spec.decryption de la Kustomization) ou utiliser Sealed Secrets / "
                "External Secrets."),
    "FLX-S03": ("CRITICAL", "flx-secret", "Clé privée ou jeton dans le dépôt GitOps (identité Git, certificat...)",
                "Retirer la clé du dépôt, la révoquer et la régénérer (flux create secret git)."),
    "FLX-S04": ("HIGH", "flx-secret", "URL de webhook secrète en clair dans un Provider (Slack, Teams, Discord...)",
                "Mettre l'URL dans un Secret chiffré référencé par spec.secretRef."),
    # ---- Automatisation / notifications ----------------------------------
    "FLX-A01": ("MEDIUM", "flx-auto", "Mises à jour d'images poussées directement sur la branche suivie",
                "Pousser sur une autre branche (spec.git.push.branch) et fusionner par pull request."),
    "FLX-A02": ("MEDIUM", "flx-auto", "Politique d'image acceptant n'importe quelle version",
                "Restreindre la plage semver (ex. 1.x) ou filtrer les tags (filterTags)."),
    "FLX-A03": ("LOW", "flx-auto", "Notification envoyée en HTTP (Provider)", "Utiliser une adresse https://."),
    "FLX-A04": ("LOW", "flx-auto", "Receiver generic : requêtes acceptées sans signature",
                "Utiliser le type du fournisseur (github, gitlab...) ou generic-hmac."),
    # ---- Dépendances -----------------------------------------------------
    "FLX-D01": ("MEDIUM", "flx-dep", "Chart Helm sans version figée (absente, * ou plage)",
                "Épingler la version du chart (version: \"1.2.3\")."),
    "FLX-D02": ("MEDIUM", "flx-dep", "Artefact OCI suivi sur latest ou sans référence",
                "Épingler un tag versionné, un intervalle semver ou un digest."),
    # ---- Installation ----------------------------------------------------
    "FLX-C01": ("LOW", "flx-install", "Verrouillage multi-locataires absent (--no-cross-namespace-refs, "
                "--default-service-account)", "Ajouter ces options aux contrôleurs si plusieurs équipes partagent "
                "le cluster."),
    "FLX-C02": ("HIGH", "flx-install", "Exécution ou TLS non vérifié autorisés pour les kubeconfig distants "
                "(--insecure-kubeconfig-exec / -tls)", "Retirer ces options des contrôleurs."),
    "FLX-C03": ("MEDIUM", "flx-install", "Récepteur de webhooks exposé sans TLS (LoadBalancer / NodePort, Ingress "
                "sans tls)", "Exposer webhook-receiver via un Ingress TLS."),
    "FLX-C04": ("INFO", "flx-install", "Flux non détecté dans le cluster", "Rien à auditer côté cluster."),
}

k8s.CATALOG.update(CATALOG)
CATEGORIES = [("flx-version", "VERSIONS FLUX"), ("flx-source", "SOURCES FLUX"), ("flx-deploy", "DÉPLOIEMENTS FLUX"),
              ("flx-secret", "SECRETS FLUX"), ("flx-auto", "AUTOMATISATION ET NOTIFICATIONS FLUX"),
              ("flx-dep", "DÉPENDANCES FLUX"), ("flx-install", "INSTALLATION FLUX")]
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
    k8s.CAT_LABEL[_cat] = _label

SOURCE_KINDS = {"GitRepository", "OCIRepository", "HelmRepository", "Bucket", "HelmChart"}
FLUX_GROUP = re.compile(r"^(source|kustomize|helm|notification|image)\.toolkit\.fluxcd\.io/")
FLUX_RESOURCES = ("gitrepositories.source.toolkit.fluxcd.io", "ocirepositories.source.toolkit.fluxcd.io",
                  "helmrepositories.source.toolkit.fluxcd.io", "buckets.source.toolkit.fluxcd.io",
                  "kustomizations.kustomize.toolkit.fluxcd.io", "helmreleases.helm.toolkit.fluxcd.io",
                  "imageupdateautomations.image.toolkit.fluxcd.io", "imagepolicies.image.toolkit.fluxcd.io",
                  "receivers.notification.toolkit.fluxcd.io", "providers.notification.toolkit.fluxcd.io")
SECRET_WEBHOOK = re.compile(r"hooks\.slack\.com/services/|discord(app)?\.com/api/webhooks/|webhook\.office\.com"
                            r"|outlook\.office\.com/webhook|chat\.googleapis\.com/.*[?&]key=|api\.telegram\.org/bot"
                            r"|[?&](token|key|secret)=\w{8,}", re.I)
LOCKDOWN = re.compile(r"--no-cross-namespace-refs=true|--default-service-account=")
INSECURE_KUBECONFIG = re.compile(r"--insecure-kubeconfig-(exec|tls)(=true)?\b")
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")


def truthy(value) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes")


def spec_of(obj: dict) -> dict:
    return obj.get("spec") if isinstance(obj.get("spec"), dict) else {}


def is_flux(obj: dict) -> bool:
    return bool(FLUX_GROUP.match(str(obj.get("apiVersion", ""))))


# --------------------------------------------------------------------------- #
# Versions
# --------------------------------------------------------------------------- #
def parse_version(text: str) -> tuple[int, int, int] | None:
    m = re.search(r"v?(\d+)\.(\d+)\.(\d+)", str(text or ""))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def check_version(report, version: str, target: str) -> None:
    ver = parse_version(version)
    if not ver:
        return
    shown = "v" + ".".join(map(str, ver))
    report.add("FLX-V03", target, shown)
    if ver < (0, 29, 0):
        report.add("FLX-V01", target, shown)
    if ver[:2] < FLUX_MIN_SUPPORTED:
        report.add("FLX-V02", target, f"{shown} < {FLUX_MIN_SUPPORTED[0]}.{FLUX_MIN_SUPPORTED[1]}")


def flux_version_of(obj: dict) -> str | None:
    labels = (obj.get("metadata") or {}).get("labels") or {}
    if labels.get("app.kubernetes.io/part-of") == "flux" or k8s.meta(obj)[2] == "flux-system":
        return labels.get("app.kubernetes.io/version")
    return None


# --------------------------------------------------------------------------- #
# Objets Flux
# --------------------------------------------------------------------------- #
def walk_values(report, node, path: str, target: str) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            walk_values(report, v, f"{path}.{k}" if path else str(k), target)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk_values(report, v, f"{path}[{i}]", target)
    elif k8s.is_secret_value(path.split(".")[-1], node) and not str(node).startswith("ENC["):
        report.add("FLX-S01", target, f"{path} = ****")


def check_source(report, obj: dict, target: str) -> None:
    kind, spec = obj.get("kind"), spec_of(obj)
    url = str(spec.get("url") or spec.get("endpoint") or "")
    if url.startswith(("http://", "git://")) or truthy(spec.get("insecure")):
        report.add("FLX-R01", target, url + (" (insecure: true)" if truthy(spec.get("insecure")) else ""))
    if kind == "HelmRepository" and truthy(spec.get("passCredentials")):
        report.add("FLX-R03", target, url)
    ref = spec.get("ref") if isinstance(spec.get("ref"), dict) else {}
    verified = isinstance(spec.get("verify"), dict)
    if kind == "GitRepository" and not verified and not (ref.get("commit") or ref.get("tag") or ref.get("semver")):
        report.add("FLX-R02", target, f"branche {ref.get('branch') or ref.get('name') or 'par défaut'}, commits "
                                      "non vérifiés")
    if kind == "OCIRepository":
        tag = ref.get("tag")
        if not ref or tag == "latest":
            report.add("FLX-D02", target, f"{url} ({'tag latest' if tag else 'sans référence : latest'})")
        elif tag and not ref.get("digest") and not verified:
            report.add("FLX-R02", target, f"tag {tag}, signature non vérifiée")


def check_apply(report, obj: dict, target: str, sources_ns: dict) -> None:
    """Kustomization et HelmRelease."""
    kind, (_, ns, _), spec = obj.get("kind"), k8s.meta(obj), spec_of(obj)
    chart = ((spec.get("chart") or {}).get("spec") or {}) if isinstance(spec.get("chart"), dict) else {}
    source = spec.get("sourceRef") or chart.get("sourceRef") or spec.get("chartRef") or {}
    source = source if isinstance(source, dict) else {}
    # Locataire : objet hors de flux-system qui applique le dépôt d'une équipe (Git / OCI / Bucket). Les objets de
    # flux-system et les charts de dépôts Helm tiers relèvent de l'équipe plateforme (droits du contrôleur voulus).
    tenant = ns not in ("flux-system", "") and source.get("kind") in ("GitRepository", "OCIRepository", "Bucket") \
        and source.get("name") != "flux-system"
    if tenant and not spec.get("serviceAccountName") and not spec.get("kubeConfig"):
        report.add("FLX-K01", target, f"namespace {ns}, source {source.get('kind')}/{source.get('name')}")
    target_ns = spec.get("targetNamespace") or (ns if kind == "HelmRelease" else "")
    if target_ns in k8s.SYSTEM_NAMESPACES:
        report.add("FLX-K02", target, f"namespace {target_ns}")
    if truthy(spec.get("force")) or truthy((spec.get("upgrade") or {}).get("force")):
        report.add("FLX-K03", target)
    src_ns = source.get("namespace")
    if src_ns and ns and src_ns != ns:
        report.add("FLX-K04", target, f"{source.get('kind')}/{src_ns}/{source.get('name')}")
    if truthy(spec.get("suspend")):
        report.add("FLX-K05", target)
    if kind == "HelmRelease":
        walk_values(report, spec.get("values"), "values", target)
        src_kind = source.get("kind") or sources_ns.get(source.get("name"))
        if chart and src_kind != "GitRepository" and "chartRef" not in spec:
            version = str(chart.get("version", "")).strip()
            if not version or version in ("*", "x", ">=0", ">=0.0.0"):
                report.add("FLX-D01", target, f"chart {chart.get('chart')} "
                                              f"{'version ' + version if version else 'sans version'} "
                                              "(dernière publiée)")
            elif not re.fullmatch(r"v?\d+\.\d+\.\d+([-+][\w.]+)?", version):
                report.add("FLX-D01", target, f"chart {chart.get('chart')} version {version}", "LOW")
    else:
        for k, v in ((spec.get("postBuild") or {}).get("substitute") or {}).items():
            if k8s.is_secret_value(str(k), v):
                report.add("FLX-S01", target, f"postBuild.substitute.{k} = ****")


def check_automation(report, obj: dict, target: str) -> None:
    kind, spec = obj.get("kind"), spec_of(obj)
    if kind == "ImageUpdateAutomation":
        git = spec.get("git") or {}
        checkout = ((git.get("checkout") or {}).get("ref") or {}).get("branch")
        push = (git.get("push") or {}).get("branch")
        if not push or push == checkout:
            report.add("FLX-A01", target, f"push sur {push or checkout or 'la branche suivie'}")
    elif kind == "ImagePolicy":
        policy = spec.get("policy") or {}
        rng = str((policy.get("semver") or {}).get("range", "")).strip()
        if rng in ("*", "x", ">=0", ">=0.0.0", ">0.0.0"):
            report.add("FLX-A02", target, f"semver {rng}")
        elif ("alphabetical" in policy or "numerical" in policy) and not spec.get("filterTags"):
            report.add("FLX-A02", target, "ordre alphabétique / numérique sans filterTags", "LOW")
    elif kind == "Provider":
        address = str(spec.get("address") or "")
        if SECRET_WEBHOOK.search(address):
            report.add("FLX-S04", target, re.sub(r"(services/|webhooks/|bot)\S+", r"\1****", address)[:80])
        elif address.startswith("http://"):
            report.add("FLX-A03", target, address[:80])
    elif kind == "Receiver" and spec.get("type") == "generic":
        report.add("FLX-A04", target)


def check_status(report, obj: dict, target: str) -> None:
    for cond in ((obj.get("status") or {}).get("conditions") or []):
        if cond.get("type") == "Ready" and cond.get("status") == "False":
            report.add("FLX-K06", target, str(cond.get("message") or cond.get("reason") or "")[:120])
            break


def is_encrypted(obj: dict) -> bool:
    if "sops" in obj:
        return True
    values = {**(obj.get("data") or {}), **(obj.get("stringData") or {})}
    return bool(values) and all(str(v).startswith("ENC[") for v in values.values())


def check_secret(report, obj: dict, target: str) -> None:
    values = {**(obj.get("data") or {}), **(obj.get("stringData") or {})}
    if not values or is_encrypted(obj):
        return
    texts = {}
    for k, v in values.items():
        text = str(v)
        if k in (obj.get("data") or {}):
            try:
                text = base64.b64decode(text, validate=False).decode("utf-8", "replace")
            except (ValueError, TypeError):
                pass
        texts[k] = text
        if PRIVATE_KEY.search(text):
            report.add("FLX-S03", target, f"clé « {k} »")
            return
    if all("BEGIN CERTIFICATE" in t for t in texts.values()):
        return  # certificats publics uniquement (autorité, chaîne TLS) : pas un secret
    report.add("FLX-S02", target, "clés : " + ", ".join(sorted(map(str, values)))[:120])


def check_controller(report, obj: dict, target: str, state: dict) -> None:
    """Deployments des contrôleurs Flux : version, options."""
    containers = (((obj.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
    for c in containers:
        args = " ".join(map(str, c.get("args") or []))
        state["controllers"] += 1
        if LOCKDOWN.search(args):
            state["lockdown"] = True
        m = INSECURE_KUBECONFIG.search(args)
        if m and "=false" not in m.group(0):
            report.add("FLX-C02", target, m.group(0))


def check_object(report, obj: dict, where: str, state: dict) -> bool:
    """Audite un objet s'il concerne Flux ; renvoie True dans ce cas."""
    ignored = k8s.ignored_ids(obj)
    rep = k8s.FilteredReport(report, ignored) if ignored else report
    kind = obj.get("kind")
    target = f"{where} {k8s.obj_label(obj)}"
    version = flux_version_of(obj)
    if version and not state.get("version"):
        state["version"] = (version, target)
    if kind == "Deployment" and ((obj.get("metadata") or {}).get("labels") or {}).get(
            "app.kubernetes.io/part-of") == "flux":
        check_controller(rep, obj, target, state)
        return True
    if not is_flux(obj):
        return False
    if kind in SOURCE_KINDS:
        check_source(rep, obj, target)
    elif kind in ("Kustomization", "HelmRelease"):
        check_apply(rep, obj, target, state["sources"])
    else:
        check_automation(rep, obj, target)
    check_status(rep, obj, target)
    return True


def finish(report, state: dict, where: str) -> None:
    if state.get("version"):
        check_version(report, *state["version"])
    if state["controllers"] and not state["lockdown"]:
        report.add("FLX-C01", where, "aucun contrôleur avec --no-cross-namespace-refs / --default-service-account")


def new_state() -> dict:
    return {"controllers": 0, "lockdown": False, "version": None, "sources": {}}


# --------------------------------------------------------------------------- #
# Fichiers
# --------------------------------------------------------------------------- #
def zones_of(root: str):
    """Zone d'un fichier : son dépôt Git (dossier contenant .git) ; sans .git, le premier sous-dossier du chemin
    analysé ; si aucun .git n'existe sous le chemin analysé, tout le chemin forme une seule zone."""
    base = root if os.path.isdir(root) else os.path.dirname(root)
    git_roots = set()
    for dirpath, dirnames, _ in os.walk(base):
        if ".git" in dirnames:
            git_roots.add(os.path.normpath(dirpath))
        dirnames[:] = [d for d in dirnames if d not in k8s.SKIP_DIRS]

    def zone(path: str) -> str:
        d = os.path.normpath(os.path.dirname(path))
        while True:
            if d in git_roots:
                return d
            parent = os.path.dirname(d)
            if parent == d or not d.startswith(os.path.normpath(base)):
                break
            d = parent
        if not git_roots:
            return base
        first = os.path.relpath(path, base).replace("\\", "/").split("/")[0]
        return os.path.join(base, first) if first != os.path.basename(path) else base
    return zone


def check_files(report, root: str) -> int:
    files, _ = k8s.discover(root)
    zone = zones_of(root)
    loaded, state = [], new_state()
    for path in files:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            objects = k8s.flatten(yaml.safe_load_all(text))
        except (OSError, yaml.YAMLError):
            continue
        loaded.append((path, k8s.rel(path, root), text, objects))
        for obj in objects:
            if obj.get("kind") in SOURCE_KINDS:
                state["sources"][k8s.meta(obj)[2]] = obj.get("kind")
    count, flux_zones = 0, set()
    for path, shown, text, objects in loaded:
        flux_here = 0
        for obj in objects:
            flux_here += check_object(report, obj, shown, state)
        count += flux_here
        if flux_here:
            flux_zones.add(zone(path))
        if LOCKDOWN.search(text):  # options ajoutées par patch (flux-system/kustomization.yaml)
            state["lockdown"] = True
        if flux_here and not any(o.get("kind") == "Secret" for o in objects):
            for i, row in enumerate(text.splitlines(), 1):
                if PRIVATE_KEY.search(row):
                    report.add("FLX-S03", f"{shown}:{i}", "motif de clé privée")
                    break
    # Secrets des dépôts GitOps Flux : ils sont appliqués tels quels par Flux
    for path, shown, _, objects in loaded:
        if zone(path) not in flux_zones:
            continue
        for obj in objects:
            if obj.get("kind") == "Secret":
                ignored = k8s.ignored_ids(obj)
                check_secret(k8s.FilteredReport(report, ignored) if ignored else report, obj,
                             f"{shown} {k8s.obj_label(obj)}")
    if count:
        finish(report, state, root)
    return count


# --------------------------------------------------------------------------- #
# Cluster
# --------------------------------------------------------------------------- #
def kget(kubectl: list[str], *args: str) -> tuple[list[dict], str]:
    code, out, err = k8s.run([*kubectl, "get", *args, "-o", "json"], timeout=180)
    if code != 0:
        return [], err.strip()
    try:
        return k8s.flatten([json.loads(out or "{}")]), ""
    except ValueError:
        return [], "sortie illisible"


def check_cluster(report, kubectl: list[str], include_system: bool) -> int:
    state = new_state()
    objects = []
    for resource in FLUX_RESOURCES:
        found, err = kget(kubectl, resource, "-A")
        if err and (k8s.is_unreachable(err) or "forbidden" in err.lower()):
            raise RuntimeError(err)
        objects += found
    controllers, _ = kget(kubectl, "deployments", "-A", "-l", "app.kubernetes.io/part-of=flux")
    if not objects and not controllers:
        report.add("FLX-C04", "cluster")
        return 0
    namespaces, _ = kget(kubectl, "namespace", "flux-system", "--ignore-not-found")
    for obj in namespaces + controllers:
        check_object(report, obj, "cluster", state)
    for obj in objects:
        if obj.get("kind") in SOURCE_KINDS:
            state["sources"][k8s.meta(obj)[2]] = obj.get("kind")
    count = 0
    for obj in objects:
        if k8s.meta(obj)[1] in k8s.SYSTEM_NAMESPACES and not include_system:
            continue
        count += check_object(report, obj, "cluster", state)
    for ns in sorted({k8s.meta(d)[1] for d in controllers}):
        for obj in kget(kubectl, "services,ingresses", "-n", ns)[0]:
            label = f"cluster {k8s.obj_label(obj)}"
            spec = obj.get("spec") or {}
            if obj.get("kind") == "Service" and k8s.meta(obj)[2] == "webhook-receiver" \
                    and spec.get("type") in ("LoadBalancer", "NodePort"):
                report.add("FLX-C03", label, f"type {spec.get('type')}")
            elif obj.get("kind") == "Ingress" and not spec.get("tls") and "webhook-receiver" in json.dumps(spec):
                report.add("FLX-C03", label, "Ingress sans tls")
    finish(report, state, "cluster")
    return count


# --------------------------------------------------------------------------- #
# Affichage / main
# --------------------------------------------------------------------------- #
def print_catalog() -> None:
    current = None
    order = [c for c, _ in CATEGORIES]
    for cid, (sev, cat, title, _) in sorted(CATALOG.items(), key=lambda kv: (order.index(kv[1][1]), kv[0])):
        if cat != current:
            current = cat
            print(f"\n=== {k8s.CAT_LABEL[cat]} ===")
        print(f"  {cid}  {sev:<8} {title}")
    print(f"\n{len(CATALOG)} contrôles Flux CD.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités Flux CD")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Dépôt GitOps (sources, Kustomizations, HelmReleases, flux-system). Répétable.")
    ap.add_argument("--skip-cluster", action="store_true", help="Ne pas auditer l'installation Flux du cluster.")
    ap.add_argument("--context", help="Contexte kubeconfig à utiliser.")
    ap.add_argument("--kubeconfig", help="Chemin du kubeconfig.")
    ap.add_argument("--include-system", action="store_true", help="Inclure les objets des namespaces système.")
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
        print(f"[*] Manifests Flux dans {root}...", file=sys.stderr)
        print(f"    {check_files(report, root)} objet(s) Flux", file=sys.stderr)

    if not args.skip_cluster:
        if not shutil.which("kubectl"):
            print("Erreur : kubectl introuvable (utiliser --skip-cluster pour n'analyser que les fichiers).",
                  file=sys.stderr)
            return 2
        kubectl = ["kubectl"]
        if args.kubeconfig:
            kubectl += ["--kubeconfig", args.kubeconfig]
        if args.context:
            kubectl += ["--context", args.context]
        print("[*] Installation Flux du cluster...", file=sys.stderr)
        try:
            n = check_cluster(report, kubectl, args.include_system)
        except RuntimeError as exc:
            print(f"Erreur : impossible d'interroger le cluster.\n{exc}", file=sys.stderr)
            return 2
        print(f"    {n} objet(s) Flux analysé(s)", file=sys.stderr)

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
