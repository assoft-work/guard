#!/usr/bin/env python3
"""
openshift.py - Audit des vulnérabilités et mauvaises configurations propres à OpenShift.

Les objets Kubernetes standards (Deployment, RBAC, Service, NetworkPolicy...) sont audités par
scripts/kubernetes.py ; ce scanner couvre ce qu'OpenShift ajoute.

Familles de contrôles (liste détaillée : python openshift.py --list-checks) :
  OCP-S  SCC et privilèges : SecurityContextConstraints permissives (privileged, RunAsAny, accès à
                             l'hôte), SCC accordée à tous les utilisateurs, SCC par défaut affaiblie,
                             droit « use » sur une SCC privilégiée, pods admis avec une SCC privilégiée
  OCP-R  Routes            : Route sans TLS, HTTP accepté, clé privée dans la Route, wildcard
  OCP-A  Authentification  : compte kubeadmin, htpasswd, fournisseur d'identité sans TLS ou ouvert à
                             tous (GitHub, Google, gitlab.com), durée des jetons, self-provisioner
  OCP-C  Cluster           : profil TLS Old, audit désactivé, etcd non chiffré, registres non sécurisés,
                             registre interne exposé, version OpenShift
  OCP-B/I/T/W Applications : BuildConfig (stratégie Custom, secrets, Git HTTP), ImageStream,
                             Template (mot de passe par défaut), DeploymentConfig (obsolète)

Sources analysées :
  --path DOSSIER   manifests YAML (multi-documents, List, objets des Templates, charts Helm rendus)
  cluster          via kubectl (ou oc) et le kubeconfig courant (désactivable avec --skip-cluster)

Droits nécessaires sur le cluster (lecture seule) : SCC, routes, RBAC, objets config.openshift.io,
ingresscontrollers, builds/imagestreams/templates/deploymentconfigs, pods, et le Secret kubeadmin
de kube-system (seule son existence est vérifiée). Le rôle cluster-reader suffit, sauf pour kubeadmin.

Exemptions : annotation  guard/ignore: "OCP-R01,OCP-S02"  sur l'objet (à justifier).

Exemples :
  python openshift.py --path ./openshift --skip-cluster   # manifests (CI, sans cluster)
  python openshift.py                                     # cluster OpenShift du contexte courant
  python openshift.py --list-checks
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from dataclasses import asdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import kubernetes as k8s  # noqa: E402  (Report, YAML, affichage, contrôles des workloads)

yaml = k8s.yaml
SEVERITIES, SEV_RANK = k8s.SEVERITIES, k8s.SEV_RANK

# Plus ancienne version mineure d'OpenShift encore maintenue par Red Hat (EUS compris ; à mettre à jour)
OCP_MIN_SUPPORTED = (4, 18)

CATALOG = {
    # ---- SCC et privilèges -------------------------------------------------
    "OCP-S01": ("HIGH", "ocp-scc", "SCC autorisant les conteneurs privilégiés (allowPrivilegedContainer)",
                "Partir de restricted-v2 et n'autoriser que le strict nécessaire ; jamais privileged."),
    "OCP-S02": ("HIGH", "ocp-scc", "SCC autorisant l'exécution en root (runAsUser: RunAsAny)",
                "runAsUser: MustRunAsRange (ou MustRunAsNonRoot)."),
    "OCP-S03": ("HIGH", "ocp-scc", "SCC donnant accès à l'hôte (hostPath, hostNetwork, hostPID, hostIPC, hostPorts)",
                "Retirer les accès à l'hôte (allowHost* : false, pas de volume hostPath)."),
    "OCP-S04": ("MEDIUM", "ocp-scc", "SCC trop permissive (capabilities dangereuses, SELinux RunAsAny)",
                "requiredDropCapabilities: [ALL], seLinuxContext: MustRunAs."),
    "OCP-S05": ("CRITICAL", "ocp-scc", "SCC permissive accordée à tous les utilisateurs ou ServiceAccounts",
                "Retirer system:authenticated / system:serviceaccounts ; accorder la SCC à un ServiceAccount précis."),
    "OCP-S06": ("HIGH", "ocp-scc", "SCC par défaut affaiblie (restricted, restricted-v2, nonroot)",
                "Restaurer la SCC par défaut et créer une SCC dédiée si un besoin particulier existe."),
    "OCP-S07": ("HIGH", "ocp-scc", "Droit d'utiliser une SCC privilégiée (RBAC « use » / add-scc-to-user)",
                "Limiter l'accès aux SCC privileged/anyuid/host* aux ServiceAccounts d'infrastructure."),
    "OCP-S08": ("HIGH", "ocp-scc", "Workload exécuté avec une SCC privilégiée ou anyuid",
                "Adapter l'image pour tourner sous restricted-v2 (UID arbitraire, sans root)."),
    # ---- Routes --------------------------------------------------------------
    "OCP-R01": ("MEDIUM", "ocp-route", "Route sans TLS (trafic HTTP en clair)",
                "Ajouter spec.tls (termination: edge, reencrypt ou passthrough)."),
    "OCP-R02": ("MEDIUM", "ocp-route", "Route acceptant aussi le HTTP (insecureEdgeTerminationPolicy: Allow)",
                "insecureEdgeTerminationPolicy: Redirect (ou None)."),
    "OCP-R03": ("HIGH", "ocp-route", "Clé privée TLS stockée dans la Route (spec.tls.key)",
                "Référencer un Secret (spec.tls.externalCertificate) ou passer par cert-manager ; "
                "révoquer la clé si elle est versionnée."),
    "OCP-R04": ("INFO", "ocp-route", "TLS terminé au routeur, trafic en clair jusqu'au pod (termination: edge)",
                "termination: reencrypt pour chiffrer aussi le trafic interne (données sensibles)."),
    "OCP-R05": ("MEDIUM", "ocp-route", "Route wildcard (wildcardPolicy: Subdomain)",
                "Déclarer un hôte précis ; réserver les wildcards aux routeurs dédiés."),
    # ---- Authentification ----------------------------------------------------
    "OCP-A01": ("HIGH", "ocp-auth", "Compte kubeadmin toujours présent (Secret kube-system/kubeadmin)",
                "Configurer un fournisseur d'identité, donner cluster-admin à un compte nominatif, "
                "puis supprimer le Secret kubeadmin."),
    "OCP-A02": ("LOW", "ocp-auth", "Fournisseur d'identité htpasswd (comptes locaux)",
                "Préférer LDAP/OIDC (MFA, désactivation centralisée) ; réserver htpasswd au secours."),
    "OCP-A03": ("HIGH", "ocp-auth", "Fournisseur d'identité sans TLS (LDAP insecure, URL http://)",
                "Utiliser ldaps:// ou StartTLS et des URL https:// avec l'autorité de certification (ca)."),
    "OCP-A04": ("MEDIUM", "ocp-auth", "Jetons OAuth à durée de vie longue (accessTokenMaxAgeSeconds)",
                "accessTokenMaxAgeSeconds <= 86400 (24 h)."),
    "OCP-A05": ("LOW", "ocp-auth", "Pas d'expiration des jetons inactifs (accessTokenInactivityTimeout)",
                "tokenConfig.accessTokenInactivityTimeout: 15m à 1h."),
    "OCP-A06": ("HIGH", "ocp-auth", "Fournisseur d'identité ouvert à tous (GitHub sans organisation, Google sans "
                "domaine, gitlab.com)", "Restreindre : organizations/teams (GitHub), hostedDomain (Google), "
                "instance GitLab interne."),
    "OCP-A07": ("LOW", "ocp-auth", "Tout utilisateur authentifié peut créer des projets (self-provisioner)",
                "Retirer system:authenticated:oauth de la liaison self-provisioners si non souhaité."),
    # ---- Cluster -------------------------------------------------------------
    "OCP-C01": ("MEDIUM", "ocp-cluster", "Profil TLS faible (Old, ou TLS 1.0 / 1.1 autorisé)",
                "tlsSecurityProfile: Intermediate (ou Modern)."),
    "OCP-C02": ("HIGH", "ocp-cluster", "Journal d'audit de l'API désactivé (audit.profile: None)",
                "audit.profile: Default (ou WriteRequestBodies)."),
    "OCP-C03": ("MEDIUM", "ocp-cluster", "Chiffrement etcd désactivé (Secrets stockés en clair)",
                "APIServer cluster : spec.encryption.type: aescbc ou aesgcm."),
    "OCP-C04": ("HIGH", "ocp-cluster", "Registre d'images non sécurisé autorisé (HTTP / TLS non vérifié)",
                "Retirer insecureRegistries et les imports insecure ; utiliser TLS avec une CA de confiance."),
    "OCP-C05": ("LOW", "ocp-cluster", "Registre interne exposé hors du cluster (defaultRoute: true)",
                "defaultRoute: false si l'accès externe au registre n'est pas nécessaire."),
    "OCP-C06": ("MEDIUM", "ocp-cluster", "Version d'OpenShift ancienne (probablement plus maintenue)",
                "Mettre à jour vers une version mineure supportée (cycle de vie Red Hat)."),
    "OCP-C07": ("INFO", "ocp-cluster", "Version d'OpenShift", "Suivre les errata de sécurité Red Hat."),
    "OCP-C08": ("LOW", "ocp-cluster", "Mises à jour du cluster disponibles non appliquées",
                "Appliquer les mises à jour z-stream (correctifs de sécurité)."),
    # ---- Applications : builds, images, templates, DeploymentConfig ----------
    "OCP-B01": ("HIGH", "ocp-app", "BuildConfig avec stratégie Custom (pod de build privilégié)",
                "Utiliser Source ou Docker ; réserver Custom aux administrateurs."),
    "OCP-B02": ("MEDIUM", "ocp-app", "Dépôt Git du build non chiffré (http:// ou git://)", "Utiliser https:// ou ssh://."),
    "OCP-B03": ("HIGH", "ocp-app", "Secret en clair dans un BuildConfig (variables, URL, webhook)",
                "Utiliser des Secrets (valueFrom, sourceSecret, secretReference des webhooks)."),
    "OCP-B04": ("LOW", "ocp-app", "BuildConfig avec stratégie Docker (Dockerfile exécuté dans le cluster)",
                "Préférer Source-to-Image, ou limiter le rôle system:build-strategy-docker."),
    "OCP-I01": ("MEDIUM", "ocp-app", "ImageStream importée sans vérification TLS (importPolicy.insecure)",
                "Retirer insecure et configurer la CA du registre."),
    "OCP-I02": ("LOW", "ocp-app", "ImageStream suivant une image externe sans version (latest ou sans tag)",
                "Référencer une version précise ou un digest."),
    "OCP-T01": ("HIGH", "ocp-app", "Template avec un mot de passe par défaut (paramètre sensible à valeur fixe)",
                "Supprimer value et utiliser generate: expression (from: \"[a-zA-Z0-9]{24}\")."),
    "OCP-W01": ("LOW", "ocp-app", "DeploymentConfig obsolète (déprécié depuis OpenShift 4.14)",
                "Migrer vers un Deployment."),
    # ---- Divers --------------------------------------------------------------
    "OCP-X01": ("INFO", "ocp-cluster", "OpenShift non détecté sur le cluster", "Rien à auditer côté cluster."),
    "OCP-X02": ("INFO", "ocp-cluster", "Objets OpenShift non lisibles (droits insuffisants)",
                "Accorder cluster-reader au compte d'audit (et get sur le Secret kube-system/kubeadmin)."),
    "OCP-X03": ("INFO", "ocp-cluster", "Fichier YAML illisible ou invalide", "Vérifier la syntaxe YAML."),
}

k8s.CATALOG.update(CATALOG)
_CATS = [("ocp-scc", "SCC ET PRIVILÈGES OPENSHIFT"), ("ocp-route", "ROUTES OPENSHIFT"),
         ("ocp-auth", "AUTHENTIFICATION OPENSHIFT"), ("ocp-cluster", "CONFIGURATION DU CLUSTER OPENSHIFT"),
         ("ocp-app", "APPLICATIONS OPENSHIFT (BUILDS, IMAGES, TEMPLATES)")]
for _i, (_cat, _label) in enumerate(_CATS):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
    k8s.CAT_LABEL[_cat] = _label

# SCC livrées avec OpenShift 4
PRIV_SCC = {"privileged", "hostaccess", "hostmount-anyuid", "hostnetwork", "hostnetwork-v2", "node-exporter",
            "machine-api-termination-handler"}
ROOT_SCC = {"anyuid"}
SAFE_SCC = {"restricted", "restricted-v2", "nonroot", "nonroot-v2"}
BROAD_SUBJECTS = {"system:authenticated", "system:authenticated:oauth", "system:serviceaccounts",
                  "system:unauthenticated", "system:anonymous"}
SCC_ROLE_PREFIX = "system:openshift:scc:"
REQUIRED_SCC = "openshift.io/required-scc"
ADMITTED_SCC = "openshift.io/scc"
CRED_URL = re.compile(r"://[^/@\s:]+:[^/@\s]+@")


def is_system_ns(ns: str) -> bool:
    return ns in ("openshift", "kube-system", "kube-public", "kube-node-lease") or \
        ns.startswith(("openshift-", "kube-"))


# --------------------------------------------------------------------------- #
# SCC
# --------------------------------------------------------------------------- #
def scc_weaknesses(scc: dict) -> list[tuple[str, str]]:
    out = []
    if scc.get("allowPrivilegedContainer"):
        out.append(("OCP-S01", "allowPrivilegedContainer: true"))
    if (scc.get("runAsUser") or {}).get("type") == "RunAsAny":
        out.append(("OCP-S02", "runAsUser: RunAsAny"))
    host = [f"{k}: true" for k in ("allowHostDirVolumePlugin", "allowHostNetwork", "allowHostPID",
                                   "allowHostIPC", "allowHostPorts") if scc.get(k)]
    volumes = {str(v) for v in scc.get("volumes") or []}
    if volumes & {"*", "hostPath"}:
        host.append("volumes: " + ", ".join(sorted(volumes & {"*", "hostPath"})))
    if host:
        out.append(("OCP-S03", ", ".join(host)))
    loose = []
    caps = {str(c).upper().removeprefix("CAP_") for c in scc.get("allowedCapabilities") or []}
    bad = caps & (k8s.DANGEROUS_CAPS | {"*"})
    if bad:
        loose.append("allowedCapabilities: " + ", ".join(sorted(bad)))
    if (scc.get("seLinuxContext") or {}).get("type") == "RunAsAny":
        loose.append("seLinuxContext: RunAsAny")
    if loose:
        out.append(("OCP-S04", ", ".join(loose)))
    return out


def scc_risk(name: str, known: dict[str, dict]) -> str | None:
    """Sévérité de l'utilisation d'une SCC (None : SCC sûre)."""
    if name in PRIV_SCC:
        return "HIGH"
    if name in ROOT_SCC:
        return "MEDIUM"
    if name in SAFE_SCC:
        return None
    if name in known:
        ids = {cid for cid, _ in scc_weaknesses(known[name])}
        if ids & {"OCP-S01", "OCP-S03"}:
            return "HIGH"
        return "MEDIUM" if ids else None
    return "MEDIUM"  # SCC personnalisée inconnue : à vérifier


def check_scc(report, obj: dict, target: str) -> None:
    name = k8s.meta(obj)[2]
    weak = scc_weaknesses(obj)
    if name in SAFE_SCC:
        if weak:
            report.add("OCP-S06", target, "; ".join(d for _, d in weak))
    elif name not in PRIV_SCC | ROOT_SCC:
        for cid, detail in weak:
            report.add(cid, target, detail)
    if name in PRIV_SCC | ROOT_SCC or weak:
        broad = sorted({str(s) for s in (obj.get("groups") or []) + (obj.get("users") or [])} & BROAD_SUBJECTS)
        if broad:
            report.add("OCP-S05", target, ", ".join(broad))


def subject_label(s: dict) -> str:
    if s.get("kind") == "ServiceAccount":
        return f"ServiceAccount:{s.get('namespace') or '?'}/{s.get('name')}"
    return f"{s.get('kind')}:{s.get('name')}"


def notable_subjects(subjects: list[dict], obj_ns: str, include_system: bool) -> list[dict]:
    """Sujets à signaler (les comptes d'infrastructure d'OpenShift sont ignorés)."""
    out = []
    for s in subjects:
        name = str(s.get("name", ""))
        if name in BROAD_SUBJECTS:
            out.append(s)
        elif s.get("kind") == "ServiceAccount":
            if include_system or not is_system_ns(s.get("namespace") or obj_ns):
                out.append(s)
        elif not name.startswith("system:") or include_system:
            out.append(s)
    return out


def check_scc_binding(report, obj: dict, target: str, known: dict, include_system: bool) -> None:
    ref = str((obj.get("roleRef") or {}).get("name", ""))
    subjects = obj.get("subjects") or []
    if ref == "self-provisioner":
        broad = [s.get("name") for s in subjects if s.get("name") in BROAD_SUBJECTS]
        if broad:
            report.add("OCP-A07", target, ", ".join(map(str, broad)))
        return
    if not ref.startswith(SCC_ROLE_PREFIX):
        return
    scc = ref[len(SCC_ROLE_PREFIX):]
    sev = scc_risk(scc, known)
    if not sev:
        return
    subs = notable_subjects(subjects, k8s.meta(obj)[1], include_system)
    if not subs:
        return
    if any(s.get("name") in BROAD_SUBJECTS for s in subs):
        sev = "CRITICAL"
    report.add("OCP-S07", target, f"SCC {scc} -> " + " ; ".join(subject_label(s) for s in subs), severity=sev)


def check_scc_role(report, obj: dict, target: str, known: dict) -> None:
    for rule in obj.get("rules") or []:
        groups = {str(g) for g in rule.get("apiGroups") or []}
        resources = {str(r).lower() for r in rule.get("resources") or []}
        verbs = {str(v).lower() for v in rule.get("verbs") or []}
        if not (groups & {"security.openshift.io", "*"} and "securitycontextconstraints" in resources
                and verbs & {"use", "*"}):
            continue
        names = [str(n) for n in rule.get("resourceNames") or []]
        if not names:
            report.add("OCP-S07", target, "use sur toutes les SCC")
            continue
        risks = [(n, scc_risk(n, known)) for n in names]
        risky = [(n, r) for n, r in risks if r]
        if risky:
            sev = "HIGH" if any(r == "HIGH" for _, r in risky) else "MEDIUM"
            report.add("OCP-S07", target, "use sur " + ", ".join(n for n, _ in risky), severity=sev)


def check_required_scc(report, obj: dict, target: str, known: dict) -> None:
    pmeta, _ = k8s.pod_template(obj)
    scc = ((pmeta.get("annotations") or {}).get(REQUIRED_SCC)
           or ((obj.get("metadata") or {}).get("annotations") or {}).get(REQUIRED_SCC))
    if scc:
        sev = scc_risk(str(scc), known)
        if sev:
            report.add("OCP-S08", target, f"{REQUIRED_SCC}: {scc}", severity=sev)


# --------------------------------------------------------------------------- #
# Routes, authentification, configuration du cluster
# --------------------------------------------------------------------------- #
def check_route(report, obj: dict, target: str, source: str) -> None:
    spec = obj.get("spec") or {}
    tls = spec.get("tls")
    host = spec.get("host") or ""
    if not tls:
        report.add("OCP-R01", target, host)
    else:
        if tls.get("insecureEdgeTerminationPolicy") == "Allow":
            report.add("OCP-R02", target, host)
        if tls.get("key"):
            report.add("OCP-R03", target, "spec.tls.key" + (" versionnée dans le dépôt" if source == "file" else ""),
                       severity="CRITICAL" if source == "file" else None)
        if tls.get("termination") == "edge":
            report.add("OCP-R04", target, host)
    if spec.get("wildcardPolicy") == "Subdomain":
        report.add("OCP-R05", target, host)


def check_oauth(report, obj: dict, target: str) -> None:
    spec = obj.get("spec") or {}
    for idp in spec.get("identityProviders") or []:
        t = f"{target} idp « {idp.get('name', '?')} »"
        typ = idp.get("type")
        if typ == "HTPasswd":
            report.add("OCP-A02", t)
        ldap = idp.get("ldap") or {}
        if ldap.get("insecure"):
            report.add("OCP-A03", t, f"LDAP insecure: true ({ldap.get('url', '')})")
        for key, field in (("openID", "issuer"), ("keystone", "url"), ("basicAuth", "url"), ("gitlab", "url")):
            url = str((idp.get(key) or {}).get(field) or "")
            if url.startswith("http://"):
                report.add("OCP-A03", t, f"{key}.{field}: {url}")
        gh = idp.get("github") or {}
        if typ == "GitHub" and not gh.get("organizations") and not gh.get("teams"):
            report.add("OCP-A06", t, "GitHub sans organizations ni teams : tout compte GitHub peut se connecter")
        if typ == "Google" and not (idp.get("google") or {}).get("hostedDomain"):
            report.add("OCP-A06", t, "Google sans hostedDomain : tout compte Google peut se connecter")
        gl = str((idp.get("gitlab") or {}).get("url") or "")
        if typ == "GitLab" and re.match(r"https?://(www\.)?gitlab\.com/?$", gl):
            report.add("OCP-A06", t, "gitlab.com : tout compte GitLab public peut se connecter")
    tok = spec.get("tokenConfig") or {}
    max_age = tok.get("accessTokenMaxAgeSeconds")
    if isinstance(max_age, int) and max_age > 86400:
        report.add("OCP-A04", target, f"{max_age} s ({max_age // 3600} h)")
    if spec.get("identityProviders") and not tok.get("accessTokenInactivityTimeout"):
        report.add("OCP-A05", target)


def tls_profile_issue(profile: dict | None) -> str | None:
    profile = profile or {}
    if profile.get("type") == "Old":
        return "tlsSecurityProfile: Old"
    if profile.get("type") == "Custom":
        min_tls = str((profile.get("custom") or {}).get("minTLSVersion") or "")
        if min_tls in ("VersionTLS10", "VersionTLS11"):
            return f"Custom, minTLSVersion: {min_tls}"
    return None


def parse_version(text: str) -> tuple[int, int] | None:
    m = re.match(r"v?(\d+)\.(\d+)", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def check_cluster_config(report, obj: dict, target: str) -> bool:
    kind, api = obj.get("kind"), str(obj.get("apiVersion", ""))
    spec = obj.get("spec") or {}
    if kind == "APIServer" and api.startswith("config.openshift.io"):
        issue = tls_profile_issue(spec.get("tlsSecurityProfile"))
        if issue:
            report.add("OCP-C01", target, issue)
        if (spec.get("audit") or {}).get("profile") == "None":
            report.add("OCP-C02", target)
        if (spec.get("encryption") or {}).get("type") in (None, "", "identity"):
            report.add("OCP-C03", target, f"encryption.type: {(spec.get('encryption') or {}).get('type') or 'absent'}")
    elif kind == "IngressController" and api.startswith("operator.openshift.io"):
        issue = tls_profile_issue(spec.get("tlsSecurityProfile"))
        if issue:
            report.add("OCP-C01", target, issue)
    elif kind == "Image" and api.startswith("config.openshift.io"):
        insecure = (spec.get("registrySources") or {}).get("insecureRegistries") or []
        if insecure:
            report.add("OCP-C04", target, "insecureRegistries: " + ", ".join(map(str, insecure)))
        for reg in spec.get("allowedRegistriesForImport") or []:
            if reg.get("insecure"):
                report.add("OCP-C04", target, f"allowedRegistriesForImport {reg.get('domainName')} insecure")
    elif kind == "Config" and api.startswith("imageregistry.operator.openshift.io"):
        if spec.get("defaultRoute"):
            report.add("OCP-C05", target)
    elif kind == "ClusterVersion":
        status = obj.get("status") or {}
        version = (status.get("desired") or {}).get("version") or \
            next((h.get("version") for h in status.get("history") or [] if h.get("state") == "Completed"), "")
        if version:
            report.add("OCP-C07", target, f"{version} (canal {spec.get('channel') or '?'})")
            ver = parse_version(version)
            if ver and ver < OCP_MIN_SUPPORTED:
                report.add("OCP-C06", target, f"{version} < {OCP_MIN_SUPPORTED[0]}.{OCP_MIN_SUPPORTED[1]}")
        updates = sorted((str(u.get("version")) for u in status.get("availableUpdates") or [] if u.get("version")),
                         key=lambda v: [int(x) if x.isdigit() else 0 for x in re.split(r"[.-]", v)])
        if updates:
            report.add("OCP-C08", target, f"{len(updates)} mise(s) à jour, dernière : {updates[-1]}")
    else:
        return False
    return True


# --------------------------------------------------------------------------- #
# Applications : BuildConfig, ImageStream, Template, DeploymentConfig
# --------------------------------------------------------------------------- #
def check_buildconfig(report, obj: dict, target: str) -> None:
    spec = obj.get("spec") or {}
    strat = spec.get("strategy") or {}
    typ = strat.get("type") or ""
    if typ == "Custom" or strat.get("customStrategy"):
        report.add("OCP-B01", target)
    if typ == "Docker" or strat.get("dockerStrategy"):
        report.add("OCP-B04", target)
    uri = str(((spec.get("source") or {}).get("git") or {}).get("uri") or "")
    if CRED_URL.search(uri):
        report.add("OCP-B03", target, "identifiants dans l'URL du dépôt Git")
    elif uri.startswith(("http://", "git://")):
        report.add("OCP-B02", target, uri)
    for key in ("sourceStrategy", "dockerStrategy", "customStrategy"):
        for env in (strat.get(key) or {}).get("env") or []:
            if "value" in env and k8s.is_secret_value(str(env.get("name", "")), env.get("value")):
                report.add("OCP-B03", target, f"{key}.env {env.get('name')}=****")
    for trig in spec.get("triggers") or []:
        for key in ("github", "generic", "gitlab", "bitbucket"):
            if (trig.get(key) or {}).get("secret"):
                report.add("OCP-B03", target, f"secret du webhook {key} en clair (utiliser secretReference)",
                           severity="MEDIUM")


def check_imagestream(report, obj: dict, target: str) -> None:
    for tag in (obj.get("spec") or {}).get("tags") or []:
        t = f"{target} tag {tag.get('name', '?')}"
        if (tag.get("importPolicy") or {}).get("insecure"):
            report.add("OCP-I01", t)
        src = tag.get("from") or {}
        if src.get("kind") == "DockerImage":
            image = str(src.get("name") or "")
            _, itag, digest = k8s.split_image(image)
            if image and not digest and itag in ("", "latest"):
                report.add("OCP-I02", t, image)


def check_template(report, obj: dict, target: str, source: str, known: dict, include_system: bool) -> None:
    for param in obj.get("parameters") or []:
        name, value = str(param.get("name", "")), param.get("value")
        if value not in (None, "") and not param.get("generate") and k8s.SECRET_KEY.search(name) \
                and not k8s.SECRET_REF_KEY.search(name.replace("_", "")):
            report.add("OCP-T01", target, f"{name} = ****")
    # Les objets du Template sont audités comme des manifests
    inner = f"{target} >"
    for o in obj.get("objects") or []:
        if isinstance(o, dict) and o.get("kind"):
            check_object(report, o, inner, source, known, include_system)
            k8s.check_object(report, o, inner, source if source != "cluster" else "file")


# --------------------------------------------------------------------------- #
# Aiguillage
# --------------------------------------------------------------------------- #
OCP_KINDS = {"SecurityContextConstraints", "Route", "OAuth", "APIServer", "IngressController", "Image", "Config",
             "ClusterVersion", "BuildConfig", "ImageStream", "Template", "DeploymentConfig"}


def check_object(report, obj: dict, where: str, source: str, known: dict, include_system: bool = False) -> bool:
    """Audite un objet s'il relève d'OpenShift ; renvoie True dans ce cas. source : file | helm | cluster."""
    ignored = k8s.ignored_ids(obj)
    if ignored:
        report = k8s.FilteredReport(report, ignored)
    kind = obj.get("kind")
    target = f"{where} {k8s.obj_label(obj)}"
    if kind == "SecurityContextConstraints":
        check_scc(report, obj, target)
    elif kind == "Route":
        check_route(report, obj, target, source)
    elif kind == "OAuth" and str(obj.get("apiVersion", "")).startswith("config.openshift.io"):
        check_oauth(report, obj, target)
    elif kind in ("RoleBinding", "ClusterRoleBinding"):
        check_scc_binding(report, obj, target, known, include_system)
        return False  # objet Kubernetes : audité aussi par kubernetes.py
    elif kind in ("Role", "ClusterRole"):
        if not (source == "cluster" and k8s.meta(obj)[2].startswith("system:")):
            check_scc_role(report, obj, target, known)
        return False
    elif kind == "BuildConfig":
        check_buildconfig(report, obj, target)
    elif kind == "ImageStream":
        check_imagestream(report, obj, target)
    elif kind == "Template":
        check_template(report, obj, target, source, known, include_system)
    elif kind == "DeploymentConfig":
        report.add("OCP-W01", target)
        check_required_scc(report, obj, target, known)
        k8s.check_workload(report, obj, where)  # mêmes contrôles qu'un Deployment
    elif kind in k8s.WORKLOAD_KINDS:
        check_required_scc(report, obj, target, known)
        return False
    elif kind in OCP_KINDS:
        return check_cluster_config(report, obj, target)
    else:
        return False
    return True


# --------------------------------------------------------------------------- #
# Fichiers
# --------------------------------------------------------------------------- #
def load_files(report, root: str) -> list[tuple[dict, str, str]]:
    files, charts = k8s.discover(root)
    loaded = []
    for path in files:
        shown = k8s.rel(path, root)
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                loaded += [(o, shown, "file") for o in k8s.flatten(yaml.safe_load_all(fh))]
        except yaml.YAMLError as exc:
            report.add("OCP-X03", shown, str(exc).splitlines()[0][:140])
    if charts and shutil.which("helm"):
        for chart in charts:
            code, out, _ = k8s.run(["helm", "template", "guard-scan", chart, "--namespace", "guard-scan"], timeout=180)
            if code == 0:
                try:
                    shown = f"{k8s.rel(chart, root) or '.'} (helm)"
                    loaded += [(o, shown, "helm") for o in k8s.flatten(yaml.safe_load_all(out))]
                except yaml.YAMLError:
                    pass
    return loaded


def check_files(report, root: str) -> int:
    loaded = load_files(report, root)
    known = {k8s.meta(o)[2]: o for o, _, _ in loaded if o.get("kind") == "SecurityContextConstraints"}
    return sum(check_object(report, o, where, src, known) for o, where, src in loaded)


# --------------------------------------------------------------------------- #
# Cluster
# --------------------------------------------------------------------------- #
def kget(kubectl: list[str], *args: str) -> tuple[list[dict], str]:
    code, out, err = k8s.run([*kubectl, "get", *args, "-o", "json"], timeout=300)
    if code != 0:
        return [], (err.strip().splitlines() or ["erreur inconnue"])[-1][:160]
    try:
        return k8s.flatten([json.loads(out or "{}")]), ""
    except ValueError:
        return [], "sortie illisible"


CLUSTER_RESOURCES = [
    ("securitycontextconstraints.security.openshift.io", False),
    ("clusterroles.rbac.authorization.k8s.io", False),
    ("clusterrolebindings.rbac.authorization.k8s.io", False),
    ("roles.rbac.authorization.k8s.io", True),
    ("rolebindings.rbac.authorization.k8s.io", True),
    ("routes.route.openshift.io", True),
    ("oauths.config.openshift.io", False),
    ("apiservers.config.openshift.io", False),
    ("images.config.openshift.io", False),
    ("clusterversions.config.openshift.io", False),
    ("ingresscontrollers.operator.openshift.io", True),
    ("configs.imageregistry.operator.openshift.io", False),
    ("buildconfigs.build.openshift.io", True),
    ("imagestreams.image.openshift.io", True),
    ("templates.template.openshift.io", True),
    ("deploymentconfigs.apps.openshift.io", True),
]
# Objets de configuration du cluster : audités même s'ils sont dans un namespace système
CONFIG_KINDS = {"OAuth", "APIServer", "Image", "ClusterVersion", "IngressController", "Config",
                "SecurityContextConstraints"}


def owner_label(pod: dict) -> str:
    kind, ns, name = k8s.meta(pod)
    owners = (pod.get("metadata") or {}).get("ownerReferences") or []
    if owners:
        o = owners[0]
        oname = str(o.get("name", "?"))
        if o.get("kind") == "ReplicaSet":  # monapp-7d9f8c6b5 -> Deployment monapp
            return f"Deployment/{ns}/{re.sub(r'-[a-z0-9]{8,10}$', '', oname)}"
        return f"{o.get('kind')}/{ns}/{oname}"
    return f"{kind}/{ns}/{name}"


def check_cluster(report, kubectl: list[str], include_system: bool) -> int:
    code, out, err = k8s.run([*kubectl, "api-resources", "-o", "name"], timeout=120)
    if code != 0:
        raise RuntimeError(err.strip() or "kubectl api-resources a échoué")
    available = set(out.split())
    if not any(r.endswith(".openshift.io") for r in available):
        report.add("OCP-X01", "cluster")
        return 0

    objects, denied = [], []
    for resource, namespaced in CLUSTER_RESOURCES:
        if resource not in available:
            continue
        items, error = kget(kubectl, resource, *(["-A"] if namespaced else []))
        if error:
            denied.append(resource.split(".")[0])
        objects += items
    if denied:
        report.add("OCP-X02", "cluster", "non lus : " + ", ".join(denied))

    known = {k8s.meta(o)[2]: o for o in objects if o.get("kind") == "SecurityContextConstraints"}
    count = 0
    for obj in objects:
        ns = k8s.meta(obj)[1]
        if ns and is_system_ns(ns) and not include_system and obj.get("kind") not in CONFIG_KINDS:
            continue
        count += check_object(report, obj, "cluster", "cluster", known, include_system)

    # Pods admis avec une SCC privilégiée (annotation posée par OpenShift à l'admission)
    pods, error = kget(kubectl, "pods", "-A")
    for pod in pods:
        ns = k8s.meta(pod)[1]
        if is_system_ns(ns) and not include_system:
            continue
        scc = ((pod.get("metadata") or {}).get("annotations") or {}).get(ADMITTED_SCC)
        sev = scc_risk(str(scc), known) if scc else None
        if sev:
            report.add("OCP-S08", f"cluster {owner_label(pod)}", f"admis avec la SCC {scc}", severity=sev)

    code, out, err = k8s.run([*kubectl, "get", "secret", "kubeadmin", "-n", "kube-system",
                              "--ignore-not-found", "-o", "name"])
    if code == 0 and out.strip():
        report.add("OCP-A01", "cluster Secret/kube-system/kubeadmin")
    elif code != 0:
        report.add("OCP-X02", "cluster", "Secret kube-system/kubeadmin non vérifiable")
    return count


# --------------------------------------------------------------------------- #
# Affichage / main
# --------------------------------------------------------------------------- #
def print_catalog() -> None:
    current = None
    order = [c for c, _ in _CATS]
    for cid, (sev, cat, title, _) in sorted(CATALOG.items(), key=lambda kv: (order.index(kv[1][1]), kv[0])):
        if cat != current:
            current = cat
            print(f"\n=== {k8s.CAT_LABEL[cat]} ===")
        print(f"  {cid}  {sev:<8} {title}")
    print(f"\n{len(CATALOG)} contrôles (+ contrôles Kubernetes K8S-W sur les DeploymentConfig et les Templates).")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités OpenShift")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Dossier ou fichier de manifests OpenShift (Route, SCC, BuildConfig, Template...). Répétable.")
    ap.add_argument("--skip-cluster", action="store_true", help="Ne pas auditer le cluster (kubectl non requis).")
    ap.add_argument("--context", help="Contexte kubeconfig à utiliser.")
    ap.add_argument("--kubeconfig", help="Chemin du kubeconfig.")
    ap.add_argument("--include-system", action="store_true",
                    help="Inclure les namespaces openshift-* et kube-* (objets applicatifs et pods).")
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
        print(f"[*] Manifests OpenShift dans {root}...", file=sys.stderr)
        print(f"    {check_files(report, root)} objet(s) OpenShift", file=sys.stderr)

    if not args.skip_cluster:
        cli = shutil.which("kubectl") and "kubectl" or shutil.which("oc") and "oc"
        if not cli:
            print("Erreur : kubectl (ou oc) introuvable (utiliser --skip-cluster pour n'analyser que les fichiers).",
                  file=sys.stderr)
            return 2
        kubectl = [cli]
        if args.kubeconfig:
            kubectl += ["--kubeconfig", args.kubeconfig]
        if args.context:
            kubectl += ["--context", args.context]
        print("[*] Cluster OpenShift...", file=sys.stderr)
        try:
            n = check_cluster(report, kubectl, args.include_system)
        except RuntimeError as exc:
            print(f"Erreur : impossible d'interroger le cluster.\n{exc}", file=sys.stderr)
            return 2
        print(f"    {n} objet(s) OpenShift analysé(s)", file=sys.stderr)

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
