#!/usr/bin/env python3
"""
harness.py - Audit des vulnérabilités et mauvaises configurations Harness (CI/CD).

Familles de contrôles (liste détaillée : python harness.py --list-checks) :
  HRN-V  Versions       : delegate en fin de support ou de vie, image non épinglée, Harness Open Source vulnérable
  HRN-S  Secrets        : secrets en clair (variables, scripts, connecteurs), clé ou jeton reconnaissable, jeton du
                          delegate, secret affiché dans les journaux
  HRN-P  Pipelines      : injection <+trigger...> dans un script, production sans approbation, auto-approbation,
                          étape privilégiée, volume de l'hôte, échec de scan ignoré, script distant, TLS désactivé
  HRN-D  Dépendances    : images, actions GitHub et templates non épinglés
  HRN-C  Connecteurs    : URL en HTTP, identifiants cloud statiques
  HRN-T  Déclencheurs   : webhook sans secret ni condition, lancement par commentaire de pull request
  HRN-G  Delegate       : cluster-admin, root, socket Docker ou chemin de l'hôte, mise à jour automatique, HTTP

Sources analysées :
  --path DOSSIER   YAML Harness (dossier .harness/ : pipelines, templates, input sets, déclencheurs, connecteurs,
                   environnements, secrets), manifests Kubernetes et values Helm du delegate
  cluster          delegates et Harness Open Source via kubectl (désactivable avec --skip-cluster)

Exemption : « # guard:ignore HRN-P04,HRN-D01 » dans un commentaire du fichier, valable pour tout le fichier ;
annotation guard/ignore sur un objet Kubernetes.

Droits nécessaires sur le cluster (lecture seule) : deployments, statefulsets, cronjobs, clusterrolebindings.
Les Secrets ne sont jamais lus. Les réglages de la plateforme (rôles, SSO, politiques OPA) ne sont pas audités.

Exemples :
  python harness.py --path . --skip-cluster     # pipelines et configuration (CI, sans cluster)
  python harness.py                             # delegates du contexte courant
  python harness.py --list-checks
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

import kubernetes as k8s  # noqa: E402  (Report, YAML, affichage, outils communs)

yaml = k8s.yaml
SEVERITIES, SEV_RANK = k8s.SEVERITIES, k8s.SEV_RANK

CATALOG = {
    # ---- Versions --------------------------------------------------------
    "HRN-V01": ("HIGH", "hrn-version", "Harness Open Source vulnérable CVE-2025-58158 (écriture de fichiers arbitraires "
                "via Git LFS)", "Mettre à jour Harness Open Source / Gitness (>= 3.3.0)."),
    "HRN-V02": ("MEDIUM", "hrn-version", "Delegate en fin de vie (plus aucun correctif de sécurité)",
                "Mettre à jour l'image du delegate et activer la mise à jour automatique (upgrader)."),
    "HRN-V03": ("LOW", "hrn-version", "Delegate en fin de support",
                "Mettre à jour l'image du delegate avant sa fin de vie (deux mois plus tard)."),
    "HRN-V04": ("MEDIUM", "hrn-version", "Image du delegate non épinglée (latest ou sans tag)",
                "Épingler une version publiée (harness/delegate:AA.MM.NNNNN)."),
    "HRN-V05": ("INFO", "hrn-version", "Version du delegate", "Suivre le calendrier de support des delegates Harness."),
    # ---- Secrets ---------------------------------------------------------
    "HRN-S01": ("HIGH", "hrn-secret", "Secret en clair dans la configuration Harness",
                "Créer un secret Harness et utiliser <+secrets.getValue(\"id\")>, puis faire tourner la valeur."),
    "HRN-S02": ("CRITICAL", "hrn-secret", "Clé privée ou jeton reconnaissable dans un fichier Harness",
                "Retirer la valeur du dépôt et la révoquer immédiatement."),
    "HRN-S03": ("HIGH", "hrn-secret", "Jeton du delegate en clair",
                "Utiliser un Secret existant (existingDelegateToken) ou chiffré, puis révoquer ce jeton."),
    "HRN-S04": ("LOW", "hrn-secret", "Secret affiché dans les journaux (echo / printf)",
                "Ne pas afficher de secret : le masquage est contourné par un encodage ou une découpe."),
    # ---- Pipelines -------------------------------------------------------
    "HRN-P01": ("HIGH", "hrn-pipeline", "Injection de commande : expression <+...> insérée dans un script",
                "Passer la valeur par envVariables / environmentVariables et lire \"$VARIABLE\" dans le script."),
    "HRN-P02": ("MEDIUM", "hrn-pipeline", "Déploiement en production sans approbation",
                "Ajouter une étape HarnessApproval (ou Jira / ServiceNow) avant le déploiement."),
    "HRN-P03": ("LOW", "hrn-pipeline", "Approbation possible par la personne qui a lancé le pipeline",
                "Définir approvers.disallowPipelineExecutor: true et un groupe d'approbateurs."),
    "HRN-P04": ("HIGH", "hrn-pipeline", "Étape privilégiée (privileged: true)",
                "Retirer privileged ; construire les images avec Kaniko, Buildah ou Harness Cloud."),
    "HRN-P05": ("HIGH", "hrn-pipeline", "Chemin de l'hôte monté dans l'infrastructure de build (hostPath)",
                "Utiliser EmptyDir ou PersistentVolumeClaim ; ne jamais monter docker.sock."),
    "HRN-P06": ("MEDIUM", "hrn-pipeline", "Résultat d'un scan de sécurité ignoré",
                "Définir advanced.fail_on_severity (high ou critical) et retirer l'action Ignore / MarkAsSuccess."),
    "HRN-P07": ("MEDIUM", "hrn-pipeline", "Script distant téléchargé puis exécuté (curl | sh)",
                "Télécharger une version figée, vérifier son empreinte, puis l'exécuter."),
    "HRN-P08": ("MEDIUM", "hrn-pipeline", "Vérification TLS désactivée", "Fournir le certificat de l'autorité au lieu "
                "de désactiver la vérification (curl -k, sslVerify: false...)."),
    "HRN-P09": ("MEDIUM", "hrn-pipeline", "Étape Http appelée sans chiffrement", "Utiliser une URL https://."),
    "HRN-P10": ("LOW", "hrn-pipeline", "Étape exécutée en root (runAsUser: 0)", "Utiliser un UID non root."),
    # ---- Dépendances -----------------------------------------------------
    "HRN-D01": ("MEDIUM", "hrn-dependency", "Image d'étape non épinglée (latest ou sans tag)",
                "Épingler une version, ou mieux un digest (image@sha256:...)."),
    "HRN-D02": ("MEDIUM", "hrn-dependency", "Action GitHub ou plugin non épinglé par SHA de commit",
                "Épingler le SHA complet : uses: org/action@<sha de 40 caractères>."),
    "HRN-D03": ("LOW", "hrn-dependency", "Template sans versionLabel (version stable du moment)",
                "Fixer versionLabel pour qu'un changement du template soit revu avant d'être utilisé."),
    # ---- Connecteurs -----------------------------------------------------
    "HRN-C01": ("MEDIUM", "hrn-connector", "Connecteur en HTTP : identifiants et code transmis en clair",
                "Utiliser une URL https:// ou SSH."),
    "HRN-C02": ("MEDIUM", "hrn-connector", "Connecteur cloud avec identifiants statiques",
                "Utiliser OIDC ou l'identité du delegate (IRSA, Workload Identity, Managed Identity)."),
    # ---- Déclencheurs ----------------------------------------------------
    "HRN-T01": ("MEDIUM", "hrn-trigger", "Webhook GitHub sans secret : origine des appels non vérifiée",
                "Renseigner encryptedWebhookSecretIdentifier et imposer les secrets dans les réglages du compte."),
    "HRN-T02": ("MEDIUM", "hrn-trigger", "Webhook personnalisé sans condition",
                "Ajouter payloadConditions ou headerConditions, et imposer une clé d'API aux webhooks personnalisés."),
    "HRN-T03": ("HIGH", "hrn-trigger", "Pipeline lancé par un commentaire, sans condition",
                "Ajouter payloadConditions (texte exact et auteur) : tout commentateur peut lancer le pipeline."),
    "HRN-T04": ("LOW", "hrn-trigger", "Déclencheur push / pull request sans condition de branche",
                "Ajouter payloadConditions sur targetBranch (et sourceBranch si besoin)."),
    # ---- Delegate --------------------------------------------------------
    "HRN-G01": ("HIGH", "hrn-delegate", "Delegate avec les droits cluster-admin",
                "Limiter les droits aux namespaces cibles (k8sPermissionsType: NAMESPACE_ADMIN, ou Role dédié)."),
    "HRN-G02": ("MEDIUM", "hrn-delegate", "Delegate exécuté en root", "Définir runAsNonRoot: true et runAsUser: 1001."),
    "HRN-G03": ("LOW", "hrn-delegate", "Mise à jour automatique du delegate absente ou désactivée",
                "Activer l'upgrader, ou planifier la mise à jour avant chaque fin de support."),
    "HRN-G04": ("HIGH", "hrn-delegate", "Socket Docker ou chemin de l'hôte monté dans le delegate",
                "Retirer le volume hostPath : il donne le contrôle du nœud à tous les pipelines."),
    "HRN-G05": ("HIGH", "hrn-delegate", "Delegate connecté à Harness en HTTP (jeton et secrets en clair)",
                "Utiliser une URL https:// pour managerEndpoint / MANAGER_HOST_AND_PORT."),
    # ---- Information -----------------------------------------------------
    "HRN-I01": ("INFO", "hrn-delegate", "Harness non détecté dans le cluster", "Rien à auditer côté cluster."),
}

CATEGORIES = [("hrn-version", "VERSIONS HARNESS"), ("hrn-secret", "SECRETS HARNESS"),
              ("hrn-pipeline", "PIPELINES HARNESS"), ("hrn-dependency", "DÉPENDANCES HARNESS"),
              ("hrn-connector", "CONNECTEURS HARNESS"), ("hrn-trigger", "DÉCLENCHEURS HARNESS"),
              ("hrn-delegate", "DELEGATE HARNESS")]
k8s.CATALOG.update(CATALOG)
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
    k8s.CAT_LABEL[_cat] = _label

ENTITY_LABEL = {"pipeline": "pipeline", "template": "template", "connector": "connecteur", "trigger": "déclencheur",
                "environment": "environnement", "service": "service", "infrastructureDefinition": "infrastructure",
                "inputSet": "input set", "overlayInputSet": "input set", "secret": "secret"}
APPROVALS = {"HarnessApproval", "JiraApproval", "ServiceNowApproval", "CustomApproval", "IACMApproval"}
SCRIPT_KEYS = ("command", "script", "preCommand", "postCommand", "initScript", "entrypoint")

DELEGATE_IMAGE = re.compile(r"(^|/)(harness[\w.-]*/)(?:[\w.-]+/)*delegate(?=[:@]|$)", re.I)
OSS_IMAGE = re.compile(r"(^|/)harness/(harness|gitness)(?=[:@]|$)", re.I)
PLACEHOLDER = re.compile(r"change[_-]?(me|it|this)|replace[_-]?(me|this)|example|xxxx|todo|your[_-]|<[^+>]", re.I)
# Valeurs choisies par l'auteur d'une pull request, d'un commit ou de l'appel du webhook
UNTRUSTED = re.compile(
    r"<\+(trigger\.(payload|eventPayload|header|commitMessage|prTitle|sourceBranch|branch|gitUser|tag)\b"
    r"|codebase\.(prTitle|commitMessage|sourceBranch|branch|gitUser\w*|tag)\b)[^>]*>")
SAFE_FIELD = re.compile(r"(number|sha|_id|\.id|created_at|updated_at|\.after|\.before)\s*[\"')\]]*>$", re.I)
PIPELINE_VAR = re.compile(r"<\+pipeline\.variables\.(\w+)>")
SECRET_EXPR = r"<\+secrets\.getValue\([^)\n]*\)>"
ECHO_SECRET = re.compile(r"\b(echo|printf|Write-Host|Write-Output)\b(?:[^\n|;&<>]|<\+(?!secrets)[^>\n]*>)*" + SECRET_EXPR
                         + r"(?:[^\n|;&<>]|<\+[^>\n]*>)*(?=$|\n|;|&)")
REMOTE_SCRIPT = re.compile(r"\b(curl|wget)\b[^\n;|&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b"
                           r"|\b(ba|z)?sh\s+(-c\s+\"?\$|<)\(\s*(curl|wget)")
INSECURE_TLS = re.compile(r"\bcurl\b[^\n|;&]*\s(-[a-zA-Z]*k[a-zA-Z]*|--insecure)(?=\s|$)"
                          r"|\bwget\b[^\n|;&]*--no-check-certificate|--insecure-skip-tls-verify(?!=false)"
                          r"|http\.sslVerify[= ]+false|GIT_SSL_NO_VERIFY=(1|true)|NODE_TLS_REJECT_UNAUTHORIZED=0"
                          r"|strict-ssl\s+false")
SCRIPT_SECRET = re.compile(
    r"(?im)^\s*(?:export\s+|set\s+|\$env:)?(\w*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY))"
    r"\s*=\s*(?:\"([^\"\n]+)\"|'([^'\n]+)'|([^\s\"';|&]+))")
PROD = re.compile(r"(^|[^a-z])(prod|production|prd)([^a-z]|$)", re.I)
NOT_PROD = re.compile(r"(pre|non|not|hors)[-_ ]?pro?d", re.I)
IGNORE_COMMENT = re.compile(r"guard:ignore[=: ]\s*((?:HRN|K8S)-[A-Z0-9 ,\-]+)")


def truthy(value) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes")


def falsy(value) -> bool:
    return str(value).strip().lower() in ("false", "0", "no")


def as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def as_list(value) -> list:
    return value if isinstance(value, list) else []


def walk(node, path: str = ""):
    """(chemin, dictionnaire) pour chaque dictionnaire du document."""
    if isinstance(node, dict):
        yield path, node
        for k, v in node.items():
            yield from walk(v, f"{path}.{k}" if path else str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from walk(v, f"{path}[{i}]")


def is_http(url) -> bool:
    return isinstance(url, str) and url.lower().startswith("http://") \
        and not re.match(r"http://(localhost|127\.|\[::1\])", url, re.I)


def unpinned(image: str) -> bool:
    if not image or "<+" in image or "@sha256:" in image or re.fullmatch(r"[A-Z_]+", image):
        return False
    return k8s.split_image(image)[1] in ("", "latest")


# --------------------------------------------------------------------------- #
# Secrets
# --------------------------------------------------------------------------- #
def is_plain_secret(key: str, value) -> bool:
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return False
    text = str(value).strip()
    if len(text) < 4 or "<+" in text or text.startswith(("$", "{{", "%", "<")) or re.fullmatch(r"\*+", text):
        return False
    key = key.replace("-", "_")
    if re.search(r"(ref|identifier|id|uri|url|name|path|file|endpoint|enabled|ttl|type|length|prefix|suffix|arn|region)$", key,
                 re.I):
        return False  # tokenRef, secretKeyRef... : identifiant d'un secret Harness
    return k8s.is_secret_value(key, text)


def add_secret(report, target: str, path: str, value) -> None:
    if PLACEHOLDER.search(str(value)) or re.fullmatch(r"[A-Z][A-Z_]{3,}", str(value)):  # ex. SLACK_TOKEN
        report.add("HRN-S01", target, f"{path} = **** (valeur d'exemple à remplacer)", "LOW")
    else:
        report.add("HRN-S01", target, f"{path} = ****")


def check_secrets(report, entity: str, body: dict, target: str) -> None:
    for path, node in walk(body):
        name = node.get("name") or node.get("key")
        if isinstance(name, str) and str(node.get("type", "String")) != "Secret":  # type Secret : identifiant
            for field in ("value", "default"):
                if is_plain_secret(name, node.get(field)):
                    add_secret(report, target, f"{path}.{name}", node[field])
        for key, value in node.items():
            if entity == "connector" and re.fullmatch(r"(account\.|org\.)?[A-Za-z_][\w-]{0,40}", str(value)) \
                    and not re.search(r"\d\D*\d", str(value)):
                continue  # identifiant d'un secret Harness (connecteurs AwsKms, Vault...)
            if is_plain_secret(str(key), value):
                add_secret(report, target, f"{path}.{key}" if path else str(key), value)
    if entity == "secret":
        spec = as_dict(body.get("spec"))
        value = spec.get("value")
        if body.get("type") == "SecretText" and spec.get("valueType") == "Inline" and value and "<+" not in str(value):
            add_secret(report, target, "spec.value", value)


# --------------------------------------------------------------------------- #
# Étapes
# --------------------------------------------------------------------------- #
def scripts_of(step: dict) -> list[str]:
    """Textes exécutés par un shell dans cette étape (Run, ShellScript, Command, Background...)."""
    if step.get("type") in ("Http", "Email", "Plugin", "Action", "Bitrise"):
        return []
    out = []
    for _, node in walk(step.get("spec")):
        for key in SCRIPT_KEYS:
            value = node.get(key)
            if isinstance(value, str):
                out.append(value)
            elif isinstance(value, list) and value and all(isinstance(x, str) for x in value):
                out.append("\n".join(value))
    return out


def check_script(report, text: str, target: str, free_inputs: set[str]) -> None:
    seen = set()
    for m in UNTRUSTED.finditer(text):
        if m.group(0) not in seen and not SAFE_FIELD.search(m.group(0)):
            seen.add(m.group(0))
            report.add("HRN-P01", target, m.group(0)[:90])
    for m in PIPELINE_VAR.finditer(text):
        if m.group(1) in free_inputs and m.group(0) not in seen:
            seen.add(m.group(0))
            report.add("HRN-P01", target, f"{m.group(0)} : valeur libre saisie au lancement", "LOW")
    if ECHO_SECRET.search(text):
        report.add("HRN-S04", target)
    m = REMOTE_SCRIPT.search(text)
    if m:
        report.add("HRN-P07", target, " ".join(m.group(0).split())[:90])
    m = INSECURE_TLS.search(text)
    if m:
        report.add("HRN-P08", target, " ".join(m.group(0).split())[:60])
    for m in SCRIPT_SECRET.finditer(text):
        value = m.group(2) or m.group(3) or m.group(4) or ""
        code = m.group(4) and re.search(r"[(\[{]", value)  # ex. token = page.get(...)
        if is_plain_secret(m.group(1), value) and not code and "$(" not in value and "`" not in value:
            add_secret(report, target, m.group(1), value)


def check_step(report, step: dict, target: str, free_inputs: set[str]) -> None:
    stype, spec = str(step.get("type")), as_dict(step.get("spec"))
    for text in scripts_of(step):
        check_script(report, text, target, free_inputs)
    if truthy(spec.get("privileged")) or truthy(as_dict(spec.get("containerSecurityContext")).get("privileged")):
        dind = re.search(r"(^|/)docker:[\w.-]*dind", str(spec.get("image") or ""))
        report.add("HRN-P04", target, f"Docker-in-Docker : {spec['image']}" if dind else "", "MEDIUM" if dind else None)
    if str(spec.get("runAsUser", "")).strip() == "0":
        report.add("HRN-P10", target)
    image = spec.get("image")
    if isinstance(image, str) and unpinned(image):
        report.add("HRN-D01", target, image)
    uses = spec.get("uses")
    if isinstance(uses, str) and "/" in uses and "<+" not in uses and not uses.startswith("./") \
            and not re.search(r"@[0-9a-f]{40}$", uses):
        official = uses.startswith(("actions/", "github/"))
        report.add("HRN-D02", target, uses, "LOW" if official else None)
    if stype == "Http" and is_http(spec.get("url")):
        report.add("HRN-P09", target, str(spec["url"])[:90])
    if stype == "GitClone" and falsy(spec.get("sslVerify")):
        report.add("HRN-P08", target, "sslVerify: false")
    if stype == "HarnessApproval" and falsy(as_dict(spec.get("approvers")).get("disallowPipelineExecutor")):
        report.add("HRN-P03", target, "disallowPipelineExecutor: false")
    if "target" in spec and "mode" in spec and "config" in spec:  # étape Security Testing Orchestration
        ignored = None
        for strategy in as_list(step.get("failureStrategies")):
            action = as_dict(as_dict(as_dict(strategy).get("onFailure")).get("action")).get("type")
            if action in ("Ignore", "MarkAsSuccess"):
                ignored = action
        level = as_dict(spec.get("advanced")).get("fail_on_severity")
        if ignored:
            report.add("HRN-P06", target, f"failureStrategies : {ignored}")
        elif level is None or str(level).lower() == "none":
            report.add("HRN-P06", target, "fail_on_severity : " + ("none" if level else "absent"), "LOW")


def check_steps(report, entity: str, body: dict, target: str) -> None:
    free_inputs = {str(v.get("name")) for v in as_list(body.get("variables")) if isinstance(v, dict)
                   and re.fullmatch(r"<\+input>(\.default\(.*\))?", str(v.get("value", "")).strip())}
    if entity == "template" and body.get("type") == "Step":  # spec du template = l'étape elle-même
        check_step(report, as_dict(body.get("spec")), target, free_inputs)
    for _, node in walk(body):
        step = as_dict(node.get("step"))
        if step.get("type"):
            name = step.get("name") or step.get("identifier") or step["type"]
            check_step(report, step, f"{target} étape « {name} »", free_inputs)
        if isinstance(node.get("templateRef"), str) and not node.get("versionLabel") and "<+" not in node["templateRef"]:
            report.add("HRN-D03", target, node["templateRef"])
        if node.get("type") == "HostPath":
            host = str(as_dict(node.get("spec")).get("path") or "")
            report.add("HRN-P05", target, host, "CRITICAL" if re.search(r"(docker|containerd)\.sock|^/$", host) else None)


# --------------------------------------------------------------------------- #
# Pipelines : approbation avant la production
# --------------------------------------------------------------------------- #
def env_refs(stage: dict) -> list[str]:
    return [node[key] for _, node in walk(as_dict(stage.get("spec")))
            for key in ("environmentRef", "envGroupRef") if isinstance(node.get(key), str)]


def forward_nodes(node):
    """Dictionnaires du stage, hors étapes de rollback."""
    return (n for p, n in walk(node) if "rollbackSteps" not in p)


def check_approvals(report, pipe: dict, target: str, env_types: dict[str, str]) -> None:
    approved = False
    for item in as_list(pipe.get("stages")):
        item = as_dict(item)
        group = [as_dict(as_dict(x).get("stage")) for x in as_list(item.get("parallel"))] or [as_dict(item.get("stage"))]
        next_approved = approved
        for stage in group:
            # Un template a un contenu inconnu ici : il peut contenir l'approbation
            if stage.get("type") == "Approval" or any(
                    "template" in n or as_dict(n.get("step")).get("type") in APPROVALS for n in forward_nodes(stage)):
                next_approved = True
                continue
            if stage.get("type") != "Deployment" or approved:
                continue
            for ref in env_refs(stage):
                kind = env_types.get(ref.split(".")[-1])
                if kind == "Production" or (kind is None and PROD.search(ref) and not NOT_PROD.search(ref)):
                    report.add("HRN-P02", f"{target} stage « {stage.get('name') or stage.get('identifier')} »",
                               f"environnement {ref}")
                    break
        approved = next_approved


# --------------------------------------------------------------------------- #
# Connecteurs et déclencheurs
# --------------------------------------------------------------------------- #
def check_connector(report, conn: dict, target: str) -> None:
    for _, node in walk(conn):
        for key, value in node.items():
            if re.search(r"url$|^address$|^host$", str(key), re.I) and is_http(value):
                report.add("HRN-C01", target, f"{key} : {value}")
    ctype = str(conn.get("type") or "")
    if re.match(r"(Aws|Gcp|Azure)", ctype):
        if as_dict(as_dict(conn.get("spec")).get("credential")).get("type") == "ManualConfig":
            report.add("HRN-C02", target, f"{ctype} : ManualConfig")


def check_trigger(report, trig: dict, target: str) -> None:
    source = as_dict(trig.get("source"))
    if falsy(trig.get("enabled", True)) or source.get("type") != "Webhook":
        return
    hook = as_dict(source.get("spec"))
    provider, event = str(hook.get("type")), as_dict(hook.get("spec"))
    kind = str(event.get("type") or "")
    spec = as_dict(event.get("spec")) or event
    conditions = spec.get("payloadConditions") or spec.get("headerConditions") or spec.get("jexlCondition")
    if provider == "Github" and not trig.get("encryptedWebhookSecretIdentifier"):
        report.add("HRN-T01", target)
    if provider == "Custom" and not conditions:
        report.add("HRN-T02", target)
    elif re.search(r"comment", kind, re.I) and not conditions:
        report.add("HRN-T03", target, f"{provider} / {kind}")
    elif provider in ("Github", "Gitlab", "Bitbucket", "AzureRepo", "Harness") \
            and re.fullmatch(r"Push|PullRequest|MergeRequest", kind) and not conditions:
        report.add("HRN-T04", target, f"{provider} / {kind}")


def check_entity(report, entity: str, body: dict, where: str, env_types: dict[str, str]) -> None:
    target = f"{where} {ENTITY_LABEL[entity]} « {body.get('name') or body.get('identifier') or '?'} »"
    check_secrets(report, entity, body, target)
    if entity in ("pipeline", "template", "inputSet"):
        check_steps(report, entity, body, target)
    if entity == "pipeline":
        check_approvals(report, body, target, env_types)
    elif entity == "template" and body.get("type") == "Pipeline":
        check_approvals(report, as_dict(body.get("spec")), target, env_types)
    elif entity == "connector":
        check_connector(report, body, target)
    elif entity == "trigger":
        check_trigger(report, body, target)
        try:  # entrées du pipeline, écrites en YAML dans une chaîne
            inputs = yaml.safe_load(body["inputYaml"]) if isinstance(body.get("inputYaml"), str) else None
        except yaml.YAMLError:
            inputs = None
        if isinstance(inputs, dict):
            check_secrets(report, "inputSet", inputs, f"{target} inputYaml")


def entity_of(doc) -> tuple[str, dict] | None:
    """Document Harness : une clé racine connue dont le contenu porte un identifier (ou un champ propre à Harness)."""
    if not isinstance(doc, dict) or "apiVersion" in doc:
        return None
    for key in ENTITY_LABEL:
        body = doc.get(key)
        if isinstance(body, dict) and ("identifier" in body or "orgIdentifier" in body or "projectIdentifier" in body):
            return key, body
    return None


# --------------------------------------------------------------------------- #
# Delegate : manifests, values Helm, cluster
# --------------------------------------------------------------------------- #
def parse_delegate_version(tag: str) -> tuple[int, int] | None:
    m = re.match(r"(\d{2})\.(0[1-9]|1[0-2])\.\d{4,}", str(tag or ""))
    return (2000 + int(m.group(1)), int(m.group(2))) if m else None


def check_delegate_image(report, image: str, target: str) -> None:
    _, tag, digest = k8s.split_image(image)
    if not digest and (not tag or tag.startswith("latest")):
        report.add("HRN-V04", target, image)
        return
    ver = parse_delegate_version(tag)
    if not ver:
        return
    today = datetime.date.today()
    age = (today.year - ver[0]) * 12 + today.month - ver[1]
    # Calendrier publié par Harness : fin de support / fin de vie à la fin du 5e / 7e mois suivant la version,
    # 4e / 6e mois depuis la 26.04
    eos, eol = (4, 6) if ver >= (2026, 4) else (5, 7)
    report.add("HRN-V05", target, tag)
    if age > eol:
        report.add("HRN-V02", target, f"{tag} : version de {ver[1]:02d}/{ver[0]}")
    elif age > eos:
        report.add("HRN-V03", target, f"{tag} : version de {ver[1]:02d}/{ver[0]}")


def is_delegate(container: dict) -> bool:
    names = {str(as_dict(e).get("name")) for e in as_list(container.get("env"))}
    return bool(DELEGATE_IMAGE.search(str(container.get("image") or ""))) \
        or {"DELEGATE_NAME", "MANAGER_HOST_AND_PORT"} <= names


def is_plain_token(value) -> bool:
    value = str(value or "")
    return len(value) >= 8 and not PLACEHOLDER.search(value) and not value.startswith(("$", "{{", "ENC["))


def host_path_severity(path: str) -> str | None:
    return "CRITICAL" if re.search(r"(docker|containerd)\.sock|^/$", path) else None


def delegate_accounts(objects: list[dict]) -> set[tuple[str, str]]:
    out = set()
    for obj in objects:
        if obj.get("kind") in ("Deployment", "StatefulSet"):
            spec = as_dict(k8s.pod_template(obj)[1])
            if any(is_delegate(as_dict(c)) for c in as_list(spec.get("containers"))):
                out.add((k8s.meta(obj)[1], str(spec.get("serviceAccountName") or "default")))
    return out


def check_workload(report, obj: dict, target: str, upgraders: set | None) -> bool:
    spec, found = as_dict(k8s.pod_template(obj)[1]), False
    for c in map(as_dict, as_list(spec.get("containers"))):
        image = str(c.get("image") or "")
        if OSS_IMAGE.search(image):
            found = True
            m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", k8s.split_image(image)[1])
            if m and tuple(map(int, m.groups())) < (3, 3, 0):
                report.add("HRN-V01", target, image)
        if not is_delegate(c):
            continue
        found = True
        if DELEGATE_IMAGE.search(image) or parse_delegate_version(k8s.split_image(image)[1]):
            check_delegate_image(report, image, target)
        sc = {**as_dict(spec.get("securityContext")), **as_dict(c.get("securityContext"))}
        if str(sc.get("runAsUser", "")) == "0":
            report.add("HRN-G02", target, "runAsUser: 0")
        for env in map(as_dict, as_list(c.get("env"))):
            if env.get("name") == "DELEGATE_TOKEN" and is_plain_token(env.get("value")):
                report.add("HRN-S03", target, "variable DELEGATE_TOKEN = ****")
            if env.get("name") == "MANAGER_HOST_AND_PORT" and is_http(env.get("value")):
                report.add("HRN-G05", target, str(env["value"]))
        for vol in as_list(spec.get("volumes")):
            path = as_dict(as_dict(vol).get("hostPath")).get("path")
            if path:
                report.add("HRN-G04", target, str(path), host_path_severity(str(path)))
        if upgraders is not None and k8s.meta(obj)[1] not in upgraders:
            report.add("HRN-G03", target, "aucun CronJob upgrader actif dans le namespace")
    return found


def check_manifest(report, obj: dict, where: str, accounts: set, upgraders: set | None) -> bool:
    """Contrôle un objet Kubernetes ; renvoie True s'il concerne un delegate ou Harness Open Source."""
    ignored = k8s.ignored_ids(obj)
    report = k8s.FilteredReport(report, ignored) if ignored else report
    kind, target = obj.get("kind"), f"{where} {k8s.obj_label(obj)}"
    if kind in ("Deployment", "StatefulSet"):
        return check_workload(report, obj, target, upgraders)
    if kind == "ClusterRoleBinding" and as_dict(obj.get("roleRef")).get("name") == "cluster-admin":
        for subject in map(as_dict, as_list(obj.get("subjects"))):
            ns, sa = str(subject.get("namespace") or ""), str(subject.get("name") or "")
            if (ns, sa) in accounts or re.search(r"harness", f"{ns} {sa}", re.I):
                report.add("HRN-G01", target, f"{subject.get('kind')} {ns + '/' if ns else ''}{sa}")
                return True
    if kind == "Secret":
        for field in ("data", "stringData"):
            for key, value in as_dict(obj.get(field)).items():
                if key in ("DELEGATE_TOKEN", "UPGRADER_TOKEN") and is_plain_token(value):
                    report.add("HRN-S03", target, f"{key} = ****")
                    return True
    return False


def upgrader_namespaces(objects: list[dict]) -> set[str]:
    return {k8s.meta(o)[1] for o in objects if o.get("kind") == "CronJob" and "upgrader" in json.dumps(o, default=str)
            and not truthy(as_dict(o.get("spec")).get("suspend"))}


def delegate_values(doc) -> dict | None:
    """values.yaml du chart harness-delegate-ng, à la racine ou comme sous-chart."""
    for node in [doc, *as_dict(doc).values()]:
        if isinstance(node, dict) and any(k in node for k in ("delegateDockerImage", "delegateToken",
                                                              "existingDelegateToken", "k8sPermissionsType")):
            return node
    return None


def check_values(report, values: dict, where: str) -> None:
    target = f"{where} values du delegate"
    image = values.get("delegateDockerImage")
    if isinstance(image, str) and image and "{{" not in image:
        check_delegate_image(report, image, target)
    perms = values.get("k8sPermissionsType")
    if perms in (None, "", "CLUSTER_ADMIN"):
        report.add("HRN-G01", target,
                   "k8sPermissionsType : " + ("CLUSTER_ADMIN" if perms else "absent (CLUSTER_ADMIN par défaut)"))
    if is_plain_token(values.get("delegateToken")):
        report.add("HRN-S03", target, "delegateToken = ****")
    if is_http(values.get("managerEndpoint")):
        report.add("HRN-G05", target, str(values["managerEndpoint"]))
    if falsy(as_dict(values.get("upgrader")).get("enabled", True)):
        report.add("HRN-G03", target, "upgrader.enabled: false")
    sc = as_dict(as_dict(values.get("delegate")).get("securityContext"))
    if truthy(as_dict(values.get("securityContext")).get("runAsRoot")) or str(sc.get("runAsUser", "")) == "0":
        report.add("HRN-G02", target, "runAsRoot: true / runAsUser: 0")
    for vol in as_list(values.get("custom_volumes")):
        path = as_dict(as_dict(vol).get("hostPath")).get("path")
        if path:
            report.add("HRN-G04", target, str(path), host_path_severity(str(path)))


# --------------------------------------------------------------------------- #
# Fichiers
# --------------------------------------------------------------------------- #
def discover(root: str) -> list[str]:
    if os.path.isfile(root):
        return [root]
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in k8s.SKIP_DIRS)
        out += [os.path.join(dirpath, f) for f in sorted(filenames) if f.lower().endswith((".yml", ".yaml"))]
    return out


HINT = re.compile(r"^(" + "|".join(ENTITY_LABEL) + r")\s*:|delegate|harness/(harness|gitness)", re.M | re.I)


def load(path: str) -> tuple[str, list] | None:
    try:
        if os.path.getsize(path) > 3_000_000:
            return None
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        return (text, list(yaml.safe_load_all(text))) if HINT.search(text) else None
    except (OSError, ValueError, RecursionError, yaml.YAMLError):
        return None


def check_files(report, root: str) -> dict:
    loaded = [(p, *data) for p in discover(root) for data in [load(p)] if data]
    env_types: dict[str, str] = {}
    by_dir: dict[str, list[dict]] = {}
    for path, _, docs in loaded:
        by_dir.setdefault(os.path.dirname(path), []).extend(k8s.flatten(docs))
        for doc in docs:
            found = entity_of(doc)
            if found and found[0] == "environment":
                env_types[str(found[1].get("identifier"))] = str(found[1].get("type"))
    stats = {"entities": 0, "delegates": 0}
    for path, text, docs in loaded:
        shown = k8s.rel(path, root)
        m = IGNORE_COMMENT.search(text)
        rep = k8s.FilteredReport(report, {c.strip() for c in m.group(1).split(",")}) if m else report
        objects = by_dir[os.path.dirname(path)]
        accounts, upgraders, relevant = delegate_accounts(objects), upgrader_namespaces(objects), False
        for doc in docs:
            entity = entity_of(doc)
            if entity:
                check_entity(rep, *entity, shown, env_types)
                stats["entities"] += 1
                relevant = True
            elif isinstance(doc, dict) and "apiVersion" not in doc:
                values = delegate_values(doc)
                if values is not None:
                    check_values(rep, values, shown)
                    stats["delegates"] += 1
                    relevant = True
            else:
                for obj in k8s.flatten([doc]):
                    if check_manifest(rep, obj, shown, accounts, upgraders):
                        stats["delegates"] += obj.get("kind") in ("Deployment", "StatefulSet")
                        relevant = True
        if relevant:
            for i, row in enumerate(text.splitlines(), 1):
                if k8s.PRIVATE_MATERIAL.search(row):
                    rep.add("HRN-S02", f"{shown}:{i}")
                    break
    return stats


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


def check_cluster(report, kubectl: list[str]) -> int:
    workloads, err = kget(kubectl, "deployments,statefulsets", "-A")
    if err:
        raise RuntimeError(err)
    cronjobs, err = kget(kubectl, "cronjobs", "-A")
    upgraders = None if err else upgrader_namespaces(cronjobs)
    accounts = delegate_accounts(workloads)
    count = sum(check_manifest(report, obj, "cluster", accounts, upgraders) for obj in workloads)
    if not count:
        report.add("HRN-I01", "cluster")
        return 0
    bindings, err = kget(kubectl, "clusterrolebindings")
    if err:
        print(f"    ClusterRoleBindings non lus, HRN-G01 non vérifié : {err[:120]}", file=sys.stderr)
    for obj in bindings:
        check_manifest(report, obj, "cluster", accounts, upgraders)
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
    print(f"\n{len(CATALOG)} contrôles Harness.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités Harness")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="YAML Harness (.harness/), manifests ou values Helm du delegate. Répétable.")
    ap.add_argument("--skip-cluster", action="store_true", help="Ne pas auditer les delegates du cluster.")
    ap.add_argument("--context", help="Contexte kubeconfig à utiliser.")
    ap.add_argument("--kubeconfig", help="Chemin du kubeconfig.")
    ap.add_argument("--include-system", action="store_true",
                    help="Accepté pour le mode multi-produits (sans effet : les delegates sont cherchés partout).")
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
        print(f"[*] Configuration Harness dans {root}...", file=sys.stderr)
        st = check_files(report, root)
        print(f"    {st['entities']} élément(s) Harness, {st['delegates']} delegate(s)", file=sys.stderr)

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
        print("[*] Delegates Harness du cluster...", file=sys.stderr)
        try:
            n = check_cluster(report, kubectl)
        except RuntimeError as exc:
            print(f"Erreur : impossible d'interroger le cluster.\n{exc}", file=sys.stderr)
            return 2
        print(f"    {n} installation(s) Harness trouvée(s)", file=sys.stderr)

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
