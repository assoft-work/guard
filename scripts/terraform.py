#!/usr/bin/env python3
"""
terraform.py - Audit des vulnérabilités et mauvaises configurations Terraform (analyse statique).

Familles de contrôles (liste détaillée : python terraform.py --list-checks) :
  TF-G  Code et état   : tfstate dans le dépôt, backend local / non chiffré / HTTP, versions de Terraform
                         et des providers non contraintes, .terraform.lock.hcl absent, modules non épinglés
                         ou en HTTP, provisioners, provider sans vérification TLS, .gitignore
  TF-S  Secrets        : identifiants dans un provider, secrets en clair (ressources, modules, locals,
                         .tfvars), variables et outputs sensibles mal déclarés, clés privées, user_data
  TF-N  Réseau         : groupes de sécurité / NSG / pare-feux ouverts à Internet, HTTP en clair,
                         TLS obsolète, IP publiques, API Kubernetes managée exposée
  TF-D  Données        : buckets publics, bases accessibles publiquement, chiffrement au repos et en
                         transit, sauvegardes, protection contre la suppression, rotation des clés KMS
  TF-I  IAM            : politiques "*:*", actions génériques, principal "*", AdministratorAccess,
                         clés d'accès longue durée, rôles primitifs GCP, rôles Owner Azure
  TF-C  Calcul         : IMDSv1, images ECR mutables / non scannées, accès au cluster managé affaibli,
                         conteneur ECS privilégié, fonction exposée sans authentification
  TF-L  Journalisation : CloudTrail, journaux du plan de contrôle Kubernetes managé

Fournisseurs couverts : AWS (le plus complet), Azure (azurerm), Google Cloud (google).

Sources analysées :
  --path DOSSIER   fichiers .tf, .tf.json, .tfvars, .tfstate et plans JSON (*plan*.json) – répétable
  --plan FICHIER   plan JSON (terraform show -json plan.out > plan.json) : valeurs résolues
                   (variables, modules) – répétable

Exemption : commentaire « # guard:ignore TF-N03,TF-D08 » dans le bloc (ou la ligne au-dessus), à justifier.

Dépendance : python-hcl2 (lecture du HCL). Aucun accès au cloud, aucun binaire terraform requis.

Exemples :
  python terraform.py --path ./infra
  python terraform.py --plan plan.json --path ./infra
  python terraform.py --list-checks
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import kubernetes as k8s  # noqa: E402  (Report, affichage, motifs de secrets)

try:
    import hcl2
except ImportError:  # pragma: no cover
    hcl2 = None

SEVERITIES, SEV_RANK = k8s.SEVERITIES, k8s.SEV_RANK

CATALOG = {
    # ---- Code et état ----------------------------------------------------
    "TF-G01": ("CRITICAL", "tf-code", "Fichier d'état Terraform (tfstate) présent dans le dépôt",
               "L'état contient tous les attributs en clair, secrets compris : le retirer du dépôt et de "
               "l'historique git, utiliser un backend distant chiffré, faire tourner les secrets."),
    "TF-G02": ("MEDIUM", "tf-code", "Backend S3 sans chiffrement de l'état (encrypt = true absent)",
               "Ajouter encrypt = true (et kms_key_id) au backend s3."),
    "TF-G03": ("HIGH", "tf-code", "Backend joint en HTTP non chiffré",
               "Utiliser une adresse https:// pour le backend (état et secrets transmis en clair)."),
    "TF-G04": ("LOW", "tf-code", "Aucun backend distant : état stocké localement",
               "Déclarer un backend distant chiffré avec verrouillage (s3, azurerm, gcs, HCP Terraform)."),
    "TF-G05": ("LOW", "tf-code", "Version de Terraform non contrainte (required_version absent)",
               "Ajouter terraform { required_version = \"~> 1.x\" }."),
    "TF-G06": ("LOW", "tf-code", "Provider sans contrainte de version",
               "Ajouter version = \"~> x.y\" dans required_providers."),
    "TF-G07": ("LOW", "tf-code", "Fichier .terraform.lock.hcl absent (providers non figés)",
               "Exécuter terraform init et versionner .terraform.lock.hcl."),
    "TF-G08": ("MEDIUM", "tf-code", "Source de module non épinglée (branche ou dernière version)",
               "Épingler le module : ?ref=<tag ou commit> (git) ou version = \"x.y.z\" (registre)."),
    "TF-G09": ("HIGH", "tf-code", "Module téléchargé en HTTP non chiffré",
               "Utiliser https:// ou git::https:// (le code du module peut être modifié en transit)."),
    "TF-G10": ("LOW", "tf-code", "Provisioner local-exec / remote-exec (commandes arbitraires)",
               "Préférer cloud-init, une image préparée ou un outil de configuration dédié."),
    "TF-G11": ("HIGH", "tf-code", "Provider configuré sans vérification TLS",
               "Retirer insecure / skip_tls_verify / allow_unverified_ssl et fournir le certificat de l'AC."),
    "TF-G12": ("LOW", "tf-code", ".gitignore n'exclut pas les fichiers d'état Terraform",
               "Ajouter *.tfstate, *.tfstate.* et .terraform/ au .gitignore."),
    "TF-G13": ("INFO", "tf-code", "Fichier Terraform illisible (erreur de syntaxe)",
               "Corriger le fichier (terraform validate)."),
    # ---- Secrets ---------------------------------------------------------
    "TF-S01": ("CRITICAL", "tf-secret", "Identifiants en dur dans un bloc provider",
               "Retirer les identifiants (variables d'environnement, profil, rôle, OIDC) et les révoquer."),
    "TF-S02": ("HIGH", "tf-secret", "Secret en clair dans le code Terraform",
               "Passer par une variable sensitive, un gestionnaire de secrets (data source) ou un attribut "
               "write-only, puis faire tourner le secret exposé."),
    "TF-S03": ("HIGH", "tf-secret", "Secret en clair dans un fichier de variables (.tfvars)",
               "Ne pas versionner les secrets : TF_VAR_*, gestionnaire de secrets ou CI ; faire tourner le secret."),
    "TF-S04": ("HIGH", "tf-secret", "Variable secrète avec une valeur par défaut en clair",
               "Supprimer default et fournir la valeur au déploiement (TF_VAR_*, gestionnaire de secrets)."),
    "TF-S05": ("MEDIUM", "tf-secret", "Variable secrète sans sensitive = true",
               "Ajouter sensitive = true pour masquer la valeur dans les plans et les journaux."),
    "TF-S06": ("MEDIUM", "tf-secret", "Output exposant un secret sans sensitive = true",
               "Ajouter sensitive = true à l'output (ou ne pas exposer le secret)."),
    "TF-S07": ("CRITICAL", "tf-secret", "Clé privée ou jeton d'accès dans un fichier Terraform",
               "Retirer la clé du dépôt et la révoquer immédiatement."),
    "TF-S08": ("HIGH", "tf-secret", "Secret dans les données de démarrage (user_data, custom_data, startup-script)",
               "Récupérer le secret au démarrage depuis un gestionnaire de secrets (rôle de l'instance)."),
    "TF-S09": ("LOW", "tf-secret", "Clé privée générée par Terraform (stockée en clair dans l'état)",
               "Générer la clé hors de Terraform ou protéger strictement l'accès à l'état."),
    # ---- Réseau ----------------------------------------------------------
    "TF-N01": ("CRITICAL", "tf-network", "Règle entrante ouverte à Internet sur tous les ports",
               "Restreindre les ports et les plages sources (0.0.0.0/0, ::/0, *, Internet)."),
    "TF-N02": ("HIGH", "tf-network", "Port d'administration ou de base de données ouvert à Internet",
               "Restreindre la source (VPN, bastion, IP d'administration) ou passer par un accès privé."),
    "TF-N03": ("MEDIUM", "tf-network", "Règle entrante ouverte à Internet",
               "Limiter la source aux plages nécessaires ou placer le service derrière un load balancer."),
    "TF-N04": ("MEDIUM", "tf-network", "Trafic HTTP en clair accepté (load balancer, CDN)",
               "Écouter en HTTPS ou rediriger HTTP vers HTTPS (redirect-to-https / https-only)."),
    "TF-N05": ("MEDIUM", "tf-network", "Version TLS obsolète autorisée (TLS 1.0 / 1.1)",
               "Exiger TLS 1.2 minimum (politique ELBSecurityPolicy-TLS13-1-2-2021-06, TLS1_2...)."),
    "TF-N06": ("LOW", "tf-network", "Adresse IP publique attribuée automatiquement",
               "Placer les instances dans des sous-réseaux privés et exposer via un load balancer."),
    "TF-N07": ("MEDIUM", "tf-network", "API du cluster Kubernetes managé exposée à Internet",
               "Restreindre l'accès à l'API (public_access_cidrs, authorized_ip_ranges, "
               "master_authorized_networks_config) ou utiliser un endpoint privé."),
    # ---- Données ---------------------------------------------------------
    "TF-D01": ("HIGH", "tf-data", "Bucket S3 avec une ACL publique",
               "Utiliser acl = \"private\" et activer le blocage d'accès public."),
    "TF-D02": ("MEDIUM", "tf-data", "Blocage de l'accès public S3 désactivé",
               "Mettre block_public_acls, block_public_policy, ignore_public_acls et restrict_public_buckets à true."),
    "TF-D03": ("HIGH", "tf-data", "Base de données accessible depuis Internet",
               "publicly_accessible = false / pas de réseau autorisé 0.0.0.0/0 ; accès via un réseau privé."),
    "TF-D04": ("MEDIUM", "tf-data", "Stockage non chiffré au repos",
               "Activer le chiffrement (encrypted / storage_encrypted / at_rest_encryption_enabled = true, clé KMS)."),
    "TF-D05": ("MEDIUM", "tf-data", "Chiffrement en transit désactivé",
               "Exiger TLS (transit_encryption_enabled, https only, ssl_enforcement, require_ssl)."),
    "TF-D06": ("HIGH", "tf-data", "Stockage Azure / GCP accessible publiquement",
               "Désactiver l'accès public (allow_nested_items_to_be_public = false, conteneur private, "
               "pas de allUsers / allAuthenticatedUsers sur le bucket)."),
    "TF-D07": ("LOW", "tf-data", "Sauvegardes automatiques désactivées (backup_retention_period = 0)",
               "Conserver au moins 7 jours de sauvegardes."),
    "TF-D08": ("LOW", "tf-data", "Base de données sans protection contre la suppression",
               "Ajouter deletion_protection = true."),
    "TF-D09": ("LOW", "tf-data", "Rotation automatique de la clé KMS désactivée",
               "enable_key_rotation = true (AWS) / rotation_period (GCP)."),
    "TF-D10": ("LOW", "tf-data", "Versioning du bucket S3 suspendu ou désactivé",
               "Activer le versioning (protection contre la suppression et les rançongiciels)."),
    # ---- IAM -------------------------------------------------------------
    "TF-I01": ("CRITICAL", "tf-iam", "Politique IAM accordant tous les droits (Action \"*\" sur Resource \"*\")",
               "Appliquer le moindre privilège : lister les actions et ressources nécessaires."),
    "TF-I02": ("MEDIUM", "tf-iam", "Politique IAM avec des actions génériques (service:*, *, NotAction)",
               "Remplacer les jokers par la liste des actions réellement utilisées."),
    "TF-I03": ("HIGH", "tf-iam", "Politique ouverte à tous (Principal \"*\" ou allUsers) sans condition",
               "Restreindre le principal (compte, rôle, service) ou ajouter une Condition."),
    "TF-I04": ("HIGH", "tf-iam", "Politique AWS AdministratorAccess attachée",
               "Attacher une politique limitée aux besoins du rôle, de l'utilisateur ou du groupe."),
    "TF-I05": ("MEDIUM", "tf-iam", "Clé d'accès longue durée gérée par Terraform (secret dans l'état)",
               "Préférer des identifiants temporaires (rôles, OIDC, workload identity)."),
    "TF-I06": ("LOW", "tf-iam", "Politique attachée directement à un utilisateur IAM",
               "Attacher les politiques à des groupes ou à des rôles."),
    "TF-I07": ("HIGH", "tf-iam", "Rôle primitif GCP attribué (roles/owner, roles/editor)",
               "Utiliser des rôles prédéfinis ou personnalisés limités."),
    "TF-I08": ("MEDIUM", "tf-iam", "Rôle Azure à privilèges élevés attribué (Owner, User Access Administrator)",
               "Attribuer un rôle limité, sur la portée la plus restreinte, si possible via PIM."),
    # ---- Calcul ----------------------------------------------------------
    "TF-C01": ("MEDIUM", "tf-compute", "Service de métadonnées IMDSv1 autorisé",
               "metadata_options { http_tokens = \"required\" } (IMDSv2 obligatoire)."),
    "TF-C02": ("LOW", "tf-compute", "Tags d'image ECR mutables", "image_tag_mutability = \"IMMUTABLE\"."),
    "TF-C03": ("LOW", "tf-compute", "Analyse des images ECR à la poussée désactivée",
               "image_scanning_configuration { scan_on_push = true }."),
    "TF-C04": ("HIGH", "tf-compute", "Contrôle d'accès du cluster Kubernetes managé affaibli",
               "Activer RBAC, désactiver ABAC et l'authentification basique / par certificat client."),
    "TF-C05": ("HIGH", "tf-compute", "Conteneur ECS privilégié", "Retirer privileged: true de la définition."),
    "TF-C06": ("MEDIUM", "tf-compute", "Fonction exposée sans authentification",
               "authorization_type = \"AWS_IAM\" ou authentification applicative."),
    # ---- Journalisation --------------------------------------------------
    "TF-L01": ("LOW", "tf-logging", "CloudTrail sans validation de l'intégrité des journaux",
               "enable_log_file_validation = true."),
    "TF-L02": ("LOW", "tf-logging", "CloudTrail limité à une seule région", "is_multi_region_trail = true."),
    "TF-L03": ("LOW", "tf-logging", "Journaux du plan de contrôle Kubernetes managé désactivés",
               "enabled_cluster_log_types = [\"api\", \"audit\", \"authenticator\"] (EKS)."),
}

CATEGORIES = [("tf-code", "CODE ET ÉTAT TERRAFORM"), ("tf-secret", "SECRETS"), ("tf-network", "RÉSEAU"),
              ("tf-data", "STOCKAGE ET DONNÉES"), ("tf-iam", "IAM ET ACCÈS"), ("tf-compute", "CALCUL ET CONTENEURS"),
              ("tf-logging", "JOURNALISATION")]
# Les rapports et l'affichage de kubernetes.py servent aussi pour Terraform : on y déclare les contrôles TF.
k8s.CATALOG.update(CATALOG)
for _i, (_cat, _label) in enumerate(CATEGORIES):
    if _cat not in k8s.CAT_ORDER:
        k8s.CAT_ORDER.insert(_i, _cat)
        k8s.CAT_LABEL[_cat] = _label

SENSITIVE_PORTS = {**k8s.SENSITIVE_PORTS, 21: "FTP", 23: "Telnet", 135: "RPC Windows", 445: "SMB",
                   1521: "Oracle", 3389: "RDP", 5985: "WinRM", 5986: "WinRM", 11211: "Memcached", 9042: "Cassandra"}
OPEN_SOURCES = {"0.0.0.0/0", "::/0", "*", "internet", "any", "0.0.0.0"}
TF_REF_KEY = re.compile(r"(_arn|_ids?|_names?|_version|_policy|_length|_age|_prevention|_ttl|_type|_count|_ref"
                        r"|_file|_path|_enabled|_rotation\w*|_wo_version|_kms_key\w*)$"
                        r"|^(require|allow|enable|manage|min|max|minimum|hard|generate)_|key_vault|kms_key"
                        r"|^http_tokens$", re.I)
STARTUP_SECRET = re.compile(r"(?i)\b\w*(password|passwd|secret|token|api_?key)\w*\s*[=:]\s*['\"]?(?!\$)[^\s'\"]{4,}")
SECRET_OUTPUT_REF = re.compile(r"\.(password|master_password|admin_password|secret|secret_string|secret_access_key"
                               r"|private_key_pem|private_key_openssh|client_key|client_secret|token|kube_config_raw"
                               r"|access_key|primary_access_key|connection_string|primary_connection_string)\b", re.I)
WEAK_TLS = re.compile(r"(ELBSecurityPolicy-(2015|2016|TLS-1-0|TLS-1-1)|TLS1_[01]\b|TLS_1_[01]\b|^1\.[01]$"
                      r"|^TLSv1(_2016|_2019)?$|^TLSv1\.1|^SSLv3$)", re.I)
TRUST_ATTRS = {"assume_role_policy"}
IDENTITY_POLICY_TYPES = {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy",
                         "aws_iam_role", "aws_ssoadmin_permission_set_inline_policy"}
IGNORE_COMMENT = re.compile(r"guard:ignore[=: ]\s*([A-Z0-9 ,\-]+)", re.I)


@dataclass
class Block:
    """Ressource ou data source : type, nom, attributs (structure python-hcl2 ou valeurs d'un plan)."""
    kind: str
    type: str
    name: str
    attrs: dict
    where: str  # fichier:ligne ou plan
    address: str = ""  # adresse complète (plan : module.x.type.nom[0])

    @property
    def target(self) -> str:
        prefix = "data." if self.kind == "data" else ""
        return f"{self.where} {self.address or prefix + self.type + '.' + self.name}"


# --------------------------------------------------------------------------- #
# Utilitaires
# --------------------------------------------------------------------------- #
def blocks(attrs: dict, name: str) -> list[dict]:
    v = attrs.get(name) if isinstance(attrs, dict) else None
    if isinstance(v, dict):
        return [v]
    if isinstance(v, list):
        return [b for b in v if isinstance(b, dict)]
    return []


def first(attrs: dict, name: str) -> dict:
    b = blocks(attrs, name)
    return b[0] if b else {}


def as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def unknown(v) -> bool:
    """Expression non résolue (référence, fonction) : on ne conclut pas."""
    return isinstance(v, str) and "${" in v


def is_true(v) -> bool:
    return v is True or (isinstance(v, str) and v.strip().lower() == "true")


def is_false(v) -> bool:
    return v is False or (isinstance(v, str) and v.strip().lower() == "false")


def not_true(attrs: dict, key: str) -> bool:
    """Attribut absent ou différent de true (et pas une expression)."""
    v = attrs.get(key)
    return not is_true(v) and not unknown(v)


def is_secret_literal(key, value) -> bool:
    if not isinstance(value, str):
        return False
    v = value.strip()
    if len(v) < 4 or unknown(v) or v.startswith(("$", "{{", "arn:", "projects/", "/subscriptions/")):
        return False
    key = str(key)
    if not k8s.SECRET_KEY.search(key) or TF_REF_KEY.search(key):
        return False
    if k8s.SECRET_REF_KEY.search(key) and not re.search(r"(secret_?key|api_?key|private_?key|access_?key)$", key, re.I):
        return False
    return True


def walk_secrets(report, node, path: str, target: str, cid: str, severity: str | None = None) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if str(k).startswith("__"):
                continue
            p = f"{path}.{k}" if path else str(k)
            if isinstance(v, (dict, list)):
                walk_secrets(report, v, p, target, cid, severity)
            elif is_secret_literal(k, v):
                report.add(cid, target, f"{p} = ****", severity)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk_secrets(report, v, f"{path}[{i}]", target, cid, severity)


def parse_json_value(v):
    """Politique / définition JSON : chaîne JSON, heredoc ou ${jsonencode(...)} (python-hcl2)."""
    if isinstance(v, (dict, list)):
        return v
    if not isinstance(v, str):
        return None
    s = v.strip()
    m = re.fullmatch(r"\$\{jsonencode\((.*)\)\}", s, re.S)
    if m:
        s = m.group(1)
    try:
        return json.loads(s)
    except ValueError:
        return None


def labeled(section, depth: int):
    """Parcourt resource/data (depth 2 : type, nom) ou provider/module/variable/output (depth 1).
    Accepte la forme python-hcl2 (liste de dicts) et la forme JSON (.tf.json : dict)."""
    for part in as_list(section):
        if not isinstance(part, dict):
            continue
        for label, body in part.items():
            if str(label).startswith("__"):
                continue
            if depth == 1:
                for b in as_list(body):
                    if isinstance(b, dict):
                        yield (label,), b
            else:
                for sub_label, sub_body in labeled(body, depth - 1):
                    yield (label, *sub_label), sub_body


def line_of(lines: list[str], key: str) -> int:
    pat = re.compile(rf"^\s*\"?{re.escape(key)}\"?\s*[=:]")
    return next((i for i, ln in enumerate(lines, 1) if pat.search(ln)), 1)


def ignored_in(lines: list[str], body: dict) -> set[str]:
    start, end = body.get("__start_line__"), body.get("__end_line__")
    if not start or not lines:
        return set()
    ids: set[str] = set()
    for ln in lines[max(start - 2, 0):min(end or start, len(lines))]:
        m = IGNORE_COMMENT.search(ln)
        if m:
            ids |= {c.strip().upper() for c in m.group(1).split(",") if c.strip()}
    return ids


# --------------------------------------------------------------------------- #
# Politiques IAM
# --------------------------------------------------------------------------- #
def statements(doc) -> list[dict]:
    st = doc.get("Statement") if isinstance(doc, dict) else None
    return [s for s in as_list(st) if isinstance(s, dict)]


def principal_is_public(p) -> bool:
    if p == "*":
        return True
    if isinstance(p, dict):
        return any("*" in as_list(v) for v in p.values())
    return False


def check_policy(report, target: str, doc, attr: str, identity: bool) -> None:
    trust = attr in TRUST_ATTRS
    for s in statements(doc):
        if str(s.get("Effect", "Allow")) != "Allow":
            continue
        sid = f"Sid {s['Sid']} : " if s.get("Sid") else ""
        actions = [str(a) for a in as_list(s.get("Action"))]
        resources = [str(r) for r in as_list(s.get("Resource"))]
        if principal_is_public(s.get("Principal")) and not s.get("Condition"):
            report.add("TF-I03", target, f"{sid}{attr} : Principal \"*\"" + (" (rôle assumable par tous)" if trust else ""),
                       "CRITICAL" if trust else None)
        if trust or not identity:
            continue
        if any(a in ("*", "*:*") for a in actions):
            if "*" in resources:
                report.add("TF-I01", target, f"{sid}{attr}")
            else:
                report.add("TF-I02", target, f"{sid}{attr} : Action \"*\"", "HIGH")
        else:
            wild = [a for a in actions if a.endswith(":*")]
            if wild and "*" in resources:
                report.add("TF-I02", target, f"{sid}{attr} : {', '.join(wild)[:100]}",
                           "HIGH" if any(a.lower() in ("iam:*", "sts:*", "kms:*") for a in wild) else None)
        if s.get("NotAction"):
            report.add("TF-I02", target, f"{sid}{attr} : Allow avec NotAction")


def policy_document(b: Block) -> dict:
    """data aws_iam_policy_document -> document JSON équivalent."""
    out = []
    for st in blocks(b.attrs, "statement"):
        s = {"Effect": st.get("effect", "Allow"), "Action": st.get("actions"), "NotAction": st.get("not_actions"),
             "Resource": st.get("resources"), "Condition": blocks(st, "condition") or None}
        if st.get("sid"):
            s["Sid"] = st["sid"]
        for p in blocks(st, "principals"):
            ids = as_list(p.get("identifiers"))
            if p.get("type") == "*" or "*" in ids:
                s["Principal"] = "*"
        out.append(s)
    return {"Statement": out}


# --------------------------------------------------------------------------- #
# Réseau
# --------------------------------------------------------------------------- #
def parse_ports(spec) -> list[tuple[int, int]] | str | None:
    """'22', '1000-2000', '*' -> plages ; None si inconnu."""
    out: list[tuple[int, int]] = []
    for p in as_list(spec):
        p = str(p).strip()
        if p in ("*", "all", ""):
            return "all"
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", p)
        if not m:
            return None
        out.append((int(m.group(1)), int(m.group(2) or m.group(1))))
    return out or None


def exposure(report, target: str, ranges, detail: str) -> None:
    if ranges is None:
        return
    if ranges == "all" or any(lo <= 1 and hi >= 65535 for lo, hi in ranges):
        report.add("TF-N01", target, detail)
        return
    hits = sorted({p for p in SENSITIVE_PORTS for lo, hi in ranges if lo <= p <= hi})
    if hits:
        report.add("TF-N02", target, f"{detail} : " + ", ".join(f"{p} ({SENSITIVE_PORTS[p]})" for p in hits[:8]))
    elif any(not (lo == hi and lo in (80, 443)) for lo, hi in ranges):
        report.add("TF-N03", target, detail + " : ports " + ", ".join(f"{lo}" if lo == hi else f"{lo}-{hi}"
                                                                         for lo, hi in ranges))


def aws_rule(report, target: str, rule: dict, sources: list) -> None:
    open_src = [s for s in sources if isinstance(s, str) and s.strip().lower() in OPEN_SOURCES]
    if not open_src:
        return
    proto = str(rule.get("protocol", rule.get("ip_protocol", "tcp"))).lower()
    if proto in ("icmp", "icmpv6", "1", "58"):
        return
    if proto in ("-1", "all"):
        ranges = "all"
    else:
        try:
            ranges = [(int(rule.get("from_port")), int(rule.get("to_port")))]
        except (TypeError, ValueError):
            return
    exposure(report, target, ranges, f"source {', '.join(open_src)}")


# --------------------------------------------------------------------------- #
# Contrôles par ressource
# --------------------------------------------------------------------------- #
def check_resource(report, b: Block, secrets: bool = True) -> None:
    t, a, target = b.type, b.attrs, b.target

    if secrets:
        walk_secrets(report, a, "", target, "TF-S02")
        for key in ("user_data", "custom_data", "user_data_base64", "metadata_startup_script"):
            v = a.get(key)
            if isinstance(v, str) and not v.startswith("${") and STARTUP_SECRET.search(v):
                report.add("TF-S08", target, f"{key} : {STARTUP_SECRET.search(v).group(1)}=****")
        for key, v in (a.get("metadata") or {}).items() if isinstance(a.get("metadata"), dict) else []:
            if key in ("startup-script", "user-data") and isinstance(v, str) and STARTUP_SECRET.search(v):
                report.add("TF-S08", target, f"metadata.{key}")
    for p in ("local-exec", "remote-exec"):
        if any(p in pb for pb in blocks(a, "provisioner")):
            report.add("TF-G10", target, p)

    # ---- Politiques (IAM, buckets, files...) ------------------------------
    identity = t in IDENTITY_POLICY_TYPES
    for attr in ("policy", "assume_role_policy"):
        doc = parse_json_value(a.get(attr))
        if doc:
            check_policy(report, target, doc, attr, identity)
    for ip in blocks(a, "inline_policy"):
        doc = parse_json_value(ip.get("policy"))
        if doc:
            check_policy(report, target, doc, "inline_policy", True)
    if b.kind == "data" and t == "aws_iam_policy_document":
        doc = policy_document(b)
        has_principals = any(blocks(st, "principals") for st in blocks(a, "statement"))
        check_policy(report, target, doc, "statement", not has_principals)
        return
    if b.kind == "data":
        return

    for attr in ("policy_arn", "managed_policy_arns", "policy_arns"):
        if any(str(x).endswith(":policy/AdministratorAccess") for x in as_list(a.get(attr))):
            report.add("TF-I04", target, attr)
    if t in ("aws_iam_access_key", "google_service_account_key", "azuread_application_password",
             "azuread_service_principal_password"):
        report.add("TF-I05", target, t)
    if t in ("aws_iam_user_policy", "aws_iam_user_policy_attachment") or \
            (t == "aws_iam_policy_attachment" and a.get("users")):
        report.add("TF-I06", target, f"utilisateur(s) : {a.get('user') or a.get('users')}")
    if t == "tls_private_key":
        report.add("TF-S09", target, f"algorithme {a.get('algorithm', '?')}")

    # ---- GCP IAM ----------------------------------------------------------
    if t.startswith("google_") and "_iam_" in t:
        members = as_list(a.get("member")) + as_list(a.get("members"))
        public = [m for m in members if m in ("allUsers", "allAuthenticatedUsers")]
        role = str(a.get("role", ""))
        scope_wide = t.startswith(("google_project_iam", "google_folder_iam", "google_organization_iam"))
        if role in ("roles/owner", "roles/editor") and scope_wide:
            report.add("TF-I07", target, f"{role} -> {', '.join(map(str, members))[:100]}",
                       "CRITICAL" if public else None)
        if public:
            if t.startswith("google_storage_bucket_iam"):
                report.add("TF-D06", target, f"{role} : {', '.join(public)}")
            else:
                report.add("TF-I03", target, f"{role} : {', '.join(public)}", "CRITICAL" if scope_wide else "MEDIUM")
    if t == "azurerm_role_assignment" and a.get("role_definition_name") in ("Owner", "User Access Administrator"):
        report.add("TF-I08", target, f"{a.get('role_definition_name')} sur {a.get('scope', '?')}")

    # ---- Réseau -----------------------------------------------------------
    if t == "aws_security_group":
        for r in blocks(a, "ingress"):
            aws_rule(report, target, r, as_list(r.get("cidr_blocks")) + as_list(r.get("ipv6_cidr_blocks")))
    elif t == "aws_security_group_rule" and a.get("type") == "ingress":
        aws_rule(report, target, a, as_list(a.get("cidr_blocks")) + as_list(a.get("ipv6_cidr_blocks")))
    elif t == "aws_vpc_security_group_ingress_rule":
        aws_rule(report, target, a, [a.get("cidr_ipv4"), a.get("cidr_ipv6")])
    elif t in ("azurerm_network_security_rule", "azurerm_network_security_group"):
        rules = [a] if t == "azurerm_network_security_rule" else blocks(a, "security_rule")
        for r in rules:
            if str(r.get("direction", "")).lower() != "inbound" or str(r.get("access", "")).lower() != "allow":
                continue
            srcs = as_list(r.get("source_address_prefix")) + as_list(r.get("source_address_prefixes"))
            open_src = [s for s in srcs if isinstance(s, str) and s.strip().lower() in OPEN_SOURCES]
            if open_src and str(r.get("protocol", "*")).lower() != "icmp":
                ports = as_list(r.get("destination_port_range")) + as_list(r.get("destination_port_ranges"))
                exposure(report, target, parse_ports(ports),
                         f"règle {r.get('name', '?')}, source {', '.join(open_src)}")
    elif t == "google_compute_firewall":
        if str(a.get("direction", "INGRESS")).upper() == "INGRESS":
            open_src = [s for s in as_list(a.get("source_ranges")) if str(s).strip().lower() in OPEN_SOURCES]
            for al in blocks(a, "allow") if open_src else []:
                if str(al.get("protocol", "")).lower() == "icmp":
                    continue
                ports = as_list(al.get("ports"))
                exposure(report, target, parse_ports(ports) if ports else "all",
                         f"{al.get('protocol', '?')} depuis {', '.join(open_src)}")

    if t in ("aws_lb_listener", "aws_alb_listener"):
        proto = str(a.get("protocol", "")).upper()
        actions = [str(x.get("type", "")) for x in blocks(a, "default_action")]
        if proto == "HTTP" and "redirect" not in actions:
            report.add("TF-N04", target, f"écouteur HTTP port {a.get('port', '?')} sans redirection HTTPS")
        if a.get("ssl_policy") and WEAK_TLS.search(str(a["ssl_policy"])):
            report.add("TF-N05", target, f"ssl_policy = {a['ssl_policy']}")
    if t == "aws_cloudfront_distribution":
        for cb in blocks(a, "default_cache_behavior") + blocks(a, "ordered_cache_behavior"):
            if cb.get("viewer_protocol_policy") == "allow-all":
                report.add("TF-N04", target, "viewer_protocol_policy = allow-all")
        vc = first(a, "viewer_certificate")
        if vc.get("minimum_protocol_version") and WEAK_TLS.search(str(vc["minimum_protocol_version"])):
            report.add("TF-N05", target, f"minimum_protocol_version = {vc['minimum_protocol_version']}")
    for key in ("min_tls_version", "minimum_tls_version", "tls_version", "ssl_minimal_tls_version_enforced"):
        if isinstance(a.get(key), str) and WEAK_TLS.search(a[key]):
            report.add("TF-N05", target, f"{key} = {a[key]}")
    if t in ("aws_instance", "aws_launch_template") and is_true(
            a.get("associate_public_ip_address", first(a, "network_interfaces").get("associate_public_ip_address"))):
        report.add("TF-N06", target, "associate_public_ip_address = true")
    if t == "aws_subnet" and is_true(a.get("map_public_ip_on_launch")):
        report.add("TF-N06", target, "map_public_ip_on_launch = true")

    # ---- Kubernetes managé ---------------------------------------------------
    if t == "aws_eks_cluster":
        vpc = first(a, "vpc_config")
        cidrs = as_list(vpc.get("public_access_cidrs"))
        if not is_false(vpc.get("endpoint_public_access")) and not unknown(vpc.get("public_access_cidrs")) \
                and (not cidrs or "0.0.0.0/0" in cidrs):
            report.add("TF-N07", target, "endpoint public ouvert à 0.0.0.0/0")
        if not a.get("enabled_cluster_log_types"):
            report.add("TF-L03", target)
    if t == "azurerm_kubernetes_cluster":
        prof = first(a, "api_server_access_profile")
        if not is_true(a.get("private_cluster_enabled")) and not (prof.get("authorized_ip_ranges")
                                                                  or a.get("api_server_authorized_ip_ranges")):
            report.add("TF-N07", target, "ni cluster privé ni authorized_ip_ranges")
        if is_false(a.get("role_based_access_control_enabled")):
            report.add("TF-C04", target, "role_based_access_control_enabled = false")
        if is_false(a.get("local_account_disabled")):
            report.add("TF-C04", target, "local_account_disabled = false", "MEDIUM")
    if t == "google_container_cluster":
        if not blocks(a, "master_authorized_networks_config") and not is_true(
                first(a, "private_cluster_config").get("enable_private_endpoint")):
            report.add("TF-N07", target, "master_authorized_networks_config absent")
        if is_true(a.get("enable_legacy_abac")):
            report.add("TF-C04", target, "enable_legacy_abac = true")
        ma = first(a, "master_auth")
        if ma.get("username") or ma.get("password"):
            report.add("TF-C04", target, "authentification basique (master_auth)")
        if is_true(first(ma, "client_certificate_config").get("issue_client_certificate")):
            report.add("TF-C04", target, "issue_client_certificate = true", "MEDIUM")

    # ---- Données ------------------------------------------------------------
    acl = a.get("acl")
    if t in ("aws_s3_bucket", "aws_s3_bucket_acl") and acl in ("public-read", "public-read-write", "authenticated-read"):
        report.add("TF-D01", target, f"acl = {acl}", "CRITICAL" if acl == "public-read-write" else None)
    if t in ("aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block"):
        off = [k for k in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
               if is_false(a.get(k)) or (k not in a and not unknown(a.get(k)))]
        if off:
            report.add("TF-D02", target, ", ".join(off) + " : false ou absent")
    if t == "aws_s3_bucket_versioning":
        status = str(first(a, "versioning_configuration").get("status", ""))
        if status in ("Suspended", "Disabled"):
            report.add("TF-D10", target, f"status = {status}")
    if t == "aws_s3_bucket" and is_false(first(a, "versioning").get("enabled")):
        report.add("TF-D10", target, "versioning.enabled = false")

    if t in ("aws_db_instance", "aws_rds_cluster_instance", "aws_redshift_cluster", "aws_dms_replication_instance") \
            and is_true(a.get("publicly_accessible")):
        report.add("TF-D03", target, "publicly_accessible = true")
    if t == "google_sql_database_instance":
        ipc = first(first(a, "settings"), "ip_configuration")
        for net in blocks(ipc, "authorized_networks"):
            if str(net.get("value", "")).strip() in ("0.0.0.0/0", "::/0"):
                report.add("TF-D03", target, f"authorized_networks : {net.get('name', '')} {net.get('value')}")
        if is_false(ipc.get("require_ssl")) or ipc.get("ssl_mode") == "ALLOW_UNENCRYPTED_AND_ENCRYPTED":
            report.add("TF-D05", target, "connexions non chiffrées acceptées")
    if t.startswith(("azurerm_mssql_server", "azurerm_postgresql", "azurerm_mysql", "azurerm_cosmosdb",
                     "azurerm_sql_server")) and is_true(a.get("public_network_access_enabled")):
        report.add("TF-D03", target, "public_network_access_enabled = true", "MEDIUM")
    if t.startswith(("azurerm_postgresql", "azurerm_mysql")) and is_false(a.get("ssl_enforcement_enabled")):
        report.add("TF-D05", target, "ssl_enforcement_enabled = false")

    encryption = {"aws_ebs_volume": "encrypted", "aws_efs_file_system": "encrypted", "aws_redshift_cluster": "encrypted",
                  "aws_db_instance": "storage_encrypted", "aws_rds_cluster": "storage_encrypted",
                  "aws_docdb_cluster": "storage_encrypted", "aws_neptune_cluster": "storage_encrypted",
                  "aws_elasticache_replication_group": "at_rest_encryption_enabled"}
    if t in encryption and not_true(a, encryption[t]):
        report.add("TF-D04", target, f"{encryption[t]} absent ou false")
    if t in ("aws_instance", "aws_launch_configuration"):
        for dev in blocks(a, "root_block_device") + blocks(a, "ebs_block_device"):
            if not_true(dev, "encrypted"):
                report.add("TF-D04", target, f"volume {dev.get('device_name', 'racine')} non chiffré")
    if t == "aws_elasticache_replication_group" and not_true(a, "transit_encryption_enabled"):
        report.add("TF-D05", target, "transit_encryption_enabled absent ou false")
    if t == "azurerm_storage_account":
        for key in ("enable_https_traffic_only", "https_traffic_only_enabled"):
            if is_false(a.get(key)):
                report.add("TF-D05", target, f"{key} = false")
        for key in ("allow_nested_items_to_be_public", "allow_blob_public_access"):
            if is_true(a.get(key)):
                report.add("TF-D06", target, f"{key} = true")
    if t == "azurerm_redis_cache" and (is_true(a.get("enable_non_ssl_port")) or is_true(a.get("non_ssl_port_enabled"))):
        report.add("TF-D05", target, "port non TLS (6379) activé")
    if t == "azurerm_storage_container" and a.get("container_access_type") in ("blob", "container"):
        report.add("TF-D06", target, f"container_access_type = {a['container_access_type']}")
    if t == "google_storage_bucket_acl" and str(a.get("predefined_acl", "")).startswith("public"):
        report.add("TF-D06", target, f"predefined_acl = {a['predefined_acl']}")

    if t in ("aws_db_instance", "aws_rds_cluster"):
        v = a.get("backup_retention_period")
        if v is not None and not unknown(v) and str(v) == "0":
            report.add("TF-D07", target)
        if not_true(a, "deletion_protection"):
            report.add("TF-D08", target)
    if t == "aws_kms_key" and str(a.get("customer_master_key_spec", "SYMMETRIC_DEFAULT")) == "SYMMETRIC_DEFAULT" \
            and not_true(a, "enable_key_rotation"):
        report.add("TF-D09", target)
    if t == "google_kms_crypto_key" and not a.get("rotation_period"):
        report.add("TF-D09", target, "rotation_period absent")

    # ---- Calcul -------------------------------------------------------------
    if t in ("aws_instance", "aws_launch_template"):
        tokens = first(a, "metadata_options").get("http_tokens")
        if tokens != "required" and not unknown(tokens):
            report.add("TF-C01", target, f"http_tokens = {tokens or 'absent (optional)'}")
    if t == "aws_ecr_repository":
        if a.get("image_tag_mutability", "MUTABLE") == "MUTABLE":
            report.add("TF-C02", target)
        if not_true(first(a, "image_scanning_configuration"), "scan_on_push"):
            report.add("TF-C03", target)
    if t == "aws_ecs_task_definition":
        defs = parse_json_value(a.get("container_definitions"))
        for c in as_list(defs):
            if not isinstance(c, dict):
                continue
            if c.get("privileged") is True:
                report.add("TF-C05", target, f"conteneur {c.get('name', '?')}")
            for env in as_list(c.get("environment")):
                if isinstance(env, dict) and secrets and is_secret_literal(env.get("name", ""), env.get("value")):
                    report.add("TF-S02", target, f"conteneur {c.get('name', '?')} : {env.get('name')} = ****")
    if t == "aws_lambda_function_url" and a.get("authorization_type") == "NONE":
        report.add("TF-C06", target, "authorization_type = NONE")
    if t == "aws_lambda_permission" and a.get("principal") == "*":
        report.add("TF-I03", target, "principal = \"*\"")

    # ---- Journalisation -----------------------------------------------------
    if t == "aws_cloudtrail":
        if not_true(a, "enable_log_file_validation"):
            report.add("TF-L01", target)
        if not_true(a, "is_multi_region_trail"):
            report.add("TF-L02", target)


def check_provider(report, name: str, attrs: dict, target: str) -> None:
    walk_secrets(report, attrs, "", target, "TF-S01")
    for key in ("insecure", "skip_tls_verify", "allow_unverified_ssl", "insecure_skip_verify", "tls_insecure_skip_verify",
                "skip_cert_verification", "ssl_verify_mode"):
        v = attrs.get(key)
        if is_true(v) or (key == "ssl_verify_mode" and isinstance(v, str) and v.lower() == "none"):
            report.add("TF-G11", target, f"{name} : {key} = {v}")
    for key in ("host", "address", "endpoint", "url"):
        if isinstance(attrs.get(key), str) and attrs[key].startswith("http://") and "localhost" not in attrs[key] \
                and "127.0.0.1" not in attrs[key]:
            report.add("TF-G11", target, f"{name} : {key} = {attrs[key]}", "MEDIUM")


def check_module_source(report, name: str, attrs: dict, target: str) -> None:
    src = str(attrs.get("source", ""))
    if not src or src.startswith(("./", "../")) or unknown(src):
        return
    if re.match(r"^(git::)?http://", src) or (src.startswith("hg::http://")):
        report.add("TF-G09", target, f"module {name} : {src}")
    if re.fullmatch(r"([\w.-]+/)?[\w-]+/[\w-]+/[\w-]+", src):  # registre : [hôte/]ns/nom/provider
        if not attrs.get("version"):
            report.add("TF-G08", target, f"module {name} : {src} sans version")
    elif re.search(r"(^git::|^git@|github\.com/|bitbucket\.org/|gitlab\.com/|\.git(\?|//|$))", src):
        m = re.search(r"[?&]ref=([^&]+)", src)
        if not m:
            report.add("TF-G08", target, f"module {name} : {src} (sans ?ref=)")
        elif m.group(1) in ("main", "master", "develop", "dev", "trunk", "HEAD"):
            report.add("TF-G08", target, f"module {name} : ref={m.group(1)} (branche)")


# --------------------------------------------------------------------------- #
# Fichiers
# --------------------------------------------------------------------------- #
class Module:
    def __init__(self, path: str):
        self.path = path
        self.has_provider = self.has_backend = self.local_backend = self.has_resources = False
        self.required_version = False
        self.files: list[str] = []


def load_tf(path: str):
    if path.endswith(".json"):
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    with open(path, encoding="utf-8") as fh:
        return hcl2.load(fh, with_meta=True)


def check_tf_file(report, path: str, shown: str, mod: Module) -> None:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
        doc = load_tf(path)
    except Exception as exc:  # erreurs lark / json : on continue avec les autres fichiers
        report.add("TF-G13", shown, str(exc).strip().splitlines()[0][:160] if str(exc).strip() else type(exc).__name__)
        return
    if not isinstance(doc, dict):
        return

    def where(body: dict) -> str:
        return f"{shown}:{body.get('__start_line__', 1)}" if isinstance(body, dict) else shown

    def scoped(body: dict):
        ids = ignored_in(lines, body)
        return k8s.FilteredReport(report, ids) if ids else report

    for kind in ("resource", "data"):
        for (rtype, rname), body in labeled(doc.get(kind), 2):
            mod.has_resources = mod.has_resources or kind == "resource"
            check_resource(scoped(body), Block(kind, rtype, rname, body, where(body)))

    for (pname,), body in labeled(doc.get("provider"), 1):
        mod.has_provider = True
        check_provider(scoped(body), pname, body, f"{where(body)} provider.{pname}")

    for (mname,), body in labeled(doc.get("module"), 1):
        mod.has_resources = True
        target = f"{where(body)} module.{mname}"
        r = scoped(body)
        check_module_source(r, mname, body, target)
        walk_secrets(r, {k: v for k, v in body.items() if k not in ("source", "version")}, "", target, "TF-S02")

    for part in as_list(doc.get("locals")):
        if isinstance(part, dict):
            walk_secrets(report, part, "", f"{where(part)} locals", "TF-S02")

    for (vname,), body in labeled(doc.get("variable"), 1):
        if not k8s.SECRET_KEY.search(vname) or TF_REF_KEY.search(vname) or \
                (k8s.SECRET_REF_KEY.search(vname) and not re.search(r"(secret_?key|api_?key|private_?key|access_?key)$",
                                                                     vname, re.I)):
            continue
        target = f"{where(body)} var.{vname}"
        r = scoped(body)
        default = body.get("default")
        if isinstance(default, str) and len(default.strip()) >= 4 and not unknown(default):
            r.add("TF-S04", target)
        if not is_true(body.get("sensitive")):
            r.add("TF-S05", target)

    for (oname,), body in labeled(doc.get("output"), 1):
        if is_true(body.get("sensitive")):
            continue
        value = json.dumps(body.get("value"), ensure_ascii=False)
        named = k8s.SECRET_KEY.search(oname) and not TF_REF_KEY.search(oname)
        ref = SECRET_OUTPUT_REF.search(value) or re.search(r"var\.\w*(password|secret|token)\w*", value, re.I)
        if named or ref:
            scoped(body).add("TF-S06", f"{where(body)} output.{oname}",
                             (ref.group(0) if ref else "nom évocateur d'un secret")[:80])

    for part in as_list(doc.get("terraform")):
        if not isinstance(part, dict):
            continue
        if part.get("required_version"):
            mod.required_version = True
        for rp in as_list(part.get("required_providers")):
            for pname, spec in (rp.items() if isinstance(rp, dict) else []):
                if str(pname).startswith("__"):
                    continue
                if isinstance(spec, dict) and not spec.get("version"):
                    report.add("TF-G06", f"{where(part)} terraform", f"{pname} ({spec.get('source', '?')})")
        if blocks(part, "cloud"):
            mod.has_backend = True
        for (btype,), bbody in labeled(part.get("backend"), 1):
            target = f"{where(part)} backend.{btype}"
            walk_secrets(report, bbody, "", target, "TF-S01")
            if btype == "local":
                mod.local_backend = True
                report.add("TF-G04", target, "backend \"local\"")
            else:
                mod.has_backend = True
            if btype == "s3" and not_true(bbody, "encrypt"):
                report.add("TF-G02", target)
            addr = " ".join(str(bbody.get(k, "")) for k in ("address", "lock_address", "unlock_address"))
            if "http://" in addr or (btype == "consul" and bbody.get("scheme") == "http"):
                report.add("TF-G03", target, addr.strip()[:120] or "scheme = http")


def check_tfvars(report, path: str, shown: str) -> None:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        doc = json.loads(text) if path.endswith(".json") else hcl2.loads(text)
    except Exception as exc:
        report.add("TF-G13", shown, str(exc).strip().splitlines()[0][:160] if str(exc).strip() else type(exc).__name__)
        return
    lines = text.splitlines()
    for key, value in (doc or {}).items():
        target = f"{shown}:{line_of(lines, key)}"
        if isinstance(value, (dict, list)):
            walk_secrets(report, value, key, target, "TF-S03")
        elif is_secret_literal(key, value):
            report.add("TF-S03", target, f"{key} = ****")


def check_state(report, path: str, shown: str) -> None:
    detail = "état Terraform"
    try:
        with open(path, encoding="utf-8") as fh:
            st = json.load(fh)
        n = len(st.get("resources") or [])
        detail = f"{n} ressource(s), Terraform {st.get('terraform_version', '?')} : attributs et secrets en clair"
    except (OSError, ValueError, AttributeError):
        pass
    report.add("TF-G01", shown, detail)


def scan_private_material(report, path: str, shown: str) -> None:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                if k8s.PRIVATE_MATERIAL.search(line):
                    report.add("TF-S07", f"{shown}:{i}", "motif de clé ou de jeton détecté")
    except OSError:
        pass


def check_gitignore(report, root: str) -> None:
    """Le dépôt git qui contient root exclut-il les fichiers d'état ?"""
    d, patterns = os.path.abspath(root), []
    while True:
        gi = os.path.join(d, ".gitignore")
        if os.path.isfile(gi):
            with open(gi, encoding="utf-8", errors="replace") as fh:
                patterns += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
        if os.path.exists(os.path.join(d, ".git")):
            break
        parent = os.path.dirname(d)
        if parent == d:
            return  # pas un dépôt git : contrôle sans objet
        d = parent
    if not any("tfstate" in p for p in patterns):
        report.add("TF-G12", k8s.rel(os.path.join(d, ".gitignore"), root) or ".gitignore", "*.tfstate non exclu")


def is_plan_file(path: str) -> bool:
    name = os.path.basename(path).lower()
    return name.endswith(".json") and "plan" in name and not name.endswith((".tf.json", ".tfvars.json"))


def check_files(report, root: str) -> tuple[int, list[str]]:
    """Retourne (nombre de fichiers Terraform analysés, plans JSON trouvés)."""
    modules: dict[str, Module] = {}
    plans, n_files = [], 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in k8s.SKIP_DIRS)
        has_tf = any(f.endswith((".tf", ".tf.json")) for f in filenames)
        for f in sorted(filenames):
            path = os.path.join(dirpath, f)
            shown = k8s.rel(path, root) or f
            if f.endswith((".tfstate", ".tfstate.backup")) or re.search(r"\.tfstate\.\d+\.backup$", f):
                check_state(report, path, shown)
                n_files += 1
            elif f.endswith((".tf", ".tf.json")):
                mod = modules.setdefault(dirpath, Module(dirpath))
                mod.files.append(f)
                check_tf_file(report, path, shown, mod)
                scan_private_material(report, path, shown)
                n_files += 1
            elif f.endswith((".tfvars", ".tfvars.json")):
                check_tfvars(report, path, shown)
                scan_private_material(report, path, shown)
                n_files += 1
            elif is_plan_file(path):
                plans.append(path)
            elif has_tf and f.endswith((".tpl", ".tftpl", ".sh", ".ps1")):
                scan_private_material(report, path, shown)

    for dirpath, mod in modules.items():
        shown = k8s.rel(dirpath, root) or "."
        if (mod.has_resources or mod.has_provider) and not mod.required_version:
            report.add("TF-G05", shown)
        root_module = mod.has_provider or mod.has_backend or any(
            f.endswith(".tfvars") for f in os.listdir(dirpath))
        if root_module:
            if not mod.has_backend and not mod.local_backend:
                report.add("TF-G04", shown, "pas de bloc backend")
            if not os.path.exists(os.path.join(dirpath, ".terraform.lock.hcl")):
                report.add("TF-G07", shown)
    if modules:
        check_gitignore(report, root)
    return n_files, plans


# --------------------------------------------------------------------------- #
# Plan JSON (terraform show -json)
# --------------------------------------------------------------------------- #
def plan_resources(module: dict):
    for r in module.get("resources") or []:
        yield r
    for child in module.get("child_modules") or []:
        yield from plan_resources(child)


def walk_expressions(report, node, path: str, target: str, cid: str) -> None:
    """Expressions de configuration du plan : seules les constantes (constant_value) sont des secrets en dur."""
    if isinstance(node, dict):
        if "constant_value" in node or "references" in node:
            key = path.rsplit(".", 1)[-1]
            if is_secret_literal(key, node.get("constant_value")):
                report.add(cid, target, f"{path} = ****")
            return
        for k, v in node.items():
            walk_expressions(report, v, f"{path}.{k}" if path else k, target, cid)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk_expressions(report, v, f"{path}[{i}]", target, cid)


def walk_config(report, cfg: dict, prefix: str, shown: str) -> None:
    for r in cfg.get("resources") or []:
        walk_expressions(report, r.get("expressions") or {}, "", f"{shown} {prefix}{r.get('address')}", "TF-S02")
    for name, call in (cfg.get("module_calls") or {}).items():
        check_module_source(report, name, {"source": call.get("source"), "version": call.get("version_constraint")},
                            f"{shown} {prefix}module.{name}")
        walk_config(report, call.get("module") or {}, f"{prefix}module.{name}.", shown)


def check_plan(report, path: str, shown: str) -> int:
    try:
        with open(path, encoding="utf-8") as fh:
            plan = json.load(fh)
    except (OSError, ValueError) as exc:
        report.add("TF-G13", shown, str(exc)[:160])
        return 0
    if not isinstance(plan, dict) or "planned_values" not in plan:
        return 0
    n = 0
    for r in plan_resources((plan.get("planned_values") or {}).get("root_module") or {}):
        kind = "data" if r.get("mode") == "data" else "resource"
        b = Block(kind, r.get("type", "?"), r.get("name", "?"), r.get("values") or {}, shown, r.get("address", ""))
        # Les valeurs d'un plan sont résolues (secrets fournis par variable compris) : les secrets en dur
        # sont recherchés dans la configuration (constant_value), pas dans les valeurs.
        check_resource(report, b, secrets=False)
        n += 1
    cfg = plan.get("configuration") or {}
    for pname, pc in (cfg.get("provider_config") or {}).items():
        walk_expressions(report, pc.get("expressions") or {}, "", f"{shown} provider.{pname}", "TF-S01")
    walk_config(report, cfg.get("root_module") or {}, "", shown)
    return n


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
    print(f"\n{len(CATALOG)} contrôles Terraform (AWS, Azure, Google Cloud).")


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit des vulnérabilités Terraform (analyse statique)")
    ap.add_argument("--path", action="append", metavar="CHEMIN",
                    help="Dossier contenant du code Terraform (.tf, .tfvars, .tfstate, *plan*.json). Répétable.")
    ap.add_argument("--plan", action="append", metavar="FICHIER",
                    help="Plan JSON (terraform show -json plan.out > plan.json). Répétable.")
    ap.add_argument("--min-severity", default="LOW", choices=SEVERITIES, help="Sévérité minimale affichée.")
    ap.add_argument("--fail-on", choices=SEVERITIES, help="Code retour 1 si une vulnérabilité >= ce niveau est trouvée.")
    ap.add_argument("--json", metavar="FICHIER", help="Exporter le rapport en JSON.")
    ap.add_argument("--list-checks", action="store_true", help="Afficher la liste de tous les contrôles et quitter.")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    if args.list_checks:
        print_catalog()
        return 0
    if not args.path and not args.plan:
        print("Erreur : indiquer au moins un --path (code Terraform) ou un --plan (plan JSON).", file=sys.stderr)
        return 2
    if hcl2 is None:
        print("Erreur : python-hcl2 est requis (pip install python-hcl2).", file=sys.stderr)
        return 2

    report = k8s.Report()
    plans = [(p, p) for p in args.plan or []]
    for root in args.path or []:
        if not os.path.exists(root):
            print(f"Erreur : chemin introuvable : {root}", file=sys.stderr)
            return 2
        print(f"[*] Code Terraform dans {root}...", file=sys.stderr)
        n_files, found = check_files(report, root)
        plans += [(p, k8s.rel(p, root)) for p in found]
        print(f"    {n_files} fichier(s) Terraform", file=sys.stderr)
    for path, shown in plans:
        if not os.path.exists(path):
            print(f"Erreur : plan introuvable : {path}", file=sys.stderr)
            return 2
        print(f"[*] Plan {shown}...", file=sys.stderr)
        print(f"    {check_plan(report, path, shown)} ressource(s) planifiée(s)", file=sys.stderr)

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
