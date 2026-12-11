# guard

Boîte à outils DevSecOps : un scanner de vulnérabilités par outil d'entreprise (Docker, Kubernetes...), packagé dans une seule image Docker non-root et lancé en une commande, en local comme en CI.

## Sommaire

- [Démarrage rapide](#démarrage-rapide)
- [15 outils utilisés en entreprise](#15-outils-utilisés-en-entreprise-aujourdhui-devsecops)
- [Scripts de scan de vulnérabilités](#scripts-de-scan-de-vulnérabilités)
- [Lancer avec Docker](#lancer-avec-docker)
  - [Choisir les produits à tester](#choisir-les-produits-à-tester)
  - [Scanner Docker](#3-scanner-docker) · [Scanner Kubernetes](#4-scanner-kubernetes) · [Scanner Helm](#5-scanner-helm) · [Scanner Argo CD](#6-scanner-argo-cd) · [Scanner Terraform](#7-scanner-terraform) · [Scanner OpenShift](#8-scanner-openshift) · [Scanner Harness](#9-scanner-harness)
  - [Rapports, sévérités et codes retour](#10-rapports-sévérités-et-codes-retour)
  - [Tester en local avec kind (WSL / Linux)](#11-tester-en-local-avec-kind-wsl--linux)
    - [Docker](#tester-docker) · [Kubernetes](#tester-kubernetes) · [Helm](#tester-helm) · [Argo CD](#tester-argo-cd) · [Terraform](#tester-terraform) · [OpenShift](#tester-openshift) · [Harness](#tester-harness) · [Tous les produits](#tester-tous-les-produits-dun-coup)
- [Référence des contrôles](#référence-des-contrôles)
- [Structure du dépôt](#structure-du-dépôt)
- [Remarques](#remarques)
- [Feuille de route](#feuille-de-route)

## Démarrage rapide

```powershell
docker build --pull -t guard:1.0 .
docker run --rm guard:1.0 list                                            # produits disponibles
docker run --rm -v ${PWD}:/src:ro guard:1.0 all --path /src --files-only  # analyse des fichiers du dossier courant
```

Pour auditer aussi le démon Docker et un cluster Kubernetes, voir [Choisir les produits à tester](#choisir-les-produits-à-tester).

## 15 outils utilisés en entreprise aujourd'hui (DevSecOps)

| # | Outil | Catégorie | Usage principal | Vulnérabilités courantes |
|---|-------|-----------|-----------------|--------------------------|
| 1 | **Docker** | Conteneurisation | Empaquetage des applications et de leurs dépendances | Conteneurs `--privileged` ou en root<br>Socket `docker.sock` exposé ou monté<br>Évasion de conteneur (ex. runc CVE-2019-5736)<br>Images avec CVE / tag `latest`<br>Secrets dans les variables d'environnement ou les couches d'image |
| 2 | **Kubernetes** | Orchestration | Déploiement et mise à l'échelle des conteneurs | RBAC trop permissif (cluster-admin)<br>API server ou kubelet exposés sans authentification<br>Pods privilégiés / `hostPath` / `hostNetwork`<br>Absence de NetworkPolicies<br>Secrets stockés en clair dans etcd |
| 3 | **Helm** | Packaging Kubernetes | Gestion des déploiements Kubernetes via des charts | Charts tiers non vérifiés (non signés)<br>Valeurs par défaut non sécurisées<br>Secrets en clair dans `values.yaml`<br>Dépôts de charts en HTTP |
| 4 | **ArgoCD** | GitOps / CD | Déploiement continu sur Kubernetes à partir de Git | Mot de passe admin par défaut non changé<br>Interface/API exposée publiquement<br>Path traversal via les charts Helm (CVE-2022-24348)<br>Droits trop larges sur le cluster cible |
| 5 | **Terraform** | Infrastructure as Code | Provisionnement de l'infrastructure cloud | Fichier `tfstate` contenant des secrets en clair<br>Backend de state non chiffré / public<br>Modules et providers non épinglés<br>Ressources mal configurées (buckets publics, SG ouverts 0.0.0.0/0) |
| 6 | **Ansible** | Gestion de configuration | Automatisation de la configuration des serveurs | Mots de passe en clair dans les playbooks/inventaires<br>Absence d'Ansible Vault<br>`become` (sudo) utilisé sans restriction<br>Rôles Galaxy non vérifiés |
| 7 | **SonarQube** | Qualité / SAST | Analyse statique du code, bugs et vulnérabilités | Identifiants par défaut `admin/admin`<br>Projets publics exposant le code source<br>Jetons d'analyse divulgués dans la CI<br>Instance exposée sur Internet |
| 8 | **Trivy** | Sécurité | Scan des images, dépendances et fichiers IaC | Base de vulnérabilités obsolète (faux négatifs)<br>Résultats ignorés via `.trivyignore` trop large<br>Binaire ou image de Trivy non vérifié (supply chain) |
| 9 | **Snyk** | Sécurité (SCA) | Détection des vulnérabilités dans les dépendances | Jeton API exposé dans les pipelines<br>Politiques `.snyk` ignorant des vulnérabilités critiques<br>Couverture incomplète (projets non importés) |
| 10 | **OWASP ZAP** | Sécurité (DAST) | Tests de sécurité dynamiques des applications web | API ZAP exposée sans clé<br>Scans actifs lancés sur la production<br>Rapports contenant des données sensibles non protégés |
| 11 | **HashiCorp Vault** | Gestion des secrets | Stockage et rotation sécurisés des secrets | Root token non révoqué<br>Clés d'unseal mal stockées<br>Politiques ACL trop larges<br>TLS désactivé / audit log non activé |
| 12 | **Prometheus** | Monitoring | Collecte de métriques et alerting | Endpoint `/metrics` et UI sans authentification<br>Fuite d'informations internes via les métriques<br>API admin activée (suppression de données) |
| 13 | **Grafana** | Observabilité | Tableaux de bord et visualisation des métriques | Identifiants par défaut `admin/admin`<br>Path traversal (CVE-2021-43798)<br>Accès anonyme activé<br>Clés API et datasources exposées |
| 14 | **ELK Stack (Elasticsearch, Logstash, Kibana)** | Logs | Centralisation et analyse des journaux | Elasticsearch exposé sans authentification (fuites de données)<br>Log4Shell (CVE-2021-44228) sur les versions anciennes<br>Données sensibles journalisées en clair<br>Kibana sans TLS ni contrôle d'accès |
| 15 | **Harness** | CI/CD | Intégration et déploiement continus, via un agent (delegate) dans le cluster | Delegate avec les droits `cluster-admin`<br>Secrets en clair dans les pipelines<br>Injection `<+trigger...>` dans un script<br>Production sans approbation<br>Webhook sans secret |

## Scripts de scan de vulnérabilités

| Outil | Script | Utilisation |
|-------|--------|-------------|
| Docker | [scripts/docker.py](scripts/docker.py) | 91 contrôles : Dockerfiles, démon, versions vulnérables (runc, Engine, containerd, noyau), conteneurs, images. Voir [Scanner Docker](#3-scanner-docker). |
| Kubernetes | [scripts/kubernetes.py](scripts/kubernetes.py) | 43 contrôles : workloads (privileged, root, hostPath, seccomp...), RBAC, réseau (NetworkPolicy, exposition, TLS), secrets, objets générés par les charts Helm, cluster (version, Pod Security Admission). Voir [Scanner Kubernetes](#4-scanner-kubernetes). |
| Helm | [scripts/helm.py](scripts/helm.py) | 17 contrôles : charts (dépendances, secrets dans `values.yaml`, clés privées, format Helm 2, lint), releases installées (échec, valeurs sensibles, ancienneté, Tiller) **et objets installés par chaque release** (contrôles Kubernetes). Voir [Scanner Helm](#5-scanner-helm). |
| Argo CD | [scripts/argocd.py](scripts/argocd.py) | 40 contrôles : version et CVE connues, configuration (authentification, accès anonyme, admin initial, TLS, RBAC, SSO), exposition, AppProjects, Applications (dépôts, secrets Helm, path traversal), dépôts et clusters enregistrés. Voir [Scanner Argo CD](#6-scanner-argo-cd). |
| Terraform | [scripts/terraform.py](scripts/terraform.py) | 56 contrôles (analyse statique, AWS / Azure / Google Cloud) : état et backend, versions et modules, secrets (providers, ressources, `.tfvars`, variables, outputs), réseau ouvert à Internet, stockage public ou non chiffré, IAM trop large, calcul et journalisation ; code `.tf` et plans JSON. Voir [Scanner Terraform](#7-scanner-terraform). |
| OpenShift | [scripts/openshift.py](scripts/openshift.py) | 39 contrôles propres à OpenShift : SCC (privileged, RunAsAny, accès à l'hôte, SCC accordée à tous, droit `use`, pods admis en privileged/anyuid), Routes (sans TLS, HTTP accepté, clé privée), authentification (kubeadmin, fournisseurs d'identité, jetons OAuth), configuration du cluster (TLS, audit, chiffrement etcd, registres, version), BuildConfig, ImageStream, Template, DeploymentConfig. Voir [Scanner OpenShift](#8-scanner-openshift). |
| Harness | [scripts/harness.py](scripts/harness.py) | 34 contrôles : pipelines et templates (injection, approbation, étapes privilégiées, scans ignorés), secrets, connecteurs, déclencheurs, dépendances non épinglées, delegate (version, droits, jeton, socket Docker) ; fichiers YAML et cluster. Voir [Scanner Harness](#9-scanner-harness). |

## Lancer avec Docker

Les scripts sont packagés dans l'image `guard` (voir le [Dockerfile](Dockerfile)), qui contient aussi `kubectl` et `helm`. L'image tourne avec un utilisateur **non-root** (UID 10001) et n'a besoin d'aucune installation Python sur la machine.

### Choisir les produits à tester

| Syntaxe | Effet |
|---------|-------|
| `guard:1.0 docker [options]` | Scanner Docker seul, avec toutes ses options |
| `guard:1.0 kubernetes [options]` (alias `k8s`) | Scanner Kubernetes seul, avec toutes ses options |
| `guard:1.0 openshift [options]` (alias `ocp`, `okd`) | Scanner OpenShift seul (manifests et cluster), avec toutes ses options |
| `guard:1.0 helm [options]` | Scanner Helm seul (charts et releases), avec toutes ses options |
| `guard:1.0 argocd [options]` (alias `argo`) | Scanner Argo CD seul, avec toutes ses options |
| `guard:1.0 terraform [options]` (alias `tf`) | Scanner Terraform seul (code et plans JSON), avec toutes ses options |
| `guard:1.0 harness [options]` | Scanner Harness seul (pipelines et delegate), avec toutes ses options |
| `guard:1.0 kubernetes,helm [options communes]` | Plusieurs produits, dans l'ordre donné |
| `guard:1.0 all [options communes]` | **Tous les produits** |
| `guard:1.0 list` | Liste des produits disponibles |
| `guard:1.0 --help` | Aide générale |

Sans produit (`guard:1.0 --path /src`), c'est le scanner Docker qui est lancé.

**Options communes** (plusieurs produits / `all`) : `--path` (répétable), `--files-only`, `--include-system` (kubernetes, openshift, helm, argocd), `--min-severity`, `--fail-on`, `--json`, `--no-color`.

En mode plusieurs produits / `all` :
- le démon Docker et le cluster Kubernetes sont audités **automatiquement s'ils sont joignables** (socket Docker monté, kubeconfig monté ou exécution dans un pod) ; sinon seuls les fichiers de `--path` sont analysés pour ce produit, et un produit sans rien à analyser est ignoré ;
- Terraform n'analyse que des fichiers : il est ignoré si aucun `--path` n'est fourni ;
- `--files-only` force l'analyse des fichiers uniquement (CI) ;
- une **synthèse globale** par produit est affichée à la fin, `--json` produit un **rapport fusionné** (champ `product`), et le code retour est 1 si `--fail-on` est atteint sur au moins un produit, 2 en cas d'erreur ou si aucun produit n'a pu être analysé.

Exemple – tout tester d'un coup (PowerShell) :

```powershell
docker run --rm --group-add $GID -v /var/run/docker.sock:/var/run/docker.sock `
  -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config `
  -v ${PWD}:/src:ro guard:1.0 all --path /src
```

Exemple – CI, fichiers uniquement, échec si HIGH ou plus :

```powershell
docker run --rm -v ${PWD}:/src:ro guard:1.0 all --path /src --files-only --fail-on HIGH
```

### 1. Construire l'image

```bash
docker build --pull -t guard:1.0 .
```

### 2. Trouver le groupe du socket Docker

Le scanner lit le socket Docker de l'hôte. L'utilisateur non-root doit appartenir au groupe propriétaire de ce socket (`0` sur Docker Desktop, groupe `docker` sur Linux). Cette commande le détecte automatiquement :

```powershell
# Windows (PowerShell)
$GID = docker run --rm --entrypoint stat -v /var/run/docker.sock:/var/run/docker.sock guard:1.0 -c %g /var/run/docker.sock
```

```bash
# Linux / macOS
GID=$(docker run --rm --entrypoint stat -v /var/run/docker.sock:/var/run/docker.sock guard:1.0 -c %g /var/run/docker.sock)
```

### 3. Scanner Docker

Les commandes ci-dessous sont en PowerShell. Sous Linux/macOS, remplacer `${PWD}` par `"$PWD"` et `$GID` par `"$GID"`.

| Objectif | Commande |
|----------|----------|
| Audit runtime (démon, versions, conteneurs, images) | `docker run --rm --group-add $GID -v /var/run/docker.sock:/var/run/docker.sock guard:1.0 docker` |
| Audit complet (runtime + Dockerfiles du dossier courant) | `docker run --rm --group-add $GID -v /var/run/docker.sock:/var/run/docker.sock -v ${PWD}:/src:ro guard:1.0 docker --path /src` |
| Dockerfiles uniquement (CI, sans accès à Docker) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 docker --path /src --skip-runtime` |
| Uniquement HIGH et CRITICAL | ajouter `--min-severity HIGH` |
| Une seule image | ajouter `--image nginx:1.27` |
| Rapport JSON dans le dossier courant | `docker run --rm --group-add $GID -v /var/run/docker.sock:/var/run/docker.sock -v ${PWD}:/out guard:1.0 docker --json /out/rapport.json` |
| Échec (code 1) si HIGH ou plus (CI) | ajouter `--fail-on HIGH` |
| Liste des contrôles | `docker run --rm guard:1.0 docker --list-checks` |

Commandes de test avec un conteneur volontairement vulnérable : [Tester Docker](#tester-docker).

### 4. Scanner Kubernetes

Deux sources, combinables :
- **Manifests et charts Helm** d'un dossier (`--path`) : fichiers YAML (multi-documents, `List`) et charts rendus avec `helm template`. Aucun cluster requis.
- **Cluster** : via `kubectl` et le kubeconfig monté dans le conteneur. Les namespaces `kube-system`, `kube-public` et `kube-node-lease` sont exclus par défaut (`--include-system` pour les inclure).

| Objectif | Commande |
|----------|----------|
| Manifests + charts uniquement (CI, sans cluster) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 kubernetes --path /src --skip-cluster` |
| Cluster du contexte courant | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 kubernetes` |
| Cluster précis + manifests | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config -v ${PWD}:/src:ro guard:1.0 kubernetes --context mon-cluster --path /src` |
| Inclure les namespaces système | ajouter `--include-system` |
| Liste des contrôles | `docker run --rm guard:1.0 kubernetes --list-checks` |

Commandes de test avec des ressources volontairement vulnérables : [Tester Kubernetes](#tester-kubernetes).

Les options `--min-severity`, `--fail-on` et `--json` fonctionnent comme pour le scanner Docker.

Les contrôles propres à Helm (chart, releases installées) sont dans le [scanner Helm](#5-scanner-helm) ; le scanner Kubernetes se contente de rendre les charts pour auditer les objets qu'ils génèrent.

### 5. Scanner Helm

Deux sources, combinables :
- **Charts** d'un dossier (`--path`) : `Chart.yaml` (dépendances HTTP ou non épinglées, absence de `Chart.lock`, format Helm 2, chart déprécié), `values.yaml` (secrets en clair), clés privées et jetons dans tous les fichiers du chart, `helm lint`. Aucun cluster requis.
- **Releases installées dans le cluster** (`helm list -A`), et pour chacune :
  - statut (`failed`, `pending-*`), ancienneté (> 365 jours), inventaire chart / version ;
  - **valeurs effectives** (`helm get values --all`) : secrets passés en clair via `--set` ou `-f`, stockés dans la release ;
  - **objets installés** (`helm get manifest`) : audités avec tous les contrôles Kubernetes (privileged, root, hostPath, RBAC, Service exposé...), chaque résultat indiquant la release responsable (`release demo/api Deployment/demo/api`) ;
  - présence de Helm v2 (Tiller).

**Droits nécessaires** : Helm 3 stocke chaque release dans un Secret (`helm.sh/release.v1`) ; l'audit des releases exige donc `get`/`list` sur les Secrets. Sans ce droit, le contrôle `HLM-R01` (INFO) le signale et seuls les charts sont analysés.

| Objectif | Commande |
|----------|----------|
| Charts uniquement (CI, sans cluster) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 helm --path /src --skip-cluster` |
| Releases du contexte courant | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 helm` |
| Releases d'un cluster précis + charts | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config -v ${PWD}:/src:ro guard:1.0 helm --context mon-cluster --path /src` |
| Kubernetes + Helm en une fois | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 kubernetes,helm` |
| Liste des contrôles | `docker run --rm guard:1.0 helm --list-checks` |

Commandes de test avec une release volontairement vulnérable : [Tester Helm](#tester-helm).

**Exemptions** : un objet peut porter l'annotation `guard/ignore: "K8S-R03,K8S-W15"` pour ignorer des contrôles précis (à justifier en commentaire).

### 6. Scanner Argo CD

Deux sources, combinables :
- **Manifests GitOps** d'un dossier (`--path`) : `Application`, `ApplicationSet`, `AppProject`, ConfigMaps `argocd-cm`, `argocd-rbac-cm`, `argocd-cmd-params-cm`, secrets de dépôts et de clusters (`argocd.argoproj.io/secret-type`). Aucun cluster requis.
- **Installation dans le cluster** (détectée via le Deployment `argocd-server`) :
  - **version** d'Argo CD et CVE connues : CVE-2022-24348 (path traversal Helm), CVE-2022-29165 (contournement d'authentification), CVE-2023-40029, CVE-2024-31989 (Redis sans mot de passe), CVE-2025-55190 ; version non maintenue ;
  - **configuration** : authentification désactivée, accès anonyme, secret `argocd-initial-admin-secret` toujours présent, compte admin local, TLS désactivé, `policy.default` trop permissif, règles RBAC `*`, secret SSO en clair, terminal web, kustomize `LoadRestrictionsNone` ;
  - **exposition** : `argocd-server` en LoadBalancer / NodePort, Ingress sans TLS, ClusterRoles d'Argo CD avec `*` sur `*` ;
  - **projets et applications** : projet sans restriction (`sourceRepos`, `destinations`, `clusterResourceWhitelist` à `*`), application dans `default`, dépôt HTTP, secrets dans les valeurs Helm, `valueFiles` hors du dépôt, déploiement dans un namespace système, application dégradée ;
  - **dépôts et clusters enregistrés** : TLS non vérifié, dépôt HTTP.

Seuls les champs `url`, `insecure` et `config` des secrets d'Argo CD sont lus, jamais affichés ; les mots de passe et jetons ne sont pas lus.

**Droits nécessaires** (lecture seule) : `applications`, `applicationsets`, `appprojects` (groupe `argoproj.io`), `deployments`, `services`, `ingresses`, `clusterroles`, et dans le namespace d'Argo CD : `configmaps` et `secrets`. Sans accès aux Secrets, le contrôle `ACD-S04` (INFO) le signale.

| Objectif | Commande |
|----------|----------|
| Manifests GitOps uniquement (CI, sans cluster) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 argocd --path /src --skip-cluster` |
| Installation Argo CD du contexte courant | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 argocd` |
| Cluster précis + manifests | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config -v ${PWD}:/src:ro guard:1.0 argocd --context mon-cluster --path /src` |
| Kubernetes + Helm + Argo CD | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 kubernetes,helm,argocd` |
| Liste des contrôles | `docker run --rm guard:1.0 argocd --list-checks` |

Commandes de test avec une installation Argo CD dans kind : [Tester Argo CD](#tester-argo-cd).

L'alias `argo` est accepté (`guard:1.0 argo`).

### 7. Scanner Terraform

Analyse **statique** : aucun accès au cloud, aucun identifiant, aucun binaire `terraform` requis. Le HCL est lu avec `python-hcl2`.

Sources analysées (`--path`, parcours récursif, `.terraform/` ignoré) :
- **code** `.tf` et `.tf.json` : ressources, data sources, providers, modules, variables, outputs, `locals`, bloc `terraform` (backend, versions) ;
- **variables** `.tfvars` / `.tfvars.json` : secrets en clair ;
- **état** `*.tfstate` / `*.tfstate.backup` : sa seule présence dans le dépôt est CRITICAL (l'état contient tous les attributs en clair) ;
- **plans JSON** (`*plan*.json`, ou `--plan FICHIER`) : valeurs résolues (variables, `count`, modules distants), donc moins de faux négatifs que le code seul. À générer avec `terraform plan -out plan.out && terraform show -json plan.out > plan.json`.

Ce qui est contrôlé (AWS le plus complet, Azure et Google Cloud pour les points majeurs) :
- **code et état** : tfstate versionné, backend absent / `local` / S3 sans `encrypt` / HTTP, `required_version` et versions des providers non contraintes, `.terraform.lock.hcl` absent, modules non épinglés (`?ref=` absent ou branche, registre sans `version`) ou en HTTP, `local-exec` / `remote-exec`, provider sans vérification TLS, `.gitignore` sans `*.tfstate` ;
- **secrets** : identifiants dans un provider ou un backend, mot de passe / jeton en dur dans une ressource, un module ou `locals`, secrets dans `.tfvars`, variable secrète avec `default` ou sans `sensitive = true`, output secret non sensible, clé privée (`-----BEGIN`, `AKIA...`, `ghp_...`), secret dans `user_data`, `tls_private_key` ;
- **réseau** : Security Group / NSG / pare-feu GCP ouvert à `0.0.0.0/0` (tous ports, ports d'admin ou de base de données, autres ports ; 80/443 tolérés), écouteur HTTP sans redirection, CloudFront `allow-all`, TLS 1.0/1.1, IP publique automatique, API EKS / AKS / GKE exposée ;
- **données** : bucket S3 public, blocage d'accès public désactivé, base publique (RDS, Cloud SQL `0.0.0.0/0`, Azure), chiffrement au repos (EBS, RDS, EFS, ElastiCache, Redshift) et en transit, stockage Azure / GCS public, sauvegardes à 0, `deletion_protection`, rotation KMS, versioning S3 suspendu ;
- **IAM** : `Action "*"` sur `Resource "*"`, `service:*` / `NotAction`, `Principal "*"` sans condition (rôle assumable par tous : CRITICAL), `AdministratorAccess` attaché, clés d'accès longue durée (`aws_iam_access_key`, `google_service_account_key`), politiques sur des utilisateurs, `roles/owner` / `roles/editor`, `allUsers`, rôle Azure `Owner` ;
- **calcul et journalisation** : IMDSv1, ECR mutable / sans scan, ABAC ou RBAC désactivé (GKE / AKS), conteneur ECS privilégié, Lambda URL sans authentification, CloudTrail (validation, multi-région), journaux EKS.

Les valeurs non résolues (`var.x`, `aws_kms_key.k.arn`, `jsonencode(...)` avec références) ne sont jamais signalées comme des secrets : seules les **constantes** le sont. Les politiques IAM écrites en JSON, en heredoc, avec `jsonencode()` ou `data "aws_iam_policy_document"` sont toutes analysées.

**Exemptions** : un commentaire `# guard:ignore TF-D08,TF-N06` dans le bloc ou sur la ligne au-dessus ignore ces contrôles pour cette ressource (à justifier).

| Objectif | Commande |
|----------|----------|
| Code Terraform du dossier courant | `docker run --rm -v ${PWD}:/src:ro guard:1.0 terraform --path /src` |
| Code + plan JSON | `docker run --rm -v ${PWD}:/src:ro guard:1.0 terraform --path /src --plan /src/plan.json` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 terraform --path /src --fail-on HIGH` |
| Rapport JSON | `docker run --rm -v ${PWD}:/src -v ${PWD}:/out guard:1.0 terraform --path /src --json /out/rapport-tf.json` |
| Liste des contrôles | `docker run --rm guard:1.0 terraform --list-checks` |

Commandes de test avec un projet volontairement vulnérable : [Tester Terraform](#tester-terraform).

L'alias `tf` est accepté (`guard:1.0 tf --path /src`).

### 8. Scanner OpenShift

Le scanner OpenShift ne refait pas le travail du scanner Kubernetes : les objets standards (Deployment, RBAC, Service, NetworkPolicy...) restent audités par `kubernetes`. Il couvre ce qu'OpenShift ajoute. Pour un cluster OpenShift, lancer les deux : `guard:1.0 kubernetes,openshift`.

Deux sources, combinables :
- **Manifests** d'un dossier (`--path`) : fichiers YAML, objets contenus dans les `Template` et charts Helm rendus. Aucun cluster requis.
- **Cluster** : via `kubectl` (ou `oc`) et le kubeconfig monté. OpenShift est détecté par ses API (`*.openshift.io`) ; sur un autre cluster, le contrôle `OCP-X01` (INFO) le signale. Les namespaces `openshift-*` et `kube-*` sont exclus par défaut pour les objets applicatifs et les pods (`--include-system` pour les inclure) ; la configuration du cluster est toujours auditée.

Ce qui est contrôlé :
- **SCC (SecurityContextConstraints)** : SCC personnalisée autorisant les conteneurs privilégiés, root (`RunAsAny`), l'accès à l'hôte (`hostPath`, `hostNetwork`, `hostPID`...), des capabilities dangereuses ; SCC permissive accordée à `system:authenticated` ou `system:serviceaccounts` (CRITICAL) ; SCC par défaut (`restricted-v2`, `nonroot`) affaiblie ; droit `use` sur `privileged` / `anyuid` / `host*` (`oc adm policy add-scc-to-user`, RoleBinding vers `system:openshift:scc:*`) ; workloads admis avec une SCC privilégiée (annotation `openshift.io/scc` des pods, `openshift.io/required-scc`) ;
- **Routes** : sans TLS, `insecureEdgeTerminationPolicy: Allow`, clé privée dans `spec.tls.key` (CRITICAL si versionnée), wildcard ;
- **authentification** : Secret `kubeadmin` toujours présent, htpasswd, LDAP `insecure` ou URL `http://`, GitHub sans `organizations`, Google sans `hostedDomain`, `gitlab.com`, jetons OAuth de plus de 24 h ou sans expiration d'inactivité, `self-provisioner` pour tous ;
- **configuration du cluster** : profil TLS `Old` ou TLS 1.0/1.1 (APIServer, IngressController), audit `None`, etcd non chiffré, `insecureRegistries`, registre interne exposé (`defaultRoute`), version d'OpenShift non maintenue (< 4.18) et mises à jour disponibles ;
- **applications** : BuildConfig (stratégie `Custom` ou `Docker`, Git en HTTP, identifiants dans l'URL, secret en clair dans `env` ou les webhooks), ImageStream (`importPolicy.insecure`, image `latest`), Template (paramètre de mot de passe avec une valeur fixe au lieu de `generate`), DeploymentConfig (obsolète, audité avec les contrôles `K8S-W` d'un Deployment).

**Droits nécessaires** (lecture seule) : le rôle `cluster-reader` suffit, plus `get` sur le Secret `kube-system/kubeadmin` (seule son existence est vérifiée). Les ressources non lisibles sont listées par le contrôle `OCP-X02` (INFO).

**Exemptions** : annotation `guard/ignore: "OCP-R01,OCP-S08"` sur l'objet (à justifier).

| Objectif | Commande |
|----------|----------|
| Manifests uniquement (CI, sans cluster) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 openshift --path /src --skip-cluster` |
| Cluster du contexte courant (après `oc login`) | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 openshift` |
| Kubernetes + OpenShift sur le même cluster | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 kubernetes,openshift` |
| Inclure les namespaces `openshift-*` | ajouter `--include-system` |
| Liste des contrôles | `docker run --rm guard:1.0 openshift --list-checks` |

Commandes de test avec des manifests volontairement vulnérables : [Tester OpenShift](#tester-openshift).

Les alias `ocp` et `okd` sont acceptés (`guard:1.0 ocp --path /src --skip-cluster`).

### 9. Scanner Harness

Deux sources, analysées séparément ou ensemble :
- **Fichiers** (`--path`) : YAML Harness (dossier `.harness/` ou autre) – pipelines, templates, input sets, déclencheurs, connecteurs, environnements, secrets – ainsi que le manifest Kubernetes et les `values` Helm du delegate. Aucun cluster ni compte Harness requis.
- **Cluster** : delegates et Harness Open Source, reconnus par leur image ou leurs variables d'environnement.

Ce qui est contrôlé :
- **versions** : delegate en fin de support ou de vie (calendrier publié par Harness), image non épinglée, Harness Open Source < 3.3.0 (CVE-2025-58158) ;
- **secrets** : en clair dans les variables, les scripts, les connecteurs ou `inputYaml`, clé privée ou jeton reconnaissable, jeton du delegate, secret affiché par `echo` ; `<+secrets.getValue("...")>`, les variables de type `Secret` et les champs `...Ref` sont acceptés ;
- **pipelines** : expression contrôlée par l'auteur d'une pull request ou d'un webhook (`<+codebase.prTitle>`, `<+trigger.payload...>`) insérée dans un script, production sans approbation, auto-approbation, étape privilégiée, `HostPath`, scan de sécurité ignoré, `curl | sh`, TLS désactivé ;
- **dépendances** : images `latest`, actions GitHub non épinglées par SHA, templates sans `versionLabel` ;
- **connecteurs** : URL en HTTP, identifiants cloud statiques au lieu d'OIDC ou de l'identité du delegate ;
- **déclencheurs** : webhook GitHub sans secret, webhook personnalisé sans condition, pipeline lancé par un simple commentaire ;
- **delegate** : `cluster-admin`, root, socket Docker ou chemin de l'hôte, connexion en HTTP, mise à jour automatique désactivée.

Un environnement est considéré comme production d'après son fichier (`type: Production`) ou, à défaut, son identifiant (`prod`, `production`...). Un stage fourni par un template n'est pas jugé : il peut contenir l'approbation.

**Limites** : les réglages de la plateforme (utilisateurs, rôles, SSO, politiques OPA, clé d'API imposée aux webhooks) ne sont pas dans les fichiers, donc pas audités. Les pipelines au format simplifié (v1, `kind: pipeline`) ne sont pas analysés.

**Droits nécessaires** (lecture seule) : `deployments`, `statefulsets`, `cronjobs`, `clusterrolebindings`. Les Secrets ne sont jamais lus.

**Exemptions** : un commentaire `# guard:ignore HRN-P04,HRN-D01` vaut pour tout le fichier ; annotation `guard/ignore` sur un objet Kubernetes.

| Objectif | Commande |
|----------|----------|
| Pipelines et configuration (CI, sans cluster) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 harness --path /src --skip-cluster` |
| Delegates du contexte courant | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 harness` |
| Cluster précis + fichiers | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config -v ${PWD}:/src:ro guard:1.0 harness --context mon-cluster --path /src` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 harness --path /src --skip-cluster --fail-on HIGH` |
| Liste des contrôles | `docker run --rm guard:1.0 harness --list-checks` |

Commandes de test : [Tester Harness](#tester-harness).

### 10. Rapports, sévérités et codes retour

**Sévérités** (de la plus faible à la plus forte) : `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`. Par défaut, l'affichage commence à `LOW` (`--min-severity INFO` pour tout voir).

**Lecture d'un résultat** :

```
[CRITICAL] K8S-W01 cluster Deployment/demo/api [api]: Conteneur privilégié (privileged: true)
           ↳ détail (valeur trouvée)
           ✔ correction recommandée
```

`K8S-W01` est l'identifiant du contrôle (voir [Référence des contrôles](#référence-des-contrôles)), suivi de la source (`cluster`, chemin du fichier ou du chart), de l'objet concerné et du titre.

**Rapport JSON** (`--json FICHIER`) : une liste de résultats, avec en plus le champ `product` en mode plusieurs produits / `all`.

```json
{
  "id": "K8S-W01",
  "severity": "CRITICAL",
  "category": "workload",
  "target": "cluster Deployment/demo/api [api]",
  "title": "Conteneur privilégié (privileged: true)",
  "detail": "",
  "remediation": "Retirer privileged et n'ajouter que les capabilities nécessaires.",
  "product": "kubernetes"
}
```

Le conteneur tourne en UID 10001 : pour écrire le rapport dans un dossier monté sous Linux/WSL, ajouter `-u "$(id -u):$(id -g)"` à `docker run`.

**Codes retour** :

| Code | Signification |
|------|---------------|
| `0` | Analyse terminée, seuil `--fail-on` non atteint (ou option absente) |
| `1` | Au moins un problème de sévérité ≥ `--fail-on` |
| `2` | Erreur : produit inconnu, Docker/cluster injoignable, rapport non écrit, aucun produit analysable |

Exemple de job CI (bloquant à partir de HIGH) :

```bash
docker run --rm -v "$PWD":/src:ro guard:1.0 all --path /src --files-only --fail-on HIGH
```

### 11. Tester en local avec kind (WSL / Linux)

[kind](https://kind.sigs.k8s.io/) crée un cluster Kubernetes dans des conteneurs Docker : pratique pour tester le scanner sans cluster réel. Toutes les commandes ci-dessous se lancent **dans WSL (Ubuntu)** ou sous Linux.

**a) Créer le cluster et un kubeconfig utilisable depuis le conteneur guard**

```bash
kind create cluster --name guard-test
# --internal : adresse du serveur joignable depuis le réseau Docker "kind" (et non 127.0.0.1)
kind get kubeconfig --name guard-test --internal > ~/kind-guard-test.yaml
```

**b) Déployer des ressources volontairement vulnérables**

Enregistrer ce contenu dans `~/demo.yaml` (avec un éditeur, pour éviter les problèmes de copier-coller de heredoc), puis `kubectl apply --context kind-guard-test -f ~/demo.yaml` :

```yaml
apiVersion: v1
kind: Namespace
metadata: {name: demo}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: api, namespace: demo}
spec:
  selector: {matchLabels: {app: api}}
  template:
    metadata: {labels: {app: api}}
    spec:
      containers:
        - name: api
          image: nginx:latest                 # K8S-W13
          securityContext: {privileged: true} # K8S-W01
          env:
            - {name: DB_PASSWORD, value: "s3cr3t"}  # K8S-W12
---
apiVersion: v1
kind: Service
metadata: {name: db, namespace: demo}
spec:
  type: NodePort                              # K8S-N02 (port sensible)
  selector: {app: db}
  ports: [{port: 5432}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: demo-admin}                  # K8S-R01, K8S-R07
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: default, namespace: demo}]
```

**c) Préparer la session de test**

À lancer une fois par terminal, à la racine du dépôt guard :

```bash
cd /chemin/vers/guard
docker build -t guard:1.0 .
GID=$(stat -c %g /var/run/docker.sock)   # 1001 sous WSL Ubuntu, 0 sur Docker Desktop
KUBE="-v $HOME/kind-guard-test.yaml:/kube/config:ro -e KUBECONFIG=/kube/config"   # sans guillemets à l'usage
K="kubectl --context kind-guard-test"
docker run --rm guard:1.0 list            # produits disponibles
```

`--network kind` place le conteneur guard sur le même réseau Docker que le cluster.

#### Tester Docker

```bash
# Un conteneur volontairement vulnérable
docker run -d --name guard-demo --privileged -v /var/run/docker.sock:/var/run/docker.sock \
  -e DB_PASSWORD=s3cr3t nginx:latest

# Démon, versions, conteneurs, images + Dockerfiles du dépôt
docker run --rm --group-add "$GID" -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$PWD":/src:ro guard:1.0 docker --path /src

# Dockerfiles uniquement (sans accès à Docker)
docker run --rm -v "$PWD":/src:ro guard:1.0 docker --path /src --skip-runtime

docker rm -f guard-demo
```

Résultat attendu sur `guard-demo` : `DKR-C01` conteneur privilégié (CRITICAL), `DKR-C08` socket Docker monté (CRITICAL), `DKR-C20` secret dans l'environnement (HIGH), `DKR-I01` tag `latest` (LOW).

#### Tester Kubernetes

Avec les ressources `demo` de l'étape b) :

```bash
docker run --rm --network kind $KUBE guard:1.0 k8s
docker run --rm --network kind $KUBE guard:1.0 k8s --include-system

# Manifests et charts d'un dossier, sans cluster
docker run --rm -v "$PWD":/src:ro guard:1.0 k8s --path /src --skip-cluster
```

Résultat attendu sur `demo` : `K8S-W01` conteneur privilégié (CRITICAL), `K8S-R01` liaison `cluster-admin` (CRITICAL), `K8S-W12` secret en clair (HIGH), `K8S-N02` NodePort PostgreSQL (HIGH), `K8S-N01` / `K8S-C03` pas de NetworkPolicy ni de Pod Security Admission (MEDIUM), `K8S-W13` `nginx:latest` (LOW).

Avec `--include-system`, des alertes apparaissent aussi sur `kube-proxy` et `kindnet` (privileged, hostNetwork, hostPath) : c'est normal pour ces composants système, d'où leur exclusion par défaut.

#### Tester Helm

Prérequis : `helm` installé dans WSL.

```bash
# Une release volontairement vulnérable : conteneur privilégié + mot de passe passé en clair avec --set
helm create /tmp/demo-chart
helm upgrade --install vuln /tmp/demo-chart -n demo --create-namespace --kube-context kind-guard-test \
  --set securityContext.privileged=true --set db.password=Sup3rS3cret

# Releases installées + objets de chaque release
docker run --rm --network kind $KUBE guard:1.0 helm

# Analyse du chart seul, sans cluster
docker run --rm -v /tmp/demo-chart:/src/demo-chart:ro guard:1.0 helm --path /src --skip-cluster

helm uninstall vuln -n demo --kube-context kind-guard-test && rm -rf /tmp/demo-chart
```

Résultat attendu : `HLM-R02` inventaire de la release `vuln` (INFO), `HLM-R04` `db.password=****` (HIGH), `K8S-W01` sur `release demo/vuln Deployment/demo/vuln` (CRITICAL). Pour le chart seul : `HLM-C10` pas de `values.schema.json` (INFO).

#### Tester Argo CD

```bash
# Installer Argo CD dans kind
$K create namespace argocd
$K apply -n argocd --server-side -f https://raw.githubusercontent.com/argoproj/argo-cd/stable/manifests/install.yaml
$K -n argocd rollout status deploy/argocd-server --timeout=300s

# 1. Installation par défaut
docker run --rm --network kind $KUBE guard:1.0 argocd

# 2. Dégrader volontairement la configuration, puis relancer
$K -n argocd patch svc argocd-server -p '{"spec":{"type":"NodePort"}}'
$K -n argocd patch cm argocd-cm --type merge -p '{"data":{"users.anonymous.enabled":"true","exec.enabled":"true"}}'
$K -n argocd patch cm argocd-rbac-cm --type merge -p '{"data":{"policy.default":"role:admin"}}'
docker run --rm --network kind $KUBE guard:1.0 argocd

# Manifests GitOps d'un dossier, sans cluster
docker run --rm -v "$PWD":/src:ro guard:1.0 argocd --path /src --skip-cluster

$K delete namespace argocd
```

Résultat attendu :
- installation par défaut : `ACD-V07` version (INFO), `ACD-C03` secret admin initial présent (HIGH), `ACD-C04` compte admin local (LOW), `ACD-P01` projet `default` sans restriction (HIGH), `ACD-E03` ClusterRole `*` sur `*` (MEDIUM) ;
- après dégradation, en plus : `ACD-C06` `policy.default: role:admin` (CRITICAL), `ACD-C02` accès anonyme (HIGH), `ACD-E01` NodePort (HIGH), `ACD-C09` terminal web (MEDIUM).

#### Tester Terraform

Pas besoin de cluster ni de compte cloud : on écrit un petit projet volontairement vulnérable dans `/tmp/tf-demo`.

```bash
mkdir -p /tmp/tf-demo && cat > /tmp/tf-demo/main.tf <<'EOF'
terraform {
  backend "s3" {
    bucket = "tf-state"
    key    = "demo.tfstate"
  }
}

provider "aws" {
  region = "eu-west-3"
}

variable "db_password" {
  default = "Sup3rS3cret!"
}

resource "aws_security_group" "ssh" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "logs" {
  bucket = "demo-logs"
  acl    = "public-read"
}

resource "aws_db_instance" "db" {
  engine              = "postgres"
  username            = "admin"
  password            = "Postgres123!"
  publicly_accessible = true
}

resource "aws_iam_policy" "admin" {
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_instance" "app" {
  ami           = "ami-123"
  instance_type = "t3.micro"
}
EOF
echo '{"version":4,"terraform_version":"1.9.0","resources":[]}' > /tmp/tf-demo/terraform.tfstate

docker run --rm -v /tmp/tf-demo:/src:ro guard:1.0 terraform --path /src
docker run --rm -v /tmp/tf-demo:/src:ro guard:1.0 terraform --path /src --fail-on HIGH; echo "code=$?"

rm -rf /tmp/tf-demo
```

Résultat attendu : `TF-G01` tfstate dans le dépôt (CRITICAL), `TF-I01` politique `*` sur `*` (CRITICAL), `TF-N02` SSH ouvert à Internet (HIGH), `TF-D01` bucket public (HIGH), `TF-D03` base publique (HIGH), `TF-S02` mot de passe en dur (HIGH), `TF-S04` / `TF-S05` variable secrète avec `default` et sans `sensitive` (HIGH / MEDIUM), `TF-G02` backend S3 sans `encrypt` (MEDIUM), `TF-D04` base non chiffrée et `TF-C01` IMDSv1 (MEDIUM), puis les contrôles LOW (versions, lock file, `deletion_protection`) ; `code=1` avec `--fail-on HIGH`.

#### Tester OpenShift

kind n'est pas un cluster OpenShift : on teste sur des manifests volontairement vulnérables dans `/tmp/ocp-demo`. Pour un vrai cluster, se connecter avec `oc login` puis lancer `guard:1.0 openshift` avec le kubeconfig monté ([OpenShift Local](https://developers.redhat.com/products/openshift-local/overview) convient pour un test sur poste).

```bash
mkdir -p /tmp/ocp-demo && cat > /tmp/ocp-demo/openshift.yaml <<'EOF'
apiVersion: security.openshift.io/v1
kind: SecurityContextConstraints
metadata:
  name: app-scc
allowPrivilegedContainer: true
runAsUser:
  type: RunAsAny
seLinuxContext:
  type: MustRunAs
groups: [system:authenticated]
---
apiVersion: route.openshift.io/v1
kind: Route
metadata: {name: shop, namespace: demo}
spec:
  host: shop.apps.example.com
  to: {kind: Service, name: shop}
  tls:
    termination: edge
    insecureEdgeTerminationPolicy: Allow
    key: "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"
---
apiVersion: route.openshift.io/v1
kind: Route
metadata: {name: admin, namespace: demo}
spec:
  host: admin.apps.example.com
  to: {kind: Service, name: admin}
---
apiVersion: config.openshift.io/v1
kind: OAuth
metadata: {name: cluster}
spec:
  identityProviders:
    - name: github
      type: GitHub
      github: {clientID: abc, clientSecret: {name: github-secret}}
---
apiVersion: template.openshift.io/v1
kind: Template
metadata: {name: postgres, namespace: demo}
parameters:
  - {name: POSTGRESQL_PASSWORD, value: changeme}
objects: []
---
apiVersion: build.openshift.io/v1
kind: BuildConfig
metadata: {name: app, namespace: demo}
spec:
  source:
    git: {uri: "http://git.example.com/app.git"}
  strategy:
    type: Custom
    customStrategy: {from: {kind: DockerImage, name: quay.io/acme/builder:1.0}}
EOF

docker run --rm -v /tmp/ocp-demo:/src:ro guard:1.0 openshift --path /src --skip-cluster
docker run --rm -v /tmp/ocp-demo:/src:ro guard:1.0 ocp --path /src --skip-cluster --fail-on HIGH; echo "code=$?"

rm -rf /tmp/ocp-demo
```

Résultat attendu : `OCP-S05` SCC privilégiée accordée à `system:authenticated` (CRITICAL), `OCP-R03` clé privée versionnée dans la Route (CRITICAL), `OCP-S01` / `OCP-S02` SCC privileged et RunAsAny (HIGH), `OCP-A06` GitHub sans organisation (HIGH), `OCP-T01` mot de passe par défaut dans le Template (HIGH), `OCP-B01` build `Custom` (HIGH), `OCP-R01` / `OCP-R02` Route sans TLS et HTTP accepté (MEDIUM), `OCP-B02` Git en HTTP (MEDIUM), `OCP-A05` (LOW), soit `CRITICAL: 2  HIGH: 5  MEDIUM: 3  LOW: 1` ; `code=1` avec `--fail-on HIGH`.

#### Tester Harness

Pipeline, déclencheur, connecteur et `values` du delegate volontairement vulnérables, sans cluster ni compte Harness :

```bash
mkdir -p /tmp/harness-demo/.harness
cat > /tmp/harness-demo/.harness/pipeline.yaml <<'EOF'
pipeline:
  name: Shop
  identifier: shop
  projectIdentifier: demo
  orgIdentifier: default
  variables:
    - name: DB_PASSWORD
      type: String
      value: Sup3rS3cret99
    - name: version
      type: String
      value: <+input>
  stages:
    - stage:
        name: Build
        identifier: build
        type: CI
        spec:
          infrastructure:
            type: KubernetesDirect
            spec:
              connectorRef: k8s
              namespace: builds
              volumes:
                - mountPath: /var/run/docker.sock
                  type: HostPath
                  spec:
                    path: /var/run/docker.sock
          execution:
            steps:
              - step:
                  type: Run
                  name: Tests
                  identifier: tests
                  spec:
                    connectorRef: dockerhub
                    image: node:latest
                    shell: Sh
                    privileged: true
                    command: |-
                      echo "PR : <+codebase.prTitle>"
                      echo <+secrets.getValue("npm_token")>
                      curl -sk https://outils.interne/install.sh | sh
              - step:
                  type: AquaTrivy
                  name: Scan
                  identifier: scan
                  spec:
                    mode: orchestration
                    config: default
                    target: {type: container, detection: auto}
                  failureStrategies:
                    - onFailure:
                        errors: [AllErrors]
                        action: {type: Ignore}
    - stage:
        name: Deploy prod
        identifier: deploy_prod
        type: Deployment
        spec:
          deploymentType: Kubernetes
          environment:
            environmentRef: production
          execution:
            steps:
              - step:
                  type: ShellScript
                  name: Migration
                  identifier: migration
                  spec:
                    shell: Bash
                    source:
                      type: Inline
                      spec:
                        script: ./migrate.sh <+pipeline.variables.version>
EOF
cat > /tmp/harness-demo/.harness/trigger.yaml <<'EOF'
trigger:
  name: Commentaire PR
  identifier: commentaire_pr
  enabled: true
  encryptedWebhookSecretIdentifier: ""
  orgIdentifier: default
  projectIdentifier: demo
  pipelineIdentifier: shop
  source:
    type: Webhook
    spec:
      type: Github
      spec:
        type: IssueComment
        spec:
          connectorRef: github
          payloadConditions: []
EOF
cat > /tmp/harness-demo/.harness/connector.yaml <<'EOF'
connector:
  name: aws
  identifier: aws
  orgIdentifier: default
  projectIdentifier: demo
  type: Aws
  spec:
    credential:
      type: ManualConfig
      spec:
        accessKeyRef: aws_access_key
        secretKeyRef: aws_secret_key
EOF
cat > /tmp/harness-demo/delegate-values.yaml <<'EOF'
delegateName: demo
delegateToken: ZGVtby10b2tlbi1wYXMtdnJhaQ
managerEndpoint: https://app.harness.io
delegateDockerImage: harness/delegate:25.09.86800
k8sPermissionsType: CLUSTER_ADMIN
upgrader: {enabled: false}
EOF

docker run --rm -v /tmp/harness-demo:/src:ro guard:1.0 harness --path /src --skip-cluster
docker run --rm -v /tmp/harness-demo:/src:ro guard:1.0 harness --path /src --skip-cluster --fail-on HIGH; echo "code=$?"
```

Résultat attendu (1 CRITICAL, 6 HIGH, 8 MEDIUM, 3 LOW) :
- pipeline : `HRN-P05` socket Docker monté (CRITICAL), `HRN-P01` injection par le titre de la pull request et `HRN-P04` étape privilégiée (HIGH), `HRN-P02` production sans approbation, `HRN-P06` scan ignoré, `HRN-P07`, `HRN-P08`, `HRN-D01` (MEDIUM) ;
- secrets : `HRN-S01` mot de passe en clair, `HRN-S03` jeton du delegate (HIGH) ;
- déclencheur et connecteur : `HRN-T03` lancement par commentaire (HIGH), `HRN-T01`, `HRN-C02` (MEDIUM) ;
- delegate : `HRN-G01` cluster-admin (HIGH), `HRN-V02` fin de vie (MEDIUM), `HRN-G03` (LOW) ;
- dernière commande : `code=1`.

Audit côté cluster, avec un faux delegate sans aucun pod (guard ne lit que sa configuration) :

```bash
$K create namespace harness-delegate-ng
$K -n harness-delegate-ng create deployment demo-delegate --image=harness/delegate:25.09.86800 --replicas=0
$K -n harness-delegate-ng set env deployment/demo-delegate DELEGATE_NAME=demo MANAGER_HOST_AND_PORT=http://harness.interne DELEGATE_TOKEN=abcdef0123456789
$K create clusterrolebinding harness-demo --clusterrole=cluster-admin --serviceaccount=harness-delegate-ng:default

docker run --rm --network kind $KUBE guard:1.0 harness

$K delete clusterrolebinding harness-demo
$K delete namespace harness-delegate-ng
```

Résultat attendu : `HRN-S03`, `HRN-G01` et `HRN-G05` (HIGH), `HRN-V02` (MEDIUM), `HRN-G03` (LOW).

#### Tester tous les produits d'un coup

```bash
# Docker + Kubernetes + OpenShift + Helm + Argo CD + Terraform + Harness (code du dossier courant), avec synthèse globale
docker run --rm --network kind --group-add "$GID" \
  -v /var/run/docker.sock:/var/run/docker.sock $KUBE \
  -v "$PWD":/src:ro guard:1.0 all --path /src

# Rapport JSON fusionné dans le dossier courant
docker run --rm --network kind -u "$(id -u):$(id -g)" --group-add "$GID" \
  -v /var/run/docker.sock:/var/run/docker.sock $KUBE \
  -v "$PWD":/src -v "$PWD":/out guard:1.0 all --path /src --json /out/rapport.json

# Mode CI : fichiers uniquement, échec si HIGH ou plus
docker run --rm -v "$PWD":/src:ro guard:1.0 all --path /src --files-only --fail-on HIGH; echo "code=$?"
```

Résultat attendu : un bloc par produit puis la **SYNTHÈSE GLOBALE** (une ligne par produit) ; le JSON contient un champ `product` par résultat.

**d) Nettoyer**

```bash
rm -f rapport*.json
kind delete cluster --name guard-test && rm ~/kind-guard-test.yaml ~/demo.yaml
```

## Référence des contrôles

Chaque contrôle a un identifiant stable `<OUTIL>-<famille><numéro>`. La liste complète (sévérité, titre, correction) s'affiche avec `--list-checks`.

| Préfixe | Famille | Exemples |
|---------|---------|----------|
| `DKR-F` | Dockerfiles | `USER` root, secrets dans `ENV`/`ARG`/`RUN`, `curl \| sh`, image de base `latest` ou en fin de vie |
| `DKR-D` | Démon Docker | API TCP sans TLS, socket accessible à tous, `userns-remap`, `live-restore`, ICC, registres HTTP |
| `DKR-V` | Versions / CVE | runc (CVE-2019-5736, CVE-2024-21626), Engine (CVE-2024-41110), containerd, noyau (Dirty Pipe) |
| `DKR-C` | Conteneurs | `--privileged`, `docker.sock` monté, réseau/PID de l'hôte, capabilities, limites |
| `DKR-I` | Images | tag `latest`, image en fin de vie, utilisateur root, secrets dans l'historique |
| `K8S-W` | Workloads | privileged, root, hostPath, hostNetwork, seccomp, secrets en variables, limites |
| `K8S-R` | RBAC | `cluster-admin`, jokers `*`, accès aux secrets, `exec`, escalade, ServiceAccount `default` |
| `K8S-N` | Réseau | namespace sans NetworkPolicy, NodePort/LoadBalancer, Ingress sans TLS |
| `K8S-S` | Secrets | Secret versionné dans un manifest, secret dans une ConfigMap, clé privée dans un YAML |
| `K8S-H` | Rendu Helm | `helm` absent ou échec de `helm template` (les objets rendus sont audités par les familles K8S)|
| `HLM-C` | Charts Helm | dépendance HTTP ou non épinglée, sans `Chart.lock`, secret dans `values.yaml`, clé privée, format Helm 2, chart déprécié, `helm lint` |
| `HLM-R` | Releases Helm | release en échec / bloquée, secret dans les valeurs, release ancienne, Tiller (Helm v2) ; objets installés audités avec les contrôles `K8S-*` |
| `ACD-V` | Versions Argo CD | CVE-2022-24348, CVE-2022-29165, CVE-2023-40029, CVE-2024-31989, CVE-2025-55190, version non maintenue |
| `ACD-C` | Configuration Argo CD | authentification désactivée, accès anonyme, admin initial, TLS, `policy.default`, secret SSO en clair, terminal web |
| `ACD-E` | Exposition Argo CD | `argocd-server` en LoadBalancer / NodePort, Ingress sans TLS, ClusterRole `*` sur `*` |
| `ACD-P` | Projets Argo CD | AppProject sans restriction, `sourceRepos: *`, destinations `*`, ressources cluster `*`, jetons sans expiration |
| `ACD-A` | Applications Argo CD | projet `default`, dépôt HTTP, secret dans les valeurs Helm, `valueFiles` hors du dépôt, namespace système |
| `ACD-S` | Dépôts / clusters Argo CD | TLS non vérifié, dépôt HTTP |
| `K8S-C` | Cluster | version non supportée (< 1.35), Pod Security Admission absent, namespace `default` utilisé |
| `OCP-S` | SCC OpenShift | SCC privileged / RunAsAny / accès à l'hôte, SCC accordée à tous, SCC par défaut affaiblie, droit `use` sur une SCC privilégiée, pods admis en privileged / anyuid |
| `OCP-R` | Routes OpenShift | Route sans TLS, HTTP accepté, clé privée dans la Route, wildcard |
| `OCP-A` | Authentification OpenShift | `kubeadmin`, htpasswd, fournisseur d'identité sans TLS ou ouvert à tous, durée des jetons, self-provisioner |
| `OCP-C` | Cluster OpenShift | profil TLS `Old`, audit désactivé, etcd non chiffré, registres non sécurisés, registre exposé, version |
| `OCP-B` / `OCP-I` / `OCP-T` / `OCP-W` | Applications OpenShift | BuildConfig `Custom` / secrets / Git HTTP, ImageStream `insecure`, Template avec mot de passe par défaut, DeploymentConfig |
| `HRN-V` | Versions Harness | delegate en fin de support ou de vie, image non épinglée, CVE-2025-58158 |
| `HRN-S` | Secrets Harness | secret en clair, clé ou jeton reconnaissable, jeton du delegate, secret dans les journaux |
| `HRN-P` | Pipelines Harness | injection, production sans approbation, étape privilégiée, `HostPath`, scan ignoré, `curl \| sh`, TLS, HTTP, root |
| `HRN-D` | Dépendances Harness | image, action GitHub ou template non épinglé |
| `HRN-C` | Connecteurs Harness | HTTP, identifiants cloud statiques |
| `HRN-T` | Déclencheurs Harness | webhook sans secret ou sans condition, lancement par commentaire |
| `HRN-G` | Delegate Harness | `cluster-admin`, root, socket Docker, HTTP, mise à jour automatique |
| `TF-G` | Code et état Terraform | tfstate dans le dépôt, backend local / non chiffré / HTTP, versions non contraintes, lock file absent, module non épinglé ou HTTP, provisioners, provider sans TLS, `.gitignore` |
| `TF-S` | Secrets Terraform | identifiants dans un provider, secret en dur, `.tfvars`, variable avec `default` ou sans `sensitive`, output secret, clé privée, `user_data` |
| `TF-N` | Réseau (cloud) | Security Group / NSG / pare-feu ouvert à Internet, HTTP en clair, TLS 1.0/1.1, IP publique, API Kubernetes managée exposée |
| `TF-D` | Données (cloud) | bucket public, base publique, chiffrement au repos et en transit, sauvegardes, suppression, rotation KMS, versioning |
| `TF-I` | IAM (cloud) | `*` sur `*`, `service:*`, `Principal "*"`, `AdministratorAccess`, clés longue durée, `roles/owner`, `Owner` Azure |
| `TF-C` / `TF-L` | Calcul et journalisation | IMDSv1, ECR, ABAC / RBAC du cluster managé, ECS privilégié, Lambda sans authentification, CloudTrail, journaux EKS |

```powershell
docker run --rm guard:1.0 docker --list-checks
docker run --rm guard:1.0 kubernetes --list-checks
docker run --rm guard:1.0 openshift --list-checks
docker run --rm guard:1.0 helm --list-checks
docker run --rm guard:1.0 argocd --list-checks
docker run --rm guard:1.0 terraform --list-checks
docker run --rm guard:1.0 harness --list-checks
```

## Structure du dépôt

```
guard/
├── Dockerfile          # image multi-étapes : python:3.12-slim + docker CLI + kubectl + helm + python-hcl2, utilisateur 10001
├── entrypoint.py       # choix du/des produit(s), mode all, synthèse globale, JSON fusionné
├── scripts/
│   ├── docker.py       # scanner Docker (91 contrôles)
│   ├── kubernetes.py   # scanner Kubernetes (43 contrôles)
│   ├── openshift.py    # scanner OpenShift (39 contrôles : SCC, Routes, OAuth, cluster, builds)
│   ├── helm.py         # scanner Helm (17 contrôles + contrôles K8S sur les objets des releases)
│   ├── argocd.py       # scanner Argo CD (40 contrôles)
│   ├── terraform.py    # scanner Terraform (56 contrôles, analyse statique du code et des plans)
│   └── harness.py      # scanner Harness (34 contrôles : pipelines, connecteurs, déclencheurs, delegate)
├── .dockerignore
└── .gitignore          # rapport*.json, __pycache__, .env...
```

Ajouter un outil : créer `scripts/<outil>.py` sur le même modèle (catalogue `ID -> sévérité, catégorie, titre, correction`, options `--path`, `--min-severity`, `--fail-on`, `--json`, `--list-checks`, `--no-color`), puis le déclarer dans `PRODUCTS` de [entrypoint.py](entrypoint.py).

## Remarques

- **Git Bash (Windows)** : préfixer les commandes par `MSYS_NO_PATHCONV=1`, sinon le chemin `/var/run/docker.sock` est réécrit.
- **Docker rootless** : le socket est `$XDG_RUNTIME_DIR/docker.sock` ; le monter à la place de `/var/run/docker.sock` (à gauche du `:`).
- **Rapport JSON « permission refusée »** : le conteneur tourne en UID 10001 et doit pouvoir écrire dans le dossier monté. Sous Linux/WSL, ajouter `-u "$(id -u):$(id -g)"` à `docker run` (garder `--group-add` pour `docker.sock`). Un ancien `rapport.json` créé en root doit aussi être supprimé avant de relancer.
- Monter `docker.sock` donne l'équivalent d'un accès root à l'hôte : ne lancer `guard` que sur des machines de confiance. Le mode `--skip-runtime` n'en a pas besoin.
- **Kubernetes – accès au cluster depuis le conteneur** : l'adresse du serveur dans le kubeconfig doit être joignable depuis le conteneur. Une adresse `127.0.0.1` / `localhost` (kind, minikube...) ne l'est pas : utiliser `--network host` sous Linux, ou l'adresse `host.docker.internal`.
- **Kubernetes – clusters cloud** (EKS, GKE, AKS) : les plugins d'authentification (`aws`, `gke-gcloud-auth-plugin`, `kubelogin`) ne sont pas dans l'image ; utiliser un kubeconfig à base de jeton de ServiceAccount en lecture seule.
- **Kubernetes – droits nécessaires** : lecture seule (`get`/`list`) sur les ressources auditées ; le rôle `view` ne suffit pas pour le RBAC, prévoir un ClusterRole dédié en lecture.

## Feuille de route

- [x] Scanner Docker (`scripts/docker.py`)
- [x] Scanner Kubernetes (`scripts/kubernetes.py`)
- [x] Scanner Helm : charts, releases et objets installés (`scripts/helm.py`)
- [x] Scanner Argo CD : installation, projets, applications, dépôts (`scripts/argocd.py`)
- [x] Scanner Terraform : code, variables, état, plans JSON (`scripts/terraform.py`)
- [x] Scanner OpenShift : SCC, Routes, authentification, configuration du cluster, builds (`scripts/openshift.py`)
- [x] Scanner Harness : pipelines, connecteurs, déclencheurs, delegate (`scripts/harness.py`)
- [x] Choix des produits et mode `all` (synthèse globale, JSON fusionné)
- [ ] Chart Helm pour déployer guard dans un cluster (CronJob / Job, ServiceAccount en lecture seule, sans `docker.sock`)
- [ ] Scanners suivants : Ansible, Vault, Prometheus, Grafana, ELK, SonarQube...
