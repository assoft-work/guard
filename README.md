# guard

Boîte à outils DevSecOps : un scanner de vulnérabilités par outil d'entreprise (Docker, Kubernetes...), packagé dans une seule image Docker non-root et lancé en une commande, en local comme en CI.

## Sommaire

- [Démarrage rapide](#démarrage-rapide)
- [14 outils utilisés en entreprise](#14-outils-utilisés-en-entreprise-aujourdhui-devsecops)
- [Scripts de scan de vulnérabilités](#scripts-de-scan-de-vulnérabilités)
- [Lancer avec Docker](#lancer-avec-docker)
  - [Choisir les produits à tester](#choisir-les-produits-à-tester)
  - [Scanner Docker](#3-scanner-docker) · [Scanner Kubernetes](#4-scanner-kubernetes) · [Scanner Helm](#5-scanner-helm) · [Scanner Argo CD](#6-scanner-argo-cd) · [Scanner Terraform](#7-scanner-terraform) · [Scanner OpenShift](#8-scanner-openshift) · [Scanner Alloy](#9-scanner-alloy) · [Scanner Ansible](#10-scanner-ansible) · [Scanner Azure Pipelines](#11-scanner-azure-pipelines) · [Scanner CircleCI](#12-scanner-circleci) · [Scanner Elastic](#13-scanner-elastic) · [Scanner Flux CD](#14-scanner-flux-cd) · [Scanner GitHub Actions](#15-scanner-github-actions) · [Scanner GitLab CI](#16-scanner-gitlab-ci) · [Scanner Grafana](#17-scanner-grafana) · [Scanner Harness](#18-scanner-harness) · [Scanner Jenkins](#19-scanner-jenkins) · [Scanner Loki](#20-scanner-loki) · [Scanner Prometheus](#21-scanner-prometheus) · [Scanner Spinnaker](#22-scanner-spinnaker) · [Scanner Travis CI](#23-scanner-travis-ci)
  - [Rapports, sévérités et codes retour](#24-rapports-sévérités-et-codes-retour)
  - [Tester en local avec kind (WSL / Linux)](#25-tester-en-local-avec-kind-wsl--linux)
    - [Docker](#tester-docker) · [Kubernetes](#tester-kubernetes) · [Helm](#tester-helm) · [Argo CD](#tester-argo-cd) · [Terraform](#tester-terraform) · [OpenShift](#tester-openshift) · [Alloy](#tester-alloy) · [Ansible](#tester-ansible) · [Azure Pipelines](#tester-azure-pipelines) · [CircleCI](#tester-circleci) · [Elastic](#tester-elastic) · [Flux CD](#tester-flux-cd) · [GitHub Actions](#tester-github-actions) · [GitLab CI](#tester-gitlab-ci) · [Grafana](#tester-grafana) · [Harness](#tester-harness) · [Jenkins](#tester-jenkins) · [Loki](#tester-loki) · [Prometheus](#tester-prometheus) · [Spinnaker](#tester-spinnaker) · [Travis CI](#tester-travis-ci) · [Tous les produits](#tester-tous-les-produits-dun-coup)
- [Référence des contrôles](#référence-des-contrôles)
- [Structure du dépôt](#structure-du-dépôt)
- [Déployer guard dans un cluster (chart Helm)](#déployer-guard-dans-un-cluster-chart-helm)
- [Édition sous licence (production)](#édition-sous-licence-production)
- [Remarques](#remarques)
- [Feuille de route](#feuille-de-route)

## Démarrage rapide

```powershell
docker build --pull -t guard:1.0 .
docker run --rm guard:1.0 list                                            # produits disponibles
docker run --rm -v ${PWD}:/src:ro guard:1.0 all --path /src --files-only  # analyse des fichiers du dossier courant
```

Pour auditer aussi le démon Docker et un cluster Kubernetes, voir [Choisir les produits à tester](#choisir-les-produits-à-tester).

## 14 outils utilisés en entreprise aujourd'hui (DevSecOps)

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

## Scripts de scan de vulnérabilités

| Outil | Script | Utilisation |
|-------|--------|-------------|
| Docker | [scripts/docker.py](scripts/docker.py) | 91 contrôles : Dockerfiles, démon, versions vulnérables (runc, Engine, containerd, noyau), conteneurs, images. Voir [Scanner Docker](#3-scanner-docker). |
| Kubernetes | [scripts/kubernetes.py](scripts/kubernetes.py) | 43 contrôles : workloads (privileged, root, hostPath, seccomp...), RBAC, réseau (NetworkPolicy, exposition, TLS), secrets, objets générés par les charts Helm, cluster (version, Pod Security Admission). Voir [Scanner Kubernetes](#4-scanner-kubernetes). |
| Helm | [scripts/helm.py](scripts/helm.py) | 17 contrôles : charts (dépendances, secrets dans `values.yaml`, clés privées, format Helm 2, lint), releases installées (échec, valeurs sensibles, ancienneté, Tiller) **et objets installés par chaque release** (contrôles Kubernetes). Voir [Scanner Helm](#5-scanner-helm). |
| Argo CD | [scripts/argocd.py](scripts/argocd.py) | 40 contrôles : version et CVE connues, configuration (authentification, accès anonyme, admin initial, TLS, RBAC, SSO), exposition, AppProjects, Applications (dépôts, secrets Helm, path traversal), dépôts et clusters enregistrés. Voir [Scanner Argo CD](#6-scanner-argo-cd). |
| Terraform | [scripts/terraform.py](scripts/terraform.py) | 56 contrôles (analyse statique, AWS / Azure / Google Cloud) : état et backend, versions et modules, secrets (providers, ressources, `.tfvars`, variables, outputs), réseau ouvert à Internet, stockage public ou non chiffré, IAM trop large, calcul et journalisation ; code `.tf` et plans JSON. Voir [Scanner Terraform](#7-scanner-terraform). |
| OpenShift | [scripts/openshift.py](scripts/openshift.py) | 39 contrôles propres à OpenShift : SCC (privileged, RunAsAny, accès à l'hôte, SCC accordée à tous, droit `use`, pods admis en privileged/anyuid), Routes (sans TLS, HTTP accepté, clé privée), authentification (kubeadmin, fournisseurs d'identité, jetons OAuth), configuration du cluster (TLS, audit, chiffrement etcd, registres, version), BuildConfig, ImageStream, Template, DeploymentConfig. Voir [Scanner OpenShift](#8-scanner-openshift). |
| Alloy | [scripts/alloy.py](scripts/alloy.py) | 25 contrôles de la collecte des logs, métriques et traces (Alloy, Promtail, Grafana Agent) : versions, interface ouverte, exposition, droits sur les Secrets, accès à l'hôte, identifiants en clair, échanges ; `*.alloy`, `values` Helm, Flux, Argo CD, manifests et cluster. Voir [Scanner Alloy](#9-scanner-alloy). |
| Ansible | [scripts/ansible.py](scripts/ansible.py) | 28 contrôles (analyse statique) : `ansible.cfg` (clés d'hôte SSH, mot de passe Vault dans le dépôt), secrets en clair (inventaires, `group_vars`, rôles, playbooks, tâches), fichiers vault non chiffrés, `no_log`, tâches dangereuses (`curl \| sh`, `validate_certs: false`, GPG ignoré, 0777, `NOPASSWD: ALL`, SELinux / pare-feu, SSH), WinRM, `requirements.yml`. Voir [Scanner Ansible](#10-scanner-ansible). |
| Azure Pipelines | [scripts/azure-pipelines.py](scripts/azure-pipelines.py) | 18 contrôles (analyse statique) : injection de script par macro ou paramètre, déploiement en production non restreint, secrets en clair ou affichés, fichiers sensibles publiés en artefact, `System.AccessToken` persisté ou envoyé hors d'Azure DevOps, modèles et images non épinglés, agents auto-hébergés sur les PR, `curl \| sh`, TLS désactivé, absence d'analyse de sécurité. Voir [Scanner Azure Pipelines](#11-scanner-azure-pipelines). |
| CircleCI | [scripts/circleci.py](scripts/circleci.py) | 18 contrôles (analyse statique) : injection de commande par `<< >>` (branche, message de commit, paramètres), déploiement non restreint ni approuvé, secrets en clair ou affichés, fichiers sensibles en artefact, `add_ssh_keys` et contextes sans restriction, orbs et images non épinglés, runners auto-hébergés, `curl \| sh`, TLS désactivé, absence d'analyse de sécurité. Voir [Scanner CircleCI](#12-scanner-circleci). |
| Elastic | [scripts/elastic.py](scripts/elastic.py) | 35 contrôles de la pile ELK (Elasticsearch, Kibana, Logstash, Beats) : versions, sécurité désactivée, exposition, identifiants en clair, TLS, droits, continuité ; fichiers de configuration, pipelines, `values` Helm, ECK, Flux, Argo CD, manifests et cluster. Voir [Scanner Elastic](#13-scanner-elastic). |
| Flux CD | [scripts/fluxcd.py](scripts/fluxcd.py) | 26 contrôles : version et CVE connues, sources (HTTP, signature non vérifiée, passCredentials), déploiements (compte de service, namespace système, force, état), secrets (values, Secrets non chiffrés par SOPS, clés privées, webhooks), automatisation d'images, notifications, versions des charts, installation (multi-locataires, kubeconfig distants, récepteur exposé). Voir [Scanner Flux CD](#14-scanner-flux-cd). |
| GitHub Actions | [scripts/github-actions.py](scripts/github-actions.py) | 21 contrôles (analyse statique des workflows) : `pull_request_target` avec checkout de la PR, injection `${{ github.event... }}` dans `run`, permissions du `GITHUB_TOKEN`, secrets en clair ou affichés, actions et images non épinglées, Dependabot, runners auto-hébergés, `curl \| sh`. Voir [Scanner GitHub Actions](#15-scanner-github-actions). |
| GitLab CI | [scripts/gitlab-ci.py](scripts/gitlab-ci.py) | 19 contrôles (analyse statique des pipelines) : injection via `eval` du message de commit ou du titre de MR, entrées `$[[ inputs ]]`, déploiement en production non restreint, secrets en clair ou affichés, `CI_DEBUG_TRACE`, artefacts sensibles, `include` distants ou non épinglés, images non épinglées, Docker-in-Docker, `curl \| sh`, absence d'analyse de sécurité. Voir [Scanner GitLab CI](#16-scanner-gitlab-ci). |
| Grafana | [scripts/grafana.py](scripts/grafana.py) | 35 contrôles : CVE, accès anonyme, mot de passe par défaut, SSO ouvert, exposition, durcissement, droits sur les Secrets, identifiants en clair, sources de données ; `values` Helm, Flux, Argo CD, `grafana.ini`, opérateur, manifests et cluster. Voir [Scanner Grafana](#17-scanner-grafana). |
| Harness | [scripts/harness.py](scripts/harness.py) | 34 contrôles : pipelines et templates (injection, approbation, étapes privilégiées, scans ignorés), secrets, connecteurs, déclencheurs, dépendances non épinglées, delegate (version, droits, jeton, socket Docker) ; fichiers YAML et cluster. Voir [Scanner Harness](#18-scanner-harness). |
| Jenkins | [scripts/jenkins.py](scripts/jenkins.py) | 32 contrôles (analyse statique) : Jenkinsfile et bibliothèques partagées (secret interpolé par Groovy, injection du titre de PR ou d'un paramètre, build sur le contrôleur, `docker.sock`, `curl \| sh`), configuration JCasC et values Helm (sécurité désactivée, droits anonymes, inscription libre, exécuteurs sur le contrôleur, Job DSL sans bac à sable), plugins sans version, version de Jenkins (CVE-2024-23897, CVE-2024-43044). Voir [Scanner Jenkins](#19-scanner-jenkins). |
| Loki | [scripts/loki.py](scripts/loki.py) | 21 contrôles du stockage des logs : version, accès sans authentification, exposition, droits sur les Secrets, identifiants en clair, conservation (volume temporaire, rétention) ; `values` Helm, Flux, Argo CD, manifests et cluster. Voir [Scanner Loki](#20-scanner-loki). |
| Prometheus | [scripts/prometheus.py](scripts/prometheus.py) | 29 contrôles de la supervision (Prometheus, Alertmanager, exporters) : CVE, accès sans authentification, API d'administration, exposition, droits sur les Secrets, identifiants en clair, alertes sans destinataire ; `values` Helm, Flux, Argo CD, opérateur, manifests et cluster. Voir [Scanner Prometheus](#21-scanner-prometheus). |
| Spinnaker | [scripts/spinnaker.py](scripts/spinnaker.py) | 38 contrôles : version et avis de sécurité connus, authentification et Fiat, exposition, droits cluster, secrets, pipelines (injection, validation manuelle, webhooks), registres, Redis ; configuration Halyard / Kustomize / opérateur, pipelines JSON et cluster. Voir [Scanner Spinnaker](#22-scanner-spinnaker). |
| Travis CI | [scripts/travis-ci.py](scripts/travis-ci.py) | 18 contrôles (analyse statique) : injection par `eval` / `sh -c`, déploiement depuis toutes les branches, secrets en clair au lieu de `secure:`, secrets affichés, fichiers sensibles publiés, jeton dans une URL git, imports non épinglés, téléchargements HTTP, distribution en fin de vie, `curl \| sh`, TLS désactivé, absence d'analyse de sécurité. Voir [Scanner Travis CI](#23-scanner-travis-ci). |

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
| `guard:1.0 alloy [options]` (alias `promtail`) | Scanner Alloy, avec toutes ses options |
| `guard:1.0 ansible [options]` | Scanner Ansible seul (playbooks, rôles, inventaires), avec toutes ses options |
| `guard:1.0 azure-pipelines [options]` (alias `azure`, `azp`, `azure-devops`) | Scanner Azure Pipelines seul (pipelines et modèles YAML), avec toutes ses options |
| `guard:1.0 circleci [options]` (alias `circle`, `cci`) | Scanner CircleCI seul (`.circleci/config.yml`), avec toutes ses options |
| `guard:1.0 elastic [options]` (alias `elk`, `elasticsearch`, `kibana`, `logstash`) | Scanner Elastic, avec toutes ses options |
| `guard:1.0 fluxcd [options]` (alias `flux`) | Scanner Flux CD seul (dépôt GitOps et installation), avec toutes ses options |
| `guard:1.0 github-actions [options]` (alias `gha`, `github`) | Scanner GitHub Actions seul (workflows du dépôt), avec toutes ses options |
| `guard:1.0 gitlab-ci [options]` (alias `gitlab`, `glc`) | Scanner GitLab CI seul (pipelines du dépôt), avec toutes ses options |
| `guard:1.0 grafana [options]` | Scanner Grafana, avec toutes ses options |
| `guard:1.0 harness [options]` | Scanner Harness seul (pipelines et delegate), avec toutes ses options |
| `guard:1.0 jenkins [options]` (alias `jnk`) | Scanner Jenkins seul (pipelines, configuration, version), avec toutes ses options |
| `guard:1.0 loki [options]` | Scanner Loki (logs), avec toutes ses options |
| `guard:1.0 prometheus [options]` (alias `prom`, `alertmanager`) | Scanner Prometheus et Alertmanager, avec toutes ses options |
| `guard:1.0 spinnaker [options]` (alias `spin`) | Scanner Spinnaker seul, avec toutes ses options |
| `guard:1.0 travis-ci [options]` (alias `travis`, `trv`) | Scanner Travis CI seul (`.travis.yml`), avec toutes ses options |
| `guard:1.0 kubernetes,helm [options communes]` | Plusieurs produits, dans l'ordre donné |
| `guard:1.0 all [options communes]` | **Tous les produits** |
| `guard:1.0 list` | Liste des produits disponibles |
| `guard:1.0 --help` | Aide générale |

Sans produit (`guard:1.0 --path /src`), c'est le scanner Docker qui est lancé.

**Options communes** (plusieurs produits / `all`) : `--path` (répétable), `--files-only`, `--include-system` (kubernetes, openshift, helm, argocd), `--min-severity`, `--fail-on`, `--json`, `--no-color`.

En mode plusieurs produits / `all` :
- le démon Docker et le cluster Kubernetes sont audités **automatiquement s'ils sont joignables** (socket Docker monté, kubeconfig monté ou exécution dans un pod) ; sinon seuls les fichiers de `--path` sont analysés pour ce produit, et un produit sans rien à analyser est ignoré ;
- Terraform, Ansible, Azure Pipelines, CircleCI, GitHub Actions, GitLab CI, Jenkins et Travis CI n'analysent que des fichiers : ils sont ignorés si aucun `--path` n'est fourni ;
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
- **Cluster** : via `kubectl` et le kubeconfig monté dans le conteneur. Les namespaces `kube-system`, `kube-public` et `kube-node-lease` sont exclus par défaut (`--include-system` pour les inclure). Si le cluster est injoignable (réseau, mauvaise adresse de serveur, kubeconfig invalide), l'audit échoue rapidement avec un message clair plutôt que de se bloquer : chaque requête `kubectl` est bornée par `--request-timeout` (15 s par défaut).

| Objectif | Commande |
|----------|----------|
| Manifests + charts uniquement (CI, sans cluster) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 kubernetes --path /src --skip-cluster` |
| Cluster du contexte courant | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 kubernetes` |
| Cluster précis + manifests | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config -v ${PWD}:/src:ro guard:1.0 kubernetes --context mon-cluster --path /src` |
| Inclure les namespaces système | ajouter `--include-system` |
| Délai max par requête (échec rapide si cluster injoignable) | ajouter `--request-timeout 15s` (défaut ; `0` = illimité) |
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

### 9. Scanner Alloy

Audite **Grafana Alloy**, l'agent qui collecte les logs, métriques et traces, et signale ses prédécesseurs en fin de vie (**Promtail**, **Grafana Agent**). Deux sources, analysées séparément ou ensemble :
- **Fichiers** (`--path`) : configuration Alloy (`*.alloy`, `*.river`), `values` des charts `alloy`, `k8s-monitoring` et `promtail`, HelmRelease Flux, Application Argo CD, ressources de l'opérateur Alloy, configuration Promtail, manifests. Aucun cluster requis.
- **Cluster** : installation en place, reconnue par ses images. La configuration est lue dans la ConfigMap montée par Alloy.

Ce qui est contrôlé :
- **versions** : CVE-2026-75889, version de plus de six mois, Promtail et Grafana Agent en fin de vie, image non épinglée, composants expérimentaux ; la version est déduite de celle du chart si aucun tag n'est indiqué ;
- **accès** : interface ouverte à tout le cluster, débogage en direct (contenu des logs visible), réception de données sans authentification ;
- **exposition** : interface en LoadBalancer, NodePort ou Ingress (CRITICAL si le débogage en direct est activé), port de réception exposé, TLS absent ;
- **droits** : lecture de tous les Secrets du cluster (droit donné par défaut par le chart), `nodes/proxy`, conteneur root ou privilégié, socket Docker ou système de fichiers de l'hôte ;
- **secrets** : identifiants en clair, clé privée, secret converti en texte simple ;
- **échanges** : envoi en HTTP (LOW à l'intérieur du cluster), TLS non vérifié, configuration distante non protégée, secrets des logs non masqués.

`ALY-V01` (CVE-2026-75889) dépend du composant `prometheus.operator.servicemonitors` : HIGH s'il est utilisé, LOW s'il ne l'est pas, MEDIUM si la configuration n'est pas connue.

**Droits nécessaires** (lecture seule) : `deployments`, `statefulsets`, `daemonsets`, `services`, `ingresses`, `networkpolicies`, `configmaps`, `clusterroles`, `clusterrolebindings`. Les Secrets ne sont jamais lus ; si la configuration s'y trouve, `ALY-I02` (INFO) le signale. Les namespaces `openshift-*` sont ignorés, sauf avec `--include-system`.

**Exemptions** : un commentaire `guard:ignore ALY-A01,ALY-C04` (`#` en YAML, `//` en Alloy) vaut pour tout le fichier ; annotation `guard/ignore` sur un objet Kubernetes.

| Objectif | Commande |
|----------|----------|
| Configuration versionnée (CI, sans cluster) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 alloy --path /src --skip-cluster` |
| Alloy du contexte courant | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 alloy` |
| Cluster précis + fichiers | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config -v ${PWD}:/src:ro guard:1.0 alloy --context mon-cluster --path /src` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 alloy --path /src --skip-cluster --fail-on HIGH` |
| Liste des contrôles | `docker run --rm guard:1.0 alloy --list-checks` |

Commandes de test, avec une installation rapide dans kind : [Tester Alloy](#tester-alloy).

### 10. Scanner Ansible

Analyse **statique** d'un projet Ansible : aucun accès aux hôtes, aucun binaire `ansible` requis.

Fichiers reconnus (`--path`, parcours récursif) :
- `ansible.cfg` ;
- **playbooks** (YAML contenant des plays `hosts:`) : `vars`, `environment`, `roles` et leurs paramètres, `pre_tasks`, `tasks`, `post_tasks`, `handlers`, y compris dans les `block` / `rescue` / `always` ;
- **rôles** : `tasks/`, `handlers/`, `defaults/`, `vars/` ;
- **variables** : `group_vars/`, `host_vars/` ;
- **inventaires** INI (`hosts`, `inventory`, `*.ini` sous `inventory/`) et YAML (`all:`) ;
- `requirements.yml` (rôles et collections) ;
- fichiers de `files/` et `templates/` : recherche de clés privées et de jetons.

Les fichiers chiffrés par Ansible Vault (`$ANSIBLE_VAULT`) et les valeurs `!vault` sont considérés comme protégés. Les valeurs Jinja (`{{ vault_db_password }}`) ne sont jamais signalées comme des secrets en clair ; seules les **constantes** le sont.

Ce qui est contrôlé :
- **configuration** : `host_key_checking = False`, `StrictHostKeyChecking=no`, `git accept_hostkey`, fichier de mot de passe Vault dans le dépôt (`.vault_pass`, `vault_password_file` ; un script client `#!` est accepté), `allow_world_readable_tmpfiles`, certificats Galaxy ignorés, `log_path` ;
- **secrets** : `ansible_password` / `ansible_become_pass` en clair, mots de passe, jetons et en-têtes `Bearer` en clair dans les variables et les tâches, fichier `vault.yml` / `secrets.yml` non chiffré, clé privée, tâche avec un mot de passe sans `no_log: true`, secret affiché par `debug` ;
- **tâches** : `curl | sh`, `validate_certs: false`, téléchargement HTTP ou `get_url` sans `checksum`, `disable_gpg_check` / `allow_unauthenticated` / `gpgcheck: false`, `mode: "0777"` ou `o+w` (sticky bit `1777` toléré), `NOPASSWD: ALL`, SELinux désactivé, pare-feu arrêté, `PermitRootLogin yes`, `{{ variable }}` dans `shell` sans `| quote`, `state: latest` ;
- **inventaire** : connexion en `root`, WinRM en HTTP, `basic` ou certificat ignoré ;
- **dépendances** : rôle ou collection sans version, sur une branche git, en plage de versions, ou téléchargé en HTTP.

**Exemptions** : un commentaire `# guard:ignore ANS-T06,ANS-S06` sur la ligne au-dessus de la tâche (ou dans la tâche) ignore ces contrôles pour cette tâche (à justifier).

| Objectif | Commande |
|----------|----------|
| Projet Ansible du dossier courant | `docker run --rm -v ${PWD}:/src:ro guard:1.0 ansible --path /src` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 ansible --path /src --fail-on HIGH` |
| Rapport JSON | `docker run --rm -v ${PWD}:/src -v ${PWD}:/out guard:1.0 ansible --path /src --json /out/rapport-ansible.json` |
| Liste des contrôles | `docker run --rm guard:1.0 ansible --list-checks` |

Commandes de test avec un projet volontairement vulnérable : [Tester Ansible](#tester-ansible).

### 11. Scanner Azure Pipelines

Analyse **statique** des pipelines Azure DevOps : aucun accès à l'organisation Azure DevOps, aucun jeton requis.

Fichiers analysés (`--path`, parcours récursif) : `azure-pipelines*.yml`, les YAML des dossiers `.azure-pipelines/`, `.azuredevops/`, `.pipelines/`, `pipelines/`, et tout YAML contenant des étapes Azure Pipelines (`task:`, `script:`, `bash:`, `pwsh:`, `powershell:`), donc aussi les **modèles** (templates) locaux. Les workflows GitHub (`.github/`) et les fichiers `.gitlab-ci.yml` sont ignorés.

Contrôles (18, préfixe `AZP-`) :
- **déclencheurs et injection** : donnée contrôlée par l'auteur d'un commit ou d'une PR insérée par macro dans un script (`$(Build.SourceVersionMessage)` HIGH, nom de branche MEDIUM), paramètre `string` sans `values:` inséré par `${{ parameters.x }}`, déploiement vers un environnement de production sans condition sur la branche principale ;
- **secrets** : secret en clair (`variables`, `env`, `inputs` d'une tâche, ligne de commande), clé privée (CRITICAL), secret ou environnement complet affiché, fichier sensible publié en artefact (`.env`, `tfstate`, `kubeconfig`, clé) ;
- **jeton** : `persistCredentials: true` sur le checkout, `System.AccessToken` envoyé vers une URL hors d'Azure DevOps ;
- **dépendances** : dépôt de modèles (`resources.repositories`) sans `ref` ou sur une branche, image de conteneur (`container`, `services`, `resources.containers`) non épinglée ;
- **exécution et agents** : agent auto-hébergé (`pool: name`) avec un déclencheur `pr` actif, `curl | sh` / `iwr | iex`, TLS désactivé, `--privileged` / `docker.sock`, analyse de sécurité avec `continueOnError: true`, YAML invalide ;
- **pipeline** : aucune analyse de sécurité (Microsoft Security DevOps, Advanced Security, CredScan, SonarQube, Snyk, gitleaks, trivy, semgrep, guard...).

Les valeurs qui sont des références (`$(maVariable)`, `$(System.AccessToken)`, groupes de variables) ne sont jamais signalées comme des secrets ; une valeur d'exemple (`changeme`, `example`...) est signalée en LOW. Les macros passées par `env:` puis utilisées entre guillemets (`"$MSG"`) ne sont pas signalées.

**Exemptions** : un commentaire `# guard:ignore AZP-D02,AZP-R01` sur la ligne concernée ou la ligne au-dessus ignore ces contrôles (à justifier).

| Objectif | Commande |
|----------|----------|
| Pipelines du dépôt courant | `docker run --rm -v ${PWD}:/src:ro guard:1.0 azure-pipelines --path /src` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 azure-pipelines --path /src --fail-on HIGH` |
| Rapport JSON | `docker run --rm -v ${PWD}:/src -v ${PWD}:/out guard:1.0 azure-pipelines --path /src --json /out/rapport-azp.json` |
| Liste des contrôles | `docker run --rm guard:1.0 azure-pipelines --list-checks` |

Exemple d'étape dans une pipeline Azure DevOps (agent Linux avec Docker) :

```yaml
- script: docker run --rm -v $(Build.SourcesDirectory):/src:ro guard:1.0 azure-pipelines --path /src --fail-on HIGH
  displayName: guard (Azure Pipelines)
```

Commandes de test avec une pipeline volontairement vulnérable : [Tester Azure Pipelines](#tester-azure-pipelines).

Les alias `azure`, `azp` et `azure-devops` sont acceptés (`guard:1.0 azp --path /src`).

### 12. Scanner CircleCI

Analyse **statique** des configurations CircleCI : aucun accès à CircleCI, aucun jeton requis.

Fichiers analysés (`--path`, parcours récursif) : les YAML du dossier `.circleci/` (`config.yml`, configurations dynamiques de continuation) et tout YAML ayant la structure d'une configuration CircleCI (`version` + `workflows` / `orbs`). Les workflows GitHub (`.github/`), les fichiers `.gitlab-ci.yml` et `azure-pipelines.yml` sont ignorés.

Contrôles (18, préfixe `CCI-`) :
- **déclencheurs et injection** : donnée contrôlée par l'auteur d'un commit ou d'une PR insérée par `<< >>` dans une commande `run` (message de commit HIGH, `<< pipeline.git.branch >>` MEDIUM), paramètre `string` (job, commande ou pipeline) inséré par `<< parameters.x >>`, job de déploiement (nom `deploy` / `release` / `prod`, ou contexte de production) sans filtre sur la branche principale ni job `type: approval` ;
- **secrets** : secret en clair (`environment` du job, de l'image ou de l'étape, `auth.password` d'une image, paramètre d'orb, ligne de commande), clé privée (CRITICAL), secret ou environnement complet affiché, fichier sensible dans `store_artifacts` (`.env`, `tfstate`, `kubeconfig`, clé) ;
- **clés et contextes** : `add_ssh_keys` sans `fingerprints` (toutes les clés du projet), contexte utilisé sans filtre de branche (MEDIUM si contexte de production) ;
- **dépendances** : orb `@volatile`, `@dev:...` (HIGH), sans version ou en version partielle (`@4`), image `docker` / `machine` non épinglée (`latest`, sans tag, `current`, `edge`, `machine: true`) ;
- **exécution** : runner auto-hébergé (`resource_class: org/nom`) sans filtre de branche, `curl | sh`, TLS désactivé, `--privileged` / `docker.sock`, analyse de sécurité suivie de `|| true`, YAML invalide ;
- **pipeline** : aucune analyse de sécurité (orb Snyk, SonarCloud, gitleaks, trivy, semgrep, guard...).

Les valeurs qui sont des références (`$MA_VARIABLE`, `<< parameters.x >>`, contextes) ne sont jamais signalées comme des secrets ; une valeur d'exemple (`changeme`, `example`...) est signalée en LOW. Une variable d'environnement de CircleCI utilisée dans le shell (`"$CIRCLE_BRANCH"`) n'est pas signalée : seule l'insertion par `<< >>` l'est.

**Exemptions** : un commentaire `# guard:ignore CCI-D02,CCI-R01` sur la ligne concernée ou la ligne au-dessus ignore ces contrôles (à justifier).

| Objectif | Commande |
|----------|----------|
| Configuration du dépôt courant | `docker run --rm -v ${PWD}:/src:ro guard:1.0 circleci --path /src` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 circleci --path /src --fail-on HIGH` |
| Rapport JSON | `docker run --rm -v ${PWD}:/src -v ${PWD}:/out guard:1.0 circleci --path /src --json /out/rapport-cci.json` |
| Liste des contrôles | `docker run --rm guard:1.0 circleci --list-checks` |

Exemple de job dans `.circleci/config.yml` (l'image guard sert directement d'image de job) :

```yaml
jobs:
  guard:
    docker:
      - image: guard:1.0
        entrypoint: [""]
    steps:
      - checkout
      - run: python /app/entrypoint.py circleci --path . --fail-on HIGH
```

Commandes de test avec une configuration volontairement vulnérable : [Tester CircleCI](#tester-circleci).

### 13. Scanner Elastic

Audite la pile **ELK** : **Elasticsearch**, **Kibana**, **Logstash** et leurs collecteurs (**Filebeat**, **Metricbeat**, **Elastic Agent**...). Deux sources, analysées séparément ou ensemble :
- **Fichiers** (`--path`) : `elasticsearch.yml`, `kibana.yml`, `logstash.yml`, pipelines Logstash (`*.conf`), configuration des Beats, `values` des charts d'Elastic, `eck-stack` et Bitnami, HelmRelease Flux, Application Argo CD, ressources de l'opérateur ECK, manifests. Aucun cluster requis.
- **Cluster** : installation en place, reconnue par ses images et par les ressources de l'opérateur ECK.

Ce qui est contrôlé :
- **versions** : CVE d'Elasticsearch, Kibana et Logstash (dont CVE-2026-72649, CVE-2025-25014, CVE-2026-33466 et Log4Shell), branche sans correctifs, charts Helm d'Elastic abandonnés, image non épinglée ;
- **accès** : sécurité désactivée (`xpack.security.enabled: false`, ou absente avant la version 8), accès anonyme, superutilisateur `elastic` utilisé par une application ;
- **exposition** : Elasticsearch, Kibana ou Logstash en LoadBalancer, NodePort ou Ingress (CRITICAL si aucun mot de passe n'est demandé), TLS absent ;
- **droits** : conteneur root ou privilégié, socket Docker ou système de fichiers de l'hôte, lecture de tous les Secrets ;
- **secrets** : identifiants en clair, mot de passe par défaut (`changeme`, `elastic`...), clé privée ;
- **échanges** : HTTP, TLS désactivé ou non vérifié, entrée Logstash sans TLS ;
- **durcissement et continuité** : CORS ouvert, clé de chiffrement de Kibana absente, données sur volume temporaire, un seul nœud.

`ELK-V05` ne concerne que les installations qui utilisent Fleet : HIGH si la configuration de Kibana le mentionne, MEDIUM sinon.

**Droits nécessaires** (lecture seule) : `deployments`, `statefulsets`, `daemonsets`, `services`, `ingresses`, `configmaps`, `clusterroles`, `clusterrolebindings`, et les ressources ECK si l'opérateur est installé. Les Secrets ne sont jamais lus ; si la configuration s'y trouve, `ELK-I02` (INFO) le signale. Les namespaces `openshift-*` sont ignorés, sauf avec `--include-system`.

**Exemptions** : un commentaire `# guard:ignore ELK-A01,ELK-K01` vaut pour tout le fichier ; annotation `guard/ignore` sur un objet Kubernetes.

| Objectif | Commande |
|----------|----------|
| Configuration versionnée (CI, sans cluster) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 elastic --path /src --skip-cluster` |
| Elastic du contexte courant | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 elastic` |
| Cluster précis + fichiers | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config -v ${PWD}:/src:ro guard:1.0 elastic --context mon-cluster --path /src` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 elastic --path /src --skip-cluster --fail-on HIGH` |
| Liste des contrôles | `docker run --rm guard:1.0 elastic --list-checks` |

Commandes de test, avec une installation rapide dans kind : [Tester Elastic](#tester-elastic).

### 14. Scanner Flux CD

Deux sources, combinables :
- **Dépôt GitOps** (`--path`) : `GitRepository`, `OCIRepository`, `HelmRepository`, `Bucket`, `Kustomization`, `HelmRelease`, `ImageUpdateAutomation`, `ImagePolicy`, `Receiver`, `Provider`, les composants de `flux-system` (`gotk-components.yaml`) et les `Secret` du dépôt. Aucun cluster requis.
- **Installation dans le cluster** (détectée via les Deployments `app.kubernetes.io/part-of=flux` ou les objets `*.toolkit.fluxcd.io`) : version, options des contrôleurs, objets Flux et leur état, exposition du récepteur de webhooks.

Contrôles (26, préfixe `FLX-`) :
- **versions** : Flux antérieur à v0.29.0 (CVE-2022-24817 / 24877 / 24878, CRITICAL), version plus maintenue, version détectée (INFO) ;
- **sources** : dépôt en `http://` / `git://` ou `insecure: true`, branche Git ou tag OCI suivi sans vérification de signature (`spec.verify`), `passCredentials: true` sur un dépôt Helm ;
- **déploiements** : `Kustomization` / `HelmRelease` d'une équipe (hors `flux-system`, appliquant le dépôt de l'équipe) sans `serviceAccountName`, donc avec les droits cluster-admin du contrôleur ; namespace système, `force: true`, source d'un autre namespace, réconciliation suspendue, objet en échec (cluster) ;
- **secrets** : secret en clair dans `values` ou `postBuild.substitute`, `Secret` non chiffré par SOPS dans le dépôt (HIGH), clé privée (CRITICAL), URL de webhook Slack / Teams / Discord en clair dans un `Provider` ;
- **automatisation et notifications** : `ImageUpdateAutomation` qui pousse sur la branche suivie (sans revue), `ImagePolicy` acceptant toute version, `Provider` en HTTP, `Receiver` de type `generic` (sans signature) ;
- **dépendances** : chart sans version, `*` ou en plage (`0.14.*`), artefact OCI `latest` ou sans référence ;
- **installation** : verrouillage multi-locataires absent (`--no-cross-namespace-refs`, `--default-service-account`), `--insecure-kubeconfig-exec` / `--insecure-kubeconfig-tls`, `webhook-receiver` exposé en LoadBalancer / NodePort ou par un Ingress sans TLS.

Les valeurs chiffrées par SOPS (`ENC[...]`, bloc `sops:`), les références (`${VAR}`, `valuesFrom`, `existingSecret`) et les Secrets ne contenant que des certificats publics ne sont pas signalés. Les `Secret` ne sont contrôlés que dans les dépôts qui contiennent des objets Flux. Côté cluster, les Secrets ne sont jamais lus.

**Exemptions** : annotation `guard/ignore: "FLX-K01,FLX-R02"` sur l'objet concerné (à justifier).

**Droits nécessaires** (lecture seule) : objets des groupes `source`, `kustomize`, `helm`, `notification` et `image.toolkit.fluxcd.io`, `deployments`, `services`, `ingresses`, `namespaces`.

| Objectif | Commande |
|----------|----------|
| Dépôt GitOps uniquement (CI, sans cluster) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 fluxcd --path /src --skip-cluster` |
| Installation Flux du contexte courant | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 fluxcd` |
| Cluster précis + dépôt | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config -v ${PWD}:/src:ro guard:1.0 fluxcd --context mon-cluster --path /src` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 fluxcd --path /src --skip-cluster --fail-on HIGH` |
| Liste des contrôles | `docker run --rm guard:1.0 fluxcd --list-checks` |

Commandes de test avec un dépôt volontairement vulnérable et une installation Flux dans kind : [Tester Flux CD](#tester-flux-cd).

### 15. Scanner GitHub Actions

Analyse **statique** des workflows du dépôt : aucun accès à GitHub, aucun jeton requis.

Fichiers analysés (`--path`, parcours récursif) : `.github/workflows/*.yml`, `action.yml` (actions composites et Docker), `.github/dependabot.yml`.

Ce qui est contrôlé :
- **déclencheurs et injection** : `pull_request_target` / `workflow_run` avec `actions/checkout` du code de la PR (CRITICAL : le code d'un contributeur externe s'exécute avec les secrets), donnée contrôlée par l'utilisateur (`${{ github.event.pull_request.title }}`, `issue.body`, `head_ref`...) insérée dans `run` ou `github-script`, `ACTIONS_ALLOW_UNSECURE_COMMANDS` ;
- **permissions** : `permissions: write-all`, permissions non déclarées, jeton persisté par `actions/checkout` (`persist-credentials`) ;
- **secrets** : secret en clair dans `env` / `with` / une commande, clé privée ou jeton (`ghp_...`, `AKIA...`), secret affiché par `echo` (un `echo ... | base64 -d > fichier` est accepté), `env` / `printenv`, `toJSON(secrets)`, `secrets: inherit` ;
- **dépendances** : action ou workflow réutilisable non épinglé sur un SHA de commit (branche : HIGH, tag tiers : MEDIUM, tag `actions/*` : LOW), image `container` / `services` / `docker://` non épinglée, Dependabot non configuré pour `github-actions` ;
- **exécution** : runner `self-hosted` sur des pull requests, `curl | sh`, TLS désactivé (`curl -k`...), `--privileged` / `docker.sock`, analyse de sécurité en `continue-on-error: true`.

**Exemptions** : un commentaire `# guard:ignore GHA-D01,GHA-P03` sur la ligne concernée ou la ligne au-dessus ignore ces contrôles (à justifier).

| Objectif | Commande |
|----------|----------|
| Workflows du dépôt courant | `docker run --rm -v ${PWD}:/src:ro guard:1.0 github-actions --path /src` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 github-actions --path /src --fail-on HIGH` |
| Rapport JSON | `docker run --rm -v ${PWD}:/src -v ${PWD}:/out guard:1.0 github-actions --path /src --json /out/rapport-gha.json` |
| Liste des contrôles | `docker run --rm guard:1.0 github-actions --list-checks` |

Commandes de test avec un workflow volontairement vulnérable : [Tester GitHub Actions](#tester-github-actions).

Les alias `gha` et `github` sont acceptés (`guard:1.0 gha --path /src`).

### 16. Scanner GitLab CI

Analyse **statique** des pipelines du dépôt : aucun accès à GitLab, aucun jeton requis.

Fichiers analysés (`--path`, parcours récursif) : `.gitlab-ci.yml`, `*.gitlab-ci.yml`, fichiers YAML du dossier `.gitlab/`, fichiers inclus en local (`include: local`, motifs `*` compris) et composants CI/CD (`templates/*.yml` avec un en-tête `spec`). La balise GitLab `!reference` est prise en charge.

Ce qui est contrôlé :
- **déclencheurs et injection** : donnée contrôlée par l'utilisateur (`$CI_COMMIT_MESSAGE`, `$CI_MERGE_REQUEST_TITLE`, `$CI_COMMIT_REF_NAME`...) évaluée par `eval`, `sh -c`, `python -c` ; entrée `$[[ inputs.x ]]` libre (sans `options` ni `regex`) interpolée dans un script ; job d'environnement `production` sans `rules` limitant à la branche par défaut ou aux tags ;
- **secrets** : secret en clair dans `variables` ou une commande (`--password=...`), clé privée ou jeton (`glpat-...`, `AKIA...`), secret affiché par `echo` (un `echo $X | docker login --password-stdin` est accepté), `env` / `printenv`, `CI_DEBUG_TRACE: "true"` (toutes les variables masquées écrites dans les journaux), artefact sensible (`.env`, `tfstate`, kubeconfig, clés) sans `artifacts:access` restreint, `CI_JOB_TOKEN` envoyé à une URL hors de l'instance GitLab ;
- **dépendances** : `include: remote` sans `integrity` (HTTP : HIGH), `include: project` sans `ref` ou sur une branche, composant en `~latest` ou sur une branche, image `image` / `services` non épinglée (`latest`, sans tag ; tag flottant `dind`, `lts`... : LOW) ;
- **exécution** : service `docker:dind` (runner privilégié), `DOCKER_TLS_CERTDIR` vide ou `tcp://docker:2375`, `curl | sh`, TLS désactivé (`curl -k`, `GIT_SSL_NO_VERIFY`...), `--privileged` / `/var/run/docker.sock`, job d'analyse de sécurité en `allow_failure: true` ;
- **pipeline** : aucune analyse de sécurité (ni modèle GitLab `Jobs/SAST` / `Jobs/Secret-Detection` / `Jobs/Dependency-Scanning`, ni outil équivalent comme gitleaks, trivy, semgrep ou guard).

Les jobs qui héritent de leurs règles (`extends`) ne sont pas signalés pour le déploiement non restreint : les règles héritées ne sont pas résolues.

**Exemptions** : un commentaire `# guard:ignore GLC-D03,GLC-R01` sur la ligne concernée ou la ligne au-dessus ignore ces contrôles (à justifier).

| Objectif | Commande |
|----------|----------|
| Pipeline du dépôt courant | `docker run --rm -v ${PWD}:/src:ro guard:1.0 gitlab-ci --path /src` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 gitlab-ci --path /src --fail-on HIGH` |
| Rapport JSON | `docker run --rm -v ${PWD}:/src -v ${PWD}:/out guard:1.0 gitlab-ci --path /src --json /out/rapport-gitlab.json` |
| Liste des contrôles | `docker run --rm guard:1.0 gitlab-ci --list-checks` |

Dans GitLab, guard peut tourner comme un job de la pipeline elle-même :

```yaml
guard:
  stage: test
  image:
    name: registry.example.com/guard:1.0   # image guard poussée dans votre registre
    entrypoint: [""]                       # GitLab lance lui-même le script
  script:
    - python /app/entrypoint.py gitlab-ci --path "$CI_PROJECT_DIR" --fail-on HIGH
```

Commandes de test avec une pipeline volontairement vulnérable : [Tester GitLab CI](#tester-gitlab-ci).

### 17. Scanner Grafana

Audite **Grafana** : accès, réglages de sécurité et sources de données. Deux sources, analysées séparément ou ensemble :
- **Fichiers** (`--path`) : `values` du chart `grafana` (seul ou inclus dans un autre, comme `kube-prometheus-stack`), HelmRelease Flux, Application Argo CD, `grafana.ini`, sources de données provisionnées, ressources de l'opérateur Grafana, manifests. Aucun cluster requis.
- **Cluster** : installation en place, reconnue par son image. Les réglages viennent de `grafana.ini` et des variables `GF_*` du conteneur, qui l'emportent.

Ce qui est contrôlé :
- **versions** : CVE-2021-43798, CVE-2023-3128, CVE-2025-4123, CVE-2026-27876, CVE-2026-33382, CVE-2026-8609 et CVE-2026-9703, version qui ne reçoit plus de correctifs, image non épinglée ; la version est déduite de celle du chart si aucun tag n'est indiqué ;
- **accès** : accès anonyme, mot de passe administrateur par défaut (`admin`, `prom-operator`...), inscription libre, SSO ouvert à tout compte GitHub / Google / GitLab / Azure, auth proxy falsifiable ;
- **exposition** : Grafana ouvert et joignable hors du cluster (CRITICAL), LoadBalancer ou NodePort, Ingress sans TLS ;
- **durcissement** : iframe, HTML non filtré, plugins non signés ou sans version, cookie non sécurisé, instantanés publics ;
- **droits** : lecture de tous les Secrets du cluster (sidecars du chart), conteneur root ou privilégié ;
- **secrets** : identifiants en clair (SSO, SMTP, base, sources de données), clé privée, clé de chiffrement par défaut ;
- **données et continuité** : sources sans TLS vérifié, en HTTP ou en accès direct, base sur un volume temporaire.

Certaines CVE dépendent d'un réglage : `GRF-V02` (Azure AD) et `GRF-V05` (source Loki) passent en LOW si ce réglage n'est pas trouvé ; `GRF-V06` n'apparaît que si `sqlExpressions` est activé.

**Droits nécessaires** (lecture seule) : `deployments`, `statefulsets`, `daemonsets`, `services`, `ingresses`, `configmaps`, `clusterroles`, `clusterrolebindings`, et `httproutes` si la ressource existe. Les Secrets ne sont jamais lus : un mot de passe faible stocké dans un Secret n'est donc pas détecté. Les namespaces `openshift-*` sont ignorés, sauf avec `--include-system`.

**Exemptions** : un commentaire `# guard:ignore GRF-A01,GRF-K01` vaut pour tout le fichier ; annotation `guard/ignore` sur un objet Kubernetes.

| Objectif | Commande |
|----------|----------|
| Configuration versionnée (CI, sans cluster) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 grafana --path /src --skip-cluster` |
| Grafana du contexte courant | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 grafana` |
| Cluster précis + fichiers | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config -v ${PWD}:/src:ro guard:1.0 grafana --context mon-cluster --path /src` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 grafana --path /src --skip-cluster --fail-on HIGH` |
| Liste des contrôles | `docker run --rm guard:1.0 grafana --list-checks` |

Commandes de test, avec une installation rapide dans kind : [Tester Grafana](#tester-grafana).

### 18. Scanner Harness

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

### 19. Scanner Jenkins

Analyse **statique** : aucun accès au serveur Jenkins, aucun identifiant requis. Les pipelines Groovy sont lues ligne par ligne (commentaires ignorés), la configuration est lue depuis Jenkins Configuration as Code.

Fichiers analysés (`--path`, parcours récursif) :
- **pipelines** : `Jenkinsfile*`, `*.jenkinsfile`, `*.groovy` (bibliothèques partagées `vars/`, `src/`) ;
- **configuration** : YAML Jenkins Configuration as Code (clé `jenkins:`), values du chart Helm `jenkins` (`controller.adminPassword`, `controller.installPlugins`, `controller.JCasC.configScripts`...) ;
- **plugins** : `plugins.txt` ;
- **version** : image `jenkins/jenkins:<tag>` dans un `FROM` de Dockerfile ou un `image:` YAML (docker-compose, manifests, values Helm).

Ce qui est contrôlé :
- **pipelines** : secret de `withCredentials` / `credentials()` interpolé par Groovy dans `sh "...${TOKEN}..."` (le secret passe en clair dans la ligne de commande), `${env.CHANGE_TITLE}` / `CHANGE_BRANCH` / `CHANGE_AUTHOR` (PR) ou `BRANCH_NAME` dans une commande, `${params.X}` dans une commande, `evaluate` / `GroovyShell`, `Jenkins.instance` / `rawBuild` ;
- **secrets** : mot de passe ou jeton en clair (bloc `environment`, `def password = "..."`, `withEnv`, JCasC, `controller.adminPassword`), clé privée, secret affiché par `echo`, `env` / `printenv`, fichier sensible dans `archiveArtifacts` ;
- **agents** : `agent { label 'built-in' }` / `node('master')` (HIGH), `agent any` (LOW), `--privileged` / `docker.sock`, `curl | sh`, `curl -k`, analyse de sécurité suivie de `|| true` ;
- **dépendances** : `@Library('lib@main')` sur une branche ou `library(retriever: ...)`, image d'agent non épinglée, `@Grab`, plugin sans version ;
- **configuration (JCasC)** : `authorizationStrategy: unsecured` ou `loggedInUsersCanDoAnything` (CRITICAL), droits de `anonymous` / `authenticated` (Administer : CRITICAL), `allowsSignup: true`, `numExecutors > 0` sur le contrôleur, `remotingSecurity.enabled: false`, Job DSL sans `useScriptSecurity`, signatures dangereuses approuvées (`Runtime exec`, `Jenkins getInstance`...), `markupFormatter: rawHtml`, URL en HTTP ;
- **versions** : CVE-2024-23897 (lecture de fichiers via la CLI, avant 2.442 / LTS 2.426.3) et CVE-2024-43044 (avant 2.471 / LTS 2.452.4 / 2.462.1), version ancienne (< 2.528), tag non figé (`lts`, `latest`).

Les valeurs `${VAR}` de JCasC et les secrets chiffrés par Jenkins (`{AQAAAB...}`) ne sont pas signalés.

**Exemptions** : un commentaire `// guard:ignore JNK-A01,JNK-D02` (ou `# guard:ignore ...` en YAML) sur la ligne concernée ou la ligne au-dessus ignore ces contrôles (à justifier).

| Objectif | Commande |
|----------|----------|
| Dépôt courant (Jenkinsfile, JCasC, plugins) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 jenkins --path /src` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 jenkins --path /src --fail-on HIGH` |
| Rapport JSON | `docker run --rm -v ${PWD}:/src -v ${PWD}:/out guard:1.0 jenkins --path /src --json /out/rapport-jenkins.json` |
| Liste des contrôles | `docker run --rm guard:1.0 jenkins --list-checks` |

Commandes de test avec un dépôt volontairement vulnérable : [Tester Jenkins](#tester-jenkins).

### 20. Scanner Loki

Audite **Grafana Loki**, le stockage des logs. Deux sources, analysées séparément ou ensemble :
- **Fichiers** (`--path`) : `values` Helm, HelmRelease Flux, Application Argo CD, ConfigMaps et manifests, configuration Loki. Aucun cluster requis.
- **Cluster** : installation en place, reconnue par son image (`grafana/loki`).

Ce qui est contrôlé :
- **versions** : CVE-2021-36156, version qui ne reçoit plus de correctifs, image non épinglée ; la version est déduite de celle du chart si aucun tag n'est indiqué ;
- **accès** : Loki sans authentification, API de suppression et des règles ouvertes, NetworkPolicy absente ;
- **exposition** : LoadBalancer, NodePort ou Ingress sans authentification (CRITICAL si `auth_enabled: false`), TLS absent ;
- **droits** : lecture de tous les Secrets du cluster (droit donné par défaut par le chart), conteneur root ou privilégié ;
- **secrets** : identifiants en clair (S3, gateway), clé privée, MinIO intégré avec les identifiants par défaut ;
- **conservation** : logs sur un volume temporaire (`emptyDir`), rétention absente, stockage objet en HTTP, schéma de test.

`auth_enabled: true` active seulement la séparation par tenant (en-tête `X-Scope-OrgID`) : Loki n'authentifie jamais lui-même, il faut un proxy devant.

**Droits nécessaires** (lecture seule) : `deployments`, `statefulsets`, `daemonsets`, `services`, `ingresses`, `networkpolicies`, `configmaps`, `clusterroles`, `clusterrolebindings`. Les Secrets ne sont jamais lus ; si la configuration de Loki s'y trouve, `LOK-I02` (INFO) le signale.

**Exemptions** : un commentaire `# guard:ignore LOK-A01,LOK-K02` vaut pour tout le fichier ; annotation `guard/ignore` sur un objet Kubernetes.

| Objectif | Commande |
|----------|----------|
| Configuration versionnée (CI, sans cluster) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 loki --path /src --skip-cluster` |
| Loki du contexte courant | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 loki` |
| Cluster précis + fichiers | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config -v ${PWD}:/src:ro guard:1.0 loki --context mon-cluster --path /src` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 loki --path /src --skip-cluster --fail-on HIGH` |
| Liste des contrôles | `docker run --rm guard:1.0 loki --list-checks` |

Commandes de test, avec une installation rapide dans kind : [Tester Loki](#tester-loki).

### 21. Scanner Prometheus

Audite **Prometheus** (métriques), **Alertmanager** (alertes) et les composants installés avec eux (opérateur, Pushgateway, kube-state-metrics, node-exporter). Deux sources, analysées séparément ou ensemble :
- **Fichiers** (`--path`) : `values` des charts `kube-prometheus-stack` et `prometheus`, HelmRelease Flux, Application Argo CD, `prometheus.yml`, `alertmanager.yml`, ressources de l'opérateur (`Prometheus`, `Alertmanager`, `ServiceMonitor`...), manifests. Aucun cluster requis.
- **Cluster** : installation en place, reconnue par ses images.

Ce qui est contrôlé :
- **versions** : CVE-2026-42154, CVE-2026-42151 et CVE-2022-46146 (Prometheus), GHSA-w5g2-x24w-p3fq et CVE-2023-40577 (Alertmanager), version qui ne reçoit plus de correctifs, image non épinglée ; la version est déduite de celle du chart si aucun tag n'est indiqué ;
- **accès** : absence d'authentification et de NetworkPolicy, API d'administration, API lifecycle, réception de métriques ouverte ;
- **exposition** : LoadBalancer, NodePort, Ingress ou HTTPRoute sans authentification (CRITICAL si l'API d'administration est ouverte), TLS absent ;
- **droits** : lecture de tous les Secrets du cluster, `nodes/proxy`, conteneur root ou privilégié ;
- **secrets** : identifiants en clair (scrape, remote_write, SMTP, Slack, PagerDuty), clé privée ;
- **échanges** : TLS non vérifié, envoi en HTTP, e-mails sans TLS, fichiers de Prometheus lisibles par un ServiceMonitor ;
- **continuité** : métriques ou silences sur un volume temporaire, alertes sans destinataire.

Une authentification est reconnue si elle passe par un proxy en sidecar (oauth2-proxy, kube-rbac-proxy...), `--web.config.file`, `listenLocal: true` ou les annotations de l'Ingress (`auth-url`, `auth-type`, middlewares Traefik).

**Droits nécessaires** (lecture seule) : `deployments`, `statefulsets`, `daemonsets`, `services`, `ingresses`, `networkpolicies`, `configmaps`, `clusterroles`, `clusterrolebindings`, et si elles existent `prometheuses`, `alertmanagers`, `servicemonitors`, `podmonitors`, `httproutes`. Les Secrets ne sont jamais lus ; si la configuration d'Alertmanager s'y trouve (cas de l'opérateur), `PRM-I02` (INFO) le signale. Les namespaces `openshift-*` sont ignorés, sauf avec `--include-system`.

**Exemptions** : un commentaire `# guard:ignore PRM-A01,PRM-K01` vaut pour tout le fichier ; annotation `guard/ignore` sur un objet Kubernetes.

| Objectif | Commande |
|----------|----------|
| Configuration versionnée (CI, sans cluster) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 prometheus --path /src --skip-cluster` |
| Prometheus du contexte courant | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 prometheus` |
| Cluster précis + fichiers | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config -v ${PWD}:/src:ro guard:1.0 prometheus --context mon-cluster --path /src` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 prometheus --path /src --skip-cluster --fail-on HIGH` |
| Liste des contrôles | `docker run --rm guard:1.0 prometheus --list-checks` |

Commandes de test, avec une installation rapide dans kind : [Tester Prometheus](#tester-prometheus).

### 22. Scanner Spinnaker

Deux sources, analysées séparément ou ensemble :
- **Fichiers** (`--path`) : configuration Halyard (`.hal/config`), profils `*-local.yml` (gate, clouddriver, orca...), dépôt Kustomize (`spinnaker-kustomize`), `SpinnakerService` (opérateur), manifests, pipelines JSON / YAML et `dinghyfile`. Aucun cluster requis.
- **Installation dans le cluster** (détectée via les images des Deployments) : versions, Services, Ingresses, ConfigMaps, ClusterRoleBindings.

Ce qui est contrôlé :
- **versions** : avis de sécurité officiels (CVE-2021-43832, CVE-2025-61916, CVE-2026-25534, CVE-2026-32604, CVE-2026-32613, CVE-2026-44795, CVE-2026-55175, GHSA-95wp-cx4q-h5gf...), version non maintenue, image non épinglée (`master-latest-unvalidated`) ;
- **accès** : aucune authentification, Fiat désactivé, comptes cloud sans `permissions`, OAuth Google / GitHub sans `userInfoRequirements` ;
- **exposition** : Gate / Deck en LoadBalancer ou NodePort, service interne (Clouddriver, Orca, Front50...) exposé, TLS absent, CORS ouvert ;
- **droits** : compte de service `cluster-admin`, compte Kubernetes sans limite de namespaces ;
- **secrets** : en clair dans la configuration ou les pipelines, clé privée ; les références `encrypted:`, `encryptedFile:` et `${VARIABLE}` sont acceptées ;
- **pipelines** : expression `${parameters...}` / `${trigger...}` insérée dans un script, production sans Manual Judgment, webhook sans `payloadConstraints`, déclencheur Docker sans filtre de tag, webhook en HTTP ; les manifests inclus dans les étapes passent aussi les contrôles `K8S-*` ;
- **configuration** : registre ou CI en HTTP, Redis sans mot de passe, protection SSRF désactivée, actuator exposé, Halyard (déprécié).

Les Secrets ne sont jamais lus. Si la configuration de Gate vient d'un Secret, l'authentification ne peut pas être vérifiée : `SPN-I02` (INFO) le signale au lieu d'une fausse alerte.

**Droits nécessaires** (lecture seule) : `deployments`, `services`, `ingresses`, `configmaps`, `clusterrolebindings`, `spinnakerservices` (groupe `spinnaker.io`, si l'opérateur est utilisé).

**Exemptions** : un commentaire `# guard:ignore SPN-P02,SPN-A03` dans un fichier YAML, ou `guard:ignore SPN-P02` dans la description d'un pipeline JSON, vaut pour tout le fichier ; annotation `guard/ignore` sur un objet Kubernetes.

| Objectif | Commande |
|----------|----------|
| Configuration et pipelines (CI, sans cluster) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 spinnaker --path /src --skip-cluster` |
| Installation Spinnaker du contexte courant | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config guard:1.0 spinnaker` |
| Cluster précis + fichiers | `docker run --rm -v ${HOME}\.kube:/kube:ro -e KUBECONFIG=/kube/config -v ${PWD}:/src:ro guard:1.0 spinnaker --context mon-cluster --path /src` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 spinnaker --path /src --skip-cluster --fail-on HIGH` |
| Liste des contrôles | `docker run --rm guard:1.0 spinnaker --list-checks` |

Commandes de test : [Tester Spinnaker](#tester-spinnaker). L'alias `spin` est accepté.

### 23. Scanner Travis CI

Analyse **statique** des configurations Travis CI : aucun accès à Travis CI, aucun jeton requis.

Fichiers analysés (`--path`, parcours récursif) : `.travis.yml` et les YAML du dossier `.travis/` (configurations importées localement).

Contrôles (18, préfixe `TRV-`) :
- **déclencheurs et injection** : donnée contrôlée par l'auteur d'un commit ou d'une PR (`$TRAVIS_COMMIT_MESSAGE`, `$TRAVIS_PULL_REQUEST_BRANCH`...) passée à `eval` ou `sh -c` (HIGH ; MEDIUM pour `$TRAVIS_BRANCH` / `$TRAVIS_TAG`), déploiement depuis toutes les branches (`on: all_branches: true`) ;
- **secrets** : secret en clair (`env`, `deploy`, `addons`, `notifications` Slack, ligne de commande) au lieu d'une valeur chiffrée `secure:`, clé privée (CRITICAL), secret ou environnement complet affiché, fichier sensible publié (`addons.artifacts`, `deploy.local_dir` / `file`), jeton inséré dans une URL git (`https://$GH_TOKEN@github.com/...`) ;
- **dépendances** : configuration partagée importée (`import:`) sans `@ref` ou sur une branche, paquets téléchargés en HTTP (sources apt, `--index-url http://`, registre npm), distribution en fin de vie (`dist: precise / trusty / xenial / bionic`), fournisseur de déploiement `edge: true` ;
- **exécution** : `curl | sh`, TLS désactivé, `--privileged` / `docker.sock`, analyse de sécurité dans `allow_failures` ou suivie de `|| true`, webhook en HTTP, YAML invalide ;
- **pipeline** : aucune analyse de sécurité (addon SonarCloud, Snyk, gitleaks, trivy, semgrep, guard...).

Les valeurs chiffrées (`secure: "..."`) et les références (`$GITHUB_TOKEN`) ne sont jamais signalées comme des secrets ; une valeur d'exemple (`changeme`, `example`...) est signalée en LOW. Une variable de Travis simplement utilisée dans une commande (`git checkout "$TRAVIS_BRANCH"`) n'est pas signalée : seul son passage à `eval` / `sh -c` permet une injection.

**Exemptions** : un commentaire `# guard:ignore TRV-D03,TRV-R04` sur la ligne concernée ou la ligne au-dessus ignore ces contrôles (à justifier).

| Objectif | Commande |
|----------|----------|
| Configuration du dépôt courant | `docker run --rm -v ${PWD}:/src:ro guard:1.0 travis-ci --path /src` |
| CI : échec si HIGH ou plus | `docker run --rm -v ${PWD}:/src:ro guard:1.0 travis-ci --path /src --fail-on HIGH` |
| Rapport JSON | `docker run --rm -v ${PWD}:/src -v ${PWD}:/out guard:1.0 travis-ci --path /src --json /out/rapport-trv.json` |
| Liste des contrôles | `docker run --rm guard:1.0 travis-ci --list-checks` |

Exemple d'étape dans `.travis.yml` (service Docker activé) :

```yaml
services:
  - docker
script:
  - docker run --rm -v "$TRAVIS_BUILD_DIR":/src:ro guard:1.0 travis-ci --path /src --fail-on HIGH
```

Commandes de test avec une configuration volontairement vulnérable : [Tester Travis CI](#tester-travis-ci).

Les alias `travis` et `trv` sont acceptés (`guard:1.0 travis --path /src`).

### 24. Rapports, sévérités et codes retour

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
| `3` | Licence absente, invalide, expirée ou hors périmètre ([édition sous licence](#édition-sous-licence-production) uniquement) |

Exemple de job CI (bloquant à partir de HIGH) :

```bash
docker run --rm -v "$PWD":/src:ro guard:1.0 all --path /src --files-only --fail-on HIGH
```

### 25. Tester en local avec kind (WSL / Linux)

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

#### Tester Alloy

`values` volontairement vulnérables, sans cluster :

```bash
mkdir -p /tmp/alloy-demo
cat > /tmp/alloy-demo/values.yaml <<'EOF'
# Chart alloy
image: {tag: v1.7.5}
service: {type: NodePort}
controller:
  volumes:
    extra: [{name: docker, hostPath: {path: /var/run/docker.sock}}]
alloy:
  listenAddr: 0.0.0.0
  stabilityLevel: experimental
  securityContext: {privileged: true, runAsUser: 0}
  configMap:
    content: |-
      livedebugging { enabled = true }
      remotecfg { url = "http://config.exemple.fr" }
      prometheus.operator.servicemonitors "tous" {
        forward_to = [prometheus.remote_write.metriques.receiver]
      }
      loki.source.api "entree" {
        http { listen_address = "0.0.0.0" }
        forward_to = [loki.write.logs.receiver]
      }
      loki.write "logs" {
        endpoint {
          url = "http://loki.exemple.fr/loki/api/v1/push"
          basic_auth {
            username = "alloy"
            password = "P4ssLoki2026"
          }
        }
      }
      prometheus.remote_write "metriques" {
        endpoint {
          url = "https://metriques.exemple.fr/api/v1/push"
          tls_config { insecure_skip_verify = true }
        }
      }
EOF

docker run --rm -v /tmp/alloy-demo:/src:ro guard:1.0 alloy --path /src --skip-cluster
docker run --rm -v /tmp/alloy-demo:/src:ro guard:1.0 alloy --path /src --skip-cluster --fail-on HIGH; echo "code=$?"
```

Résultat attendu (1 CRITICAL, 4 HIGH, 7 MEDIUM, 3 LOW) : `ALY-E01` interface exposée avec débogage en direct (CRITICAL), `ALY-R04` socket Docker, `ALY-S01` mot de passe en clair, `ALY-C03` configuration distante en HTTP, `ALY-V01` version vulnérable (HIGH) ; dernière commande : `code=1`.

Vraie installation dans kind, supprimée après le test (`helm` vient de l'image guard) :

```bash
# helm et kubectl de l'image guard, branchés sur le cluster kind
H="docker run --rm -i --network kind $KUBE -e HOME=/tmp --entrypoint sh guard:1.0"

# 1. Installer
$H <<'EOF'
helm repo add grafana https://grafana.github.io/helm-charts
helm install alloy grafana/alloy --version 0.12.6 -n guard-alloy --create-namespace --wait --timeout 5m --skip-crds -f - <<'YAML'
crds: {create: false}
service: {type: NodePort}
alloy:
  stabilityLevel: experimental
  configMap:
    content: |-
      livedebugging { enabled = true }
      discovery.kubernetes "pods" { role = "pod" }
      loki.source.kubernetes "pods" {
        targets    = discovery.kubernetes.pods.targets
        forward_to = [loki.write.logs.receiver]
      }
      loki.write "logs" {
        endpoint {
          url = "http://loki.logs.svc:3100/loki/api/v1/push"
          basic_auth {
            username = "alloy"
            password = "P4ssLoki2026"
          }
        }
      }
YAML
EOF

# 2. Scanner
docker run --rm --network kind $KUBE guard:1.0 alloy

# 3. Désinstaller
$H -c 'helm uninstall alloy -n guard-alloy'
$K delete namespace guard-alloy
```

Résultat attendu : 1 CRITICAL, 3 HIGH, 3 MEDIUM, 5 LOW : `ALY-E01` interface exposée avec débogage en direct (CRITICAL), `ALY-R01` lecture de tous les Secrets et `ALY-R02` `nodes/proxy` (droits par défaut du chart), `ALY-S01` mot de passe en clair dans la ConfigMap (HIGH).

#### Tester Ansible

Pas besoin d'hôte ni de cluster : on écrit un petit projet volontairement vulnérable dans `/tmp/ansible-demo`.

```bash
mkdir -p /tmp/ansible-demo/group_vars/all /tmp/ansible-demo/inventory && cd /tmp/ansible-demo

cat > ansible.cfg <<'EOF'
[defaults]
inventory = inventory/hosts
host_key_checking = False
vault_password_file = .vault_pass
EOF
echo "MotDePasseVault" > .vault_pass

cat > inventory/hosts <<'EOF'
[web]
web1 ansible_host=10.0.0.1 ansible_user=root ansible_password=Root123!
EOF

cat > group_vars/all/vault.yml <<'EOF'
db_password: "P@ssw0rd2024"
EOF

cat > site.yml <<'EOF'
- name: Déployer
  hosts: web
  tasks:
    - name: Installer docker
      shell: curl -fsSL https://get.docker.com | sh

    - name: Télécharger un outil
      get_url:
        url: http://downloads.example.com/tool.tar.gz
        dest: /opt/tool.tar.gz
        mode: "0777"
        validate_certs: false

    - name: sudo sans mot de passe
      lineinfile:
        path: /etc/sudoers.d/deploy
        line: "deploy ALL=(ALL) NOPASSWD: ALL"
        create: true

    - name: Créer l'utilisateur de la base
      mysql_user:
        name: app
        password: "{{ db_password }}"
EOF

docker run --rm -v /tmp/ansible-demo:/src:ro guard:1.0 ansible --path /src
docker run --rm -v /tmp/ansible-demo:/src:ro guard:1.0 ansible --path /src --fail-on HIGH; echo "code=$?"

cd - && rm -rf /tmp/ansible-demo
```

Résultat attendu : `ANS-C02` mot de passe Vault dans le dépôt (CRITICAL, fichier et `ansible.cfg`), `ANS-C01` `host_key_checking = False` (HIGH), `ANS-S01` `ansible_password` en clair (HIGH), `ANS-S02` / `ANS-S05` `db_password` dans un `vault.yml` non chiffré (HIGH), `ANS-T01` `curl | sh` (HIGH), `ANS-T06` mode 0777 (HIGH), `ANS-T07` `NOPASSWD: ALL` (HIGH), `ANS-T02` / `ANS-T03` TLS désactivé et HTTP (MEDIUM), `ANS-S06` mot de passe sans `no_log` (MEDIUM), puis `ANS-T04` sans checksum et `ANS-I01` connexion root (LOW) ; `code=1` avec `--fail-on HIGH`.

#### Tester Azure Pipelines

Pas besoin d'organisation Azure DevOps : on écrit une pipeline volontairement vulnérable dans `/tmp/azp-demo`.

```bash
mkdir -p /tmp/azp-demo
cat > /tmp/azp-demo/azure-pipelines.yml <<'EOF'
trigger: [main]
pr: [main]

resources:
  repositories:
    - repository: templates
      type: github
      name: mon-org/pipeline-templates
      endpoint: github-conn
      ref: refs/heads/main

variables:
  API_TOKEN: "a1b2c3d4e5f6g7h8"

pool:
  name: agents-internes

jobs:
  - job: build
    container: node:latest
    steps:
      - checkout: self
        persistCredentials: true
      - script: |
          echo "Commit : $(Build.SourceVersionMessage)"
          curl -sSL https://get.example.com/install.sh | bash
          curl -k https://registry.interne/api/ping
      - task: PublishPipelineArtifact@1
        inputs:
          targetPath: infra/terraform.tfstate
          artifact: etat
  - deployment: prod
    environment: production
    strategy:
      runOnce:
        deploy:
          steps:
            - script: kubectl apply -f k8s/
EOF

docker run --rm -v /tmp/azp-demo:/src:ro guard:1.0 azure-pipelines --path /src
docker run --rm -v /tmp/azp-demo:/src:ro guard:1.0 azp --path /src --fail-on HIGH; echo "code=$?"

rm -rf /tmp/azp-demo
```

Résultat attendu (3 HIGH, 6 MEDIUM, 2 LOW) : `AZP-T01` `$(Build.SourceVersionMessage)` dans le script, `AZP-S01` `API_TOKEN` en clair et `AZP-R02` `curl | bash` (HIGH) ; `AZP-T03` déploiement `production` sans condition de branche, `AZP-S04` `terraform.tfstate` publié en artefact, `AZP-D01` modèles sur `refs/heads/main`, `AZP-D02` `node:latest`, `AZP-R01` agent auto-hébergé avec `pr:` et `AZP-R03` `curl -k` (MEDIUM) ; `AZP-P01` `persistCredentials` et `AZP-C01` aucune analyse de sécurité (LOW) ; `code=1` avec `--fail-on HIGH`.

#### Tester CircleCI

Pas besoin de compte CircleCI : on écrit une configuration volontairement vulnérable dans `/tmp/cci-demo`.

```bash
mkdir -p /tmp/cci-demo/.circleci
cat > /tmp/cci-demo/.circleci/config.yml <<'EOF'
version: 2.1

orbs:
  node: circleci/node@volatile

jobs:
  build:
    docker:
      - image: node:latest
        environment:
          API_TOKEN: "a1b2c3d4e5f6g7h8"
    steps:
      - checkout
      - add_ssh_keys
      - run: |
          echo "Branche : << pipeline.git.branch >>"
          echo "<< pipeline.trigger_parameters.github_app.commit_message >>"
          curl -sSL https://get.example.com/install.sh | bash
          curl -k https://registry.interne/api/ping
      - store_artifacts:
          path: infra/terraform.tfstate
  deploy-prod:
    docker:
      - image: cimg/base:2024.02
    steps:
      - run: ./deploy.sh

workflows:
  main:
    jobs:
      - build
      - deploy-prod:
          requires: [build]
          context: aws-prod
EOF

docker run --rm -v /tmp/cci-demo:/src:ro guard:1.0 circleci --path /src
docker run --rm -v /tmp/cci-demo:/src:ro guard:1.0 cci --path /src --fail-on HIGH; echo "code=$?"

rm -rf /tmp/cci-demo
```

Résultat attendu (3 HIGH, 6 MEDIUM, 2 LOW) : `CCI-T01` message de commit inséré par `<< >>`, `CCI-S01` `API_TOKEN` en clair et `CCI-R02` `curl | bash` (HIGH) ; `CCI-T01` `<< pipeline.git.branch >>`, `CCI-T03` `deploy-prod` sans filtre de branche ni approbation, `CCI-S04` `terraform.tfstate` en artefact, `CCI-D01` orb `@volatile`, `CCI-D02` `node:latest` et `CCI-R03` `curl -k` (MEDIUM) ; `CCI-P01` `add_ssh_keys` sans empreinte et `CCI-C01` aucune analyse de sécurité (LOW) ; `code=1` avec `--fail-on HIGH`.

#### Tester Elastic

Configuration volontairement vulnérable, sans cluster :

```bash
mkdir -p /tmp/elastic-demo
cat > /tmp/elastic-demo/elasticsearch.yaml <<'EOF'
# Chart elasticsearch d'Elastic
imageTag: 8.5.1
replicas: 1
createCert: false
protocol: http
esConfig:
  elasticsearch.yml: |
    xpack.security.enabled: false
    http.cors.enabled: true
    http.cors.allow-origin: "*"
persistence: {enabled: false}
service: {type: LoadBalancer}
EOF
cat > /tmp/elastic-demo/kibana.yaml <<'EOF'
# Chart kibana d'Elastic
imageTag: 8.5.1
elasticsearchHosts: http://elasticsearch-master:9200
kibanaConfig:
  kibana.yml: |
    elasticsearch.username: kibana_system
    elasticsearch.password: changeme
ingress:
  enabled: true
  hosts: [{host: kibana.exemple.fr, paths: [{path: /}]}]
EOF
cat > /tmp/elastic-demo/logstash.conf <<'EOF'
input {
  beats { port => 5044 }
}
output {
  elasticsearch {
    hosts => ["https://elastic.exemple.fr:9200"]
    user => "elastic"
    password => "P4ssElastic2026"
    ssl_verification_mode => "none"
  }
}
EOF

docker run --rm -v /tmp/elastic-demo:/src:ro guard:1.0 elastic --path /src --skip-cluster
docker run --rm -v /tmp/elastic-demo:/src:ro guard:1.0 elastic --path /src --skip-cluster --fail-on HIGH; echo "code=$?"
```

Résultat attendu (1 CRITICAL, 6 HIGH, 10 MEDIUM, 3 LOW) : `ELK-E01` Elasticsearch exposé sans authentification (CRITICAL), `ELK-A01` sécurité désactivée, `ELK-S01` mot de passe en clair, `ELK-S03` mot de passe par défaut, `ELK-V01`, `ELK-V02` et `ELK-V04` versions vulnérables (HIGH) ; dernière commande : `code=1`.

Vraie installation dans kind, supprimée après le test (`helm` vient de l'image guard ; prévoir 3 Go de mémoire libre et 2 Go d'images) :

```bash
# helm et kubectl de l'image guard, branchés sur le cluster kind
H="docker run --rm -i --network kind $KUBE -e HOME=/tmp --entrypoint sh guard:1.0"

# 1. Installer Elasticsearch (chart d'Elastic), puis Kibana
$H <<'EOF'
helm repo add elastic https://helm.elastic.co
helm install es elastic/elasticsearch --version 8.5.1 -n guard-elastic --create-namespace --wait --timeout 9m -f - <<'YAML'
replicas: 1
createCert: false
protocol: http
esJavaOpts: "-Xms512m -Xmx512m"
resources: {requests: {cpu: 100m, memory: 1Gi}, limits: {cpu: "2", memory: 1536Mi}}
clusterHealthCheckParams: "wait_for_status=yellow&timeout=1s"
sysctlInitContainer: {enabled: false}
persistence: {enabled: false}
service: {type: NodePort}
esConfig:
  elasticsearch.yml: |
    xpack.security.enabled: false
    node.store.allow_mmap: false
YAML
EOF
$K apply -n guard-elastic -f - <<'EOF'
apiVersion: apps/v1
kind: Deployment
metadata: {name: kibana}
spec:
  selector: {matchLabels: {app: kibana}}
  template:
    metadata: {labels: {app: kibana}}
    spec:
      containers:
      - name: kibana
        image: docker.elastic.co/kibana/kibana:8.5.1
        env: [{name: ELASTICSEARCH_HOSTS, value: "http://elasticsearch-master:9200"}]
        readinessProbe: {httpGet: {path: /api/status, port: 5601}, periodSeconds: 5}
---
apiVersion: v1
kind: Service
metadata: {name: kibana}
spec: {type: NodePort, selector: {app: kibana}, ports: [{port: 5601}]}
EOF
$K -n guard-elastic rollout status deployment/kibana --timeout=8m

# 2. Scanner
docker run --rm --network kind $KUBE guard:1.0 elastic

# 3. Désinstaller
$H -c 'helm uninstall es -n guard-elastic'
$K delete namespace guard-elastic
```

Résultat attendu (2 CRITICAL, 4 HIGH, 6 MEDIUM, 3 LOW) : `ELK-E01` Elasticsearch et `ELK-E02` Kibana exposés sans authentification (CRITICAL), `ELK-A01` sécurité désactivée, `ELK-V01`, `ELK-V02` et `ELK-V04` versions vulnérables (HIGH).

#### Tester Flux CD

**1. Dépôt GitOps, sans cluster** : on écrit un dépôt volontairement vulnérable dans `/tmp/flux-demo`.

```bash
mkdir -p /tmp/flux-demo
cat > /tmp/flux-demo/apps.yaml <<'EOF'
apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata:
  name: equipe-a
  namespace: equipe-a
spec:
  interval: 5m
  url: http://git.interne/equipe-a/app.git
  ref:
    branch: main
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata:
  name: equipe-a
  namespace: equipe-a
spec:
  interval: 10m
  path: ./deploy
  prune: true
  targetNamespace: kube-system
  sourceRef:
    kind: GitRepository
    name: equipe-a
---
apiVersion: source.toolkit.fluxcd.io/v1
kind: HelmRepository
metadata:
  name: bitnami
  namespace: equipe-a
spec:
  interval: 1h
  url: https://charts.bitnami.com/bitnami
  passCredentials: true
---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: redis
  namespace: equipe-a
spec:
  interval: 10m
  chart:
    spec:
      chart: redis
      sourceRef:
        kind: HelmRepository
        name: bitnami
  values:
    auth:
      password: R3disPwd2024
---
apiVersion: notification.toolkit.fluxcd.io/v1beta3
kind: Provider
metadata:
  name: slack
  namespace: equipe-a
spec:
  type: slack
  address: https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXXXXXX
---
apiVersion: v1
kind: Secret
metadata:
  name: registry-auth
  namespace: equipe-a
stringData:
  password: Regist3ryPwd
EOF

docker run --rm -v /tmp/flux-demo:/src:ro guard:1.0 fluxcd --path /src --skip-cluster
docker run --rm -v /tmp/flux-demo:/src:ro guard:1.0 flux --path /src --skip-cluster --fail-on HIGH; echo "code=$?"
```

Résultat attendu (3 HIGH, 5 MEDIUM, 1 LOW) : `FLX-S01` mot de passe dans les `values`, `FLX-S02` Secret non chiffré et `FLX-S04` URL Slack en clair (HIGH) ; `FLX-R01` dépôt en HTTP, `FLX-R03` `passCredentials`, `FLX-K01` Kustomization d'équipe sans compte de service, `FLX-K02` déploiement dans `kube-system` et `FLX-D01` chart sans version (MEDIUM) ; `FLX-R02` branche suivie sans vérification de signature (LOW) ; `code=1` avec `--fail-on HIGH`.

**2. Installation Flux dans kind** (cluster de la section précédente) :

```bash
# Installer Flux (manifeste officiel, sans la CLI flux)
$K apply -f https://github.com/fluxcd/flux2/releases/latest/download/install.yaml
$K -n flux-system rollout status deploy/kustomize-controller --timeout=300s

# Installation par défaut
docker run --rm --network kind $KUBE guard:1.0 fluxcd

# Appliquer les objets du dépôt de démonstration, puis relancer
$K create namespace equipe-a
$K apply -f /tmp/flux-demo/apps.yaml
$K -n flux-system patch svc webhook-receiver -p '{"spec":{"type":"NodePort"}}'
docker run --rm --network kind $KUBE guard:1.0 fluxcd

$K delete namespace equipe-a
$K delete -f https://github.com/fluxcd/flux2/releases/latest/download/install.yaml
rm -rf /tmp/flux-demo
```

Résultat attendu :
- installation par défaut : `FLX-V03` version de Flux (INFO), `FLX-C01` verrouillage multi-locataires absent (LOW) ;
- après application, en plus : les contrôles des objets (`FLX-R01`, `FLX-R03`, `FLX-K01`, `FLX-K02`, `FLX-S01`, `FLX-S04`, `FLX-D01`...), `FLX-K06` sources en échec (le dépôt `git.interne` n'existe pas) et `FLX-C03` `webhook-receiver` en NodePort (MEDIUM). `FLX-S02` n'apparaît pas : les Secrets du cluster ne sont pas lus.

#### Tester GitHub Actions

Pas besoin de GitHub : on écrit un workflow volontairement vulnérable dans `/tmp/gha-demo`.

```bash
mkdir -p /tmp/gha-demo/.github/workflows && cat > /tmp/gha-demo/.github/workflows/pr.yml <<'EOF'
name: PR
on:
  pull_request_target:
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    container: node:latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: some-org/deploy-action@main
      - name: Afficher le titre
        run: echo "${{ github.event.pull_request.title }}"
      - name: Installer
        run: curl -sSL https://get.example.com/install.sh | bash
        env:
          API_TOKEN: tok-1234567890
EOF

docker run --rm -v /tmp/gha-demo:/src:ro guard:1.0 github-actions --path /src
docker run --rm -v /tmp/gha-demo:/src:ro guard:1.0 github-actions --path /src --fail-on HIGH; echo "code=$?"

rm -rf /tmp/gha-demo
```

Résultat attendu : `GHA-T01` checkout du code de la PR dans `pull_request_target` (CRITICAL), `GHA-T03` injection du titre de la PR (HIGH), `GHA-D01` action sur `@main` (HIGH), `GHA-R02` `curl | bash` (HIGH), `GHA-S01` jeton en clair (HIGH), `GHA-P01` `write-all` (MEDIUM), `GHA-D02` `node:latest` (MEDIUM), puis `GHA-T02`, `GHA-P03`, `GHA-D01` sur `actions/checkout@v4` et `GHA-D03` Dependabot (LOW), soit `CRITICAL: 1  HIGH: 4  MEDIUM: 2  LOW: 4` ; `code=1` avec `--fail-on HIGH`.

#### Tester GitLab CI

Pas besoin de GitLab : on écrit une pipeline volontairement vulnérable dans `/tmp/glc-demo`.

```bash
mkdir -p /tmp/glc-demo && cat > /tmp/glc-demo/.gitlab-ci.yml <<'EOF'
include:
  - remote: "https://raw.example.com/ci/common.yml"
  - project: "acme/ci-templates"
    ref: main
    file: "/deploy.yml"

variables:
  CI_DEBUG_TRACE: "true"
  DB_PASSWORD: "Sup3rS3cret!"

image: node:latest

build:
  stage: build
  services:
    - docker:dind
  script:
    - eval "echo $CI_COMMIT_MESSAGE"
    - curl -sSL https://get.example.com/install.sh | bash
    - docker build -t app .
  artifacts:
    paths: [.env]

deploy_prod:
  stage: deploy
  environment: production
  script:
    - ./deploy.sh
EOF

docker run --rm -v /tmp/glc-demo:/src:ro guard:1.0 gitlab-ci --path /src
docker run --rm -v /tmp/glc-demo:/src:ro guard:1.0 glc --path /src --fail-on HIGH; echo "code=$?"

rm -rf /tmp/glc-demo
```

Résultat attendu : `GLC-T01` `eval` du message de commit (HIGH), `GLC-S04` `CI_DEBUG_TRACE` (HIGH), `GLC-S01` mot de passe en clair (HIGH), `GLC-R02` `curl | bash` (HIGH), `GLC-T03` déploiement en production non restreint (MEDIUM), `GLC-S05` `.env` en artefact (MEDIUM), `GLC-D01` include distant sans intégrité, `GLC-D02` projet inclus sur `main`, `GLC-D03` `node:latest`, `GLC-R01` Docker-in-Docker (MEDIUM), puis `GLC-D03` `docker:dind` et `GLC-C01` aucune analyse de sécurité (LOW), soit `CRITICAL: 0  HIGH: 4  MEDIUM: 6  LOW: 2` ; `code=1` avec `--fail-on HIGH`.

#### Tester Grafana

`values` volontairement vulnérables, sans cluster :

```bash
mkdir -p /tmp/grafana-demo
cat > /tmp/grafana-demo/values.yaml <<'EOF'
# Chart grafana
image: {repository: grafana/grafana, tag: 11.6.1}
adminPassword: admin
service: {type: NodePort}
plugins: [grafana-clock-panel]
sidecar: {dashboards: {enabled: true}}
grafana.ini:
  auth.anonymous: {enabled: true, org_role: Viewer}
  auth.github: {enabled: true, client_id: abc, client_secret: G1tHubS3cret2026}
  security: {allow_embedding: true}
  panels: {disable_sanitize_html: true}
  users: {allow_sign_up: true, auto_assign_org_role: Editor}
datasources:
  datasources.yaml:
    apiVersion: 1
    datasources:
      - {name: Loki, type: loki, url: "http://loki-gateway.logs.svc"}
      - name: Metriques
        type: prometheus
        url: http://metriques.exemple.fr
        basicAuth: true
        secureJsonData: {basicAuthPassword: Pr0mLecture2026}
        jsonData: {tlsSkipVerify: true}
EOF

docker run --rm -v /tmp/grafana-demo:/src:ro guard:1.0 grafana --path /src --skip-cluster
docker run --rm -v /tmp/grafana-demo:/src:ro guard:1.0 grafana --path /src --skip-cluster --fail-on HIGH; echo "code=$?"
```

Résultat attendu (1 CRITICAL, 8 HIGH, 11 MEDIUM, 2 LOW) : `GRF-E01` Grafana ouvert et exposé (CRITICAL), `GRF-A01` accès anonyme, `GRF-A02` mot de passe `admin`, `GRF-A04` SSO ouvert à tout GitHub, `GRF-S01` identifiants en clair (HIGH) ; dernière commande : `code=1`.

Vraie installation dans kind, supprimée après le test (`helm` vient de l'image guard) :

```bash
# helm et kubectl de l'image guard, branchés sur le cluster kind
H="docker run --rm -i --network kind $KUBE -e HOME=/tmp --entrypoint sh guard:1.0"

# 1. Installer
$H <<'EOF'
helm repo add grafana https://grafana.github.io/helm-charts
helm install graf grafana/grafana --version 8.13.1 -n guard-grafana --create-namespace --wait --timeout 5m -f - <<'YAML'
adminPassword: admin
service: {type: NodePort}
testFramework: {enabled: false}
sidecar: {dashboards: {enabled: true}}
grafana.ini:
  auth.anonymous: {enabled: true}
datasources:
  datasources.yaml:
    apiVersion: 1
    datasources: [{name: Loki, type: loki, url: "http://loki.logs.svc:3100"}]
YAML
EOF

# 2. Scanner
docker run --rm --network kind $KUBE guard:1.0 grafana

# 3. Désinstaller
$H -c 'helm uninstall graf -n guard-grafana'
$K delete namespace guard-grafana
```

Résultat attendu : 1 CRITICAL, 5 HIGH, 4 MEDIUM, 1 LOW : `GRF-E01` Grafana ouvert et exposé (CRITICAL), `GRF-A01` accès anonyme, `GRF-R01` lecture de tous les Secrets (droit donné par le chart avec le sidecar), `GRF-V03`, `GRF-V04` et `GRF-V05` versions vulnérables (HIGH). Le mot de passe `admin`, stocké dans un Secret, n'est visible que dans les `values`.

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

#### Tester Jenkins

Pas besoin de serveur Jenkins : on écrit un dépôt volontairement vulnérable dans `/tmp/jnk-demo`.

```bash
mkdir -p /tmp/jnk-demo && cd /tmp/jnk-demo
cat > Jenkinsfile <<'EOF'
@Library('acme-shared@main') _

pipeline {
  agent any
  environment {
    DEPLOY_TOKEN = 'tok_9f8e7d6c5b4a'
  }
  stages {
    stage('Build') {
      agent { docker { image 'maven:latest' } }
      steps {
        withCredentials([string(credentialsId: 'sonar', variable: 'SONAR_TOKEN')]) {
          sh "mvn sonar:sonar -Dsonar.login=${SONAR_TOKEN}"
        }
        sh "echo Build de la PR ${env.CHANGE_TITLE}"
        sh 'curl -sSL https://get.example.com/install.sh | bash'
      }
    }
  }
}
EOF
cat > jenkins.yaml <<'EOF'
jenkins:
  numExecutors: 2
  securityRealm:
    local:
      allowsSignup: true
  authorizationStrategy: unsecured
EOF
echo 'FROM jenkins/jenkins:2.426.1-lts-jdk17' > Dockerfile
cd -

docker run --rm -v /tmp/jnk-demo:/src:ro guard:1.0 jenkins --path /src
docker run --rm -v /tmp/jnk-demo:/src:ro guard:1.0 jnk --path /src --fail-on HIGH; echo "code=$?"

rm -rf /tmp/jnk-demo
```

Résultat attendu : `JNK-C01` `authorizationStrategy: unsecured` (CRITICAL), `JNK-V01` / `JNK-V02` Jenkins 2.426.1 vulnérable à CVE-2024-23897 et CVE-2024-43044 (CRITICAL), `JNK-P01` jeton Sonar interpolé par Groovy, `JNK-P02` titre de PR dans `sh`, `JNK-S01` jeton en clair, `JNK-A03` `curl | bash`, `JNK-C04` exécuteurs sur le contrôleur, `JNK-C06` inscription libre (HIGH), `JNK-D01` bibliothèque sur `main`, `JNK-D02` `maven:latest`, `JNK-V03` version ancienne (MEDIUM), `JNK-A01` `agent any` (LOW), soit `CRITICAL: 3  HIGH: 6  MEDIUM: 3  LOW: 1` ; `code=1` avec `--fail-on HIGH`.

#### Tester Loki

`values` volontairement vulnérables, sans cluster :

```bash
mkdir -p /tmp/loki-demo
cat > /tmp/loki-demo/values.yaml <<'EOF'
deploymentMode: SingleBinary
loki:
  auth_enabled: false
  image: {tag: 3.4.2}
  storage: {type: filesystem}
  compactor: {retention_enabled: true, delete_request_store: filesystem}
  limits_config: {retention_period: 90d}
  useTestSchema: true
singleBinary:
  replicas: 1
  persistence: {enabled: false}
gateway:
  service: {type: LoadBalancer}
  basicAuth: {enabled: false, username: loki, password: P4ssLoki2026}
minio: {enabled: true}
EOF

docker run --rm -v /tmp/loki-demo:/src:ro guard:1.0 loki --path /src --skip-cluster
docker run --rm -v /tmp/loki-demo:/src:ro guard:1.0 loki --path /src --skip-cluster --fail-on HIGH; echo "code=$?"
```

Résultat attendu (1 CRITICAL, 3 HIGH, 4 MEDIUM, 1 LOW) : `LOK-E01` Loki ouvert et exposé (CRITICAL), `LOK-K01` logs sur volume temporaire, `LOK-S01` mot de passe en clair, `LOK-S03` identifiants MinIO par défaut (HIGH) ; dernière commande : `code=1`.

Vraie installation de Loki dans kind, supprimée après le test (`helm` vient de l'image guard) :

```bash
# helm et kubectl de l'image guard, branchés sur le cluster kind
H="docker run --rm -i --network kind $KUBE -e HOME=/tmp --entrypoint sh guard:1.0"

# 1. Installer
$H <<'EOF'
helm repo add grafana https://grafana.github.io/helm-charts
helm install loki grafana/loki --version 6.29.0 -n guard-loki --create-namespace -f - <<'YAML'
deploymentMode: SingleBinary
loki: {auth_enabled: false, commonConfig: {replication_factor: 1}, storage: {type: filesystem}, useTestSchema: true}
singleBinary:
  replicas: 1
  persistence: {enabled: false}
  extraVolumes: [{name: data, emptyDir: {}}]
  extraVolumeMounts: [{name: data, mountPath: /var/loki}]
backend: {replicas: 0}
read: {replicas: 0}
write: {replicas: 0}
gateway: {enabled: false}
test: {enabled: false}
lokiCanary: {enabled: false}
chunksCache: {enabled: false}
resultsCache: {enabled: false}
YAML
EOF

# 2. Scanner
docker run --rm --network kind $KUBE guard:1.0 loki

# 3. Désinstaller
$H -c 'helm uninstall loki -n guard-loki'
$K delete namespace guard-loki
```

Résultat attendu (2 HIGH, 4 MEDIUM, 1 LOW) : `LOK-R01` lecture de tous les Secrets, `LOK-K01` volume temporaire (HIGH), `LOK-V02`, `LOK-A01`, `LOK-A04`, `LOK-K02` (MEDIUM), `LOK-A03` (LOW).

#### Tester Prometheus

`values` volontairement vulnérables, sans cluster :

```bash
mkdir -p /tmp/prom-demo
cat > /tmp/prom-demo/values.yaml <<'EOF'
# Chart kube-prometheus-stack
prometheus:
  service: {type: NodePort}
  prometheusSpec:
    image: {tag: v2.52.0}
    enableAdminAPI: true
    enableRemoteWriteReceiver: true
    serviceMonitorSelectorNilUsesHelmValues: false
    remoteWrite:
      - url: http://metriques.exemple.fr/api/v1/push
        tlsConfig: {insecureSkipVerify: true}
alertmanager:
  ingress: {enabled: true, hosts: [alertes.exemple.fr]}
  alertmanagerSpec:
    image: {tag: v0.27.0}
  config:
    global: {smtp_require_tls: false, smtp_auth_password: P4ssMail2026}
    route: {receiver: "null"}
    receivers: [{name: "null"}]
EOF

docker run --rm -v /tmp/prom-demo:/src:ro guard:1.0 prometheus --path /src --skip-cluster
docker run --rm -v /tmp/prom-demo:/src:ro guard:1.0 prometheus --path /src --skip-cluster --fail-on HIGH; echo "code=$?"
```

Résultat attendu (1 CRITICAL, 5 HIGH, 11 MEDIUM, 1 LOW) : `PRM-E01` Prometheus exposé avec son API d'administration (CRITICAL), `PRM-E02` Alertmanager exposé, `PRM-S01` mot de passe SMTP en clair, `PRM-V01` et `PRM-V03` versions vulnérables (HIGH), `PRM-K03` alertes sans destinataire ; dernière commande : `code=1`.

Vraie installation dans kind, supprimée après le test (`helm` vient de l'image guard) :

```bash
# helm et kubectl de l'image guard, branchés sur le cluster kind
H="docker run --rm -i --network kind $KUBE -e HOME=/tmp --entrypoint sh guard:1.0"

# 1. Installer
$H <<'EOF'
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm install prom prometheus-community/prometheus --version 25.21.0 -n guard-prom --create-namespace --wait --timeout 5m -f - <<'YAML'
server:
  service: {type: NodePort}
  persistentVolume: {enabled: false}
  extraFlags: [web.enable-lifecycle, web.enable-admin-api]
alertmanager:
  persistence: {enabled: false}
prometheus-node-exporter: {enabled: false}
prometheus-pushgateway: {enabled: false}
YAML
EOF

# 2. Scanner
docker run --rm --network kind $KUBE guard:1.0 prometheus

# 3. Désinstaller
$H -c 'helm uninstall prom -n guard-prom'
$K delete namespace guard-prom
```

Résultat attendu : 1 CRITICAL, 5 HIGH, 5 MEDIUM, 3 LOW : `PRM-E01` (CRITICAL), `PRM-A03` API d'administration, `PRM-R01` lecture de tous les Secrets par kube-state-metrics et `PRM-R02` `nodes/proxy` (droits par défaut du chart), `PRM-V01` et `PRM-V03` versions vulnérables (HIGH).

#### Tester Spinnaker

Configuration Halyard et pipeline volontairement vulnérables, sans cluster :

```bash
mkdir -p /tmp/spin-demo/.hal /tmp/spin-demo/pipelines
cat > /tmp/spin-demo/.hal/config <<'EOF'
currentDeployment: default
deploymentConfigurations:
- name: default
  version: 1.26.6
  providers:
    kubernetes:
      enabled: true
      accounts:
      - name: prod-k8s
        namespaces: []
        permissions: {}
    dockerRegistry:
      enabled: true
      accounts:
      - name: interne
        address: http://registry.interne:5000
        username: bot
        password: R3gistryPwd99
  security:
    apiSecurity:
      overrideBaseUrl: http://spinnaker-api.example.com
    authn:
      oauth2: {enabled: false}
    authz: {enabled: false}
EOF
cat > /tmp/spin-demo/pipelines/prod.json <<'EOF'
{
  "application": "shop",
  "name": "Deploy prod",
  "triggers": [{"type": "webhook", "enabled": true, "source": "shop"}],
  "stages": [
    {"refId": "1", "requisiteStageRefIds": [], "type": "runJobManifest", "name": "Migration", "account": "dev",
     "manifest": {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "migrate", "namespace": "shop"},
       "spec": {"template": {"spec": {"containers": [{"name": "migrate", "image": "alpine:latest",
         "command": ["sh", "-c"], "args": ["./migrate.sh ${trigger['payload']['version']}"],
         "env": [{"name": "DB_PASSWORD", "value": "Sup3rS3cret"}]}]}}}}},
    {"refId": "2", "requisiteStageRefIds": ["1"], "type": "deployManifest", "name": "Deploy", "account": "prod-k8s",
     "manifests": [{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "shop", "namespace": "shop"},
       "spec": {"template": {"spec": {"containers": [{"name": "shop", "image": "shop:latest",
         "securityContext": {"privileged": true}}]}}}}]}
  ]
}
EOF

docker run --rm -v /tmp/spin-demo:/src:ro guard:1.0 spinnaker --path /src --skip-cluster
docker run --rm -v /tmp/spin-demo:/src:ro guard:1.0 spinnaker --path /src --skip-cluster --fail-on HIGH; echo "code=$?"
```

Résultat attendu :
- versions : `SPN-V01` à `SPN-V03` (CRITICAL) et les autres avis connus pour la 1.26.6 ;
- accès : `SPN-A01` aucune authentification, `SPN-A02` Fiat désactivé (HIGH), `SPN-A03` compte ouvert à tous (MEDIUM) ;
- secrets : `SPN-S01` mot de passe du registre, `SPN-S03` mot de passe dans le pipeline (HIGH) ;
- pipeline : `SPN-P01` injection par le contenu du webhook (HIGH), `SPN-P02` production sans validation manuelle, `SPN-P03` webhook sans contrainte (MEDIUM), `K8S-W01` conteneur privilégié (CRITICAL) ;
- dernière commande : `code=1`.

Audit côté cluster, avec des objets minimaux (les pods ne démarrent pas, guard ne lit que la configuration) :

```bash
$K create namespace spinnaker
$K -n spinnaker create configmap spinnaker --from-literal=spinnaker.yml='services: {fiat: {enabled: false}}'
$K -n spinnaker create deployment gate --image=us-docker.pkg.dev/spinnaker-community/docker/gate:2026.3.0 --replicas=0
$K -n spinnaker create deployment clouddriver --image=us-docker.pkg.dev/spinnaker-community/docker/clouddriver:2026.3.0 --replicas=0
$K -n spinnaker create service nodeport gate --tcp=8084:8084
$K create clusterrolebinding spinnaker-demo --clusterrole=cluster-admin --serviceaccount=spinnaker:default

docker run --rm --network kind $KUBE guard:1.0 spinnaker

$K delete clusterrolebinding spinnaker-demo
$K delete namespace spinnaker
```

Résultat attendu : `SPN-A01` (CRITICAL, car Gate est exposé), `SPN-A02`, `SPN-D01`, `SPN-E01` et `SPN-V06` (HIGH).

#### Tester Travis CI

Pas besoin de compte Travis CI : on écrit une configuration volontairement vulnérable dans `/tmp/trv-demo`.

```bash
mkdir -p /tmp/trv-demo
cat > /tmp/trv-demo/.travis.yml <<'EOF'
language: node_js
dist: xenial
import:
  - source: mon-org/travis-config:base.yml@develop

env:
  global:
    - API_TOKEN=a1b2c3d4e5f6g7h8

before_install:
  - curl -sSL https://get.example.com/install.sh | bash
script:
  - eval "echo $TRAVIS_COMMIT_MESSAGE"
  - curl -k https://registry.interne/api/ping
  - npm test
after_success:
  - git push https://$GH_TOKEN@github.com/mon-org/site.git gh-pages

deploy:
  provider: s3
  bucket: mon-bucket
  local_dir: infra/terraform.tfstate
  on:
    all_branches: true

notifications:
  webhooks: http://hooks.example.com/travis
EOF

docker run --rm -v /tmp/trv-demo:/src:ro guard:1.0 travis-ci --path /src
docker run --rm -v /tmp/trv-demo:/src:ro guard:1.0 trv --path /src --fail-on HIGH; echo "code=$?"

rm -rf /tmp/trv-demo
```

Résultat attendu (3 HIGH, 4 MEDIUM, 4 LOW) : `TRV-T01` `eval` du message de commit, `TRV-S01` `API_TOKEN` en clair et `TRV-R01` `curl | bash` (HIGH) ; `TRV-T02` déploiement depuis toutes les branches, `TRV-S04` `terraform.tfstate` publié sur S3, `TRV-D01` import sur la branche `develop` et `TRV-R02` `curl -k` (MEDIUM) ; `TRV-S05` jeton dans l'URL git, `TRV-D03` `dist: xenial`, `TRV-R05` webhook en HTTP et `TRV-C01` aucune analyse de sécurité (LOW) ; `code=1` avec `--fail-on HIGH`.

#### Tester tous les produits d'un coup

```bash
# Docker + Kubernetes + OpenShift + Helm + Argo CD + Terraform + Alloy + Ansible + Azure Pipelines + CircleCI + Elastic + Flux CD + GitHub Actions + GitLab CI + Grafana + Harness + Jenkins + Loki + Prometheus + Spinnaker + Travis CI (code / projet / cluster du dossier courant), avec synthèse globale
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
| `ALY-V` | Versions d'Alloy | CVE, version ancienne, Promtail et Grafana Agent, image non épinglée, composants expérimentaux |
| `ALY-A` | Accès à Alloy | interface ouverte, débogage en direct, réception sans authentification |
| `ALY-E` | Exposition d'Alloy | interface ou port de réception hors du cluster, TLS absent |
| `ALY-R` | Droits d'Alloy | lecture de tous les Secrets, `nodes/proxy`, root ou privilégié, accès à l'hôte |
| `ALY-S` | Secrets d'Alloy | identifiant en clair, clé privée, secret visible dans l'interface |
| `ALY-C` | Échanges d'Alloy | HTTP, TLS non vérifié, configuration distante, secrets des logs non masqués |
| `TF-G` | Code et état Terraform | tfstate dans le dépôt, backend local / non chiffré / HTTP, versions non contraintes, lock file absent, module non épinglé ou HTTP, provisioners, provider sans TLS, `.gitignore` |
| `TF-S` | Secrets Terraform | identifiants dans un provider, secret en dur, `.tfvars`, variable avec `default` ou sans `sensitive`, output secret, clé privée, `user_data` |
| `TF-N` | Réseau (cloud) | Security Group / NSG / pare-feu ouvert à Internet, HTTP en clair, TLS 1.0/1.1, IP publique, API Kubernetes managée exposée |
| `TF-D` | Données (cloud) | bucket public, base publique, chiffrement au repos et en transit, sauvegardes, suppression, rotation KMS, versioning |
| `TF-I` | IAM (cloud) | `*` sur `*`, `service:*`, `Principal "*"`, `AdministratorAccess`, clés longue durée, `roles/owner`, `Owner` Azure |
| `AZP-T` / `AZP-P` | Déclencheurs et jeton Azure Pipelines | macro `$(Build.SourceVersionMessage)` / nom de branche dans un script, `${{ parameters.x }}` libre, déploiement en production non restreint, `persistCredentials`, `System.AccessToken` envoyé hors d'Azure DevOps |
| `AZP-S` | Secrets Azure Pipelines | secret en clair (`variables`, `env`, `inputs`, commande), clé privée, secret ou environnement affiché, fichier sensible publié en artefact |
| `AZP-D` / `AZP-R` / `AZP-C` | Dépendances, agents et analyse | modèles (`resources.repositories`) et images non épinglés, agent auto-hébergé sur les PR, `curl \| sh`, TLS désactivé, `--privileged`, analyse non bloquante, aucune analyse de sécurité |
| `CCI-T` / `CCI-P` | Déclencheurs, clés et contextes CircleCI | `<< pipeline.git.branch >>` / message de commit / paramètre libre dans une commande, déploiement sans filtre ni approbation, `add_ssh_keys` sans empreinte, contexte sans filtre de branche |
| `CCI-S` | Secrets CircleCI | secret en clair (`environment`, `auth`, paramètre d'orb, commande), clé privée, secret ou environnement affiché, fichier sensible en artefact |
| `CCI-D` / `CCI-R` / `CCI-C` | Dépendances, exécution et analyse | orbs (`volatile`, `dev:`, sans version) et images non épinglés, runner auto-hébergé, `curl \| sh`, TLS désactivé, `--privileged`, analyse non bloquante, aucune analyse de sécurité |
| `ELK-V` | Versions d'Elastic | CVE, branche sans correctifs, chart abandonné, image non épinglée |
| `ELK-A` | Accès à Elastic | sécurité désactivée, accès anonyme, superutilisateur `elastic` |
| `ELK-E` | Exposition d'Elastic | Elasticsearch, Kibana ou Logstash hors du cluster, TLS absent |
| `ELK-R` | Droits d'Elastic | root ou privilégié, accès à l'hôte, lecture de tous les Secrets |
| `ELK-S` | Secrets d'Elastic | identifiant en clair, mot de passe par défaut, clé privée |
| `ELK-C` | Échanges d'Elastic | HTTP, TLS désactivé ou non vérifié, entrée Logstash sans TLS |
| `ELK-H` | Durcissement d'Elastic | CORS ouvert, clé de chiffrement de Kibana absente |
| `ELK-K` | Continuité d'Elastic | volume temporaire, un seul nœud |
| `FLX-V` / `FLX-C` | Versions et installation Flux | Flux < v0.29.0 (CVE), version plus maintenue, verrouillage multi-locataires absent, `--insecure-kubeconfig-*`, `webhook-receiver` exposé sans TLS |
| `FLX-R` / `FLX-D` | Sources et dépendances Flux | dépôt HTTP / `insecure`, signature non vérifiée, `passCredentials`, chart sans version figée, OCI `latest` |
| `FLX-K` / `FLX-S` / `FLX-A` | Déploiements, secrets et automatisation Flux | sans `serviceAccountName`, namespace système, `force`, secret dans les values, Secret non chiffré (SOPS), clé privée, webhook en clair, mise à jour d'images sur la branche suivie |
| `GHA-T` | Déclencheurs GitHub Actions | `pull_request_target` + checkout de la PR, injection `${{ github.event... }}`, commandes non sécurisées |
| `GHA-P` / `GHA-S` | Permissions et secrets | `write-all`, permissions absentes, `persist-credentials` ; secret en clair ou affiché, `toJSON(secrets)`, `secrets: inherit` |
| `GHA-D` / `GHA-R` | Dépendances et exécution | action ou image non épinglée, Dependabot ; runner auto-hébergé, `curl \| sh`, TLS désactivé, `--privileged`, analyse non bloquante |
| `GLC-T` | Déclencheurs GitLab CI | `eval` d'une donnée utilisateur, `$[[ inputs ]]` libre, déploiement en production non restreint |
| `GLC-S` | Secrets GitLab CI | secret en clair ou affiché, clé privée, `CI_DEBUG_TRACE`, artefact sensible, `CI_JOB_TOKEN` envoyé hors de GitLab |
| `GLC-D` / `GLC-R` / `GLC-C` | Dépendances, exécution, pipeline | `include` distant ou non épinglé, image non épinglée ; Docker-in-Docker, `curl \| sh`, TLS désactivé, `docker.sock`, analyse non bloquante ; aucune analyse de sécurité |
| `GRF-V` | Versions de Grafana | CVE, version plus maintenue, image non épinglée |
| `GRF-A` | Accès à Grafana | anonyme, mot de passe par défaut, inscription libre, SSO ouvert, auth proxy |
| `GRF-E` | Exposition de Grafana | Grafana ouvert et exposé, LoadBalancer ou NodePort, Ingress sans TLS |
| `GRF-H` | Durcissement de Grafana | iframe, HTML non filtré, plugins, cookie, instantanés publics |
| `GRF-R` | Droits de Grafana | lecture de tous les Secrets, conteneur root ou privilégié |
| `GRF-S` | Secrets de Grafana | identifiant en clair, clé privée, clé de chiffrement par défaut |
| `GRF-D` | Sources de données de Grafana | TLS non vérifié, accès direct, HTTP |
| `GRF-K` | Continuité de Grafana | base sur un volume temporaire |
| `HRN-V` | Versions Harness | delegate en fin de support ou de vie, image non épinglée, CVE-2025-58158 |
| `HRN-S` | Secrets Harness | secret en clair, clé ou jeton reconnaissable, jeton du delegate, secret dans les journaux |
| `HRN-P` | Pipelines Harness | injection, production sans approbation, étape privilégiée, `HostPath`, scan ignoré, `curl \| sh`, TLS, HTTP, root |
| `HRN-D` | Dépendances Harness | image, action GitHub ou template non épinglé |
| `HRN-C` | Connecteurs Harness | HTTP, identifiants cloud statiques |
| `HRN-T` | Déclencheurs Harness | webhook sans secret ou sans condition, lancement par commentaire |
| `HRN-G` | Delegate Harness | `cluster-admin`, root, socket Docker, HTTP, mise à jour automatique |
| `JNK-P` | Pipelines Jenkins | secret interpolé par Groovy dans `sh`, titre / branche de PR ou paramètre dans une commande, `evaluate`, `Jenkins.instance` |
| `JNK-S` / `JNK-A` | Secrets et agents Jenkins | secret en clair, clé privée, secret affiché, fichier sensible archivé ; build sur le contrôleur, `docker.sock`, `curl \| sh`, TLS désactivé, analyse non bloquante |
| `JNK-D` | Dépendances Jenkins | bibliothèque partagée sur une branche, image d'agent non épinglée, `@Grab`, plugin sans version |
| `JNK-C` / `JNK-V` | Configuration et versions Jenkins | sécurité désactivée, droits anonymes, inscription libre, exécuteurs sur le contrôleur, Job DSL sans bac à sable, signatures dangereuses ; CVE-2024-23897, CVE-2024-43044, version ancienne |
| `LOK-V` | Versions de Loki | CVE, version plus maintenue, image non épinglée |
| `LOK-A` | Accès à Loki | sans authentification, suppression et règles ouvertes, NetworkPolicy absente |
| `LOK-E` | Exposition de Loki | LoadBalancer, NodePort ou Ingress sans authentification, TLS absent |
| `LOK-R` | Droits de Loki | lecture de tous les Secrets, conteneur root ou privilégié |
| `LOK-S` | Secrets de Loki | identifiant en clair, clé privée, MinIO par défaut |
| `LOK-K` | Conservation des logs | volume temporaire, rétention absente, stockage objet en HTTP, schéma de test |
| `PRM-V` | Versions de Prometheus | CVE de Prometheus et d'Alertmanager, version plus maintenue, image non épinglée |
| `PRM-A` | Accès à Prometheus | sans authentification, API d'administration, lifecycle, réception de métriques |
| `PRM-E` | Exposition de Prometheus | Prometheus, Alertmanager, Pushgateway ou exporter hors du cluster, TLS absent |
| `PRM-R` | Droits de Prometheus | lecture de tous les Secrets, `nodes/proxy`, conteneur root ou privilégié |
| `PRM-S` | Secrets de Prometheus | identifiant en clair (scrape, remote_write, SMTP, Slack), clé privée |
| `PRM-C` | Échanges de Prometheus | TLS non vérifié, HTTP, e-mail sans TLS, fichiers lus par un ServiceMonitor |
| `PRM-K` | Continuité des alertes | volume temporaire, aucun destinataire pour les alertes |
| `SPN-V` | Versions Spinnaker | avis de sécurité connus (2021 à 2026), version non maintenue, image non épinglée |
| `SPN-A` | Accès Spinnaker | aucune authentification, Fiat désactivé, compte sans permissions, OAuth sans restriction, basicform |
| `SPN-E` | Exposition Spinnaker | Gate / Deck exposé, service interne exposé, TLS absent, CORS ouvert |
| `SPN-D` | Droits Spinnaker | `cluster-admin`, compte Kubernetes sans limite de namespaces |
| `SPN-S` | Secrets Spinnaker | secret en clair (configuration, pipeline), clé privée |
| `SPN-P` | Pipelines Spinnaker | injection par expression, production sans validation, webhook sans contrainte ou en HTTP, déclencheur Docker sans filtre |
| `SPN-C` | Configuration Spinnaker | registre ou CI en HTTP, Redis sans mot de passe, SSRF, actuator, Halyard |
| `TRV-T` / `TRV-S` | Déclencheurs et secrets Travis CI | `eval` / `sh -c` sur `$TRAVIS_COMMIT_MESSAGE` ou la branche, déploiement depuis toutes les branches, secret en clair au lieu de `secure:`, clé privée, secret affiché, fichier sensible publié, jeton dans une URL git |
| `TRV-D` / `TRV-R` / `TRV-C` | Dépendances, exécution et analyse | import non épinglé, téléchargement HTTP, `dist` en fin de vie, `edge: true`, `curl \| sh`, TLS désactivé, `--privileged`, analyse non bloquante, webhook HTTP, aucune analyse de sécurité |
| `TF-C` / `TF-L` | Calcul et journalisation | IMDSv1, ECR, ABAC / RBAC du cluster managé, ECS privilégié, Lambda sans authentification, CloudTrail, journaux EKS |
| `ANS-C` | Configuration Ansible | `host_key_checking = False`, `StrictHostKeyChecking=no`, mot de passe Vault dans le dépôt, fichiers temporaires lisibles par tous, certificats Galaxy, `log_path` |
| `ANS-S` | Secrets Ansible | mot de passe de connexion / become en clair, secrets dans les variables et les tâches, `vault.yml` non chiffré, clé privée, `no_log` absent, `debug` d'un secret |
| `ANS-T` | Tâches Ansible | `curl \| sh`, `validate_certs: false`, HTTP, sans checksum, GPG ignoré, 0777, `NOPASSWD: ALL`, SELinux / pare-feu, SSH affaibli, `shell` sans `quote`, `state: latest` |
| `ANS-I` / `ANS-D` | Inventaire et dépendances | connexion root, WinRM sans TLS vérifié ; rôles et collections non épinglés ou en HTTP |

```powershell
docker run --rm guard:1.0 docker --list-checks
docker run --rm guard:1.0 kubernetes --list-checks
docker run --rm guard:1.0 openshift --list-checks
docker run --rm guard:1.0 helm --list-checks
docker run --rm guard:1.0 argocd --list-checks
docker run --rm guard:1.0 terraform --list-checks
docker run --rm guard:1.0 alloy --list-checks
docker run --rm guard:1.0 ansible --list-checks
docker run --rm guard:1.0 azure-pipelines --list-checks
docker run --rm guard:1.0 circleci --list-checks
docker run --rm guard:1.0 elastic --list-checks
docker run --rm guard:1.0 fluxcd --list-checks
docker run --rm guard:1.0 github-actions --list-checks
docker run --rm guard:1.0 gitlab-ci --list-checks
docker run --rm guard:1.0 grafana --list-checks
docker run --rm guard:1.0 harness --list-checks
docker run --rm guard:1.0 jenkins --list-checks
docker run --rm guard:1.0 loki --list-checks
docker run --rm guard:1.0 prometheus --list-checks
docker run --rm guard:1.0 spinnaker --list-checks
docker run --rm guard:1.0 travis-ci --list-checks
```

## Structure du dépôt

```
guard/
├── Dockerfile          # image multi-étapes : python:3.12-slim + docker CLI + kubectl + helm + python-hcl2, utilisateur 10001
├── Dockerfile.prod     # édition de production : code compilé (Nuitka) sur distroless, licence embarquée (voir Édition sous licence)
├── entrypoint.py       # choix du/des produit(s), mode all, synthèse globale, JSON fusionné, vérification de licence
├── scripts/
│   ├── docker.py       # scanner Docker (91 contrôles)
│   ├── kubernetes.py   # scanner Kubernetes (43 contrôles)
│   ├── openshift.py    # scanner OpenShift (39 contrôles : SCC, Routes, OAuth, cluster, builds)
│   ├── helm.py         # scanner Helm (17 contrôles + contrôles K8S sur les objets des releases)
│   ├── argocd.py       # scanner Argo CD (40 contrôles)
│   ├── terraform.py    # scanner Terraform (56 contrôles, analyse statique du code et des plans)
│   ├── alloy.py        # scanner Alloy (25 contrôles : versions, accès, droits, secrets, échanges)
│   ├── ansible.py      # scanner Ansible (28 contrôles, analyse statique des playbooks, rôles, inventaires)
│   ├── azure-pipelines.py # scanner Azure Pipelines (18 contrôles, analyse statique des pipelines et modèles)
│   ├── circleci.py     # scanner CircleCI (18 contrôles, analyse statique de .circleci/config.yml)
│   ├── elastic.py      # scanner Elastic (35 contrôles : versions, accès, exposition, secrets, échanges)
│   ├── fluxcd.py       # scanner Flux CD (26 contrôles, dépôt GitOps et installation)
│   ├── github-actions.py # scanner GitHub Actions (21 contrôles, analyse statique des workflows)
│   ├── gitlab-ci.py    # scanner GitLab CI (19 contrôles, analyse statique des pipelines)
│   ├── grafana.py      # scanner Grafana (35 contrôles : versions, accès, durcissement, secrets, sources de données)
│   ├── harness.py      # scanner Harness (34 contrôles : pipelines, connecteurs, déclencheurs, delegate)
│   ├── jenkins.py      # scanner Jenkins (32 contrôles : pipelines, JCasC, plugins, version)
│   ├── loki.py         # scanner Loki (21 contrôles : accès, exposition, droits, secrets, conservation)
│   ├── prometheus.py   # scanner Prometheus / Alertmanager (29 contrôles : versions, accès, droits, secrets, alertes)
│   ├── spinnaker.py    # scanner Spinnaker (38 contrôles : installation, configuration, pipelines)
│   └── travis-ci.py    # scanner Travis CI (18 contrôles, analyse statique de .travis.yml)
├── charts/guard/       # chart Helm : scan planifié dans le cluster (voir Déployer guard dans un cluster)
├── tools/              # usage éditeur, hors image : sign_license.py (clés et licences), license-server/ (serveur mode en ligne : server.py + admin.py)
├── .dockerignore
└── .gitignore          # rapport*.json, __pycache__, .env...
```

Ajouter un outil : créer `scripts/<outil>.py` sur le même modèle (catalogue `ID -> sévérité, catégorie, titre, correction`, options `--path`, `--min-severity`, `--fail-on`, `--json`, `--list-checks`, `--no-color`), puis le déclarer dans `PRODUCTS` de [entrypoint.py](entrypoint.py).

## Déployer guard dans un cluster (chart Helm)

Le chart [charts/guard](charts/guard) exécute guard **périodiquement dans le cluster** : un CronJob,
un ServiceAccount en **lecture seule** et aucun accès au démon Docker (pas de `docker.sock`).

```bash
# Image accessible au cluster (registre privé, ou kind load docker-image guard:1.0 pour kind)
helm install guard charts/guard -n guard --create-namespace \
  --set image.repository=registre.exemple/guard --set image.tag=1.0

# Lancer un scan sans attendre la planification, puis lire la synthèse
kubectl -n guard create job --from=cronjob/guard guard-manuel
kubectl -n guard logs -f job/guard-manuel
```

Choix de sécurité :

| Sujet | Choix par défaut | Valeur |
|-------|------------------|--------|
| Droits | `get`/`list`/`watch` uniquement, ClusterRole dédiée | `rbac.*` |
| Secrets | **non lus** : un scanner qui lit tous les Secrets est une cible de choix (guard le signale lui-même, K8S-R03). Sans eux, les releases Helm, les Secrets Argo CD et kubeadmin ne sont pas audités. | `rbac.readSecrets` |
| Jeton du ServiceAccount | projeté explicitement dans le pod du scan, durée de vie 1 h | `tokenExpirationSeconds` |
| Pod | non-root (10001), racine en lecture seule, capacités supprimées, seccomp `RuntimeDefault` | `podSecurityContext`, `securityContext` |
| Réseau | NetworkPolicy optionnelle : DNS + API server (+ Services sondés par les scanners d'exposition) | `networkPolicy.*` |
| Échec | un problème `HIGH` ou plus met le Job en échec, sans relance : à surveiller (alerte `KubeJobFailed`) | `scan.failOn`, `backoffLimit` |

Principales valeurs :

| Valeur | Défaut | Rôle |
|--------|--------|------|
| `schedule` / `timeZone` | `0 3 * * *` / — | planification du scan |
| `scan.products` | `all` | produits lancés (`kubernetes,helm,fluxcd…`) ; les scanners de fichiers et `docker` sont ignorés en cluster |
| `scan.minSeverity` / `scan.failOn` | `LOW` / `HIGH` | seuil d'affichage / seuil d'échec du Job |
| `scan.includeSystem` | `false` | auditer aussi les namespaces système |
| `report.persistence.enabled` | `false` | conserver `/reports/guard.json` dans un PVC (gardé à la désinstallation) |
| `license.enabled` / `license.existingSecret` | `false` / — | image de production : Secret contenant `guard-license.json` |
| `rbac.resources` | ressources standard + CRD Argo CD, Flux, Prometheus Operator, Elastic, OpenShift… | ressources lisibles par groupe d'API, sans joker |

## Édition sous licence (production)

Le [Dockerfile](Dockerfile) décrit plus haut est l'**édition de développement** : code Python en clair, aucune licence requise. Pour une distribution commerciale, [Dockerfile.prod](Dockerfile.prod) produit une **édition de production** verrouillée par licence, pensée pour des cibles **air-gapped** (aucun appel réseau).

### Principe

- **Code compilé.** `entrypoint.py` et les scanners sont compilés en un binaire natif avec [Nuitka](https://nuitka.net/), sur une base [distroless](https://github.com/GoogleContainerTools/distroless). L'image ne contient **ni interpréteur Python, ni fichier `.py`, ni shell** : le contrôle de licence ne peut pas être contourné (`--entrypoint python` ou `--entrypoint /bin/sh` échouent).
- **Licence signée, vérifiée hors-ligne.** Au démarrage, guard vérifie un fichier `guard-license.json` monté dans le conteneur : signature **Ed25519** (avec la clé publique de l'éditeur compilée en dur et non surchargeable), date d'expiration, puis **périmètre** — la licence peut être verrouillée à des clusters précis via l'UID du namespace `kube-system` (identifiant unique et stable du cluster). Aucun accès réseau n'est requis.
- **Séparation des clés.** La clé **privée** de signature ne quitte jamais le poste de l'éditeur. Seule la clé **publique** est embarquée dans l'image.
- **Deux modes.** Par défaut *offline* (air-gap, aucun réseau) : la licence peut porter un **quota journalier** décompté localement par guard (compteur persistant, aucun serveur). Un mode *online* optionnel délègue la validité à un **serveur de licence** qui fait autorité sur la durée d'abonnement (en jours) et la **révocation** (voir [Mode en ligne](#mode-en-ligne-optionnel-clients-connectés)). Principe : **offline → quota**, **online → jours**.

### Côté éditeur

L'outil de signature [tools/sign_license.py](tools/sign_license.py) (dépendance : `cryptography`) n'est **jamais** livré au client.

**1. Générer une paire de clés (une seule fois).** Conserver `editeur.key` hors-ligne (coffre / gestionnaire de secrets) ; sa fuite permettrait de forger des licences.

```bash
python tools/sign_license.py keygen --out-private editeur.key
#   -> affiche la clé PUBLIQUE à embarquer dans l'image
```

**2. Construire l'image de production** avec cette clé publique (le build échoue si elle est absente ; la compilation Nuitka prend plusieurs minutes) :

```bash
docker build -f Dockerfile.prod \
  --build-arg GUARD_LICENSE_PUBKEY="<clé publique base64>" \
  -t guard:prod .
```

**3. Émettre une licence pour un client.** Récupérer au préalable l'UID du cluster du client (`kubectl get namespace kube-system -o jsonpath='{.metadata.uid}'`) pour la verrouiller, ou `*` pour une licence sans restriction de cluster :

```bash
python tools/sign_license.py issue --key editeur.key \
  --customer "ACME Corp" --plan enterprise --days 365 \
  --clusters <uid-kube-system-du-client> \
  --daily-quota 6 \
  --out acme-license.json
#   -> envoyer acme-license.json au client

# vérifier avant envoi
python tools/sign_license.py verify acme-license.json --pubkey "<clé publique base64>"
```

- `--daily-quota N` (offline) : au plus `N` exécutions par 24 h, décomptées **localement** par guard dans un fichier d'état (`GUARD_QUOTA_STATE`, défaut `/reports/.guard-quota.json`) ; `0` (défaut hors quota) = illimité. En mode `all`, seul le processus parent consomme un crédit.

### Côté client

Le client monte sa licence dans le conteneur ; tout le reste est identique à l'édition de développement :

```powershell
docker run --rm -v ./guard-license.json:/license.json:ro `
  -v ${PWD}:/src:ro guard:prod kubernetes --path /src --skip-cluster
```

Au démarrage, un bandeau confirme la licence : `[licence] ACME Corp — plan enterprise — valable jusqu'au 2027-...`. Le chemin par défaut est `/license.json` (modifiable via la variable `GUARD_LICENSE`).

### Comportement en cas de licence invalide

| Situation | Message | Code retour |
|-----------|---------|-------------|
| Fichier absent | `Démarrage refusé : licence introuvable` | `3` |
| Signature invalide (falsifiée ou autre éditeur) | `Démarrage refusé : signature de licence invalide` | `3` |
| Licence expirée | `Démarrage refusé : licence expirée le ...` | `3` |
| Cluster hors périmètre | `Démarrage refusé : ce cluster n'est pas couvert par la licence` | `3` |

### Mode en ligne (optionnel, clients connectés)

Pour des clients **connectés** (non air-gapped), le mode *online* délègue la validité à un **serveur de licence** (chez l'éditeur). Les clients air-gapped conservent une licence *offline* et ne sont pas concernés : une licence sans champ `mode` n'effectue **aucun** appel réseau.

**Principe — autorité centrale.** La licence porte `mode: online`, l'URL de votre serveur et une politique de repli. À chaque lancement, guard envoie `POST <server>/authorize` ; le serveur fait **autorité** : il n'accepte la licence que si son `nonce` est **enregistré**, **non révoqué**, et si la date de fin d'abonnement (côté serveur) n'est pas dépassée. Il renvoie alors un **jeton d'exécution signé** (Ed25519, valide 15 min, vérifié par guard avec la clé publique déjà embarquée) portant le nombre de **jours** restants. On peut ainsi **prolonger ou révoquer** un abonnement sans réémettre le fichier de licence. En mode `all`, seul le processus parent interroge le serveur. Aucune dépendance n'est ajoutée à l'image (appel via `urllib` standard).

**1. Émettre une licence en ligne** (côté éditeur). Le `nonce` imprimé identifie la licence côté serveur :

```bash
python tools/sign_license.py issue --key editeur.key \
  --customer "ACME Corp" --days 365 \
  --mode online --server https://licences.exemple.com \
  --on-unreachable deny \
  --out acme-license.json
```

- `--on-unreachable offline|deny` : si le serveur est injoignable, `offline` autorise l'exécution (la licence hors-ligne reste vérifiée), `deny` la refuse.
- En mode online, la durée réelle est **pilotée par le serveur** (date d'abonnement enregistrée), pas par `--days` du fichier.

**2. Lancer le serveur de licence** sur votre infrastructure (il détient la clé privée ; [tools/license-server/server.py](tools/license-server/server.py), stdlib `http.server` + `sqlite3`, aucune dépendance hors `cryptography`) :

```bash
GUARD_LS_KEY=editeur.key GUARD_LS_DB=licenses.db GUARD_LS_PORT=8080 \
  python tools/license-server/server.py
#   POST /authorize  -> vérifie licence + base (enregistrée/non révoquée/non expirée), renvoie un jeton signé
#   GET  /healthz
```

À placer derrière un reverse proxy TLS en production. Le serveur et la clé privée ne sont **jamais** livrés au client.

**3. Enregistrer et gérer les abonnements** avec [tools/license-server/admin.py](tools/license-server/admin.py) (opère sur la même base SQLite ; en conteneur : `kubectl exec ... -- python /app/admin.py ...`). **Une licence dont le nonce n'est pas enregistré est refusée.**

```bash
python tools/license-server/admin.py register --nonce <nonce> --customer "ACME Corp" --valid-until 2027-12-31
python tools/license-server/admin.py extend   --nonce <nonce> --valid-until 2028-12-31   # prolonger
python tools/license-server/admin.py revoke   --nonce <nonce>                             # révoquer
python tools/license-server/admin.py unrevoke --nonce <nonce>                             # réactiver
python tools/license-server/admin.py list                                                 # inventaire + état
```

**4. Côté client** : identique au mode offline — le client monte sa licence `online`, guard contacte le serveur automatiquement. Quand l'exécution est autorisée, guard affiche en plus :

```
[licence] exécution autorisée en ligne — 365 jour(s) de validité restant(s)
```

**Refus propres au mode en ligne :**

| Situation | Message | Code retour |
|-----------|---------|-------------|
| Licence non enregistrée auprès du serveur | `activation refusée par le serveur : licence non enregistrée auprès du serveur` | `3` |
| Licence révoquée | `activation refusée par le serveur : licence révoquée` | `3` |
| Abonnement expiré | `activation refusée par le serveur : abonnement expiré le ...` | `3` |
| Serveur injoignable, `on_unreachable: deny` | `serveur de licence injoignable ... démarrage refusé` | `3` |
| Serveur injoignable, `on_unreachable: offline` | `serveur injoignable ... — repli hors-ligne autorisé` puis le scan démarre | `0` |

**5. Tester le mode en ligne** (serveur + client `guard:prod`, dans WSL/Linux ; réutilise `lic/test.key`, `lic/test.pub` et la fixture `lic/proj` de la section précédente) :

```bash
# serveur de licence (clé privée) en arrière-plan sur le port 8080.
# -e : variables héritées aussi par les « docker exec » d'admin.py (même base SQLite).
docker run -d --name guard-licsrv --network host -v "${PWD}:/w:ro" \
  -e GUARD_LS_KEY=/w/lic/test.key -e GUARD_LS_DB=/tmp/lic.db -e GUARD_LS_PORT=8080 \
  python:3.12-slim \
  bash -c 'pip install -q cryptography && python /w/tools/license-server/server.py'
sleep 3

# licence en ligne (durée pilotée par le serveur), signée avec la même clé privée
docker run --rm -v "${PWD}/tools:/tools:ro" -v "${PWD}/lic:/out" python:3.12-slim \
  bash -c 'pip install -q cryptography && python /tools/sign_license.py issue --key /out/test.key \
    --customer ACME --mode online --server http://127.0.0.1:8080 --on-unreachable deny --out /out/online.json'
NONCE=$(python3 -c "import json;print(json.load(open('lic/online.json'))['license']['nonce'])")

# enregistrer l'abonnement dans la base du serveur (valable loin dans le futur)
docker exec guard-licsrv python /w/tools/license-server/admin.py \
  register --nonce "$NONCE" --customer ACME --valid-until 2030-01-01

run() { docker run --rm --network host -v "${PWD}/lic/online.json:/license.json:ro" \
  -v "${PWD}/lic/proj:/src:ro" guard:prod docker --skip-runtime --path /src 2>&1 | grep -iE "licence"; }

echo "--- enregistrée : autorisée ---"; run
docker exec guard-licsrv python /w/tools/license-server/admin.py revoke --nonce "$NONCE"
echo "--- révoquée : refusée ---";     run

docker rm -f guard-licsrv
```

Résultat attendu : enregistrée → `exécution autorisée en ligne — N jour(s) de validité restant(s)` ; révoquée → `Démarrage refusé : activation refusée par le serveur : licence révoquée`.

> `--network host` permet au conteneur guard de joindre le serveur sur `127.0.0.1` (WSL/Linux). Sur Docker Desktop, utiliser plutôt l'adresse `host.docker.internal` dans le `--server` de la licence.

### Tester l'édition de production

Toutes les commandes se lancent **dans WSL (Ubuntu) ou sous Linux**, à la racine du dépôt. Les clés et licences de test restent dans un dossier `lic/` jetable (à ne jamais committer — l'ajouter à `.gitignore`).

**a) Générer une paire de clés, construire l'image, émettre une licence**

```bash
mkdir -p lic

# clé privée -> lic/test.key ; clé publique -> lic/test.pub
docker run --rm -v "${PWD}/tools/sign_license.py:/sign.py:ro" -v "${PWD}/lic:/out" \
  python:3.12-slim bash -c 'pip install -q cryptography; \
    python /sign.py keygen --out-private /out/test.key | grep -oE "[A-Za-z0-9+/]{42,}={0,2}" > /out/test.pub'

# image de production (la clé publique est compilée en dur ; compilation Nuitka : plusieurs minutes)
docker build -f Dockerfile.prod --build-arg GUARD_LICENSE_PUBKEY="$(cat lic/test.pub)" -t guard:prod .

# licence valide d'un an
docker run --rm -v "${PWD}/tools/sign_license.py:/sign.py:ro" -v "${PWD}/lic:/out" \
  python:3.12-slim bash -c 'pip install -q cryptography; \
    python /sign.py issue --key /out/test.key --customer "ACME" --days 365 --out /out/guard-license.json'
```

**b) Préparer une fixture et une licence falsifiée**

```bash
mkdir -p lic/proj
cat > lic/proj/pod.yaml <<'EOF'
apiVersion: v1
kind: Pod
metadata: {name: p}
spec:
  containers:
  - name: c
    image: nginx:latest
    securityContext: {privileged: true, runAsUser: 0}
EOF
cp lic/guard-license.json lic/bad.json && sed -i 's/"enterprise"/"ultimate"/' lic/bad.json
```

**c) Les tests**

```bash
# A. licence valide -> bandeau licence puis scan
docker run --rm -v "${PWD}/lic/guard-license.json:/license.json:ro" -v "${PWD}/lic/proj:/src:ro" \
  guard:prod kubernetes --path /src --skip-cluster --min-severity HIGH

# B. aucune licence -> refus
docker run --rm -v "${PWD}/lic/proj:/src:ro" guard:prod kubernetes --path /src --skip-cluster; echo "code=$?"

# C. licence falsifiée -> refus
docker run --rm -v "${PWD}/lic/bad.json:/license.json:ro" -v "${PWD}/lic/proj:/src:ro" \
  guard:prod kubernetes --path /src --skip-cluster; echo "code=$?"

# D. ni interpréteur Python ni shell : contournement impossible
docker run --rm --entrypoint python guard:prod /app/scripts/kubernetes.py --help; echo "code=$?"
docker run --rm --entrypoint /bin/sh guard:prod -c 'echo bypass'; echo "code=$?"

# E. tentative de neutralisation : la variable d'environnement ne doit rien changer
#    (le bandeau [licence] s'affiche quand même)
docker run --rm -e GUARD_LICENSE_PUBKEY= -v "${PWD}/lic/guard-license.json:/license.json:ro" \
  -v "${PWD}/lic/proj:/src:ro" guard:prod kubernetes --path /src --skip-cluster
```

Résultat attendu :
- **A** → `[licence] ACME — plan enterprise — valable jusqu'au ...` puis le rapport (`K8S-W01` privileged CRITICAL, `K8S-W04` root HIGH...) ;
- **B** → `Démarrage refusé : licence introuvable`, `code=3` ;
- **C** → `Démarrage refusé : signature de licence invalide`, `code=3` ;
- **D** → `exec: "python": executable file not found` puis `stat /bin/sh: no such file`, `code=127` pour chacun ;
- **E** → le bandeau licence s'affiche **quand même** : la clé compilée en dur ne peut pas être désactivée via l'environnement.

**d) Autres cas utiles**

```bash
# licence expirée (date d'expiration dans le passé)
docker run --rm -v "${PWD}/tools/sign_license.py:/sign.py:ro" -v "${PWD}/lic:/out" \
  python:3.12-slim bash -c 'pip install -q cryptography; \
    python /sign.py issue --key /out/test.key --customer "ACME" --days -1 --out /out/exp.json'
docker run --rm -v "${PWD}/lic/exp.json:/license.json:ro" -v "${PWD}/lic/proj:/src:ro" \
  guard:prod kubernetes --path /src --skip-cluster; echo "code=$?"   # -> licence expirée, code=3

# licence verrouillée à un cluster : récupérer l'UID puis émettre pour ce seul cluster
#   kubectl get namespace kube-system -o jsonpath='{.metadata.uid}'
#   python tools/sign_license.py issue --key editeur.key --clusters <uid> --out ...
```

**e) Nettoyer**

```bash
rm -rf lic
```

### Limite connue

Une cible air-gapped peut **reculer l'horloge** de sa machine pour prolonger une licence expirée, et le conteneur étant éphémère, cela ne peut pas être totalement empêché. La protection repose donc aussi sur la **valeur récurrente** (mises à jour des CVE et des scanners, qu'une licence périmée ne reçoit pas) et sur les **conditions contractuelles** de la licence. Le fichier signé est une bonne clôture, pas un coffre-fort.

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
- [x] Scanner Alloy, Promtail et Grafana Agent (`scripts/alloy.py`)
- [x] Scanner Ansible : configuration, secrets, tâches, inventaires, dépendances (`scripts/ansible.py`)
- [x] Scanner Azure Pipelines : pipelines et modèles YAML (`scripts/azure-pipelines.py`)
- [x] Scanner CircleCI : configuration, orbs, jobs, workflows (`scripts/circleci.py`)
- [x] Scanner Elastic : Elasticsearch, Kibana, Logstash, Beats (`scripts/elastic.py`)
- [x] Scanner Flux CD : sources, déploiements, secrets, installation (`scripts/fluxcd.py`)
- [x] Scanner GitHub Actions : déclencheurs, injection, permissions, secrets, dépendances (`scripts/github-actions.py`)
- [x] Scanner GitLab CI : injection, secrets, include, images, runners (`scripts/gitlab-ci.py`)
- [x] Scanner Grafana : accès, exposition, durcissement, sources de données (`scripts/grafana.py`)
- [x] Scanner Harness : pipelines, connecteurs, déclencheurs, delegate (`scripts/harness.py`)
- [x] Scanner Jenkins : pipelines, configuration JCasC, plugins, version (`scripts/jenkins.py`)
- [x] Scanner Loki : accès, exposition, droits, secrets, conservation des logs (`scripts/loki.py`)
- [x] Scanner Prometheus et Alertmanager : accès, API d'administration, exposition, secrets, alertes (`scripts/prometheus.py`)
- [x] Scanner Spinnaker : installation, configuration, pipelines (`scripts/spinnaker.py`)
- [x] Scanner Travis CI : configuration, imports, déploiements (`scripts/travis-ci.py`)
- [x] Choix des produits et mode `all` (synthèse globale, JSON fusionné)
- [x] Chart Helm pour déployer guard dans un cluster (CronJob / Job, ServiceAccount en lecture seule, sans `docker.sock`) (`charts/guard`)
- [ ] Scanners suivants : Vault, SonarQube...
