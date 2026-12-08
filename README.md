# guard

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
| Docker | [scripts/docker.py](scripts/docker.py) | 91 contrôles : Dockerfiles, démon, versions vulnérables (runc, Engine, containerd, noyau), conteneurs, images. Voir [Lancer avec Docker](#lancer-avec-docker). |

## Lancer avec Docker

Les scripts sont packagés dans l'image `guard` (voir le [Dockerfile](Dockerfile)). L'image tourne avec un utilisateur **non-root** (UID 10001) et n'a besoin d'aucune installation Python sur la machine.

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

### 3. Lancer l'audit

Les commandes ci-dessous sont en PowerShell. Sous Linux/macOS, remplacer `${PWD}` par `"$PWD"` et `$GID` par `"$GID"`.

| Objectif | Commande |
|----------|----------|
| Audit runtime (démon, versions, conteneurs, images) | `docker run --rm --group-add $GID -v /var/run/docker.sock:/var/run/docker.sock guard:1.0` |
| Audit complet (runtime + Dockerfiles du dossier courant) | `docker run --rm --group-add $GID -v /var/run/docker.sock:/var/run/docker.sock -v ${PWD}:/src:ro guard:1.0 --path /src` |
| Dockerfiles uniquement (CI, sans accès à Docker) | `docker run --rm -v ${PWD}:/src:ro guard:1.0 --path /src --skip-runtime` |
| Uniquement HIGH et CRITICAL | ajouter `--min-severity HIGH` |
| Une seule image | ajouter `--image nginx:1.27` |
| Rapport JSON dans le dossier courant | `docker run --rm --group-add $GID -v /var/run/docker.sock:/var/run/docker.sock -v ${PWD}:/out guard:1.0 --json /out/rapport.json` |
| Échec (code 1) si HIGH ou plus (CI) | ajouter `--fail-on HIGH` |
| Liste des contrôles | `docker run --rm guard:1.0 --list-checks` |

### Remarques

- **Git Bash (Windows)** : préfixer les commandes par `MSYS_NO_PATHCONV=1`, sinon le chemin `/var/run/docker.sock` est réécrit.
- **Docker rootless** : le socket est `$XDG_RUNTIME_DIR/docker.sock` ; le monter à la place de `/var/run/docker.sock` (à gauche du `:`).
- **Rapport JSON « permission refusée »** : un ancien `rapport.json` créé en root ne peut pas être écrasé par l'utilisateur non-root ; le supprimer avant de relancer.
- Monter `docker.sock` donne l'équivalent d'un accès root à l'hôte : ne lancer `guard` que sur des machines de confiance. Le mode `--skip-runtime` n'en a pas besoin.
