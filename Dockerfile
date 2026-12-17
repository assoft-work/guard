# Image qui exécute les scanners de vulnérabilités (dossier scripts/)
#
# Build :
#   docker build --pull -t guard:1.0 .
#
# Utilisation : guard:1.0 <outil> [options]
#   (outil : docker | kubernetes | openshift | helm | argocd | terraform | alloy | ansible | azure-pipelines | circleci | elastic | fluxcd | github-actions | gitlab-ci | grafana | harness | jenkins | loki | prometheus | spinnaker | travis-ci | all ; docker par défaut)
#   docker run --rm --group-add 0 -v /var/run/docker.sock:/var/run/docker.sock guard:1.0 docker
#   docker run --rm -v ${PWD}:/src:ro guard:1.0 kubernetes --path /src --skip-cluster
# Voir le README pour toutes les commandes.

ARG DOCKER_VERSION=27
ARG KUBECTL_VERSION=v1.34.2
ARG HELM_VERSION=v3.16.3

# ---- Binaire docker récupéré depuis l'image officielle ----------------------
FROM docker:${DOCKER_VERSION}-cli AS docker-cli

# ---- kubectl et helm téléchargés et vérifiés par checksum -------------------
FROM alpine:3.22 AS k8s-tools
ARG KUBECTL_VERSION
ARG HELM_VERSION
ARG TARGETARCH=amd64
RUN apk add --no-cache curl \
 && curl -fsSLo /kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl" \
 && echo "$(curl -fsSL https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl.sha256)  /kubectl" | sha256sum -c - \
 && curl -fsSLo /helm.tgz "https://get.helm.sh/helm-${HELM_VERSION}-linux-${TARGETARCH}.tar.gz" \
 && echo "$(curl -fsSL https://get.helm.sh/helm-${HELM_VERSION}-linux-${TARGETARCH}.tar.gz.sha256sum | cut -d' ' -f1)  /helm.tgz" | sha256sum -c - \
 && tar -xzf /helm.tgz -C / \
 && install -m 0755 /kubectl /usr/local/bin/kubectl \
 && install -m 0755 /linux-${TARGETARCH}/helm /usr/local/bin/helm

# ---- Image finale -----------------------------------------------------------
FROM python:3.12-slim

LABEL org.opencontainers.image.title="guard" \
      org.opencontainers.image.description="Scanners de vulnérabilités DevSecOps"

# HOME et caches dans /tmp : l'utilisateur non-root n'a pas de répertoire personnel
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    HELM_CACHE_HOME=/tmp/helm/cache \
    HELM_CONFIG_HOME=/tmp/helm/config \
    HELM_DATA_HOME=/tmp/helm/data

COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=k8s-tools /usr/local/bin/kubectl /usr/local/bin/helm /usr/local/bin/

# PyYAML : lecture des manifests Kubernetes et des charts Helm
# cryptography : vérification de la licence Ed25519 quand le gate est activé
# (gate inerte sans clé ; activable en dev avec -e GUARD_LICENSE_PUBKEY=, cf. entrypoint.py)
RUN pip install --no-cache-dir pyyaml==6.0.2 python-hcl2==7.3.1 cryptography==44.0.0

# Utilisateur non-root dédié
RUN groupadd --system --gid 10001 guard \
 && useradd --system --uid 10001 --gid guard --no-create-home --shell /usr/sbin/nologin guard

WORKDIR /app
COPY --chown=root:root --chmod=755 entrypoint.py /app/entrypoint.py
COPY --chown=root:root --chmod=755 scripts/ /app/scripts/

# Le socket Docker appartient à un groupe de l'hôte : l'ajouter au lancement
# avec --group-add (0 sur Docker Desktop, GID du groupe docker sur Linux).
USER 10001:10001

ENTRYPOINT ["python", "/app/entrypoint.py"]
CMD []
