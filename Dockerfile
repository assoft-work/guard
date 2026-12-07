# Image qui exécute les scripts de scan de vulnérabilités (dossier scripts/)
#
# Build :
#   docker build -t guard:1.0 .
#
# Exécution (socket Docker monté + groupe propriétaire du socket) :
#   Docker Desktop : docker run --rm --group-add 0 -v /var/run/docker.sock:/var/run/docker.sock guard:1.0
#   Linux          : docker run --rm --group-add $(stat -c %g /var/run/docker.sock) -v /var/run/docker.sock:/var/run/docker.sock guard:1.0

ARG DOCKER_VERSION=27

# Binaire docker récupéré depuis l'image officielle
FROM docker:${DOCKER_VERSION}-cli AS docker-cli

FROM python:3.12-slim

LABEL org.opencontainers.image.title="guard" \
      org.opencontainers.image.description="Scanners de vulnérabilités DevSecOps"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker

# Utilisateur non-root dédié
RUN groupadd --system --gid 10001 guard \
 && useradd --system --uid 10001 --gid guard --no-create-home --shell /usr/sbin/nologin guard

WORKDIR /app
COPY --chown=root:root --chmod=755 scripts/ /app/scripts/

# Le socket Docker appartient à un groupe de l'hôte : l'ajouter au lancement
# avec --group-add (0 sur Docker Desktop, GID du groupe docker sur Linux :
# stat -c %g /var/run/docker.sock).
USER 10001:10001

ENTRYPOINT ["python", "/app/scripts/docker.py"]
CMD []
