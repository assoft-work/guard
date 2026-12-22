# guard — serveur de licence (mode online). Image éditeur, détient la clé privée
# (montée à l'exécution via Vault/VSO, JAMAIS dans l'image).
#
# Build : harbor.homelab.local/guard/guard-license-server:<sha>  (CI Argo, édition
# « license-server »). Contexte = tools/license-server (server.py + admin.py).
FROM python:3.12-slim

# cryptography a des wheels manylinux : pas de compilateur requis.
RUN pip install --no-cache-dir "cryptography~=44.0" \
    && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin guard

WORKDIR /app
COPY server.py admin.py ./

ENV GUARD_LS_DB=/data/licenses.db \
    GUARD_LS_KEY=/keys/editor.key \
    GUARD_LS_PORT=8080 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10001
EXPOSE 8080

ENTRYPOINT ["python", "/app/server.py"]
