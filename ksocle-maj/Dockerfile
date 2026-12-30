# SPDX-License-Identifier: AGPL-3.0-or-later
# ksocle-maj — service de mise à jour des applis Docker Compose (bibliothèque standard Python, aucun paquet ajouté).
# Image non root, système de fichiers en lecture seule possible, aucun accès direct au socket Docker : il passe par le
# proxy de socket filtrant du compose (docs/integration.md, « Mise à jour en Docker : ksocle-maj »).
# Construction (GitHub Actions, .github/workflows/ksocle-maj.yml) :
#   docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION=0.1.1 -f ksocle-maj/Dockerfile ksocle-maj
# images de base épinglées par empreinte (tag@sha256) ; Dependabot (.github/dependabot.yml) propose les mises à jour
FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f

ARG VERSION=0.0.0
LABEL org.opencontainers.image.title="ksocle-maj" \
      org.opencontainers.image.description="Update service for Docker Compose deployments of the k* applications" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.source="https://github.com/komavil/ksocle-immuable-app" \
      org.opencontainers.image.vendor="Gregory Roche"

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /opt/ksocle-maj
COPY ksocle_maj/ /opt/ksocle-maj/ksocle_maj/
# /run/ksocle-maj : volume partagé avec l'appli (jeton) ; créé ici pour qu'un volume nommé vide en hérite les droits
RUN groupadd -g 10001 ksocle-maj && useradd -u 10001 -g 10001 -M -d /nonexistent -s /usr/sbin/nologin ksocle-maj \
 && mkdir -p /run/ksocle-maj && chown 10001:10001 /run/ksocle-maj && chmod 755 /run/ksocle-maj
USER 10001:10001

EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["python", "-m", "ksocle_maj", "sante"]
CMD ["python", "-m", "ksocle_maj"]
