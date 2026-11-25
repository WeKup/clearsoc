# Agents ClearSOC (Triage, Analyst, poller, maintenance) et simulateur (D-19).
# Contexte de construction : la racine du dépôt (D-21).
#   docker compose build agents
#   docker compose build --build-arg GEOIP_REFRESH=2026-12 agents   # nouvelle base DB-IP

ARG PYTHON_IMAGE=python:3.12.14-slim-bookworm@sha256:392307d22300de8b5986851a12d9176dfc0fc073e65bf6523ebd7dcbeb23564e
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.6@sha256:af22a52f5eafef3d78e551599d405c02df61919d18028f0cea8eda93bc9986d0

FROM ${UV_IMAGE} AS uv

# --- Dépendances et paquets du workspace, installés dans /opt/venv -------------
FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_FROZEN=1
WORKDIR /src
COPY pyproject.toml uv.lock .python-version ./
COPY packages/shared/pyproject.toml packages/shared/
COPY packages/db/pyproject.toml packages/db/
COPY packages/queue/pyproject.toml packages/queue/
COPY packages/connectors/pyproject.toml packages/connectors/
COPY apps/api/pyproject.toml apps/api/
COPY apps/agents/pyproject.toml apps/agents/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --no-dev --package clearsoc-agents --no-install-workspace
COPY packages/shared/clearsoc_shared packages/shared/clearsoc_shared
COPY packages/db/clearsoc_db packages/db/clearsoc_db
COPY packages/queue/clearsoc_queue packages/queue/clearsoc_queue
COPY packages/connectors/clearsoc_connectors packages/connectors/clearsoc_connectors
COPY apps/agents/clearsoc_agents apps/agents/clearsoc_agents
# Sans cache : uv réutiliserait le wheel déjà construit d'un paquet du workspace tant que son
# pyproject.toml ne change pas, et l'image garderait l'ancien code. Les dépendances, elles, sont
# déjà installées par l'étape précédente.
RUN uv sync --no-dev --package clearsoc-agents --no-editable --no-cache

# --- Base de géolocalisation : téléchargée PENDANT LA CONSTRUCTION, jamais au démarrage --
# Mêmes vérifications qu'à la main (taille, type City, adresse témoin). Licence CC BY 4.0 :
# l'attribution est écrite à côté de la base (dbip-city-lite.json) et dans NOTICE.md.
FROM build AS geoip
ENV PATH=/opt/venv/bin:$PATH
WORKDIR /geo
COPY scripts/__init__.py scripts/refresh_geoip.py scripts/
# Changer cette valeur force un nouveau téléchargement (sinon la couche est réutilisée).
ARG GEOIP_REFRESH=initial
RUN echo "GeoIP ${GEOIP_REFRESH}" \
    && python -m scripts.refresh_geoip --target /geo/out/dbip-city-lite.mmdb

# --- Image finale -------------------------------------------------------------
FROM ${PYTHON_IMAGE}
LABEL org.opencontainers.image.title="clearsoc-agents" \
      org.opencontainers.image.description="IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
RUN groupadd --system --gid 10001 clearsoc \
    && useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin clearsoc
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
# Simulateur et scénarios (client HTTP de l'API, D-19). Rien d'autre du dossier scripts/.
COPY scripts/__init__.py scripts/simulate.py scripts/
COPY scripts/scenarios scripts/scenarios
COPY --from=geoip /geo/out/ data/geoip/
COPY docs/NOTICE.md NOTICE.md
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GEOIP_DATABASE=/app/data/geoip/dbip-city-lite.mmdb
USER 10001:10001
CMD ["python", "-m", "clearsoc_agents.runner"]
