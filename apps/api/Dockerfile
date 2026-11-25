# API ClearSOC (FastAPI). Contexte de construction : la racine du dépôt (D-21).
#   docker compose build api
# Sert aussi au service ponctuel `migrate` (python -m clearsoc_db.migrate).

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
# Manifestes d'abord (couche de dépendances réutilisée tant que le lockfile ne change pas).
COPY pyproject.toml uv.lock .python-version ./
COPY packages/shared/pyproject.toml packages/shared/
COPY packages/db/pyproject.toml packages/db/
COPY packages/queue/pyproject.toml packages/queue/
COPY packages/connectors/pyproject.toml packages/connectors/
COPY apps/api/pyproject.toml apps/api/
COPY apps/agents/pyproject.toml apps/agents/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --no-dev --package clearsoc-api --no-install-workspace
COPY packages/shared/clearsoc_shared packages/shared/clearsoc_shared
COPY packages/db/clearsoc_db packages/db/clearsoc_db
COPY packages/queue/clearsoc_queue packages/queue/clearsoc_queue
COPY packages/connectors/clearsoc_connectors packages/connectors/clearsoc_connectors
COPY apps/api/clearsoc_api apps/api/clearsoc_api
# Sans cache : uv réutiliserait le wheel déjà construit d'un paquet du workspace tant que son
# pyproject.toml ne change pas, et l'image garderait l'ancien code. Les dépendances, elles, sont
# déjà installées par l'étape précédente.
RUN uv sync --no-dev --package clearsoc-api --no-editable --no-cache

# --- Image finale : l'environnement seul, sans uv ni sources -------------------
FROM ${PYTHON_IMAGE}
RUN groupadd --system --gid 10001 clearsoc \
    && useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin clearsoc
COPY --from=build /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
USER 10001:10001
EXPOSE 8000
# --no-proxy-headers : uvicorn ne réécrit jamais l'adresse du client ; seul
# clearsoc_api.security.clientip lit X-Forwarded-For, selon TRUSTED_PROXY_HOPS.
# --no-access-log : le journal d'accès est celui du point d'entrée (edge), qui voit le client.
CMD ["uvicorn", "clearsoc_api.app:create_app_from_env", "--factory", \
     "--host", "0.0.0.0", "--port", "8000", "--workers", "1", \
     "--no-proxy-headers", "--no-server-header", "--no-access-log"]
