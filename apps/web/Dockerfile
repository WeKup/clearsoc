# Front ClearSOC (Next.js, serveur autonome). Contexte de construction : la racine du dépôt.
#   docker compose build web
# API_INTERNAL_URL est FIGÉ au build : Next écrit ses réécritures (/api/v1/… → API) dans
# routes-manifest.json et ne les relit pas au démarrage. La même valeur est donnée à
# l'exécution (écrans serveur, lib/api/server.ts).

ARG NODE_IMAGE=node:22.21.0-alpine3.22@sha256:bd26af08779f746650d95a2e4d653b0fd3c8030c44284b6b98d701c9b5eb66b9

FROM ${NODE_IMAGE} AS deps
WORKDIR /src
COPY apps/web/package.json apps/web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci --no-audit --no-fund

FROM deps AS build
COPY apps/web/ ./
ARG API_INTERNAL_URL=http://api:8000
ENV API_INTERNAL_URL=${API_INTERNAL_URL} \
    NEXT_OUTPUT=standalone \
    NEXT_TELEMETRY_DISABLED=1
RUN npx next build

# --- Image finale : serveur autonome, fichiers statiques, rien d'autre ----------
FROM ${NODE_IMAGE}
RUN addgroup -S -g 10001 clearsoc \
    && adduser -S -D -H -u 10001 -G clearsoc -s /sbin/nologin clearsoc
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3000
COPY --from=build /src/.next/standalone ./
COPY --from=build /src/.next/static ./.next/static
COPY --from=build /src/public ./public
USER 10001:10001
EXPOSE 3000
CMD ["node", "server.js"]
