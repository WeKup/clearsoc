# Point d'entrée ClearSOC (nginx sans privilège, port 8080). Contexte : la racine du dépôt.
#   docker compose build edge

ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.28.0-alpine@sha256:c97ff0bf7cbae369953c6da1232ec14ad9f971d66360c5698db0856a4cd657a0

FROM ${NGINX_IMAGE}
USER root
# Seule notre configuration : ni site par défaut, ni gabarits réécrits au démarrage.
RUN rm -f /etc/nginx/conf.d/default.conf
COPY apps/edge/nginx.conf /etc/nginx/nginx.conf
USER 101:101
EXPOSE 8080
