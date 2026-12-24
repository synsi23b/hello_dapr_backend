FROM nginx:1.27-alpine

ARG NGINX_CONF=nginx.conf
ARG NGINX_DEST=/etc/nginx/templates/default.conf.template
COPY ${NGINX_CONF} ${NGINX_DEST}
COPY 25-patch-resolver.sh /docker-entrypoint.d/25-patch-resolver.sh
RUN chmod +x /docker-entrypoint.d/25-patch-resolver.sh
COPY html /usr/share/nginx/html

ENV NGINX_ENVSUBST_FILTER="(_URL$|^UI_AUTH_MODE$|^ENTRA_)"
ENV UI_AUTH_MODE="insecure-headers"
ENV ENTRA_TENANT_ID=""
ENV ENTRA_CLIENT_ID=""
ENV ENTRA_SCOPE=""

EXPOSE 80
