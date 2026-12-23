FROM nginx:1.27-alpine

ARG NGINX_CONF=nginx.conf
ARG NGINX_DEST=/etc/nginx/conf.d/default.conf
COPY ${NGINX_CONF} ${NGINX_DEST}
COPY html /usr/share/nginx/html

EXPOSE 80
