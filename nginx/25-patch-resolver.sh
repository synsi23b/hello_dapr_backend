#!/bin/sh
set -eu

CONF="/etc/nginx/conf.d/default.conf"
if [ -f "$CONF" ] && grep -q "__DNS_RESOLVER__" "$CONF"; then
  NS="$(awk '/^nameserver[[:space:]]+/ { print $2; exit }' /etc/resolv.conf)"
  if [ -z "$NS" ]; then
    NS="168.63.129.16"
  fi
  case "$NS" in
    *:*) NS="[${NS}]" ;;
  esac
  sed -i "s/__DNS_RESOLVER__/${NS}/g" "$CONF"
fi
