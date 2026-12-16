#!/bin/sh
set -eu

CERTS_DIR="/certs"
CA_KEY="${CERTS_DIR}/dev-ca.key"
CA_CRT="${CERTS_DIR}/dev-ca.crt"
LEAF_KEY="${CERTS_DIR}/dev.key"
LEAF_CSR="${CERTS_DIR}/dev.csr"
LEAF_CRT="${CERTS_DIR}/dev.crt"
LEAF_P12="${CERTS_DIR}/dev.p12"
CA_BUNDLE="${CERTS_DIR}/ca-bundle.crt"

mkdir -p "${CERTS_DIR}"

if [ -f "${LEAF_P12}" ] && [ -f "${CA_CRT}" ] && [ -f "${CA_BUNDLE}" ] && [ -f "${LEAF_CRT}" ] && [ -f "${LEAF_KEY}" ]; then
  chmod 0644 "${CA_CRT}" "${CA_BUNDLE}" "${LEAF_CRT}" "${LEAF_KEY}" "${LEAF_P12}"
  exit 0
fi

CA_EXT="${CERTS_DIR}/.ca-ext.cnf"
LEAF_EXT="${CERTS_DIR}/.leaf-ext.cnf"
cleanup() {
  rm -f "${LEAF_CSR}" "${CA_EXT}" "${LEAF_EXT}" "${CERTS_DIR}/dev-ca.srl"
}
trap cleanup EXIT

cat > "${CA_EXT}" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
CN = hello-dapr-dev-ca

[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "${CA_KEY}" \
  -out "${CA_CRT}" \
  -days 3650 \
  -config "${CA_EXT}" \
  -extensions v3_ca

cat > "${LEAF_EXT}" <<'EOF'
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = DNS:azurite,DNS:lowkey.vault.azure.net,DNS:lowkey-vault,DNS:localhost,IP:127.0.0.1
EOF

openssl req -newkey rsa:2048 -nodes \
  -keyout "${LEAF_KEY}" \
  -out "${LEAF_CSR}" \
  -subj "/CN=lowkey.vault.azure.net"

openssl x509 -req \
  -in "${LEAF_CSR}" \
  -CA "${CA_CRT}" \
  -CAkey "${CA_KEY}" \
  -CAcreateserial \
  -out "${LEAF_CRT}" \
  -days 730 \
  -extfile "${LEAF_EXT}"

openssl pkcs12 -export \
  -in "${LEAF_CRT}" \
  -inkey "${LEAF_KEY}" \
  -certfile "${CA_CRT}" \
  -name lowkey \
  -out "${LEAF_P12}" \
  -passout pass:changeit

if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
  cat /etc/ssl/certs/ca-certificates.crt > "${CA_BUNDLE}"
  printf '\n' >> "${CA_BUNDLE}"
  cat "${CA_CRT}" >> "${CA_BUNDLE}"
else
  cp "${CA_CRT}" "${CA_BUNDLE}"
fi

chmod 0600 "${CA_KEY}"
chmod 0644 "${CA_CRT}" "${CA_BUNDLE}" "${LEAF_CRT}" "${LEAF_KEY}" "${LEAF_P12}"
