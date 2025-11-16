#!/usr/bin/env bash#!/usr/bin/env bash#!/usr/bin/env bash

set -euo pipefail

mkdir -p certsset -euo pipefailset -euo pipefail

cd certs

mkdir -p certsmkdir -p certs

# CA

openssl genrsa -out ca.key 4096cd certscd certs

openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 -subj "/CN=Demo CA" -out ca.pem



# function to create leaf cert

mkcert(){

NAME=$1

openssl genrsa -out ${NAME}.key 2048# CA# CA

openssl req -new -key ${NAME}.key -subj "/CN=${NAME}" -out ${NAME}.csr

cat > ${NAME}.ext <<EOFopenssl genrsa -out ca.key 4096openssl genrsa -out ca.key 4096

basicConstraints=CA:FALSE

keyUsage = digitalSignature, keyEnciphermentopenssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 -subj "/CN=Demo CA" -out ca.pemopenssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 -subj "/CN=Demo CA" -out ca.pem

extendedKeyUsage = serverAuth, clientAuth

subjectAltName = @alt_names

[alt_names]

DNS.1 = ${NAME}

DNS.2 = localhost

EOF# function to create leaf cert# function to create leaf cert

openssl x509 -req -in ${NAME}.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out ${NAME}.pem -days 825 -sha256 -extfile ${NAME}.ext

}mkcert(){mkcert(){



mkcert edgeNAME=$1NAME=$1

mkcert ext-authz

mkcert appopenssl genrsa -out ${NAME}.key 2048openssl genrsa -out ${NAME}.key 2048



# Friendly copies used by services (Envoy uses edge.pem/key for mTLS to ext-authz)openssl req -new -key ${NAME}.key -subj "/CN=${NAME}" -out ${NAME}.csropenssl req -new -key ${NAME}.key -subj "/CN=${NAME}" -out ${NAME}.csr

cp ext-authz.pem server.pem || true

cp ext-authz.key server.key || truecat > ${NAME}.ext <<EOFcat > ${NAME}.ext <<EOF



echo "Certificates generated in ./certs"basicConstraints=CA:FALSEbasicConstraints=CA:FALSE

keyUsage = digitalSignature, keyEnciphermentkeyUsage = digitalSignature, keyEncipherment

extendedKeyUsage = serverAuth, clientAuthextendedKeyUsage = serverAuth, clientAuth

subjectAltName = @alt_namessubjectAltName = @alt_names

[alt_names][alt_names]

DNS.1 = ${NAME}DNS.1 = ${NAME}

DNS.2 = localhostDNS.2 = localhost

EOFEOF

openssl x509 -req -in ${NAME}.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out ${NAME}.pem -days 825 -sha256 -extfile ${NAME}.extopenssl x509 -req -in ${NAME}.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out ${NAME}.pem -days 825 -sha256 -extfile ${NAME}.ext

}}





mkcert edgemkcert edge

mkcert ext-authzmkcert ext-authz

mkcert appmkcert app





# Friendly copies used by services (Envoy uses edge.pem/key for mTLS to ext-authz)# Friendly copies used by services (Envoy uses edge.pem/key for mTLS to ext-authz)

cp ext-authz.pem server.pem || truecp ext-authz.pem server.pem || true

cp ext-authz.key server.key || truecp ext-authz.key server.key || true





echo "Certificates generated in ./certs"echo "Certificates generated in ./certs"