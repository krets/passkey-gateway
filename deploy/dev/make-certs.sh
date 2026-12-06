#!/bin/sh
# Local CA + wildcard cert for *.pk.test (the zone) and *.other.test (outside it, for
# the handoff), and the SPKI pin Chromium uses to trust it.
set -e
cd "$(dirname "$0")" && mkdir -p certs && cd certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -subj "/CN=pk.test dev CA" -keyout ca.key -out ca.crt 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=pk.test" \
  -keyout tls.key -out tls.csr 2>/dev/null
printf "subjectAltName=DNS:pk.test,DNS:*.pk.test,DNS:*.other.test\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n" > ext
openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 -extfile ext -out tls.crt 2>/dev/null
cat tls.crt ca.crt > fullchain.crt
openssl x509 -in tls.crt -pubkey -noout | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | base64 > spki.txt
