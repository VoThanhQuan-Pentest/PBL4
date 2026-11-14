#!/usr/bin/env bash
# Creates ONLY new rule-control certificate files, never existing CA or live application credentials.
set -euo pipefail
umask 077
root=${1:?Usage: bootstrap-rule-control-tls.sh /absolute/observability-secrets-root}
[[ "$root" == /* && -r "$root/monitor/ca.crt" && -r "$root/monitor/ca.key" ]] || exit 2
monitor="$root/monitor/rule-control"
web="$root/web/rule-control"
[[ ! -e "$monitor" && ! -e "$web" ]] || { printf 'Refusing to overwrite rule-control credentials.\n' >&2; exit 2; }
install -d -m 700 "$monitor" "$web"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cp "$root/monitor/ca.crt" "$monitor/ca.crt"
cp "$root/monitor/ca.crt" "$web/ca.crt"
openssl rand -hex 24 > "$web/client.password"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$monitor/server.key" >/dev/null 2>&1
openssl req -new -key "$monitor/server.key" -subj '/CN=flare-rule-control' -out "$work/server.csr"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nsubjectAltName=DNS:flare-rule-control,DNS:localhost,IP:10.20.10.20,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$work/server.ext"
openssl x509 -req -sha256 -days 180 -in "$work/server.csr" -CA "$root/monitor/ca.crt" -CAkey "$root/monitor/ca.key" -set_serial "0x$(openssl rand -hex 16)" -extfile "$work/server.ext" -out "$monitor/server.crt" >/dev/null 2>&1
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/client.key" >/dev/null 2>&1
openssl req -new -key "$work/client.key" -subj '/CN=flare-soc-rule-publisher' -out "$work/client.csr"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nextendedKeyUsage=clientAuth\n' > "$work/client.ext"
openssl x509 -req -sha256 -days 180 -in "$work/client.csr" -CA "$root/monitor/ca.crt" -CAkey "$root/monitor/ca.key" -set_serial "0x$(openssl rand -hex 16)" -extfile "$work/client.ext" -out "$work/client.crt" >/dev/null 2>&1
openssl pkcs12 -export -inkey "$work/client.key" -in "$work/client.crt" -certfile "$root/monitor/ca.crt" -out "$web/client.p12" -passout "file:$web/client.password"
openssl verify -CAfile "$root/monitor/ca.crt" "$monitor/server.crt" "$work/client.crt" > /dev/null
printf 'Created private rule-control TLS material. Set ownership to runtime UID before mounting; API key is provisioned separately.\n'
