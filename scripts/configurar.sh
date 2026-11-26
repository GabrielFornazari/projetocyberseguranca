#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
mkdir -p var
if [[ ! -e .env ]]; then
    sed "s/^OIDC_CLIENT_SECRET=$/OIDC_CLIENT_SECRET=$(openssl rand -hex 32)/" .env.example > .env
fi
if [[ ! -e var/localhost.crt && ! -e var/localhost.key ]]; then
    openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 365 \
        -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
        -keyout var/localhost.key -out var/localhost.crt
fi
printf '%s\n' 'Configuração local pronta. Certificado de desenvolvimento em var/localhost.crt.'
