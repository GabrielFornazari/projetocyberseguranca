#!/usr/bin/env bash
set -euo pipefail
PROVIDER=${AUTH_ISSUER:-https://127.0.0.1:8444}
PORTAL=${APP_ORIGIN:-https://localhost:8443}
CA=${OIDC_CA_FILE:-var/localhost.crt}

call() {
    curl --silent --show-error --cacert "$CA" --include "$@"
    printf '\n'
}

case "${1:-basico}" in
    basico)
        call "$PROVIDER/.well-known/openid-configuration"
        call "$PROVIDER/jwks.json"
        call "$PROVIDER/userinfo"
        call "$PORTAL/"
        call "$PORTAL/entrar"
        call "$PORTAL/admin"
        ;;
    cadastro)
        call "$PORTAL/registrar"
        call "$PROVIDER/registrar"
        ;;
    autorizar)
        # Copie a URL de Location retornada em /entrar.
        call "${2:?Informe a URL completa de autorização}" --cookie-jar "${COOKIE_JAR:?Informe COOKIE_JAR}"
        ;;
    consentir)
        : "${COOKIE_JAR:?Informe COOKIE_JAR}"
        call "$PROVIDER/authorize" --cookie "$COOKIE_JAR" --cookie-jar "$COOKIE_JAR" \
            --data-urlencode "csrf=${2:?Informe o CSRF do formulário}" \
            --data-urlencode "action=${3:-allow}"
        ;;
    token)
        # Dados de uma autorização de demonstração, criada para a coleção.
        # O valor do segredo entra por stdin no curl para evitar o argumento de processo.
        : "${OIDC_CLIENT_SECRET:?Exporte OIDC_CLIENT_SECRET}"
        printf '%s' "$OIDC_CLIENT_SECRET" | call "$PROVIDER/token" \
            --data-urlencode "client_secret@-" \
            --data-urlencode "client_id=${OIDC_CLIENT_ID:-app-cybersecurity-33506}" \
            --data-urlencode "grant_type=authorization_code" \
            --data-urlencode "code=${2:?Informe o código}" \
            --data-urlencode "code_verifier=${3:?Informe o verifier}" \
            --data-urlencode "redirect_uri=${OIDC_REDIRECT_URI:-$PORTAL/callback}"
        ;;
    userinfo)
        # Informe o access token via variável de ambiente em um terminal descartável.
        : "${ACCESS_TOKEN:?Exporte ACCESS_TOKEN}"
        printf 'header = "Authorization: Bearer %s"\n' "$ACCESS_TOKEN" |
            call --config - "$PROVIDER/userinfo" --request "${2:-GET}"
        ;;
    logout)
        : "${COOKIE_JAR:?Informe COOKIE_JAR}"
        call "$PROVIDER/logout" --cookie "$COOKIE_JAR" --cookie-jar "$COOKIE_JAR"
        ;;
    sair-provedor|sair-portal)
        : "${COOKIE_JAR:?Informe COOKIE_JAR}"
        origin="$PROVIDER"
        if [[ "$1" == sair-portal ]]; then origin="$PORTAL"; fi
        call "$origin/logout" --cookie "$COOKIE_JAR" --cookie-jar "$COOKIE_JAR" \
            --data-urlencode "csrf=${2:?Informe o CSRF do formulário}"
        ;;
    *)
        printf '%s\n' 'Uso: scripts/colecao-curl.sh [basico|cadastro|autorizar|consentir|token|userinfo|logout|sair-provedor|sair-portal]' >&2
        exit 2
        ;;
esac
