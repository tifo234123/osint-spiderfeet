#!/bin/sh
set -eu

TOR_SOCKS_PORT="${TOR_SOCKS_PORT:-9050}"
TOR_CONTROL_PORT="${TOR_CONTROL_PORT:-9051}"
TOR_HTTP_TUNNEL_PORT="${TOR_HTTP_TUNNEL_PORT:-8118}"

healthcheck() {
    if [ -z "${TOR_CONTROL_PASSWORD:-}" ]; then
        echo "ERROR: TOR_CONTROL_PASSWORD is not set" >&2
        return 1
    fi

    escaped_pw=$(printf '%s' "$TOR_CONTROL_PASSWORD" | sed 's/\\/\\\\/g; s/"/\\"/g')
    response=$(
        printf 'AUTHENTICATE "%s"\r\nGETINFO status/bootstrap-phase\r\nQUIT\r\n' "$escaped_pw" \
            | nc -w 3 127.0.0.1 "$TOR_CONTROL_PORT" 2>/dev/null || true
    )

    if printf '%s\n' "$response" | grep -q 'PROGRESS=100'; then
        return 0
    fi
    return 1
}

if [ "${1:-}" = "healthcheck" ]; then
    healthcheck
    exit $?
fi

if [ -z "${TOR_CONTROL_PASSWORD:-}" ]; then
    echo "ERROR: TOR_CONTROL_PASSWORD must be set" >&2
    exit 1
fi

TOR_HASHED_PASSWORD=$(tor --hash-password "$TOR_CONTROL_PASSWORD" 2>/dev/null | grep '^16:' | tail -n 1)
if [ -z "$TOR_HASHED_PASSWORD" ]; then
    echo "ERROR: failed to generate HashedControlPassword" >&2
    exit 1
fi

sed \
    -e "s|\${TOR_SOCKS_PORT}|${TOR_SOCKS_PORT}|g" \
    -e "s|\${TOR_CONTROL_PORT}|${TOR_CONTROL_PORT}|g" \
    -e "s|\${TOR_HTTP_TUNNEL_PORT}|${TOR_HTTP_TUNNEL_PORT}|g" \
    -e "s|\${TOR_HASHED_PASSWORD}|${TOR_HASHED_PASSWORD}|g" \
    /etc/tor/torrc.template > /tmp/torrc

chmod 600 /tmp/torrc
unset TOR_HASHED_PASSWORD

exec tor -f /tmp/torrc
