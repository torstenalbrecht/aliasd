#!/bin/sh
# aliasd all-in-one: Postfix + aliasd handler + web UI
set -eu
DATA=${ALIASD_DATA_DIR:-/data}
mkdir -p "$DATA/tls"

# DKIM key: generate on first start, keep in the data volume
: "${ALIASD_DKIM_PRIVATE_KEY_PATH:=$DATA/dkim.key}"
export ALIASD_DKIM_PRIVATE_KEY_PATH
if [ ! -s "$ALIASD_DKIM_PRIVATE_KEY_PATH" ]; then
  echo "aliasd: generating DKIM key at $ALIASD_DKIM_PRIVATE_KEY_PATH"
  openssl genrsa -out "$ALIASD_DKIM_PRIVATE_KEY_PATH" 2048 2>/dev/null
fi
chown aliasd "$ALIASD_DKIM_PRIVATE_KEY_PATH" && chmod 400 "$ALIASD_DKIM_PRIVATE_KEY_PATH"

# STARTTLS certificate: self-signed fallback (fine for MX-to-MX opportunistic TLS)
CERT=${POSTFIX_TLS_CERT:-$DATA/tls/fullchain.pem}
KEY=${POSTFIX_TLS_KEY:-$DATA/tls/privkey.pem}
if [ ! -s "$CERT" ] || [ ! -s "$KEY" ]; then
  echo "aliasd: no TLS certificate found, creating self-signed one for ${ALIASD_HOSTNAME:-localhost}"
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=${ALIASD_HOSTNAME:-localhost}" \
    -keyout "$KEY" -out "$CERT" 2>/dev/null
  chmod 600 "$KEY"
fi

case "${1:-run}" in
  run)
    aliasd wait-db
    aliasd init-db
    aliasd postfix-config
    # fresh spool volume: create queue directories with correct ownership
    postfix set-permissions >/dev/null 2>&1 || true
    postfix check
    echo "aliasd: DKIM DNS record:"
    aliasd dkim-dns || true
    exec supervisord -c /etc/supervisor/aliasd.conf
    ;;
  *)
    exec "$@"
    ;;
esac
