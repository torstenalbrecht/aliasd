#!/bin/sh
# aliasd all-in-one: Postfix + aliasd handler + web UI
set -eu
DATA=${ALIASD_DATA_DIR:-/data}

# Container-internal wiring of the all-in-one image. Values from an .env
# written for the split setup (host.docker.internal, 0.0.0.0) would break
# mail delivery, so they are forced here.
for pair in ALIASD_SMTP_LISTEN_HOST=127.0.0.1 ALIASD_SMTP_LISTEN_PORT=20381 \
            ALIASD_RELAY_HOST=127.0.0.1 ALIASD_RELAY_PORT=10025; do
  name=${pair%%=*}; want=${pair#*=}
  eval "have=\${$name:-}"
  if [ -n "$have" ] && [ "$have" != "$want" ]; then
    echo "aliasd: WARNUNG: $name=$have aus .env ignoriert, im All-in-one-Image gilt $want (Zeile aus .env löschen)" >&2
  fi
  export "$name=$want"
done
mkdir -p "$DATA/tls"

# DKIM key: generate on first start, keep in the data volume
: "${ALIASD_DKIM_PRIVATE_KEY_PATH:=$DATA/dkim.key}"
export ALIASD_DKIM_PRIVATE_KEY_PATH
case "$ALIASD_DKIM_PRIVATE_KEY_PATH" in
  "$DATA"/*) ;;
  *)
    echo "aliasd: FEHLER: ALIASD_DKIM_PRIVATE_KEY_PATH=$ALIASD_DKIM_PRIVATE_KEY_PATH liegt nicht im Datenvolume $DATA." >&2
    echo "aliasd: Ein Schlüssel dort ginge beim Neustart verloren. In .env auf $DATA/dkim.key setzen oder die Zeile löschen." >&2
    exit 1
    ;;
esac
if [ ! -s "$ALIASD_DKIM_PRIVATE_KEY_PATH" ]; then
  echo "aliasd: generating DKIM key at $ALIASD_DKIM_PRIVATE_KEY_PATH"
  mkdir -p "$(dirname "$ALIASD_DKIM_PRIVATE_KEY_PATH")"
  if ! err=$(openssl genrsa -out "$ALIASD_DKIM_PRIVATE_KEY_PATH" 2048 2>&1); then
    echo "aliasd: FEHLER beim Erzeugen des DKIM-Schlüssels: $err" >&2
    exit 1
  fi
fi
chown aliasd "$ALIASD_DKIM_PRIVATE_KEY_PATH" && chmod 400 "$ALIASD_DKIM_PRIVATE_KEY_PATH"

# TLS certificate: Let's Encrypt via Cloudflare DNS-01 if configured,
# self-signed fallback until then (the worker swaps it in and reloads)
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
    # keep Docker's resolver config: Unbound forwards compose names (db, redis) to it
    # (Unbound is not running yet, so the setup below must use Docker's resolver)
    if grep -q "aliasd: unbound" /etc/resolv.conf 2>/dev/null; then
      cat /etc/resolv.conf.docker > /etc/resolv.conf
    else
      cp /etc/resolv.conf /etc/resolv.conf.docker
    fi
    aliasd wait-db
    aliasd init-db
    if [ -n "${ALIASD_CF_API_TOKEN:-}" ] && [ -n "${ALIASD_ACME_EMAIL:-}" ]; then
      aliasd cert --quiet || echo "aliasd: ACME failed, keeping current certificate (worker retries)"
    fi
    aliasd mail-config
    # DNSSEC trust anchor for unbound (falls back to the built-in anchor offline)
    mkdir -p /var/lib/unbound && chown unbound /var/lib/unbound 2>/dev/null || true
    unbound-anchor -a /var/lib/unbound/root.key >/dev/null 2>&1 || true
    [ -s /var/lib/unbound/root.key ] || cp /usr/share/dns/root.key /var/lib/unbound/root.key
    chown unbound /var/lib/unbound/root.key 2>/dev/null || true
    mkdir -p /run/dovecot /var/lib/rspamd && chown _rspamd:_rspamd /var/lib/rspamd
    # fresh spool volume: create queue directories with correct ownership
    postfix set-permissions >/dev/null 2>&1 || true
    postfix check
    echo "aliasd: DKIM DNS record:"
    aliasd dkim-dns || true
    if [ "${ALIASD_OUTBOUND_DANE:-true}" = "true" ]; then
      # From here on the container resolves through Unbound (validating, for DANE).
      # Unbound starts first under supervisord; compose names go to Docker's DNS.
      {
        echo "# aliasd: unbound (Docker's original: /etc/resolv.conf.docker)"
        echo "nameserver 127.0.0.1"
        grep '^search' /etc/resolv.conf.docker || true
        echo "options edns0 trust-ad ndots:0 timeout:2 attempts:3"
      } > /etc/resolv.conf.aliasd
      cat /etc/resolv.conf.aliasd > /etc/resolv.conf
    elif grep -q "aliasd: unbound" /etc/resolv.conf 2>/dev/null; then
      cat /etc/resolv.conf.docker > /etc/resolv.conf
    fi
    exec supervisord -c /etc/supervisor/aliasd.conf
    ;;
  *)
    exec "$@"
    ;;
esac
