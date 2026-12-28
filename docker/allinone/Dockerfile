# aliasd all-in-one mail server:
#   Postfix (MX 25, submission 465/587) + Dovecot (IMAPS 993, LMTP, Sieve, Quota)
#   + rspamd (spam, DKIM signing) + aliasd (aliases, web UI/API, DNS/ACME worker)
# Build from the repo root:
#   docker build -f docker/allinone/Dockerfile -t aliasd-mta .
#
# The container starts as root on purpose: Postfix, Dovecot and rspamd need it for
# ports < 1024 and drop privileges themselves; the aliasd web UI and SMTP handler
# run as the user "aliasd" (see supervisord.conf).
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      postfix postfix-pgsql \
      dovecot-imapd dovecot-lmtpd dovecot-pgsql dovecot-sieve \
      rspamd unbound dns-root-data supervisor \
      python3 python3-venv gnupg openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin aliasd \
 && groupadd --gid 5000 vmail \
 && useradd --system --uid 5000 --gid 5000 --home-dir /data/vmail --shell /usr/sbin/nologin vmail \
 && postconf -e "alias_maps=" "alias_database=" "mydestination=localhost"

COPY pyproject.toml README.md /src/
COPY src /src/src
RUN python3 -m venv /opt/aliasd \
 && /opt/aliasd/bin/pip install --no-cache-dir "/src[mta]" \
 && rm -rf /src

COPY docker/allinone/supervisord.conf /etc/supervisor/aliasd.conf
COPY docker/allinone/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY docker/allinone/healthcheck.sh /usr/local/bin/healthcheck.sh

# ALIASD_DKIM_PRIVATE_KEY_PATH is only a path, the key itself lives in the /data volume.
# trivy:ignore:DS-0031
ENV PATH=/opt/aliasd/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    ALIASD_DATA_DIR=/data \
    ALIASD_SMTP_LISTEN_HOST=127.0.0.1 \
    ALIASD_SMTP_LISTEN_PORT=20381 \
    ALIASD_RELAY_HOST=127.0.0.1 \
    ALIASD_RELAY_PORT=10025 \
    ALIASD_DKIM_PRIVATE_KEY_PATH=/data/dkim.key \
    ALIASD_REDIS_HOST=redis

# /data: dkim.key, tls/, letsencrypt/, vmail/ (all mailboxes!)
VOLUME ["/data", "/var/spool/postfix"]
EXPOSE 25 465 587 993 8000

# Health = all supervised processes RUNNING + web answers. No TCP probes on the
# mail ports: those would log "lost connection after CONNECT" every 30 s.
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s \
  CMD /usr/local/bin/healthcheck.sh

# nosemgrep: missing-user-entrypoint
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
# nosemgrep: missing-user
CMD ["run"]
