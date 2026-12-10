# aliasd all-in-one: Postfix (MX) + aliasd mail handler + web UI/API
# Build from the repo root:
#   docker build -f docker/allinone/Dockerfile -t aliasd-mta .
FROM python:3.13-slim-trixie

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      postfix postfix-pgsql postfix-policyd-spf-python \
      supervisor gnupg openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin aliasd \
 # postfix must not try to deliver locally or rebuild aliases on start
 && postconf -e "alias_maps=" "alias_database=" "mydestination=localhost"

COPY pyproject.toml README.md /src/
COPY src /src/src
RUN python -m venv /opt/aliasd \
 && /opt/aliasd/bin/pip install --no-cache-dir /src \
 && rm -rf /src

COPY docker/allinone/supervisord.conf /etc/supervisor/aliasd.conf
COPY docker/allinone/entrypoint.sh /usr/local/bin/entrypoint.sh

ENV PATH=/opt/aliasd/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    ALIASD_DATA_DIR=/data \
    ALIASD_SMTP_LISTEN_HOST=127.0.0.1 \
    ALIASD_SMTP_LISTEN_PORT=20381 \
    ALIASD_RELAY_HOST=127.0.0.1 \
    ALIASD_RELAY_PORT=10025 \
    ALIASD_DKIM_PRIVATE_KEY_PATH=/data/dkim.key

VOLUME ["/data", "/var/spool/postfix"]
EXPOSE 25 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
  CMD python -c "import urllib.request,socket; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3); socket.create_connection(('127.0.0.1', 25), 3).close()" || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["run"]
