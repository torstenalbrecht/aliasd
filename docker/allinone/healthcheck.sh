#!/bin/sh
# Container health: every supervised process RUNNING and the web app answers.
status=$(supervisorctl -c /etc/supervisor/aliasd.conf status 2>&1) || true
if [ -z "$status" ] || echo "$status" | grep -qv ' RUNNING '; then
  echo "$status" | grep -v ' RUNNING '
  exit 1
fi
exec /opt/aliasd/bin/python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=5)"
