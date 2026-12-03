#!/usr/bin/env bash
# End-to-end SIEM test: real Splunk and real Elasticsearch (security on) in Docker, one after the
# other (both at once need more memory than a laptop's Docker usually has). Passwords, tokens and
# keys are random for each run and live only in a private temporary folder, never in the repository.
#
#   scripts/siem_lab.sh            both
#   scripts/siem_lab.sh splunk     or elastic
#   KEEP=1 scripts/siem_lab.sh     leave the containers running afterwards
#
# Splunk runs on its free trial licence; the script accepts the licence for this local container.
# Its HTTP Event Collector listens on plain HTTP here, because its default certificate names no host.
# Elasticsearch uses TLS with its own generated authority, and CogniSecure checks the certificate.
set -euo pipefail
cd "$(dirname "$0")/.."
docker info >/dev/null 2>&1 || { echo "BLOCKED: Docker is not running"; exit 3; }
SPLUNK_IMAGE="${SPLUNK_IMAGE:-splunk/splunk:9.4}"
ES_IMAGE="${ES_IMAGE:-docker.elastic.co/elasticsearch/elasticsearch:8.17.0}"
PY="${PYTHON:-python3}"
WORK="$(mktemp -d)"; chmod 700 "$WORK"
rand() { "$PY" -c 'import secrets; print(secrets.token_urlsafe(24))'; }
cleanup() {
  [ "${KEEP:-0}" = 1 ] || docker rm -f cs-siem-splunk cs-siem-es >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
targets=("${@:-splunk elastic}"); targets=(${targets[*]})
status=0

for t in "${targets[@]}"; do
  case "$t" in
  splunk)
    pass="Aa1-$(rand)"; token="$("$PY" -c 'import uuid; print(uuid.uuid4())')"
    docker rm -f cs-siem-splunk >/dev/null 2>&1 || true
    echo "== starting Splunk ($SPLUNK_IMAGE); the first start takes several minutes"
    docker run -d --name cs-siem-splunk --platform linux/amd64 -p 127.0.0.1:8088:8088 -p 127.0.0.1:8089:8089 \
      -e SPLUNK_START_ARGS=--accept-license -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
      -e SPLUNK_PASSWORD="$pass" -e SPLUNK_HEC_TOKEN="$token" -e SPLUNK_HEC_SSL=false "$SPLUNK_IMAGE" >/dev/null
    for _ in $(seq 1 180); do
      h="$(docker inspect -f '{{.State.Health.Status}}' cs-siem-splunk 2>/dev/null || echo gone)"
      [ "$h" = healthy ] && break
      [ "$h" = gone ] && { docker logs cs-siem-splunk 2>&1 | tail -30; exit 1; }
      sleep 5
    done
    [ "$h" = healthy ] || { echo "Splunk did not become healthy"; docker logs cs-siem-splunk 2>&1 | tail -30; exit 1; }
    docker exec cs-siem-splunk cat /opt/splunk/etc/auth/cacert.pem > "$WORK/splunk-ca.pem"
    curl -fsS "http://127.0.0.1:8088/services/collector/health" && echo
    SIEM_LIVE=1 SPLUNK_HEC_URL=http://127.0.0.1:8088 SPLUNK_HEC_TOKEN="$token" SPLUNK_PASSWORD="$pass" \
      SPLUNK_API_URL=https://127.0.0.1:8089 SPLUNK_API_CA="$WORK/splunk-ca.pem" \
      "$PY" -m pytest -p no:cacheprovider -v -s -rs tests/integration/test_siem_live.py -k splunk || status=1
    [ "${KEEP:-0}" = 1 ] || docker rm -f cs-siem-splunk >/dev/null
    ;;
  elastic)
    pass="$(rand)"
    docker rm -f cs-siem-es >/dev/null 2>&1 || true
    echo "== starting Elasticsearch ($ES_IMAGE) with security on"
    docker run -d --name cs-siem-es -p 127.0.0.1:9200:9200 -e discovery.type=single-node \
      -e ELASTIC_PASSWORD="$pass" -e ES_JAVA_OPTS="-Xms1g -Xmx1g" "$ES_IMAGE" >/dev/null
    for _ in $(seq 1 90); do
      docker exec cs-siem-es test -f /usr/share/elasticsearch/config/certs/http_ca.crt 2>/dev/null && \
        docker cp cs-siem-es:/usr/share/elasticsearch/config/certs/http_ca.crt "$WORK/es-ca.crt" 2>/dev/null && \
        curl -fsS --cacert "$WORK/es-ca.crt" -u "elastic:$pass" https://localhost:9200/_cluster/health >/dev/null 2>&1 && break
      sleep 3
    done
    # an API key that may only write and read CogniSecure's indices
    key="$(curl -fsS --cacert "$WORK/es-ca.crt" -u "elastic:$pass" -H 'Content-Type: application/json' \
      https://localhost:9200/_security/api_key -d '{"name":"cognisecure-forwarder","role_descriptors":{"cs":{"indices":[
        {"names":["cognisecure-*"],"privileges":["create_doc","create_index","auto_configure","read"]}]}}}' \
      | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["encoded"])')"
    SIEM_LIVE=1 ELASTIC_URL=https://localhost:9200 ELASTIC_API_KEY="$key" SIEM_CA_FILE="$WORK/es-ca.crt" \
      "$PY" -m pytest -p no:cacheprovider -v -s -rs tests/integration/test_siem_live.py -k elastic || status=1
    [ "${KEEP:-0}" = 1 ] || docker rm -f cs-siem-es >/dev/null
    ;;
  *) echo "unknown target $t (splunk or elastic)"; exit 2 ;;
  esac
done
exit $status
