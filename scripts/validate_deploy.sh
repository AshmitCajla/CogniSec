#!/usr/bin/env bash
# Check every deployment file with its own tool. Starts nothing and changes nothing.
# Needs Docker. The first run downloads the tool images.
set -uo pipefail
cd "$(dirname "$0")/.."
docker info >/dev/null 2>&1 || { echo "BLOCKED: Docker is not running"; exit 3; }
T=$(mktemp -d); failed=0; made_env=0
cleanup() { rm -rf "$T"; [ "$made_env" = 1 ] && rm -f .env; return 0; }
trap cleanup EXIT
check() { local name=$1; shift; if "$@" >"$T/out" 2>&1; then echo "PASS  $name"; else echo "FAIL  $name"; tail -15 "$T/out"; failed=1; fi; }
refuses() { # name, expected message, command...
  local name=$1 want=$2; shift 2
  if ! "$@" >"$T/out" 2>&1 && grep -q "$want" "$T/out"; then echo "PASS  $name"; else echo "FAIL  $name"; tail -5 "$T/out"; failed=1; fi; }
helm() { docker run --rm -v "$PWD/deploy/helm:/c:ro" alpine/helm:3.16.3 "$@"; }

check "helm lint" helm lint /c/cognisecure --set existingSecret=s
refuses "helm refuses to install without a Secret" "existingSecret is required" helm template r /c/cognisecure
refuses "helm refuses ingress without TLS" "tlsSecret is required" \
  helm template r /c/cognisecure --set existingSecret=s --set ingress.enabled=true
helm template r /c/cognisecure --set existingSecret=s --set ingress.enabled=true --set ingress.tlsSecret=t \
  --set-string config.extraEnv.NGFW_EXECUTE=1 --set 'networkPolicy.clientNamespaces={monitoring}' >"$T/k8s.yaml"
schemas() {
  docker run --rm -i ghcr.io/yannh/kubeconform:v0.6.7 -strict -summary - <"$T/k8s.yaml" | tee "$T/sum"
  grep -q "5 resources found.*Valid: 5, Invalid: 0, Errors: 0, Skipped: 0" "$T/sum"     # an empty input must not pass
}
check "kubernetes schemas (5 resources)" schemas
last_execute_is_off() { [ "$(grep 'name: NGFW_EXECUTE' "$T/k8s.yaml" | tail -1 | tr -d ' ')" = '-{name:NGFW_EXECUTE,value:"0"}' ]; }
check "helm values cannot turn enforcement on" last_execute_is_off
check "caddy" docker run --rm -e SITE_ADDRESS=localhost -e UPSTREAM=api:8000 \
  -v "$PWD/deploy/Caddyfile:/etc/caddy/Caddyfile:ro" caddy:2.8-alpine caddy validate --config /etc/caddy/Caddyfile
echo token >"$T/token"; chmod 755 "$T"; chmod 644 "$T/token"
check "prometheus configuration and alerts" docker run --rm --entrypoint promtool \
  -v "$PWD/deploy/prometheus.yml:/etc/prometheus/prometheus.yml:ro" -v "$T/token:/etc/prometheus/token:ro" \
  -v "$PWD/deploy/prometheus-alerts.yml:/etc/prometheus/alerts.yml:ro" prom/prometheus:v3.0.1 \
  check config /etc/prometheus/prometheus.yml
check "alertmanager configuration" docker run --rm --entrypoint amtool \
  -v "$PWD/deploy/alertmanager.yml:/a.yml:ro" prom/alertmanager:v0.28.0 check-config /a.yml
check "every alert fires when it should, and only then" docker run --rm --entrypoint promtool \
  -v "$PWD/deploy/prometheus-alerts.yml:/t/prometheus-alerts.yml:ro" -v "$PWD/tests/deployment/alert_tests.yml:/t/alert_tests.yml:ro" \
  prom/prometheus:v3.0.1 test rules /t/alert_tests.yml
check "envoy example" docker run --rm -v "$PWD/deploy/experimental/envoy-ext-authz.yaml:/e.yaml:ro" \
  envoyproxy/envoy:v1.31-latest envoy --mode validate -c /e.yaml
if [ ! -e .env ]; then (umask 077; : >.env); made_env=1; fi
for f in docker-compose.yml docker-compose.prod.yml docker-compose.gateway.yml lab/docker-compose.lab.yml; do
  check "$f" docker compose -f "$f" --profile '*' config -q
done
check "deploy/experimental/workers.yml" env REDIS_PASSWORD=x docker compose -f deploy/experimental/workers.yml config -q
exit $failed
