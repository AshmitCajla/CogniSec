#!/usr/bin/env bash
# Deploy CogniSecure (API + console) and Redis to a local kind cluster with the Helm chart, then test it.
#
#   scripts/k8s_smoke.sh                 create the kind cluster "cognisecure" if needed, deploy, test
#   KEEP=1 scripts/k8s_smoke.sh          leave it running (console: kubectl -n cognisecure port-forward svc/ngfw 8443:80)
#   IMAGE=cognisecure/ngfw:x scripts/k8s_smoke.sh   use an image you built (default: build one now)
#
# Passive / API mode only. A pod on kind (Kubernetes in Docker) has no access to the host's packet
# path, so the chart keeps NFQUEUE enforcement off (NGFW_BACKEND=dryrun), and DPDK needs dedicated
# NICs and hugepages that Docker Desktop does not have. See docs/PROPOSAL_PLATFORM.md.
set -uo pipefail
cd "$(dirname "$0")/.."
CLUSTER="${CLUSTER:-cognisecure}"; NS=cognisecure; REL=ngfw
IMAGE="${IMAGE:-cognisecure/ngfw:k8s-smoke}"; REDIS_IMAGE="${REDIS_IMAGE:-redis:7.4-alpine}"
KC=(kubectl --context "kind-$CLUSTER"); failed=0
T="$(mktemp -d)"; chmod 700 "$T"
is() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1 (expected '$3', got '$2')"; failed=1; fi; }
yes() { local n=$1; shift; if "$@" >"$T/out" 2>&1; then echo "PASS  $n"; else echo "FAIL  $n"; tail -8 "$T/out"; failed=1; fi; }
no() { local n=$1; shift; if "$@" >"$T/out" 2>&1; then echo "FAIL  $n (it succeeded)"; failed=1; else echo "PASS  $n"; fi; }
cleanup() {
  [ -n "${PF:-}" ] && kill "$PF" 2>/dev/null
  [ "${KEEP:-0}" = 1 ] || { helm --kube-context "kind-$CLUSTER" -n $NS uninstall $REL >/dev/null 2>&1
    "${KC[@]}" delete namespace $NS collectors elsewhere --wait=false >/dev/null 2>&1; }
  rm -rf "$T"
}
trap cleanup EXIT
for c in docker kind kubectl helm; do command -v $c >/dev/null || { echo "BLOCKED: $c is not installed"; exit 3; }; done

kind get clusters 2>/dev/null | grep -qx "$CLUSTER" || kind create cluster --name "$CLUSTER" --wait 180s || exit 3
if [ "$IMAGE" = cognisecure/ngfw:k8s-smoke ]; then docker build -q -t "$IMAGE" . >/dev/null || exit 1; fi
docker image inspect "$REDIS_IMAGE" >/dev/null 2>&1 || docker pull -q "$REDIS_IMAGE" >/dev/null
# kind's loader can fail with Docker Desktop's containerd image store ("content digest ... not found");
# then the image is streamed straight into the node's containerd instead.
for img in "$IMAGE" "$REDIS_IMAGE"; do
  kind load docker-image --name "$CLUSTER" "$img" >/dev/null 2>&1 ||
    docker save --platform "linux/$(docker version -f '{{.Server.Arch}}')" "$img" |
      docker exec -i "$CLUSTER-control-plane" ctr -n k8s.io images import --all-platforms - >/dev/null || exit 1
done

# Secrets are random for this run and go only into the cluster
"${KC[@]}" create namespace $NS --dry-run=client -o yaml | "${KC[@]}" apply -f - >/dev/null
for ns in collectors elsewhere; do "${KC[@]}" create namespace $ns --dry-run=client -o yaml | "${KC[@]}" apply -f - >/dev/null; done
rp="$(openssl rand -hex 24)"
{ for k in JWT_SECRET NGFW_AUDIT_KEY NGFW_METRICS_TOKEN; do echo "$k=$(openssl rand -hex 32)"; done
  echo "REDIS_PASSWORD=$rp"; echo "REDIS_URL=redis://:$rp@$REL-redis:6379/0"; } > "$T/secrets.env"
"${KC[@]}" -n $NS create secret generic cognisecure-secrets --from-env-file="$T/secrets.env" \
  --dry-run=client -o yaml | "${KC[@]}" apply -f - >/dev/null
yes "helm install (API + console + Redis)" helm --kube-context "kind-$CLUSTER" upgrade --install $REL deploy/helm/cognisecure -n $NS \
  --set image.repository="${IMAGE%:*}" --set image.tag="${IMAGE##*:}" --set image.pullPolicy=Never \
  --set existingSecret=cognisecure-secrets --set redis.enabled=true --set redis.image="$REDIS_IMAGE" \
  --set "networkPolicy.clientNamespaces={collectors}" --set resources.requests.memory=512Mi --wait --timeout 6m
"${KC[@]}" -n $NS get pods -o wide

ex() { "${KC[@]}" -n $NS exec deploy/$REL -- "$@"; }
is "pod is ready" "$("${KC[@]}" -n $NS get deploy $REL -o jsonpath='{.status.readyReplicas}')" 1
is "redis is ready" "$("${KC[@]}" -n $NS get deploy $REL-redis -o jsonpath='{.status.readyReplicas}')" 1
is "state is in Redis" "$(ex printenv NGFW_STATE)" redis
is "enforcement is off in the pod (dry run)" "$(ex printenv NGFW_BACKEND)" dryrun
is "container is not privileged and has no capabilities" \
  "$("${KC[@]}" -n $NS get deploy $REL -o jsonpath='{.spec.template.spec.containers[0].securityContext.capabilities.drop[0]}')" ALL

echo "== scripts/smoke_test.py inside the pod, against the cluster's Redis"
yes "smoke test (all subsystems, shared Redis state)" ex python -m scripts.smoke_test
cat "$T/out" | grep -E "PASS|FAIL|checks passed|state backend" | sed 's/^/      /'

pw="K8s-$(openssl rand -hex 10)"
yes "create an administrator with the CLI" sh -c "printf '%s\n' '$pw' | ${KC[*]} -n $NS exec -i deploy/$REL -- python -m ngfw.cli create-user admin --role admin --password-stdin"
yes "doctor" ex python -m ngfw.cli doctor

"${KC[@]}" -n $NS port-forward svc/$REL 18480:80 >/dev/null 2>&1 & PF=$!
for _ in $(seq 1 30); do curl -fs http://127.0.0.1:18480/healthz >/dev/null 2>&1 && break; sleep 1; done
B=http://127.0.0.1:18480
yes "/readyz through the Service" curl -fsS $B/readyz
yes "console is served" sh -c "curl -fsS $B/ | grep -q '<div id=\"root\">'"
no "the API refuses requests without credentials" curl -fsS $B/api/v1/summary
tok="$(curl -fsS -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$pw\"}" $B/api/v1/auth/token | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
H=(-H "Authorization: Bearer $tok" -H 'Content-Type: application/json')
key="$(curl -fsS "${H[@]}" -d '{"name":"k8s-sensor","role":"collector"}' $B/api/v1/auth/apikeys | python3 -c 'import json,sys; print(json.load(sys.stdin)["api_key"])')"
flows="$(python3 -c 'import json; print(json.dumps([{"src_ip":"203.0.113.9","dst_ip":"10.20.0.1","dst_port":2000+i,"outcome":"refused","features":{"proto_tcp":1,"fwd_pkts":1,"bwd_pkts":1,"syn_cnt":1,"rst_cnt":1}} for i in range(25)]))')"
yes "a collector sends flows with an API key" curl -fsS -H "X-API-Key: $key" -H 'Content-Type: application/json' -d "$flows" $B/api/v1/flows
is "the port scan is detected" "$(curl -fsS "${H[@]}" "$B/api/v1/alerts?label=PORTSCAN&limit=1" | python3 -c 'import json,sys; a=json.load(sys.stdin); print(a[0]["src_ip"] if a else "none")')" 203.0.113.9
is "threat analytics sees it" "$(curl -fsS "${H[@]}" "$B/api/v1/analytics?hours=1" | python3 -c 'import json,sys; print("203.0.113.9" in json.load(sys.stdin)["heatmap"]["sources"])')" True
rid="$(curl -fsS "${H[@]}" -d '{"action":"BLOCK","src_ip":"192.0.2.55","reason":"k8s smoke"}' $B/api/v1/rules | python3 -c 'import json,sys; print(json.load(sys.stdin)["rule_id"])')"
is "the rule is stored in Redis" "$("${KC[@]}" -n $NS exec deploy/$REL-redis -- sh -c "redis-cli --no-auth-warning -a \"\$REDIS_PASSWORD\" hexists cs:fw_rules $rid")" 1
is "Redis refuses a client without the password" "$("${KC[@]}" -n $NS exec deploy/$REL-redis -- redis-cli ping 2>&1 | grep -c NOAUTH)" 1
is "Redis never evicts keys" "$("${KC[@]}" -n $NS exec deploy/$REL-redis -- sh -c 'redis-cli --no-auth-warning -a "$REDIS_PASSWORD" config get maxmemory-policy | tail -1')" noeviction

echo "== restart the CogniSecure pod: rules and users must survive (Redis + volume)"
kill $PF 2>/dev/null; PF=
"${KC[@]}" -n $NS rollout restart deploy/$REL >/dev/null && "${KC[@]}" -n $NS rollout status deploy/$REL --timeout 5m >/dev/null
"${KC[@]}" -n $NS port-forward svc/$REL 18480:80 >/dev/null 2>&1 & PF=$!
for _ in $(seq 1 30); do curl -fs $B/readyz >/dev/null 2>&1 && break; sleep 1; done
tok="$(curl -fsS -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$pw\"}" $B/api/v1/auth/token | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
H=(-H "Authorization: Bearer $tok")
is "the rule survived the restart" "$(curl -fsS "${H[@]}" $B/api/v1/rules | python3 -c "import json,sys; print(any(r['rule_id']=='$rid' for r in json.load(sys.stdin)))")" True
is "the audit log survived and verifies" "$(curl -fsS "${H[@]}" $B/api/v1/audit/verify | python3 -c 'import json,sys; print(json.load(sys.stdin)["valid"])')" True

echo "== NetworkPolicy (kindnet enforces it)"
ip="$("${KC[@]}" -n $NS get svc $REL -o jsonpath='{.spec.clusterIP}')"
probe() { "${KC[@]}" -n "$1" run "probe-$RANDOM" --rm -i --restart=Never --image="$IMAGE" --image-pull-policy=Never --command -- \
  python -c "import urllib.request,sys; urllib.request.urlopen('$2', timeout=5); print('reached')"; }
yes "a listed collector namespace can reach the API" probe collectors "http://$ip/healthz"
no "another namespace cannot reach the API" probe elsewhere "http://$ip/healthz"
rip="$("${KC[@]}" -n $NS get svc $REL-redis -o jsonpath='{.spec.clusterIP}')"
no "nothing but CogniSecure can reach Redis" "${KC[@]}" -n collectors run "probe-$RANDOM" --rm -i --restart=Never --image="$IMAGE" \
  --image-pull-policy=Never --command -- python -c "import socket; socket.create_connection(('$rip', 6379), 5); print('reached')"
no "the CogniSecure pod cannot reach the internet" ex python -c "import socket; socket.create_connection(('1.1.1.1', 443), 5)"

[ $failed = 0 ] && echo "ALL KUBERNETES CHECKS PASSED" || echo "SOME KUBERNETES CHECKS FAILED"
exit $failed
