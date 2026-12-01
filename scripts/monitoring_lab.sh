#!/usr/bin/env bash
# Run the real product with the monitoring files that we ship, and check that alerts really arrive.
# Everything is on a Docker network with no outside access, and it is all removed afterwards.
# This proves delivery to a local test webhook. It says nothing about your own email, chat or on-call tool.
set -uo pipefail
cd "$(dirname "$0")/.."
docker info >/dev/null 2>&1 || { echo "BLOCKED: Docker is not running"; exit 3; }
IMAGE="${PRODUCT:-cognisecure/ngfw:2.0.0-rc2}"; T=$(mktemp -d); failed=0; N=cstest-mon
names="$N-api $N-prometheus $N-alertmanager $N-receiver $N-grafana"
cleanup() { docker rm -fv $names >/dev/null 2>&1; docker network rm $N >/dev/null 2>&1; rm -rf "$T"; }
trap cleanup EXIT
cleanup; mkdir -p "$T"; chmod 755 "$T"
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; failed=1; }
check() { local n=$1; shift; if "$@" >"$T/out" 2>&1; then pass "$n"; else fail "$n"; tail -8 "$T/out"; fi; }
within() { # seconds, name, command...
  local s=$1 n=$2 i; shift 2
  for ((i = 0; i < s; i += 3)); do "$@" >"$T/out" 2>&1 && { pass "$n (within ${i}s)"; return; }; sleep 3; done
  fail "$n (not within ${s}s)"; tail -8 "$T/out"; }

docker network create --internal $N >/dev/null
TOKEN=$(openssl rand -hex 16); GPW=$(openssl rand -hex 12)
printf %s "$TOKEN" >"$T/token"; printf 'http://%s-receiver:9099/hook' $N >"$T/url"; chmod 644 "$T/token" "$T/url"
run() { local n=$1; shift; docker run -d --name "$N-$n" --network $N --network-alias "$n" "$@" >/dev/null; }

cat >"$T/receiver.py" <<'PY'
import http.server, json
got = []
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"])))); self.reply({})
    def do_GET(self): self.reply([[a["labels"].get("alertname"), a["status"]] for g in got for a in g.get("alerts", [])]
                                 if self.path == "/alerts" else [g for g in got if "alerts" not in g])
    def reply(self, body):
        self.send_response(200); self.end_headers(); self.wfile.write(json.dumps(body).encode())
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("", 9099), H).serve_forever()
PY
chmod 644 "$T/receiver.py"
run receiver -v "$T/receiver.py:/r.py:ro" --entrypoint python "$IMAGE" /r.py
run api -e NGFW_METRICS_TOKEN="$TOKEN" -e NGFW_ENV=dev -e NGFW_BIND=0.0.0.0 -e SIM_AUTOSTART=0 -e NGFW_DETECTOR=flow \
  -e NGFW_MODE=shadow -e ALERT_WEBHOOK_URL="http://receiver:9099/product" "$IMAGE"
run prometheus -v "$PWD/deploy/prometheus.yml:/etc/prometheus/prometheus.yml:ro" \
  -v "$PWD/deploy/prometheus-alerts.yml:/etc/prometheus/alerts.yml:ro" -v "$T/token:/etc/prometheus/token:ro" prom/prometheus:v3.0.1
run alertmanager -v "$PWD/deploy/alertmanager.yml:/etc/alertmanager/alertmanager.yml:ro" \
  -v "$T/url:/etc/alertmanager/webhook-url:ro" prom/alertmanager:v0.28.0 \
  --config.file=/etc/alertmanager/alertmanager.yml --storage.path=/alertmanager --cluster.listen-address=
run grafana -e GF_SECURITY_ADMIN_PASSWORD="$GPW" -v "$PWD/deploy/grafana:/etc/grafana/provisioning:ro" grafana/grafana:11.4.0

# every request is made from inside the network, by the receiver's container
py() { docker exec -i -e GPW="$GPW" $N-receiver python - "$@"; }
metric() { py "$1" <<'PY'
import json, sys, urllib.parse, urllib.request as u
r = json.load(u.urlopen("http://prometheus:9090/api/v1/query?query=" + urllib.parse.quote(sys.argv[1]), timeout=5))
assert r["data"]["result"] and float(r["data"]["result"][0]["value"][1]) == 1, r
PY
}
alert() { py "$1" "$2" <<'PY'
import json, sys, urllib.request as u
got = json.load(u.urlopen("http://receiver:9099/alerts", timeout=5))
assert [sys.argv[1], sys.argv[2]] in got, got
PY
}
within 120 "the service is ready, and Prometheus reads it with the token" metric 'cs_ready{job="cognisecure"}'
rules() { py <<'PY'
import json, urllib.request as u
g = lambda p: json.load(u.urlopen("http://prometheus:9090/api/v1/" + p, timeout=5))["data"]
rules = [r for x in g("rules")["groups"] for r in x["rules"]]
assert len(rules) >= 16 and all(r["health"] == "ok" and not r.get("lastError") for r in rules), rules
assert g("alertmanagers")["activeAlertmanagers"]
PY
}
within 120 "every alert rule works, and Prometheus knows its Alertmanager" rules
check "no alert was sent while everything was healthy" py <<'PY'
import json, urllib.request as u
assert json.load(u.urlopen("http://receiver:9099/alerts", timeout=5)) == []
PY
grafana() { py <<'PY'
import base64, json, os, urllib.parse, urllib.request as u
auth = "Basic " + base64.b64encode(("admin:" + os.environ["GPW"]).encode()).decode()
g = lambda p: json.load(u.urlopen(u.Request("http://grafana:3000/api/" + p, headers={"Authorization": auth}), timeout=10))
panels = g("dashboards/uid/cognisecure")["dashboard"]["panels"]
assert len(panels) >= 14
for p in panels:
    r = g("datasources/proxy/uid/cs-prometheus/api/v1/query?query=" + urllib.parse.quote(p["targets"][0]["expr"]))
    assert r["status"] == "success", p["title"]
    assert r["data"]["result"] or p["type"] != "stat", "no data: " + p["title"]
PY
}
within 90 "Grafana loads the dashboard, and all of its queries work" grafana
check "Grafana needs a sign-in" py <<'PY'
import urllib.error, urllib.request as u
try:
    u.urlopen("http://grafana:3000/api/dashboards/uid/cognisecure", timeout=5); raise SystemExit("open to everyone")
except urllib.error.HTTPError as e:
    assert e.code == 401, e.code
PY

# the product's own webhook
check "collector key" sh -c "docker exec $N-api python -c \"
from ngfw.security.auth import Identity
from ngfw.state.store import make_store
print(Identity(make_store()).issue_api_key('lab', 'collector'))\" | tail -1 >$T/key"
KEY=$(grep -oE '[A-Za-z0-9_.-]{20,}' "$T/key" | tail -1)
post() { py "$KEY" "$1" "$2" <<'PY'
import sys, urllib.request as u
u.urlopen(u.Request("http://api:8000/api/v1/" + sys.argv[2], sys.argv[3].encode(),
                    {"Content-Type": "application/json", "X-API-Key": sys.argv[1]}), timeout=20).read()
PY
}
SCAN=$(python3 -c "import json; print(json.dumps([{'src_ip': '198.51.100.66', 'dst_ip': '10.20.0.1', 'dst_port': 2000 + i, 'outcome': 'refused', 'features': {'proto_tcp': 1, 'fwd_pkts': 1, 'bwd_pkts': 1, 'syn_cnt': 1, 'rst_cnt': 1}} for i in range(20)]))")
check "send a port scan" post flows "$SCAN"
product_hook() { py <<'PY'
import json, urllib.request as u
got = json.load(u.urlopen("http://receiver:9099/product-events", timeout=5))
assert any("PORTSCAN" in json.dumps(g) for g in got), got[:2]
PY
}
within 30 "the product's own webhook delivers the port-scan alert" product_hook
check "one sensor report, and then silence" post sensor/report '{"sensor":"lab","kind":"inline","stats":{"packets":1}}'
within 200 "SensorStopped is delivered" alert SensorStopped firing
check "an overloaded sensor reports" post sensor/report '{"sensor":"lab","kind":"inline","stats":{"packets":1,"uninspected_overload":0}}'
sleep 35
check "the number of uninspected packets grows" post sensor/report '{"sensor":"lab","kind":"inline","stats":{"packets":9,"uninspected_overload":500}}'
within 120 "SensorOverloaded is delivered" alert SensorOverloaded firing
within 240 "SensorStopped is reported as resolved" alert SensorStopped resolved
docker stop -t 20 $N-api >/dev/null
within 240 "CogniSecureDown is delivered after the service stops" alert CogniSecureDown firing
docker start $N-api >/dev/null
within 400 "CogniSecureDown is reported as resolved after it starts again" alert CogniSecureDown resolved
[ "$failed" = 0 ] && echo "ALL PASSED" || echo "SOME CHECKS FAILED"
exit $failed
