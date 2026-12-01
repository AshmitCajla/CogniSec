#!/usr/bin/env bash
# Test the real service with too little memory, very little CPU, a sudden kill and a restart.
# The containers have no network and only their own volumes. Everything created here is removed.
set -uo pipefail
cd "$(dirname "$0")/.."
docker info >/dev/null 2>&1 || { echo "BLOCKED: Docker is not running"; exit 3; }
PRODUCT="${PRODUCT:-cognisecure/ngfw:2.0.0-rc2}"; failed=0; N=cstest-res; V=cstest-res-data
cleanup() { docker rm -f $N >/dev/null 2>&1; docker volume rm $V >/dev/null 2>&1; }
trap cleanup EXIT; cleanup
check() { if [ "$2" = 0 ]; then echo "PASS  $1"; else echo "FAIL  $1"; failed=1; docker logs --tail 12 $N 2>&1 | cut -c1-200; fi; }
KEY=$(openssl rand -hex 32)
start() { docker rm -f $N >/dev/null 2>&1; docker run -d --name $N --network none -v $V:/data -e NGFW_ENV=dev -e NGFW_DETECTOR=flow \
  -e JWT_SECRET="$KEY" -e NGFW_AUDIT_KEY="$KEY" "$@" "$PRODUCT" >/dev/null; }
get() { docker exec $N python -c "
import sys, urllib.request, urllib.error
try: print(urllib.request.urlopen('http://127.0.0.1:8000$1', timeout=${2:-5}).status)
except urllib.error.HTTPError as e: print(e.code)
except Exception: print(0)" 2>/dev/null; }
ready() { for _ in $(seq 1 "$1"); do [ "$(get /readyz)" = 200 ] && return 0; sleep 1; done; return 1; }

echo "== too little memory"
start --memory 120m --memory-swap 120m
was_ready=1
for _ in $(seq 1 90); do
  [ "$(docker inspect -f '{{.State.Running}}' $N)" = false ] && break
  [ "$(get /readyz)" = 200 ] && was_ready=0
  sleep 1
done
[ "$(docker inspect -f '{{.State.Running}}' $N)" = false ] && [ "$(docker inspect -f '{{.State.ExitCode}}' $N)" != 0 ]
check "with 120 MB, it stops with an error code, so a restart policy can act" $?
[ $was_ready = 1 ]; check "it never claimed to be ready" $?

echo "== saved state, a sudden kill and a restart"
start --memory 2g
ready 120; check "with enough memory, it starts again on the same volume" $?
docker exec $N python -c "
from ngfw.firewall.enforcer import Enforcer, Rule
from ngfw.state.store import make_store
from ngfw.audit import AuditLog
import os
s = make_store(); Enforcer(store=s).add(Rule('BLOCK', src_ip='198.51.100.77', ttl_seconds=3600)); s.hset('settings', 'enforcement', {'suspended': True})
AuditLog(os.environ['NGFW_AUDIT']).append({'type': 'admin', 'n': 1})"
docker kill -s KILL $N >/dev/null; docker start $N >/dev/null
ready 120; check "it is ready again after a sudden kill" $?
docker exec $N python -c "
from ngfw.state.store import make_store
from ngfw.audit import AuditLog
import os
s = make_store()
assert [r['src_ip'] for r in s.hvals('fw_rules')] == ['198.51.100.77']
assert s.hget('settings', 'enforcement') == {'suspended': True}
v = AuditLog.verify(os.environ['NGFW_AUDIT']); assert v['valid'] and v['records_checked'] >= 1, v"
check "after the kill, the rule, emergency stop and audit log are intact" $?
t=$(date +%s); docker restart -t 30 $N >/dev/null; [ $(( $(date +%s) - t )) -lt 30 ]
check "it shuts down cleanly, without being forced" $?
ready 120; check "it is ready again after a normal restart" $?

echo "== very little CPU"
start --memory 2g --cpus 0.3
ready 240; check "with 30% of one CPU, it starts" $?
docker exec $N python -c "
import concurrent.futures as cf, json, threading, time, urllib.request, urllib.error
from ngfw.security.auth import Identity
from ngfw.state.store import make_store
key = Identity(make_store()).issue_api_key('load', 'collector')
body = json.dumps([{'src_ip': f'10.0.{i}.1', 'dst_ip': '10.1.0.1', 'dst_port': 443, 'outcome': 'established',
                    'features': {'proto_tcp': 1, 'fwd_pkts': 5, 'bwd_pkts': 5}} for i in range(100)]).encode()
end, codes, slowest = time.time() + 30, {}, 0.0
def post(_):
    while time.time() < end:
        r = urllib.request.Request('http://127.0.0.1:8000/api/v1/flows', body, {'Content-Type': 'application/json', 'X-API-Key': key})
        try: c = urllib.request.urlopen(r, timeout=60).status
        except urllib.error.HTTPError as e: c = e.code
        except Exception as e: c = type(e).__name__
        codes[c] = codes.get(c, 0) + 1
        if c != 200: time.sleep(0.2)
ex = cf.ThreadPoolExecutor(16); jobs = [ex.submit(post, i) for i in range(16)]
while time.time() < end:
    t = time.time(); assert urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=30).status == 200
    slowest = max(slowest, time.time() - t); time.sleep(1)
[j.result() for j in jobs]
print('responses', codes, '- slowest health check', round(slowest, 1), 's')
assert codes.get(200, 0) > 0 and set(codes) <= {200, 429, 503}, codes
" ; check "under overload, health checks work, and each flow batch is accepted or refused (429 or 503)" $?
[ "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' $N)" = "true 0" ]; check "it did not crash" $?
ready 60; check "it recovers when the load stops" $?
exit $failed
