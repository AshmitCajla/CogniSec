#!/usr/bin/env bash
# Start the real production stack from its documented steps and test it, including TLS.
# Runs in a temporary copy, listens only on 127.0.0.1:18443 and :18080, and removes all it creates.
set -uo pipefail
cd "$(dirname "$0")/.."
docker info >/dev/null 2>&1 || { echo "BLOCKED: Docker is not running"; exit 3; }
IMAGE=cognisecure/ngfw:smoke; T=$(mktemp -d); failed=0
PW="Smoke-$(openssl rand -hex 10)"
dc() { docker compose -p cstest-prod -f "$T/docker-compose.prod.yml" -f "$T/override.yml" "$@"; }
cleanup() { dc --profile '*' down -v >/dev/null 2>&1; docker rm -f cstest-gw >/dev/null 2>&1
  docker volume rm cstest-gw-data >/dev/null 2>&1; docker image rm "$IMAGE" >/dev/null 2>&1; rm -rf "$T"; }
trap cleanup EXIT
is() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1 (expected '$3', got '$2')"; failed=1; fi; }
yes() { local n=$1; shift; if "$@" >"$T/out" 2>&1; then echo "PASS  $n"; else echo "FAIL  $n"; tail -8 "$T/out"; failed=1; fi; }
no() { local n=$1; shift; if "$@" >"$T/out" 2>&1; then echo "FAIL  $n (it succeeded)"; failed=1; else echo "PASS  $n"; fi; }
ready() { for _ in $(seq 1 90); do [ "$(dc ps api --format '{{.Health}}')" = healthy ] && return 0; sleep 1; done; dc logs api | tail -20; return 1; }

[ -n "${PRODUCT:-}" ] && docker tag "$PRODUCT" "$IMAGE" || docker build -q -t "$IMAGE" . >/dev/null
cp -R docker-compose.prod.yml deploy "$T/"
cat >"$T/override.yml" <<EOF
services:
  api: { image: "$IMAGE", build: !reset null }
  caddy: { ports: !override ["127.0.0.1:18443:443", "127.0.0.1:18080:80"] }
EOF
: >"$T/metrics-token"
echo "== production stack with TLS"
yes "setup writes the configuration" docker run --rm --user "$(id -u):$(id -g)" -v "$T:/out" "$IMAGE" \
  python -m ngfw.cli setup --yes --docker --mode monitor --data /data --no-user --env /out/.env
user() { printf '%s\n' "$PW" | dc run --rm -T api python -m ngfw.cli create-user admin --password-stdin; }
yes "create the administrator" user
yes "start" dc up -d
yes "the service becomes healthy" ready
for _ in $(seq 1 20); do dc exec -T caddy cat /data/caddy/pki/authorities/local/root.crt >"$T/ca.crt" 2>/dev/null && [ -s "$T/ca.crt" ] && break; sleep 1; done
c() { curl -sS -m 10 --cacert "$T/ca.crt" --resolve localhost:18443:127.0.0.1 "$@"; }
code() { c -o /dev/null -w '%{http_code}' "$@"; }
B=https://localhost:18443
for _ in $(seq 1 20); do [ "$(code $B/healthz 2>/dev/null)" = 200 ] && break; sleep 1; done
is "HTTPS works with a verified certificate" "$(code $B/healthz)" 200
no "an untrusted certificate is refused" curl -sS -m 5 --resolve localhost:18443:127.0.0.1 $B/healthz
# Ask for the real certificate (SNI localhost) but expect another name, so only the name check can fail.
verify_name() { openssl s_client -connect 127.0.0.1:18443 -servername localhost -CAfile "$T/ca.crt" \
  -verify_return_error -verify_hostname "$1" </dev/null; }
yes "the certificate matches its own hostname" verify_name localhost
no "a certificate for another hostname is refused" verify_name wrong.example
cp "$T/out" "$T/mismatch"      # the next check reuses the output file
yes "it was refused because of the hostname" grep -qi "hostname mismatch" "$T/mismatch"
tls() { openssl s_client -connect 127.0.0.1:18443 -servername localhost "$1" -cipher 'ALL:@SECLEVEL=0' </dev/null 2>&1 | grep -E "Cipher +(is|:) +[A-Z0-9]" | grep -vE "NONE|0000"; }
modern() { openssl s_client -connect 127.0.0.1:18443 -servername localhost -tls1_2 </dev/null 2>&1 | grep -E "Cipher +(is|:) +[A-Z0-9]" | grep -vE "NONE|0000"; }
yes "TLS 1.2 is accepted" modern
no "TLS 1.1 is refused" tls -tls1_1
is "HTTP redirects to HTTPS" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -H 'Host: localhost' http://127.0.0.1:18080/)" 308
is "the API has no published port" "$(docker port cstest-prod-api-1 2>/dev/null)" ""
is "/metrics is not public" "$(code $B/metrics)" 404
is "/authz is not public" "$(code $B/authz/payroll)" 404
is "the API needs sign-in" "$(code $B/api/v1/rules)" 401
echo "{\"username\":\"admin\",\"password\":\"$PW\"}" >"$T/login.json"
is "sign-in works" "$(c -D "$T/headers" -c "$T/jar" -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d @"$T/login.json" $B/api/v1/auth/token)" 200
yes "the session cookie is Secure, HttpOnly and SameSite=Strict" sh -c \
  "grep -i '^set-cookie' '$T/headers' | grep -i secure | grep -i httponly | grep -qi 'samesite=strict'"
yes "HSTS is sent" grep -qi '^strict-transport-security' "$T/headers"
is "an administrator without two-step sign-in can do nothing else" "$(c -b "$T/jar" -o /dev/null -w '%{http_code}' $B/api/v1/rules)" 403
J() { c -b "$T/jar" -H 'X-CogniSecure: 1' -H 'Content-Type: application/json' "$@"; }
J -d "{\"password\":\"$PW\"}" $B/api/v1/auth/mfa/setup >"$T/mfa.json"
otp() { docker run --rm -i --network none "$IMAGE" python -c "import sys,json,base64,time; from ngfw.security.mfa import totp; print(totp(base64.b32decode(json.load(sys.stdin)['secret']), int(time.time()//30)))" <"$T/mfa.json"; }
is "turn on two-step sign-in" "$(J -o "$T/recovery.json" -w '%{http_code}' -d "{\"code\":\"$(otp)\"}" $B/api/v1/auth/mfa/enable)" 200
is "the password alone is now refused" "$(c -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d @"$T/login.json" $B/api/v1/auth/token)" 401
is "the administrator can now use the API" "$(J -o /dev/null -w '%{http_code}' $B/api/v1/rules)" 200
P() { c -b "$T/jar" -H 'X-CogniSecure: 1' -H 'Content-Type: application/json' "$@"; }
is "the console loads" "$(code $B/)" 200
is "add a rule" "$(P -o /dev/null -w '%{http_code}' -d '{"action":"BLOCK","src_ip":"198.51.100.9","ttl_seconds":null}' $B/api/v1/rules)" 200
is "the simulator is refused in production" "$(P -o /dev/null -w '%{http_code}' -X POST $B/api/v1/simulator/start)" 409
is "back up through the API" "$(P -o "$T/backup.json" -w '%{http_code}' -X POST $B/api/v1/system/backups)" 200
yes "the backup was verified" grep -q '"verified":true' "$T/backup.json"
metrics() { dc exec -T api python -c "import os,urllib.request as u; r=u.urlopen(u.Request('http://127.0.0.1:8000/metrics',headers={'Authorization':'Bearer '+os.environ['NGFW_METRICS_TOKEN']})); assert b'cs_ready 1.0' in r.read()"; }
yes "the metrics token works" metrics
is "runs as a non-root user" "$(dc exec -T api id -u)" 1000
no "the application files are read-only" dc exec -T api sh -c 'echo x > /app/x'
yes "readiness report" dc exec -T api python -m ngfw.cli doctor
secrets_absent() { ! dc logs api 2>&1 | grep -qF -e "$PW" -e "$(sed 's/.*"secret":"\([A-Z2-7]*\)".*/\1/' "$T/mfa.json")" -e "$(grep ^NGFW_MFA_KEY= "$T/.env" | cut -d= -f2)" -e "$(grep ^JWT_SECRET= "$T/.env" | cut -d= -f2)" -e "$(grep ^NGFW_AUDIT_KEY= "$T/.env" | cut -d= -f2)"; }
yes "no secrets in the service log" secrets_absent
started=$(date +%s); dc stop api >/dev/null 2>&1
is "stops cleanly (exit code)" "$(docker inspect -f '{{.State.ExitCode}}' cstest-prod-api-1)" 0
echo "      stopped in $(($(date +%s) - started))s"
dc up -d >/dev/null 2>&1; ready
for _ in $(seq 1 20); do [ "$(P -o /dev/null -w '%{http_code}' $B/api/v1/rules)" = 200 ] && break; sleep 1; done
is "the same session works after a restart" "$(P -o "$T/rules.json" -w '%{http_code}' $B/api/v1/rules)" 200
yes "the rule is still there" grep -q 198.51.100.9 "$T/rules.json"
yes "the audit log is intact after the restart" dc exec -T api python -m ngfw.cli audit-verify

echo "== gateway, with only the rights its compose file grants (isolated network)"
G="--network none --user 0:0 --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --security-opt no-new-privileges --read-only --tmpfs /tmp -v cstest-gw-data:/var/lib/cognisecure"
mkdir "$T/gw"
yes "gateway setup" docker run --rm --user "$(id -u):$(id -g)" -v "$T/gw:/out" "$IMAGE" python -m ngfw.cli setup --yes \
  --docker --mode gateway --interface lo --mgmt 192.0.2.10 --confirm-enforcement --data /var/lib/cognisecure --no-user --env /out/.env
gwuser() { printf '%s\n' "$PW" | docker run --rm -i $G --env-file "$T/gw/.env" "$IMAGE" python -m ngfw.cli create-user admin --password-stdin; }
yes "create the administrator" gwuser
docker run -d --name cstest-gw $G --env-file "$T/gw/.env" -e NGFW_BIND=127.0.0.1 "$IMAGE" >/dev/null
for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Health.Status}}' cstest-gw)" = healthy ] && break; sleep 1; done
yes "the gateway is ready (firewall access and packet capture work)" docker exec cstest-gw python -c \
  "import urllib.request as u, json; d=json.load(u.urlopen('http://127.0.0.1:8000/readyz')); assert d['ready'], d"
yes "readiness report" docker exec cstest-gw python -m ngfw.cli doctor
yes "its kernel table is installed" docker exec cstest-gw nft list table inet cognisecure
yes "packet capture is running" sh -c "docker logs cstest-gw 2>&1 | grep -q 'listening on lo'"
yes "emergency stop" docker exec cstest-gw python -m ngfw.cli emergency-stop
sleep 5
no "its kernel table stays removed" docker exec cstest-gw nft list table inet cognisecure
[ "$failed" = 0 ] && echo "ALL PASSED" || echo "SOME CHECKS FAILED"
exit $failed
