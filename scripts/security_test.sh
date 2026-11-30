#!/usr/bin/env bash
# One entry point for security validation. Prints PASS, FAIL, BLOCKED or NOT IMPLEMENTED for each area.
# Only suites that actually ran and passed are PASS. Exit codes: 0 all passed, 1 failure, 3 blocked.
# Set FINAL=1 to rebuild the image first.
set -uo pipefail
cd "$(dirname "$0")/.."
export IMAGE="${IMAGE:-cognisecure/ngfw:2.0.0-rc1}"
OUT="${OUT:-$(mktemp -d)}"; mkdir -p "$OUT"; rows=(); worst=0
run() { # name, command...
  local name=$1; shift; echo "== $name"
  "$@" >"$OUT/$(echo "$name" | tr -c 'a-zA-Z0-9\n' '_').log" 2>&1; local rc=$?
  local log="$OUT/$(echo "$name" | tr -c 'a-zA-Z0-9\n' '_').log" status
  case $rc in 0) status=PASS ;; 3) status=BLOCKED; [ $worst = 0 ] && worst=3 ;; *) status=FAIL; worst=1; tail -25 "$log" ;; esac
  local detail; detail=$(grep -E "^(=+ )?[0-9]+ (passed|failed)|ALL PASSED|SOME CHECKS|No known vuln|found [0-9]+ vuln|no leaks found" "$log" | tail -1 | tr -d '=' )
  rows+=("$(printf '%-16s %-46s %s' "$status" "$name" "$detail")")
}
if ! docker info >/dev/null 2>&1; then echo "BLOCKED: Docker is not running, so nothing was tested"; exit 3; fi
[ -n "${FINAL:-}" ] && { docker build -q -t "$IMAGE" . || exit 1; }
docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "BLOCKED: build the image first (make image)"; exit 3; }
tool() { docker run --rm -v "$PWD:/repo:ro" -w /repo python:3.12-slim sh -c "pip install -q --disable-pip-version-check --root-user-action=ignore $1 && $2"; }

run "Product and API security tests" make -s test-image IMAGE="$IMAGE"
run "Firewall enforcement and failures" ./scripts/enforcement_lab.sh
run "End-to-end journey on a live gateway" env PRODUCT="$IMAGE" SKIP_BUILD=1 ./scripts/e2e_lab.sh
run "Deployment file validation" ./scripts/validate_deploy.sh
run "Deployment smoke test and TLS" env PRODUCT="$IMAGE" ./scripts/deploy_smoke.sh
run "Static analysis (errors)" tool "ruff" "ruff check --no-cache --select E9,F ngfw scripts tests"
run "Static analysis (security, high severity)" tool "bandit" "bandit -q -r ngfw -lll"
run "Python dependency vulnerabilities" tool "pip-audit" "pip-audit -r requirements.lock --no-deps --disable-pip"
run "Console dependency vulnerabilities" docker run --rm -v "$PWD/dashboard:/ui:ro" -w /ui node:22-alpine npm audit --package-lock-only
run "Secrets in files and Git history" docker run --rm -v "$PWD:/repo:ro" zricethezav/gitleaks:v8.21.2 git /repo --no-banner --redact
run "Image vulnerabilities (fixable, high+)" docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:0.58.1 \
  image -q --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 "$IMAGE"

echo; echo "SUMMARY (logs: $OUT)"; printf '%s\n' "${rows[@]}"
cat <<'EOF'
NOT TESTED       GPU, XDP, Wi-Fi AP, physical NICs             not available in this environment
NOT TESTED       Public datasets and production traffic        not available; see the acceptance report
NOT TESTED       Live Kubernetes cluster and identity provider not available; files validated only
NOT IMPLEMENTED  Scale-out workers                             nothing publishes flows to them
NOT IMPLEMENTED  Self-service password reset                   administrators reset passwords
EOF
exit $worst
