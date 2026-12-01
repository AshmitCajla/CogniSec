#!/usr/bin/env bash
# Check that the committed source is complete: a fresh clone must hold everything the product needs.
set -uo pipefail
cd "$(dirname "$0")/.."
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; failed=0
ok() { local n=$1; shift; if "$@" >"$T/out" 2>&1; then echo "PASS  $n"; else echo "FAIL  $n"; tail -15 "$T/out"; failed=1; fi; }
ROOT=$PWD
right_repo() { [ "$(git rev-parse --show-toplevel)" = "$ROOT" ]; }
clean() { local s; s=$(git status --porcelain); echo "$s"; [ -z "$s" ]; }
none_ignored() { # a wide ignore rule once left two source files out of Git
  local s; s=$(git ls-files -o -i --exclude-standard -- ngfw scripts tests config deploy lab dashboard/src artifacts/model \
    artifacts/flow_model docs | grep -vE '__pycache__|\.pyc$|\.DS_Store$|^lab/_audit/'); echo "$s"; [ -z "$s" ]; }
no_clutter() { # nothing that belongs outside the repository
  local s; s=$(git ls-files | grep -iE '\.(zip|tar|gz|tgz|7z|pcap|pcapng|npz|bundle|db|pem|key|log|bak|orig)$|(^|/)(\.env|node_modules|dist|__pycache__|\.DS_Store)(/|$)'); echo "$s"; [ -z "$s" ]; }
no_paths() { local s; s=$(git grep -nIE '/Users/[A-Za-z]|/home/[a-z]+/' -- . ':!docs/research/evidence' ':!scripts/check_source.sh' | grep -vE '/home/(app|user)/'); echo "$s"; [ -z "$s" ]; }
imports() { # compile and import every module, from a fresh clone, in the product image
  git clone -q --no-hardlinks "$ROOT" "$T/clone" &&
  docker run --rm --network none --tmpfs /tmp -v "$T/clone:/src:ro" -w /src "${PRODUCT:-cognisecure/ngfw:2.0.0-rc2}" python -W ignore -c "
import importlib, pkgutil, sys
sys.path.insert(0, '/src')
import ngfw
assert ngfw.__file__.startswith('/src/')
skip = {'ngfw.api.server', 'ngfw.serving.worker', 'ngfw.dataplane.xdp_loader'}   # these start services when imported, or need XDP
names = [m.name for m in pkgutil.walk_packages(ngfw.__path__, 'ngfw.') if m.name not in skip]
for n in names: importlib.import_module(n)
assert len(names) > 70, len(names)
print(len(names), 'modules')"; }
ok "this is the CogniSecure repository, not a parent one" right_repo
ok "everything is committed" clean
ok "no source file is ignored by Git" none_ignored
ok "no archives, captures, databases, keys or logs are committed" no_clutter
ok "no personal file paths are committed" no_paths
ok "every module imports from a fresh clone" imports
exit $failed
