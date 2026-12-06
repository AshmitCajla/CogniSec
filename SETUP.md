# CogniSecure: setup from a fresh clone

Two kinds of checks apply here:
- **Release evidence** comes from the Docker image (`make image`, then `make test` and the targets below).
- **Local development** runs on macOS or Linux with Python 3.12. It was verified on macOS (Apple Silicon) on 2026-12-07; see §G.

## A. Prerequisites
- Git
- Python **3.12**
- Node **22** (web console)
- Docker with about 4 GB of memory (demo and release tests)
- Linux with nftables, only for real enforcement (`NETWORK_DEPLOYMENT` guide)

## B. Clone
```bash
git clone https://github.com/AshmitCajla/CogniSec.git && cd CogniSec
```
The guides, reports and synthetic dataset are kept out of this public repository (`/docs/` is gitignored).
Owners can restore them from the private companion repository:
```bash
git clone https://github.com/AshmitCajla/CogniSec-private-docs.git ../CogniSec-private-docs
rsync -a ../CogniSec-private-docs/docs ../CogniSec-private-docs/dataset ./
cp ../CogniSec-private-docs/artifacts/dataset_benchmark.json artifacts/
```
Without them, the tests that read `docs/` fail. Every other test runs.

## C. Install
```bash
python3.12 -m venv .venv
make install PY=.venv/bin/python     # requirements.txt (CPU PyTorch). Pinned versions are in requirements.lock
make ui                              # builds the web console into dashboard/dist
```

## D. Configuration
`.env` holds secrets, is gitignored and is mode 600. Generate it; do not hand-copy it:
```bash
.venv/bin/python -m ngfw.cli setup --env .env --mode demo --data ./data-local --admin admin
```
- This asks for the admin password. For scripted use, add `--password-stdin --yes`.
- `.env.example` documents every key, with placeholders only.
- Demo mode uses the `dryrun` backend: it never changes the firewall, routes or DNS.
- Other modes are `monitor`, `host` and `gateway`. Enforcing modes need `--confirm-enforcement`, Linux and the guides.

## E. Database / infrastructure
- **State:** SQLite under `--data` (`state/cognisecure.db`), with an audit log (`audit/audit.jsonl`) and backups. All are created on first run.
- **Zero Trust policy:** `config/policy.yaml`.
- **Docker demo:** the `docker compose` stack (`docker-compose.yml`). Production variants are `docker-compose.prod.yml` and `docker-compose.gateway.yml`.

## F. Run
```bash
.venv/bin/python -m ngfw.cli doctor --env .env    # readiness report; expect "READY"
.venv/bin/python -m ngfw.cli run --env .env       # API + console on http://localhost:8000
```
Docker demo:
```bash
docker compose build
docker compose run --rm cognisecure python -m ngfw.cli create-user admin
docker compose up -d
```

## G. Verify
```bash
make test-local PY=.venv/bin/python     # quick local check. NOT release evidence: kernel, browser and lab tests are skipped
curl -s localhost:8000/healthz          # while running
make image && make test                 # release evidence (Docker)
```
Then open http://localhost:8000 and sign in as `admin`. In demo mode, `SIM_AUTOSTART=1` feeds synthetic traffic.

See [RUNBOOK.md](RUNBOOK.md) for failures and recovery.
