# CogniSecure. Run `make help` to list the commands.
PY ?= python3
IMAGE ?= cognisecure/ngfw:2.0.0-rc2
.DEFAULT_GOAL := help
.PHONY: help install ui setup doctor run image demo-up demo-down live-up live-health live-login live-normal \
  live-attack live-status live-approve live-verify-block live-undo live-verify-recovery live-audit live-e2e live-down live-clean test test-local security-test enforcement-test \
  e2e-test failure-test frontend-test performance-test deployment-test monitoring-test inventory release-check ai-dataset ai-benchmark lint audit \
  measure sbom release train rl federated zeroday adversarial benchmark onnx dataset dataset-bench verify brutal demo \
  fl-net worker loadtest dev

help:             ## list commands
	@grep -hE '^[a-z0-9-]+:.*##' $(MAKEFILE_LIST) | sed -E 's/:.*## /\t/' | expand -t 22

# ---- use
install:          ## install Python packages (inside a virtual environment)
	$(PY) -m pip install --extra-index-url https://download.pytorch.org/whl/cpu -r requirements.txt
ui:               ## build the web console
	cd dashboard && npm ci && npm run build
setup:            ## guided configuration
	$(PY) -m ngfw.cli setup
doctor:           ## readiness report for ./.env
	$(PY) -m ngfw.cli doctor --env .env
run:              ## start using ./.env
	$(PY) -m ngfw.cli run --env .env
image:            ## build the Docker image
	docker build -t $(IMAGE) .
demo-up: image    ## start the demo (create a user first: see README)
	docker compose up -d
demo-down:        ## stop the demo (its data is kept)
	docker compose down

# ---- live lab: real packets, real detection, human approval, real kernel enforcement, undo.
# Isolated Docker networks only. Runbook: docs/TONIGHT_LIVE_DEMO.md (kept locally; docs/ is not in git). (demo-up above is the simulated demo.)
LIVE = $(PY) scripts/live_demo.py
live-up:          ## LIVE LAB: build, configure on first start, start, wait for health
	$(LIVE) up
live-health:      ## LIVE LAB: health, isolation and sensor checks
	$(LIVE) health
live-login:       ## LIVE LAB: sign this terminal in (password + authenticator code)
	$(LIVE) login
live-normal:      ## LIVE LAB: ordinary HTTP traffic from the client; the sensor reports it
	$(LIVE) normal
live-attack:      ## LIVE LAB: bounded TCP scan from the attacker; waits for the detection and approval request
	$(LIVE) attack
live-status:      ## LIVE LAB: detections, approvals, API rules and kernel rules
	$(LIVE) status
live-approve:     ## LIVE LAB: approve the response, then verify the kernel rule and connectivity
	$(LIVE) approve
live-verify-block: ## LIVE LAB: kernel readback, attacker blocked, client unaffected
	$(LIVE) verify-block
live-undo:        ## LIVE LAB: undo the approved response, then verify recovery
	$(LIVE) undo
live-verify-recovery: ## LIVE LAB: kernel rule gone, attacker and client both connect
	$(LIVE) verify-recovery
live-audit:       ## LIVE LAB: verify the audit chain and show the sequence
	$(LIVE) audit --require-undo
live-e2e:         ## LIVE LAB: the whole sequence, automated, with a JSON summary (OUT=folder outside the repo)
	$(PY) scripts/demo_e2e.py $(if $(OUT),--out "$(OUT)",)
live-down:        ## LIVE LAB: stop (data kept)
	$(LIVE) down
live-clean:       ## LIVE LAB: remove containers, networks, volumes and this terminal's session
	$(LIVE) clean

# ---- test. Build the image first (make image). Every target uses scripts/run_tests.py, which fails if
# tests did not run, too few ran, or an unapproved test was skipped. Exit code 3 means BLOCKED BY
# ENVIRONMENT, which is never a pass.
RUN = IMAGE=$(IMAGE) $(PY) scripts/run_tests.py
test:             ## product tests, on the image's exact package versions
	$(RUN) test
test-local:       ## quick check with this computer's packages. NOT evidence: kernel, browser and other labs are skipped
	$(PY) -m pytest -q -rs tests
enforcement-test: ## firewall states and failures, on a real kernel with real packets
	$(RUN) enforcement-test
e2e-test:         ## full user journey on a live gateway
	$(RUN) e2e-test
failure-test:     ## full disk, Redis outage, stuck model, low memory or CPU, sudden kill
	$(RUN) failure-test
frontend-test:    ## the console in a real browser
	$(RUN) frontend-test
performance-test: ## performance limits
	$(RUN) performance-test
deployment-test:  ## check every deployment file, then start and test the production stack with TLS
	$(RUN) deployment-test
monitoring-test:  ## real Prometheus, Alertmanager and Grafana: are alerts really delivered?
	$(RUN) monitoring-test
security-test:    ## product, enforcement, gateway and failure tests, plus every scanner
	$(RUN) security-test
release-check:    ## everything, including a check of a fresh clone. Required before tagging a release
	$(RUN) release-check
lint:             ## static checks
	ruff check --select E9,F ngfw scripts tests lab/traffic
	bandit -q -r ngfw -lll
audit:            ## known vulnerabilities in dependencies
	pip-audit -r requirements.lock --no-deps --disable-pip
	cd dashboard && npm audit
measure:          ## measure performance on this Linux machine
	$(PY) -m scripts.measure
inventory:        ## rewrite THIRD_PARTY_NOTICES.md from the image and the console
	$(PY) scripts/inventory.py $(IMAGE)
sbom:             ## list every component in the image (SPDX)
	docker run --rm -v /var/run/docker.sock:/var/run/docker.sock anchore/syft:v1.18.1 $(IMAGE) -q -o spdx-json > sbom.spdx.json
release:          ## build a verified release ZIP outside the repository: make release RESULTS=/path/to/summary.json
	$(PY) scripts/release.py --results "$(RESULTS)"

# ---- AI. DATA must be outside this repository.
ai-dataset:       ## record the lab sessions: make ai-dataset DATA=/path/to/folder (about 20 minutes)
	$(PY) scripts/traffic_sessions.py "$(DATA)/lab-v2" && $(PY) scripts/traffic_sessions.py "$(DATA)/lab-v2" --round2
ai-benchmark:     ## train and test the models: make ai-benchmark DATA=/path/to/folder (needs built/round-2)
	docker run --rm --network none --tmpfs /tmp -v "$(CURDIR):/repo:ro" -v "$(DATA):/data" -w /repo -u root $(IMAGE) \
	  python -u -W ignore -m scripts.ai_round2 --data /data/built/round-2 --out /data/results/benchmark --model /data/results/benchmark-model

# ---- research
train:            ## train on synthetic traffic, replacing artifacts/model
	$(PY) -m scripts.train --flows 30000 --epochs 10
onnx:             ## export ONNX models and update the model manifest
	$(PY) -m ngfw.serving.onnx_export
rl:               ## train the response policy, then update the manifest
	$(PY) -m scripts.train_rl --episodes 3000
	$(PY) -m ngfw.models.integrity artifacts/model --write
federated:        ## federated-learning experiment
	$(PY) -m scripts.federated_demo --rounds 15
fl-net:           ## networked federated learning over mTLS
	$(PY) -m ngfw.federated.certs && $(PY) -m scripts.federated_network --rounds 12
zeroday:          ## held-out attack class experiment
	$(PY) -m scripts.zero_day --holdout EXFILTRATION
adversarial:      ## evasion experiment
	$(PY) -m scripts.adversarial
benchmark:        ## evaluate on CIC-IDS2017 (needs data/cicids2017)
	$(PY) -m scripts.benchmark --dataset cicids2017 --path data/cicids2017 --cap 8000 --epochs 6
dataset:          ## build the versioned synthetic dataset
	$(PY) -m scripts.export_dataset $(ARGS)
dataset-bench:    ## evaluate on the synthetic dataset
	$(PY) -m scripts.dataset_benchmark --dataset $(or $(DS),dataset/cognisecure-synth-v1.0) $(if $(BASELINE),--baseline,)
verify:           ## quick check of each subsystem
	$(PY) -m scripts.smoke_test
loadtest:         ## model inference throughput
	$(PY) -m scripts.loadtest
brutal:           ## stress a running service (needs NGFW_API_KEY with the analyst role)
	$(PY) -m scripts.brutal_test --api $(or $(API),http://localhost:8000)
demo:             ## record metrics from the attack lab (needs NGFW_API_KEY with the viewer role)
	$(PY) -m scripts.demo $(ARGS)
worker:           ## EXPERIMENTAL bus worker: nothing sends it flows
	NGFW_STATE=redis NGFW_BUS=redis $(PY) -m ngfw.serving.worker --onnx
dev:              ## console with live reload (run the API separately)
	cd dashboard && npm run dev
