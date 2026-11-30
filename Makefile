# CogniSecure. Run `make help` to list the commands.
PY ?= python3
IMAGE ?= cognisecure/ngfw:2.0.0-rc1
.DEFAULT_GOAL := help
.PHONY: help install ui setup doctor run image demo-up demo-down test test-image test-security test-enforcement \
  test-e2e test-deploy validate-deploy security-test test-all lint audit measure sbom release \
  train rl federated zeroday adversarial benchmark onnx dataset dataset-bench verify brutal demo fl-net worker loadtest dev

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

# ---- test. Exit code 3 means BLOCKED BY ENVIRONMENT, which is never a pass.
test:             ## product tests on this machine (kernel and end-to-end tests are skipped)
	$(PY) -m pytest -q -rs
test-image:       ## product tests on the image's exact package versions
	docker build -q -t cs-test-suite --build-arg PRODUCT=$(IMAGE) -f tests/Dockerfile tests
	docker run --rm --network none --tmpfs /tmp -v "$(CURDIR):/repo:ro" -w /repo cs-test-suite \
	  python -m pytest -q -rs -p no:cacheprovider tests --ignore tests/enforcement --ignore tests/e2e
test-security:    ## authentication, authorisation, API abuse, audit, TLS and model-tampering tests
	$(PY) -m pytest -q -rs tests/security tests/test_cli.py
test-enforcement: ## firewall states, transitions and failures, on a real kernel
	./scripts/enforcement_lab.sh
test-e2e:         ## full user journey on a live gateway
	PRODUCT=$(IMAGE) SKIP_BUILD=1 ./scripts/e2e_lab.sh
test-deploy:      ## start the production stack and test it, including TLS
	PRODUCT=$(IMAGE) ./scripts/deploy_smoke.sh
validate-deploy:  ## check every deployment file with its own tool
	./scripts/validate_deploy.sh
security-test:    ## everything security-related, with a PASS/FAIL/BLOCKED summary
	IMAGE=$(IMAGE) ./scripts/security_test.sh
test-all: security-test ## same as security-test (it includes the product tests)
lint:             ## static checks
	ruff check --select E9,F ngfw scripts tests
	bandit -q -r ngfw -lll
audit:            ## known vulnerabilities in dependencies
	pip-audit -r requirements.lock --no-deps --disable-pip
	cd dashboard && npm audit
measure:          ## measure performance on this Linux machine
	$(PY) -m scripts.measure
sbom:             ## list every component in the image (SPDX)
	docker run --rm -v /var/run/docker.sock:/var/run/docker.sock anchore/syft:v1.18.1 $(IMAGE) -q -o spdx-json > sbom.spdx.json
release:          ## build a verified release ZIP outside this repository
	$(PY) scripts/release.py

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
