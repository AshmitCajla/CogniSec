# CogniSecure AI-NGFW - common tasks
PY ?= python3

.PHONY: install ui train rl federated zeroday adversarial benchmark onnx loadtest worker fl-net verify test run dev all docker prod

install:            ## Python deps (CPU torch)
	$(PY) -m pip install torch --index-url https://download.pytorch.org/whl/cpu
	$(PY) -m pip install -r requirements.txt

ui:                 ## build the React dashboard
	cd dashboard && npm install && npm run build

train:              ## train the detection ensemble on synthetic traffic
	$(PY) -m scripts.train --flows 30000 --epochs 10

rl:                 ## train the DRL response policy (needs a trained model)
	$(PY) -m scripts.train_rl --episodes 3000

federated:          ## federated-learning experiment (3 orgs + poisoning)
	$(PY) -m scripts.federated_demo --rounds 15

zeroday:            ## hold-out-class (zero-day) experiment
	$(PY) -m scripts.zero_day --holdout EXFILTRATION

adversarial:        ## PGD evasion test
	$(PY) -m scripts.adversarial


benchmark:          ## evaluate on real datasets (needs data/ downloaded)
	$(PY) -m scripts.benchmark --dataset cicids2017 --path data/cicids2017 --cap 8000 --epochs 6

onnx:               ## export models to ONNX for the serving workers
	$(PY) -m ngfw.serving.onnx_export

loadtest:           ## throughput / latency benchmark
	$(PY) -m scripts.loadtest

worker:             ## run a stateless inference worker (needs Redis)
	NGFW_STATE=redis NGFW_BUS=redis $(PY) -m ngfw.serving.worker --onnx

fl-net:             ## networked federated learning over mTLS
	$(PY) -m ngfw.federated.certs && $(PY) -m scripts.federated_network --rounds 12

prod:               ## full scaled stack (Redis + workers + Prometheus + Grafana + Envoy)
	docker compose -f docker-compose.prod.yml up --build --scale worker=3
verify:             ## one-command readiness check of every subsystem
	$(PY) -m scripts.smoke_test

test:
	$(PY) -m pytest -q

run:                ## API + dashboard + live simulator on http://localhost:8000 (auth off for local demo)
	AUTH_DISABLED=1 $(PY) -m uvicorn ngfw.api.server:app --host 0.0.0.0 --port 8000

dev:                ## dashboard hot-reload on :5173 (run `make run` in another terminal)
	cd dashboard && npm run dev

all: install ui train rl run

docker:
	docker compose up --build

demo:               ## live 3-container attack demo + metrics + report (needs Docker)
	$(PY) -m scripts.demo $(ARGS)

brutal:             ## brutal stress/robustness battery against a running deployment
	$(PY) -m scripts.brutal_test --api $(or $(API),http://localhost:8000)

dataset:            ## freeze a publishable, versioned synthetic dataset release (dataset/)
	$(PY) -m scripts.export_dataset $(ARGS)

dataset-bench:      ## benchmark a model against a frozen dataset release (DS=path [BASELINE=1])
	$(PY) -m scripts.dataset_benchmark --dataset $(or $(DS),dataset/cognisecure-synth-v1.0) $(if $(BASELINE),--baseline,)
