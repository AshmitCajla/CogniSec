# ---- dashboard ----
FROM node:22-alpine AS ui
WORKDIR /ui
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY dashboard/ ./
RUN npm run build

# ---- Python packages (compilers stay in this stage) ----
FROM python:3.12-slim AS deps
RUN apt-get update && apt-get install -y --no-install-recommends build-essential libnetfilter-queue-dev \
 && rm -rf /var/lib/apt/lists/*
COPY requirements.lock /tmp/requirements.lock
# CPU wheels first: the default x86-64 index would add several GB of GPU libraries.
RUN python -m venv /venv \
 && /venv/bin/pip install --no-cache-dir --extra-index-url https://download.pytorch.org/whl/cpu -r /tmp/requirements.lock

# ---- runtime ----
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PATH=/venv/bin:$PATH \
    NGFW_BIND=0.0.0.0 NGFW_AUDIT=/data/audit/audit.jsonl NGFW_STATE=sqlite NGFW_STATE_PATH=/data/state/cognisecure.db
WORKDIR /app
# The base image can be older than Debian's latest security fixes, so install those too.
RUN apt-get update && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends nftables iproute2 tcpdump libnetfilter-queue1 tini \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -u 1000 -m app && install -d -o app -g app -m 0700 /data /data/audit /data/state
COPY --from=deps /venv /venv
COPY ngfw/ ngfw/
COPY scripts/ scripts/
COPY config/ config/
COPY artifacts/model/ artifacts/model/
COPY artifacts/flow_model/ artifacts/flow_model/
COPY --from=ui /ui/dist dashboard/dist
# Fail the build if a bundled model does not match its manifest.
RUN python -m ngfw.models.integrity artifacts/model && python -m ngfw.models.integrity artifacts/flow_model
USER app
VOLUME /data
EXPOSE 8000
STOPSIGNAL SIGTERM
# Liveness only. Use /readyz to check that detection and enforcement are really working.
HEALTHCHECK --interval=20s --timeout=5s --start-period=60s \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4)"]
ENTRYPOINT ["tini", "--"]
CMD ["python", "-m", "ngfw.dataplane.supervisor"]
