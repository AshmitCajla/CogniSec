# ---- dashboard build ----
FROM node:20-alpine AS ui
WORKDIR /ui
COPY dashboard/package*.json ./
RUN npm install --no-audit --no-fund
COPY dashboard/ ./
RUN npm run build

# ---- runtime ----
FROM python:3.11-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends nftables && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
# CPU torch: the /whl/cpu index is x86_64-only, so fall back to PyPI's wheel on arm64 (Apple Silicon)
RUN (pip install torch --index-url https://download.pytorch.org/whl/cpu || pip install torch) \
 && pip install -r requirements.txt
COPY ngfw/ ngfw/
COPY scripts/ scripts/
COPY config/ config/
COPY --from=ui /ui/dist dashboard/dist
COPY dashboard/attack-demo.html dashboard/attack-demo.html
COPY dashboard/admin-console.html dashboard/admin-console.html
# Train + export ONNX at build time if no model is mounted (a few minutes on CPU)
ARG TRAIN_AT_BUILD=1
RUN mkdir -p artifacts && if [ "$TRAIN_AT_BUILD" = "1" ]; then \
      python -m scripts.train --flows 20000 --epochs 8 \
      && python -m scripts.train_rl --episodes 2000 \
      && python -m ngfw.serving.onnx_export ; fi
# Run as non-root (the nftables backend, when enabled, needs NET_ADMIN granted to the container)
RUN useradd -u 1000 -m app && chown -R app /app
USER app
EXPOSE 8000
HEALTHCHECK --interval=20s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/healthz')"
CMD ["uvicorn", "ngfw.api.server:app", "--host", "0.0.0.0", "--port", "8000"]
