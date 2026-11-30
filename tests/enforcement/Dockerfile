# Isolated kernel-enforcement lab. Run it through scripts/enforcement_lab.sh, never on host networking.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends nftables iproute2 iputils-ping \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir pytest
ENV PYTHONDONTWRITEBYTECODE=1 CS_KERNEL_LAB=1
WORKDIR /repo
CMD ["python", "-m", "pytest", "-p", "no:cacheprovider", "-v", "-rs", "tests/enforcement"]
