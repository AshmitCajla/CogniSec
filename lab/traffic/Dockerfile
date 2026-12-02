# Generates labelled traffic for training and evaluation. Run only through scripts/traffic_lab.sh,
# which gives the container no network at all: every packet stays inside its own namespaces.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      apache2-utils curl dnsmasq dnsutils hping3 hydra iproute2 medusa iputils-ping netcat-openbsd nginx-light nmap \
      openssh-client openssh-server openssl procps tcpdump \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd
RUN pip install --no-cache-dir aioquic==1.2.0 paramiko==3.5.1
COPY generate.py /lab/generate.py
ENV PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python", "/lab/generate.py"]
