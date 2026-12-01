# Real failures on the product's exact package versions. Run it through scripts/failure_lab.sh.
ARG PRODUCT=cognisecure/ngfw:2.0.0-rc2
FROM ${PRODUCT}
USER root
RUN apt-get update && apt-get install -y --no-install-recommends redis-server && rm -rf /var/lib/apt/lists/* \
 && python -m pip install -q --disable-pip-version-check pytest httpx scapy==2.8.0
USER app
ENV CS_FAILURE_LAB=1 CS_SMALL_DISK=/small PYTHONPATH=/repo
ENTRYPOINT []
