# The product image plus test tools, so tests use exactly the shipped package versions.
ARG PRODUCT=cognisecure/ngfw:2.0.0-rc2
FROM ${PRODUCT}
USER root
RUN python -m pip install -q --disable-pip-version-check pytest httpx scapy==2.8.0
USER app
ENTRYPOINT []
HEALTHCHECK NONE
