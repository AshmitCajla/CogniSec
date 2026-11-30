# The product image plus test tools, so tests use exactly the shipped package versions.
ARG PRODUCT=cognisecure/ngfw:1.2.0
FROM ${PRODUCT}
USER root
RUN python -m pip install -q --disable-pip-version-check pytest httpx
USER app
ENTRYPOINT []
HEALTHCHECK NONE
