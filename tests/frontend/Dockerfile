# Browser tests on the real product image. Run it through scripts/frontend_lab.sh.
ARG PRODUCT=cognisecure/ngfw:2.0.0-rc1
FROM ${PRODUCT}
USER root
RUN apt-get update && apt-get install -y --no-install-recommends chromium fonts-dejavu-core && rm -rf /var/lib/apt/lists/* \
 && python -m pip install -q --disable-pip-version-check pytest playwright==1.55.0 axe-playwright-python==0.1.6
USER app
ENV CS_FRONTEND_LAB=1 PYTHONPATH=/app HOME=/tmp
ENTRYPOINT []
