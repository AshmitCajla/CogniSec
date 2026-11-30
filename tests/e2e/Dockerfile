# End-to-end lab on the real product image. Run it through scripts/e2e_lab.sh.
ARG PRODUCT=cstest-product:dev
FROM ${PRODUCT}
USER root
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping && rm -rf /var/lib/apt/lists/* \
 && python -m pip install -q --disable-pip-version-check pytest
ENV CS_KERNEL_LAB=1
ENTRYPOINT []
