ARG PYTHON_IMAGE=python:3.12.12-slim-bookworm@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c
FROM ${PYTHON_IMAGE}

# The venv lives outside /opt/wingman so a bind mount of the install tree
# cannot hide it. The install script builds it with --copies in a sibling
# directory and swaps it into place, so a symlink to the host Python is never
# copied over itself. A venv built on the host points at /usr/bin/python3,
# which this image does not have, and the scanner then fails with
# "skillspector: not found".
# ca-certificates is the trust store. Without it a scan or a wheel
# download fails certificate checks inside the image.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    WINGMAN_SKILLSPECTOR_VENV=/opt/skillspector-venv \
    WINGMAN_SKILLSPECTOR=/opt/skillspector-venv/bin/skillspector

COPY supply/skillspector.pin /opt/wingman/supply/skillspector.pin
COPY scripts/install_skillspector.sh /opt/wingman/scripts/install_skillspector.sh
COPY lib/__init__.py /opt/wingman/lib/__init__.py
COPY lib/skillspector.py /opt/wingman/lib/skillspector.py
COPY compose/skillspector_sidecar.py /opt/wingman/compose/skillspector_sidecar.py
# The host places the sha256-checked wheel here before the build. The install
# script uses /tmp/<wheel name> and does not download it again.
COPY supply/wheels/ /tmp/

RUN bash /opt/wingman/scripts/install_skillspector.sh \
    && /opt/skillspector-venv/bin/skillspector --version
