ARG PYTHON_IMAGE=python:3.12.12-slim-bookworm@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c
FROM ${PYTHON_IMAGE}

# The venv lives outside /opt/wingman so a bind mount of the install tree
# cannot hide it. The install script builds it with --copies in a sibling
# directory and swaps it into place, so a symlink to the host Python is never
# copied over itself.
# apt-get is an online bootstrap of ca-certificates only. It does not make
# the image build offline. The wheel install below refuses to download.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 65532 skillspector \
    && useradd --system --uid 65532 --gid 65532 --home-dir /tmp --no-create-home --shell /usr/sbin/nologin skillspector \
    && mkdir -p /skillspector \
    && chown 65532:65532 /skillspector \
    && chmod 0750 /skillspector
ENV PYTHONDONTWRITEBYTECODE=1 \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    WINGMAN_SKILLSPECTOR_VENV=/opt/skillspector-venv \
    WINGMAN_SKILLSPECTOR=/opt/skillspector-venv/bin/skillspector \
    WINGMAN_SKILLSPECTOR_WHEELHOUSE=/opt/wingman/wheelhouse \
    WINGMAN_SKILLSPECTOR_UID=65532 \
    WINGMAN_SKILLSPECTOR_GID=65532

COPY supply/skillspector.pin /opt/wingman/supply/skillspector.pin
COPY supply/skillspector.lock.json /opt/wingman/supply/skillspector.lock.json
COPY scripts/install_skillspector.sh /opt/wingman/scripts/install_skillspector.sh
COPY lib/__init__.py /opt/wingman/lib/__init__.py
COPY lib/skillspector.py /opt/wingman/lib/skillspector.py
COPY compose/skillspector_sidecar.py /opt/wingman/compose/skillspector_sidecar.py
# Staged locked wheels. The install does not fetch missing or extra files.
COPY supply/wheels/ /opt/wingman/wheelhouse/

RUN bash /opt/wingman/scripts/install_skillspector.sh \
    && chown -R 65532:65532 /opt/skillspector-venv \
    && /opt/skillspector-venv/bin/skillspector --version

USER 65532:65532
