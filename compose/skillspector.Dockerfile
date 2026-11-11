ARG PYTHON_IMAGE=python:3.12.12-slim-bookworm@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c
FROM ${PYTHON_IMAGE}

# The venv and the scanner code live outside /opt/wingman. The install tree
# is not mounted here: a root:root 0750 install would hide the startup code
# from uid 65532. apt-get is an online bootstrap of ca-certificates only.
# The wheel install below refuses to download.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 65532 skillspector \
    && useradd --system --uid 65532 --gid 65532 --home-dir /tmp --no-create-home --shell /usr/sbin/nologin skillspector

ENV PYTHONDONTWRITEBYTECODE=1 \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    PYTHONPATH=/opt/scanner \
    WINGMAN_SKILLSPECTOR_VENV=/opt/skillspector-venv \
    WINGMAN_SKILLSPECTOR=/opt/skillspector-venv/bin/skillspector \
    WINGMAN_SKILLSPECTOR_WHEELHOUSE=/opt/scanner/wheelhouse \
    WINGMAN_SKILLSPECTOR_UID=65532 \
    WINGMAN_SKILLSPECTOR_GID=65532

COPY supply/skillspector.pin /opt/scanner/supply/skillspector.pin
COPY supply/skillspector.lock.json /opt/scanner/supply/skillspector.lock.json
COPY scripts/install_skillspector.sh /opt/scanner/scripts/install_skillspector.sh
COPY lib/__init__.py /opt/scanner/lib/__init__.py
COPY lib/skillspector.py /opt/scanner/lib/skillspector.py
COPY compose/skillspector_sidecar.py /opt/scanner/compose/skillspector_sidecar.py
COPY compose/skillspector-entrypoint.py /opt/scanner/skillspector-entrypoint.py
# Staged locked wheels. Run scripts/prepare_skillspector_wheelhouse.sh first.
# The install does not fetch missing or extra files.
COPY supply/wheels/ /opt/scanner/wheelhouse/

# The install script checks dist-info metadata. It does not run the scanner CLI.
RUN bash /opt/scanner/scripts/install_skillspector.sh \
    && chown -R 65532:65532 /opt/skillspector-venv

# The deb tree is mode 0750/0640. COPY keeps those modes. After setuid(65532)
# the process has no DAC_OVERRIDE, so python cannot open the sidecar and exits 2.
# The scanner user has to be able to read this tree. It does not need to write it.
RUN find /opt/scanner -type d -exec chmod 0755 {} + \
    && find /opt/scanner -type f -exec chmod 0644 {} +

# The entrypoint starts as root, claims only the socket volume, then setuid 65532.
ARG WINGMAN_BUILD_COMMIT=unknown
LABEL org.opencontainers.image.revision="${WINGMAN_BUILD_COMMIT}"
ENTRYPOINT ["python", "-u", "/opt/scanner/skillspector-entrypoint.py"]
