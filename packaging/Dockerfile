# Build environment for scripts/build_release.sh (one image per architecture).
ARG BASE=ubuntu:24.04
FROM ${BASE}
ARG PYINSTALLER_VERSION
ARG CRYPTOGRAPHY_VERSION
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        python3 python3-venv python3-dev binutils dpkg-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir "pyinstaller==${PYINSTALLER_VERSION}" "cryptography==${CRYPTOGRAPHY_VERSION}"
ENV PATH=/opt/venv/bin:$PATH
