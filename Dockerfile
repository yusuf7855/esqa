# syntax=docker/dockerfile:1.7
#
# esqa – Embedded Software Quality & Security Analyzer
#
# One image for both use cases:
#   * server:  docker run -p 8000:8000 -v esqa-data:/data esqa            (web UI + REST API)
#   * CI:      docker run --rm -v "$PWD:/src" -w /src --user "$(id -u):$(id -g)" -e HOME=/tmp esqa ci .
#              (analysis + quality gate; reports belong to the calling user)
#   * slimmer image for C-only firmware: docker build --build-arg ARM_CXX=0 .
#
# The tool versions are pinned to the versions the accuracy regression test
# (backend/tests/test_accuracy.py) was validated with; changing them may change
# findings, therefore re-run `pytest --run-slow` after an upgrade.
#
# Base images can be redirected to an internal registry / mirror, e.g.
#   docker build --build-arg BASE_IMAGE=registry.local/ubuntu:24.04 --build-arg NODE_IMAGE=registry.local/node:22-bookworm-slim .
#
# Behind a TLS-inspecting corporate proxy pass its root CA certificate(s) (a single PEM file, which may
# contain several certificates) as a build secret; they are added to the trust store of the image (needed
# at run time as well for git clones and optional OSV queries):
#   docker build --secret id=extra_ca,src=/path/to/corporate-ca-bundle.pem -t esqa .

ARG BASE_IMAGE=ubuntu:24.04
ARG NODE_IMAGE=node:22-bookworm-slim

# --------------------------------------------------------------------------- web UI
FROM ${NODE_IMAGE} AS web
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/extra_ca; fi; \
    npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run typecheck && npm run build   # writes ../backend/esqa/web

# --------------------------------------------------------------------------- python wheel
FROM ${BASE_IMAGE} AS wheel
ENV PIP_CERT=/etc/ssl/certs/ca-certificates.crt
RUN --mount=type=secret,id=extra_ca,required=false \
    apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv python3-pip ca-certificates \
 && if [ -s /run/secrets/extra_ca ]; then \
      awk '/-----BEGIN CERTIFICATE-----/{n++; f=1} f{print > ("/usr/local/share/ca-certificates/esqa-extra-" n ".crt")} /-----END CERTIFICATE-----/{f=0}' /run/secrets/extra_ca \
      && update-ca-certificates; fi \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build/backend
COPY backend/ ./
COPY --from=web /build/backend/esqa/web ./esqa/web
RUN python3 -m venv /tmp/b && /tmp/b/bin/pip install --no-cache-dir -q build \
 && /tmp/b/bin/python -m build --wheel --outdir /dist .

# --------------------------------------------------------------------------- runtime
FROM ${BASE_IMAGE} AS runtime
ARG TARGETARCH
ARG GITLEAKS_VERSION=8.21.2
ARG GITLEAKS_SHA256_AMD64=5bc41815076e6ed6ef8fbecc9d9b75bcae31f39029ceb55da08086315316e3ba
ARG GITLEAKS_SHA256_ARM64=654c935542c89f565aabe7bf7c6c500830f116c114f0aeb509d2460c1ac2e6da
ARG SEMGREP_VERSION=1.188.0

LABEL org.opencontainers.image.title="esqa" \
      org.opencontainers.image.description="Embedded Software Quality & Security Analyzer (C/C++, MISRA, CERT, CWE, memory, architecture, SBOM)" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    SEMGREP_SEND_METRICS=off \
    PIP_CERT=/etc/ssl/certs/ca-certificates.crt \
    ESQA_DATA_DIR=/data \
    PATH=/opt/esqa/bin:$PATH

# analysis tool chain: cppcheck (+ MISRA add-on), clang-tidy, host GCC (gcc analyzer),
# ARM GNU toolchain + newlib (firmware build, .su/.ci stack files, map files), git, make;
# pango/harfbuzz/fonts for the PDF renderer (weasyprint)
RUN --mount=type=secret,id=extra_ca,required=false \
    apt-get update \
 && apt-get install -y --no-install-recommends \
      python3 python3-venv ca-certificates curl git make \
      cppcheck clang-tidy gcc g++ \
      gcc-arm-none-eabi libnewlib-arm-none-eabi \
      libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core \
 && if [ -s /run/secrets/extra_ca ]; then \
      awk '/-----BEGIN CERTIFICATE-----/{n++; f=1} f{print > ("/usr/local/share/ca-certificates/esqa-extra-" n ".crt")} /-----END CERTIFICATE-----/{f=0}' /run/secrets/extra_ca \
      && update-ca-certificates; fi \
 && rm -rf /var/lib/apt/lists/*

# ARM C++ runtime headers/libraries (~2.5 GB installed): needed only for C++ firmware.
# Build a slimmer image for C-only projects with --build-arg ARM_CXX=0.
ARG ARM_CXX=1
RUN if [ "${ARM_CXX}" = "1" ]; then \
      apt-get update \
      && apt-get install -y --no-install-recommends libstdc++-arm-none-eabi-newlib \
      && rm -rf /var/lib/apt/lists/*; \
    fi

# gitleaks (secrets): pinned release, checksum verified
RUN set -eu; \
    case "${TARGETARCH:-amd64}" in \
      amd64) arch=x64;   sum="${GITLEAKS_SHA256_AMD64}" ;; \
      arm64) arch=arm64; sum="${GITLEAKS_SHA256_ARM64}" ;; \
      *) echo "unsupported architecture ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    f="gitleaks_${GITLEAKS_VERSION}_linux_${arch}.tar.gz"; \
    curl -fsSL -o "/tmp/$f" "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/$f"; \
    echo "$sum  /tmp/$f" | sha256sum -c -; \
    tar -xzf "/tmp/$f" -C /usr/local/bin gitleaks; \
    rm -f "/tmp/$f"; \
    gitleaks version

# semgrep in its own virtual environment (it pins many libraries)
RUN python3 -m venv /opt/semgrep \
 && /opt/semgrep/bin/pip install --no-cache-dir -q "semgrep==${SEMGREP_VERSION}" \
 && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep \
 && semgrep --version

# esqa itself
COPY --from=wheel /dist/*.whl /tmp/
RUN python3 -m venv /opt/esqa \
 && /opt/esqa/bin/pip install --no-cache-dir -q "$(ls /tmp/esqa-*.whl)[pdf,postgres]" \
 && rm -f /tmp/*.whl \
 && esqa doctor

# CI runners mount the checkout with another owner: let git operate on it
RUN git config --system --add safe.directory '*'

# /data is sticky and world-writable (like /tmp) so `docker run --user "$(id -u):$(id -g)"` can keep its
# run history there too; the default user owns it, and a named volume inherits this mode on first use.
RUN useradd --create-home --uid 10001 esqa \
 && mkdir -p /data && chown esqa:esqa /data && chmod 1777 /data
USER esqa
WORKDIR /home/esqa
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python3 -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4).status == 200 else 1)" || exit 1

ENTRYPOINT ["esqa"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
