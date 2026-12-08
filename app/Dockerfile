# version : 0.11
# created by : JK and CF
# last edited : 08/12/2026
# Name : bro-backup (Dockerfile)
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 the BRO Backup authors
#
# One image with everything inside: the app, restic, rest-server and dumbpipe (iroh).
# Binaries are pinned by version and SHA256 checksum.
# Build from the repository root: docker build -f app/Dockerfile .

# Pinned by digest (Dependabot proposes updates): the same base image on every build.
FROM python:3.15-alpine@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd

ARG TARGETARCH
ARG RESTIC_VERSION=0.20.0
ARG REST_SERVER_VERSION=0.15.0
ARG DUMBPIPE_VERSION=0.40.3

RUN apk add --no-cache ca-certificates tzdata && \
    set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) RA=amd64; DA=x86_64; \
             RESTIC_SHA=0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7; \
             RS_SHA=822e3d7211077305ec358a8c6548ef46307ae53f71bc6a4a6da72ac53e35e007; \
             DP_SHA=c6677ab6fc621daa2e6f72a5c35673719455673a06e2c9fe6501c66dfdb5d445 ;; \
      arm64) RA=arm64; DA=aarch64; \
             RESTIC_SHA=1188daded239bccb5952a01d2ad33e77a0d3dc34f9d9fc1e7fdda618d44938ef; \
             RS_SHA=1ed250ee1cc6229ca0d22085616292233d9714d4820bf5e4c37e1b29fc4de8ea; \
             DP_SHA=15d9a084538dddc92149716ea1f12af1b3911de2c312609b8eea2a732310f2ba ;; \
      *) echo "Architecture ${TARGETARCH} not supported"; exit 1 ;; \
    esac; \
    cd /tmp; \
    wget -q -O restic.bz2 "https://github.com/restic/restic/releases/download/v${RESTIC_VERSION}/restic_${RESTIC_VERSION}_linux_${RA}.bz2"; \
    echo "${RESTIC_SHA}  restic.bz2" | sha256sum -c -; \
    bunzip2 restic.bz2; install -m 755 restic /usr/local/bin/restic; \
    wget -q -O rs.tgz "https://github.com/restic/rest-server/releases/download/v${REST_SERVER_VERSION}/rest-server_${REST_SERVER_VERSION}_linux_${RA}.tar.gz"; \
    echo "${RS_SHA}  rs.tgz" | sha256sum -c -; \
    tar xzf rs.tgz; install -m 755 rest-server_*/rest-server /usr/local/bin/rest-server; \
    wget -q -O dp.tgz "https://github.com/n0-computer/dumbpipe/releases/download/v${DUMBPIPE_VERSION}/dumbpipe-v${DUMBPIPE_VERSION}-linux-${DA}.tar.gz"; \
    echo "${DP_SHA}  dp.tgz" | sha256sum -c -; \
    tar xzf dp.tgz; install -m 755 dumbpipe /usr/local/bin/dumbpipe; \
    rm -rf /tmp/*; \
    restic version && dumbpipe --version

WORKDIR /app
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/main.py app/THIRD_PARTY_NOTICES.md LICENSE ./
COPY app/bro ./bro
COPY app/templates ./templates
COPY app/static ./static

# Set TZ in your compose file so the nightly backup runs at your local time.
ENV PYTHONUNBUFFERED=1 TZ=UTC DATA_DIR=/data NAS_DIR=/nas

EXPOSE 8484
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8484/healthz', timeout=3)"

# Runs as root in the container so restic can read every file. /nas is mounted read-only.
CMD ["python", "main.py"]
