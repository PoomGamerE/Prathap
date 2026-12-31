# syntax=docker/dockerfile:1

# --- web client ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM node:22-trixie-slim AS web
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# --- helper programs for the computer with the YubiKey --------------------------------------
FROM --platform=$BUILDPLATFORM golang:1.27-trixie AS helper-base
# The Linux build links to PC/SC, so it needs that library's x86-64 headers.
RUN dpkg --add-architecture amd64 \
 && apt-get update \
 && apt-get install -y --no-install-recommends gcc-x86-64-linux-gnu libc6-dev-amd64-cross libpcsclite-dev:amd64 \
 && rm -rf /var/lib/apt/lists/*

FROM helper-base AS helper
WORKDIR /src
COPY helper/go.mod helper/go.sum ./
RUN go mod download
COPY helper/ ./
ARG VERSION=0.1.0
ENV GOFLAGS=-trimpath LDFLAGS="-s -w -X main.version=${VERSION}"
RUN mkdir /out \
 && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    go build -ldflags "$LDFLAGS" -o /out/prathap-key-windows-amd64.exe . \
 && CGO_ENABLED=1 GOOS=linux GOARCH=amd64 CC=x86_64-linux-gnu-gcc \
    PKG_CONFIG_LIBDIR=/usr/lib/x86_64-linux-gnu/pkgconfig \
    go build -ldflags "$LDFLAGS" -o /out/prathap-key-linux-amd64 .

# --- PDF/A checker and a Java runtime with only the parts it uses ----------------------------
FROM --platform=$BUILDPLATFORM maven:3.9-eclipse-temurin-21 AS verapdf
WORKDIR /src
COPY tools/verapdf/pom.xml ./
RUN mvn -B -q dependency:copy-dependencies -DincludeScope=runtime -DoutputDirectory=/out

FROM eclipse-temurin:21-jdk AS java
RUN jlink --add-modules java.base,java.desktop,java.logging,java.management,java.naming,java.xml,jdk.unsupported \
      --strip-debug --no-header-files --no-man-pages --compress zip-6 --output /out

# --- application ------------------------------------------------------------------------------
FROM python:3.13-slim-trixie AS python-packages
RUN pip install --no-cache-dir uv==0.9.18
WORKDIR /src
COPY backend/pyproject.toml backend/uv.lock ./
RUN UV_PROJECT_ENVIRONMENT=/opt/prathap uv sync --frozen --no-dev --no-install-project --no-cache
COPY backend/ ./
RUN UV_PROJECT_ENVIRONMENT=/opt/prathap uv sync --frozen --no-dev --no-editable --no-cache \
 && /opt/prathap/bin/python -m compileall -q /opt/prathap

FROM python:3.13-slim-trixie
COPY --from=python-packages /opt/prathap /opt/prathap
COPY --from=java /out /opt/java
COPY --from=verapdf /out /opt/verapdf
COPY --from=helper /out /opt/helper
COPY --from=web /src/dist /opt/web
COPY LICENSE docs/third-party.md /opt/licenses/
RUN useradd --no-create-home --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin prathap \
 && install -d -o prathap -g prathap -m 0700 /data /work
ENV PATH=/opt/prathap/bin:$PATH \
    PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    PRATHAP_HOST=0.0.0.0 PRATHAP_TRUSTED_PROXIES=* \
    PRATHAP_STATIC_DIR=/opt/web PRATHAP_HELPER_DIR=/opt/helper \
    PRATHAP_JAVA_HOME=/opt/java PRATHAP_VERAPDF_DIR=/opt/verapdf
USER prathap
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --start-interval=1s \
  CMD ["python", "-c", "import urllib.request as u; u.build_opener(u.ProxyHandler({})).open('http://127.0.0.1:8000/healthz', timeout=4)"]
CMD ["python", "-m", "prathap"]
