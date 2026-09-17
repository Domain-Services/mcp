# EJBCA MCP server — read-only visibility into an EJBCA Community PKI.
#
# Build (with your internal base + index):
#   docker buildx build --platform linux/amd64 -t <registry>/ejbca-mcp-server:0.1.0 \
#     --build-arg BASE_IMAGE=<registry>/python:3.12-slim \
#     --build-arg PIP_INDEX_URL=https://<artifactory>/api/pypi/pypi/simple .
#
# Single stage: cryptography ships manylinux wheels, so no C toolchain is
# needed. If your internal index serves sdists only, add a builder stage that
# compiles the wheel and verify `python -c "import cryptography"` there, so the
# failure happens at build time (see winfra-mcp-server/Dockerfile).
ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}

WORKDIR /app

ARG PIP_INDEX_URL=""
ENV PIP_INDEX_URL=${PIP_INDEX_URL} \
    PIP_NO_CACHE_DIR=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY pyproject.toml README.md ./
COPY app/ ./app/
RUN pip install --no-cache-dir .

ENV LOG_FORMAT=json \
    LOG_LEVEL=INFO \
    MCP_TRANSPORT=streamable-http \
    MCP_HTTP_HOST=0.0.0.0 \
    MCP_HTTP_PORT=8000 \
    MCP_HTTP_PATH=/mcp \
    EJBCA_VERIFY_TLS=true \
    EJBCA_REST_BASE_PATH=/ejbca/ejbca-rest-api

# The administrator credential and the trust bundle are mounted, never baked:
# /data/pki holds admin.pem, admin.key and the CA bundle.
RUN useradd -r -u 1001 -g 0 mcp && \
    mkdir -p /data/pki && \
    chgrp -R 0 /app /data && chmod -R g=u /app /data
USER 1001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
  CMD python -c "import http.client,sys; c=http.client.HTTPConnection('127.0.0.1',8000,timeout=5); c.request('GET','/mcp'); sys.exit(0 if c.getresponse().status<500 else 1)" || exit 1

CMD ["ejbca-mcp-server"]
