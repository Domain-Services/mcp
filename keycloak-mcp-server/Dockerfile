# Keycloak/RHBK MCP server — read-only Admin API + Terraform PR write path.
#
# Build (with your internal base + index):
#   docker build -t <registry>/keycloak-mcp-server:0.1.0 \
#     --build-arg BASE_IMAGE=<registry>/python:3.12-slim \
#     --build-arg PIP_INDEX_URL=https://<artifactory>/api/pypi/pypi/simple .
ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}

WORKDIR /app

# git is a hard runtime dependency: the write path is "commit a .tf and open a PR".
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && \
    rm -rf /var/lib/apt/lists/*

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
    KEYCLOAK_REALM=master \
    KEYCLOAK_VERIFY_TLS=true \
    KEYCLOAK_TF_REPO_PATH=/data/keycloak-tf \
    KEYCLOAK_AUDIT_LOG_PATH=/data/audit/keycloak-mcp-audit.jsonl

# Non-root; OpenShift restricted-v2 assigns an arbitrary UID in the root group.
RUN useradd -r -u 1001 -g 0 mcp && \
    mkdir -p /data/audit /data/keycloak-tf && \
    chgrp -R 0 /app /data && chmod -R g=u /app /data
USER 1001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
  CMD python -c "import http.client,sys; c=http.client.HTTPConnection('127.0.0.1',8000,timeout=5); c.request('GET','/mcp'); sys.exit(0 if c.getresponse().status<500 else 1)" || exit 1

CMD ["keycloak-mcp-server"]
