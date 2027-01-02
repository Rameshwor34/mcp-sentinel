FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --gid 10001 sentinel \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home sentinel \
    && mkdir -p /app /data \
    && chown -R 10001:10001 /app /data

WORKDIR /app
COPY --chown=10001:10001 pyproject.toml README.md LICENSE ./
COPY --chown=10001:10001 sentinel_core ./sentinel_core
COPY --chown=10001:10001 cli ./cli
COPY --chown=10001:10001 web ./web
COPY --chown=10001:10001 policies ./policies
COPY --chown=10001:10001 eval ./eval
COPY --chown=10001:10001 sdks ./sdks
COPY --chown=10001:10001 docs/openapi.json docs/OFFLINE.md docs/ZERO_COST_IDEAS_600.md docs/LEARNING.md ./docs/

COPY --chown=10001:10001 docs/enterprise/ENTERPRISE_DR_RUNBOOK.md docs/enterprise/HELM.md ./docs/enterprise/

RUN pip install --no-cache-dir -e .

USER 10001:10001
EXPOSE 8420
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8420/healthz', timeout=3)" || exit 1

CMD ["python", "-m", "cli.main", "ui", "--host", "0.0.0.0", "--port", "8420"]
