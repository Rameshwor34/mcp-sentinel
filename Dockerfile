FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY sentinel_core ./sentinel_core
COPY cli ./cli
COPY web ./web
COPY policies ./policies
COPY eval ./eval
RUN pip install --no-cache-dir -e .
EXPOSE 8420
CMD ["python", "-m", "cli.main", "ui", "--host", "0.0.0.0", "--port", "8420"]
