FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AGENTBOX_HOST=0.0.0.0 \
    AGENTBOX_PORT=8000 \
    AGENTBOX_DB_PATH=/data/agentbox_local.db

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir . && mkdir -p /data

EXPOSE 8000

ENTRYPOINT ["agentbox-proxy"]
CMD ["run", "--host", "0.0.0.0", "--port", "8000"]
