FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml mcp-cage.yaml ./
COPY src/ ./src/

RUN pip install --no-cache-dir . \
    && mkdir -p /etc/mcp-cage /var/lib/mcp-cage \
    && cp /app/mcp-cage.yaml /etc/mcp-cage/mcp-cage.yaml \
    && groupadd --gid 10001 mcpcage \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin mcpcage \
    && chown -R 10001:10001 /var/lib/mcp-cage

EXPOSE 8000 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"]

USER 10001:10001

ENTRYPOINT ["mcp-cage"]
CMD ["serve", "--policy", "/etc/mcp-cage/mcp-cage.yaml", "--host", "0.0.0.0", "--port", "8000", "--proxy-host", "0.0.0.0", "--proxy-port", "8080", "--proxy-connect-host", "mcp-cage", "--audit-db", "/var/lib/mcp-cage/audit.db"]
