FROM python:3.11-slim
COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY gateway ./gateway
RUN printf '#!/bin/sh\nexec python -m gateway.cli "$@"\n' > /usr/local/bin/gatewayctl \
 && chmod +x /usr/local/bin/gatewayctl
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8080 8081 8082
HEALTHCHECK --interval=30s --timeout=3s --start-period=30s --start-interval=1s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/healthz')"
CMD ["python", "-m", "gateway"]
