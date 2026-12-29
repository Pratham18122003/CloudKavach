# syntax=docker/dockerfile:1.7

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY backend/requirements.txt ./requirements.txt
RUN pip install --upgrade pip && pip install -r requirements.txt

ARG INSTALL_PROWLER=false
RUN if [ "$INSTALL_PROWLER" = "true" ]; then \
      python -m venv /opt/prowler-venv && \
      /opt/prowler-venv/bin/pip install --no-cache-dir prowler; \
    else \
      mkdir -p /opt/prowler-venv/bin; \
    fi

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    PROWLER_BIN="/opt/prowler-venv/bin/prowler" \
    PROWLER_OUTPUT_DIR="/app/scans_output" \
    PROWLER_CUSTOM_CHECKS_DIR="/app/custom_checks" \
    REPORTS_OUTPUT_DIR="/app/reports_output"

RUN groupadd --gid 10001 cloudkavach && \
    useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home cloudkavach

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /opt/prowler-venv /opt/prowler-venv
COPY --chown=cloudkavach:cloudkavach backend/ /app/backend/
COPY --chown=cloudkavach:cloudkavach custom_checks/ /app/custom_checks/

RUN mkdir -p /app/scans_output /app/reports_output && \
    chown -R cloudkavach:cloudkavach /app/scans_output /app/reports_output

WORKDIR /app/backend

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"]

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
