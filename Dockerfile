FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CEDIWATCH_DB_PATH=/data/cediwatch.db \
    HOST=0.0.0.0 \
    PORT=8080

RUN adduser --disabled-password --gecos "" cediwatch && \
    mkdir -p /app /data && \
    chown -R cediwatch:cediwatch /app /data

WORKDIR /app
COPY ledger.py detector.py live_ingestor.py app.py ./

USER cediwatch
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4)" || exit 1

CMD ["python3", "app.py"]
