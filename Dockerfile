# Hardened image for the fixed sample service.
# Pinned minor version + slim variant: small surface, reproducible,
# and Trivy has far less to find than in a full build image.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

# Non-root runtime user; the app never needs write access.
RUN groupadd --system app && useradd --system --gid app --home /app app
WORKDIR /app

COPY app/ ./app/
RUN chown -R app:app /app

USER app
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)"

CMD ["python3", "-m", "app.main"]
