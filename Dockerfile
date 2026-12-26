FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /srv/app

# Install runtime dependencies (strictly MIT/Apache-2.0/BSD)
COPY requirements.txt ./
RUN pip install --upgrade pip && pip install -r requirements.txt

# Install standalone pii-redactor SDK
COPY packages/pii_redactor ./packages/pii_redactor
RUN pip install --no-deps ./packages/pii_redactor

# Copy application source & scripts
COPY app ./app
COPY scripts ./scripts
COPY docs ./docs
COPY tests ./tests
COPY pyproject.toml ./

# Create non-root user and separated data/kms directories
RUN groupadd -r appuser && useradd -r -g appuser -d /srv/app appuser \
    && mkdir -p /srv/app/data /srv/kms \
    && chown -R appuser:appuser /srv/app /srv/kms \
    && chmod 700 /srv/kms

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
