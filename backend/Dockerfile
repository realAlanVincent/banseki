# Build context is repo root (.) so /app/banseki.yaml, /app/backend/app,
# /app/backend/artifacts/seed_data.json, and /app/backend/models/bguard match config.py/db.py/ai.py.

FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build
COPY backend/requirements.txt ./requirements.txt

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install -r ./requirements.txt


FROM python:3.12-slim AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system banseki \
    && useradd --system --gid banseki --home-dir /home/banseki --create-home banseki

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY banseki.yaml /app/banseki.yaml
COPY backend/app /app/backend/app
COPY backend/artifacts/seed_data.json /app/backend/artifacts/seed_data.json

RUN mkdir -p /app/backend/models/bguard \
    && chown -R banseki:banseki /app

USER banseki
WORKDIR /app/backend

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
