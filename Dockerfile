# ---- Stage 1 : build (pip et outils de build, jamais livrés en production) ----
# Distroless debian12 embarque Python 3.11 -> même version ici
FROM python:3.11-slim-bookworm AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --target=/deps -r requirements.txt

# ---- Stage 2 : image finale minimale (pas de shell, pas de curl/wget/nc/vim) ----
FROM gcr.io/distroless/python3-debian12:nonroot
WORKDIR /app
COPY --from=builder /deps /deps
COPY app/ ./app/
ENV PYTHONPATH=/deps PAYFLOW_DB_PATH=/tmp/payflow.db
# Utilisateur non-root (UID 65532)
USER 65532:65532
EXPOSE 8000
CMD ["-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]