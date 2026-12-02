# Stage 1: Build React + TypeScript Frontend
FROM node:20-alpine AS frontend-build
WORKDIR /frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: Single-Container FastAPI + WebSocket + SPA Runtime
FROM python:3.12-slim
WORKDIR /app

COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/app ./app
COPY --from=frontend-build /frontend/dist ./frontend_dist

ENV PYTHONPATH=/app
ENV FRONTEND_DIST_DIR=/app/frontend_dist
ENV SQLITE_PATH=/tmp/cyber_range.db

EXPOSE 8000

CMD ["sh", "-c", "uvicorn app.api.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
