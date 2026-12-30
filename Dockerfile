FROM node:22.22.0-alpine AS ui

WORKDIR /src/frontend

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY frontend/ ./
COPY docs/assets/openshield-logo-dark.png docs/assets/openshield-logo-light.png /src/docs/assets/
RUN VITE_API_URL=same-origin npm run build

FROM python:3.11-slim-trixie

WORKDIR /app

RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
    && apt-get -o Acquire::Retries=3 update \
    && apt-get dist-upgrade -y \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install --no-cache-dir --upgrade \
        pip==26.1.2 \
        setuptools==84.1.0 \
        wheel==0.46.3 && \
    pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.txt && \
    pip check

COPY . .
COPY --from=ui /src/frontend/dist ./ui

RUN python -m ai.embed

RUN groupadd --system openshield && \
    useradd --system --gid openshield --no-create-home openshield && \
    chown -R openshield:openshield /app

USER openshield

ENV PORT=8000
ENV OPENSHIELD_UI_DIR=/app/ui

EXPOSE 8000

CMD ["./startup.sh"]
