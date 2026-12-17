# Optional container build. Native installation remains the default (see README).
# For reproducible builds, pin these base images by digest (docker pull, then use image@sha256:...).

FROM node:24-bookworm-slim AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim-bookworm
# Nmap from Debian. libcap2-bin lets the non-root user use raw sockets for ARP/MAC discovery.
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap libcap2-bin \
 && setcap cap_net_raw,cap_net_admin+eip /usr/bin/nmap \
 && apt-get purge -y libcap2-bin && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 10001 spectr && mkdir /data && chown spectr /data

WORKDIR /app
COPY backend/requirements.txt backend/requirements-optional.txt ./backend/
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY backend/spectr ./backend/spectr
COPY --from=ui /ui/dist ./frontend/dist

ENV SPECTR_DATA_DIR=/data \
    SPECTR_HOST=127.0.0.1 \
    NMAP_PRIVILEGED=1 \
    PYTHONDONTWRITEBYTECODE=1
VOLUME /data
USER spectr
WORKDIR /app/backend
CMD ["python", "-m", "spectr"]
