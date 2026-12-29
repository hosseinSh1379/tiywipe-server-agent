# Disposable test image for "Safely rotate and clean logs": real nginx, PostgreSQL 16 and systemd-journald.
FROM postgres:16
RUN apt-get update && apt-get install -y --no-install-recommends nginx systemd jq curl procps util-linux && rm -rf /var/lib/apt/lists/*
