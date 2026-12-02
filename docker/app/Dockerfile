FROM anchore/syft:v1.54.1 AS syft
FROM anchore/grype:v0.122.1 AS grype

FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
  PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

RUN apt-get update \
  && apt-get install -y --no-install-recommends \
  git ca-certificates \
  && rm -rf /var/lib/apt/lists/*

COPY --from=syft /syft /usr/local/bin/syft
COPY --from=grype /grype /usr/local/bin/grype

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt
RUN apt-get update && apt-get install -y docker.io

RUN groupadd --gid 10001 banana \
  && useradd --uid 10001 --gid 10001 --create-home banana \
  && mkdir -p /tmp/banana-chain-scans /tmp/banana-chain-workspaces \
  && chown banana:banana /tmp/banana-chain-scans /tmp/banana-chain-workspaces

USER banana
