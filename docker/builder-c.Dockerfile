FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    ninja-build \
    pkg-config \
    autoconf \
    automake \
    libtool \
    meson \
    bear \
    binutils \
    ca-certificates \
    libssl-dev \
    zlib1g-dev \
    libcurl4-openssl-dev \
    libsqlite3-dev \
    libxml2-dev \
    libevent-dev \
    libpsl-dev \
    && rm -rf /var/lib/apt/lists/*

# Dedicated non-root user for running untrusted builds
RUN useradd --create-home --shell /bin/bash --uid 10001 builder \
    && mkdir -p /workspace \
    && chown builder:builder /workspace

USER builder
WORKDIR /workspace