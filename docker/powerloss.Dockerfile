# The power-loss image: the CI image of scripts/ci-image.sh plus LazyFS
# 0.3.1 (MIT, INESC TEC), the FUSE file system that keeps writes in its own
# cache until fsync and drops whatever was not synced on command: the
# NFR-12 power cut of `sh scripts/check.sh powerloss` (story 1.15, carried
# over from spike S1). LazyFS is built from its release tarball and from
# the two sources its CMake would fetch at configure time (toml11 3.7.1,
# spdlog 1.10.0), each checked against its SHA-256; FetchContent runs
# disconnected, so the build downloads nothing else. It is a test-image
# tool, never a dependency of the workspace. None of the three projects
# attaches a release asset to these tags (checked 2026-12-20 through the
# GitHub releases API), so the tag archives GitHub generates are what is
# fetched; their SHA-256 pins the exact bytes, and a changed archive fails
# the build instead of slipping in.
ARG BUILD_IMAGE
FROM ${BUILD_IMAGE}

ARG LAZYFS_VERSION=0.3.1
ARG LAZYFS_SHA256=6cca29151f773d2cc2aaa18597660dc96facbfd33bf2015c6dfedfb0a64b5f55
ARG TOML11_VERSION=3.7.1
ARG TOML11_SHA256=afeaa9aa0416d4b6b2cd3897ca55d9317084103077b32a852247d8efd4cf6068
ARG SPDLOG_VERSION=1.10.0
ARG SPDLOG_SHA256=697f91700237dbae2326b90469be32b876b2b44888302afbc7aceb68bcfe8224

RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends cmake fuse3 libfuse3-dev; \
    rm -rf /var/lib/apt/lists/*; \
    mkdir -p /opt/lazyfs-src; \
    cd /opt/lazyfs-src; \
    curl -fsSLo lazyfs.tar.gz "https://github.com/dsrhaslab/lazyfs/archive/refs/tags/${LAZYFS_VERSION}.tar.gz"; \
    curl -fsSLo toml11.tar.gz "https://github.com/ToruNiina/toml11/archive/refs/tags/v${TOML11_VERSION}.tar.gz"; \
    curl -fsSLo spdlog.tar.gz "https://github.com/gabime/spdlog/archive/v${SPDLOG_VERSION}.tar.gz"; \
    echo "${LAZYFS_SHA256}  lazyfs.tar.gz" | sha256sum -c -; \
    echo "${TOML11_SHA256}  toml11.tar.gz" | sha256sum -c -; \
    echo "${SPDLOG_SHA256}  spdlog.tar.gz" | sha256sum -c -; \
    tar xzf lazyfs.tar.gz; \
    deps="lazyfs-${LAZYFS_VERSION}/libs/libpcache/build/_deps"; \
    mkdir -p "$deps/toml-src" "$deps/spdlog-src"; \
    tar xzf toml11.tar.gz --strip-components=1 -C "$deps/toml-src"; \
    tar xzf spdlog.tar.gz --strip-components=1 -C "$deps/spdlog-src"; \
    cd "lazyfs-${LAZYFS_VERSION}/libs/libpcache/build"; \
    cmake -DFETCHCONTENT_FULLY_DISCONNECTED=ON \
      -DFETCHCONTENT_SOURCE_DIR_TOML="$PWD/_deps/toml-src" \
      -DFETCHCONTENT_SOURCE_DIR_SPDLOG="$PWD/_deps/spdlog-src" ..; \
    cmake --build . -j "$(nproc)"; \
    cd ../../../lazyfs; \
    mkdir -p build; \
    cd build; \
    cmake -DLAZYFS_BUILD_TESTS=OFF ..; \
    cmake --build . -j "$(nproc)"; \
    install -m 0755 lazyfs /usr/local/bin/lazyfs; \
    cp -P ../../libs/libpcache/build/libpcache.so* /usr/local/lib/; \
    ldconfig; \
    cd /; \
    rm -rf /opt/lazyfs-src
