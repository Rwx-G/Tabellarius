# The spike binary on Debian bookworm, for the local matrix (run-local.sh)
# and the live runs on the VPS (live/*.sh). BUILD_IMAGE has no default: the
# local run passes the CI image of scripts/ci-image.sh, the live scripts
# pass the official Rust image it is built from, pinned by digest.
ARG BUILD_IMAGE
FROM ${BUILD_IMAGE} AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN set -eu; \
    cargo test --locked > /src/unit-tests.txt 2>&1 || { cat /src/unit-tests.txt; exit 1; }; \
    cargo build --release --locked

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN set -eu; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssl bind9-dnsutils; \
    rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/s3-tls /usr/local/bin/s3-tls
COPY --from=build /src/unit-tests.txt /usr/local/share/s3-tls/unit-tests.txt
COPY serve.sh /usr/local/bin/s3-serve
