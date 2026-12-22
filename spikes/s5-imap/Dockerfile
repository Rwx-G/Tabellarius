# The spike server and matrix client on Debian bookworm. BUILD_IMAGE is the
# CI image of scripts/ci-image.sh, passed in by run.sh, so the toolchain is
# the pinned one. The unit tests run in the build stage; their summary is
# kept in the image and run.sh copies it to results/unit-tests.txt.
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
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssl; \
    rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/s5-imap /usr/local/bin/s5-imap
COPY --from=build /src/unit-tests.txt /usr/local/share/s5-imap/unit-tests.txt
COPY serve.sh /usr/local/bin/s5-serve
CMD ["sh", "/usr/local/bin/s5-serve"]
