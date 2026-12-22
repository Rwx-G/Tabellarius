# Server under test of the e2e harness: the release binary on the CI image.
# CI_IMAGE is the tag scripts/ci-image.sh prints; run.sh passes it.
ARG CI_IMAGE

FROM ${CI_IMAGE} AS build
WORKDIR /work
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/work/target \
    cargo build --release --locked --bin tabellarius \
    && cp target/release/tabellarius /usr/local/bin/tabellarius

FROM ${CI_IMAGE}
COPY --from=build /usr/local/bin/tabellarius /usr/local/bin/tabellarius
RUN useradd --system --uid 10001 tabellarius
USER 10001
CMD ["sh", "-c", "tabellarius --version && exec sleep infinity"]
