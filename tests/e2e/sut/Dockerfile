# Server under test of the e2e harness: the release binary on the CI image.
# CI_IMAGE is the tag scripts/ci-image.sh prints; run.sh passes it. The
# target `signed-zone` holds the tests of the crates `dns` and `dnscheck`
# against the zones of the harness instead.
ARG CI_IMAGE

# The cache of builds is the same for every copy of the repository on a
# machine, and cargo tells by its date alone whether a file changed. So the
# files are made newer than whatever was built from another copy, and one
# build at a time uses the cache.
FROM ${CI_IMAGE} AS build
WORKDIR /work
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/work/target,sharing=locked \
    find . -path ./target -prune -o -type f -exec touch {} + && \
    cargo build --release --locked --bin tabellarius \
    && cp target/release/tabellarius /usr/local/bin/tabellarius

FROM build AS build-signed-zone
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/work/target,sharing=locked \
    find . -path ./target -prune -o -type f -exec touch {} +; \
    for package in dns dnscheck; do \
      cargo test --release --locked -p "tabellarius-$package" --test signed_zone --no-run \
        --message-format=json > /tmp/messages.json \
      && cp "$(sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' /tmp/messages.json)" \
        "/usr/local/bin/signed-zone-$package" \
      || exit 1; \
    done

FROM ${CI_IMAGE} AS signed-zone
COPY --from=build-signed-zone /usr/local/bin/signed-zone-dns \
    /usr/local/bin/signed-zone-dnscheck /usr/local/bin/
CMD ["sh", "-c", "signed-zone-dns --ignored --nocapture && signed-zone-dnscheck --ignored --nocapture"]

FROM ${CI_IMAGE}
COPY --from=build /usr/local/bin/tabellarius /usr/local/bin/tabellarius
RUN useradd --system --uid 10001 tabellarius
USER 10001
CMD ["sh", "-c", "tabellarius --version && exec sleep infinity"]
