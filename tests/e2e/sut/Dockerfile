# Server under test of the e2e harness: the release binary on the CI image.
# CI_IMAGE is the tag scripts/ci-image.sh prints; run.sh passes it. The
# target `signed-zone` holds the tests of the crates `dns` and `dnscheck`
# against the zones of the harness instead, and `mail` the server with the
# tests of the binary that have the peer MTA send to it. The target
# `host-files` is what docs/operations/interim-host.md copies to a host, and
# `host` such a host: systemd, without those files, which `run.sh host` gives
# it. `mail-reader` is what writes out the mail such a host holds.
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

# The next version of the server: the same sources under another version
# number, which every crate has in it, built again.
FROM build AS build-next
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/work/target,sharing=locked \
    find . -path ./target -prune -o -type f -exec touch {} + && \
    sed -i 's/^version = "\([0-9]*\.[0-9]*\)\.[0-9]*"$/version = "\1.999"/' Cargo.toml && \
    sed -i '/^name = "tabellarius/ { n; s/\.[0-9]*"$/.999"/ }' Cargo.lock && \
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

# The tests alone are built without optimization: the server they start is the
# release binary.
FROM build AS build-mail
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/work/target,sharing=locked \
    find . -path ./target -prune -o -type f -exec touch {} + && \
    cargo test --locked -p tabellarius --lib --no-run --message-format=json > /tmp/messages.json \
    && cp "$(sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' /tmp/messages.json)" \
      /usr/local/bin/tabellarius-tests

FROM ${CI_IMAGE} AS mail
COPY --from=build /usr/local/bin/tabellarius /usr/local/bin/tabellarius
COPY --from=build-mail /usr/local/bin/tabellarius-tests /usr/local/bin/tabellarius-tests
ENV TABELLARIUS_SERVER_BINARY=/usr/local/bin/tabellarius
# One at a time: each has port 25.
CMD ["tabellarius-tests", "--ignored", "--nocapture", "--test-threads=1", \
    "process_tests::inbound::relayed::"]

FROM scratch AS host-files
COPY --from=build /usr/local/bin/tabellarius /work/dist/ /

FROM scratch AS mail-reader
COPY --from=build-mail /usr/local/bin/tabellarius-tests /
COPY tests/e2e/host/read-mail.sh /

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS host
# The sysctls a container could set are those of the machine under it.
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends iproute2 nftables strace systemd; \
    rm -rf /var/lib/apt/lists/*; \
    systemctl mask systemd-sysctl.service systemd-binfmt.service
COPY --from=build-signed-zone /usr/local/bin/signed-zone-dnscheck /usr/local/bin/
COPY --from=mail-reader / /opt/mail-reader/
COPY --from=build-next /usr/local/bin/tabellarius /opt/next/
COPY --chmod=755 tests/e2e/host/tabellarius /usr/local/bin/tabellarius
ENV container=docker
STOPSIGNAL SIGRTMIN+3
# Two things the kernel gives systemd on a host, and Docker does not: cgroups
# it can write, and mounts that propagate, by which a service gets its
# credentials.
CMD ["sh", "-c", "mount -o remount,rw /sys/fs/cgroup && mount --make-rshared / && exec /lib/systemd/systemd"]

FROM ${CI_IMAGE} AS signed-zone
COPY --from=build-signed-zone /usr/local/bin/signed-zone-dns \
    /usr/local/bin/signed-zone-dnscheck /usr/local/bin/
CMD ["sh", "-c", "signed-zone-dns --ignored --nocapture && signed-zone-dnscheck --ignored --nocapture"]

FROM ${CI_IMAGE}
COPY --from=build /usr/local/bin/tabellarius /usr/local/bin/tabellarius
RUN useradd --system --uid 10001 tabellarius
# As the unit of dist/ sets it.
ENV MALLOC_ARENA_MAX=2
USER 10001
CMD ["sh", "-c", "tabellarius --version && exec sleep infinity"]
