# Server under test of the e2e harness: the release binary on the CI image.
# CI_IMAGE is the tag scripts/ci-image.sh prints; run.sh passes it. The
# target `signed-zone` holds the tests of the crates `dns`, `dnscheck` and `smtp`
# against the zones of the harness instead, and `mail` the server with the
# tests of the binary that have the peer MTA send to it, and take its mail. The target
# `host-files` is what docs/operations/interim-host.md copies to a host, and
# `host` such a host: systemd, without those files, which `run.sh host` gives
# it. `mail-reader` is what writes out the mail such a host holds. The target
# `labeling` is the site whose sample the browsers label. The target
# `imaptest` is the server beside the IMAP tester of Dovecot, and `shadow` the
# server beside a Postfix and an amavis, whose mail is copied to it.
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
    for package in dns dnscheck smtp; do \
      cargo test --release --locked -p "tabellarius-$package" --test signed_zone --no-run \
        --message-format=json-render-diagnostics > /tmp/messages.json \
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
    cargo test --locked -p tabellarius --lib --no-run --message-format=json-render-diagnostics > /tmp/messages.json \
    && cp "$(sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' /tmp/messages.json)" \
      /usr/local/bin/tabellarius-tests

FROM ${CI_IMAGE} AS mail
COPY --from=build /usr/local/bin/tabellarius /usr/local/bin/tabellarius
COPY --from=build-mail /usr/local/bin/tabellarius-tests /usr/local/bin/tabellarius-tests
ENV TABELLARIUS_SERVER_BINARY=/usr/local/bin/tabellarius
# One at a time: each has port 25.
CMD ["tabellarius-tests", "--ignored", "--nocapture", "--test-threads=1", \
    "process_tests::inbound::relayed::", "process_tests::outbound::sent::", \
    "process_tests::outbound::bounced::", "process_tests::outbound::unsubscribed::"]

# The same on a host with an OpenSSH server, which leads to its loopback address.
FROM mail AS labeling
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends openssh-server; \
    rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*; \
    useradd --create-home --shell /usr/sbin/nologin --password '*' reader
COPY tests/e2e/sut/labeling.sh /usr/local/share/
CMD ["sh", "/usr/local/share/labeling.sh"]

FROM scratch AS host-files
COPY --from=build /usr/local/bin/tabellarius /work/dist/ /

FROM scratch AS mail-reader
COPY --from=build-mail /usr/local/bin/tabellarius-tests /
COPY tests/e2e/host/read-mail.sh /

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS host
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

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS shadow
RUN set -eu; \
    echo "postfix postfix/main_mailer_type select Internet Site" | debconf-set-selections; \
    echo "postfix postfix/mailname string live.test" | debconf-set-selections; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        amavisd-new ca-certificates curl openssl postfix python3 spamassassin; \
    rm -rf /var/lib/apt/lists/*; \
    useradd --system --uid 10001 tabellarius
COPY --from=build /usr/local/bin/tabellarius /usr/local/bin/tabellarius
ENV MALLOC_ARENA_MAX=2

# imaptest links the libraries of Dovecot, which are built first. Nobody signs
# what is fetched: the archive of Dovecot is the one whose SHA-256 was written
# down on 2026-12-20, and imaptest, which has no archive whose bytes last, is
# the commit of its tag 2.4.5.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS build-imaptest
ARG DOVECOT_VERSION=2.4.5
ARG DOVECOT_SHA256=868c2686a61b5f8e00a3e4721789b1ab46e6528fd773a5fbed07a6ecba7731e6
ARG IMAPTEST_COMMIT=bc2301917a0d7d0acd2e6557dc191988a05e81ba
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends autoconf automake build-essential \
        ca-certificates curl git libpcre2-dev libssl-dev libtool pkg-config zlib1g-dev
WORKDIR /build
RUN set -eu; \
    curl -fsSLo dovecot.tar.gz \
        "https://dovecot.org/releases/2.4/dovecot-${DOVECOT_VERSION}.tar.gz"; \
    echo "${DOVECOT_SHA256}  dovecot.tar.gz" | sha256sum -c -; \
    tar -xzf dovecot.tar.gz; \
    cd "dovecot-${DOVECOT_VERSION}"; \
    { ./configure --without-shared-libs --with-ssl=openssl && make -j"$(nproc)"; } \
        > /build/log 2>&1 || { tail -n 60 /build/log; exit 1; }
COPY tests/e2e/imaptest/words.patch .
RUN set -eu; \
    git init -q imaptest; \
    cd imaptest; \
    git fetch -q --depth 1 https://github.com/dovecot/imaptest.git "${IMAPTEST_COMMIT}"; \
    git -c advice.detachedHead=false checkout -q "${IMAPTEST_COMMIT}"; \
    git apply ../words.patch; \
    { ./autogen.sh && ./configure --with-dovecot="/build/dovecot-${DOVECOT_VERSION}" \
        && make -j"$(nproc)"; } > /build/log 2>&1 || { tail -n 60 /build/log; exit 1; }; \
    mkdir /out; \
    cp -r src/imaptest src/tests /out/

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS imaptest
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl libpcre2-32-0 \
        libssl3t64 openssl zlib1g; \
    rm -rf /var/lib/apt/lists/*; \
    useradd --system --uid 10001 tabellarius
COPY --from=build-imaptest /out/imaptest /usr/local/bin/imaptest
COPY --from=build-imaptest /out/tests /usr/local/share/imaptest
COPY --from=build /usr/local/bin/tabellarius /usr/local/bin/tabellarius
ENV MALLOC_ARENA_MAX=2
USER 10001

FROM ${CI_IMAGE} AS signed-zone
COPY --from=build-signed-zone /usr/local/bin/signed-zone-dns \
    /usr/local/bin/signed-zone-dnscheck /usr/local/bin/signed-zone-smtp /usr/local/bin/
CMD ["sh", "-c", "signed-zone-dns --ignored --nocapture && signed-zone-dnscheck --ignored --nocapture && signed-zone-smtp --ignored --nocapture"]

FROM ${CI_IMAGE}
COPY --from=build /usr/local/bin/tabellarius /usr/local/bin/tabellarius
RUN useradd --system --uid 10001 tabellarius && install -d -m 700 -o tabellarius /site
# As the unit of dist/ sets it.
ENV MALLOC_ARENA_MAX=2
USER 10001
CMD ["sh", "-c", "tabellarius --version && exec sleep infinity"]
