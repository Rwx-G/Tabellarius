# Dovecot imaptest, built from pinned sources, for spike S5.
#
# imaptest links against Dovecot's own libraries, so Dovecot CE is built
# first (no install, static libraries only) and imaptest is configured
# against that build tree. The Dovecot release tarball is checked against
# the SHA-256 recorded when it was first downloaded (2026-12-20). imaptest
# is fetched by commit with git, not as a GitHub generated archive (whose
# bytes, and so its SHA-256, are not stable over time): the checked-out
# commit is compared with IMAPTEST_COMMIT, a content hash, and a mismatch
# stops the build. The scripted tests ship with imaptest's source and are
# copied into the image under /usr/local/share/imaptest/tests.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS build

ARG DOVECOT_VERSION=2.4.5
ARG DOVECOT_SHA256=868c2686a61b5f8e00a3e4721789b1ab46e6528fd773a5fbed07a6ecba7731e6
ARG IMAPTEST_VERSION=2.4.5
ARG IMAPTEST_COMMIT=bc2301917a0d7d0acd2e6557dc191988a05e81ba

RUN set -eu; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates curl build-essential autoconf automake libtool pkg-config \
        libssl-dev zlib1g-dev libpcre2-dev; \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build
RUN set -eu; \
    curl -fsSLo dovecot.tar.gz "https://dovecot.org/releases/2.4/dovecot-${DOVECOT_VERSION}.tar.gz"; \
    echo "${DOVECOT_SHA256}  dovecot.tar.gz" | sha256sum -c -; \
    tar -xzf dovecot.tar.gz; \
    cd "dovecot-${DOVECOT_VERSION}"; \
    ./configure --without-shared-libs --with-ssl=openssl > /build/dovecot-configure.log 2>&1 \
        || { tail -n 60 /build/dovecot-configure.log; exit 1; }; \
    make -j"$(nproc)" > /build/dovecot-make.log 2>&1 || { tail -n 60 /build/dovecot-make.log; exit 1; }

# Installed here rather than with the toolchain above, so the Dovecot
# build layer stays cached.
RUN set -eu; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git; \
    rm -rf /var/lib/apt/lists/*

# Tag IMAPTEST_VERSION is commit IMAPTEST_COMMIT; the commit is the pin.
RUN set -eu; \
    git init -q imaptest; \
    cd imaptest; \
    git fetch -q --depth 1 https://github.com/dovecot/imaptest.git "${IMAPTEST_COMMIT}"; \
    git -c advice.detachedHead=false checkout -q FETCH_HEAD; \
    checked_out=$(git rev-parse HEAD); \
    [ "$checked_out" = "${IMAPTEST_COMMIT}" ] || { echo "imaptest commit $checked_out, expected ${IMAPTEST_COMMIT}"; exit 1; }; \
    ./autogen.sh > /build/imaptest-autogen.log 2>&1 || { tail -n 60 /build/imaptest-autogen.log; exit 1; }; \
    ./configure --with-dovecot="/build/dovecot-${DOVECOT_VERSION}" > /build/imaptest-configure.log 2>&1 \
        || { tail -n 60 /build/imaptest-configure.log; exit 1; }; \
    make -j"$(nproc)" > /build/imaptest-make.log 2>&1 || { tail -n 60 /build/imaptest-make.log; exit 1; }; \
    mkdir -p /out/tests; \
    cp src/imaptest /out/imaptest; \
    cp -r src/tests/. /out/tests/; \
    printf 'dovecot %s sha256 %s (verified)\nimaptest %s commit %s (verified: git rev-parse HEAD after fetching the commit)\n' \
        "${DOVECOT_VERSION}" "${DOVECOT_SHA256}" "${IMAPTEST_VERSION}" "$checked_out" \
        > /out/provenance.txt

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN set -eu; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libssl3t64 zlib1g libpcre2-32-0; \
    rm -rf /var/lib/apt/lists/*
COPY --from=build /out/imaptest /usr/local/bin/imaptest
COPY --from=build /out/tests /usr/local/share/imaptest/tests
COPY --from=build /out/provenance.txt /usr/local/share/imaptest/provenance.txt
