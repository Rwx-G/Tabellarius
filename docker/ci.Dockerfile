# The CI image: the one Linux x86_64 environment for scripts/check.sh,
# every workflow under .github/workflows and the e2e server under test.
# scripts/ci-image.sh builds it.
#
# The base tag carries the channel of rust-toolchain.toml and the tool
# versions are those of the spine Stack table; the supply-chain policy test
# (crates/tabellarius/tests/supply_chain.rs) compares both, and checks that
# every tool has its SHA-256 beside its version. Tools are release binaries
# checked against the SHA-256 their GitHub release publishes for the asset,
# never crate dependencies of the workspace. llvm-tools is the component
# cargo-llvm-cov reads coverage with. Node and pnpm build the pages of
# frontend/ and check them; nothing of them is in the server.
FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85

ARG CARGO_DENY_VERSION=0.22.3
ARG CARGO_DENY_SHA256=f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c
ARG CARGO_AUDIT_VERSION=0.23.0
ARG CARGO_AUDIT_SHA256=4f01c74ed84b2dffd0b1d37012a62cdf2a92c96e25bdf8eec7fcc0d4d3eb7811
ARG CARGO_FUZZ_VERSION=0.13.2
ARG CARGO_FUZZ_SHA256=b5b704018b63e0f151c17a057ac53b5111e1db545d1b9f72fee79f08a545931c
ARG CARGO_LLVM_COV_VERSION=0.9.4
ARG CARGO_LLVM_COV_SHA256=bbb821cd0a04d712d80a667724b86139373fdf534e51cdbf158ece6d90613267
ARG NODE_VERSION=26.15.1
ARG NODE_SHA256=1866b4e5a0116e006cdffd40c32980429760613406df18fa5e8900efd0a662cd
ARG PNPM_VERSION=12.26.0
ARG PNPM_SHA256=1b27412c9d86763b5722a6e563c34f894e9ddcfa8f613d8778a476633b4e4402
ARG TYPOS_VERSION=1.53.0
ARG TYPOS_SHA256=e9f7ad767336661a22b4977e929bdb8fef3d3d1ddb630e0cace651058e762681

RUN rustup component add clippy rustfmt llvm-tools

RUN set -eu; \
    cd /tmp; \
    deny=cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl; \
    curl -fsSLo deny.tar.gz "https://github.com/EmbarkStudios/cargo-deny/releases/download/${CARGO_DENY_VERSION}/${deny}.tar.gz"; \
    echo "${CARGO_DENY_SHA256}  deny.tar.gz" | sha256sum -c -; \
    tar -xzf deny.tar.gz -C /usr/local/bin --strip-components=1 "${deny}/cargo-deny"; \
    audit=cargo-audit-x86_64-unknown-linux-musl-v${CARGO_AUDIT_VERSION}; \
    curl -fsSLo audit.tgz "https://github.com/rustsec/rustsec/releases/download/cargo-audit%2Fv${CARGO_AUDIT_VERSION}/${audit}.tgz"; \
    echo "${CARGO_AUDIT_SHA256}  audit.tgz" | sha256sum -c -; \
    tar -xzf audit.tgz -C /usr/local/bin --strip-components=1 "${audit}/cargo-audit"; \
    curl -fsSLo fuzz.tar.gz "https://github.com/rust-fuzz/cargo-fuzz/releases/download/${CARGO_FUZZ_VERSION}/cargo-fuzz-${CARGO_FUZZ_VERSION}-x86_64-unknown-linux-musl.tar.gz"; \
    echo "${CARGO_FUZZ_SHA256}  fuzz.tar.gz" | sha256sum -c -; \
    tar -xzf fuzz.tar.gz -C /usr/local/bin cargo-fuzz; \
    curl -fsSLo llvm-cov.tar.gz "https://github.com/taiki-e/cargo-llvm-cov/releases/download/v${CARGO_LLVM_COV_VERSION}/cargo-llvm-cov-x86_64-unknown-linux-musl.tar.gz"; \
    echo "${CARGO_LLVM_COV_SHA256}  llvm-cov.tar.gz" | sha256sum -c -; \
    tar -xzf llvm-cov.tar.gz -C /usr/local/bin cargo-llvm-cov; \
    curl -fsSLo typos.tar.gz "https://github.com/crate-ci/typos/releases/download/v${TYPOS_VERSION}/typos-v${TYPOS_VERSION}-x86_64-unknown-linux-musl.tar.gz"; \
    echo "${TYPOS_SHA256}  typos.tar.gz" | sha256sum -c -; \
    tar -xzf typos.tar.gz -C /usr/local/bin ./typos; \
    rm deny.tar.gz audit.tgz fuzz.tar.gz llvm-cov.tar.gz typos.tar.gz; \
    cargo deny --version; \
    cargo audit --version; \
    cargo fuzz --version; \
    cargo llvm-cov --version; \
    typos --version

# The packages of frontend/ are for glibc, which this image has.
RUN set -eu; \
    cd /tmp; \
    node=node-v${NODE_VERSION}-linux-x64; \
    curl -fsSLo node.tar.gz "https://nodejs.org/dist/v${NODE_VERSION}/${node}.tar.gz"; \
    echo "${NODE_SHA256}  node.tar.gz" | sha256sum -c -; \
    tar -xzf node.tar.gz -C /usr/local --strip-components=1 "${node}/bin/node"; \
    curl -fsSLo pnpm.tar.gz "https://github.com/pnpm/pnpm/releases/download/v${PNPM_VERSION}/pnpm-linux-x64.tar.gz"; \
    echo "${PNPM_SHA256}  pnpm.tar.gz" | sha256sum -c -; \
    mkdir /opt/pnpm; \
    tar -xzf pnpm.tar.gz -C /opt/pnpm; \
    ln -s /opt/pnpm/pnpm /usr/local/bin/pnpm; \
    rm node.tar.gz pnpm.tar.gz; \
    node --version; \
    pnpm --version
