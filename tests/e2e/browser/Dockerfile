# The browsers that open what the Content origin serves (run.sh browser):
# Chromium, Firefox and WebKit, as the image of Playwright has them, and its
# library at the same version, and tcpdump, which sees what they ask of any
# address, and ssh, which leads to the view that labels the sample of the Shadow
# mode (run.sh labeling), where axe looks for what keeps somebody from using it. The
# pages of frontend/ are clicked in its Chromium too (scripts/check.sh). Playwright
# is under Apache-2.0, axe under MPL-2.0, tcpdump and OpenSSH under licenses of BSD.
# Nothing of this image is shipped.
FROM mcr.microsoft.com/playwright:v1.66.1-noble@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends iproute2 openssh-client openssl tcpdump; \
    rm -rf /var/lib/apt/lists/*
WORKDIR /browser
COPY package.json package-lock.json ./
# No script of a package runs, and the lock says what the bytes are.
RUN npm ci --ignore-scripts --omit=optional --no-audit --no-fund
COPY start.sh network.mjs browse.mjs label.mjs idle.json ./
USER pwuser
CMD ["sh", "/browser/start.sh", "browse.mjs"]
