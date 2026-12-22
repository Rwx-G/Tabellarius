# Spike S4 image: the CI image of scripts/ci-image.sh, which already holds
# the toolchain, openssl (test certificates), curl (the admin listener) and
# the /proc tools rssanon.sh uses. The spike only adds the SQLite build
# flag of S1 and S2 (no temporary files: SQLITE_TEMP_STORE=3). Binaries
# are built into the s4-target volume by run.sh, not into the image.
ARG BUILD_IMAGE
FROM ${BUILD_IMAGE}
ENV LIBSQLITE3_FLAGS="-DSQLITE_TEMP_STORE=3"
WORKDIR /spike
