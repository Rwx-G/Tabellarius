# Spike S2 build image: the CI image of scripts/ci-image.sh plus the
# SQLite3MC 2.7.1 amalgamation (SQLite 3.54.1), fetched from its GitHub
# release, checked against its SHA-256 and built into a static
# libsqlite3.a with the compile options and optimization level (-O3, what
# the cc crate uses for the bundled build at opt-level 3) of the bundled
# libsqlite3-sys build, SQLITE_TEMP_STORE=3 and the dbpage table. Only the
# SQLite3MC prototype links it.
ARG BUILD_IMAGE
FROM ${BUILD_IMAGE}

ARG SQLITE3MC_VERSION=2.7.1
ARG SQLITE3MC_SQLITE=3.54.1
ARG SQLITE3MC_SHA256=d6bc59678e015c5ac6d3ec5d7b657c351230b36c8052b185e446c9d52ba01af0

RUN set -eu; \
    mkdir -p /opt/sqlite3mc/include /opt/sqlite3mc/lib; \
    cd /tmp; \
    zip=sqlite3mc-${SQLITE3MC_VERSION}-sqlite-${SQLITE3MC_SQLITE}-amalgamation.zip; \
    curl -fsSLo mc.zip "https://github.com/utelle/SQLite3MultipleCiphers/releases/download/v${SQLITE3MC_VERSION}/${zip}"; \
    echo "${SQLITE3MC_SHA256}  mc.zip" | sha256sum -c -; \
    unzip -q mc.zip -d mc; \
    cp mc/sqlite3.h mc/sqlite3ext.h /opt/sqlite3mc/include/; \
    gcc -O3 -fPIC -msse4.2 -maes \
      -DSQLITE_CORE -DSQLITE_DEFAULT_FOREIGN_KEYS=1 -DSQLITE_ENABLE_API_ARMOR \
      -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_DBSTAT_VTAB \
      -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS5 \
      -DSQLITE_ENABLE_JSON1 -DSQLITE_ENABLE_LOAD_EXTENSION=1 -DSQLITE_ENABLE_RTREE \
      -DSQLITE_ENABLE_STAT4 -DSQLITE_SOUNDEX -DSQLITE_THREADSAFE=1 -DSQLITE_USE_URI \
      -DHAVE_USLEEP=1 -DHAVE_ISNAN -DHAVE_LOCALTIME_R -D_POSIX_THREAD_SAFE_FUNCTIONS \
      -DSQLITE_TEMP_STORE=3 -DSQLITE_ENABLE_DBPAGE_VTAB \
      -c mc/sqlite3mc_amalgamation.c -o sqlite3mc.o; \
    ar rcs /opt/sqlite3mc/lib/libsqlite3.a sqlite3mc.o; \
    rm -rf mc mc.zip sqlite3mc.o

ENV SQLITE3MC_LIB_DIR=/opt/sqlite3mc/lib \
    SQLITE3MC_INCLUDE_DIR=/opt/sqlite3mc/include
