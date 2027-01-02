FROM docker.io/library/node:22.24.0-bookworm-slim@sha256:3f85f6ebae3420802287ac84c5d8f12390b5b594d1348c23940151ea59a2e3e6 AS unpack
COPY opencode-linux-x64-baseline.tar.gz /tmp/opencode.tar.gz
RUN printf '%s  %s\n' \
      b283e8dbe9e6fc224bb4b79992ce3bd2174b8b7b0c3e7d1b4e6024a1d11edc84 /tmp/opencode.tar.gz | sha256sum --check --strict \
    && mkdir /out \
    && tar -xzf /tmp/opencode.tar.gz -C /out --no-same-owner opencode \
    && test -f /out/opencode && test ! -L /out/opencode \
    && chmod 0555 /out/opencode

FROM docker.io/library/node:22.24.0-bookworm-slim@sha256:3f85f6ebae3420802287ac84c5d8f12390b5b594d1348c23940151ea59a2e3e6
LABEL org.opencontainers.image.title="OpenCode CLI disposable sum input" \
      org.opencontainers.image.version="1.18.31" \
      org.opencontainers.image.source="https://github.com/anomalyco/opencode" \
      org.opencontainers.image.revision="014614d35b397775e5d397a490fc72368c894ec2"
COPY --from=unpack /out/opencode /usr/local/bin/opencode
COPY fleet-opencode-carrier.mjs fleet-opencode-wire.mjs /opt/fleet/
RUN cd /opt/fleet \
    && printf '%s  %s\n' \
      095d5ddcd25d93763b71283f6a391bce8c72281e6a4debb39de2d32de35613cd fleet-opencode-carrier.mjs \
      b24aae5622b8a08de775bcc1c7db16d33006444466ff884681ed97c149511239 fleet-opencode-wire.mjs | sha256sum --check --strict \
    && chmod 0444 fleet-opencode-carrier.mjs fleet-opencode-wire.mjs
COPY project/sum.mjs project/sum.test.mjs /opt/fleet/project/
RUN cd /opt/fleet/project \
    && printf '%s  %s\n' \
      f4b9d1eb66e14613d6837be7d65b0a6e0324ed472a22ecb714955946e2272340 sum.mjs \
      13cf661f0e5fb4b5c36282ece0f1e89f4eef54a09a3c229735f40d260d89bb1d sum.test.mjs | sha256sum --check --strict \
    && chmod 0444 sum.mjs sum.test.mjs
ENV HOME=/tmp/opencode-home \
    XDG_CONFIG_HOME=/tmp/opencode-home/config \
    XDG_CACHE_HOME=/tmp/opencode-home/cache \
    XDG_DATA_HOME=/tmp/opencode-home/data \
    XDG_STATE_HOME=/tmp/opencode-home/state \
    OPENCODE_DISABLE_AUTOUPDATE=1 \
    OPENCODE_DISABLE_MODELS_FETCH=1
WORKDIR /work
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/node"]
CMD ["/opt/fleet/fleet-opencode-carrier.mjs"]
