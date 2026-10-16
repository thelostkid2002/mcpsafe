# valtik-mcp-security-scanner (TreRB) from a pinned GitHub commit (it is not published on npm).
# Built by `npm run bench:setup:competitors -- valtik`; the source tarball is verified against valtik.lock.json first.
ARG BASE
FROM ${BASE}
COPY valtik.tar.gz /opt/valtik.tar.gz
RUN mkdir -p /opt/valtik && tar -xzf /opt/valtik.tar.gz -C /opt/valtik --strip-components=1 && rm /opt/valtik.tar.gz \
 && cd /opt/valtik && npm install --omit=dev --ignore-scripts --no-audit --no-fund \
 && npm ls --omit=dev --json > /opt/npm-ls.json
RUN useradd --create-home scanner
USER scanner
