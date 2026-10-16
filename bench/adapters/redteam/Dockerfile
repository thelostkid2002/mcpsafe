# mcp-redteam (m0rvayne) CLI in deterministic mode, with Semgrep for its bundled rules.
# Built by `npm run bench:setup:competitors -- redteam`; versions and the base digest come from redteam.lock.json.
ARG BASE
FROM ${BASE}
ARG REDTEAM_VERSION
ARG SEMGREP_VERSION
RUN pip install --no-cache-dir "redteam-mcp==${REDTEAM_VERSION}" "semgrep==${SEMGREP_VERSION}" \
 && pip freeze > /opt/pip-freeze.txt
# Scans run with --network none: never phone home.
ENV SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 PYTHONDONTWRITEBYTECODE=1
RUN useradd --create-home scanner
USER scanner
