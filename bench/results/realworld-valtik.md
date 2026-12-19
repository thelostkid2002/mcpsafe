# Real-world regression (CVE servers)

Scanner: valtik 0.2.0 (e71f911).

Recall on real vulnerable commits: **1/89** (23 more sinks are outside the scanner's declared coverage: unsupported, not misses). Still flagged after the fix: 1.

- Batch added 2026-10-16: 0/10 sinks, 0/9 CVEs.
- Batch added 2026-10-17: 0/51 sinks, 0/35 CVEs.
- Batch added 2026-10-30: 1/28 sinks, 1/20 CVEs.
- Batch added 2026-11-06: 0/0 sinks, 0/0 CVEs (+9 sinks, 7 CVEs not covered).
- Batch added 2026-11-06b: 0/0 sinks, 0/0 CVEs (+14 sinks, 13 CVEs not covered).

| CVE | Added | Repo | Commits | Detected | Still flagged after fix | Other findings (vulnerable) | Missed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CVE-2025-53967 | 2026-10-16 | GLips/Figma-Context-MCP | v0.6.2 → v0.6.3 | 0/1 | 0 | 0 | CMDI src/utils/fetch-with-retry.ts:43 |
| CVE-2025-5276 | 2026-10-16 | zcaceres/markdownify-mcp | 949f12e → 0284aa8 (merge of URL validation PR #17) | 0/1 | 0 | 0 | SSRF src/Markdownify.ts:67 |
| CVE-2025-5277 | 2026-10-16 | alexei-led/aws-mcp-server | 1.2.0 → 1.3.0 | 0/1 | 0 | 0 | CMDI src/aws_mcp_server/tools.py:178 |
| CVE-2025-53110 | 2026-10-16 | modelcontextprotocol/servers | 1088c30 (parent of fix merge) → cc99bda (GHSA-hc55-p739-j48w fix merge) | 0/1 | 0 | 0 | PATH src/filesystem/index.ts:594 |
| CVE-2025-68143 | 2026-10-16 | modelcontextprotocol/servers | f1f6f34 → eac56e7 (git_init removed) | 0/1 | 0 | 0 | PATH src/git/src/mcp_server_git/server.py:188 |
| CVE-2025-52573 | 2026-10-16 | joshuayoes/ios-simulator-mcp | 042fdb7 (parent of fix merge) → eb53a4f (v1.3.3 fix merge) | 0/1 | 0 | 0 | CMDI src/index.ts:182 |
| CVE-2025-53372 | 2026-10-16 | alfonsograziano/node-code-sandbox-mcp | 7fd7fb8 (main before fix PR #93) → e461a74 (merge of PR #93) | 0/1 | 0 | 0 | CMDI src/tools/stop.ts:22 |
| CVE-2025-53107 | 2026-10-16 | cyanheads/git-mcp-server | v2.1.4 (f30169e) → 0dbd699 (v2.1.5 fix) | 0/2 | 0 | 0 | CMDI src/mcp-server/tools/gitInit/logic.ts:138<br>CMDI src/mcp-server/tools/gitAdd/logic.ts:169 |
| CVE-2025-58358 | 2026-10-16 | zcaceres/markdownify-mcp | 8408f23 (parent of fix) → a31204d (GHSA-45qj-4xq3-3c45 fix) | 0/1 | 0 | 0 | CMDI src/Markdownify.ts:35 |
| CVE-2025-53355 | 2026-10-17 | Flux159/mcp-server-kubernetes | e4a6862 (parent of fix) → ab165f5 (execSync -> execFileSync, v2.5.0) | 0/3 | 0 | 0 | CMDI src/tools/kubectl-scale.ts:52<br>CMDI src/tools/kubectl-patch.ts:112<br>CMDI src/tools/kubectl-operations.ts:71 |
| CVE-2025-53818 | 2026-10-17 | Sunwood-ai-labs/github-kanban-mcp-server | 0a4f9f9 (parent of fix merge) → 34246b6 (merge of PR #27, gh command injection fix) | 0/1 | 0 | 0 | CMDI src/handlers/comment-handlers.ts:21 |
| CVE-2025-53832 | 2026-10-17 | translated/lara-mcp | ab6ddeb (parent of fix) → e534ef6 (tmx_url removed; file moved to src/mcp/tools/import_tmx.ts) | 0/1 | 0 | 0 | CMDI src/tools/import_tmx.ts:58 |
| CVE-2025-54073 | 2026-10-17 | sammcj/mcp-package-docs | 8e9bd31 (v0.1.27, parent of fix) → cb4ad49 (GHSA-vf9j-h32g-2764 fix, v0.1.28) | 0/1 | 0 | 0 | CMDI src/package-docs-server.ts:1596 |
| CVE-2025-59377 | 2026-10-17 | feiskyer/mcp-kubernetes-server | 78957b6 (main before fix merge) → ddcceb6 (merge of the GHSA fork fix: shell=False) | 0/1 | 0 | 0 | CMDI src/mcp_kubernetes_server/command.py:36 |
| CVE-2025-59834 | 2026-10-17 | srmorete/adb-mcp | d7e6cf0 (parent of fix merge) → 041729c (merge of PR #8 security-patch) | 0/1 | 0 | 0 | CMDI src/index.ts:361 |
| CVE-2025-65513 | 2026-10-17 | zcaceres/fetch-mcp | c662c8a (main before fix merge, v1.0.2 code) → e91a1ea (merge of PR #29: SSRF bypass fixes) | 0/1 | 0 | 0 | SSRF src/Fetcher.ts:25 |
| CVE-2025-69256 | 2026-10-17 | serverless/serverless | 79f2d16 (parent of fix) → 681ca03 (validate workspaceDir, execFile) | 0/1 | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>CMDI packages/mcp/src/lib/project-finder.js:23 |
| CVE-2026-25546 | 2026-10-17 | Coding-Solo/godot-mcp | 90b907a (parent of fix merge) → 21c785d (merge of PR #67, exec -> execFile, v0.1.1) | 0/1 | 0 | 0 | CMDI src/index.ts:528 |
| CVE-2026-2130 | 2026-10-17 | BurtTheCoder/mcp-maigret | f086de5 (parent of fix, v1.0.12) → b1ae073 (command injection fix, v1.0.13) | 0/1 | 0 | 0 | CMDI src/index.ts:102 |
| CVE-2026-2178 | 2026-10-17 | r-huijts/xcode-mcp-server | f3419f0 (parent of fix) → 11f8d6b (runExecFile refactor) | 0/1 | 0 | 1 | CMDI src/tools/xcode/index.ts:219 |
| CVE-2026-27735 | 2026-10-17 | modelcontextprotocol/servers | dcb47d2 (parent of fix merge) → 862e717 (merge of PR #3164) | 0/1 | 0 | 0 | PATH src/git/src/mcp_server_git/server.py:135 |
| CVE-2026-3484 | 2026-10-17 | PhialsBasement/nmap-mcp-server | bee6d23 (parent of fix) → 30a6b9e (runNmapScan uses execFile) | 0/1 | 0 | 0 | CMDI src/index.ts:63 |
| CVE-2026-27825 | 2026-10-17 | sooperset/mcp-atlassian | 22540aa (parent of PR #929) → 00142d0 (PR #929: download tools return the file inline, download_path removed) | 0/1 | 0 | 0 | PATH src/mcp_atlassian/confluence/attachments.py:198 |
| CVE-2026-73498 | 2026-10-17 | sooperset/mcp-atlassian | 4067d1d (parent of fix) → b041733 (security hardening PR #1448, v0.22.0) | 0/1 | 0 | 0 | PATH src/mcp_atlassian/confluence/attachments.py:638 |
| CVE-2026-77255 | 2026-10-17 | sooperset/mcp-atlassian | 4067d1d (parent of fix) → b041733 (security hardening PR #1448, v0.22.0) | 0/1 | 0 | 0 | PATH src/mcp_atlassian/jira/attachments.py:386 |
| CVE-2026-33060 | 2026-10-17 | ondata/ckan-mcp-server | 5c1bea1 (v0.4.83, parent of the first SSRF fix) → a784036 (v0.4.85: SSRF validation in makeCkanRequest (094eb5f) and sparql_query (79c0c06)) | 0/2 | 0 | 0 | SSRF src/utils/http.ts:208<br>SSRF src/tools/sparql.ts:68 |
| CVE-2026-33989 | 2026-10-17 | mobile-next/mobile-mcp | bf1a0bd (parent of fix) → f5e3229 (path traversal fix, v0.0.49) | 0/1 | 0 | 0 | PATH src/server.ts:591 |
| CVE-2026-5323 | 2026-10-17 | priyankark/a11y-mcp | 19fcc94 (parent of fix) → e3e11c9 (SSRF protection with URL validation) | 0/2 | 0 | 0 | SSRF src/index.js:117<br>SSRF src/index.js:205 |
| CVE-2026-5602 | 2026-10-17 | Nor2-io/heim-mcp | 3c08b72 (parent of fix merge) → c321d8a (merge of PR #2, command injection fix) | 0/3 | 0 | 0 | CMDI src/tools.ts:64<br>CMDI src/tools.ts:120<br>CMDI src/tools.ts:164 |
| CVE-2026-5603 | 2026-10-17 | elgentos/magento2-dev-mcp | 8e4561b (parent of fix merge) → aa1ffcc (merge of PR #5, command injection fix) | 0/1 | 0 | 0 | CMDI src/index.ts:58 |
| CVE-2026-40576 | 2026-10-17 | haris-musa/excel-mcp-server | de4dc75 (v0.1.7, tested commit in the advisory) → f51340e (fix merge, v0.1.8) | 0/1 | 0 | 0 | PATH src/excel_mcp/workbook.py:24 |
| CVE-2025-66335 | 2026-10-17 | apache/doris-mcp-server | a125a2f (parent of fix) → e58361e (PR #68 security fixes, released in 0.6.1) | 0/1 | 0 | 0 | SQLI doris_mcp_server/utils/schema_extractor.py:1528 |
| CVE-2025-66336 | 2026-10-17 | apache/doris-mcp-server | a125a2f (parent of fix) → e58361e (PR #68 security fixes, released in 0.6.1) | 0/1 | 0 | 0 | SQLI doris_mcp_server/utils/schema_extractor.py:1150 |
| CVE-2026-7446 | 2026-10-17 | VetCoders/mcp-server-semgrep | 2a80eae (v1.0.0, parent of fix) → 141335d (CWE-78 fix, v1.0.1) | 0/3 | 0 | 0 | CMDI src/index.ts:420<br>CMDI src/index.ts:512<br>CMDI src/index.ts:588 |
| CVE-2026-54549 | 2026-10-17 | pipeboard-co/meta-ads-mcp | 95e8527 (parent of fix) → 7d99263 (SSRF block in upload_ad_image, 1.0.115) | 0/1 | 0 | 0 | SSRF meta_ads_mcp/core/utils.py:168 |
| CVE-2026-54561 | 2026-10-17 | mkreyman/mcp-memory-keeper | dd53a8f (parent of fix merge) → 84f6dfa (merge of PR #36, import path confinement, v0.13.0) | 0/1 | 0 | 0 | PATH src/index.ts:1724 |
| CVE-2026-53957 | 2026-10-17 | contentful/contentful-mcp-server | 6e00384 (parent of fix) → fa7477e (host/proxy/headers removed from the tool schemas, PR #376) | 0/2 | 0 | 0 | SSRF packages/mcp-tools/src/tools/jobs/space-to-space-migration/exportSpace.ts:148<br>SSRF packages/mcp-tools/src/tools/jobs/space-to-space-migration/importSpace.ts:119 |
| CVE-2026-55557 | 2026-10-17 | That1Drifter/browse-mcp | b106ffe (parent of fix) → 5352a4a (confine download/state paths, v0.8.2) | 0/3 | 0 | 0 | PATH src/download.ts:70<br>PATH src/tools/session.ts:225<br>PATH src/tools/session.ts:241 |
| CVE-2026-55609 | 2026-10-17 | ruvnet/sublinear-time-solver | 1210646 (parent of fix) → ea9a212 (CWE-73 fix for export_state/import_state) | 0/2 | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>PATH src/consciousness-explorer/index.js:288<br>PATH src/consciousness-explorer/index.js:297 |
| CVE-2026-61560 | 2026-10-17 | zereight/gitlab-mcp | c257716 (parent of PR #482 merge) → 7d19ebf (merge of PR #482: file_path refused in remote mode; SSE auth followed in PR #554) | 0/1 | 0 | 0 | PATH index.ts:7883 |
| CVE-2026-61647 | 2026-10-17 | roomi-fields/notebooklm-mcp | 50f74d6 (parent of fix) → 13828d9 (vault.batch hardening, v2.0.3) | 0/1 | 0 | 0 | PATH src/utils/vault-writer.ts:263 |
| CVE-2026-55157 | 2026-10-17 | ooples/token-optimizer-mcp | 4ae7c35 (parent of fix) → b4ee96d (OS command injection fix across smart_* tools, v5.1.0) | 0/1 | 0 | 0 | CMDI src/tools/system-operations/smart-user.ts:917 |
| CVE-2026-44336 | 2026-10-17 | MervinPraison/PraisonAI | 37f9799 (parent of fix) → 68cc942 (harden MCP rules path handling, v4.6.34) | 0/3 | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>PATH src/praisonai/praisonai/mcp_server/adapters/cli_tools.py:124<br>PATH src/praisonai/praisonai/mcp_server/adapters/cli_tools.py:110<br>PATH src/praisonai/praisonai/mcp_server/adapters/cli_tools.py:138 |
| CVE-2026-47394 | 2026-10-17 | MervinPraison/PraisonAI | 402d7ed (v4.6.39, parent of fix) → 179cab0 (harden input validation, v4.6.40) | 0/3 | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>PATH src/praisonai/praisonai/mcp_server/adapters/cli_tools.py:67<br>PATH src/praisonai/praisonai/mcp_server/adapters/cli_tools.py:47<br>PATH src/praisonai/praisonai/mcp_server/adapters/cli_tools.py:420 |
| CVE-2026-113731 | 2026-10-30 | djust-org/djust | 8894690 (parent of fix) → 85eed7c (confine template and fixture paths, main) | 0/1 | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>PATH python/djust/mcp/server.py:76 |
| CVE-2026-117558 | 2026-10-30 | ai-sdlc-framework/ai-sdlc | b7b5517 (parent of fix) → 717d7ec (spawn gh without a shell) | 0/2 | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>CMDI ai-sdlc-plugin/mcp-server/src/tools/check-issue.ts:17<br>CMDI ai-sdlc-plugin/mcp-server/src/tools/check-pr-status.ts:17 |
| CVE-2026-116369 | 2026-10-30 | Sunwood-ai-labs/github-kanban-mcp-server | 0a4f9f9 (v0.4.0, parent of fix) → 253d93b (prevent gh command injection, v0.4.1) | 0/1 | 0 | 0 | CMDI src/handlers/issue-handlers.ts:29 |
| CVE-2026-116045 | 2026-10-30 | 1999AZZAR/designer-mcp | ce8f591 (parent of fix) → c8c2951 (path traversal in get_reference) | 0/1 | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>PATH src/index.ts:1020 |
| CVE-2026-108953 | 2026-10-30 | cfdude/mac-shell-mcp | d687520 (parent of fix) → 932ce73 (no shell, 2.0.0) | 0/1 | 0 | 0 | CMDI src/services/command-service.ts:336 |
| CVE-2026-102911 | 2026-10-30 | zosmaai/pi-llm-wiki | 6e0318a (v0.11.7, parent of fix) → 3608670 (no sh -c, v0.11.8) | 0/1 | 0 | 0 | CMDI extensions/llm-wiki/lib/source-extractors.ts:271 |
| CVE-2026-82111 | 2026-10-30 | iswalle/getnote-mcp | 4b66cf8 (v1.5.0, first parent of fix merge) → 7f9a215 (merge of #11, v1.5.1) | 0/1 | 0 | 0 | PATH src/index.ts:722 |
| CVE-2026-81848 | 2026-10-30 | cyberchitta/scrapling-fetch-mcp | 084e246 (v0.2.2, parent of fix) → 9f6f34e (http/https only, v0.2.3) | 0/1 | 0 | 0 | SSRF src/scrapling_fetch_mcp/_scrapling.py:11 |
| CVE-2026-81845 | 2026-10-30 | arben-adm/mcp-sequential-thinking | f3727d8 (v0.5.0, first parent of fix merge) → 2fad3ee (merge of #18, v0.6.0) | 0/2 | 0 | 0 | PATH mcp_sequential_thinking/storage_utils.py:50<br>PATH mcp_sequential_thinking/storage_utils.py:81 |
| CVE-2026-19978 | 2026-10-30 | jiantao88/android-mcp-server | cfb872b (parent of fix) → 14e2bf2 (fix command injection in adb execution) | 0/3 | 0 | 0 | CMDI src/index.ts:248<br>CMDI src/index.ts:320<br>CMDI src/index.ts:610 |
| CVE-2026-19956 | 2026-10-30 | gomarble-ai/facebook-ads-mcp-server | 1a9406e (parent of fix) → 4e53875 (prevent SSRF in pagination fetcher) | 1/1 | 1 | 0 | - |
| CVE-2026-19336 | 2026-10-30 | Pimzino/spec-workflow-mcp | d71a301 (v2.2.6, parent of fix) → 9c7a783 (approval categoryName, v2.2.7) | 0/1 | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>PATH src/dashboard/approval-storage.ts:290 |
| CVE-2026-19328 | 2026-10-30 | aktsmm/skill-ninja-mcp-server | dba1ece (v0.1.0, parent of fix) → 855b467 (trusted workspace roots, v0.1.1) | 0/3 | 0 | 0 | PATH src/installer.ts:29<br>PATH src/installer.ts:61<br>PATH src/installer.ts:88 |
| CVE-2026-19038 | 2026-10-30 | MonomythDevelopment/la-forge-mcp | 51224c8 (v1.0.0, parent of fix) → 1102172 (output_name traversal, v1.1.1) | 0/1 | 0 | 0 | PATH src/index.ts:1198 |
| CVE-2026-58171 | 2026-10-30 | HKUDS/Vibe-Trading | 2e78f14 (parent of fix) → f45fd85 (contain MCP swarm run IDs, v0.1.10) | 0/1 | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>PATH agent/src/swarm/store.py:180 |
| CVE-2026-7728 | 2026-10-30 | ryanjoachim/mcp-rtfm | dc98019 (v0.1.0, parent of fix) → e6f0686 (issue #5) | 0/2 | 0 | 0 | PATH src/handlers/doc-handlers.ts:34<br>PATH src/handlers/doc-handlers.ts:68 |
| CVE-2026-7386 | 2026-10-30 | fatbobman/mail-mcp-bridge | d9e7d9a (v1.3.3, parent of fix) → 638b162 (attachment path traversal, v1.3.4) | 0/1 | 0 | 0 | PATH src/cleanup_attachments.py:84 |
| CVE-2026-7237 | 2026-10-30 | AgiFlow/aicode-toolkit | 4ea8a19 (scaffold-mcp 1.0.27, first parent of fix merge) → c4d2359 (merge of #89, scaffold-mcp 1.1.0) | 0/1 | 0 | 0 | PATH packages/scaffold-mcp/src/tools/WriteToFileTool.ts:73 |
| CVE-2026-5125 | 2026-10-30 | raine/consult-llm-mcp | 55a029d (v2.5.3, parent of fix) → 4abf297 (rewrite in Rust, v2.5.4) | 0/1 | 0 | 0 | CMDI src/git.ts:14 |
| CVE-2026-18482 | 2026-10-30 | neomjs/neo | 90a8426 (parent of fix) → 5acc564 (pass argv, not a shell string, #15819) | 0/2 | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>CMDI ai/mcp/server/file-system/services/FileSystemService.mjs:58<br>CMDI ai/mcp/server/file-system/services/FileSystemService.mjs:76 |
| CVE-2026-44895 | 2026-11-06 | yoda-digital/mcp-gitlab-server | v0.5.1 → v0.6.0 | 0/0 (+2 not covered) | 0 | 0 | NET src/transport.ts:285 (not covered)<br>NET src/transport.ts:102 (not covered) |
| CVE-2026-42856 | 2026-11-06 | Jovancoding/Network-AI | v5.1.2 → v5.1.3 | 0/0 (+2 not covered) | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>NET lib/mcp-transport-sse.ts:271 (not covered)<br>NET lib/mcp-transport-sse.ts:309 (not covered) |
| CVE-2026-49257 | 2026-11-06 | startreedata/mcp-pinot | v3.0.1 → v3.1.0 | 0/0 (+1 not covered) | 0 | 0 | NET mcp_pinot/server.py:264 (not covered) |
| CVE-2026-57207 | 2026-11-06 | netboxlabs/netbox-mcp-server | v1.2.0 → v1.2.1 | 0/0 (+1 not covered) | 0 | 0 | NET src/netbox_mcp_server/server.py:744 (not covered) |
| CVE-2026-54446 | 2026-11-06 | Labs64/NetLicensing-MCP | 0.1.5 → 0.1.6 | 0/0 (+1 not covered) | 0 | 0 | NET src/netlicensing_mcp/server.py:1432 (not covered) |
| CVE-2026-114123 | 2026-11-06 | dynamics365ninja/d365fo-mcp-server | v1.10.1 → v1.11.0 | 0/0 (+1 not covered) | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>NET src/index.ts:764 (not covered) |
| CVE-2026-61568 | 2026-11-06 | zereight/gitlab-mcp | v2.1.29 → v2.1.30 | 0/0 (+1 not covered) | 0 | 0 | NET index.ts:13345 (not covered) |
| CVE-2026-62264 | 2026-11-06b | SylphxAI/pdf-reader-mcp | v3.0.0 → v3.0.1 | 0/0 (+1 not covered) | 0 | 0 | NET src/mcp.ts:182 (not covered) |
| CVE-2026-59971 | 2026-11-06b | designcomputer/mysql_mcp_server | v0.4.1 → v0.4.2 | 0/0 (+1 not covered) | 0 | 0 | NET src/mysql_mcp_server/server.py:613 (not covered) |
| GHSA-p7w7-4929-vpj5 | 2026-11-06b | dynatrace-oss/dynatrace-mcp | v1.8.7 → v2.0.0 | 0/0 (+1 not covered) | 0 | 0 | NET src/index.ts:1669 (not covered) |
| CVE-2026-55786 | 2026-11-06b | flytohub/flyto-core | v2.26.3 → v2.26.4 | 0/0 (+1 not covered) | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>NET src/core/api/server.py:132 (not covered) |
| GHSA-v52w-28xh-v562 | 2026-11-06b | kozou-dev/kozou | v1.8.0 → v1.8.1 | 0/0 (+1 not covered) | 0 | 0 | NET packages/mcp/src/startHttpServer.ts:126 (not covered) |
| GHSA-v3f4-w7r7-v3hm | 2026-11-06b | olo-dot-io/Uni-CLI | v0.225.1 → v0.225.2 | 0/0 (+1 not covered) | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>NET src/mcp/http-transport.ts:136 (not covered) |
| CVE-2026-48989 | 2026-11-06b | CursorTouch/Windows-MCP | v0.7.4 → v0.7.5 | 0/0 (+2 not covered) | 0 | 0 | NET src/windows_mcp/__main__.py:150 (not covered)<br>NET src/windows_mcp/__main__.py:42 (not covered) |
| CVE-2026-46701 | 2026-11-06b | Jovancoding/Network-AI | v5.4.4 → v5.4.5 | 0/0 (+1 not covered) | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>NET lib/mcp-transport-sse.ts:293 (not covered) |
| GHSA-7hgr-7h44-33w2 | 2026-11-06b | redf0x1/camofox-mcp | v1.13.1 → v1.13.2 | 0/0 (+1 not covered) | 0 | 0 | NET src/http.ts:115 (not covered) |
| GHSA-52cq-7v8r-62c6 | 2026-11-06b | arthurkatcher/google-maps-mcp | v0.1.2 → v0.1.3 | 0/0 (+1 not covered) | 0 | 0 | NET src/google_maps_mcp/server.py:257 (not covered) |
| CVE-2026-50287 | 2026-11-06b | agenticmail/agenticmail | parent of fix → 7d1791d (advisory fix commit) | 0/0 (+1 not covered) | 0 | 0 | scan failed: valtik did not print SARIF on stdout<br>NET packages/mcp/src/index.ts:395 (not covered) |
| CVE-2026-55605 | 2026-11-06b | arikusi/deepseek-mcp-server | v1.7.0 → v1.8.0 | 0/0 (+1 not covered) | 0 | 0 | NET src/transport-http.ts:107 (not covered) |
| CVE-2025-10193 | 2026-11-06b | neo4j-contrib/mcp-neo4j | mcp-neo4j-cypher-v0.3.1 → mcp-neo4j-cypher-v0.4.0 | 0/0 (+1 not covered) | 0 | 0 | NET servers/mcp-neo4j-cypher/src/mcp_neo4j_cypher/server.py:275 (not covered) |
