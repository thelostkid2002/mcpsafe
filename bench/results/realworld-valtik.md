# Real-world regression (CVE servers)

Scanner: valtik 0.2.0 (e71f911).

Recall on real vulnerable commits: **0/61**. Still flagged after the fix: 0.

- Batch added 2026-10-16: 0/10 sinks, 0/9 CVEs.
- Batch added 2026-10-17: 0/51 sinks, 0/35 CVEs.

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
