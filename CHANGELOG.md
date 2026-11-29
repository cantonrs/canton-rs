# Changelog

All notable changes to `canton-rs` are documented in this file.
Versions follow Semantic Versioning (`vX.Y.Z` Git tags, `X.Y.Z` Cargo versions).

## [v0.9.0] - 2026-11-29

### Security & Integrity
- **Workspace-Wide Security Hardening**: Resolved 43 red-team audit findings across protobuf/Daml-LF decoding depth limits, mediator quorum saturation, HTTP/JSON escaping, symlink traversal checks in snapshot/HTML export, and bounded memory limits on long-running server collections.
- **Read-Only Isolation by Default**: Both `canton-rs ui` (Canton Studio Live Inspector) and `canton-rs mcp` enforce loopback binding by default and block ledger mutations.
- **Verified Remote DAR Lockfiles**: `canton-rs deploy` validates remote `https://`, `gh:`, and `oci://` DAR artifacts with SHA-256 digests and supports `--frozen-lockfile` and `--offline` reproducible deployments.

### Added
- **13-Command Hierarchical CLI (Backward-Compatible)**: Consolidated 22 flat commands into 13 top-level commands grouped into daily workflows (`test`, `simulate`, `deploy`, `ui`, `mcp`, `trace`, `console`), cluster/token ops (`daemon`, `token`), and 4 domain namespaces (`node`, `dar`, `splice`, `db`). All 10 legacy commands (`participant`, `sequencer`, `mediator`, `json-api`, `ledger-api`, `dpm`, `script`, `scan`, `pqs`, `localnet`) remain available as hidden aliases with a single-line stderr deprecation warning (suppressible via `CANTON_RS_NO_DEPRECATION_WARNINGS=1`) and are scheduled for removal in `v1.0.0`.
- **Canton Studio Embedded Web UI (`canton-rs ui`)**: Zero-Docker, zero-NPM, zero-CDN local web UI combining an isolated In-Memory Lab (Scenarios & Sandbox) with a strictly read-only Live Node Inspector (ACS, SSE updates, DAR browser, node telemetry, and copyable CLI/curl snippets).
- **Read-Only MCP Server (`canton-rs mcp`)**: Local stdio and Streamable HTTP Model Context Protocol server exposing read-only ledger, ACS, PQS, DAR inspection, and diagnostics tools for AI coding assistants.
- **Declarative Project Deploy & Remote DAR Resolver (`canton-rs deploy`)**: One-command idempotent deployment from project profiles with package vetting, party reconciliation, and content-addressed `https://`, `gh:`, and `oci://` DAR caching.
- **Transaction Simulator, Parallel Test Runner & `.simrun/1` Viewer (`canton-rs simulate`, `canton-rs test`)**: Dry-run commands on live or snapshot forks with zero side effects, estimate integer-byte sequencer traffic costs, detect contention hotspots (`--diagnose`, `--fail-on-contention`), run parallel isolated Daml Script suites (`--format text|json|junit`, `--shuffle-seed`), and inspect `.simrun/1` bundles in a 5-tab TUI or zero-network offline HTML report.
- **SCU Downgrade Warnings, CIP-0056/0112 Presets & OTel Tracing**: Added `canton-rs dar check-upgrade --downgrade-risk`, multi-party synchronizer routing diagnostics, local CIP-0056/0112 pre-approval presets, Terraform-style `daemon plan` / `apply --plan-hash` safety gates, and pure-Rust OTLP tracing with `canton-rs trace`.

### Fixed
- **Supervisor Snapshot & Restore DAR Paths**: Normalized relative `dars:` paths from `daemon init --with-sample-dar` and bundled `.dar` artifacts cleanly across `daemon snapshot`, `daemon restore`, and `simulate --from-snapshot`.
- **Accurate SCU Plan Diffs**: Updated `daemon plan` to compare `main_package_id` via `lf_archive` instead of raw `.dar` file SHA-256, eliminating false-positive upgrade warnings on unchanged packages.
- **CLI Flag Consistency**: Unified `--url` / `--token-env` aliases on `db pqs sync`, symmetric signer-key aliases on `db verify-archive` and `dar audit-pack verify`, and global connection/auth flags across `token`, `daemon contracts`, and `daemon tx`.

## [v0.8.1] - 2026-11-26

### Added
- Zero-DAR default boot (`daemon init` generates `dars: []`) and offline `--with-sample-dar` embedded sample contract extraction.
- Loopback `--dev-auth` CLI interoperability across `daemon snapshot` and `daemon scenario run smoke-create`.

### Fixed
- Scenario discovery and dev-auth token handling for named LocalNet instances.

## [v0.8.0] - 2026-11-25

### Added
- Initial public Apache-2.0 release of `canton-rs`: single-binary pure-Rust Canton Participant, Sequencer (Database & BFT), Mediator, Ledger API v2 (HTTP JSON, WebSocket, gRPC), Splice native service host, PQS, declarative daemon supervisor, and interactive console REPL.
