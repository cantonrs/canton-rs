# Changelog

All notable changes to `oltenrs` *(formerly `canton-rs`)* are documented in this file.
Versions follow Semantic Versioning (`vX.Y.Z` Git tags, `X.Y.Z` Cargo versions).

## [v0.9.6] - 2026-12-14

### Fixed
- **Package-Scoped Admin Ping Polling (Lower Idle CPU)**: Replaced full active-contract-set cloning (`v2_active_contracts`) in the 20 ms Admin Ping responder loop (`run_nanobot_step`) with package-filtered querying (`v2_active_contracts_of_package`), preventing idle participants from copying unrelated contracts every poll interval (measured post-load idle CPU reduction from `25.4%` to `5.0%`–`5.6%` in isolated 4-core aarch64 Linux runs).
- **Linux `glibc` Allocator Threshold Pinning (Lower Retained RSS)**: Added startup `mallopt` initialization (`pin_malloc_thresholds` in `oltenrs`) on Linux GNU (`glibc`) targets to pin `M_TRIM_THRESHOLD` and `M_MMAP_THRESHOLD` at `128 KiB` before spawning worker threads, reducing retained post-burst memory (`507 MiB` -> `375`–`380 MiB` container memory / `~40`–`150 MiB` reduction across 3-boot threshold sweeps, at an ~`8%` increase in 3,000-read batch latency from `11.3`–`11.7s` to `12.3`–`12.8s`). Explicit operator settings via `MALLOC_TRIM_THRESHOLD_`, `MALLOC_MMAP_THRESHOLD_`, or `GLIBC_TUNABLES` are preserved unchanged.

## [v0.9.5] - 2026-12-08

### Added
- **Static Ledger Clock & gRPC `Testing.TimeService`**: Added `oltenrs node json-api --static-time` to run the in-memory ledger clock starting at `1970-01-01T00:00:00Z` and advance it only via `com.daml.ledger.api.v2.testing.TimeService` (`GetTime`, and `SetTime` restricted to participant administrators on the Ledger API port). Token expiry checks, request-log timestamps, and random ID generation continue reading wall-clock time while ledger record times follow the static clock.
- **Interface Queries & Execution in Embedded Daml Script (`oltenrs test`)**: Added `QueryInterface` and `QueryInterfaceContractId` query support plus interface-targeted `exerciseCmd` resolution in the embedded `ScriptHost` (verified against recorded `daml script --ide-ledger` outputs).
- **Supervisor Startup Banner & `[READY]` Summary**: Added a foreground startup banner to `oltenrs daemon up` displaying version and protocol compatibility summary, instance and synchronizer names, storage mode, state/log paths, metrics endpoints, and per-node roles and ports, followed by per-node `[READY]` timing lines.
- **Canton-Style Command Rejection Logging**: Added `CommandSubmissionServiceImpl` `INFO` rejection log entries and formatted `ApiRequestLogger` error endings as `failed with CODE/message` (cleanly truncated at 4,096 bytes on UTF-8 boundaries).

### Fixed
- **Bundled Dependency DALF Execution & Optional Choice Arguments**: Enabled template creation, choice execution (`CreateAndExerciseCommand`, template choices, and interface choices), and JSON schema validation for templates declared inside bundled dependency DALFs (for both `--dar` startup loading and `POST /v2/packages`) while scoping choice argument schemas per package ID so identically named templates cannot collide. Also allowed omitting `Optional` fields in JSON `choiceArgument` payloads.
- **Wrongly Typed Contract & Authorization Error Parity**: Mapped `WrongContractTemplate` runtime failures to `WRONGLY_TYPED_CONTRACT` (`FAILED_PRECONDITION`, error category `9`) naming expected and actual `Module:Entity@<pkg8>` types, and aligned command authorization failures (`DAML_AUTHORIZATION_ERROR`) with Canton `node NodeId(n) (<template>) requires authorizers ..., but only ... were given` wording (preserving `actAs` party order for sets of up to 4 submitters).
- **Daml-LF Dependency Extraction & Deep Expression Typechecking**: Replaced 64-character hex string-table scanning in `referenced_package_ids` with AST reference and explicit LF 2.2+ `PackageImports` traversal so 64-character hexadecimal `Text` literals are never misclassified as missing dependencies. Raised the expression typechecking depth limit from `256` to `4,096` and outlined large match frames to handle deeply nested `daml-script` blocks without stack overflow.

## [v0.9.4] - 2026-12-04

### Security & Integrity
- **Complete `oltenrs` Binary & Surface Unification**: Removed the legacy `canton-rs` binary, archive symlinks, `CANTON_RS_*` environment variable names (now `OLTENRS_*`), state directory defaults (`oltenrs-state`, `~/.local/state/oltenrs`), PostgreSQL state tables (`oltenrs_state`, `oltenrs_schema`, `oltenrs_ledger_log`, `oltenrs_ledger_snapshot`), systemd/launchd service labels (`io.oltenrs.*`), and Prometheus metric prefixes (`oltenrs_*`).
- **Workspace Version Alignment**: Synchronized all 13 workspace crates on `0.9.4` under `crates/apps/oltenrs` so protocol user-agent strings, OTel resource attributes, and snapshot manifests report uniform `0.9.4` metadata.
- **BFT Orderer Consensus & Quorum Safety**: Hardened BFT epoch transitions, quorum validation, view-change handling, segment-boundary pruning, and storage compaction across file-backed and PostgreSQL stores.

### Added
- **Cross-DAR Interface Resolution**: Upgraded multi-DAR package loading and `ExecutionService` dispatch to resolve cross-archive Daml interface implementations and `view` methods across separately uploaded `.dar` packages without redundant AST cloning.
- **Canton `3.7.2` BFT Snapshot Onboarding & Catch-Up**: Added `OnboardingStateForSequencerV2` snapshot export and onboarding (`oltenrs node sequencer onboarding-state`, `--onboarding-state`, `--onboard-from`) alongside `oltenrs node sequencer bft-genesis`, `--namespace-file`, `--overwrite-stored-endpoints`, `--auth-token`, and `--retained-epochs` for live multi-node BFT cluster expansion and cold-start state transfer.
- **End-to-End Ledger API Topology Wiring (JSON & gRPC)**: Propagated live `TopologyTransaction` updates and party allocations directly into Ledger API v2 reads across HTTP JSON and gRPC (`GET /v2/parties`, `ListKnownParties`, `GetParties` with remote/implicit hosting, `isLocal`, pagination, `filter-party`, IDP masking), multi-participant vetting filters, cross-participant `preferred-packages`, and `connected-synchronizers`.

### Fixed
- **Supervisor Process Discovery**: Updated host process scanning (`proc_sampler`) to match `oltenrs` executables instead of `canton-rs`.
- **CLI Manifest & Help Tests**: Removed the duplicate `[[bin]]` target warning in `Cargo.toml` and aligned CLI help integration tests with the 13 canonical top-level commands.

## [v0.9.3] - 2026-12-03

### Changed
- **Primary Rebrand to `oltenrs` / Olten Studio**: Transitioned the primary CLI binary (`oltenrs`) and embedded Web UI (`Olten Studio`) alongside the `oltenrs.dev` and `doc.oltenrs.dev` domains while maintaining protocol parity with `v0.9.2`.

## [v0.9.2] - 2026-12-01

### Security & Integrity
- **BFT Sequencer Memory Leak (file-backed state)**: Pruned `recent_pbft` caches on every ordered block for all persistence backends (including `--state-dir` / `--state-file` without PostgreSQL), bounded batch retry timestamps, and bounded `.output_boundary` state files.
- **Supervisor Log Redaction & Authenticated `GET /logs`**: Added secret redaction (URL passwords, `Bearer`/`Basic` tokens, JWTs, sensitive key-value fields) to the supervisor in-memory log ring and exposed `GET /logs` on `:9465` gated by `CANTON_RS_METRICS_TOKEN` (`401` without token, no loopback bypass).

### Added
- **Lagging BFT Sequencer Catch-Up & State Transfer**: Implemented `CatchupDetector` (switches to state transfer when `f+1` peers are 2+ epochs ahead), SHA-256-checked atomic completed epoch certificate storage (`bft.epochs/<epoch>.certs`, `--retained-epochs` default `600`, PG reconstruction from `ord_pbft_messages_completed`), v31/v30 `BlockRequest` state-transfer server, and rate-limited retransmission responses.
- **Multi-Container BFT Cluster Bootstrap**: Added `canton-rs node sequencer bft-genesis` and `--namespace-file` for deterministic multi-container / Docker BFT synchronizer setup.
- **Supervisor `/healthz`**: Added `GET /healthz` as an alias of `/livez` on `:9465` and a startup `WARN` when binding metrics to a non-loopback address without `CANTON_RS_METRICS_TOKEN`.

### Fixed
- **Participant `/readyz` Transient `503`**: Added proactive sequencer token refresh at 75% TTL and immediate first-`UNAUTHENTICATED` re-authentication with a 500 ms deadline floor.
- **JSON Ledger API Ledger Time Consistency**: Pinned the ledger time observed by Daml `getTime` across Phase 1 execution and Phase 2 protocol plan allocation.

## [v0.9.1] - 2026-11-30

### Security & Integrity
- **BFT View-Change & Epoch Transition Hardening**: Fixed a cross-epoch signature contamination and out-of-bounds panic bug (`COUNTEREXAMPLE-BFT-1`) in `bft-orderer` discovered via bounded exhaustive state-space verification.
- **DevNet & Admin Surface Hardening (13 Fixes)**: Added bounded CA certificate reads, fail-closed Admin port checks, decoding depth guards, Vault/TrafficControl gRPC validation, and a PostgreSQL restart offline catch-up fix (`ADV-18`).
- **Admin Route Authorization Guard**: Enforced `ParticipantAdmin` permission on `ListKnownPackages` (`/v2/packages/details`) with negative-control regression coverage.

### Added
- **Complete Ledger API v2 Surface (60/60 RPCs + Reflection)**: Implemented all remaining non-alpha/testing Canton `3.7.2` Ledger API v2 RPCs (`ListKnownPackages`, `UpdatePartyIdentityProviderId`, `GetCommandStatus`, `SubmitReassignment`, `SubmitAndWaitForReassignment`, `GetPreferredPackages`, `GetJwks`, and `GetPreferredPackageVersion`), integrated the descriptor pool into gRPC Server Reflection, and locked completeness with `proto_rpc_coverage.rs`.
- **DevNet Multi-Sequencer BFT Pool & Auto-Reconnect**: Added Vault and `TrafficControl` Admin gRPC handlers, multi-sequencer BFT connection pooling, automatic reconnection for Protocol Versions `36`–`37`, and CLI TLS configuration wiring.
- **Property-Based & Bounded State-Space Verification**: Added 18 real-code `proptest!` suites and bounded model checks covering BFT consensus, ACS commitments, reassignment durability, and package vetting invariants.

### Fixed
- **External SDK & Canton Console Interoperability (20 Fixes)**: Fixed compatibility across TypeScript (`@canton-network/*`), Python (`dazl`/`grpcio`), .NET, Go (`go-daml`), Java/Splice (`cn-quickstart`), Scribe `3.5.8`, and Canton `3.7.2` Console (`remote-participants`), including `ApiInfoService/GetApiInfo`, `TopologyManagerReadService/ListAll` (`UntypedVersionedMessage` v30 framing & deterministic `uploaded_at`), `Health/Watch`, bidirectional `Identifier` conversion, `Timestamp`/`TextMap`/`contractKey` protobuf serialization, HTTP/1.1 `chunked` transfer decoding, and `--dar` auto-vetting.
- **Canton Studio UI Polish**: Upgraded the sidebar theme switcher to a segmented Light/Dark control and streamlined the Studio runtime status modal.
- **Hot-Path Allocation Reduction & Code Cleanup**: Removed unnecessary heap allocations in core value comparison, `LtHash16`, timestamp formatting, and gRPC dispatch/encoding paths while preserving identical Canton `3.7.2` wire semantics.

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
