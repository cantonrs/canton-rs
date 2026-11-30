<div align="center">

# canton-rs

**Single-binary, zero-JVM Rust runtime for Canton & Splice.**  
Participant · Sequencer · Mediator · LocalNet · Canton Studio UI · MCP · Tx Simulator · PQS

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Release](https://img.shields.io/badge/release-v0.9.1-D95A2B.svg)](https://github.com/cantonrs/canton-rs/releases)
[![Docs](https://img.shields.io/badge/docs-doc.getcantonrs.dev-2B6CB0.svg)](https://doc.getcantonrs.dev)
[![Book](https://img.shields.io/badge/book-Learn%20You%20Some%20Canton-2F855A.svg)](https://learnyousomecanton.com)

[Website](https://getcantonrs.dev) · [Documentation](https://doc.getcantonrs.dev) · [34-Chapter Book](https://learnyousomecanton.com) · [X (@getcantonrs)](https://x.com/getcantonrs)

</div>

---

`canton-rs` replaces multi-container JVM LocalNet stacks with **one native Rust executable**. Run unmodified Daml `.dar` archives, speak standard Ledger API v2 (gRPC & HTTP JSON), dry-run transactions with traffic/contention diagnostics, explore live nodes in Canton Studio (`ui`) or via a read-only MCP server (`mcp`), and deploy projects declaratively—with zero JVM heap overhead.

## Quick Install

### macOS & Linux (`install.sh`)
```sh
curl -fsSL https://getcantonrs.dev/install.sh | sh
```

### Homebrew (macOS & Linux)
```sh
brew install cantonrs/tap/canton-rs
```

### Verify
```sh
canton-rs --version
# canton-rs 0.9.1

canton-rs daemon audit
```

> Pin a specific release with `CANTON_RS_VERSION=v0.9.1 curl -fsSL https://getcantonrs.dev/install.sh | sh`. Prebuilt binaries and `SHA256SUMS` are published on [GitHub Releases](https://github.com/cantonrs/canton-rs/releases).
> `canton-rs` is an independent Rust implementation compatible with Canton `3.7.x` (PV `36`–`37`) & Splice `0.10.x` (oracle-verified against Canton `3.7.2` & Splice `0.10.1`).

---

## 60-Second Quick Start

Run from **any empty directory**—no source checkout or pre-existing `.dar` required. By default, `daemon init` generates a zero-DAR manifest (`dars: []`), and participants accept dynamic DAR uploads via Ledger API v2 (`POST /v2/packages`) or `canton-rs dar packages`:

```sh
# 1. Generate a starter declarative cluster manifest (Sequencer + Mediator + Participant, dars: [])
canton-rs daemon init -o canton-daemon.yaml

# 2. Check ports, disk, and readiness (read-only)
canton-rs daemon doctor -f canton-daemon.yaml --name dev

# 3. Boot the local cluster in the background
canton-rs daemon up -f canton-daemon.yaml -d --name dev

# 4. Inspect running nodes and export Ledger API / Admin URLs
canton-rs daemon ps --name dev
eval "$(canton-rs daemon env --name dev)"

# 5. Open Canton Studio (embedded read-only live inspector + In-Memory Lab)
canton-rs ui --url http://127.0.0.1:7575

# 6. Stop and clean up temporary state when done
canton-rs daemon down --name dev --clean-files
```

### Optional: Instant Sample Contract & Smoke Scenario (Offline)

Extract the embedded `sample-contract.dar` (`AssetHolding:AssetHolding`) and verify end-to-end contract creation immediately with loopback `--dev-auth`:

```sh
canton-rs daemon init -o canton-daemon.yaml --with-sample-dar --force
canton-rs daemon up -f canton-daemon.yaml -d --name dev --dev-auth
canton-rs daemon scenario run smoke-create --name dev
```

Other day-to-day commands in `v0.9.0` (13 top-level commands):
```sh
# Run parallel isolated Daml Script test suites with contention diagnostics
canton-rs test --dar ./sample-contract.dar -j 4 --format junit --diagnose

# Dry-run transaction simulation with traffic cost & visibility matrix
canton-rs simulate --help

# Declarative idempotent project deployment with remote DAR lockfiles (https/gh/oci)
canton-rs deploy --file canton-deploy.yaml --profile dev --frozen-lockfile

# Start a read-only MCP server for AI coding assistants (works with JVM Canton too)
canton-rs mcp --transport stdio --url http://127.0.0.1:7575

# Inspect DAR packages & check smart contract upgrade downgrade risks
canton-rs dar inspect ./sample-contract.dar
canton-rs dar check-upgrade old.dar new.dar --downgrade-risk

# Attach an interactive Canton Console REPL or save/restore cluster snapshots
canton-rs console attach --state-dir "${XDG_STATE_HOME:-$HOME/.local/state}/canton-rs/instances/dev"
canton-rs daemon snapshot --name dev --out dev.tar
```

---

## Why `canton-rs`?

- **One Binary, 13 Clean Commands**: Daily workflows (`test`, `simulate`, `deploy`, `ui`, `mcp`, `trace`, `console`), cluster/token ops (`daemon`, `token`), and 4 domain namespaces (`node`, `dar`, `splice`, `db`). Legacy top-level aliases remain supported through `v0.9.x`.
- **Works Alongside Existing JVM Canton**: Use `canton-rs ui`, `canton-rs mcp`, `canton-rs deploy`, `canton-rs dar check-upgrade`, and `canton-rs test` directly against existing JVM Canton participant nodes over standard Ledger API v2—no node migration required.
- **Unmodified DARs & Standard APIs**: Loads `.dar` packages built with official `damlc` without recompilation and serves standard Ledger API v2 (HTTP JSON, WebSocket, and gRPC).
- **Transaction Simulation & Diagnostics**: Dry-run on live or snapshot forks, estimate integer-byte sequencer traffic costs, detect contention hotspots, inspect `.simrun/1` bundles in TUI or zero-network offline HTML, and gate daemon changes with `daemon plan` / `apply --plan-hash`.
- **Brownfield-Safe Evaluation**: Run read-only beside an existing JVM Canton hub using `--port-offset --same-identity --state-in-files` without disrupting production traffic.

---

## Oracle Verification Scope

Correctness is verified against official Canton `3.7.2`, Daml `3.7`, Splice `0.10.1`, Wallet SDK `1.7.0`, and Scribe `3.5.8` oracles—not self-consistent mocks:

| Verification Surface | Oracle Result |
|---|---|
| Ledger JSON API v2 | **382 / 382** differential cases (`0` diffs vs official Canton 3.7.2) |
| Splice 0.10.1 Core DARs | **1,168** scenarios across 4 unmodified DARs (`0` findings) |
| Wallet SDK 1.7.0 | **0** compatibility gaps |
| Scribe 3.5.8 (`GetUpdates` gRPC) | Verified against official Scribe |
| Mixed BFT Consensus | Interoperability verified with official Scala BFT cluster |
| Rust Safety Discipline | `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), zero production `.unwrap()` |

> **Current Scope (`v0.9.1` Pre-1.0)**: `canton-rs v0.9.1` is intended for local development, CI testing, transaction simulation, and compatible runtime evaluation. It does not replace public Canton Network Global Synchronizer SV operations.

---

## Protocol Compatibility (Oracle-Verified Baseline)

| Component | Compatibility Scope | Oracle-Verified Baseline |
|---|---|---|
| Canton Protocol | `3.7.x` (Protocol Versions `36`–`37`) | `3.7.2` |
| Daml-LF | `2.1`–`2.4` (`2.3` default) | `2.3` |
| Splice | `0.10.x` | `0.10.1` |
| PostgreSQL | `16` | `16` |

---

## Build from Source

Requires Rust `1.85+` (tested on `1.98.1`):

```sh
git clone https://github.com/cantonrs/canton-rs.git
cd canton-rs
cargo build --release --locked -p canton-rs
./target/release/canton-rs --version
```

---

## Ecosystem & Contact

- **Website**: https://getcantonrs.dev
- **Documentation (EN / KO)**: https://doc.getcantonrs.dev
- **Companion Book (EN / KO)**: https://learnyousomecanton.com
- **X (Twitter)**: https://x.com/getcantonrs
- **Contact / Security**: `hello@getcantonrs.dev` (see [SECURITY.md](SECURITY.md))

---

## License & Notice

Licensed under the [Apache License, Version 2.0](LICENSE-APACHE). See [LICENSING.md](LICENSING.md) and [NOTICE](NOTICE) for provenance details.

`canton-rs` is an independent open-source project and is not affiliated with, endorsed by, or sponsored by Digital Asset (Switzerland) GmbH. Canton and Daml are trademarks of their respective owners.
