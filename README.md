<div align="center">

# zeus-core

**The embeddable Rust transfer engine behind [Zeus](https://zeus-site-bay.vercel.app) — the session-aware download and file layer for AI agents.**

[![Status](https://img.shields.io/badge/status-pre--alpha-1d56a8)](docs/ARCHITECTURE.md#status)
[![Rust MSRV](https://img.shields.io/badge/rust-MSRV%201.90-b7410e)](#quickstart)
[![License](https://img.shields.io/badge/license-Apache--2.0-106938)](LICENSE)
[![Releases](https://img.shields.io/badge/Zeus%20Desktop-v0.1.0--alpha.3-5a636e)](https://github.com/Vernesystems/zeus-releases/releases)

[Website](https://zeus-site-bay.vercel.app) · [Desktop Releases](https://github.com/Vernesystems/zeus-releases/releases) · [Zeus TUI](https://github.com/Vernesystems/zeus-tui) · [Architecture](docs/ARCHITECTURE.md) · [Contracts](docs/CONTRACTS.md)

<br />

<table>
  <tr>
    <td width="50%">
      <img alt="Zeus Desktop parallel segmented downloads powered by zeus-core" src="docs/screenshots/downloads.png" />
      <p align="center"><sub><b>Segmented Transfer Engine</b> — parallel range workers, durable redb journal, and verified SHA-256 hashes</sub></p>
    </td>
    <td width="50%">
      <img alt="Zeus site grabber and link discovery powered by zeus-core" src="docs/screenshots/grabber.png" />
      <p align="center"><sub><b>Session-Aware Capture</b> — scoped consent handoff, strict URL redaction, and verified content-addressed artifacts</sub></p>
    </td>
  </tr>
</table>

</div>

---

`zeus-core` is a Rust workspace of libraries: wire and domain types, pure control algorithms, file-system correctness primitives, integrity and provenance, the durable transfer journal, the native-messaging session protocol, the HTTP layer, and the orchestrating engine. It has no daemon, no MCP server, and no UI; the private `zeus` application repository builds the desktop app, CLI, daemon, and browser extensions on top.

> **Status: pre-alpha implementation.** Direct HTTP downloads, durable bounded retries, journal recovery, verification, finalization, approvals, and browser-proxy transport have executable implementations and hermetic tests. URL-refresh recovery, adaptive scheduling, and several control algorithms remain unfinished, and platform and real-browser acceptance still need validation. See the [status table](docs/ARCHITECTURE.md#status) for exact boundaries.

---

## Crate Map

| Crate | Responsibility | State |
| --- | --- | --- |
| [`zeus-types`](crates/zeus-types) | Identifiers, instants, origins and URLs with redaction, job entity and table-driven state machine, error classes and code registry, grants and approvals, event catalogue, retry/scheduling constants, JSON Schema generation | **Implemented** and conformance-tested against the specification |
| [`zeus-control`](crates/zeus-control) | Pure algorithms with injectable clocks and randomness | Ranges, backoff, EWMA, AIMD, segment planning, rate limiters, and fairness helpers implemented; advanced estimators, mirror selection, and hedging remain unfinished |
| [`zeus-fs`](crates/zeus-fs) | Write roots, filenames, positional I/O, finalization, provenance marks, and trash | Real implementations; directory-swap resistance and platform acceptance remain work |
| [`zeus-verify`](crates/zeus-verify) | File hashing, content checks, canonical JSON, durable audit, and manifests | Implemented, including redacted exports; complete repair/retention workflows remain work |
| [`zeus-journal`](crates/zeus-journal) | Durable commits, transitions, recovery, and resume validation | `redb` persistence, CRC commits, recovery, approval/grant records, and durable kill-switch latch implemented |
| [`zeus-session`](crates/zeus-session) | Native protocol, framing, consent, correlation, cookies, and browser-provider traits | Consent store, correlation, and scoped cookie headers implemented; daemon supplies browser providers |
| [`zeus-http`](crates/zeus-http) | Transport, probing, segmented requests, and response classification | `reqwest` transport, bounded reads, strict validators, and explicit redirect handling implemented |
| [`zeus-engine`](crates/zeus-engine) | Scheduling and job execution behind the public facade | Downloads, pause/resume/cancel, durable control receipts, bounded retries, verification, events, sessions, and proxy implemented; URL-refresh recovery and adaptive scheduling remain |
| [`zeus-artifact`](crates/zeus-artifact) | Shared content-addressed storage and metadata | Ingest, record-only registration, materialization, exports, collection, scrub, and repair implemented; daemon outbox owns registration order |

---

## Quickstart

```sh
git clone https://github.com/Vernesystems/zeus-core.git
cd zeus-core
cargo test --workspace
cargo run -p zeus-types --example gen_schemas   # regenerates schemas/zeus-types.schema.json
```

Requirements: Rust stable (MSRV **1.90**, declared in `Cargo.toml`). On Windows without the MSVC build tools, see [Windows without MSVC](CONTRIBUTING.md#windows-without-msvc).

---

## Contracts & Ecosystem

| Repository | Visibility | Purpose |
| --- | --- | --- |
| `Vernesystems/zeus-core` *(this repo)* | Public · Apache-2.0 | Embeddable Rust transfer, journal, verification, and session engine |
| [Vernesystems/zeus-tui](https://github.com/Vernesystems/zeus-tui) | Public | Go Bubble Tea terminal companion for the Zeus desktop daemon |
| [Vernesystems/zeus-releases](https://github.com/Vernesystems/zeus-releases) | Public | Signed Windows & Linux Desktop, CLI, and Browser Extension downloads |
| `Vernesystems/zeus` | Private | Desktop app (Tauri), daemon, CLI, MCP server, and browser extensions |

The normative specifications live in the `zeus` repository (`docs/spec`). This repository keeps a verbatim copy of the JSON Schemas and validated examples in [`spec-fixtures/`](spec-fixtures) so conformance tests run standalone; `node scripts/sync-spec-fixtures.mjs` refreshes them. See [`docs/CONTRACTS.md`](docs/CONTRACTS.md) for the crate-to-spec mapping.

---

## Design Invariants

- **Session material is secret:** zeroising wrappers, `[REDACTED]` in `Debug`, never written to logs, events, audit records, or errors (spec 00 section 8).
- **Redacted URLs by default:** URLs reach any log, event, or record only through `redact_url`; raw URLs remain in private job state and explicit request paths.
- **Explicit trust boundaries:** only the daemon mints identifiers; only a human on a trust surface decides an approval.
- **Zero telemetry:** no usage reporting and no network access beyond what a job explicitly causes.
- **Safe Rust:** `unsafe` is denied crate-wide (`zeus-fs` confines platform FFI to one commented module).

---

## Licence

Apache-2.0. Copyright 2026 Zeus contributors. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Contributions are accepted under the Developer Certificate of Origin; see [CONTRIBUTING.md](CONTRIBUTING.md).

Designed and built by [Verne Ltd.](https://vernesystems.com)
