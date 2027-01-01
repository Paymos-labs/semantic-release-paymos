# Changelog

All notable changes to `semantic-release-paymos` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this package adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): add missing CIs, restore 4 PyPI auto-triggers, harden 21 lockfile-less JS/TS workflows

## [1.0.0] - 2026-12-20

### Added
- `semantic-release` v21–v25 lifecycle hooks (`verifyConditions`, `verifyRelease`, `prepare`) with strict configuration validation, native `AggregateError` reporting, and redacted `PaymosSemanticReleaseError` diagnostics (`zero` runtime dependencies).
- Symlink-safe bounded static secret-hygiene and forbidden legacy-header scanner (`scanPaths`, `<= 1 MiB` per file, contained inside `cwd`).
- 20/20 Paymos conformance vector self-check runner supporting pinned `contract.json` files and built-in canonical vectors.
- SSRF-safe unsigned `GET /v1/time` server-clock skew checker with DNS/IP public-unicast validation, redirect rejection, `64 KiB` body cap, and `<= 10s` timeout.
- Release-notes secret-leak gate in `verifyRelease` and deterministic atomic release metadata manifest writer in `prepare` (fail-closed before disk I/O).
- Full exported Paymos protocol library: canonical catalog (`4` stablecoins separate from gold-backed `XAUT`, `13` deposit / `11` withdrawal & Payment Channel networks, `45` ISO 4217 fiats, `9` invoice statuses with monotonic transitions, `18` webhook events, strict Hosted Checkout URL allowlist), linear-time `O(N)` redactor, strict RFC 8259 JSON parser, RFC 9457 `ProblemDetails` helpers, canonical HMAC-SHA256 request signer, and branchless constant-time webhook verifier.
