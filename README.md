# `semantic-release-paymos`

Zero-runtime-dependency TypeScript/ESM [`semantic-release`](https://semantic-release.gitbook.io/semantic-release/) (v21–v25) plugin for **[Paymos](https://paymos.io/)** integrations.

Gates every automated release with static Paymos credential & legacy-header hygiene scanning, 20/20 request-signing & webhook conformance verification, optional SSRF-safe unsigned `GET /v1/time` server-clock skew checks, release-notes secret-leak prevention, and deterministic atomic release metadata manifests.

Paymos is a custodial crypto payment processor with unified double-entry merchant balances per asset, self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up, support for **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2dp) and gold-backed `XAUT` (6dp)** across **13 mainnet deposit networks** (**11 withdrawal & Payment Channel networks**; `NEAR` and `SUI` are deposit-only) and **45 ISO 4217 fiat currencies**, a **1.0%** standard incoming processing fee (0–100% payer pass-through; down to **0.3%** on request for high-volume merchants), and **0% Paymos withdrawal commission** (disclosed subsidised network fee only).

---

## Install

```bash
npm install --save-dev semantic-release-paymos
```

Requires **Node.js `>= 20.0.0`** and `semantic-release` `>= 21.0.0 < 26.0.0`. Ships dual ESM and CommonJS entrypoints with zero third-party runtime dependencies (`"dependencies": {}`).

---

## Usage in `.releaserc.json`

```json
{
  "branches": ["main"],
  "plugins": [
    "@semantic-release/commit-analyzer",
    "@semantic-release/release-notes-generator",
    [
      "semantic-release-paymos",
      {
        "baseUrl": "https://api.paymos.io",
        "scanPaths": ["src", "config"],
        "conformanceContractPath": "tests/fixtures/contract.json",
        "webhookToleranceSeconds": 300,
        "checkServerTime": true,
        "maxClockSkewSeconds": 60,
        "manifestPath": "paymos-release-manifest.json"
      }
    ],
    "@semantic-release/npm",
    "@semantic-release/github"
  ]
}
```

---

## Lifecycle Hooks

| Hook | Purpose |
| --- | --- |
| **`verifyConditions`** | Strictly validates `pluginConfig` (rejects unknown/malformed keys and paths escaping `cwd`), validates configured `PAYMOS_*` env vars without ever logging secrets, runs a bounded symlink-safe static scan (`<= 1 MiB` per file) over `scanPaths` for accidental credentials / HMAC headers / `v1=` signatures / forbidden legacy headers, executes the 20/20 Paymos conformance self-check, and optionally verifies local-vs-server clock skew via unsigned `GET /v1/time`. |
| **`verifyRelease`** | Validates `nextRelease.version`, `gitTag`, and `name`, and scans `nextRelease.notes` with the linear-time `O(N)` redactor — failing the release if any Paymos credential, webhook secret, HMAC header, `v1=` signature, or configured env secret leaks into release notes. |
| **`prepare`** | When `manifestPath` is configured (strictly inside `cwd`, no `..` or symlinks), writes a deterministic JSON release metadata manifest (`version`, `gitHead`, `channel`, `paymosApiBaseUrl`, `supportedAssets` separating the 4 stablecoins from gold-backed `XAUT`, `depositNetworks`, `withdrawalNetworks`, `verifiedAt`) atomically and fails closed before disk I/O if any field fails redaction. |

---

## Plugin Configuration Options

All unknown configuration keys (outside standard `semantic-release` global options) are strictly rejected.

| Option | Type | Default | Constraints |
| --- | --- | --- | --- |
| `baseUrl` | `string` | `"https://api.paymos.io"` | Strictly locked to `https://api.paymos.io` (both Production and Sandbox share this host). Canonical loopback `http://127.x.y.z[:port]` / `http://[::1][:port]` requires explicit `allowLoopbackHttp: true`. |
| `allowLoopbackHttp` | `boolean` | `false` | Strict boolean `true` opt-in ONLY for local mock HTTP tests. |
| `conformanceContractPath` | `string` | `undefined` | Relative path inside `cwd` (no `..`, no symlinks, `<= 1 MiB`) to a pinned Paymos `contract.json` fixture for full 20/20 conformance verification. |
| `verifyConformance` | `boolean` | `true` | Runs built-in canonical signing, webhook, RFC 9457, and catalog self-checks even when `conformanceContractPath` is omitted. |
| `webhookToleranceSeconds` | `number` | `300` | Integer `0..86400` (allows `0` for exact-second replay window). |
| `scanPaths` | `string[]` | `[]` | Up to 32 relative file/directory paths inside `cwd` for static secret & legacy-header hygiene scanning. |
| `maxScanFiles` | `number` | `500` | Integer `1..5000`. |
| `maxScanFileBytes` | `number` | `1048576` | Integer `1..1048576` (`1 MiB` hard cap per file). |
| `verifyEnv` | `boolean` | `true` | Validates format & role/environment consistency of configured `PAYMOS_API_KEY`, `PAYMOS_API_SECRET`, `PAYMOS_WEBHOOK_SECRET`, and `PAYMOS_PREVIOUS_WEBHOOK_SECRET` when present in `context.env`. |
| `requireApiKey` | `boolean` | `false` | Require `PAYMOS_API_KEY` and `PAYMOS_API_SECRET` to be present and validly paired. |
| `requireWebhookSecret` | `boolean` | `false` | Require `PAYMOS_WEBHOOK_SECRET` to be present and valid (`whsec_*`). |
| `checkServerTime` | `boolean` | `false` | Performs unsigned, SSRF-safe `GET /v1/time` (no `Authorization` header, redirects rejected, `<= 64 KiB` body, timeout `<= 10s`). |
| `maxClockSkewSeconds` | `number` | `60` | Integer `1..300`. |
| `serverTimeTimeoutMs` | `number` | `5000` | Integer `100..10000`. |
| `manifestPath` | `string` | `undefined` | Relative output file path inside `cwd` (no `..`, no symlinks) written atomically in `prepare`. |
| `failOnReleaseNotesLeak` | `boolean` | `true` | Fails `verifyRelease` if `nextRelease.notes` contains leaked credentials or signatures. |

---

## Exported Protocol & Security Helpers

`semantic-release-paymos` also exports its zero-dependency Paymos protocol primitives for direct programmatic use in Node.js release scripts and CI tooling:

```ts
import {
  signPaymosRequest,
  verifyWebhookHttpRequest,
  verifyPaymosWebhook,
  parseStrictJsonObject,
  createProblemDetails,
  parseProblemDetails,
  redactSecrets,
  sanitizeForDisplay,
  PAYMOS_CATALOG,
} from "semantic-release-paymos";

const signed = signPaymosRequest({
  apiKey: process.env.PAYMOS_API_KEY!,
  apiSecret: process.env.PAYMOS_API_SECRET!,
  method: "POST",
  path: "/v1/invoices",
  body: JSON.stringify({ amount: "10.00", currency: "USD" }),
});
// signed.headers -> { Authorization: "HMAC-SHA256 ...", "X-Request-Timestamp": "..." }
```

### Protocol Highlights

- **Single shared API host:** `https://api.paymos.io` for both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`).
- **Canonical request signing:** `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` + `X-Request-Timestamp: {unix_seconds}`, RFC 3986 encode-before-sort queries, empty-body hash `""` (never `sha256("")`), and 6-pass path decode rejecting unsigned `/v1/time*` & `/v1/sandbox/time*`.
- **Branchless constant-time webhook verifier:** Canonical `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`), secret rotation (`secret` + `previousSecret`), fail-closed uniform `401` when primary secret is empty/invalid, and strict HTTP framing (`405` + `Allow: POST` case-sensitive `"POST"` -> `413` 1 MiB -> `415` single `"identity"` `Content-Encoding` -> `400` framing/aliases/duplicates -> `415` `Content-Type` -> `401` -> `400` strict RFC 8259 JSON envelope).
- **RFC 9457 `ProblemDetails`:** Strict `type` URI validation (`about:blank` or validated `https://...`) and secret-free `code` validation backed by `https://paymos.io/docs/errors/codes`.
- **Linear-time `O(N)` Redactor:** Monotonic-watermark ANSI/C1/control scrubber, multi-view escape decoder, scoped quote-nesting stack, and DFA Aho-Corasick explicit secret matcher.

---

## Paymos Documentation

- [Paymos Homepage](https://paymos.io/)
- [Merchant API Overview](https://paymos.io/docs/overview)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Error Codes Reference](https://paymos.io/docs/errors/codes)

---

## License

MIT © [Paymos Labs](https://paymos.io/)
