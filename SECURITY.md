# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Security Architecture

`semantic-release-paymos` is designed as a fail-closed release gate with zero third-party runtime dependencies:

- **Zero secret leakage in CI logs or errors:** Every `PaymosSemanticReleaseError` message, detail string, and logger output passes through the strictly linear-time `O(N)` redactor and ANSI/C1 control scrubber before reaching stdout or `semantic-release`.
- **Symlink-safe workspace containment:** `conformanceContractPath`, `scanPaths`, and `manifestPath` are strictly bounded inside `context.cwd` with `lstat`/`realpath` verification on every path segment and atomic `O_EXCL` temp-file writes for release manifests.
- **SSRF-hardened server-time check:** Optional `GET /v1/time` checks are strictly locked to `https://api.paymos.io` (unless explicit boolean `allowLoopbackHttp: true` is set for local mock tests), validate every resolved IP against public global unicast ranges, pin the validated IP to prevent DNS rebinding, refuse all redirects, cap body reads at `64 KiB`, and enforce timeouts `<= 10s`.
- **Constant-time cryptography:** Webhook signature verification uses branchless `crypto.timingSafeEqual` across all `(secret, v1)` pairs with a non-prefixed constant-work dummy HMAC key and uniform `401` responses.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io** (do not open public GitHub issues for undisclosed vulnerabilities). Include reproduction steps, affected version, and impact details.

For general integration documentation, see [https://paymos.io/docs/webhooks/verify](https://paymos.io/docs/webhooks/verify) and [https://paymos.io/docs/overview](https://paymos.io/docs/overview).
