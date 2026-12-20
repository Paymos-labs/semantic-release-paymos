/**
 * Genuine `semantic-release` v21-v25 lifecycle plugin (`verifyConditions`,
 * `verifyRelease`, `prepare`) for Paymos API and webhook release gating.
 *
 * Zero runtime dependencies: uses Node 20+ native `AggregateError` and a
 * `semantic-release`-compatible error class (`semanticRelease: true`, `code`, `details`).
 * Every error message, detail, and logger line is scrubbed and redacted through
 * the Wave 52 hardened `Redactor` so secrets can never leak into CI logs.
 */

import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PACKAGE_VERSION,
  PAYMOS_API_BASE_URL,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_STABLECOINS,
  PAYMOS_WITHDRAWAL_NETWORKS,
} from "./catalog.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  isWellFormedUtf8String,
  redactAndTruncate,
  redactSecrets,
  sanitizeForDisplay,
  scrubControlChars,
} from "./redactor.js";
import {
  checkPaymosServerTime,
  DEFAULT_MAX_CLOCK_SKEW_SECONDS,
  DEFAULT_MAX_SCAN_FILES,
  DEFAULT_SERVER_TIME_TIMEOUT_MS,
  HARD_MAX_SCAN_FILES,
  MAX_CLOCK_SKEW_SECONDS,
  MAX_SCAN_FILE_BYTES,
  MAX_SCAN_PATHS,
  MAX_SERVER_TIME_TIMEOUT_MS,
  MIN_CLOCK_SKEW_SECONDS,
  resolveContainedPath,
  runPaymosConformanceSelfCheck,
  scanPathsForPaymosHygiene,
  writeContainedFileAtomic,
} from "./scanner.js";
import { normalizeApiBaseUrl, validateApiKeyFormat, validateApiKeyPair } from "./signer.js";
import { isPaymosWebhookSecretFormat } from "./webhook.js";

export interface SemanticReleaseLogger {
  log?(message: string, ...args: unknown[]): void;
  error?(message: string, ...args: unknown[]): void;
  warn?(message: string, ...args: unknown[]): void;
}

export interface SemanticReleaseNextRelease {
  readonly version?: string | undefined;
  readonly gitHead?: string | undefined;
  readonly gitTag?: string | undefined;
  readonly channel?: string | null | undefined;
  readonly notes?: string | undefined;
  readonly name?: string | undefined;
}

export interface SemanticReleaseContext {
  readonly cwd?: string | undefined;
  readonly env?: Readonly<Record<string, string | undefined>> | undefined;
  readonly logger?: SemanticReleaseLogger | undefined;
  readonly nextRelease?: SemanticReleaseNextRelease | undefined;
}

export interface PaymosPluginConfig {
  /** Paymos Merchant API base URL (locked to `https://api.paymos.io` unless `allowLoopbackHttp: true`). */
  readonly baseUrl?: string | undefined;
  /** Explicit strict-boolean `true` opt-in permitting canonical loopback `http://127.x.y.z` / `http://[::1]` for local mock tests. */
  readonly allowLoopbackHttp?: boolean | undefined;
  /** Optional relative path inside `cwd` to a pinned Paymos `contract.json` conformance fixture. */
  readonly conformanceContractPath?: string | undefined;
  /** Run Paymos conformance self-check during `verifyConditions` (default `true`). */
  readonly verifyConformance?: boolean | undefined;
  /** Webhook replay tolerance window in seconds (`0..86400`, default `300`). */
  readonly webhookToleranceSeconds?: number | undefined;
  /** Relative file/directory paths inside `cwd` to scan for accidental Paymos credentials or legacy headers. */
  readonly scanPaths?: readonly string[] | undefined;
  /** Maximum number of files inspected by `scanPaths` (`1..5000`, default `500`). */
  readonly maxScanFiles?: number | undefined;
  /** Maximum bytes per file inspected by `scanPaths` (`1..1048576`, default `1048576`). */
  readonly maxScanFileBytes?: number | undefined;
  /** Validate configured `PAYMOS_*` env vars when present in `context.env` (default `true`). */
  readonly verifyEnv?: boolean | undefined;
  /** Require `PAYMOS_API_KEY` and `PAYMOS_API_SECRET` to be present and valid in `context.env` (default `false`). */
  readonly requireApiKey?: boolean | undefined;
  /** Require `PAYMOS_WEBHOOK_SECRET` to be present and valid in `context.env` (default `false`). */
  readonly requireWebhookSecret?: boolean | undefined;
  /** Perform unsigned SSRF-safe `GET /v1/time` server-clock skew verification (default `false`). */
  readonly checkServerTime?: boolean | undefined;
  /** Maximum allowed local-vs-server clock skew in seconds (`1..300`, default `60`). */
  readonly maxClockSkewSeconds?: number | undefined;
  /** Timeout for unsigned `GET /v1/time` check in milliseconds (`100..10000`, default `5000`). */
  readonly serverTimeTimeoutMs?: number | undefined;
  /** Optional relative path inside `cwd` where `prepare` writes a deterministic JSON release manifest. */
  readonly manifestPath?: string | undefined;
  /** Fail `verifyRelease` if `nextRelease.notes` leaks credentials, HMAC headers, `v1=` signatures, or configured env secrets (default `true`). */
  readonly failOnReleaseNotesLeak?: boolean | undefined;
}

export interface NormalizedPaymosPluginConfig {
  readonly baseUrl: string;
  readonly allowLoopbackHttp: boolean;
  readonly conformanceContractPath: string | undefined;
  readonly verifyConformance: boolean;
  readonly webhookToleranceSeconds: number;
  readonly scanPaths: readonly string[];
  readonly maxScanFiles: number;
  readonly maxScanFileBytes: number;
  readonly verifyEnv: boolean;
  readonly requireApiKey: boolean;
  readonly requireWebhookSecret: boolean;
  readonly checkServerTime: boolean;
  readonly maxClockSkewSeconds: number;
  readonly serverTimeTimeoutMs: number;
  readonly manifestPath: string | undefined;
  readonly failOnReleaseNotesLeak: boolean;
}

export interface PaymosReleaseManifest {
  readonly schema: 1;
  readonly plugin: "semantic-release-paymos";
  readonly pluginVersion: typeof PACKAGE_VERSION;
  readonly version: string;
  readonly gitHead: string | null;
  readonly channel: string | null;
  readonly paymosApiBaseUrl: string;
  readonly supportedAssets: Readonly<{
    readonly stablecoins: typeof PAYMOS_STABLECOINS;
    readonly goldBacked: typeof PAYMOS_GOLD_BACKED_ASSETS;
  }>;
  readonly depositNetworks: typeof PAYMOS_DEPOSIT_NETWORKS;
  readonly withdrawalNetworks: typeof PAYMOS_WITHDRAWAL_NETWORKS;
  readonly verifiedAt: string;
}

const ALLOWED_CONFIG_KEYS: ReadonlySet<string> = new Set([
  "baseUrl",
  "allowLoopbackHttp",
  "conformanceContractPath",
  "verifyConformance",
  "webhookToleranceSeconds",
  "scanPaths",
  "maxScanFiles",
  "maxScanFileBytes",
  "verifyEnv",
  "requireApiKey",
  "requireWebhookSecret",
  "checkServerTime",
  "maxClockSkewSeconds",
  "serverTimeTimeoutMs",
  "manifestPath",
  "failOnReleaseNotesLeak",
]);

/**
 * Standard global/loader keys forwarded by `semantic-release` v21-v25 into
 * `pluginConfig` alongside plugin-specific options. All other unknown keys are
 * strictly rejected.
 */
const SEMANTIC_RELEASE_CORE_KEYS: ReadonlySet<string> = new Set([
  "branches",
  "plugins",
  "repositoryUrl",
  "tagFormat",
  "dryRun",
  "ci",
  "noCi",
  "extends",
  "debug",
  "preset",
  "presetConfig",
  "path",
]);

const PAYMOS_ENV_SECRET_KEYS = [
  "PAYMOS_API_KEY",
  "PAYMOS_API_SECRET",
  "PAYMOS_WEBHOOK_SECRET",
  "PAYMOS_PREVIOUS_WEBHOOK_SECRET",
] as const;

const GIT_HEAD_RE = /^[A-Za-z0-9._/-]{1,128}$/;

/**
 * `semantic-release`-compatible error class (zero `@semantic-release/error` runtime dep).
 * Automatically scrubs and redacts `message` and `details` via the hardened Redactor.
 */
export class PaymosSemanticReleaseError extends Error {
  override readonly name = "PaymosSemanticReleaseError";
  readonly code: string;
  readonly details: string;
  readonly semanticRelease = true as const;

  constructor(
    code: string,
    message: string,
    details = "",
    secrets?: readonly (string | null | undefined)[],
  ) {
    const safeMsg = redactAndTruncate(message, 256, secrets) || "Paymos release check failed.";
    super(safeMsg);
    this.code = /^EPAYMOS[A-Z0-9_]{1,32}$/.test(code) ? code : "EPAYMOSERROR";
    this.details = details !== "" ? redactAndTruncate(details, 512, secrets) : "";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

function collectActiveEnvSecrets(
  env: Readonly<Record<string, string | undefined>> | undefined,
): string[] {
  if (!env || typeof env !== "object") return [];
  const out: string[] = [];
  for (const key of PAYMOS_ENV_SECRET_KEYS) {
    const val = env[key];
    if (typeof val === "string" && val.length > 0) {
      out.push(val);
    }
  }
  return out;
}

function safeLog(
  logger: SemanticReleaseLogger | undefined,
  message: string,
  secrets: readonly string[],
): void {
  if (typeof logger?.log === "function") {
    logger.log(sanitizeForDisplay(message, secrets));
  }
}

function resolveContextCwd(context: SemanticReleaseContext | undefined): string {
  const rawCwd = context?.cwd;
  if (rawCwd === undefined) return process.cwd();
  if (
    typeof rawCwd !== "string" ||
    rawCwd.length === 0 ||
    containsControlChar(rawCwd) ||
    containsLoneSurrogate(rawCwd)
  ) {
    throw new PaymosSemanticReleaseError(
      "EPAYMOSCONFIG",
      "Invalid semantic-release context.cwd.",
      "context.cwd must be a non-empty valid directory path without control characters.",
    );
  }
  return rawCwd;
}

function validateAndExtractContext(
  context: unknown,
): { readonly ctx: SemanticReleaseContext; readonly cwd: string; readonly activeSecrets: string[] } {
  if (
    context !== undefined &&
    (context === null || typeof context !== "object" || Array.isArray(context))
  ) {
    throw new AggregateError(
      [
        new PaymosSemanticReleaseError(
          "EPAYMOSCONFIG",
          "Invalid semantic-release context.",
          "semantic-release context must be a plain object when provided.",
        ),
      ],
      "Paymos semantic-release context validation failed.",
    );
  }
  const ctx = (context ?? {}) as SemanticReleaseContext;
  const activeSecrets = collectActiveEnvSecrets(ctx.env);
  let cwd: string;
  try {
    cwd = resolveContextCwd(ctx);
  } catch (err) {
    const wrapped =
      err instanceof PaymosSemanticReleaseError
        ? err
        : new PaymosSemanticReleaseError(
            "EPAYMOSCONFIG",
            "Invalid semantic-release context.cwd.",
            err instanceof Error ? err.message : "Invalid working directory.",
            activeSecrets,
          );
    throw new AggregateError([wrapped], "Paymos semantic-release context validation failed.");
  }
  return { ctx, cwd, activeSecrets };
}

function safePublicApiKeyLabel(apiKey: string): string {
  if (apiKey.startsWith("pk_live_")) return "pk_live_****";
  if (apiKey.startsWith("pk_test_")) return "pk_test_****";
  if (apiKey.startsWith("rk_live_")) return "rk_live_****";
  if (apiKey.startsWith("rk_test_")) return "rk_test_****";
  return "(unrecognized prefix)";
}

/**
 * Strictly validates `pluginConfig`, rejecting unknown keys, invalid types,
 * out-of-range numeric bounds, unallowlisted `baseUrl`, and paths escaping `cwd`.
 */
export function validatePluginConfig(
  pluginConfig: unknown,
  cwd: string,
  secrets?: readonly string[],
): { readonly config: NormalizedPaymosPluginConfig | null; readonly errors: PaymosSemanticReleaseError[] } {
  const errors: PaymosSemanticReleaseError[] = [];

  if (pluginConfig !== undefined) {
    if (pluginConfig === null || typeof pluginConfig !== "object" || Array.isArray(pluginConfig)) {
      errors.push(
        new PaymosSemanticReleaseError(
          "EPAYMOSCONFIG",
          "Plugin configuration must be a plain object.",
          "Pass a plain configuration object (or omit it) in your semantic-release plugins array.",
          secrets,
        ),
      );
      return { config: null, errors };
    }
    const proto = Object.getPrototypeOf(pluginConfig);
    if (proto !== Object.prototype && proto !== null) {
      errors.push(
        new PaymosSemanticReleaseError(
          "EPAYMOSCONFIG",
          "Plugin configuration must be a plain object.",
          "Class instances and custom prototypes are rejected for pluginConfig.",
          secrets,
        ),
      );
      return { config: null, errors };
    }
  }

  const raw = (pluginConfig ?? {}) as Record<string, unknown>;

  for (const key of Object.keys(raw)) {
    if (!ALLOWED_CONFIG_KEYS.has(key) && !SEMANTIC_RELEASE_CORE_KEYS.has(key)) {
      const safeKey = redactAndTruncate(key, 64, secrets);
      errors.push(
        new PaymosSemanticReleaseError(
          "EPAYMOSCONFIG",
          `Unknown plugin configuration option "${safeKey}".`,
          "Remove unrecognized keys from the semantic-release-paymos configuration.",
          secrets,
        ),
      );
    }
  }

  // Strict boolean validator helper
  const parseBoolean = (key: string, defaultVal: boolean): boolean => {
    const val = raw[key];
    if (val === undefined) return defaultVal;
    if (typeof val !== "boolean") {
      errors.push(
        new PaymosSemanticReleaseError(
          "EPAYMOSCONFIG",
          `Configuration option "${key}" must be a boolean.`,
          `Expected true or false for "${key}".`,
          secrets,
        ),
      );
      return defaultVal;
    }
    return val;
  };

  // Strict integer range helper
  const parseIntRange = (key: string, defaultVal: number, min: number, max: number): number => {
    const val = raw[key];
    if (val === undefined) return defaultVal;
    if (typeof val !== "number" || !Number.isSafeInteger(val) || val < min || val > max) {
      errors.push(
        new PaymosSemanticReleaseError(
          "EPAYMOSCONFIG",
          `Configuration option "${key}" must be an integer between ${min} and ${max}.`,
          `Received an out-of-range or non-integer value for "${key}".`,
          secrets,
        ),
      );
      return defaultVal;
    }
    return val;
  };

  const allowLoopbackHttp = parseBoolean("allowLoopbackHttp", false);
  const verifyConformance = parseBoolean("verifyConformance", true);
  const verifyEnv = parseBoolean("verifyEnv", true);
  const requireApiKey = parseBoolean("requireApiKey", false);
  const requireWebhookSecret = parseBoolean("requireWebhookSecret", false);
  const checkServerTime = parseBoolean("checkServerTime", false);
  const failOnReleaseNotesLeak = parseBoolean("failOnReleaseNotesLeak", true);

  const webhookToleranceSeconds = parseIntRange(
    "webhookToleranceSeconds",
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
  );
  const maxScanFiles = parseIntRange(
    "maxScanFiles",
    DEFAULT_MAX_SCAN_FILES,
    1,
    HARD_MAX_SCAN_FILES,
  );
  const maxScanFileBytes = parseIntRange(
    "maxScanFileBytes",
    MAX_SCAN_FILE_BYTES,
    1,
    MAX_SCAN_FILE_BYTES,
  );
  const maxClockSkewSeconds = parseIntRange(
    "maxClockSkewSeconds",
    DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    MIN_CLOCK_SKEW_SECONDS,
    MAX_CLOCK_SKEW_SECONDS,
  );
  const serverTimeTimeoutMs = parseIntRange(
    "serverTimeTimeoutMs",
    DEFAULT_SERVER_TIME_TIMEOUT_MS,
    100,
    MAX_SERVER_TIME_TIMEOUT_MS,
  );

  // baseUrl
  let normalizedBaseUrl: string = PAYMOS_API_BASE_URL;
  if (raw.baseUrl !== undefined) {
    if (typeof raw.baseUrl !== "string") {
      errors.push(
        new PaymosSemanticReleaseError(
          "EPAYMOSCONFIG",
          'Configuration option "baseUrl" must be a string.',
          `API baseUrl must be strictly ${PAYMOS_API_BASE_URL} (or canonical loopback when allowLoopbackHttp === true).`,
          secrets,
        ),
      );
    } else {
      try {
        normalizedBaseUrl = normalizeApiBaseUrl(raw.baseUrl, { allowLoopbackHttp });
      } catch (err) {
        errors.push(
          new PaymosSemanticReleaseError(
            "EPAYMOSCONFIG",
            'Configuration option "baseUrl" failed strict Paymos host validation.',
            err instanceof Error ? err.message : `Must be ${PAYMOS_API_BASE_URL}.`,
            secrets,
          ),
        );
      }
    }
  }

  // conformanceContractPath (bounded inside cwd, no symlink escape)
  let conformanceContractPath: string | undefined;
  if (raw.conformanceContractPath !== undefined) {
    if (typeof raw.conformanceContractPath !== "string" || raw.conformanceContractPath.length === 0) {
      errors.push(
        new PaymosSemanticReleaseError(
          "EPAYMOSCONFIG",
          'Configuration option "conformanceContractPath" must be a non-empty relative path string.',
          "Provide a relative path inside the repository directory.",
          secrets,
        ),
      );
    } else {
      try {
        const checked = resolveContainedPath(cwd, raw.conformanceContractPath, { allowRoot: false });
        conformanceContractPath = checked.relativePosix;
      } catch (err) {
        errors.push(
          new PaymosSemanticReleaseError(
            "EPAYMOSCONFIG",
            'Configuration option "conformanceContractPath" is invalid or escapes cwd.',
            err instanceof Error ? err.message : "Path must stay inside cwd without symlinks.",
            secrets,
          ),
        );
      }
    }
  }

  // manifestPath (bounded inside cwd, no symlink escape)
  let manifestPath: string | undefined;
  if (raw.manifestPath !== undefined) {
    if (typeof raw.manifestPath !== "string" || raw.manifestPath.length === 0) {
      errors.push(
        new PaymosSemanticReleaseError(
          "EPAYMOSCONFIG",
          'Configuration option "manifestPath" must be a non-empty relative path string.',
          "Provide a relative output file path inside the repository directory.",
          secrets,
        ),
      );
    } else {
      try {
        const checked = resolveContainedPath(cwd, raw.manifestPath, { allowRoot: false });
        manifestPath = checked.relativePosix;
      } catch (err) {
        errors.push(
          new PaymosSemanticReleaseError(
            "EPAYMOSCONFIG",
            'Configuration option "manifestPath" is invalid or escapes cwd.',
            err instanceof Error ? err.message : "Path must stay inside cwd without symlinks.",
            secrets,
          ),
        );
      }
    }
  }

  // scanPaths (array of <= 32 relative paths bounded inside cwd)
  const normalizedScanPaths: string[] = [];
  if (raw.scanPaths !== undefined) {
    if (!Array.isArray(raw.scanPaths) || raw.scanPaths.length > MAX_SCAN_PATHS) {
      errors.push(
        new PaymosSemanticReleaseError(
          "EPAYMOSCONFIG",
          `Configuration option "scanPaths" must be an array of at most ${MAX_SCAN_PATHS} relative paths.`,
          "Specify relative file or directory paths inside the repository directory.",
          secrets,
        ),
      );
    } else {
      for (const item of raw.scanPaths) {
        if (typeof item !== "string" || item.length === 0) {
          errors.push(
            new PaymosSemanticReleaseError(
              "EPAYMOSCONFIG",
              'Each entry in "scanPaths" must be a non-empty relative path string.',
              "Remove empty or non-string entries from scanPaths.",
              secrets,
            ),
          );
          continue;
        }
        try {
          const checked = resolveContainedPath(cwd, item, { allowRoot: true });
          normalizedScanPaths.push(checked.relativePosix || ".");
        } catch (err) {
          errors.push(
            new PaymosSemanticReleaseError(
              "EPAYMOSCONFIG",
              'An entry in "scanPaths" is invalid or escapes cwd.',
              err instanceof Error ? err.message : "Scan paths must remain inside cwd without symlinks.",
              secrets,
            ),
          );
        }
      }
    }
  }

  if (errors.length > 0) {
    return { config: null, errors };
  }

  return {
    config: Object.freeze({
      baseUrl: normalizedBaseUrl,
      allowLoopbackHttp,
      conformanceContractPath,
      verifyConformance,
      webhookToleranceSeconds,
      scanPaths: Object.freeze(normalizedScanPaths),
      maxScanFiles,
      maxScanFileBytes,
      verifyEnv,
      requireApiKey,
      requireWebhookSecret,
      checkServerTime,
      maxClockSkewSeconds,
      serverTimeTimeoutMs,
      manifestPath,
      failOnReleaseNotesLeak,
    }),
    errors: [],
  };
}

function validatePaymosEnvironment(
  env: Readonly<Record<string, string | undefined>> | undefined,
  config: NormalizedPaymosPluginConfig,
  secrets: readonly string[],
): PaymosSemanticReleaseError[] {
  const errors: PaymosSemanticReleaseError[] = [];
  const source = env ?? {};

  const apiKey = source.PAYMOS_API_KEY;
  const apiSecret = source.PAYMOS_API_SECRET;
  const webhookSecret = source.PAYMOS_WEBHOOK_SECRET;
  const prevWebhookSecret = source.PAYMOS_PREVIOUS_WEBHOOK_SECRET;

  const hasApiKey = apiKey !== undefined && apiKey !== "";
  const hasApiSecret = apiSecret !== undefined && apiSecret !== "";
  const hasWebhookSecret = webhookSecret !== undefined && webhookSecret !== "";
  const hasPrevWebhookSecret = prevWebhookSecret !== undefined && prevWebhookSecret !== "";

  if (config.requireApiKey) {
    if (!hasApiKey) {
      errors.push(
        new PaymosSemanticReleaseError(
          "EPAYMOSENV",
          "Missing required environment variable PAYMOS_API_KEY.",
          "Configure a canonical Paymos API key (pk_live_*, pk_test_*, rk_live_*, or rk_test_*).",
          secrets,
        ),
      );
    }
    if (!hasApiSecret) {
      errors.push(
        new PaymosSemanticReleaseError(
          "EPAYMOSENV",
          "Missing required environment variable PAYMOS_API_SECRET.",
          "Configure a matching Paymos API signing secret (sk_live_*, sk_test_*, rs_live_*, or rs_test_*).",
          secrets,
        ),
      );
    }
  }

  if (config.verifyEnv || config.requireApiKey) {
    if (hasApiKey && hasApiSecret) {
      try {
        validateApiKeyPair(apiKey, apiSecret);
      } catch (err) {
        errors.push(
          new PaymosSemanticReleaseError(
            "EPAYMOSENV",
            `Invalid PAYMOS_API_KEY (${safePublicApiKeyLabel(apiKey)}) / PAYMOS_API_SECRET pairing.`,
            err instanceof Error ? err.message : "API key and secret format or environment mismatch.",
            secrets,
          ),
        );
      }
    } else if (hasApiKey) {
      try {
        validateApiKeyFormat(apiKey);
      } catch (err) {
        errors.push(
          new PaymosSemanticReleaseError(
            "EPAYMOSENV",
            `Invalid PAYMOS_API_KEY format (${safePublicApiKeyLabel(apiKey)}).`,
            err instanceof Error ? err.message : "API key must use pk_live_*, pk_test_*, rk_live_*, or rk_test_*.",
            secrets,
          ),
        );
      }
    } else if (hasApiSecret) {
      errors.push(
        new PaymosSemanticReleaseError(
          "EPAYMOSENV",
          "PAYMOS_API_SECRET is configured without PAYMOS_API_KEY.",
          "Provide both PAYMOS_API_KEY and PAYMOS_API_SECRET from the same environment.",
          secrets,
        ),
      );
    }
  }

  if (config.requireWebhookSecret && !hasWebhookSecret) {
    errors.push(
      new PaymosSemanticReleaseError(
        "EPAYMOSENV",
        "Missing required environment variable PAYMOS_WEBHOOK_SECRET.",
        "Configure a canonical Paymos webhook signing secret (whsec_*).",
        secrets,
      ),
    );
  }

  if (config.verifyEnv || config.requireWebhookSecret) {
    if (hasWebhookSecret && !isPaymosWebhookSecretFormat(webhookSecret)) {
      errors.push(
        new PaymosSemanticReleaseError(
          "EPAYMOSENV",
          "Invalid PAYMOS_WEBHOOK_SECRET format.",
          "PAYMOS_WEBHOOK_SECRET must match canonical lowercase whsec_<printable-ascii> with non-empty secret material.",
          secrets,
        ),
      );
    }

    if (hasPrevWebhookSecret) {
      if (!hasWebhookSecret || !isPaymosWebhookSecretFormat(webhookSecret)) {
        errors.push(
          new PaymosSemanticReleaseError(
            "EPAYMOSENV",
            "PAYMOS_PREVIOUS_WEBHOOK_SECRET requires a valid primary PAYMOS_WEBHOOK_SECRET.",
            "Fail-closed rotation policy forbids configuring a previous webhook secret without a valid primary secret.",
            secrets,
          ),
        );
      }
      if (!isPaymosWebhookSecretFormat(prevWebhookSecret)) {
        errors.push(
          new PaymosSemanticReleaseError(
            "EPAYMOSENV",
            "Invalid PAYMOS_PREVIOUS_WEBHOOK_SECRET format.",
            "PAYMOS_PREVIOUS_WEBHOOK_SECRET must match canonical lowercase whsec_<printable-ascii> with non-empty secret material.",
            secrets,
          ),
        );
      }
    }
  }

  return errors;
}

/**
 * `semantic-release` `verifyConditions` lifecycle hook.
 *
 * Validates plugin config, Paymos env vars (without ever logging secrets),
 * scans configured paths for leaked credentials/legacy headers, runs 20/20
 * conformance self-checks, and optionally checks unsigned `GET /v1/time` skew.
 */
export async function verifyConditions(
  pluginConfig: PaymosPluginConfig | undefined,
  context: SemanticReleaseContext = {},
): Promise<void> {
  const { ctx, cwd, activeSecrets } = validateAndExtractContext(context);

  const { config, errors: configErrors } = validatePluginConfig(pluginConfig, cwd, activeSecrets);
  if (!config || configErrors.length > 0) {
    throw new AggregateError(configErrors, "Paymos semantic-release configuration validation failed.");
  }

  const collectedErrors: PaymosSemanticReleaseError[] = [];

  // 1. Environment credential format & role/environment consistency check
  collectedErrors.push(...validatePaymosEnvironment(ctx.env, config, activeSecrets));

  // 2. Bounded symlink-safe static secret-hygiene & legacy-header scan
  if (config.scanPaths.length > 0) {
    const scanResult = scanPathsForPaymosHygiene({
      cwd,
      scanPaths: config.scanPaths,
      maxFiles: config.maxScanFiles,
      maxFileBytes: config.maxScanFileBytes,
      explicitSecrets: activeSecrets,
    });
    if (!scanResult.ok) {
      for (const finding of scanResult.findings) {
        collectedErrors.push(
          new PaymosSemanticReleaseError(
            finding.category === "forbidden_legacy_header" ? "EPAYMOSHEADER" : "EPAYMOSLEAK",
            finding.message,
            `Category: ${finding.category}; location: ${finding.file}${finding.line > 0 ? `:${finding.line}` : ""}.`,
            activeSecrets,
          ),
        );
      }
    } else {
      safeLog(
        ctx.logger,
        `Paymos static hygiene scan passed (${scanResult.filesScanned} file(s) scanned).`,
        activeSecrets,
      );
    }
  }

  // 3. Conformance vector self-check (20/20 contract.json or built-in)
  if (config.verifyConformance || config.conformanceContractPath !== undefined) {
    const conformance = runPaymosConformanceSelfCheck({
      cwd,
      conformanceContractPath: config.conformanceContractPath,
    });
    if (!conformance.ok) {
      for (const failure of conformance.failures) {
        collectedErrors.push(
          new PaymosSemanticReleaseError(
            "EPAYMOSCONFORMANCE",
            failure,
            `Paymos conformance check (${conformance.mode}) failed after checking ${conformance.vectorsChecked} vector(s).`,
            activeSecrets,
          ),
        );
      }
    } else {
      safeLog(
        ctx.logger,
        `Paymos conformance self-check passed (${conformance.vectorsChecked} vector(s), mode=${conformance.mode}).`,
        activeSecrets,
      );
    }
  }

  // 4. Optional unsigned SSRF-safe GET /v1/time clock skew check
  if (config.checkServerTime) {
    const timeRes = await checkPaymosServerTime({
      baseUrl: config.baseUrl,
      allowLoopbackHttp: config.allowLoopbackHttp,
      maxClockSkewSeconds: config.maxClockSkewSeconds,
      timeoutMs: config.serverTimeTimeoutMs,
    });
    if (!timeRes.ok) {
      collectedErrors.push(
        new PaymosSemanticReleaseError(
          "EPAYMOSCLOCK",
          timeRes.message,
          `Paymos server-time check failed (${timeRes.reason}).`,
          activeSecrets,
        ),
      );
    } else {
      safeLog(
        ctx.logger,
        `Paymos server clock verified (skew ${timeRes.skewSeconds}s <= ${config.maxClockSkewSeconds}s).`,
        activeSecrets,
      );
    }
  }

  if (collectedErrors.length > 0) {
    throw new AggregateError(
      collectedErrors,
      `Paymos release verification failed with ${collectedErrors.length} error(s).`,
    );
  }
}

function validateSafeReleaseString(
  label: string,
  value: unknown,
  maxLength: number,
  activeSecrets: readonly string[],
): PaymosSemanticReleaseError | null {
  if (typeof value !== "string" || value.length === 0 || value.length > maxLength) {
    return new PaymosSemanticReleaseError(
      "EPAYMOSRELEASE",
      `Invalid ${label} in semantic-release context.`,
      `${label} must be a non-empty string up to ${maxLength} characters.`,
      activeSecrets,
    );
  }
  if (
    !isWellFormedUtf8String(value) ||
    containsControlChar(value) ||
    containsAnchoredSecretPrefix(value) ||
    redactSecrets(value, activeSecrets) !== value
  ) {
    return new PaymosSemanticReleaseError(
      "EPAYMOSRELEASE",
      `${label} failed Paymos safety and secret redaction checks.`,
      `${label} must not contain control characters, lone surrogates, or credential material.`,
      activeSecrets,
    );
  }
  return null;
}

/**
 * `semantic-release` `verifyRelease` lifecycle hook.
 *
 * Validates `context.nextRelease.version` and scans `context.nextRelease.notes`
 * (and optional release tags/names) with the hardened Redactor, failing the release
 * if any Paymos credential, webhook secret, HMAC header, `v1=` signature, or
 * configured env secret would be leaked into public release notes.
 */
export async function verifyRelease(
  pluginConfig: PaymosPluginConfig | undefined,
  context: SemanticReleaseContext = {},
): Promise<void> {
  const { ctx, cwd, activeSecrets } = validateAndExtractContext(context);

  const { config, errors: configErrors } = validatePluginConfig(pluginConfig, cwd, activeSecrets);
  if (!config || configErrors.length > 0) {
    throw new AggregateError(configErrors, "Paymos semantic-release configuration validation failed.");
  }

  const errors: PaymosSemanticReleaseError[] = [];
  const nextRelease = ctx.nextRelease;
  if (!nextRelease || typeof nextRelease !== "object") {
    errors.push(
      new PaymosSemanticReleaseError(
        "EPAYMOSRELEASE",
        "Missing nextRelease metadata in semantic-release verifyRelease context.",
        "Ensure semantic-release invokes verifyRelease after analyzeCommits and generateNotes.",
        activeSecrets,
      ),
    );
    throw new AggregateError(errors, "Paymos release metadata verification failed.");
  }

  const versionErr = validateSafeReleaseString(
    "nextRelease.version",
    nextRelease.version,
    128,
    activeSecrets,
  );
  if (versionErr !== null) errors.push(versionErr);

  if (nextRelease.gitTag !== undefined) {
    const tagErr = validateSafeReleaseString(
      "nextRelease.gitTag",
      nextRelease.gitTag,
      128,
      activeSecrets,
    );
    if (tagErr !== null) errors.push(tagErr);
  }

  if (nextRelease.name !== undefined) {
    const nameErr = validateSafeReleaseString(
      "nextRelease.name",
      nextRelease.name,
      256,
      activeSecrets,
    );
    if (nameErr !== null) errors.push(nameErr);
  }

  if (config.failOnReleaseNotesLeak && nextRelease.notes !== undefined) {
    if (typeof nextRelease.notes !== "string" || containsLoneSurrogate(nextRelease.notes)) {
      errors.push(
        new PaymosSemanticReleaseError(
          "EPAYMOSNOTES",
          "nextRelease.notes must be a well-formed UTF-8 string.",
          "Release notes contain invalid types or unpaired UTF-16 surrogates.",
          activeSecrets,
        ),
      );
    } else if (nextRelease.notes.length > 0) {
      const redactedNotes = redactSecrets(nextRelease.notes, activeSecrets);
      if (
        redactedNotes !== nextRelease.notes ||
        sanitizeForDisplay(nextRelease.notes, activeSecrets) !==
          scrubControlChars(nextRelease.notes).trim()
      ) {
        errors.push(
          new PaymosSemanticReleaseError(
            "EPAYMOSNOTES",
            "Release notes leak a Paymos credential, webhook secret, HMAC header, or configured secret.",
            "Remove sensitive credentials or signatures from commits/release notes before publishing.",
            activeSecrets,
          ),
        );
      }
    }
  }

  if (errors.length > 0) {
    throw new AggregateError(
      errors,
      `Paymos verifyRelease failed with ${errors.length} error(s).`,
    );
  }

  safeLog(
    ctx.logger,
    `Paymos verifyRelease passed for version ${nextRelease.version ?? "(unknown)"}.`,
    activeSecrets,
  );
}

/**
 * `semantic-release` `prepare` lifecycle hook.
 *
 * When `manifestPath` is configured (strictly inside `cwd`, no symlink escape,
 * no `..`), writes a deterministic JSON release metadata manifest atomically
 * and fails closed before touching disk if any serialized field fails redaction.
 */
export async function prepare(
  pluginConfig: PaymosPluginConfig | undefined,
  context: SemanticReleaseContext = {},
): Promise<void> {
  const { ctx, cwd, activeSecrets } = validateAndExtractContext(context);

  const { config, errors: configErrors } = validatePluginConfig(pluginConfig, cwd, activeSecrets);
  if (!config || configErrors.length > 0) {
    throw new AggregateError(configErrors, "Paymos semantic-release configuration validation failed.");
  }

  if (config.manifestPath === undefined) {
    safeLog(
      ctx.logger,
      "Paymos prepare skipped: manifestPath is not configured.",
      activeSecrets,
    );
    return;
  }

  const nextRelease = ctx.nextRelease;
  const versionErr = validateSafeReleaseString(
    "nextRelease.version",
    nextRelease?.version,
    128,
    activeSecrets,
  );
  if (versionErr !== null) {
    throw new AggregateError([versionErr], "Paymos prepare failed due to invalid release version.");
  }
  const version = nextRelease!.version!;

  let gitHead: string | null = null;
  if (nextRelease?.gitHead !== undefined && nextRelease.gitHead !== "") {
    if (
      typeof nextRelease.gitHead !== "string" ||
      !GIT_HEAD_RE.test(nextRelease.gitHead) ||
      containsAnchoredSecretPrefix(nextRelease.gitHead) ||
      redactSecrets(nextRelease.gitHead, activeSecrets) !== nextRelease.gitHead
    ) {
      throw new AggregateError(
        [
          new PaymosSemanticReleaseError(
            "EPAYMOSMANIFEST",
            "nextRelease.gitHead failed Paymos manifest safety validation.",
            "gitHead must be a safe ASCII commit SHA or ref without credentials.",
            activeSecrets,
          ),
        ],
        "Paymos prepare failed due to unsafe gitHead.",
      );
    }
    gitHead = nextRelease.gitHead;
  }

  let channel: string | null = null;
  if (nextRelease?.channel !== undefined && nextRelease.channel !== null && nextRelease.channel !== "") {
    const chanErr = validateSafeReleaseString(
      "nextRelease.channel",
      nextRelease.channel,
      128,
      activeSecrets,
    );
    if (chanErr !== null) {
      throw new AggregateError([chanErr], "Paymos prepare failed due to invalid release channel.");
    }
    channel = nextRelease.channel;
  }

  const manifest: PaymosReleaseManifest = Object.freeze({
    schema: 1,
    plugin: "semantic-release-paymos",
    pluginVersion: PACKAGE_VERSION,
    version,
    gitHead,
    channel,
    paymosApiBaseUrl: config.baseUrl,
    supportedAssets: Object.freeze({
      stablecoins: PAYMOS_STABLECOINS,
      goldBacked: PAYMOS_GOLD_BACKED_ASSETS,
    }),
    depositNetworks: PAYMOS_DEPOSIT_NETWORKS,
    withdrawalNetworks: PAYMOS_WITHDRAWAL_NETWORKS,
    verifiedAt: new Date().toISOString(),
  });

  const serialized = `${JSON.stringify(manifest, null, 2)}\n`;

  // Fail closed BEFORE writing anything to disk if any serialized field fails redaction.
  if (redactSecrets(serialized, activeSecrets) !== serialized) {
    throw new AggregateError(
      [
        new PaymosSemanticReleaseError(
          "EPAYMOSMANIFEST",
          "Refusing to write release manifest: serialized output failed secret redaction gate.",
          "Inspect release version, channel, gitHead, and environment configuration.",
          activeSecrets,
        ),
      ],
      "Paymos prepare failed closed on manifest redaction check.",
    );
  }

  try {
    const written = writeContainedFileAtomic(cwd, config.manifestPath, serialized);
    safeLog(
      ctx.logger,
      `Paymos release manifest written atomically to ${written.relativePosix}.`,
      activeSecrets,
    );
  } catch (err) {
    throw new AggregateError(
      [
        new PaymosSemanticReleaseError(
          "EPAYMOSMANIFEST",
          "Failed to write Paymos release manifest safely inside cwd.",
          err instanceof Error ? err.message : "Atomic contained file write failed.",
          activeSecrets,
        ),
      ],
      "Paymos prepare failed while writing release manifest.",
    );
  }
}
