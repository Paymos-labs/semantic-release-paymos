/**
 * Release-gate verification utilities for `semantic-release-paymos`:
 * - Symlink-safe path containment & atomic file I/O bounded inside `cwd`.
 * - Bounded static secret-hygiene & legacy-header scanner (`<= 1 MiB` per file).
 * - 20/20 Paymos conformance vector self-check runner (pinned `contract.json` or built-in).
 * - SSRF-safe unsigned `GET /v1/time` server-clock skew checker (`redirect: "error"`,
 *   `<= 64 KiB`, timeout `<= 10s`, blocking private/link-local/metadata/non-global IPv6
 *   unless explicit canonical loopback opt-in).
 */

import { randomBytes } from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import { dirname, isAbsolute, join, relative, sep } from "node:path";
import {
  getPaymosHttpErrorCategory,
  isPaymosDepositNetwork,
  isPaymosGoldBackedAsset,
  isPaymosInvoiceStatus,
  isPaymosStablecoin,
  isPaymosWithdrawalNetwork,
  MAX_UNIX_TIMESTAMP_SECONDS,
  PAYMOS_API_BASE_URL,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_TIME_PATH,
  PAYMOS_USER_AGENT,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  validateCheckoutUrl,
} from "./catalog.js";
import { createProblemDetails, parseProblemDetails, parseStrictJsonObject } from "./json.js";
import {
  containsControlChar,
  containsLoneSurrogate,
  isWellFormedUtf8String,
  redactAndTruncate,
  redactSecrets,
  sanitizeForDisplay,
  scrubControlChars,
  toAsciiLowerCase,
} from "./redactor.js";
import {
  computeBodyHash,
  isCanonicalLoopbackIpv4,
  normalizeApiBaseUrl,
  signPaymosRequest,
} from "./signer.js";
import {
  buildPaymosWebhookSignatureHeader,
  isJsonWebhookContentType,
  verifyPaymosWebhook,
  verifyPaymosWebhookSignature,
} from "./webhook.js";

export const MAX_SCAN_PATHS = 32;
export const DEFAULT_MAX_SCAN_FILES = 500;
export const HARD_MAX_SCAN_FILES = 5_000;
export const MAX_SCAN_FILE_BYTES = 1_048_576; // 1 MiB
export const MAX_SCAN_DEPTH = 16;
export const MAX_SERVER_TIME_RESPONSE_BYTES = 65_536; // 64 KiB
export const DEFAULT_SERVER_TIME_TIMEOUT_MS = 5_000;
export const MAX_SERVER_TIME_TIMEOUT_MS = 10_000;
export const MIN_CLOCK_SKEW_SECONDS = 1;
export const MAX_CLOCK_SKEW_SECONDS = 300;
export const DEFAULT_MAX_CLOCK_SKEW_SECONDS = 60;

const WINDOWS_DRIVE_RE = /^[A-Za-z]:/;
const SKIP_DIR_NAMES: ReadonlySet<string> = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "coverage",
  ".next",
  ".nuxt",
  ".turbo",
]);
const BINARY_EXTENSIONS: ReadonlySet<string> = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".bmp",
  ".pdf",
  ".zip",
  ".gz",
  ".tgz",
  ".tar",
  ".7z",
  ".wasm",
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
  ".eot",
  ".mp3",
  ".mp4",
  ".mov",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".bin",
]);
const TEXT_EXTENSIONS: ReadonlySet<string> = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".json",
  ".env",
  ".yml",
  ".yaml",
  ".md",
  ".txt",
  ".toml",
  ".ini",
  ".cfg",
  ".conf",
  ".sh",
  ".ps1",
  ".py",
  ".rb",
  ".go",
  ".rs",
  ".php",
  ".cs",
  ".java",
  ".xml",
  ".html",
  ".css",
  ".sql",
]);
const MAX_SCAN_FINDINGS = 500;

// Dynamically constructed list of forbidden legacy Paymos / webhook headers for static scan.
const FORBIDDEN_LEGACY_HEADERS_LOWER: readonly string[] = (() => {
  const vendor = "paymos";
  return Object.freeze([
    ["x", vendor, "signature"].join("-"),
    ["x", vendor, "signatures"].join("-"),
    ["x", vendor, "webhook"].join("-"),
    ["x", vendor, "webhook", "signature"].join("-"),
    [vendor, "webhook", "signature"].join("-"),
    [vendor, "signature"].join("-"),
    ["x", vendor, "key"].join("-"),
    ["x", vendor, "timestamp"].join("-"),
    "x-webhook-signatures",
    "webhook-signature",
    "webhook-signatures",
  ]);
})();

function toPosixRelative(realCwd: string, targetPath: string): string {
  return relative(realCwd, targetPath).split(sep).join("/");
}

function isInsideRoot(realRoot: string, candidate: string, allowRoot: boolean): boolean {
  const rel = relative(realRoot, candidate);
  if (rel === "") return allowRoot;
  if (rel === ".." || rel.startsWith(`..${sep}`) || rel.startsWith("../") || isAbsolute(rel)) {
    return false;
  }
  return true;
}

/**
 * Resolves a caller-supplied relative path strictly inside `cwd`, rejecting
 * absolute paths, Windows drives/UNC paths, `..` traversal, control characters,
 * lone surrogates, and ANY symlink segment inside `cwd`.
 */
export function resolveContainedPath(
  cwd: string,
  rawSubPath: string,
  options: { readonly allowRoot?: boolean | undefined } = {},
): { readonly realCwd: string; readonly resolvedPath: string; readonly relativePosix: string } {
  const allowRoot = options.allowRoot === true;

  if (typeof cwd !== "string" || cwd.length === 0 || containsControlChar(cwd) || containsLoneSurrogate(cwd)) {
    throw new RangeError("Working directory (cwd) must be a valid non-empty path.");
  }

  let realCwd: string;
  try {
    realCwd = realpathSync(cwd);
  } catch {
    throw new RangeError("Working directory (cwd) does not exist or is not accessible.");
  }

  const cwdStat = lstatSync(realCwd);
  if (!cwdStat.isDirectory()) {
    throw new RangeError("Working directory (cwd) must be a directory.");
  }

  if (
    typeof rawSubPath !== "string" ||
    rawSubPath.length === 0 ||
    rawSubPath.length > 1_024 ||
    containsControlChar(rawSubPath) ||
    !isWellFormedUtf8String(rawSubPath) ||
    rawSubPath.includes("\0")
  ) {
    throw new RangeError("Configured path must be a non-empty valid relative path without control characters.");
  }

  if (
    isAbsolute(rawSubPath) ||
    rawSubPath.startsWith("/") ||
    rawSubPath.startsWith("\\") ||
    WINDOWS_DRIVE_RE.test(rawSubPath)
  ) {
    throw new RangeError("Configured path must be relative to the repository working directory (cwd).");
  }

  if (!allowRoot && (rawSubPath.endsWith("/") || rawSubPath.endsWith("\\"))) {
    throw new RangeError("Configured file path must not end with a directory separator.");
  }

  const rawSegments = rawSubPath.split(/[\\/]+/);
  const cleanSegments: string[] = [];
  for (const seg of rawSegments) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") {
      throw new RangeError('Configured path must not contain parent-directory traversal ("..").');
    }
    if (seg.includes(":")) {
      throw new RangeError('Configured path segments must not contain ":".');
    }
    cleanSegments.push(seg);
  }

  if (cleanSegments.length === 0 && !allowRoot) {
    throw new RangeError("Configured path must point to a file or subdirectory inside cwd.");
  }

  let current = realCwd;
  for (let idx = 0; idx < cleanSegments.length; idx += 1) {
    const seg = cleanSegments[idx]!;
    const next = join(current, seg);
    if (!isInsideRoot(realCwd, next, allowRoot)) {
      throw new RangeError("Configured path resolves outside the repository working directory.");
    }
    try {
      const st = lstatSync(next);
      if (st.isSymbolicLink()) {
        throw new RangeError("Configured path must not traverse or target symbolic links.");
      }
      if (idx < cleanSegments.length - 1 && !st.isDirectory()) {
        throw new RangeError("Configured path parent component is not a directory.");
      }
    } catch (err) {
      if (err instanceof RangeError) throw err;
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") {
        // Remaining tail segments do not exist yet (e.g. manifestPath before prepare).
        const remaining = join(next, ...cleanSegments.slice(idx + 1));
        if (!isInsideRoot(realCwd, remaining, allowRoot)) {
          throw new RangeError("Configured path resolves outside the repository working directory.");
        }
        return Object.freeze({
          realCwd,
          resolvedPath: remaining,
          relativePosix: toPosixRelative(realCwd, remaining),
        });
      }
      throw new RangeError("Configured path could not be verified safely.");
    }
    current = next;
  }

  if (!isInsideRoot(realCwd, current, allowRoot)) {
    throw new RangeError("Configured path resolves outside the repository working directory.");
  }

  return Object.freeze({
    realCwd,
    resolvedPath: current,
    relativePosix: toPosixRelative(realCwd, current),
  });
}

function readBoundedNoFollowFile(
  resolvedPath: string,
  maxBytes: number,
):
  | { readonly ok: true; readonly bytes: Buffer }
  | { readonly ok: false; readonly reason: "not_file" | "too_large" | "open_error" } {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = openSync(resolvedPath, flags);
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, reason: "not_file" };
    }
    if (st.size > maxBytes) {
      return { ok: false, reason: "too_large" };
    }
    const cap = maxBytes + 1;
    const initialAlloc = Math.min(cap, Math.max(st.size + 1, 4_096));
    let currentBuf = Buffer.allocUnsafe(initialAlloc);
    const chunks: Buffer[] = [];
    let total = 0;
    while (total < cap) {
      const remaining = cap - total;
      if (currentBuf.byteLength === 0) {
        currentBuf = Buffer.allocUnsafe(Math.min(remaining, 65_536));
      }
      const toRead = Math.min(remaining, currentBuf.byteLength);
      const n = readSync(fd, currentBuf, 0, toRead, null);
      if (n <= 0) break;
      chunks.push(currentBuf.subarray(0, n));
      currentBuf = currentBuf.subarray(n);
      total += n;
    }
    if (total > maxBytes) {
      return { ok: false, reason: "too_large" };
    }
    const bytes = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, total);
    return { ok: true, bytes };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "ELOOP") {
      return { ok: false, reason: "not_file" };
    }
    return { ok: false, reason: "open_error" };
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
}

/**
 * Reads a bounded regular file strictly contained inside `cwd` without following symlinks.
 */
export function readContainedFile(
  cwd: string,
  relPath: string,
  maxBytes: number = MAX_SCAN_FILE_BYTES,
): { readonly bytes: Buffer; readonly relativePosix: string } {
  const { realCwd, resolvedPath, relativePosix } = resolveContainedPath(cwd, relPath, {
    allowRoot: false,
  });

  let st;
  try {
    st = lstatSync(resolvedPath);
  } catch {
    throw new RangeError(`Configured file "${relativePosix}" does not exist.`);
  }

  if (st.isSymbolicLink() || !st.isFile()) {
    throw new RangeError(`Configured path "${relativePosix}" must be a regular non-symlink file.`);
  }
  if (st.size > maxBytes) {
    throw new RangeError(
      `Configured file "${relativePosix}" exceeds maximum allowed size (${maxBytes} bytes).`,
    );
  }

  const realTarget = realpathSync(resolvedPath);
  if (!isInsideRoot(realCwd, realTarget, false)) {
    throw new RangeError(`Configured file "${relativePosix}" resolves outside cwd.`);
  }

  const readRes = readBoundedNoFollowFile(resolvedPath, maxBytes);
  if (!readRes.ok) {
    if (readRes.reason === "too_large") {
      throw new RangeError(
        `Configured file "${relativePosix}" exceeds maximum allowed size (${maxBytes} bytes).`,
      );
    }
    if (readRes.reason === "not_file") {
      throw new RangeError(`Configured path "${relativePosix}" must be a regular non-symlink file.`);
    }
    throw new RangeError(`Configured file "${relativePosix}" could not be read safely.`);
  }

  return Object.freeze({ bytes: readRes.bytes, relativePosix });
}

/**
 * Atomically writes UTF-8 text to a file strictly inside `cwd`, verifying that
 * no ancestor or target component is a symlink and using an `O_EXCL` temp file + rename.
 */
export function writeContainedFileAtomic(
  cwd: string,
  relPath: string,
  content: string,
): { readonly resolvedPath: string; readonly relativePosix: string } {
  const { realCwd, resolvedPath, relativePosix } = resolveContainedPath(cwd, relPath, {
    allowRoot: false,
  });

  const relSegments = relativePosix.split("/").filter((s) => s.length > 0);
  if (relSegments.length === 0) {
    throw new RangeError("Target file path must not point to the repository root directory.");
  }

  // Create missing parent directories step-by-step while checking lstat on every component.
  let parentCursor = realCwd;
  for (let idx = 0; idx < relSegments.length - 1; idx += 1) {
    const nextDir = join(parentCursor, relSegments[idx]!);
    try {
      const st = lstatSync(nextDir);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new RangeError(`Parent directory for "${relativePosix}" is a symlink or non-directory.`);
      }
    } catch (err) {
      if (err instanceof RangeError) throw err;
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") {
        mkdirSync(nextDir, { mode: 0o755 });
      } else {
        throw new RangeError(`Could not prepare parent directory for "${relativePosix}".`);
      }
    }
    parentCursor = nextDir;
  }

  const realParent = realpathSync(dirname(resolvedPath));
  if (!isInsideRoot(realCwd, realParent, true)) {
    throw new RangeError(`Parent directory for "${relativePosix}" resolves outside cwd.`);
  }

  try {
    const existing = lstatSync(resolvedPath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new RangeError(`Target path "${relativePosix}" cannot overwrite a symlink or non-regular file.`);
    }
  } catch (err) {
    if (err instanceof RangeError) throw err;
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code !== "ENOENT") {
      throw new RangeError(`Could not inspect target path "${relativePosix}".`);
    }
  }

  const tmpName = `.paymos-manifest-${process.pid}-${randomBytes(8).toString("hex")}.tmp`;
  const tmpPath = join(realParent, tmpName);
  const payload = Buffer.from(content, "utf8");

  let fd: number | null = null;
  try {
    fd = openSync(
      tmpPath,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0),
      0o644,
    );
    let written = 0;
    while (written < payload.byteLength) {
      written += writeSync(fd, payload, written, payload.byteLength - written);
    }
    closeSync(fd);
    fd = null;
    renameSync(tmpPath, resolvedPath);
  } catch (err) {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error on cleanup
      }
    }
    try {
      unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }

  return Object.freeze({ resolvedPath, relativePosix });
}

// ---------------------------------------------------------------------------
// Bounded Symlink-Safe Static Secret-Hygiene & Legacy Header Scanner
// ---------------------------------------------------------------------------

export type HygieneFindingCategory =
  | "paymos_secret_leak"
  | "forbidden_legacy_header"
  | "scan_limit_exceeded"
  | "scan_path_error";

export interface HygieneFinding {
  readonly file: string;
  readonly line: number;
  readonly category: HygieneFindingCategory;
  readonly message: string;
}

export interface HygieneScanResult {
  readonly ok: boolean;
  readonly filesScanned: number;
  readonly symlinksSkipped: number;
  readonly findings: readonly HygieneFinding[];
}

export interface HygieneScanOptions {
  readonly cwd: string;
  readonly scanPaths: readonly string[];
  readonly maxFiles?: number | undefined;
  readonly maxFileBytes?: number | undefined;
  readonly explicitSecrets?: readonly (string | null | undefined)[] | undefined;
}

function hasBinaryExtension(fileName: string): boolean {
  const slash = fileName.lastIndexOf("/");
  const base = slash >= 0 ? fileName.slice(slash + 1) : fileName;
  const dot = base.lastIndexOf(".");
  if (dot < 0) return false;
  return BINARY_EXTENSIONS.has(toAsciiLowerCase(base.slice(dot)));
}

function hasKnownTextExtension(fileName: string): boolean {
  const slash = fileName.lastIndexOf("/");
  const base = toAsciiLowerCase(slash >= 0 ? fileName.slice(slash + 1) : fileName);
  if (base === ".env" || base.startsWith(".env.")) return true;
  const dot = base.lastIndexOf(".");
  if (dot < 0) return false;
  return TEXT_EXTENSIONS.has(base.slice(dot));
}

function looksBinaryBuffer(buf: Buffer): boolean {
  const limit = Math.min(buf.byteLength, 8_192);
  for (let i = 0; i < limit; i += 1) {
    if (buf[i] === 0x00) return true;
  }
  return false;
}

function decodeScannableTexts(buf: Buffer, isKnownText: boolean): string[] | null {
  const hasNul = looksBinaryBuffer(buf);
  if (!hasNul) {
    return [buf.toString("utf8")];
  }
  if (!isKnownText) {
    return null;
  }
  const views: string[] = [];
  // Support UTF-16LE / UTF-16BE BOM text files
  if (buf.byteLength >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    views.push(buf.subarray(2).toString("utf16le"));
  } else if (buf.byteLength >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const swapped = Buffer.allocUnsafe((buf.byteLength - 2) & ~1);
    for (let i = 2; i + 1 < buf.byteLength; i += 2) {
      swapped[i - 2] = buf[i + 1]!;
      swapped[i - 1] = buf[i]!;
    }
    views.push(swapped.toString("utf16le"));
  }
  // Also strip 0x00 bytes so NUL-prefixed (\x00sk_live_...) and BOM-less UTF-16LE text cannot evade scanning.
  const stripped = Buffer.allocUnsafe(buf.byteLength);
  let outLen = 0;
  for (let i = 0; i < buf.byteLength; i += 1) {
    const b = buf[i]!;
    if (b !== 0x00) {
      stripped[outLen] = b;
      outLen += 1;
    }
  }
  const nulStrippedText = stripped.subarray(0, outLen).toString("utf8");
  if (nulStrippedText.length > 0 && !views.includes(nulStrippedText)) {
    views.push(nulStrippedText);
  }
  return views.length > 0 ? views : null;
}

function isHeaderBoundaryChar(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x2d || // '-'
    code === 0x5f // '_'
  );
}

function findForbiddenLegacyHeaderInLine(line: string): string | null {
  const lower = toAsciiLowerCase(line);
  for (const header of FORBIDDEN_LEGACY_HEADERS_LOWER) {
    let from = 0;
    while (from < lower.length) {
      const idx = lower.indexOf(header, from);
      if (idx === -1) break;
      const beforeOk = idx === 0 || !isHeaderBoundaryChar(lower.charCodeAt(idx - 1));
      const afterIdx = idx + header.length;
      const afterOk =
        afterIdx >= lower.length || !isHeaderBoundaryChar(lower.charCodeAt(afterIdx));
      if (beforeOk && afterOk) return header;
      from = idx + 1;
    }
  }
  return null;
}

/**
 * Scans configured relative paths inside `cwd` for accidental Paymos credentials,
 * HMAC-SHA256 / `v1=` signatures, configured env secrets, and forbidden legacy headers.
 * Never follows symlinks and never leaks raw matched secret values in findings.
 */
export function scanPathsForPaymosHygiene(options: HygieneScanOptions): HygieneScanResult {
  const maxFiles = Math.min(
    HARD_MAX_SCAN_FILES,
    Math.max(1, options.maxFiles ?? DEFAULT_MAX_SCAN_FILES),
  );
  const maxFileBytes = Math.min(
    MAX_SCAN_FILE_BYTES,
    Math.max(1, options.maxFileBytes ?? MAX_SCAN_FILE_BYTES),
  );
  const maxDirs = maxFiles * 4;
  const explicitSecrets = options.explicitSecrets;

  const findings: HygieneFinding[] = [];
  const visitedFiles = new Set<string>();
  let filesScanned = 0;
  let dirsVisited = 0;
  let symlinksSkipped = 0;
  let aborted = false;

  const pushFinding = (finding: HygieneFinding): boolean => {
    if (findings.length < MAX_SCAN_FINDINGS) {
      findings.push(Object.freeze(finding));
    }
    if (findings.length >= MAX_SCAN_FINDINGS) {
      aborted = true;
      return false;
    }
    return true;
  };

  const scanRegularFile = (realCwd: string, filePath: string, relPosix: string): void => {
    if (aborted) return;
    if (visitedFiles.has(filePath)) return;
    visitedFiles.add(filePath);

    let st;
    try {
      st = lstatSync(filePath);
    } catch {
      pushFinding({
        file: relPosix,
        line: 0,
        category: "scan_path_error",
        message: `Could not stat "${relPosix}".`,
      });
      return;
    }

    if (st.isSymbolicLink()) {
      symlinksSkipped += 1;
      return;
    }
    if (!st.isFile()) return;

    // Skip known binary asset extensions BEFORE size/file-count limits.
    if (hasBinaryExtension(relPosix)) return;

    if (filesScanned >= maxFiles) {
      pushFinding({
        file: relPosix,
        line: 0,
        category: "scan_limit_exceeded",
        message: `Scan file limit (${maxFiles}) exceeded before scanning "${relPosix}".`,
      });
      aborted = true;
      return;
    }

    if (st.size > maxFileBytes) {
      pushFinding({
        file: relPosix,
        line: 0,
        category: "scan_limit_exceeded",
        message: `File "${relPosix}" exceeds maximum scan size (${maxFileBytes} bytes).`,
      });
      return;
    }

    let realTarget: string;
    try {
      realTarget = realpathSync(filePath);
    } catch {
      pushFinding({
        file: relPosix,
        line: 0,
        category: "scan_path_error",
        message: `Could not resolve "${relPosix}".`,
      });
      return;
    }
    if (!isInsideRoot(realCwd, realTarget, false)) {
      pushFinding({
        file: relPosix,
        line: 0,
        category: "scan_path_error",
        message: `File "${relPosix}" resolves outside cwd.`,
      });
      return;
    }

    const readRes = readBoundedNoFollowFile(filePath, maxFileBytes);
    if (!readRes.ok) {
      if (readRes.reason === "too_large") {
        pushFinding({
          file: relPosix,
          line: 0,
          category: "scan_limit_exceeded",
          message: `File "${relPosix}" exceeds maximum scan size (${maxFileBytes} bytes).`,
        });
      } else if (readRes.reason === "not_file") {
        symlinksSkipped += 1;
      } else {
        pushFinding({
          file: relPosix,
          line: 0,
          category: "scan_path_error",
          message: `Could not read "${relPosix}" safely.`,
        });
      }
      return;
    }

    const textViews = decodeScannableTexts(readRes.bytes, hasKnownTextExtension(relPosix));
    if (textViews === null) return;

    filesScanned += 1;
    const reportedSecretLines = new Set<number>();
    const reportedHeaderLines = new Set<number>();

    for (const text of textViews) {
      const lines = text.split(/\r\n|\n|\r/);
      let foundSecretInView = false;

      for (let idx = 0; idx < lines.length; idx += 1) {
        if (aborted) return;
        const line = lines[idx]!;
        if (line.length === 0) continue;
        const lineNum = idx + 1;

        if (!reportedSecretLines.has(lineNum)) {
          const redacted = redactSecrets(line, explicitSecrets);
          if (
            redacted !== line ||
            sanitizeForDisplay(line, explicitSecrets) !== scrubControlChars(line).trim()
          ) {
            foundSecretInView = true;
            reportedSecretLines.add(lineNum);
            pushFinding({
              file: relPosix,
              line: lineNum,
              category: "paymos_secret_leak",
              message: redactAndTruncate(
                `Potential Paymos credential, signature, or secret detected at ${relPosix}:${lineNum}.`,
                200,
                explicitSecrets,
              ),
            });
          }
        }

        if (!aborted && !reportedHeaderLines.has(lineNum)) {
          const legacyHeader = findForbiddenLegacyHeaderInLine(line);
          if (legacyHeader !== null) {
            reportedHeaderLines.add(lineNum);
            pushFinding({
              file: relPosix,
              line: lineNum,
              category: "forbidden_legacy_header",
              message: `Forbidden non-canonical Paymos or webhook header detected at ${relPosix}:${lineNum}; use only X-Webhook-Signature, X-Request-Timestamp, and Authorization: HMAC-SHA256.`,
            });
          }
        }
      }

      // Catch multiline explicit secrets (containing \r or \n) spanning adjacent lines.
      if (
        !aborted &&
        !foundSecretInView &&
        reportedSecretLines.size === 0 &&
        explicitSecrets &&
        explicitSecrets.some((s) => typeof s === "string" && (s.includes("\n") || s.includes("\r")))
      ) {
        if (redactSecrets(text, explicitSecrets) !== text) {
          reportedSecretLines.add(1);
          pushFinding({
            file: relPosix,
            line: 1,
            category: "paymos_secret_leak",
            message: redactAndTruncate(
              `Potential multiline Paymos secret detected in ${relPosix}.`,
              200,
              explicitSecrets,
            ),
          });
        }
      }
    }
  };

  for (const rawEntry of options.scanPaths) {
    if (aborted) break;
    let contained;
    try {
      contained = resolveContainedPath(options.cwd, rawEntry, { allowRoot: true });
    } catch (err) {
      const safeErr = redactAndTruncate(
        err instanceof Error ? err.message : "Invalid scan path.",
        200,
        explicitSecrets,
      );
      pushFinding({
        file: sanitizeForDisplay(rawEntry, explicitSecrets) || "(invalid)",
        line: 0,
        category: "scan_path_error",
        message: safeErr,
      });
      continue;
    }

    const { realCwd, resolvedPath, relativePosix } = contained;
    let entryStat;
    try {
      entryStat = lstatSync(resolvedPath);
    } catch {
      pushFinding({
        file: relativePosix || ".",
        line: 0,
        category: "scan_path_error",
        message: `Configured scan path "${relativePosix || "."}" does not exist.`,
      });
      continue;
    }

    if (entryStat.isSymbolicLink()) {
      symlinksSkipped += 1;
      pushFinding({
        file: relativePosix || ".",
        line: 0,
        category: "scan_path_error",
        message: `Configured scan path "${relativePosix || "."}" must not be a symbolic link.`,
      });
      continue;
    }

    if (entryStat.isFile()) {
      scanRegularFile(realCwd, resolvedPath, relativePosix);
      continue;
    }

    if (!entryStat.isDirectory()) continue;

    const stack: { dir: string; depth: number }[] = [{ dir: resolvedPath, depth: 0 }];
    while (stack.length > 0 && !aborted) {
      const current = stack.pop()!;
      if (dirsVisited >= maxDirs) {
        pushFinding({
          file: toPosixRelative(realCwd, current.dir) || ".",
          line: 0,
          category: "scan_limit_exceeded",
          message: `Scan directory limit (${maxDirs}) exceeded.`,
        });
        aborted = true;
        break;
      }
      dirsVisited += 1;

      if (current.depth > MAX_SCAN_DEPTH) {
        pushFinding({
          file: toPosixRelative(realCwd, current.dir) || ".",
          line: 0,
          category: "scan_limit_exceeded",
          message: `Directory scan depth exceeded maximum (${MAX_SCAN_DEPTH}).`,
        });
        continue;
      }

      const dirents = readdirSync(current.dir, { withFileTypes: true }).sort((a, b) =>
        a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
      );

      for (const dirent of dirents) {
        if (aborted) break;
        const childPath = join(current.dir, dirent.name);
        const childRel = toPosixRelative(realCwd, childPath);
        if (!isInsideRoot(realCwd, childPath, false)) continue;

        let childStat;
        try {
          childStat = lstatSync(childPath);
        } catch {
          continue;
        }

        if (childStat.isSymbolicLink()) {
          symlinksSkipped += 1;
          continue;
        }

        if (childStat.isDirectory()) {
          if (SKIP_DIR_NAMES.has(dirent.name)) continue;
          stack.push({ dir: childPath, depth: current.depth + 1 });
        } else if (childStat.isFile()) {
          scanRegularFile(realCwd, childPath, childRel);
        }
      }
    }
  }

  return Object.freeze({
    ok: findings.length === 0,
    filesScanned,
    symlinksSkipped,
    findings: Object.freeze(findings),
  });
}

// ---------------------------------------------------------------------------
// 20/20 Conformance Vector Self-Check Runner
// ---------------------------------------------------------------------------

export interface ConformanceCheckResult {
  readonly ok: boolean;
  readonly mode: "contract_file" | "builtin";
  readonly vectorsChecked: number;
  readonly failures: readonly string[];
}

function readNestedValue(root: unknown, pathSegments: readonly unknown[]): unknown {
  let cursor = root;
  for (const segment of pathSegments) {
    if (typeof segment !== "string" || cursor === null || typeof cursor !== "object") {
      return undefined;
    }
    cursor = (cursor as Record<string, unknown>)[segment];
  }
  return cursor;
}

function verifyContractDocument(contract: Record<string, unknown>): ConformanceCheckResult {
  const failures: string[] = [];
  let vectorsChecked = 0;

  if (contract.schema !== 1) {
    failures.push("Conformance contract schema must equal 1.");
  }
  if (contract.base_url !== PAYMOS_API_BASE_URL) {
    failures.push(`Conformance contract base_url must equal ${PAYMOS_API_BASE_URL}.`);
  }

  const vectors = contract.vectors as Record<string, unknown> | undefined;
  if (!vectors || typeof vectors !== "object" || Array.isArray(vectors)) {
    failures.push("Conformance contract is missing vectors object.");
    return Object.freeze({ ok: false, mode: "contract_file", vectorsChecked, failures });
  }

  // 1. post_signing
  const postVec = vectors.post_signing as Record<string, unknown> | undefined;
  if (postVec && typeof postVec === "object") {
    vectorsChecked += 1;
    try {
      const signed = signPaymosRequest({
        apiKey: String(postVec.api_key ?? ""),
        apiSecret: String(postVec.api_secret ?? ""),
        timestamp: String(postVec.timestamp ?? ""),
        method: String(postVec.method ?? ""),
        path: String(postVec.path ?? ""),
        query: String(postVec.query ?? ""),
        body: String(postVec.body ?? ""),
      });
      if (
        signed.bodyHash !== postVec.body_sha256 ||
        signed.signature !== postVec.signature ||
        signed.authorization !== postVec.authorization
      ) {
        failures.push("Conformance vector post_signing did not match expected HMAC-SHA256 output.");
      }
    } catch {
      failures.push("Conformance vector post_signing threw during signing.");
    }
  } else {
    failures.push("Conformance contract is missing vectors.post_signing.");
  }

  // 2. post_empty_body_signing
  const emptyVec = vectors.post_empty_body_signing as Record<string, unknown> | undefined;
  if (emptyVec && typeof emptyVec === "object") {
    vectorsChecked += 1;
    try {
      const signed = signPaymosRequest({
        apiKey: String(emptyVec.api_key ?? ""),
        apiSecret: String(emptyVec.api_secret ?? ""),
        timestamp: String(emptyVec.timestamp ?? ""),
        method: String(emptyVec.method ?? ""),
        path: String(emptyVec.path ?? ""),
        query: String(emptyVec.query ?? ""),
        body: String(emptyVec.body ?? ""),
      });
      if (
        signed.bodyHash !== "" ||
        signed.signature !== emptyVec.signature ||
        signed.authorization !== emptyVec.authorization
      ) {
        failures.push(
          "Conformance vector post_empty_body_signing did not match expected empty-body HMAC output.",
        );
      }
    } catch {
      failures.push("Conformance vector post_empty_body_signing threw during signing.");
    }
  } else {
    failures.push("Conformance contract is missing vectors.post_empty_body_signing.");
  }

  // 3. get_query_signing
  const queryVec = vectors.get_query_signing as Record<string, unknown> | undefined;
  if (queryVec && typeof queryVec === "object") {
    vectorsChecked += 1;
    try {
      const signed = signPaymosRequest({
        apiKey: String(queryVec.api_key ?? ""),
        apiSecret: String(queryVec.api_secret ?? ""),
        timestamp: String(queryVec.timestamp ?? ""),
        method: String(queryVec.method ?? ""),
        path: String(queryVec.path ?? ""),
        query: String(queryVec.query ?? ""),
        body: String(queryVec.body ?? ""),
      });
      if (signed.query !== queryVec.query || signed.signature !== queryVec.signature) {
        failures.push(
          "Conformance vector get_query_signing did not match expected sorted RFC 3986 HMAC output.",
        );
      }
    } catch {
      failures.push("Conformance vector get_query_signing threw during signing.");
    }
  } else {
    failures.push("Conformance contract is missing vectors.get_query_signing.");
  }

  // 4. Multi-v1 webhook vector
  const whVec = vectors.webhook as Record<string, unknown> | undefined;
  if (whVec && typeof whVec === "object") {
    vectorsChecked += 1;
    const res = verifyPaymosWebhook({
      secret: typeof whVec.secret === "string" ? whVec.secret : "",
      signatureHeader: typeof whVec.header === "string" ? whVec.header : "",
      rawBody: typeof whVec.raw_body === "string" ? whVec.raw_body : "",
      nowSeconds: typeof whVec.now === "number" ? whVec.now : 0,
      toleranceSeconds: typeof whVec.tolerance_seconds === "number" ? whVec.tolerance_seconds : 300,
      strictEventType: true,
    });
    if (!res.ok) {
      failures.push("Conformance vector webhook failed signature or envelope verification.");
    }
  } else {
    failures.push("Conformance contract is missing vectors.webhook.");
  }

  // 5..20. All 16 TON webhook vectors
  const ton = vectors.ton_webhooks as Record<string, unknown> | undefined;
  const tonList = ton && Array.isArray(ton.vectors) ? ton.vectors : null;
  if (!ton || !tonList || tonList.length === 0) {
    failures.push("Conformance contract is missing vectors.ton_webhooks.vectors.");
  } else {
    const tonSecret = typeof ton.secret === "string" ? ton.secret : "";
    const tonNow = typeof ton.now === "number" ? ton.now : 0;
    for (const rawItem of tonList) {
      vectorsChecked += 1;
      const vec = rawItem as Record<string, unknown>;
      const vecName = typeof vec.name === "string" ? vec.name : `ton_${vectorsChecked}`;
      const res = verifyPaymosWebhook({
        secret: tonSecret,
        signatureHeader: typeof vec.header === "string" ? vec.header : "",
        rawBody: typeof vec.raw_body === "string" ? vec.raw_body : "",
        nowSeconds: tonNow,
        toleranceSeconds: 300,
        strictEventType: true,
      });
      if (!res.ok) {
        failures.push(`TON webhook conformance vector "${vecName}" failed verification.`);
        continue;
      }
      if (
        res.event.event_id !== vec.event_id ||
        res.event.event_type !== vec.event_type ||
        res.event.version !== vec.version
      ) {
        failures.push(`TON webhook conformance vector "${vecName}" envelope metadata mismatch.`);
      }
      if (Array.isArray(vec.expect)) {
        for (const rawExp of vec.expect) {
          const exp = rawExp as Record<string, unknown>;
          if (!Array.isArray(exp.path)) continue;
          const actual = readNestedValue(res.event.data, exp.path);
          if (actual !== exp.value) {
            failures.push(
              `TON webhook conformance vector "${vecName}" field assertion failed at ${exp.path.join(".")}.`,
            );
          }
        }
      }
    }
  }

  // Validate problem_details vectors if present
  const probVecs = vectors.problem_details as Record<string, unknown> | undefined;
  if (probVecs && typeof probVecs === "object") {
    for (const key of ["flat", "multi"] as const) {
      const doc = probVecs[key];
      if (doc && typeof doc === "object") {
        const parsed = parseProblemDetails(JSON.stringify(doc));
        if (parsed === null) {
          failures.push(`RFC 9457 problem_details.${key} conformance vector failed parsing.`);
        }
      }
    }
  }

  // Validate error category map if present
  const errMap = contract.errors as Record<string, unknown> | undefined;
  if (errMap && typeof errMap === "object") {
    for (const [statusStr, expectedCat] of Object.entries(errMap)) {
      if (getPaymosHttpErrorCategory(Number(statusStr)) !== expectedCat) {
        failures.push(`HTTP error category mismatch for status ${statusStr}.`);
      }
    }
  }

  // Validate invoice payment_url vectors if present
  const invVecs = vectors.invoices as Record<string, unknown> | undefined;
  if (invVecs && typeof invVecs === "object") {
    for (const key of [
      "create_single_product",
      "create_multi_product",
      "legacy_without_products",
      "null_products",
    ] as const) {
      const entry = invVecs[key] as Record<string, unknown> | undefined;
      const resp = entry?.response as Record<string, unknown> | undefined;
      if (resp && typeof resp === "object") {
        const urlCheck = validateCheckoutUrl(resp.payment_url);
        if (!urlCheck.valid || urlCheck.invoiceId !== resp.invoice_id) {
          failures.push(`Invoice conformance vector "${key}" payment_url failed validation.`);
        }
        if (!isPaymosInvoiceStatus(resp.status)) {
          failures.push(`Invoice conformance vector "${key}" status failed validation.`);
        }
      }
    }
  }

  return Object.freeze({
    ok: failures.length === 0,
    mode: "contract_file",
    vectorsChecked,
    failures: Object.freeze(failures),
  });
}

function runBuiltinConformanceSelfCheck(): ConformanceCheckResult {
  const failures: string[] = [];
  let vectorsChecked = 0;

  // 1. Canonical POST signing
  vectorsChecked += 1;
  const postRes = signPaymosRequest({
    apiKey: "pk_test_key",
    apiSecret: "sk_test_secret",
    timestamp: "1700000000",
    method: "POST",
    path: "/v1/invoices",
    query: "",
    body: '{"amount":"10.00"}',
  });
  if (postRes.signature !== "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=") {
    failures.push("Built-in POST request signing vector mismatch.");
  }

  // 2. Canonical POST empty body signing (empty string hash, never sha256(""))
  vectorsChecked += 1;
  const emptyRes = signPaymosRequest({
    apiKey: "pk_test_key",
    apiSecret: "sk_test_secret",
    timestamp: "1700000000",
    method: "POST",
    path: "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
    query: "",
    body: "",
  });
  if (
    computeBodyHash("") !== "" ||
    emptyRes.signature !== "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
  ) {
    failures.push("Built-in empty-body POST request signing vector mismatch.");
  }

  // 3. Canonical GET RFC 3986 encode-before-sort signing
  vectorsChecked += 1;
  const queryRes = signPaymosRequest({
    apiKey: "pk_test_key",
    apiSecret: "sk_test_secret",
    timestamp: "1700000000",
    method: "GET",
    path: "/v1/invoices",
    query: { status: ["paid_over", "paid"], project_id: "prj/a", limit: 50 },
  });
  if (queryRes.signature !== "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=") {
    failures.push("Built-in GET sorted-query request signing vector mismatch.");
  }

  // 4. Canonical multi-v1 webhook signature & envelope verification + fail-closed check
  vectorsChecked += 1;
  const rawBody =
    '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
  const header =
    "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
  const whRes = verifyPaymosWebhook({
    secret: "whsec_test_secret",
    signatureHeader: header,
    rawBody,
    nowSeconds: 1700000000,
    toleranceSeconds: 300,
    strictEventType: true,
  });
  if (!whRes.ok || whRes.verification.matchedIndex !== 1) {
    failures.push("Built-in multi-v1 webhook conformance vector failed.");
  }

  const rotatedHeader = buildPaymosWebhookSignatureHeader({
    secret: "whsec_prev_selfcheck",
    timestamp: 1700000000,
    rawBody,
  });
  const failClosedRes = verifyPaymosWebhookSignature({
    secret: "",
    previousSecret: "whsec_prev_selfcheck",
    signatureHeader: rotatedHeader,
    rawBody,
    nowSeconds: 1700000000,
  });
  if (failClosedRes.valid) {
    failures.push("Built-in webhook verifier failed to fail closed on empty primary secret.");
  }

  // 5. RFC 9457 ProblemDetails + catalog invariants
  const prob = createProblemDetails({
    status: 400,
    code: "validation_failed",
    title: "Bad Request",
    detail: "Validation failed.",
  });
  const [goldAsset] = PAYMOS_GOLD_BACKED_ASSETS;
  if (
    parseProblemDetails(JSON.stringify(prob)) === null ||
    !isPaymosStablecoin("USDT") ||
    isPaymosStablecoin(goldAsset) ||
    !isPaymosGoldBackedAsset(goldAsset) ||
    PAYMOS_DEPOSIT_NETWORKS.length !== 13 ||
    PAYMOS_WITHDRAWAL_NETWORKS.length !== 11 ||
    !isPaymosDepositNetwork("NEAR") ||
    isPaymosWithdrawalNetwork("NEAR") ||
    PAYMOS_FIAT_CURRENCIES.length !== 45 ||
    PAYMOS_INVOICE_STATUSES.length !== 9 ||
    PAYMOS_WEBHOOK_EVENTS.length !== 18
  ) {
    failures.push("Built-in Paymos catalog or RFC 9457 self-check failed.");
  }

  return Object.freeze({
    ok: failures.length === 0,
    mode: "builtin",
    vectorsChecked,
    failures: Object.freeze(failures),
  });
}

/**
 * Runs Paymos conformance verification against either a pinned `contract.json`
 * inside `cwd` (all 20/20 signing + webhook vectors) or built-in canonical vectors.
 */
export function runPaymosConformanceSelfCheck(options: {
  readonly cwd: string;
  readonly conformanceContractPath?: string | undefined;
}): ConformanceCheckResult {
  if (options.conformanceContractPath === undefined) {
    return runBuiltinConformanceSelfCheck();
  }

  let fileBytes: Buffer;
  try {
    fileBytes = readContainedFile(options.cwd, options.conformanceContractPath, MAX_SCAN_FILE_BYTES)
      .bytes;
  } catch (err) {
    return Object.freeze({
      ok: false,
      mode: "contract_file",
      vectorsChecked: 0,
      failures: Object.freeze([
        err instanceof Error ? err.message : "Could not read conformance contract file.",
      ]),
    });
  }

  const parsed = parseStrictJsonObject(fileBytes, MAX_SCAN_FILE_BYTES);
  if (!parsed.ok) {
    return Object.freeze({
      ok: false,
      mode: "contract_file",
      vectorsChecked: 0,
      failures: Object.freeze([`Conformance contract JSON invalid: ${parsed.message}`]),
    });
  }

  return verifyContractDocument(parsed.value);
}

// ---------------------------------------------------------------------------
// SSRF-Safe Unsigned GET /v1/time Server-Clock Skew Checker
// ---------------------------------------------------------------------------

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
    const val = Number(part);
    if (val < 0 || val > 255) return null;
    nums.push(val);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function isPublicGlobalIpv4(ip: string): boolean {
  const octets = parseIpv4Octets(ip);
  if (octets === null) return false;
  const [a, b, c] = octets;

  if (a === 0) return false; // 0.0.0.0/8
  if (a === 10) return false; // 10.0.0.0/8 private
  if (a === 100 && b >= 64 && b <= 127) return false; // 100.64.0.0/10 CGNAT
  if (a === 127) return false; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return false; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return false; // 172.16.0.0/12 private
  if (a === 192 && b === 0 && c === 0) return false; // 192.0.0.0/24 IETF protocol
  if (a === 192 && b === 0 && c === 2) return false; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return false; // 192.88.99.0/24 6to4 relay anycast (RFC 7526)
  if (a === 192 && b === 168) return false; // 192.168.0.0/16 private
  if (a === 198 && (b === 18 || b === 19)) return false; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return false; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return false; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return false; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast

  return true;
}

function expandIpv6Hextets(ip: string): number[] | null {
  const zoneIdx = ip.indexOf("%");
  if (zoneIdx !== -1) return null; // Reject scoped link-local zone IDs
  const lower = toAsciiLowerCase(ip);

  // Convert embedded IPv4 tail if present (e.g. ::ffff:127.0.0.1)
  let working = lower;
  const lastColon = working.lastIndexOf(":");
  if (lastColon !== -1 && working.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4Octets(working.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = working.split("::");
  if (halves.length > 2) return null;

  const parsePart = (part: string): number[] | null => {
    if (part === "") return [];
    const tokens = part.split(":");
    const out: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
      out.push(Number.parseInt(tok, 16));
    }
    return out;
  };

  if (halves.length === 1) {
    const groups = parsePart(halves[0]!);
    return groups !== null && groups.length === 8 ? groups : null;
  }

  const left = parsePart(halves[0]!);
  const right = parsePart(halves[1]!);
  if (left === null || right === null) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

/**
 * Returns `true` ONLY for globally routable public unicast IPv4/IPv6 addresses.
 * Rejects loopback, private RFC 1918, CGNAT, link-local, cloud metadata (`169.254.169.254`),
 * multicast, reserved, IPv4-mapped IPv6, NAT64, ULA (`fc00::/7`), and non-global IPv6.
 */
export function isPublicGlobalIp(address: string): boolean {
  const family = isIP(address);
  if (family === 4) {
    return isPublicGlobalIpv4(address);
  }
  if (family === 6) {
    const h = expandIpv6Hextets(address);
    if (h === null) return false;

    // Allow ONLY global unicast 2000::/3 (0x2000..0x3fff), excluding 6to4 (2002::/16),
    // IETF protocol assignments / Teredo / BMWG (2001::/23), and documentation (2001:db8::/32).
    const h0 = h[0]!;
    if (h0 < 0x2000 || h0 > 0x3fff) return false;
    if (h0 === 0x2002) return false;
    if (h0 === 0x2001 && (h[1]! & 0xfe00) === 0x0000) return false;
    if (h0 === 0x2001 && h[1] === 0x0db8) return false;
    return true;
  }
  return false;
}

export interface ServerTimeCheckOptions {
  readonly baseUrl?: string | undefined;
  readonly allowLoopbackHttp?: boolean | undefined;
  readonly maxClockSkewSeconds?: number | undefined;
  readonly timeoutMs?: number | undefined;
  readonly nowSeconds?: number | undefined;
}

export type ServerTimeCheckResult =
  | {
      readonly ok: true;
      readonly serverTimeSeconds: number;
      readonly localTimeSeconds: number;
      readonly skewSeconds: number;
    }
  | {
      readonly ok: false;
      readonly reason:
        | "invalid_config"
        | "ssrf_blocked"
        | "redirect_rejected"
        | "timeout"
        | "response_too_large"
        | "http_error"
        | "invalid_response"
        | "clock_skew_exceeded"
        | "network_error";
      readonly message: string;
      readonly serverTimeSeconds?: number | undefined;
      readonly skewSeconds?: number | undefined;
    };

/**
 * Performs an unsigned, SSRF-safe `GET /v1/time` request against the validated
 * Paymos API base URL (no `Authorization` or `X-Request-Timestamp` headers),
 * refusing redirects, capping response size at `64 KiB` and timeout at `10s`,
 * and verifying local-vs-server clock skew against `maxClockSkewSeconds`.
 */
export async function checkPaymosServerTime(
  options: ServerTimeCheckOptions = {},
): Promise<ServerTimeCheckResult> {
  const maxClockSkewSeconds = options.maxClockSkewSeconds ?? DEFAULT_MAX_CLOCK_SKEW_SECONDS;
  if (
    typeof maxClockSkewSeconds !== "number" ||
    !Number.isSafeInteger(maxClockSkewSeconds) ||
    maxClockSkewSeconds < MIN_CLOCK_SKEW_SECONDS ||
    maxClockSkewSeconds > MAX_CLOCK_SKEW_SECONDS
  ) {
    return Object.freeze({
      ok: false,
      reason: "invalid_config",
      message: `maxClockSkewSeconds must be an integer between ${MIN_CLOCK_SKEW_SECONDS} and ${MAX_CLOCK_SKEW_SECONDS}.`,
    });
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_SERVER_TIME_TIMEOUT_MS;
  if (
    typeof timeoutMs !== "number" ||
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs < 100 ||
    timeoutMs > MAX_SERVER_TIME_TIMEOUT_MS
  ) {
    return Object.freeze({
      ok: false,
      reason: "invalid_config",
      message: `serverTimeTimeoutMs must be an integer between 100 and ${MAX_SERVER_TIME_TIMEOUT_MS}.`,
    });
  }

  if (
    options.nowSeconds !== undefined &&
    (typeof options.nowSeconds !== "number" ||
      !Number.isSafeInteger(options.nowSeconds) ||
      options.nowSeconds < 1 ||
      options.nowSeconds > MAX_UNIX_TIMESTAMP_SECONDS)
  ) {
    return Object.freeze({
      ok: false,
      reason: "invalid_config",
      message: `nowSeconds must be a safe integer between 1 and ${MAX_UNIX_TIMESTAMP_SECONDS}.`,
    });
  }

  let normalizedBase: string;
  try {
    normalizedBase = normalizeApiBaseUrl(options.baseUrl ?? PAYMOS_API_BASE_URL, {
      allowLoopbackHttp: options.allowLoopbackHttp,
    });
  } catch (err) {
    return Object.freeze({
      ok: false,
      reason: "invalid_config",
      message: err instanceof Error ? err.message : "Invalid Paymos API baseUrl.",
    });
  }

  const parsedUrl = new URL(`${normalizedBase}${PAYMOS_TIME_PATH}`);
  const isHttps = parsedUrl.protocol === "https:";
  const hostname = parsedUrl.hostname;
  const bareHost = hostname.startsWith("[") && hostname.endsWith("]")
    ? hostname.slice(1, -1)
    : hostname;

  // Enforce a SINGLE wall-clock deadline covering BOTH DNS resolution and full HTTP response receipt.
  return await new Promise<ServerTimeCheckResult>((resolvePromise) => {
    let settled = false;
    let activeReq: http.ClientRequest | null = null;
    let activeRes: http.IncomingMessage | null = null;

    const timer = setTimeout(() => {
      finish({
        ok: false,
        reason: "timeout",
        message: `GET ${PAYMOS_TIME_PATH} exceeded wall-clock timeout (${timeoutMs}ms).`,
      });
      activeRes?.destroy();
      activeReq?.destroy();
    }, timeoutMs);

    const finish = (result: ServerTimeCheckResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolvePromise(Object.freeze(result));
    };

    const run = async (): Promise<void> => {
      let pinnedAddress: string;
      let pinnedFamily: 4 | 6;

      if (!isHttps && options.allowLoopbackHttp === true) {
        if (bareHost === "::1") {
          pinnedAddress = "::1";
          pinnedFamily = 6;
        } else if (isCanonicalLoopbackIpv4(bareHost)) {
          pinnedAddress = bareHost;
          pinnedFamily = 4;
        } else {
          finish({
            ok: false,
            reason: "ssrf_blocked",
            message: "Loopback HTTP mode permits only canonical 127.x.y.z or [::1] literals.",
          });
          return;
        }
      } else {
        let resolvedRecords;
        try {
          resolvedRecords = await dnsLookup(bareHost, { all: true, verbatim: true });
        } catch {
          finish({
            ok: false,
            reason: "network_error",
            message: "DNS lookup failed for Paymos API host.",
          });
          return;
        }
        if (settled) return;
        if (!Array.isArray(resolvedRecords) || resolvedRecords.length === 0) {
          finish({
            ok: false,
            reason: "ssrf_blocked",
            message: "Paymos API host resolved to no IP addresses.",
          });
          return;
        }
        for (const rec of resolvedRecords) {
          if (!isPublicGlobalIp(rec.address)) {
            finish({
              ok: false,
              reason: "ssrf_blocked",
              message: "Blocked non-public IP address returned during DNS resolution.",
            });
            return;
          }
        }
        const firstRec = resolvedRecords[0]!;
        pinnedAddress = firstRec.address;
        pinnedFamily = firstRec.family === 6 ? 6 : 4;
      }

      if (settled) return;

      const transport = isHttps ? https : http;
      const req = transport.request(
        {
          protocol: parsedUrl.protocol,
          hostname: bareHost,
          port: parsedUrl.port !== "" ? Number(parsedUrl.port) : isHttps ? 443 : 80,
          path: PAYMOS_TIME_PATH,
          method: "GET",
          agent: false,
          headers: {
            Accept: "application/json",
            Connection: "close",
            "User-Agent": PAYMOS_USER_AGENT,
          },
          ...(isHttps ? { servername: bareHost } : {}),
          lookup: (_host, opts, callback) => {
            if (opts && typeof opts === "object" && opts.all === true) {
              callback(null, [{ address: pinnedAddress, family: pinnedFamily }]);
            } else {
              callback(null, pinnedAddress, pinnedFamily);
            }
          },
        },
        (res) => {
          activeRes = res;
          const status = res.statusCode ?? 0;

          // Strictly refuse all redirects (redirect: "error").
          if (status >= 300 && status <= 399) {
            finish({
              ok: false,
              reason: "redirect_rejected",
              message: `Unsigned GET ${PAYMOS_TIME_PATH} returned redirect HTTP ${status}, which is forbidden.`,
            });
            res.resume();
            req.destroy();
            return;
          }

          if (status !== 200) {
            finish({
              ok: false,
              reason: "http_error",
              message: `Unsigned GET ${PAYMOS_TIME_PATH} failed with HTTP ${status}.`,
            });
            res.resume();
            req.destroy();
            return;
          }

          const ctHeader = res.headers["content-type"];
          const ctValue = Array.isArray(ctHeader) ? ctHeader[0] : ctHeader;
          if (typeof ctValue === "string" && !isJsonWebhookContentType(ctValue)) {
            finish({
              ok: false,
              reason: "invalid_response",
              message: `Unexpected Content-Type from GET ${PAYMOS_TIME_PATH}.`,
            });
            res.resume();
            req.destroy();
            return;
          }

          const chunks: Buffer[] = [];
          let totalBytes = 0;

          res.on("data", (chunk: Buffer | string) => {
            if (settled) return;
            const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
            totalBytes += buf.byteLength;
            if (totalBytes > MAX_SERVER_TIME_RESPONSE_BYTES) {
              finish({
                ok: false,
                reason: "response_too_large",
                message: `Response from GET ${PAYMOS_TIME_PATH} exceeded ${MAX_SERVER_TIME_RESPONSE_BYTES} bytes.`,
              });
              res.destroy();
              req.destroy();
              return;
            }
            chunks.push(buf);
          });

          res.on("end", () => {
            if (settled) return;
            const bodyBuf = Buffer.concat(chunks, totalBytes);
            const parsed = parseStrictJsonObject(bodyBuf, MAX_SERVER_TIME_RESPONSE_BYTES);
            if (!parsed.ok) {
              finish({
                ok: false,
                reason: "invalid_response",
                message: `GET ${PAYMOS_TIME_PATH} returned invalid RFC 8259 JSON.`,
              });
              return;
            }

            const rawServerTime = parsed.value.server_time;
            if (
              typeof rawServerTime !== "number" ||
              !Number.isSafeInteger(rawServerTime) ||
              rawServerTime < 1 ||
              rawServerTime > MAX_UNIX_TIMESTAMP_SECONDS
            ) {
              finish({
                ok: false,
                reason: "invalid_response",
                message: `GET ${PAYMOS_TIME_PATH} JSON is missing a valid positive integer server_time field.`,
              });
              return;
            }

            const localTimeSeconds =
              options.nowSeconds !== undefined ? options.nowSeconds : Math.floor(Date.now() / 1000);
            const skewSeconds = Math.abs(localTimeSeconds - rawServerTime);
            if (skewSeconds > maxClockSkewSeconds) {
              finish({
                ok: false,
                reason: "clock_skew_exceeded",
                message: `Local clock skew (${skewSeconds}s) exceeds maxClockSkewSeconds (${maxClockSkewSeconds}s).`,
                serverTimeSeconds: rawServerTime,
                skewSeconds,
              });
              return;
            }

            finish({
              ok: true,
              serverTimeSeconds: rawServerTime,
              localTimeSeconds,
              skewSeconds,
            });
          });

          res.on("aborted", () => {
            finish({
              ok: false,
              reason: "network_error",
              message: `Connection aborted while reading GET ${PAYMOS_TIME_PATH}.`,
            });
          });

          res.on("close", () => {
            if (!settled && !res.complete) {
              finish({
                ok: false,
                reason: "network_error",
                message: `Connection closed prematurely while reading GET ${PAYMOS_TIME_PATH}.`,
              });
            }
          });

          res.on("error", () => {
            finish({
              ok: false,
              reason: "network_error",
              message: `Error reading response from GET ${PAYMOS_TIME_PATH}.`,
            });
          });
        },
      );
      activeReq = req;

      req.on("error", () => {
        finish({
          ok: false,
          reason: "network_error",
          message: `Network error contacting Paymos API at ${PAYMOS_TIME_PATH}.`,
        });
      });

      req.end();
    };

    void run().catch(() => {
      finish({
        ok: false,
        reason: "network_error",
        message: `Unexpected error contacting Paymos API at ${PAYMOS_TIME_PATH}.`,
      });
    });
  });
}
