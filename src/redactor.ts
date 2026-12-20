/**
 * Strictly O(N), fail-closed secret redactor, key masker, and ECMA-48
 * ANSI/C1/control scrubber for `semantic-release-paymos`.
 *
 * Security invariants:
 * - Strictly linear-time O(N) scanners with zero catastrophic regex backtracking.
 * - Monotonic `oscWm` / `stWm` watermarks guarantee O(N) performance on 25k+
 *   7-bit and 8-bit C1 CSI, OSC, DCS/SOS/PM/APC, nF ESC, and 2-byte ESC floods
 *   and 26 KB multi-control-string + VT100 stress payloads.
 * - Multi-view ANSI/C1/control stripping across both `redactSecrets` and
 *   `sanitizeForDisplay`, including `Esc2Mode.All`, `Esc2Mode.NonIdent`,
 *   `Esc2Mode.VT100` (stripping `\x1b7`/`\x1b8` while preserving `[A-Za-z_]`
 *   and `'0'..'6','9'` including `\x1b1`/`\x1b2`/`\x1b5`/`\x1b6` for `v\x1b7\x1b1=`
 *   and `HMAC-SHA\x1b7\x1b256`), and `Esc2Mode.NonAlpha` (with `NonIdent` also run
 *   inside Mode 3d/4/5 whenever 2-byte digits are present).
 * - 5-bit `CtrlStringMode.StripSelective` honoring `stripIntro2Byte` for ALL 5 kinds
 *   `[OSC, DCS, SOS, PM, APC]` plus `stripIntro2Byte = false` for `[APC, DCS, SOS]`
 *   when coexisting with another control string.
 * - Scoped quote-nesting stack with strict English contractions (`s|t|m|d|re|ve|ll`,
 *   `I'm/d/ve/ll`, `o'clock`), plural possessive (`users'`), odd backslash runs >= 3
 *   (`escapedBackslashLevel`), raw-only newline reset, and `basic`/`bearer`-only
 *   RFC 9110 `tchar` challenge guard.
 * - O(N) DFA Aho-Corasick explicit secret matcher with `\r\n`/`\r`/`\n`/1-space/2-space,
 *   JSON-escaped, `\/`, percent-encoded, and control-scrubbed variants.
 * - Anchored secret prefix detection for `len >= 3` bare `pk_`/`rk_`/`sk_`/`rs_`/
 *   `whsec_`/`wgt_` while allowing benign identifiers (`inv_orders_live_1`,
 *   `orders_live_1`, `task_live_1`).
 * - `redactAndTruncate` sanitizes `ellipsis` and fails closed on boundary-spliced secrets.
 */

export const REDACTED = "[REDACTED]" as const;
export const MIN_EXPLICIT_SECRET_LENGTH = 6;
export const MAX_DECODE_PASSES = 6;

export const CREDENTIAL_PREFIXES: readonly string[] = Object.freeze([
  "pk_live_",
  "pk_test_",
  "rk_live_",
  "rk_test_",
  "sk_live_",
  "sk_test_",
  "rs_live_",
  "rs_test_",
  "whsec_",
  "wgt_",
]);

const SHORT_ANCHORED_PREFIXES: readonly string[] = Object.freeze([
  "pk_",
  "rk_",
  "sk_",
  "rs_",
  "whsec_",
  "wgt_",
]);

export const CHALLENGE_PARAM_NAMES: ReadonlySet<string> = new Set([
  "realm",
  "charset",
  "error",
  "error_description",
  "error_uri",
  "scope",
]);

const MAX_CHALLENGE_PARAM_LEN = 17; // "error_description".length
const MAX_CHALLENGE_VALUE_LEN = 128;
const MAX_UNQUOTED_CHALLENGE_VALUE_LEN = 64;
const MAX_ESC_NF_INTERMEDIATES = 16;
const REDACTED_UPPER = REDACTED.toUpperCase();
const REDACTED_CPS: readonly number[] = Array.from(REDACTED, (c) => c.charCodeAt(0));

const AUTH_PROSE_STOPWORDS: ReadonlySet<string> = new Set([
  "authentication",
  "authorization",
  "basic",
  "bearer",
  "credentials",
  "credential",
  "token",
  "tokens",
  "header",
  "headers",
  "scheme",
  "signature",
  "signing",
  "secret",
  "verification",
  "digest",
  "validation",
  "setup",
  "mode",
  "access",
  "auth",
  "request",
  "payload",
  "mismatch",
  "missing",
  "invalid",
  "required",
  "failed",
  "error",
  "paymos",
  "expired",
  "revoked",
  "refreshed",
  "format",
  "type",
  "prefix",
  "length",
  "status",
]);

interface MappedView {
  readonly cps: Int32Array;
  readonly origStarts: Int32Array;
  readonly origEnds: Int32Array;
  readonly bsLevel: Int32Array; // 0 = raw quote, 1..MAX_DECODE_PASSES = decoded on pass
  readonly meta: Uint8Array; // bit 0: boundary gap, bits 1..3: bsLevel, bit 4: raw CR/LF
  readonly hash: number;
  readonly posHash: number;
  readonly scanMask: number; // bit 0: auth lead, bit 1: v1 lead, bit 2: cred lead
  readonly decodePass: number;
}

const SCAN_MASK_AUTH = 1 << 0;
const SCAN_MASK_V1 = 1 << 1;
const SCAN_MASK_CRED = 1 << 2;
const SCAN_MASK_ALL = SCAN_MASK_AUTH | SCAN_MASK_V1 | SCAN_MASK_CRED;

const MAX_SEEN_EXACT_CPS = 65_536;
const MAX_FOLLOW_UP_STRIPS = 64;

function updateScanMaskPair(mask: number, prev: number, cur: number): number {
  const p = prev | 0x20;
  const c = cur | 0x20;
  if (
    (p === 0x62 && (c === 0x61 || c === 0x65)) || // ba (basic), be (bearer)
    (p === 0x74 && c === 0x6f) || // to (token)
    (p === 0x68 && c === 0x6d) // hm (hmac-sha256)
  ) {
    mask |= SCAN_MASK_AUTH;
  } else if (p === 0x76 && cur === 0x31) {
    // v1
    mask |= SCAN_MASK_V1;
  } else if (
    ((p === 0x70 || p === 0x72 || p === 0x73) && c === 0x6b) || // pk, rk, sk
    (p === 0x72 && c === 0x73) || // rs
    (p === 0x77 && (c === 0x68 || c === 0x67)) // wh (whsec_), wg (wgt_)
  ) {
    mask |= SCAN_MASK_CRED;
  }
  return mask;
}

function computeViewMetaAndHashes(
  cps: ArrayLike<number>,
  starts: ArrayLike<number>,
  ends: ArrayLike<number>,
  levels: ArrayLike<number>,
  len: number,
): { meta: Uint8Array; hash: number; posHash: number; scanMask: number } {
  const meta = new Uint8Array(len);
  let hash = 0x811c9dc5;
  let posHash = 0x9e3779b9;
  let mask = 0;
  let prevEnd = 0;
  let prevCp = 0;

  for (let i = 0; i < len; i += 1) {
    const c = cps[i]!;
    const st = starts[i]!;
    const en = ends[i]!;
    const lv = levels[i]!;
    const m =
      (i > 0 && st !== prevEnd ? 1 : 0) |
      ((lv & 0x07) << 1) |
      ((c === 0x0a || c === 0x0d) && en - st === 1 ? 16 : 0);
    meta[i] = m;
    prevEnd = en;

    hash = Math.imul(hash ^ c ^ (m << 24), 0x01000193);
    posHash = Math.imul(posHash ^ ((st << 13) | (st >>> 19)) ^ en, 0x85ebca6b);

    if (mask !== SCAN_MASK_ALL && i > 0) {
      mask = updateScanMaskPair(mask, prevCp, c);
    }
    prevCp = c;
  }
  return {
    meta,
    hash: hash >>> 0,
    posHash: posHash >>> 0,
    scanMask: mask,
  };
}

interface StripScratchBuffers {
  readonly cps: Int32Array;
  readonly starts: Int32Array;
  readonly ends: Int32Array;
  readonly levels: Int32Array;
  readonly meta: Uint8Array;
}

interface Span {
  readonly start: number;
  readonly end: number;
}

interface CtrlStringWatermark {
  nextTerm: number;
  termEnd: number;
}

const enum Esc2Mode {
  None = 0,
  NonIdent = 1,
  VT100 = 2,
  NonAlpha = 3,
  All = 4,
}

const enum CtrlStringMode {
  StripNone = 0,
  StripSelective = 1,
  StripAll = 2,
}

const CS_KIND_NONE = 0;
const CS_KIND_OSC = 1 << 0; // \x1b] / 0x9D
const CS_KIND_DCS = 1 << 1; // \x1bP / 0x90
const CS_KIND_SOS = 1 << 2; // \x1bX / 0x98
const CS_KIND_PM = 1 << 3; // \x1b^ / 0x9E
const CS_KIND_APC = 1 << 4; // \x1b_ / 0x9F

const ALL_CS_KINDS: readonly number[] = [
  CS_KIND_OSC,
  CS_KIND_DCS,
  CS_KIND_SOS,
  CS_KIND_PM,
  CS_KIND_APC,
];

// Control-string kinds whose 7-bit second byte is an identifier char ('_', 'P', 'X').
const IDENT_INTRO_CS_KINDS: readonly number[] = [CS_KIND_APC, CS_KIND_DCS, CS_KIND_SOS];

function isAsciiUpper(cp: number): boolean {
  return cp >= 0x41 && cp <= 0x5a;
}

function isAsciiLower(cp: number): boolean {
  return cp >= 0x61 && cp <= 0x7a;
}

function isAsciiDigit(cp: number): boolean {
  return cp >= 0x30 && cp <= 0x39;
}

function isAsciiAlpha(cp: number): boolean {
  return isAsciiUpper(cp) || isAsciiLower(cp);
}

function isAsciiAlnum(cp: number): boolean {
  return isAsciiAlpha(cp) || isAsciiDigit(cp);
}

function isIdentCode(cp: number): boolean {
  return isAsciiAlnum(cp) || cp === 0x5f; // '_'
}

function isHexCode(cp: number): boolean {
  return (
    (cp >= 0x30 && cp <= 0x39) ||
    (cp >= 0x41 && cp <= 0x46) ||
    (cp >= 0x61 && cp <= 0x66)
  );
}

function hexValue(cp: number): number {
  if (cp >= 0x30 && cp <= 0x39) return cp - 0x30;
  if (cp >= 0x41 && cp <= 0x46) return cp - 0x41 + 10;
  if (cp >= 0x61 && cp <= 0x66) return cp - 0x61 + 10;
  return -1;
}

function isLoneSurrogateCode(cp: number): boolean {
  return cp >= 0xd800 && cp <= 0xdfff;
}

function isDisallowedControlCode(cp: number): boolean {
  return (
    cp <= 0x1f ||
    (cp >= 0x7f && cp <= 0x9f) ||
    cp === 0x2028 ||
    cp === 0x2029
  );
}

function isRawC1SequenceByte(b: number): boolean {
  return (
    b === 0x90 ||
    b === 0x98 ||
    b === 0x9b ||
    b === 0x9c ||
    b === 0x9d ||
    b === 0x9e ||
    b === 0x9f
  );
}

function classify7BitCSKind(cp: number): number {
  switch (cp) {
    case 0x5d: // ']'
      return CS_KIND_OSC;
    case 0x50: // 'P'
      return CS_KIND_DCS;
    case 0x58: // 'X'
      return CS_KIND_SOS;
    case 0x5e: // '^'
      return CS_KIND_PM;
    case 0x5f: // '_'
      return CS_KIND_APC;
    default:
      return CS_KIND_NONE;
  }
}

function classifyC1CSKind(cp: number): number {
  switch (cp) {
    case 0x9d:
      return CS_KIND_OSC;
    case 0x90:
      return CS_KIND_DCS;
    case 0x98:
      return CS_KIND_SOS;
    case 0x9e:
      return CS_KIND_PM;
    case 0x9f:
      return CS_KIND_APC;
    default:
      return CS_KIND_NONE;
  }
}

function is2ByteEcma48EscCode(cp: number): boolean {
  if (cp < 0x30 || cp > 0x7e) return false;
  switch (cp) {
    case 0x5b: // '['
    case 0x5d: // ']'
    case 0x50: // 'P'
    case 0x58: // 'X'
    case 0x5e: // '^'
    case 0x5f: // '_'
      return false;
    default:
      return true;
  }
}

function isCredentialDelimiter(cp: number): boolean {
  switch (cp) {
    case 0x22: // '"'
    case 0x27: // '\''
    case 0x60: // '`'
    case 0x3c: // '<'
    case 0x3e: // '>'
    case 0x2c: // ','
    case 0x3b: // ';'
    case 0x28: // '('
    case 0x29: // ')'
    case 0x5b: // '['
    case 0x5d: // ']'
    case 0x7b: // '{'
    case 0x7d: // '}'
    case 0x5c: // '\\'
    case 0x26: // '&'
      return true;
    default:
      return false;
  }
}

function isCredentialBodyCode(cp: number): boolean {
  return cp > 0x20 && cp < 0x7f && !isCredentialDelimiter(cp);
}

function isBasicTokenCode(cp: number): boolean {
  return (
    isAsciiAlnum(cp) ||
    cp === 0x2b || // '+'
    cp === 0x2f || // '/'
    cp === 0x3d || // '='
    cp === 0x3a || // ':'
    cp === 0x2d || // '-'
    cp === 0x5f // '_'
  );
}

function isAuthSeparator(cp: number): boolean {
  return (
    cp === 0x20 ||
    cp === 0x09 ||
    cp === 0x0a ||
    cp === 0x0d ||
    cp === 0x0b ||
    cp === 0x0c ||
    cp === 0x2b // '+'
  );
}

function isV1Whitespace(cp: number): boolean {
  return (
    cp === 0x20 ||
    cp === 0x09 ||
    cp === 0x0a ||
    cp === 0x0d ||
    cp === 0x0b ||
    cp === 0x0c
  );
}

function isChallengeValueBadStart(cp: number): boolean {
  switch (cp) {
    case 0x20:
    case 0x09:
    case 0x0a:
    case 0x0d:
    case 0x2c: // ','
    case 0x3b: // ';'
    case 0x3a: // ':'
    case 0x7d: // '}'
    case 0x5d: // ']'
    case 0x29: // ')'
    case 0x22: // '"'
    case 0x27: // '\''
    case 0x5c: // '\\'
    case 0x3c: // '<'
    case 0x3e: // '>'
    case 0x26: // '&'
      return true;
    default:
      return false;
  }
}

function isChallengeAfterCloseOk(cp: number): boolean {
  switch (cp) {
    case 0x20:
    case 0x09:
    case 0x0a:
    case 0x0d:
    case 0x2c: // ','
    case 0x3b: // ';'
    case 0x29: // ')'
    case 0x5d: // ']'
    case 0x7d: // '}'
    case 0x22: // '"'
    case 0x27: // '\''
    case 0x3c: // '<'
      return true;
    default:
      return false;
  }
}

/**
 * Strict RFC 9110 §5.6.2 unquoted challenge parameter value guard:
 * `tchar`-only, `<= 64` chars, rejecting `:`, `/`, `=`, `+`, and JWT `a.b.c` (>= 2 dots).
 */
function isStrictUnquotedChallengeValue(
  cps: ArrayLike<number>,
  start: number,
  end: number,
): boolean {
  const len = end - start;
  if (len <= 0 || len > MAX_UNQUOTED_CHALLENGE_VALUE_LEN) return false;
  let dots = 0;
  for (let i = start; i < end; i += 1) {
    const c = cps[i]!;
    if (c === 0x2e) {
      dots += 1;
      if (dots >= 2) return false;
      continue;
    }
    if (isAsciiAlnum(c)) continue;
    switch (c) {
      case 0x21: // !
      case 0x23: // #
      case 0x24: // $
      case 0x25: // %
      case 0x26: // &
      case 0x27: // '
      case 0x2a: // *
      case 0x2d: // -
      case 0x5e: // ^
      case 0x5f: // _
      case 0x60: // `
      case 0x7c: // |
      case 0x7e: // ~
        continue;
      default:
        return false;
    }
  }
  return true;
}

/** Locale-independent ASCII lowercasing. */
export function toAsciiLowerCase(input: string): string {
  if (typeof input !== "string" || input.length === 0) return "";
  let out = "";
  let last = 0;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x41 && code <= 0x5a) {
      if (i > last) out += input.slice(last, i);
      out += String.fromCharCode(code + 0x20);
      last = i + 1;
    }
  }
  if (last === 0) return input;
  if (last < input.length) out += input.slice(last);
  return out;
}

function startsWithAsciiCiString(text: string, offset: number, targetLower: string): boolean {
  const tLen = targetLower.length;
  if (offset < 0 || offset + tLen > text.length) return false;
  for (let k = 0; k < tLen; k += 1) {
    let c = text.charCodeAt(offset + k);
    if (c >= 0x41 && c <= 0x5a) c += 0x20;
    if (c !== targetLower.charCodeAt(k)) return false;
  }
  return true;
}

function startsWithAsciiCiCps(
  cps: ArrayLike<number>,
  offset: number,
  targetLower: string,
): boolean {
  const tLen = targetLower.length;
  if (offset < 0 || offset + tLen > cps.length) return false;
  for (let k = 0; k < tLen; k += 1) {
    let c = cps[offset + k]!;
    if (c >= 0x41 && c <= 0x5a) c += 0x20;
    if (c !== targetLower.charCodeAt(k)) return false;
  }
  return true;
}

function startsWithCps(
  cps: ArrayLike<number>,
  offset: number,
  target: ArrayLike<number>,
): boolean {
  const tLen = target.length;
  if (offset < 0 || offset + tLen > cps.length) return false;
  for (let k = 0; k < tLen; k += 1) {
    if (cps[offset + k] !== target[k]) return false;
  }
  return true;
}

function cpsToAsciiLowerString(cps: ArrayLike<number>, start: number, end: number): string {
  const len = end - start;
  if (len <= 0) return "";
  const codes = new Array<number>(len);
  let hasAstral = false;
  for (let i = 0; i < len; i += 1) {
    let c = cps[start + i]!;
    if (c >= 0x41 && c <= 0x5a) c += 0x20;
    if (c > 0xffff) hasAstral = true;
    codes[i] = c;
  }
  if (!hasAstral && len <= 4096) {
    return String.fromCharCode(...codes);
  }
  let out = "";
  for (let i = 0; i < len; i += 1) {
    const c = codes[i]!;
    out += c <= 0xffff ? String.fromCharCode(c) : String.fromCodePoint(c);
  }
  return out;
}

function cpsToString(cps: ArrayLike<number>, start = 0, end = cps.length): string {
  const total = end - start;
  if (total <= 0) return "";
  let out = "";
  const CHUNK = 4096;
  const buf = new Array<number>(Math.min(total, CHUNK));
  let pos = start;
  while (pos < end) {
    const chunkEnd = Math.min(end, pos + CHUNK);
    let bufLen = 0;
    let hasAstral = false;
    for (let i = pos; i < chunkEnd; i += 1) {
      const c = cps[i]!;
      if (c > 0xffff) {
        hasAstral = true;
        break;
      }
      buf[bufLen] = c;
      bufLen += 1;
    }
    if (!hasAstral) {
      if (bufLen < buf.length) buf.length = bufLen;
      out += String.fromCharCode(...buf);
      pos = chunkEnd;
    } else {
      for (let i = pos; i < chunkEnd; i += 1) {
        const c = cps[i]!;
        out += c <= 0xffff ? String.fromCharCode(c) : String.fromCodePoint(c);
      }
      pos = chunkEnd;
    }
  }
  return out;
}

function isLoneSurrogateAt(text: string, index: number): boolean {
  const code = text.charCodeAt(index);
  if (code >= 0xd800 && code <= 0xdbff) {
    if (index + 1 >= text.length) return true;
    const next = text.charCodeAt(index + 1);
    return next < 0xdc00 || next > 0xdfff;
  }
  if (code >= 0xdc00 && code <= 0xdfff) {
    if (index === 0) return true;
    const prev = text.charCodeAt(index - 1);
    return prev < 0xd800 || prev > 0xdbff;
  }
  return false;
}

/** Returns `true` if `value` contains any unpaired UTF-16 surrogate code unit. */
export function containsLoneSurrogate(value: unknown): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) return true;
      const next = value.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/** Returns `true` iff `value` is a string with no lone UTF-16 surrogates. */
export function isWellFormedUtf8String(value: unknown): value is string {
  return typeof value === "string" && !containsLoneSurrogate(value);
}

/** Returns `true` if `value` contains C0 controls, DEL, C1 controls, or U+2028/U+2029. */
export function containsControlChar(value: unknown): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  for (let i = 0; i < value.length; i += 1) {
    if (isDisallowedControlCode(value.charCodeAt(i))) return true;
  }
  return false;
}

/** Returns `true` if `value` contains whitespace or any disallowed control character. */
export function containsWhitespaceOrControl(value: unknown): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (isDisallowedControlCode(code) || code === 0x20 || /\s/.test(value[i]!)) {
      return true;
    }
  }
  return false;
}

/**
 * Returns `true` if `value` contains a separator-anchored Paymos credential prefix
 * of length >= 3 (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`), catching even bare
 * 3-character prefixes while allowing benign identifiers like `inv_orders_live_1`,
 * `orders_live_1`, `task_live_1`, `inv_desk_live_1`, and `inv_work_test_1`.
 */
export function containsAnchoredSecretPrefix(value: unknown): boolean {
  if (typeof value !== "string" || value.length < 3) return false;
  const n = value.length;
  for (let i = 0; i <= n - 3; i += 1) {
    if (i > 0 && isAsciiAlnum(value.charCodeAt(i - 1))) continue;
    const c0 = value.charCodeAt(i);
    if (
      c0 !== 0x70 &&
      c0 !== 0x50 &&
      c0 !== 0x72 &&
      c0 !== 0x52 &&
      c0 !== 0x73 &&
      c0 !== 0x53 &&
      c0 !== 0x77 &&
      c0 !== 0x57
    ) {
      continue;
    }
    for (const pref of SHORT_ANCHORED_PREFIXES) {
      if (startsWithAsciiCiString(value, i, pref)) return true;
    }
  }
  return false;
}

/** Returns a log-safe masked representation of a Paymos key (e.g. `pk_test_****`). */
export function maskKey(key: string | null | undefined): string {
  if (typeof key !== "string" || key.trim() === "") return "(not configured)";
  if (containsControlChar(key) || containsLoneSurrogate(key)) return "(invalid)";
  const scrubbed = scrubControlChars(key).trim();
  if (scrubbed === "") return "(not configured)";
  for (const prefix of CREDENTIAL_PREFIXES) {
    if (startsWithAsciiCiString(scrubbed, 0, prefix)) {
      return `${scrubbed.slice(0, prefix.length)}****`;
    }
  }
  if (scrubbed.length <= 4) return "****";
  let cut = 4;
  const code = scrubbed.charCodeAt(cut - 1);
  if (code >= 0xd800 && code <= 0xdbff) cut -= 1;
  return cut === 0 ? "****" : `${scrubbed.slice(0, cut)}****`;
}

// ---------------------------------------------------------------------------
// Strictly O(N) ECMA-48 control-string & ANSI scrubbing with monotonic watermarks
// ---------------------------------------------------------------------------

function scanControlStringTermStr(
  text: string,
  bodyStart: number,
  allowBel: boolean,
  wm: CtrlStringWatermark,
): number {
  const n = text.length;
  if (bodyStart <= wm.nextTerm) {
    if (wm.termEnd >= 0) return wm.termEnd;
    if (bodyStart < wm.nextTerm) return -1;
  }
  let j = bodyStart;
  while (j < n) {
    const code = text.charCodeAt(j);
    if ((allowBel && code === 0x07) || code === 0x9c) {
      wm.nextTerm = j;
      wm.termEnd = j + 1;
      return j + 1;
    }
    if (code === 0x1b) {
      if (j + 1 < n && text.charCodeAt(j + 1) === 0x5c) {
        wm.nextTerm = j;
        wm.termEnd = j + 2;
        return j + 2;
      }
      wm.nextTerm = j;
      wm.termEnd = -1;
      return -1;
    }
    if (
      code === 0x0a ||
      code === 0x0d ||
      code === 0x90 ||
      code === 0x98 ||
      code === 0x9b ||
      code === 0x9d ||
      code === 0x9e ||
      code === 0x9f
    ) {
      wm.nextTerm = j;
      wm.termEnd = -1;
      return -1;
    }
    j += 1;
  }
  wm.nextTerm = n;
  wm.termEnd = -1;
  return -1;
}

function consumeCsiTailStr(text: string, start: number, fallback: number): number {
  const n = text.length;
  let j = start;
  while (j < n) {
    const c = text.charCodeAt(j);
    if (c >= 0x30 && c <= 0x3f) j += 1;
    else break;
  }
  while (j < n) {
    const c = text.charCodeAt(j);
    if (c >= 0x20 && c <= 0x2f) j += 1;
    else break;
  }
  if (j < n) {
    const c = text.charCodeAt(j);
    if (c >= 0x40 && c <= 0x7e) return j + 1;
  }
  return fallback;
}

function consume7BitEscStr(
  text: string,
  i: number,
  oscWm: CtrlStringWatermark,
  stWm: CtrlStringWatermark,
): number {
  const n = text.length;
  if (i + 1 >= n) return i + 1;
  const next = text.charCodeAt(i + 1);
  if (next === 0x5b) {
    if (text.startsWith(REDACTED, i + 1)) return i + 1;
    return consumeCsiTailStr(text, i + 2, i + 1);
  }
  const csKind = classify7BitCSKind(next);
  if (csKind !== CS_KIND_NONE) {
    const allowBel = csKind === CS_KIND_OSC;
    const wm = allowBel ? oscWm : stWm;
    const end = scanControlStringTermStr(text, i + 2, allowBel, wm);
    return end >= 0 ? end : i + 1;
  }
  if (next >= 0x20 && next <= 0x2f) {
    let j = i + 1;
    const limit = Math.min(n, i + 1 + MAX_ESC_NF_INTERMEDIATES);
    while (j < limit) {
      const c = text.charCodeAt(j);
      if (c >= 0x20 && c <= 0x2f) j += 1;
      else break;
    }
    if (j > i + 1 && j < n) {
      const fin = text.charCodeAt(j);
      if (fin >= 0x30 && fin <= 0x7e) return j + 1;
    }
    return i + 1;
  }
  if (is2ByteEcma48EscCode(next)) {
    return i + 2;
  }
  return i + 1;
}

/**
 * Strips 7-bit and 8-bit C1 ANSI CSI, OSC, DCS/SOS/PM/APC, nF ESC, 2-byte ESC,
 * lone UTF-16 surrogates, and C0/DEL/C1 controls in strictly O(N) time using
 * monotonic watermarks, converting CRLF/CR/LF/TAB/U+2028/U+2029 to single spaces.
 */
export function scrubControlChars(text: string | null | undefined): string {
  if (typeof text !== "string" || text.length === 0) return "";
  const n = text.length;
  const out: string[] = [];
  const oscWm: CtrlStringWatermark = { nextTerm: -1, termEnd: -1 };
  const stWm: CtrlStringWatermark = { nextTerm: -1, termEnd: -1 };

  let i = 0;
  while (i < n) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdfff && isLoneSurrogateAt(text, i)) {
      i += 1;
      continue;
    }
    if (code === 0x1b) {
      i = consume7BitEscStr(text, i, oscWm, stWm);
      continue;
    }
    if (code === 0x9b) {
      i = consumeCsiTailStr(text, i + 1, i + 1);
      continue;
    }
    const c1Kind = classifyC1CSKind(code);
    if (c1Kind !== CS_KIND_NONE) {
      const allowBel = c1Kind === CS_KIND_OSC;
      const wm = allowBel ? oscWm : stWm;
      const end = scanControlStringTermStr(text, i + 1, allowBel, wm);
      i = end >= 0 ? end : i + 1;
      continue;
    }
    if (code === 0x0d && i + 1 < n && text.charCodeAt(i + 1) === 0x0a) {
      out.push(" ");
      i += 2;
      continue;
    }
    if (
      code === 0x0d ||
      code === 0x0a ||
      code === 0x09 ||
      code === 0x2028 ||
      code === 0x2029
    ) {
      out.push(" ");
    } else if (!isDisallowedControlCode(code)) {
      out.push(text[i]!);
    }
    i += 1;
  }
  return out.join("");
}

// ---------------------------------------------------------------------------
// Multi-pass O(N) escape decoder & Wave 52 multi-view control-stripped builder
// ---------------------------------------------------------------------------

function buildInitialView(text: string): MappedView {
  const n = text.length;
  const cps = new Int32Array(n);
  const starts = new Int32Array(n);
  const ends = new Int32Array(n);
  const levels = new Int32Array(n);
  let out = 0;

  for (let i = 0; i < n; ) {
    const cu = text.charCodeAt(i);
    if (cu >= 0xd800 && cu <= 0xdbff && i + 1 < n) {
      const lo = text.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdfff) {
        cps[out] = 0x10000 + ((cu - 0xd800) << 10) + (lo - 0xdc00);
        starts[out] = i;
        ends[out] = i + 2;
        out += 1;
        i += 2;
        continue;
      }
    }
    cps[out] = cu;
    starts[out] = i;
    ends[out] = i + 1;
    out += 1;
    i += 1;
  }

  const finalCps = out === n ? cps : cps.subarray(0, out);
  const finalStarts = out === n ? starts : starts.subarray(0, out);
  const finalEnds = out === n ? ends : ends.subarray(0, out);
  const finalLevels = out === n ? levels : levels.subarray(0, out);
  const { meta, hash, posHash, scanMask } = computeViewMetaAndHashes(
    finalCps,
    finalStarts,
    finalEnds,
    finalLevels,
    out,
  );
  return {
    cps: finalCps,
    origStarts: finalStarts,
    origEnds: finalEnds,
    bsLevel: finalLevels,
    meta,
    hash,
    posHash,
    scanMask,
    decodePass: 0,
  };
}

function isValidPercentCps(cps: ArrayLike<number>, i: number): boolean {
  return (
    i + 2 < cps.length &&
    cps[i] === 0x25 &&
    isHexCode(cps[i + 1]!) &&
    isHexCode(cps[i + 2]!)
  );
}

function jsonControlEscapeCode(cp: number): number {
  switch (cp) {
    case 0x6e: // 'n'
      return 0x0a;
    case 0x72: // 'r'
      return 0x0d;
    case 0x74: // 't'
      return 0x09;
    case 0x62: // 'b'
      return 0x08;
    case 0x66: // 'f'
      return 0x0c;
    default:
      return -1;
  }
}

function hasDecodableEscapeBounded(cps: ArrayLike<number>, n: number): boolean {
  for (let i = 0; i < n; i += 1) {
    const ch = cps[i]!;
    if (ch === 0x25 && i + 2 < n && isHexCode(cps[i + 1]!) && isHexCode(cps[i + 2]!)) {
      return true;
    }
    if (ch === 0x5c) {
      const bsStart = i;
      while (i < n && cps[i] === 0x5c) i += 1;
      const k = i - bsStart;
      if (i >= n) return false;
      const nxt = cps[i]!;
      if (nxt === 0x22 || nxt === 0x27) {
        if (k % 2 === 1) return true;
      } else if (
        nxt === 0x2f ||
        jsonControlEscapeCode(nxt) >= 0 ||
        ((nxt === 0x78 || nxt === 0x58) && isNHexCpsBounded(cps, i + 1, 2, n)) ||
        (nxt === 0x55 && isNHexCpsBounded(cps, i + 1, 8, n)) ||
        ((nxt === 0x75 || nxt === 0x55) &&
          (isNHexCpsBounded(cps, i + 1, 4, n) ||
            (i + 1 < n && cps[i + 1] === 0x7b && parseBracedUnicodeCpsBounded(cps, i + 1, n) !== null)))
      ) {
        return true;
      }
      i -= 1;
    }
  }
  return false;
}

function parseBracedUnicodeCpsBounded(
  cps: ArrayLike<number>,
  braceIdx: number,
  n: number,
): { closeIdx: number; cp: number } | null {
  if (braceIdx >= n || cps[braceIdx] !== 0x7b) return null;
  let p = braceIdx + 1;
  let sawZero = false;
  while (p < n && cps[p] === 0x30) {
    sawZero = true;
    p += 1;
  }
  const sigStart = p;
  let sigDigits = 0;
  while (p < n && sigDigits < 6 && isHexCode(cps[p]!)) {
    p += 1;
    sigDigits += 1;
  }
  if ((!sawZero && sigDigits === 0) || p >= n || cps[p] !== 0x7d) return null;
  let val = 0;
  for (let k = sigStart; k < p; k += 1) {
    val = (val << 4) | hexValue(cps[k]!);
  }
  if (val > 0x10ffff) return null;
  return { closeIdx: p, cp: val };
}

function parse8HexUnicodeCpsBounded(
  cps: ArrayLike<number>,
  start: number,
  n: number,
): number | null {
  if (!isNHexCpsBounded(cps, start, 8, n)) return null;
  let val = 0;
  for (let k = start; k < start + 8; k += 1) {
    val = (val << 4) | hexValue(cps[k]!);
  }
  if (val > 0x10ffff) return null;
  return val;
}

function isNonQuoteBackslashEscapeTargetBounded(
  cps: ArrayLike<number>,
  idx: number,
  n: number,
): boolean {
  if (idx >= n) return false;
  const nxt = cps[idx]!;
  if (nxt === 0x2f) return true;
  if (jsonControlEscapeCode(nxt) >= 0) return true;
  if ((nxt === 0x78 || nxt === 0x58) && isNHexCpsBounded(cps, idx + 1, 2, n)) return true;
  if (nxt === 0x55 && parse8HexUnicodeCpsBounded(cps, idx + 1, n) !== null) return true;
  if (nxt === 0x75 || nxt === 0x55) {
    if (isNHexCpsBounded(cps, idx + 1, 4, n)) return true;
    if (parseBracedUnicodeCpsBounded(cps, idx + 1, n) !== null) return true;
  }
  return false;
}

function hasDecodableEscape(cps: ArrayLike<number>): boolean {
  return hasDecodableEscapeBounded(cps, cps.length);
}

function decodeHighPercentBytes(
  rawBytes: readonly number[],
  spanStart: number,
  spanEnd: number,
  outCps: Int32Array,
  outStarts: Int32Array,
  outEnds: Int32Array,
  outLevels: Int32Array,
  outIdx: number,
): number {
  const len = rawBytes.length;
  let bi = 0;
  let pos = outIdx;
  while (bi < len) {
    const b0 = rawBytes[bi]!;
    let decoded = -1;
    let width = 1;

    if (b0 >= 0xc2 && b0 <= 0xdf && bi + 1 < len) {
      const b1 = rawBytes[bi + 1]!;
      if ((b1 & 0xc0) === 0x80) {
        decoded = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
        width = 2;
      }
    } else if (b0 >= 0xe0 && b0 <= 0xef && bi + 2 < len) {
      const b1 = rawBytes[bi + 1]!;
      const b2 = rawBytes[bi + 2]!;
      if ((b1 & 0xc0) === 0x80 && (b2 & 0xc0) === 0x80) {
        const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
        if (cp >= 0x800 && !(cp >= 0xd800 && cp <= 0xdfff)) {
          decoded = cp;
          width = 3;
        }
      }
    } else if (b0 >= 0xf0 && b0 <= 0xf4 && bi + 3 < len) {
      const b1 = rawBytes[bi + 1]!;
      const b2 = rawBytes[bi + 2]!;
      const b3 = rawBytes[bi + 3]!;
      if ((b1 & 0xc0) === 0x80 && (b2 & 0xc0) === 0x80 && (b3 & 0xc0) === 0x80) {
        const cp =
          ((b0 & 0x07) << 18) |
          ((b1 & 0x3f) << 12) |
          ((b2 & 0x3f) << 6) |
          (b3 & 0x3f);
        if (cp >= 0x10000 && cp <= 0x10ffff) {
          decoded = cp;
          width = 4;
        }
      }
    }

    if (decoded >= 0) {
      outCps[pos] = decoded;
    } else if (isRawC1SequenceByte(b0)) {
      outCps[pos] = b0;
    } else {
      outCps[pos] = 0xfffd;
    }
    outStarts[pos] = spanStart;
    outEnds[pos] = spanEnd;
    outLevels[pos] = 0;
    pos += 1;
    bi += width;
  }
  return pos;
}

interface DecodeIntoResult {
  readonly outLen: number;
  readonly changed: boolean;
  readonly winScanMask: number;
  readonly decodedNewCtrl: boolean;
}

function isControlForFollowUp(r: number): boolean {
  return (
    r === 0x1b ||
    r === 0x7f ||
    r === 0xfffd ||
    (r >= 0x80 && r <= 0x9f) ||
    isLoneSurrogateCode(r) ||
    (r <= 0x1f && r !== 0x0a && r !== 0x0d && r !== 0x09)
  );
}

/**
 * Zero-allocation single-pass escape decoder writing directly into reusable
 * `StripScratchBuffers` (`dst`) for `[0..n)` of `src`. Decoding never expands
 * codepoint length (`outLen <= n`).
 */
function decodeOnePassInto(
  s: Int32Array,
  inStarts: Int32Array,
  inEnds: Int32Array,
  inLevels: Int32Array,
  n: number,
  nextPass: number,
  dst: StripScratchBuffers,
): DecodeIntoResult {
  const outCps = dst.cps;
  const outStarts = dst.starts;
  const outEnds = dst.ends;
  const outLevels = dst.levels;
  let outLen = 0;
  let changed = false;
  let winScanMask = 0;
  let decodedNewCtrl = false;

  const pushEmitted = (cp: number, st: number, en: number, lv: number, isDecoded: boolean): void => {
    if (isDecoded && !decodedNewCtrl && isControlForFollowUp(cp)) {
      decodedNewCtrl = true;
    }
    if (winScanMask !== SCAN_MASK_ALL && outLen > 0) {
      winScanMask = updateScanMaskPair(winScanMask, outCps[outLen - 1]!, cp);
    }
    outCps[outLen] = cp;
    outStarts[outLen] = st;
    outEnds[outLen] = en;
    outLevels[outLen] = lv;
    outLen += 1;
  };

  for (let i = 0; i < n; ) {
    const ch = s[i]!;
    if (ch !== 0x5c && ch !== 0x25) {
      pushEmitted(ch, inStarts[i]!, inEnds[i]!, inLevels[i]!, false);
      i += 1;
      continue;
    }

    if (ch === 0x5c) {
      let bsEnd = i;
      while (bsEnd < n && s[bsEnd] === 0x5c) bsEnd += 1;
      const k = bsEnd - i;
      if (bsEnd < n && (s[bsEnd] === 0x22 || s[bsEnd] === 0x27)) {
        if (k % 2 === 0) {
          for (let t = i; t < bsEnd; t += 1) {
            pushEmitted(s[t]!, inStarts[t]!, inEnds[t]!, inLevels[t]!, false);
          }
          i = bsEnd;
          continue;
        }
        if (k % 4 === 1) {
          const litPairs = (k - 1) >> 1;
          for (let m = 0; m < litPairs; m += 1) {
            pushEmitted(0x5c, inStarts[i + m * 2]!, inEnds[i + m * 2 + 1]!, 0, true);
          }
          pushEmitted(s[bsEnd]!, inStarts[bsEnd - 1]!, inEnds[bsEnd]!, nextPass, true);
          changed = true;
          i = bsEnd + 1;
          continue;
        }
        const newCount = (k - 1) >> 1;
        for (let m = 0; m < newCount; m += 1) {
          const st = inStarts[i + m * 2]!;
          const en = m === newCount - 1 ? inEnds[bsEnd - 1]! : inEnds[i + m * 2 + 1]!;
          pushEmitted(0x5c, st, en, 0, true);
        }
        changed = true;
        i = bsEnd;
        continue;
      }

      if (k >= 2) {
        if (bsEnd < n && isNonQuoteBackslashEscapeTargetBounded(s, bsEnd, n)) {
          pushEmitted(0x5c, inStarts[i]!, inEnds[i + 1]!, 0, true);
          changed = true;
          i += 2;
          continue;
        }
        for (let t = i; t < bsEnd; t += 1) {
          pushEmitted(s[t]!, inStarts[t]!, inEnds[t]!, inLevels[t]!, false);
        }
        i = bsEnd;
        continue;
      }
    }

    if (ch === 0x5c && i + 1 < n && (s[i + 1] === 0x75 || s[i + 1] === 0x55)) {
      const braced = parseBracedUnicodeCpsBounded(s, i + 2, n);
      if (braced !== null) {
        const emitted =
          braced.cp > 0x10ffff || isLoneSurrogateCode(braced.cp) ? 0xfffd : braced.cp;
        pushEmitted(emitted, inStarts[i]!, inEnds[braced.closeIdx]!, 0, true);
        changed = true;
        i = braced.closeIdx + 1;
        continue;
      }
    }

    if (ch === 0x5c && i + 1 < n && s[i + 1] === 0x55 && isNHexCpsBounded(s, i + 2, 8, n)) {
      const cp8 = parse8HexUnicodeCpsBounded(s, i + 2, n);
      const emitted = cp8 !== null && !isLoneSurrogateCode(cp8) ? cp8 : 0xfffd;
      pushEmitted(emitted, inStarts[i]!, inEnds[i + 9]!, 0, true);
      changed = true;
      i += 10;
      continue;
    }

    if (
      ch === 0x5c &&
      i + 1 < n &&
      (s[i + 1] === 0x75 || s[i + 1] === 0x55) &&
      isNHexCpsBounded(s, i + 2, 4, n)
    ) {
      const cu =
        (hexValue(s[i + 2]!) << 12) |
        (hexValue(s[i + 3]!) << 8) |
        (hexValue(s[i + 4]!) << 4) |
        hexValue(s[i + 5]!);
      if (
        cu >= 0xd800 &&
        cu <= 0xdbff &&
        i + 11 < n &&
        s[i + 6] === 0x5c &&
        (s[i + 7] === 0x75 || s[i + 7] === 0x55) &&
        isNHexCpsBounded(s, i + 8, 4, n)
      ) {
        const lo =
          (hexValue(s[i + 8]!) << 12) |
          (hexValue(s[i + 9]!) << 8) |
          (hexValue(s[i + 10]!) << 4) |
          hexValue(s[i + 11]!);
        if (lo >= 0xdc00 && lo <= 0xdfff) {
          pushEmitted(
            0x10000 + ((cu - 0xd800) << 10) + (lo - 0xdc00),
            inStarts[i]!,
            inEnds[i + 11]!,
            0,
            true,
          );
          changed = true;
          i += 12;
          continue;
        }
      }
      pushEmitted(isLoneSurrogateCode(cu) ? 0xfffd : cu, inStarts[i]!, inEnds[i + 5]!, 0, true);
      changed = true;
      i += 6;
      continue;
    }

    if (
      ch === 0x5c &&
      i + 1 < n &&
      (s[i + 1] === 0x78 || s[i + 1] === 0x58) &&
      isNHexCpsBounded(s, i + 2, 2, n)
    ) {
      const cp = (hexValue(s[i + 2]!) << 4) | hexValue(s[i + 3]!);
      pushEmitted(cp, inStarts[i]!, inEnds[i + 3]!, 0, true);
      changed = true;
      i += 4;
      continue;
    }

    if (ch === 0x5c && i + 1 < n) {
      const nxt = s[i + 1]!;
      if (nxt === 0x2f) {
        pushEmitted(0x2f, inStarts[i]!, inEnds[i + 1]!, 0, true);
        changed = true;
        i += 2;
        continue;
      }
      const ctrl = jsonControlEscapeCode(nxt);
      if (ctrl >= 0) {
        pushEmitted(ctrl, inStarts[i]!, inEnds[i + 1]!, 0, true);
        changed = true;
        i += 2;
        continue;
      }
    }

    if (ch === 0x25 && i + 2 < n && isHexCode(s[i + 1]!) && isHexCode(s[i + 2]!)) {
      const bVal = (hexValue(s[i + 1]!) << 4) | hexValue(s[i + 2]!);
      if (bVal < 0x80) {
        pushEmitted(bVal, inStarts[i]!, inEnds[i + 2]!, 0, true);
        changed = true;
        i += 3;
        continue;
      }
      const runStart = i;
      const rawBytes: number[] = [];
      while (i + 2 < n && s[i] === 0x25 && isHexCode(s[i + 1]!) && isHexCode(s[i + 2]!)) {
        const b = (hexValue(s[i + 1]!) << 4) | hexValue(s[i + 2]!);
        if (b < 0x80) break;
        rawBytes.push(b);
        i += 3;
      }
      const beforeOut = outLen;
      outLen = decodeHighPercentBytes(
        rawBytes,
        inStarts[runStart]!,
        inEnds[i - 1]!,
        outCps,
        outStarts,
        outEnds,
        outLevels,
        outLen,
      );
      for (let p = beforeOut; p < outLen; p += 1) {
        const cp = outCps[p]!;
        if (!decodedNewCtrl && isControlForFollowUp(cp)) decodedNewCtrl = true;
        if (winScanMask !== SCAN_MASK_ALL && p > 0) {
          winScanMask = updateScanMaskPair(winScanMask, outCps[p - 1]!, cp);
        }
      }
      changed = true;
      continue;
    }

    pushEmitted(ch, inStarts[i]!, inEnds[i]!, inLevels[i]!, false);
    i += 1;
  }

  return { outLen, changed, winScanMask, decodedNewCtrl };
}

function decodeOneMappedPass(
  view: MappedView,
): { view: MappedView; changed: boolean } {
  const s = view.cps;
  const inStarts = view.origStarts;
  const inEnds = view.origEnds;
  const inLevels = view.bsLevel;
  const n = s.length;
  const nextPass = view.decodePass + 1;

  // Decoding never expands codepoint count (every decoded sequence consumes >= 1 input cp per output cp).
  const outCps = new Int32Array(n);
  const outStarts = new Int32Array(n);
  const outEnds = new Int32Array(n);
  const outLevels = new Int32Array(n);
  const tmpBuf: StripScratchBuffers = {
    cps: outCps,
    starts: outStarts,
    ends: outEnds,
    levels: outLevels,
    meta: new Uint8Array(0),
  };
  const { outLen, changed } = decodeOnePassInto(s, inStarts, inEnds, inLevels, n, nextPass, tmpBuf);
  const useSubarray = outLen > (n >> 1);
  const cpsArr = outLen === n ? outCps : useSubarray ? outCps.subarray(0, outLen) : outCps.slice(0, outLen);
  const startsArr = outLen === n ? outStarts : useSubarray ? outStarts.subarray(0, outLen) : outStarts.slice(0, outLen);
  const endsArr = outLen === n ? outEnds : useSubarray ? outEnds.subarray(0, outLen) : outEnds.slice(0, outLen);
  const levelsArr = outLen === n ? outLevels : useSubarray ? outLevels.subarray(0, outLen) : outLevels.slice(0, outLen);
  const { meta, hash, posHash, scanMask } = computeViewMetaAndHashes(
    cpsArr,
    startsArr,
    endsArr,
    levelsArr,
    outLen,
  );
  return {
    view: {
      cps: cpsArr,
      origStarts: startsArr,
      origEnds: endsArr,
      bsLevel: levelsArr,
      meta,
      hash,
      posHash,
      scanMask,
      decodePass: nextPass,
    },
    changed,
  };
}

interface ViewEscapeProfile {
  readonly hasAnsi: boolean;
  readonly hasNonAnsiCtrl: boolean;
  readonly csMask: number;
  readonly hasEsc: boolean;
  readonly has2ByteIdent: boolean;
  readonly has2ByteAlphaOrUnderscore: boolean;
  readonly has2ByteDigit: boolean;
  readonly has2Byte78: boolean;
  readonly has2ByteOtherDigit: boolean;
  readonly escMinIdx: number;
  readonly escMaxIdx: number;
}

function analyzeViewEscapes(v: MappedView): ViewEscapeProfile {
  const s = v.cps;
  const n = s.length;
  let hasAnsi = false;
  let hasNonAnsiCtrl = false;
  let csMask = CS_KIND_NONE;
  let hasEsc = false;
  let has2ByteIdent = false;
  let has2ByteAlphaOrUnderscore = false;
  let has2ByteDigit = false;
  let has2Byte78 = false;
  let has2ByteOtherDigit = false;
  let escMinIdx = -1;
  let escMaxIdx = -1;

  for (let i = 0; i < n; i += 1) {
    const r = s[i]!;
    if (r >= 0x20 && r <= 0x7e) {
      if (r === 0x25 || r === 0x5c) {
        if (escMinIdx === -1) escMinIdx = i;
        escMaxIdx = i;
      }
      continue;
    }
    if (r === 0x1b) {
      hasAnsi = true;
      hasEsc = true;
      if (i + 1 < n) {
        const nxt = s[i + 1]!;
        if (nxt < 0x80) {
          const k7 = classify7BitCSKind(nxt);
          if (k7 !== CS_KIND_NONE) {
            csMask |= k7;
          } else if (is2ByteEcma48EscCode(nxt) && isIdentCode(nxt)) {
            has2ByteIdent = true;
            if (isAsciiDigit(nxt)) {
              has2ByteDigit = true;
              if (nxt === 0x37 || nxt === 0x38) {
                has2Byte78 = true;
              } else {
                has2ByteOtherDigit = true;
              }
            } else {
              has2ByteAlphaOrUnderscore = true;
            }
          }
        }
      }
      continue;
    }
    if (r === 0x9b) {
      hasAnsi = true;
      continue;
    }
    if (r >= 0x80 && r <= 0x9f) {
      const c1 = classifyC1CSKind(r);
      if (c1 !== CS_KIND_NONE) {
        hasAnsi = true;
        csMask |= c1;
      } else {
        hasNonAnsiCtrl = true;
      }
      continue;
    }
    if (
      r === 0x7f ||
      r === 0xfffd ||
      isLoneSurrogateCode(r) ||
      (r <= 0x1f && r !== 0x0a && r !== 0x0d && r !== 0x09)
    ) {
      hasNonAnsiCtrl = true;
    }
  }

  return {
    hasAnsi,
    hasNonAnsiCtrl,
    csMask,
    hasEsc,
    has2ByteIdent,
    has2ByteAlphaOrUnderscore,
    has2ByteDigit,
    has2Byte78,
    has2ByteOtherDigit,
    escMinIdx,
    escMaxIdx,
  };
}

function popcount5(mask: number): number {
  let m = mask & 0x1f;
  let count = 0;
  while (m !== 0) {
    count += m & 1;
    m >>>= 1;
  }
  return count;
}

function scanControlStringTermCps(
  s: ArrayLike<number>,
  bodyStart: number,
  allowBel: boolean,
  wm: CtrlStringWatermark,
): number {
  const n = s.length;
  if (bodyStart <= wm.nextTerm) {
    if (wm.termEnd >= 0) return wm.termEnd;
    if (bodyStart < wm.nextTerm) return -1;
  }
  let j = bodyStart;
  while (j < n) {
    const c = s[j]!;
    if ((allowBel && c === 0x07) || c === 0x9c) {
      wm.nextTerm = j;
      wm.termEnd = j + 1;
      return j + 1;
    }
    if (c === 0x1b) {
      if (j + 1 < n && s[j + 1] === 0x5c) {
        wm.nextTerm = j;
        wm.termEnd = j + 2;
        return j + 2;
      }
      wm.nextTerm = j;
      wm.termEnd = -1;
      return -1;
    }
    if (
      c === 0x90 ||
      c === 0x98 ||
      c === 0x9b ||
      c === 0x9d ||
      c === 0x9e ||
      c === 0x9f ||
      c === 0x0a ||
      c === 0x0d
    ) {
      wm.nextTerm = j;
      wm.termEnd = -1;
      return -1;
    }
    j += 1;
  }
  wm.nextTerm = n;
  wm.termEnd = -1;
  return -1;
}

function consumeAnsiCps(
  s: ArrayLike<number>,
  i: number,
  csMode: CtrlStringMode,
  unwrapKind: number,
  stripIntro2Byte: boolean,
  mode2Byte: Esc2Mode,
  oscWm: CtrlStringWatermark,
  stWm: CtrlStringWatermark,
): number {
  const n = s.length;
  const r = s[i]!;
  if (r === 0x1b) {
    if (i + 1 >= n) return i + 1;
    const next = s[i + 1]!;
    if (next === 0x5b) {
      if (startsWithCps(s, i + 1, REDACTED_CPS)) return i + 1;
      let j = i + 2;
      while (j < n && s[j]! >= 0x30 && s[j]! <= 0x3f) j += 1;
      while (j < n && s[j]! >= 0x20 && s[j]! <= 0x2f) j += 1;
      if (j < n && s[j]! >= 0x40 && s[j]! <= 0x7e) return j + 1;
      return i + 1;
    }
    if (next < 0x80) {
      const csKind = classify7BitCSKind(next);
      if (csKind !== CS_KIND_NONE) {
        if (csMode === CtrlStringMode.StripNone) {
          return stripIntro2Byte ? i + 2 : i + 1;
        }
        // 5-bit StripSelective honors stripIntro2Byte cleanly for ALL 5 kinds [OSC, DCS, SOS, PM, APC].
        if (csMode === CtrlStringMode.StripSelective && csKind === unwrapKind) {
          return stripIntro2Byte ? i + 2 : i + 1;
        }
        const allowBel = csKind === CS_KIND_OSC;
        const wm = allowBel ? oscWm : stWm;
        const end = scanControlStringTermCps(s, i + 2, allowBel, wm);
        return end >= 0 ? end : i + 1;
      }
    }
    if (next >= 0x20 && next <= 0x2f) {
      let j = i + 1;
      const limit = Math.min(n, i + 1 + MAX_ESC_NF_INTERMEDIATES);
      while (j < limit && s[j]! >= 0x20 && s[j]! <= 0x2f) j += 1;
      if (j > i + 1 && j < n && s[j]! >= 0x30 && s[j]! <= 0x7e) return j + 1;
      return i + 1;
    }
    if (next < 0x80 && is2ByteEcma48EscCode(next)) {
      switch (mode2Byte) {
        case Esc2Mode.All:
          return i + 2;
        case Esc2Mode.NonIdent:
          if (!isIdentCode(next)) return i + 2;
          break;
        case Esc2Mode.VT100:
          // Strips VT100 \x1b7 / \x1b8 and non-identifier 2-byte ESC (\x1b=, \x1b>, \x1b\\)
          // while preserving [A-Za-z_] AND '0'..'6','9' (including \x1b1/\x1b2/\x1b5/\x1b6
          // for v\x1b7\x1b1= and HMAC-SHA\x1b7\x1b256 / HMAC-SHA2\x1b8\x1b56 / HMAC-SHA25\x1b7\x1b6).
          if (!isIdentCode(next) || next === 0x37 || next === 0x38) return i + 2;
          break;
        case Esc2Mode.NonAlpha:
          if (!isAsciiAlpha(next) && next !== 0x5f) return i + 2;
          break;
        default:
          break;
      }
    }
    return i + 1;
  }
  if (r === 0x9b) {
    let j = i + 1;
    while (j < n && s[j]! >= 0x30 && s[j]! <= 0x3f) j += 1;
    while (j < n && s[j]! >= 0x20 && s[j]! <= 0x2f) j += 1;
    if (j < n && s[j]! >= 0x40 && s[j]! <= 0x7e) return j + 1;
    return i + 1;
  }
  const c1Kind = classifyC1CSKind(r);
  if (c1Kind !== CS_KIND_NONE) {
    if (csMode === CtrlStringMode.StripNone) return i + 1;
    if (csMode === CtrlStringMode.StripSelective && c1Kind === unwrapKind) return i + 1;
    const allowBel = c1Kind === CS_KIND_OSC;
    const wm = allowBel ? oscWm : stWm;
    const end = scanControlStringTermCps(s, i + 1, allowBel, wm);
    return end >= 0 ? end : i + 1;
  }
  return i;
}

interface StripResult {
  readonly outLen: number;
  readonly changed: boolean;
  readonly hasEscapeChar: boolean;
  readonly outEscMin: number;
  readonly outEscMax: number;
  readonly hash: number;
  readonly posHash: number;
  readonly scanMask: number;
}

function stripMappedControls(
  view: MappedView,
  scratch: StripScratchBuffers,
  stripAllControls: boolean,
  csMode: CtrlStringMode,
  unwrapKind: number,
  stripIntro2Byte: boolean,
  mode2Byte: Esc2Mode,
  baseHasEsc: boolean,
): StripResult {
  const s = view.cps;
  const inStarts = view.origStarts;
  const inEnds = view.origEnds;
  const inLevels = view.bsLevel;
  const n = s.length;

  const outCps = scratch.cps;
  const outStarts = scratch.starts;
  const outEnds = scratch.ends;
  const outLevels = scratch.levels;
  const outMeta = scratch.meta;
  let outLen = 0;
  let changed = false;
  let outEscMin = -1;
  let outEscMax = -1;
  let hash = 0x811c9dc5;
  let posHash = 0x9e3779b9;
  let scanMask = 0;
  let prevEnd = 0;
  let prevCp = 0;
  const oscWm: CtrlStringWatermark = { nextTerm: -1, termEnd: -1 };
  const stWm: CtrlStringWatermark = { nextTerm: -1, termEnd: -1 };

  for (let i = 0; i < n; ) {
    const r = s[i]!;
    if (r < 0x20 || r >= 0x7f) {
      if (
        r === 0x1b ||
        r === 0x9b ||
        r === 0x90 ||
        r === 0x98 ||
        r === 0x9d ||
        r === 0x9e ||
        r === 0x9f
      ) {
        changed = true;
        i = consumeAnsiCps(
          s,
          i,
          csMode,
          unwrapKind,
          stripIntro2Byte,
          mode2Byte,
          oscWm,
          stWm,
        );
        continue;
      }
      if (
        stripAllControls &&
        (r === 0xfffd ||
          isLoneSurrogateCode(r) ||
          r === 0x7f ||
          (r >= 0x80 && r <= 0x9f) ||
          (r <= 0x1f && r !== 0x0a && r !== 0x0d && r !== 0x09))
      ) {
        changed = true;
        i += 1;
        continue;
      }
    } else if (baseHasEsc && (r === 0x25 || r === 0x5c)) {
      if (outEscMin === -1) outEscMin = outLen;
      outEscMax = outLen;
    }

    const st = inStarts[i]!;
    const en = inEnds[i]!;
    const lv = inLevels[i]!;
    const m =
      (outLen > 0 && st !== prevEnd ? 1 : 0) |
      ((lv & 0x07) << 1) |
      ((r === 0x0a || r === 0x0d) && en - st === 1 ? 16 : 0);
    prevEnd = en;

    hash = Math.imul(hash ^ r ^ (m << 24), 0x01000193);
    posHash = Math.imul(posHash ^ ((st << 13) | (st >>> 19)) ^ en, 0x85ebca6b);

    if (scanMask !== SCAN_MASK_ALL && outLen > 0) {
      scanMask = updateScanMaskPair(scanMask, prevCp, r);
    }
    prevCp = r;

    outCps[outLen] = r;
    outStarts[outLen] = st;
    outEnds[outLen] = en;
    outLevels[outLen] = lv;
    outMeta[outLen] = m;
    outLen += 1;
    i += 1;
  }
  return {
    outLen,
    changed,
    hasEscapeChar: outEscMin >= 0,
    outEscMin,
    outEscMax,
    hash: hash >>> 0,
    posHash: posHash >>> 0,
    scanMask,
  };
}

function cpsEqualLen(a: ArrayLike<number>, b: ArrayLike<number>, len: number): boolean {
  for (let i = 0; i < len; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function cpsEqual(a: ArrayLike<number>, b: ArrayLike<number>): boolean {
  if (a.length !== b.length) return false;
  return cpsEqualLen(a, b, a.length);
}

interface SeenEntry {
  readonly cps: Int32Array | null;
  readonly meta: Uint8Array | null;
  readonly len: number;
  readonly hash: number;
  readonly posHash: number;
  maxRemPasses: number;
}

class SeenViewCache {
  private readonly buckets = new Map<number, SeenEntry[]>();
  private exactStoredCps = 0;

  checkAndRecord(
    cps: Int32Array,
    meta: Uint8Array,
    len: number,
    hash: number,
    posHash: number,
    remPasses: number,
  ): { readonly alreadyScanned: boolean; readonly shouldDecode: boolean } {
    const key = (hash ^ posHash) >>> 0;
    const bucket = this.buckets.get(key);
    if (bucket !== undefined) {
      for (let i = 0; i < bucket.length; i += 1) {
        const existing = bucket[i]!;
        if (
          existing.len === len &&
          existing.hash === hash &&
          existing.posHash === posHash &&
          (existing.cps === null ||
            (cpsEqualLen(existing.cps, cps, len) && cpsEqualLen(existing.meta!, meta, len)))
        ) {
          if (remPasses > existing.maxRemPasses) {
            existing.maxRemPasses = remPasses;
            return { alreadyScanned: true, shouldDecode: true };
          }
          return { alreadyScanned: true, shouldDecode: false };
        }
      }
    }

    let entry: SeenEntry;
    if (this.exactStoredCps + len <= MAX_SEEN_EXACT_CPS) {
      this.exactStoredCps += len;
      entry = {
        cps: cps.slice(0, len),
        meta: meta.slice(0, len),
        len,
        hash,
        posHash,
        maxRemPasses: remPasses,
      };
    } else {
      entry = {
        cps: null,
        meta: null,
        len,
        hash,
        posHash,
        maxRemPasses: remPasses,
      };
    }

    if (bucket === undefined) {
      this.buckets.set(key, [entry]);
    } else {
      bucket.push(entry);
    }
    return { alreadyScanned: false, shouldDecode: true };
  }
}

/**
 * Computes a position-and-terminator-aware 64-bit control signature `(lo, hi)`
 * hashing every ANSI introducer/CSI/nF sequence, control-string terminator/abort
 * (`BEL`, `ST`, `LF`, `CR`), and C0/C1/DEL/lone-surrogate/`U+FFFD` control with its
 * `(origStart, origEnd)` span. Two base decode passes with identical `ctrlSig`
 * have identical control structure.
 */
function computeCtrlSig(view: MappedView): { readonly lo: number; readonly hi: number } {
  const s = view.cps;
  const os = view.origStarts;
  const oe = view.origEnds;
  const n = s.length;
  let lo = 0x811c9dc5;
  let hi = 0x9e3779b9;

  const mix = (tag: number, a: number, b: number, c: number): void => {
    lo = Math.imul(lo ^ tag, 0x01000193);
    lo = Math.imul(lo ^ a, 0x01000193);
    lo = Math.imul(lo ^ b, 0x01000193);
    lo = Math.imul(lo ^ c, 0x01000193);
    hi = Math.imul(hi ^ (tag + (a << 7)), 0x85ebca6b);
    hi = Math.imul(hi ^ ((b << 13) | (b >>> 19)) ^ c, 0xc2b2ae35);
  };

  for (let i = 0; i < n; i += 1) {
    const r = s[i]!;
    if (r >= 0x20 && r <= 0x7e) continue;
    if (r === 0x1b) {
      const nxt = i + 1 < n ? s[i + 1]! : -1;
      mix(1, nxt, os[i]!, oe[i]!);
      if (nxt === 0x5b) {
        // Hash full CSI span (parameters + intermediates + final) so decoded CSI bytes break ctrlSig equality.
        let j = i + 2;
        while (j < n && s[j]! >= 0x30 && s[j]! <= 0x3f) {
          mix(2, s[j]!, os[j]!, oe[j]!);
          j += 1;
        }
        while (j < n && s[j]! >= 0x20 && s[j]! <= 0x2f) {
          mix(3, s[j]!, os[j]!, oe[j]!);
          j += 1;
        }
        if (j < n && s[j]! >= 0x40 && s[j]! <= 0x7e) {
          mix(4, s[j]!, os[j]!, oe[j]!);
        } else {
          mix(5, 0, j, n);
        }
      } else if (nxt >= 0x20 && nxt <= 0x2f) {
        let j = i + 1;
        const limit = Math.min(n, i + 1 + MAX_ESC_NF_INTERMEDIATES);
        while (j < limit && s[j]! >= 0x20 && s[j]! <= 0x2f) {
          mix(6, s[j]!, os[j]!, oe[j]!);
          j += 1;
        }
        if (j > i + 1 && j < n && s[j]! >= 0x30 && s[j]! <= 0x7e) {
          mix(7, s[j]!, os[j]!, oe[j]!);
        }
      }
      continue;
    }
    if (r === 0x9b) {
      mix(8, r, os[i]!, oe[i]!);
      let j = i + 1;
      while (j < n && s[j]! >= 0x30 && s[j]! <= 0x3f) {
        mix(9, s[j]!, os[j]!, oe[j]!);
        j += 1;
      }
      while (j < n && s[j]! >= 0x20 && s[j]! <= 0x2f) {
        mix(10, s[j]!, os[j]!, oe[j]!);
        j += 1;
      }
      if (j < n && s[j]! >= 0x40 && s[j]! <= 0x7e) {
        mix(11, s[j]!, os[j]!, oe[j]!);
      }
      continue;
    }
    if (
      r <= 0x1f ||
      r === 0x7f ||
      (r >= 0x80 && r <= 0x9f) ||
      r === 0xfffd ||
      isLoneSurrogateCode(r)
    ) {
      mix(12, r, os[i]!, oe[i]!);
    }
  }

  return { lo: lo >>> 0, hi: hi >>> 0 };
}

function isNHexCpsBounded(
  cps: ArrayLike<number>,
  start: number,
  count: number,
  len: number,
): boolean {
  if (start + count > len) return false;
  for (let k = start; k < start + count; k += 1) {
    if (!isHexCode(cps[k]!)) return false;
  }
  return true;
}

interface KeptBaseEntry {
  readonly view: MappedView;
  readonly sigLo: number;
  readonly sigHi: number;
}

function allocScratchBuffers(cap: number): StripScratchBuffers {
  return {
    cps: new Int32Array(cap),
    starts: new Int32Array(cap),
    ends: new Int32Array(cap),
    levels: new Int32Array(cap),
    meta: new Uint8Array(cap),
  };
}

/**
 * Streams raw, escape-decoded, Wave 52 control-stripped, and bounded post-strip
 * views into `onView` with O(N) time and bounded memory:
 * - Tracks cumulative `decodePass` across base + post-strip + follow-up passes
 *   against the shared `MAX_DECODE_PASSES` (6) fail-closed budget.
 * - Retains ONLY `runStart` of each contiguous constant-`ctrlSig` base decode run
 *   (halving strip work), and unconditionally decodes EVERY stripped view through
 *   its remaining `MAX_DECODE_PASSES - base.decodePass` passes via zero-allocation
 *   windowed ping-pong `StripScratchBuffers` + `TypedArray.set()` fast-copy so
 *   every intermediate pass is scanned without Cartesian CPU/RAM blowup.
 */
function processMappedViews(
  text: string,
  hasExplicitMatcher: boolean,
  onView: (rawView: MappedView, view: MappedView) => void,
): boolean {
  const initial = buildInitialView(text);
  const cache = new SeenViewCache();
  cache.checkAndRecord(
    initial.cps,
    initial.meta,
    initial.cps.length,
    initial.hash,
    initial.posHash,
    MAX_DECODE_PASSES,
  );
  if (hasExplicitMatcher || initial.scanMask !== 0) {
    onView(initial, initial);
  }

  const initSig = computeCtrlSig(initial);
  const keptBases: KeptBaseEntry[] = [
    { view: initial, sigLo: initSig.lo, sigHi: initSig.hi },
  ];

  // Phase 1: Base escape-decoding pass (0..MAX_DECODE_PASSES), retaining ONLY runStart per ctrlSig run.
  if (text.includes("\\") || text.includes("%")) {
    let current = initial;
    for (let pass = 1; pass <= MAX_DECODE_PASSES; pass += 1) {
      if (!hasDecodableEscape(current.cps)) break;
      const { view: nxt, changed } = decodeOneMappedPass(current);
      if (!changed || cpsEqual(nxt.cps, current.cps)) break;

      const remPasses = MAX_DECODE_PASSES - nxt.decodePass;
      const seen = cache.checkAndRecord(
        nxt.cps,
        nxt.meta,
        nxt.cps.length,
        nxt.hash,
        nxt.posHash,
        remPasses,
      );
      if (!seen.alreadyScanned && (hasExplicitMatcher || nxt.scanMask !== 0)) {
        onView(initial, nxt);
      }

      const sig = computeCtrlSig(nxt);
      const last = keptBases[keptBases.length - 1]!;
      if (sig.lo !== last.sigLo || sig.hi !== last.sigHi) {
        keptBases.push({ view: nxt, sigLo: sig.lo, sigHi: sig.hi });
      }

      current = nxt;
      if (pass === MAX_DECODE_PASSES && hasDecodableEscape(current.cps)) {
        const probe = decodeOneMappedPass(current);
        if (probe.changed && !cpsEqual(probe.view.cps, current.cps)) {
          return true;
        }
      }
    }
  }

  // Reusable scratch buffers: one for stripping, ping-pong pair for windowed decoding,
  // and one lazy assembly buffer only allocated when a decoded view actually needs full scanning.
  let scratchCap = initial.cps.length;
  let stripScratch = allocScratchBuffers(scratchCap);
  let pingA: StripScratchBuffers | null = null;
  let pingB: StripScratchBuffers | null = null;
  let pingCap = 0;
  let fullBuf: StripScratchBuffers | null = null;
  let fullCap = 0;

  const ensureStripScratch = (needed: number): StripScratchBuffers => {
    if (needed > scratchCap) {
      scratchCap = needed;
      stripScratch = allocScratchBuffers(scratchCap);
    }
    return stripScratch;
  };

  const ensurePingPong = (needed: number): { a: StripScratchBuffers; b: StripScratchBuffers } => {
    if (pingA === null || pingB === null || needed > pingCap) {
      pingCap = Math.max(needed, 64);
      pingA = allocScratchBuffers(pingCap);
      pingB = allocScratchBuffers(pingCap);
    }
    return { a: pingA, b: pingB };
  };

  const ensureFullBuf = (needed: number): StripScratchBuffers => {
    if (fullBuf === null || needed > fullCap) {
      fullCap = Math.max(needed, scratchCap);
      fullBuf = allocScratchBuffers(fullCap);
    }
    return fullBuf;
  };

  const followUpQueue: MappedView[] = [];
  const followUpKeys = new Set<string>();

  /**
   * Unconditionally decodes a stripped view sitting in `srcBuf[0..srcLen)` through
   * all remaining `MAX_DECODE_PASSES - startDecodePass` passes using a zero-allocation
   * windowed ping-pong pair + `TypedArray.set()` fast-copy of escape-free prefix/suffix.
   */
  const runBoundedDecodesFromScratch = (
    srcBuf: StripScratchBuffers,
    srcLen: number,
    startDecodePass: number,
    srcScanMask: number,
    escMin: number,
    escMax: number,
  ): boolean => {
    const winStart = escMin;
    let winEnd = Math.min(srcLen, escMax + 32);
    // Extend winEnd past matching '}' if an open braced escape (\u{000...}) starts near escMax.
    let openBrace = -1;
    for (let k = escMax; k < winEnd; k += 1) {
      const ck = srcBuf.cps[k]!;
      if (ck === 0x7b) openBrace = k;
      else if (ck === 0x7d) openBrace = -1;
    }
    if (openBrace !== -1) {
      while (winEnd < srcLen) {
        const ck = srcBuf.cps[winEnd]!;
        winEnd += 1;
        if (ck === 0x7d || !isHexCode(ck)) break;
      }
    }

    let winLen = winEnd - winStart;
    if (winLen <= 0) return false;

    const { a, b } = ensurePingPong(winLen);
    let winSrc = a;
    let winDst = b;
    winSrc.cps.set(srcBuf.cps.subarray(winStart, winEnd), 0);
    winSrc.starts.set(srcBuf.starts.subarray(winStart, winEnd), 0);
    winSrc.ends.set(srcBuf.ends.subarray(winStart, winEnd), 0);
    winSrc.levels.set(srcBuf.levels.subarray(winStart, winEnd), 0);

    let curDecodePass = startDecodePass;
    const remaining = MAX_DECODE_PASSES - curDecodePass;
    if (remaining <= 0) {
      if (hasDecodableEscapeBounded(winSrc.cps, winLen)) {
        const probe = decodeOnePassInto(
          winSrc.cps,
          winSrc.starts,
          winSrc.ends,
          winSrc.levels,
          winLen,
          curDecodePass + 1,
          winDst,
        );
        if (
          probe.changed &&
          !(probe.outLen === winLen && cpsEqualLen(winDst.cps, winSrc.cps, winLen))
        ) {
          return true;
        }
      }
      return false;
    }

    const suffixLen = srcLen - winEnd;
    for (let step = 1; step <= remaining; step += 1) {
      if (!hasDecodableEscapeBounded(winSrc.cps, winLen)) return false;
      const nextPass = curDecodePass + 1;
      const dec = decodeOnePassInto(
        winSrc.cps,
        winSrc.starts,
        winSrc.ends,
        winSrc.levels,
        winLen,
        nextPass,
        winDst,
      );
      const newWinLen = dec.outLen;
      if (!dec.changed || (newWinLen === winLen && cpsEqualLen(winDst.cps, winSrc.cps, winLen))) {
        return false;
      }

      let combinedMask = srcScanMask | dec.winScanMask;
      if (combinedMask !== SCAN_MASK_ALL) {
        if (winStart > 0 && newWinLen > 0) {
          combinedMask = updateScanMaskPair(combinedMask, srcBuf.cps[winStart - 1]!, winDst.cps[0]!);
        }
        if (suffixLen > 0 && newWinLen > 0) {
          combinedMask = updateScanMaskPair(
            combinedMask,
            winDst.cps[newWinLen - 1]!,
            srcBuf.cps[winEnd]!,
          );
        }
        if (newWinLen === 0 && winStart > 0 && suffixLen > 0) {
          combinedMask = updateScanMaskPair(
            combinedMask,
            srcBuf.cps[winStart - 1]!,
            srcBuf.cps[winEnd]!,
          );
        }
      }

      if (hasExplicitMatcher || combinedMask !== 0 || dec.decodedNewCtrl) {
        const fullLen = winStart + newWinLen + suffixLen;
        const fb = ensureFullBuf(fullLen);
        if (winStart > 0) {
          fb.cps.set(srcBuf.cps.subarray(0, winStart), 0);
          fb.starts.set(srcBuf.starts.subarray(0, winStart), 0);
          fb.ends.set(srcBuf.ends.subarray(0, winStart), 0);
          fb.levels.set(srcBuf.levels.subarray(0, winStart), 0);
        }
        if (newWinLen > 0) {
          fb.cps.set(winDst.cps.subarray(0, newWinLen), winStart);
          fb.starts.set(winDst.starts.subarray(0, newWinLen), winStart);
          fb.ends.set(winDst.ends.subarray(0, newWinLen), winStart);
          fb.levels.set(winDst.levels.subarray(0, newWinLen), winStart);
        }
        if (suffixLen > 0) {
          const dstOff = winStart + newWinLen;
          fb.cps.set(srcBuf.cps.subarray(winEnd, srcLen), dstOff);
          fb.starts.set(srcBuf.starts.subarray(winEnd, srcLen), dstOff);
          fb.ends.set(srcBuf.ends.subarray(winEnd, srcLen), dstOff);
          fb.levels.set(srcBuf.levels.subarray(winEnd, srcLen), dstOff);
        }

        if (hasExplicitMatcher || combinedMask !== 0) {
          const borrowedFull: MappedView = {
            cps: fb.cps.subarray(0, fullLen),
            origStarts: fb.starts.subarray(0, fullLen),
            origEnds: fb.ends.subarray(0, fullLen),
            bsLevel: fb.levels.subarray(0, fullLen),
            meta: fb.meta.subarray(0, 0),
            hash: 0,
            posHash: 0,
            scanMask: combinedMask,
            decodePass: nextPass,
          };
          onView(initial, borrowedFull);
        }

        // If post-strip decoding revealed new ANSI/control chars, schedule bounded follow-up stripping.
        if (dec.decodedNewCtrl) {
          const ownedCps = fb.cps.slice(0, fullLen);
          const ownedStarts = fb.starts.slice(0, fullLen);
          const ownedEnds = fb.ends.slice(0, fullLen);
          const ownedLevels = fb.levels.slice(0, fullLen);
          const sigInfo = computeViewMetaAndHashes(
            ownedCps,
            ownedStarts,
            ownedEnds,
            ownedLevels,
            fullLen,
          );
          const fKey = `${sigInfo.hash}:${sigInfo.posHash}:${fullLen}:${nextPass}`;
          if (!followUpKeys.has(fKey)) {
            if (followUpQueue.length >= MAX_FOLLOW_UP_STRIPS) {
              return true;
            }
            followUpKeys.add(fKey);
            followUpQueue.push({
              cps: ownedCps,
              origStarts: ownedStarts,
              origEnds: ownedEnds,
              bsLevel: ownedLevels,
              meta: sigInfo.meta,
              hash: sigInfo.hash,
              posHash: sigInfo.posHash,
              scanMask: sigInfo.scanMask,
              decodePass: nextPass,
            });
          }
        }
      }

      // Swap ping-pong buffers for next decode pass.
      const prevSrc = winSrc;
      winSrc = winDst;
      winDst = prevSrc;
      winLen = newWinLen;
      curDecodePass = nextPass;

      if (curDecodePass === MAX_DECODE_PASSES && hasDecodableEscapeBounded(winSrc.cps, winLen)) {
        const probe = decodeOnePassInto(
          winSrc.cps,
          winSrc.starts,
          winSrc.ends,
          winSrc.levels,
          winLen,
          curDecodePass + 1,
          winDst,
        );
        if (
          probe.changed &&
          !(probe.outLen === winLen && cpsEqualLen(winDst.cps, winSrc.cps, winLen))
        ) {
          return true;
        }
      }
    }
    return false;
  };

  const runStripModesOnBase = (base: MappedView): boolean => {
    const {
      hasAnsi,
      hasNonAnsiCtrl,
      csMask,
      hasEsc,
      has2ByteIdent,
      has2ByteAlphaOrUnderscore,
      has2ByteDigit,
      has2Byte78,
      has2ByteOtherDigit,
      escMinIdx,
    } = analyzeViewEscapes(base);
    const hasCS = csMask !== CS_KIND_NONE;
    if (!hasAnsi && !hasNonAnsiCtrl) return false;

    const baseHasEsc = escMinIdx >= 0;
    const curScratch = ensureStripScratch(base.cps.length);
    const remPasses = MAX_DECODE_PASSES - base.decodePass;

    const handleStripped = (res: StripResult): boolean => {
      if (!res.changed || res.outLen === 0) return false;

      const seen = cache.checkAndRecord(
        curScratch.cps,
        curScratch.meta,
        res.outLen,
        res.hash,
        res.posHash,
        res.hasEscapeChar ? remPasses : -1,
      );

      if (!seen.alreadyScanned && (hasExplicitMatcher || res.scanMask !== 0)) {
        const borrowedView: MappedView = {
          cps: curScratch.cps.subarray(0, res.outLen),
          origStarts: curScratch.starts.subarray(0, res.outLen),
          origEnds: curScratch.ends.subarray(0, res.outLen),
          bsLevel: curScratch.levels.subarray(0, res.outLen),
          meta: curScratch.meta.subarray(0, res.outLen),
          hash: res.hash,
          posHash: res.posHash,
          scanMask: res.scanMask,
          decodePass: base.decodePass,
        };
        onView(initial, borrowedView);
      }

      if (res.hasEscapeChar && seen.shouldDecode) {
        if (
          runBoundedDecodesFromScratch(
            curScratch,
            res.outLen,
            base.decodePass,
            res.scanMask,
            res.outEscMin,
            res.outEscMax,
          )
        ) {
          return true;
        }
      }
      return false;
    };

    const addWithEsc2Modes = (
      csMode: CtrlStringMode,
      unwrapKind: number,
      stripIntro2Byte: boolean,
      includeAllEsc2: boolean,
    ): boolean => {
      if (
        handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            csMode,
            unwrapKind,
            stripIntro2Byte,
            Esc2Mode.VT100,
            baseHasEsc,
          ),
        )
      ) {
        return true;
      }
      if (includeAllEsc2 && has2ByteAlphaOrUnderscore) {
        if (
          handleStripped(
            stripMappedControls(
              base,
              curScratch,
              true,
              csMode,
              unwrapKind,
              stripIntro2Byte,
              Esc2Mode.All,
              baseHasEsc,
            ),
          )
        ) {
          return true;
        }
      }
      if (has2ByteDigit) {
        if (
          has2ByteOtherDigit &&
          handleStripped(
            stripMappedControls(
              base,
              curScratch,
              true,
              csMode,
              unwrapKind,
              stripIntro2Byte,
              Esc2Mode.NonAlpha,
              baseHasEsc,
            ),
          )
        ) {
          return true;
        }
        if (
          has2Byte78 &&
          handleStripped(
            stripMappedControls(
              base,
              curScratch,
              true,
              csMode,
              unwrapKind,
              stripIntro2Byte,
              Esc2Mode.NonIdent,
              baseHasEsc,
            ),
          )
        ) {
          return true;
        }
      }
      return false;
    };

    // Mode 1: Full ANSI strip (CSI/nF/terminated control strings/all 2-byte ESC).
    if (hasAnsi) {
      if (
        handleStripped(
          stripMappedControls(
            base,
            curScratch,
            false,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            baseHasEsc,
          ),
        )
      ) {
        return true;
      }
    }

    // Mode 2: Full ANSI + all C0/C1/DEL/lone-surrogate controls.
    if (hasNonAnsiCtrl) {
      if (
        handleStripped(
          stripMappedControls(
            base,
            curScratch,
            true,
            CtrlStringMode.StripAll,
            CS_KIND_NONE,
            false,
            Esc2Mode.All,
            baseHasEsc,
          ),
        )
      ) {
        return true;
      }
    }

    // Mode 3a/3b/3c: 2-byte ESC preservation variants (VT100 / NonAlpha / NonIdent).
    if (has2ByteIdent) {
      if (addWithEsc2Modes(CtrlStringMode.StripAll, CS_KIND_NONE, false, false)) {
        return true;
      }
    }

    // Mode 3d: 5-bit selective control-string unwrap when >= 2 distinct CS kinds appear.
    // Honors stripIntro2Byte = true for ALL 5 kinds [OSC, DCS, SOS, PM, APC],
    // AND stripIntro2Byte = false for [APC, DCS, SOS] (preserving '_', 'P', 'X').
    if (popcount5(csMask) >= 2) {
      for (const targetKind of ALL_CS_KINDS) {
        if ((csMask & targetKind) === 0) continue;
        if (addWithEsc2Modes(CtrlStringMode.StripSelective, targetKind, true, true)) {
          return true;
        }
      }
      for (const identKind of IDENT_INTRO_CS_KINDS) {
        if ((csMask & identKind) === 0) continue;
        if (addWithEsc2Modes(CtrlStringMode.StripSelective, identKind, false, true)) {
          return true;
        }
      }
    }

    // Mode 4: Unwrap all control strings stripping 2-byte introducers.
    if (hasCS) {
      if (addWithEsc2Modes(CtrlStringMode.StripNone, CS_KIND_NONE, true, true)) {
        return true;
      }
    }

    // Mode 5: Bare-ESC-only for control-string introducers (strips ONLY \x1b).
    if (hasEsc && (hasCS || has2ByteIdent)) {
      if (addWithEsc2Modes(CtrlStringMode.StripNone, CS_KIND_NONE, false, true)) {
        return true;
      }
    }

    return false;
  };

  // Phase 2: Stream Wave 52 control-stripping modes across each ctrlSig runStart.
  for (let i = 0; i < keptBases.length; i += 1) {
    if (runStripModesOnBase(keptBases[i]!.view)) {
      return true;
    }
  }

  // Phase 3: Bounded follow-up control-stripping for views where post-strip decoding revealed new controls.
  let fqIdx = 0;
  while (fqIdx < followUpQueue.length) {
    const qView = followUpQueue[fqIdx]!;
    fqIdx += 1;
    if (runStripModesOnBase(qView)) {
      return true;
    }
  }

  return false;
}

/** Returns bounded multi-pass escape-decoded text variants (raw + up to 6 passes). */
export function decodeEscapedVariants(text: string | null | undefined): string[] {
  if (typeof text !== "string" || text.length === 0) return [];
  const initial = buildInitialView(text);
  const out: string[] = [cpsToString(initial.cps)];
  if (!text.includes("\\") && !text.includes("%")) return out;

  const seen = new Set<string>(out);
  let current = initial;
  for (let pass = 1; pass <= MAX_DECODE_PASSES; pass += 1) {
    if (!hasDecodableEscape(current.cps)) break;
    const { view: nxt, changed } = decodeOneMappedPass(current);
    if (!changed || cpsEqual(nxt.cps, current.cps)) break;
    const str = cpsToString(nxt.cps);
    if (!seen.has(str)) {
      seen.add(str);
      out.push(str);
    }
    current = nxt;
  }
  return out;
}

// ---------------------------------------------------------------------------
// O(N) DFA Aho-Corasick explicit secret matcher
// ---------------------------------------------------------------------------

interface AhoNode {
  readonly ascii: Int32Array;
  next: Map<number, number> | null;
  fail: number;
  maxMatchLen: number;
}

function createAhoNode(): AhoNode {
  const ascii = new Int32Array(128);
  ascii.fill(-1);
  return { ascii, next: null, fail: 0, maxMatchLen: 0 };
}

class AhoCorasickMatcher {
  private readonly nodes: AhoNode[] = [createAhoNode()];

  constructor(patterns: readonly (readonly number[])[]) {
    for (const pattern of patterns) {
      if (pattern.length === 0) continue;
      let state = 0;
      for (let i = 0; i < pattern.length; i += 1) {
        const cp = pattern[i]!;
        const node = this.nodes[state]!;
        let nxt: number;
        if (cp < 128) {
          nxt = node.ascii[cp]!;
          if (nxt === -1) {
            nxt = this.nodes.length;
            node.ascii[cp] = nxt;
            this.nodes.push(createAhoNode());
          }
        } else {
          if (node.next === null) node.next = new Map();
          const existing = node.next.get(cp);
          if (existing === undefined) {
            nxt = this.nodes.length;
            node.next.set(cp, nxt);
            this.nodes.push(createAhoNode());
          } else {
            nxt = existing;
          }
        }
        state = nxt;
      }
      const endNode = this.nodes[state]!;
      if (pattern.length > endNode.maxMatchLen) {
        endNode.maxMatchLen = pattern.length;
      }
    }

    const queue: number[] = [];
    const root = this.nodes[0]!;
    for (let c = 0; c < 128; c += 1) {
      const child = root.ascii[c]!;
      if (child !== -1) {
        this.nodes[child]!.fail = 0;
        queue.push(child);
      } else {
        root.ascii[c] = 0;
      }
    }
    if (root.next !== null) {
      for (const child of root.next.values()) {
        this.nodes[child]!.fail = 0;
        queue.push(child);
      }
    }

    let head = 0;
    while (head < queue.length) {
      const current = queue[head]!;
      head += 1;
      const curNode = this.nodes[current]!;
      const failNode = this.nodes[curNode.fail]!;

      for (let c = 0; c < 128; c += 1) {
        const child = curNode.ascii[c]!;
        if (child !== -1) {
          const failTarget = failNode.ascii[c]!;
          const childNode = this.nodes[child]!;
          childNode.fail = failTarget;
          const failMatchLen = this.nodes[failTarget]!.maxMatchLen;
          if (failMatchLen > childNode.maxMatchLen) {
            childNode.maxMatchLen = failMatchLen;
          }
          queue.push(child);
        } else {
          curNode.ascii[c] = failNode.ascii[c]!;
        }
      }

      if (curNode.next !== null) {
        for (const [cp, child] of curNode.next.entries()) {
          let f = curNode.fail;
          while (f !== 0 && (this.nodes[f]!.next === null || !this.nodes[f]!.next!.has(cp))) {
            f = this.nodes[f]!.fail;
          }
          const failTarget = this.nodes[f]!.next?.get(cp) ?? 0;
          const childNode = this.nodes[child]!;
          childNode.fail = failTarget;
          const failMatchLen = this.nodes[failTarget]!.maxMatchLen;
          if (failMatchLen > childNode.maxMatchLen) {
            childNode.maxMatchLen = failMatchLen;
          }
          queue.push(child);
        }
      }
    }
  }

  collectSpans(view: MappedView, outSpans: Span[]): void {
    const nodes = this.nodes;
    if (nodes.length <= 1) return;
    const s = view.cps;
    const os = view.origStarts;
    const oe = view.origEnds;
    const n = s.length;
    let state = 0;
    for (let i = 0; i < n; i += 1) {
      const cp = s[i]!;
      if (cp < 128) {
        state = nodes[state]!.ascii[cp]!;
      } else {
        while (state !== 0 && (nodes[state]!.next === null || !nodes[state]!.next!.has(cp))) {
          state = nodes[state]!.fail;
        }
        state = nodes[state]!.next?.get(cp) ?? 0;
      }
      const matchLen = nodes[state]!.maxMatchLen;
      if (matchLen > 0) {
        const startIdx = i - matchLen + 1;
        outSpans.push({ start: os[startIdx]!, end: oe[i]! });
      }
    }
  }
}

function safePercentEncodeAll(value: string): string | null {
  if (containsLoneSurrogate(value)) return null;
  try {
    return encodeURIComponent(value).replace(
      /[!'()*]/g,
      (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
    );
  } catch {
    return null;
  }
}

function stripSpliceControlsOnlyString(s: string): string {
  const out: string[] = [];
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (
      (c >= 0xd800 && c <= 0xdfff && isLoneSurrogateAt(s, i)) ||
      c === 0x7f ||
      (c >= 0x80 && c <= 0x9f) ||
      (c <= 0x1f && c !== 0x0a && c !== 0x0d && c !== 0x09)
    ) {
      continue;
    }
    out.push(s[i]!);
  }
  return out.join("");
}

function stringToCodePoints(str: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < str.length; ) {
    const cu = str.charCodeAt(i);
    if (cu >= 0xd800 && cu <= 0xdbff && i + 1 < str.length) {
      const lo = str.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdfff) {
        out.push(0x10000 + ((cu - 0xd800) << 10) + (lo - 0xdc00));
        i += 2;
        continue;
      }
    }
    out.push(cu);
    i += 1;
  }
  return out;
}

function expandExplicitSecrets(
  secrets: readonly (string | null | undefined)[] | undefined,
): number[][] {
  if (!secrets || secrets.length === 0) return [];
  const variants = new Set<string>();

  const add = (candidate: string | null | undefined): void => {
    if (!candidate || candidate.length < MIN_EXPLICIT_SECRET_LENGTH) return;
    if (candidate.trim().length === 0) return;
    if (REDACTED_UPPER.includes(candidate.toUpperCase())) return;
    variants.add(candidate);
  };

  const expandOne = (base: string): void => {
    if (
      base.length < MIN_EXPLICIT_SECRET_LENGTH ||
      base.trim().length === 0 ||
      REDACTED_UPPER.includes(base.toUpperCase())
    ) {
      return;
    }
    add(base);
    if (!containsLoneSurrogate(base)) {
      try {
        const jsonEscaped = JSON.stringify(base).slice(1, -1);
        add(jsonEscaped);
        if (jsonEscaped.includes("/")) {
          add(jsonEscaped.replaceAll("/", "\\/"));
        }
      } catch {
        // Ignore unserializable strings
      }
    }
    if (base.includes("/")) {
      add(base.replaceAll("/", "\\/"));
    }
    const pct = safePercentEncodeAll(base);
    if (pct !== null) {
      add(pct);
      add(toAsciiLowerCase(pct));
      const dblPct = safePercentEncodeAll(pct);
      if (dblPct !== null) add(dblPct);
    }
  };

  const expandWithTrim = (candidate: string): void => {
    expandOne(candidate);
    const trimmed = candidate.trim();
    if (trimmed !== candidate) expandOne(trimmed);
  };

  for (const item of secrets) {
    if (typeof item !== "string" || item.length === 0) continue;
    expandWithTrim(item);

    if (item.includes("\r") || item.includes("\n")) {
      const lf = item.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
      if (lf !== item) expandWithTrim(lf);
      const crlf = lf.replace(/\n/g, "\r\n");
      if (crlf !== item && crlf !== lf) expandWithTrim(crlf);
      const cr = lf.replace(/\n/g, "\r");
      if (cr !== item && cr !== lf) expandWithTrim(cr);
      const oneSpace = lf.replace(/\n/g, " ");
      expandWithTrim(oneSpace);
      const twoSpace = lf.replace(/\n/g, "  ");
      expandWithTrim(twoSpace);
      const scrubbedLf = scrubControlChars(lf);
      if (scrubbedLf !== lf) expandWithTrim(scrubbedLf);
    }

    if (containsControlChar(item) || containsLoneSurrogate(item)) {
      const scrubbed = scrubControlChars(item);
      if (scrubbed.length > 0 && scrubbed !== item) {
        expandWithTrim(scrubbed);
      }
      const ctrlOnly = stripSpliceControlsOnlyString(item);
      if (ctrlOnly.length > 0 && ctrlOnly !== item) {
        expandWithTrim(ctrlOnly);
      }
    }
  }

  return [...variants].map(stringToCodePoints);
}

// ---------------------------------------------------------------------------
// Auth scheme, scoped quote-stack, v1 hex, and credential prefix span scanners
// ---------------------------------------------------------------------------

function isRedactedPlaceholderToken(
  cps: ArrayLike<number>,
  start: number,
  end: number,
): boolean {
  const len = end - start;
  if (len === REDACTED_CPS.length && startsWithCps(cps, start, REDACTED_CPS)) {
    return true;
  }
  if (
    len === REDACTED_CPS.length + 1 &&
    cps[end - 1] === 0x2e &&
    startsWithCps(cps, start, REDACTED_CPS)
  ) {
    return true;
  }
  return false;
}

function isAuthProseWord(cps: ArrayLike<number>, start: number, end: number): boolean {
  if (end <= start) return false;
  let allLower = true;
  let allUpper = true;
  let titleCase = isAsciiUpper(cps[start]!);
  for (let i = start; i < end; i += 1) {
    const r = cps[i]!;
    if (!isAsciiAlpha(r)) return false;
    if (isAsciiUpper(r)) {
      allLower = false;
      if (i > start) titleCase = false;
    } else {
      allUpper = false;
    }
  }
  if (!(allLower || allUpper || titleCase)) return false;
  return AUTH_PROSE_STOPWORDS.has(cpsToAsciiLowerString(cps, start, end));
}

function looksLikeBearerToken(cps: ArrayLike<number>, start: number, end: number): boolean {
  const len = end - start;
  if (
    len < 4 ||
    isRedactedPlaceholderToken(cps, start, end) ||
    isAuthProseWord(cps, start, end)
  ) {
    return false;
  }
  if (len >= 6) return true;
  for (let i = start; i < end; i += 1) {
    if (!isAsciiLower(cps[i]!)) return true;
  }
  return false;
}

function looksLikeBasicToken(cps: ArrayLike<number>, start: number, end: number): boolean {
  const len = end - start;
  if (
    len < 4 ||
    isRedactedPlaceholderToken(cps, start, end) ||
    isAuthProseWord(cps, start, end)
  ) {
    return false;
  }
  let hasUpper = false;
  let hasLower = false;
  let hasSpecial = false;
  for (let i = start; i < end; i += 1) {
    const c = cps[i]!;
    if (isAsciiUpper(c)) hasUpper = true;
    else if (isAsciiLower(c)) hasLower = true;
    else if (
      isAsciiDigit(c) ||
      c === 0x2b ||
      c === 0x2f ||
      c === 0x3d ||
      c === 0x3a ||
      c === 0x2d ||
      c === 0x5f
    ) {
      hasSpecial = true;
    } else {
      return false;
    }
  }
  if (len >= 8) return true;
  return (hasUpper && hasLower) || hasSpecial;
}

type AuthSchemeKind = "bearer" | "basic" | "token" | "hmac";

function matchAuthSchemeAt(
  cps: ArrayLike<number>,
  offset: number,
): { readonly scheme: AuthSchemeKind; readonly len: number } | null {
  const c0 = cps[offset];
  if (c0 === 0x62 || c0 === 0x42) {
    if (startsWithAsciiCiCps(cps, offset, "bearer")) return { scheme: "bearer", len: 6 };
    if (startsWithAsciiCiCps(cps, offset, "basic")) return { scheme: "basic", len: 5 };
    return null;
  }
  if (c0 === 0x74 || c0 === 0x54) {
    if (startsWithAsciiCiCps(cps, offset, "token")) return { scheme: "token", len: 5 };
    return null;
  }
  if (c0 === 0x68 || c0 === 0x48) {
    if (startsWithAsciiCiCps(cps, offset, "hmac-sha256")) return { scheme: "hmac", len: 11 };
    return null;
  }
  return null;
}

function isAdjacentAuthScheme(cps: ArrayLike<number>, pos: number): boolean {
  const matched = matchAuthSchemeAt(cps, pos);
  if (matched === null) return false;
  const after = pos + matched.len;
  if (after >= cps.length) return true;
  const ch = cps[after]!;
  return isAuthSeparator(ch) || ch === 0x3a || !isCredentialBodyCode(ch);
}

function isEnglishContractionAt(s: ArrayLike<number>, idx: number): boolean {
  const n = s.length;
  if (idx <= 0 || idx + 1 >= n || s[idx] !== 0x27 || !isAsciiAlpha(s[idx - 1]!)) {
    return false;
  }

  let wordStart = idx - 1;
  while (wordStart > 0 && isAsciiAlpha(s[wordStart - 1]!)) {
    wordStart -= 1;
  }
  const wordLen = idx - wordStart;

  if (wordLen === 1 && (s[wordStart] === 0x6f || s[wordStart] === 0x4f)) {
    if (wordStart === 0 || !isAsciiAlnum(s[wordStart - 1]!)) {
      if (idx + 5 < n && (idx + 6 >= n || !isAsciiAlnum(s[idx + 6]!))) {
        const tail = cpsToString(s, idx + 1, idx + 6);
        if (tail === "clock" || (s[wordStart] === 0x4f && tail === "CLOCK")) {
          return true;
        }
      }
    }
  }

  if (wordLen === 1 && (s[wordStart] === 0x49 || s[wordStart] === 0x69)) {
    if (wordStart === 0 || !isAsciiAlnum(s[wordStart - 1]!)) {
      const upperPrefix = s[wordStart] === 0x49;
      const c1 = s[idx + 1]!;
      if (idx + 2 >= n || !isAsciiAlnum(s[idx + 2]!)) {
        if (c1 === 0x6d || c1 === 0x64 || (upperPrefix && (c1 === 0x4d || c1 === 0x44))) {
          return true;
        }
      }
      if (idx + 2 < n && (idx + 3 >= n || !isAsciiAlnum(s[idx + 3]!))) {
        const c2 = s[idx + 2]!;
        if ((c1 === 0x76 && c2 === 0x65) || (c1 === 0x6c && c2 === 0x6c)) {
          return true;
        }
        if (
          upperPrefix &&
          ((c1 === 0x56 && c2 === 0x45) || (c1 === 0x4c && c2 === 0x4c))
        ) {
          return true;
        }
      }
    }
    return false;
  }

  if (wordLen < 2) return false;
  let prevAllUpper = true;
  for (let k = wordStart; k < idx; k += 1) {
    if (!isAsciiUpper(s[k]!)) {
      prevAllUpper = false;
      break;
    }
  }
  const c1 = s[idx + 1]!;
  if (idx + 2 >= n || !isAsciiAlnum(s[idx + 2]!)) {
    if (c1 === 0x73 || c1 === 0x74 || c1 === 0x6d || c1 === 0x64) return true;
    if (c1 === 0x53 || c1 === 0x54 || c1 === 0x4d || c1 === 0x44) return prevAllUpper;
    return false;
  }
  if (idx + 2 < n && (idx + 3 >= n || !isAsciiAlnum(s[idx + 3]!))) {
    const c2 = s[idx + 2]!;
    if (
      (c1 === 0x72 && c2 === 0x65) ||
      (c1 === 0x76 && c2 === 0x65) ||
      (c1 === 0x6c && c2 === 0x6c)
    ) {
      return true;
    }
    if (
      prevAllUpper &&
      ((c1 === 0x52 && c2 === 0x45) ||
        (c1 === 0x56 && c2 === 0x45) ||
        (c1 === 0x4c && c2 === 0x4c))
    ) {
      return true;
    }
  }
  return false;
}

function isEnglishPluralPossessiveAt(s: ArrayLike<number>, idx: number): boolean {
  return (
    idx >= 2 &&
    s[idx] === 0x27 &&
    (s[idx - 1] === 0x73 || s[idx - 1] === 0x53) &&
    isAsciiAlpha(s[idx - 2]!) &&
    (idx + 1 >= s.length || !isAsciiAlnum(s[idx + 1]!))
  );
}

function escapedBackslashLevel(oddK: number): number {
  let x = (oddK + 1) >>> 0;
  if (x === 0) return 32;
  let zeros = 0;
  while ((x & 1) === 0) {
    x >>>= 1;
    zeros += 1;
  }
  return zeros;
}

const enum QuoteKind {
  Raw = 0,
  Decoded = 1,
  Escaped = 2,
}

interface QuoteFrame {
  readonly quote: number;
  readonly kind: QuoteKind;
  readonly level: number;
}

class QuoteTracker {
  private readonly cps: ArrayLike<number>;
  private readonly origStarts: ArrayLike<number>;
  private readonly origEnds: ArrayLike<number>;
  private readonly bsLevel: ArrayLike<number>;
  private pos = 0;
  private readonly stack: QuoteFrame[] = [];

  constructor(view: MappedView) {
    this.cps = view.cps;
    this.origStarts = view.origStarts;
    this.origEnds = view.origEnds;
    this.bsLevel = view.bsLevel;
  }

  isOpen(quote: number, kind: QuoteKind, level: number): boolean {
    for (const fr of this.stack) {
      if (fr.quote === quote && fr.kind === kind && fr.level === level) {
        return true;
      }
    }
    return false;
  }

  private toggle(quote: number, kind: QuoteKind, level: number): void {
    for (let i = this.stack.length - 1; i >= 0; i -= 1) {
      const fr = this.stack[i]!;
      if (fr.quote === quote && fr.kind === kind && fr.level === level) {
        this.stack.length = i;
        return;
      }
    }
    this.stack.push({ quote, kind, level });
  }

  advanceTo(target: number): void {
    const s = this.cps;
    const os = this.origStarts;
    const oe = this.origEnds;
    const lvl = this.bsLevel;
    const n = s.length;
    const limit = Math.min(target, n);

    while (this.pos < limit) {
      const c = s[this.pos]!;
      if (c === 0x0a || c === 0x0d) {
        if (oe[this.pos]! - os[this.pos]! === 1) {
          this.stack.length = 0;
        }
        this.pos += 1;
        continue;
      }
      if (c === 0x5c) {
        const bsStart = this.pos;
        while (this.pos < n && s[this.pos] === 0x5c) this.pos += 1;
        const k = this.pos - bsStart;
        if (k % 2 === 1 && this.pos < n) {
          const escapedChar = s[this.pos]!;
          if (escapedChar === 0x22 || escapedChar === 0x27) {
            const escLvl = escapedBackslashLevel(k);
            if (escapedChar === 0x27 && isEnglishContractionAt(s, this.pos)) {
              this.pos += 1;
              continue;
            }
            if (
              escapedChar === 0x27 &&
              !this.isOpen(0x27, QuoteKind.Escaped, escLvl) &&
              isEnglishPluralPossessiveAt(s, this.pos)
            ) {
              this.pos += 1;
              continue;
            }
            this.toggle(escapedChar, QuoteKind.Escaped, escLvl);
          }
          this.pos += 1;
        }
        continue;
      }
      if (c === 0x22 || c === 0x27) {
        const dl = lvl[this.pos]!;
        const kind = dl > 0 ? QuoteKind.Decoded : QuoteKind.Raw;
        if (c === 0x27 && isEnglishContractionAt(s, this.pos)) {
          this.pos += 1;
          continue;
        }
        if (
          c === 0x27 &&
          !this.isOpen(0x27, kind, dl) &&
          isEnglishPluralPossessiveAt(s, this.pos)
        ) {
          this.pos += 1;
          continue;
        }
        this.toggle(c, kind, dl);
      }
      this.pos += 1;
    }
  }
}

function isRfc9110ChallengeParamAt(
  view: MappedView,
  rawQT: QuoteTracker,
  viewQT: QuoteTracker,
  tokStart: number,
  coreEnd: number,
): boolean {
  const s = view.cps;
  const lvl = view.bsLevel;
  const n = s.length;

  const limit = Math.min(coreEnd, tokStart + MAX_CHALLENGE_PARAM_LEN + 1);
  let eqIdx = -1;
  for (let k = tokStart; k < limit; k += 1) {
    if (s[k] === 0x3d) {
      eqIdx = k;
      break;
    }
  }
  if (eqIdx <= tokStart) return false;
  if (eqIdx + 1 < n && s[eqIdx + 1] === 0x3d) return false;

  const paramName = cpsToAsciiLowerString(s, tokStart, eqIdx);
  if (!CHALLENGE_PARAM_NAMES.has(paramName)) return false;

  if (eqIdx + 1 < coreEnd) {
    return isStrictUnquotedChallengeValue(s, eqIdx + 1, coreEnd);
  }

  if (coreEnd >= n) return false;

  let q = 0;
  let escLvl = 0;
  let decLvl = 0;
  let valStart = -1;

  const ch = s[coreEnd]!;
  if (ch === 0x5c) {
    let bsEnd = coreEnd;
    while (bsEnd < n && s[bsEnd] === 0x5c) bsEnd += 1;
    const k = bsEnd - coreEnd;
    if (k % 2 === 1 && bsEnd < n && (s[bsEnd] === 0x22 || s[bsEnd] === 0x27)) {
      q = s[bsEnd]!;
      escLvl = escapedBackslashLevel(k);
      valStart = bsEnd + 1;
    } else {
      return false;
    }
  } else if (ch === 0x22 || ch === 0x27) {
    q = ch;
    const dl = lvl[coreEnd]!;
    if (dl > 0) {
      decLvl = dl;
      valStart = coreEnd + 1;
    } else {
      if (rawQT.isOpen(q, QuoteKind.Raw, 0) || viewQT.isOpen(q, QuoteKind.Raw, 0)) {
        return false;
      }
      valStart = coreEnd + 1;
    }
  } else {
    return false;
  }

  if (escLvl > 0 && viewQT.isOpen(q, QuoteKind.Escaped, escLvl)) return false;
  if (decLvl > 0 && viewQT.isOpen(q, QuoteKind.Decoded, decLvl)) return false;

  if (valStart >= n || isChallengeValueBadStart(s[valStart]!)) return false;

  const scanLimit = Math.min(n, valStart + MAX_CHALLENGE_VALUE_LEN);
  let foundClose = -1;
  let afterClose = -1;

  for (let p = valStart; p < scanLimit; ) {
    const c = s[p]!;
    if (
      c <= 0x1f ||
      c >= 0x7f ||
      c === 0x7b ||
      c === 0x7d ||
      c === 0x5b ||
      c === 0x5d
    ) {
      return false;
    }
    if (escLvl > 0) {
      if (c === q) return false;
      if (c === 0x5c) {
        let bsEnd = p;
        while (bsEnd < n && s[bsEnd] === 0x5c) bsEnd += 1;
        const k = bsEnd - p;
        if (bsEnd < n && s[bsEnd] === q) {
          if (k % 2 === 0) return false;
          const cLvl = escapedBackslashLevel(k);
          if (cLvl === escLvl) {
            foundClose = p;
            afterClose = bsEnd + 1;
            break;
          }
          if (cLvl < escLvl) return false;
          p = bsEnd + 1;
          continue;
        }
        p = bsEnd;
        if (k % 2 === 1 && p < n) p += 1;
        continue;
      }
    } else if (decLvl > 0) {
      if (c === q) {
        const curLvl = lvl[p]!;
        if (curLvl === decLvl) {
          foundClose = p;
          afterClose = p + 1;
          break;
        }
        if (curLvl < decLvl) return false;
      }
    } else {
      if (c === 0x5c) {
        if (p + 1 < n) {
          p += 2;
          continue;
        }
        return false;
      }
      if (c === q && lvl[p] === 0) {
        foundClose = p;
        afterClose = p + 1;
        break;
      }
    }
    p += 1;
  }

  if (foundClose <= valStart) return false;
  if (afterClose < n && !isChallengeAfterCloseOk(s[afterClose]!)) {
    if (!((escLvl > 0 || decLvl > 0) && s[afterClose] === 0x5c)) {
      return false;
    }
  }
  return true;
}

function collectAuthSchemeSpans(
  rawView: MappedView,
  view: MappedView,
  outSpans: Span[],
): void {
  const s = view.cps;
  const os = view.origStarts;
  const oe = view.origEnds;
  const lvl = view.bsLevel;
  const n = s.length;

  let rawQT: QuoteTracker | null = null;
  let rawIdx = 0;
  const rawLen = rawView.cps.length;
  let viewQT: QuoteTracker | null = null;

  const advanceQuotesTo = (viewIdx: number): { raw: QuoteTracker; view: QuoteTracker } => {
    if (rawQT === null) rawQT = new QuoteTracker(rawView);
    if (viewQT === null) viewQT = new QuoteTracker(view);
    const origPos = os[viewIdx]!;
    while (rawIdx < rawLen && rawView.origStarts[rawIdx]! < origPos) {
      rawIdx += 1;
    }
    rawQT.advanceTo(rawIdx);
    viewQT.advanceTo(viewIdx);
    return { raw: rawQT, view: viewQT };
  };

  let cachedRunStart = -1;
  let cachedRunEnd = -1;
  let cachedCoreEnd = -1;
  let cachedBadBasicIdx = -1;

  for (let i = 0; i < n; ) {
    const c0 = s[i]!;
    if (
      c0 !== 0x68 &&
      c0 !== 0x48 &&
      c0 !== 0x62 &&
      c0 !== 0x42 &&
      c0 !== 0x74 &&
      c0 !== 0x54
    ) {
      i += 1;
      continue;
    }
    if (i > 0 && os[i] === oe[i - 1] && (isAsciiAlnum(s[i - 1]!) || s[i - 1] === 0x5f)) {
      i += 1;
      continue;
    }

    const matched = matchAuthSchemeAt(s, i);
    if (matched === null) {
      i += 1;
      continue;
    }

    const wsStart = i + matched.len;
    let wsEnd = wsStart;
    while (wsEnd < n && (isAuthSeparator(s[wsEnd]!) || s[wsEnd] === 0x3a)) {
      wsEnd += 1;
    }
    if (wsEnd === wsStart || wsEnd >= n) {
      i = wsEnd > i + 1 ? wsEnd : i + 1;
      continue;
    }

    const quoted = (s[wsEnd] === 0x22 || s[wsEnd] === 0x27) && lvl[wsEnd] === 0;
    const innerStart = quoted ? wsEnd + 1 : wsEnd;
    if (innerStart >= n) {
      i = wsEnd > i + 1 ? wsEnd : i + 1;
      continue;
    }

    if (isAdjacentAuthScheme(s, innerStart)) {
      i = innerStart;
      continue;
    }

    let tokEnd: number;
    let coreEnd: number;
    if (!quoted && cachedRunStart <= innerStart && innerStart < cachedRunEnd) {
      tokEnd = cachedRunEnd;
      coreEnd = cachedCoreEnd;
    } else {
      tokEnd = innerStart;
      while (tokEnd < n) {
        if (quoted && s[tokEnd] === s[wsEnd]) break;
        if (startsWithCps(s, tokEnd, REDACTED_CPS)) {
          tokEnd += REDACTED_CPS.length;
        } else if (isCredentialBodyCode(s[tokEnd]!)) {
          tokEnd += 1;
        } else if (s[tokEnd] === 0x5c && tokEnd + 1 < n && s[tokEnd + 1] === 0x2f) {
          tokEnd += 2;
        } else {
          break;
        }
      }
      coreEnd = tokEnd;
      if (tokEnd === n || !isCredentialBodyCode(s[tokEnd]!)) {
        while (coreEnd > innerStart && s[coreEnd - 1] === 0x2e) {
          coreEnd -= 1;
        }
      }
      if (!quoted) {
        cachedRunStart = innerStart;
        cachedRunEnd = tokEnd;
        cachedCoreEnd = coreEnd;
        cachedBadBasicIdx = innerStart;
      }
    }

    if (coreEnd > innerStart) {
      if (!quoted && (matched.scheme === "basic" || matched.scheme === "bearer")) {
        const qts = advanceQuotesTo(i);
        if (isRfc9110ChallengeParamAt(view, qts.raw, qts.view, innerStart, coreEnd)) {
          i = wsEnd > i + 1 ? wsEnd : i + 1;
          continue;
        }
      }

      let shouldRedact = false;
      let spanEndIdx = coreEnd;
      if (matched.scheme === "basic") {
        if (!quoted) {
          // Single O(N) monotonic scan across the cached run: stops cleanly at a valid %XX
          // suffix boundary so Basic credentials followed by percent-encoded suffixes redact.
          if (cachedBadBasicIdx < innerStart) cachedBadBasicIdx = innerStart;
          while (cachedBadBasicIdx < coreEnd && isBasicTokenCode(s[cachedBadBasicIdx]!)) {
            cachedBadBasicIdx += 1;
          }
          if (cachedBadBasicIdx < coreEnd) {
            if (
              cachedBadBasicIdx > innerStart &&
              s[cachedBadBasicIdx] === 0x25 &&
              isValidPercentCps(s, cachedBadBasicIdx)
            ) {
              spanEndIdx = cachedBadBasicIdx;
            } else {
              i = wsEnd > i + 1 ? wsEnd : i + 1;
              continue;
            }
          }
        }
        shouldRedact = looksLikeBasicToken(s, innerStart, spanEndIdx);
      } else if (matched.scheme === "hmac") {
        let hasColon = false;
        for (let idx = innerStart; idx < coreEnd; idx += 1) {
          if (s[idx] === 0x3a) {
            hasColon = true;
            break;
          }
        }
        shouldRedact =
          !isRedactedPlaceholderToken(s, innerStart, coreEnd) &&
          !isAuthProseWord(s, innerStart, coreEnd) &&
          (hasColon || coreEnd - innerStart >= 6);
      } else {
        shouldRedact = looksLikeBearerToken(s, innerStart, coreEnd);
      }

      if (shouldRedact) {
        outSpans.push({ start: os[innerStart]!, end: oe[spanEndIdx - 1]! });
        i =
          quoted && tokEnd < n && s[tokEnd] === s[wsEnd]
            ? tokEnd + 1
            : spanEndIdx < coreEnd
              ? spanEndIdx
              : tokEnd;
        continue;
      }
    }

    i = quoted ? innerStart : wsEnd > i + 1 ? wsEnd : i + 1;
  }
}

function collectV1HexSpans(view: MappedView, outSpans: Span[]): void {
  const s = view.cps;
  const os = view.origStarts;
  const oe = view.origEnds;
  const n = s.length;
  if (n < 19) return;

  for (let i = 0; i <= n - 3; ) {
    const c0 = s[i]!;
    if ((c0 !== 0x76 && c0 !== 0x56) || s[i + 1] !== 0x31) {
      i += 1;
      continue;
    }
    if (i > 0 && os[i] === oe[i - 1] && isAsciiAlnum(s[i - 1]!)) {
      i += 1;
      continue;
    }
    let p = i + 2;
    if (i > 0 && (s[i - 1] === 0x22 || s[i - 1] === 0x27) && p < n && s[p] === s[i - 1]) {
      p += 1;
    }
    while (p < n && isV1Whitespace(s[p]!)) p += 1;
    if (p >= n || (s[p] !== 0x3d && s[p] !== 0x3a)) {
      i += 2;
      continue;
    }
    p += 1;
    while (p < n && isV1Whitespace(s[p]!)) p += 1;
    const quoted = p < n && (s[p] === 0x22 || s[p] === 0x27);
    const quoteChar = quoted ? s[p]! : 0;
    if (quoted) p += 1;

    const hexStart = p;
    while (p < n && isHexCode(s[p]!)) p += 1;
    const hexLen = p - hexStart;
    const rightOk = p === n || (quoted && s[p] === quoteChar) || !isAsciiAlnum(s[p]!);

    if (hexLen >= 64 || (hexLen >= 16 && rightOk)) {
      outSpans.push({ start: os[hexStart]!, end: oe[p - 1]! });
      i = quoted && p < n && s[p] === quoteChar ? p + 1 : p;
    } else if (quoted) {
      i = hexStart;
    } else if (p > i + 2) {
      i = p;
    } else {
      i += 2;
    }
  }
}

function matchCredentialPrefixAt(cps: ArrayLike<number>, offset: number): number {
  const c0 = cps[offset];
  if (c0 === 0x70 || c0 === 0x50) {
    if (
      startsWithAsciiCiCps(cps, offset, "pk_live_") ||
      startsWithAsciiCiCps(cps, offset, "pk_test_")
    ) {
      return 8;
    }
    return 0;
  }
  if (c0 === 0x72 || c0 === 0x52) {
    if (
      startsWithAsciiCiCps(cps, offset, "rk_live_") ||
      startsWithAsciiCiCps(cps, offset, "rk_test_") ||
      startsWithAsciiCiCps(cps, offset, "rs_live_") ||
      startsWithAsciiCiCps(cps, offset, "rs_test_")
    ) {
      return 8;
    }
    return 0;
  }
  if (c0 === 0x73 || c0 === 0x53) {
    if (
      startsWithAsciiCiCps(cps, offset, "sk_live_") ||
      startsWithAsciiCiCps(cps, offset, "sk_test_")
    ) {
      return 8;
    }
    return 0;
  }
  if (c0 === 0x77 || c0 === 0x57) {
    if (startsWithAsciiCiCps(cps, offset, "whsec_")) return 6;
    if (startsWithAsciiCiCps(cps, offset, "wgt_")) return 4;
    return 0;
  }
  return 0;
}

function collectCredentialPrefixSpans(view: MappedView, outSpans: Span[]): void {
  const s = view.cps;
  const os = view.origStarts;
  const oe = view.origEnds;
  const n = s.length;
  if (n < 5) return;

  for (let i = 0; i < n; ) {
    const c0 = s[i]!;
    if (
      c0 !== 0x70 &&
      c0 !== 0x50 &&
      c0 !== 0x72 &&
      c0 !== 0x52 &&
      c0 !== 0x73 &&
      c0 !== 0x53 &&
      c0 !== 0x77 &&
      c0 !== 0x57
    ) {
      i += 1;
      continue;
    }
    if (i > 0 && os[i] === oe[i - 1] && isAsciiAlnum(s[i - 1]!)) {
      i += 1;
      continue;
    }
    const prefLen = matchCredentialPrefixAt(s, i);
    if (prefLen === 0) {
      i += 1;
      continue;
    }

    const bodyStart = i + prefLen;
    let bodyEnd = bodyStart;
    while (bodyEnd < n) {
      const ch = s[bodyEnd]!;
      if (ch === 0x25) {
        if (isValidPercentCps(s, bodyEnd)) {
          const decByte = (hexValue(s[bodyEnd + 1]!) << 4) | hexValue(s[bodyEnd + 2]!);
          if (
            decByte <= 0x20 ||
            decByte === 0x7f ||
            (decByte < 0x80 && isCredentialDelimiter(decByte))
          ) {
            break;
          }
          bodyEnd += 3;
          continue;
        }
        bodyEnd += 1;
      } else if (isCredentialBodyCode(ch)) {
        bodyEnd += 1;
      } else if (ch === 0x5c && bodyEnd + 1 < n && s[bodyEnd + 1] === 0x2f) {
        bodyEnd += 2;
      } else {
        break;
      }
    }

    let coreEnd = bodyEnd;
    if (bodyEnd > bodyStart && (bodyEnd === n || !isCredentialBodyCode(s[bodyEnd]!))) {
      let trimmed = coreEnd;
      while (trimmed > bodyStart && s[trimmed - 1] === 0x2e) trimmed -= 1;
      if (trimmed > bodyStart) coreEnd = trimmed;
    }

    if (coreEnd > bodyStart) {
      let starsStart = coreEnd;
      while (starsStart > bodyStart && s[starsStart - 1] === 0x2a) starsStart -= 1;
      if (starsStart === bodyStart) {
        i = bodyEnd;
        continue;
      }
      outSpans.push({ start: os[i]!, end: oe[coreEnd - 1]! });
    }
    i = bodyEnd > bodyStart ? bodyEnd : bodyStart;
  }
}

function mergeSpans(spans: readonly Span[], textLen: number): Span[] {
  const valid: Span[] = [];
  for (const sp of spans) {
    if (sp.start >= 0 && sp.start < sp.end && sp.end <= textLen) {
      valid.push(sp);
    }
  }
  if (valid.length <= 1) return valid;
  valid.sort((a, b) => a.start - b.start || a.end - b.end);
  const merged: Span[] = [valid[0]!];
  for (let i = 1; i < valid.length; i += 1) {
    const cur = valid[i]!;
    const last = merged[merged.length - 1]!;
    if (cur.start <= last.end) {
      if (cur.end > last.end) {
        merged[merged.length - 1] = { start: last.start, end: cur.end };
      }
    } else {
      merged.push(cur);
    }
  }
  return merged;
}

function applySpans(text: string, spans: readonly Span[]): string {
  const merged = mergeSpans(spans, text.length);
  if (merged.length === 0) return text;
  const parts: string[] = [];
  let cursor = 0;
  for (const sp of merged) {
    if (sp.start > cursor) parts.push(text.slice(cursor, sp.start));
    parts.push(REDACTED);
    cursor = sp.end;
  }
  if (cursor < text.length) parts.push(text.slice(cursor));
  return parts.join("");
}

function collectSpansForView(
  rawView: MappedView,
  view: MappedView,
  explicitMatcher: AhoCorasickMatcher | null,
  spans: Span[],
): void {
  explicitMatcher?.collectSpans(view, spans);
  if ((view.scanMask & SCAN_MASK_AUTH) !== 0) {
    collectAuthSchemeSpans(rawView, view, spans);
  }
  if ((view.scanMask & SCAN_MASK_V1) !== 0) {
    collectV1HexSpans(view, spans);
  }
  if ((view.scanMask & SCAN_MASK_CRED) !== 0) {
    collectCredentialPrefixSpans(view, spans);
  }
}

function redactExplicitSecretsOnly(
  text: string,
  controlSecrets: readonly string[],
): string {
  if (text.length === 0 || controlSecrets.length === 0) return text;
  const expanded = expandExplicitSecrets(controlSecrets);
  if (expanded.length === 0) return text;
  const matcher = new AhoCorasickMatcher(expanded);
  const spans: Span[] = [];
  const exceededDepth = processMappedViews(text, true, (_rawView, view) => {
    matcher.collectSpans(view, spans);
  });
  if (exceededDepth) return REDACTED;
  if (spans.length === 0) return text;
  return applySpans(text, spans);
}

/**
 * Redacts Paymos credentials, auth schemes, webhook `v1=` signatures, ANSI/C1/control-spliced
 * credentials, multi-pass escaped credentials, and Aho-Corasick explicit caller secrets in
 * guaranteed linear O(N) time. Fails closed to `"[REDACTED]"` on deeply nested escape evasion
 * (> 6 passes) or any residual sensitive span detected on post-check.
 */
export function redactSecrets(
  text: string | null | undefined,
  secrets?: readonly (string | null | undefined)[],
): string {
  if (typeof text !== "string" || text.length === 0) return "";

  const expanded = expandExplicitSecrets(secrets);
  const matcher = expanded.length > 0 ? new AhoCorasickMatcher(expanded) : null;
  const hasExplicit = matcher !== null;

  const spans: Span[] = [];
  const exceededDepth = processMappedViews(text, hasExplicit, (rawView, view) => {
    collectSpansForView(rawView, view, matcher, spans);
  });
  if (exceededDepth) return REDACTED;
  if (spans.length === 0) return text;
  const result = applySpans(text, spans);

  const checkSpans: Span[] = [];
  const checkExceeded = processMappedViews(result, hasExplicit, (rawView, view) => {
    collectSpansForView(rawView, view, matcher, checkSpans);
  });
  if (checkExceeded || checkSpans.length > 0) return REDACTED;
  return result;
}

/**
 * Redacts secrets (including control-bearing explicit secrets and all Wave 52 multi-view
 * ANSI/C1/control splices) BEFORE stripping ANSI/control characters and lone surrogates,
 * then runs a post-scrub redaction pass for safe single-line display/log/RFC 9457 output.
 */
export function sanitizeForDisplay(
  text: string | null | undefined,
  secrets?: readonly (string | null | undefined)[],
): string {
  if (typeof text !== "string" || text.length === 0) return "";
  let work = text;
  if (secrets && secrets.length > 0) {
    const controlBearing: string[] = [];
    for (const s of secrets) {
      if (
        typeof s === "string" &&
        s.length > 0 &&
        (containsControlChar(s) || containsLoneSurrogate(s))
      ) {
        controlBearing.push(s);
      }
    }
    if (controlBearing.length > 0) {
      work = redactExplicitSecretsOnly(work, controlBearing);
    }
  }
  work = redactSecrets(work, secrets);
  const scrubbed = scrubControlChars(work);
  return redactSecrets(scrubbed, secrets).trim();
}

function computeSafeSliceCut(
  sanitized: string,
  budget: number,
  trimTrailingSpace: boolean,
): number {
  let cut = Math.max(0, Math.min(budget, sanitized.length));

  if (cut > 0 && cut < sanitized.length) {
    const prev = sanitized.charCodeAt(cut - 1);
    const next = sanitized.charCodeAt(cut);
    if (prev >= 0xd800 && prev <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) {
      cut -= 1;
    }
  }

  const markerLen = REDACTED.length;
  let searchPos = 0;
  while (true) {
    const found = sanitized.indexOf(REDACTED, searchPos);
    if (found === -1 || found >= cut) break;
    if (found < cut && cut < found + markerLen) {
      cut = found;
      break;
    }
    searchPos = found + markerLen;
  }

  if (trimTrailingSpace) {
    while (cut > 0 && sanitized[cut - 1] === " ") cut -= 1;
  }

  return cut;
}

/**
 * Redacts secrets, scrubs controls/surrogates on both `text` and `ellipsis`,
 * truncates safely to `<= maxLen` without splitting `"[REDACTED]"` or UTF-16
 * surrogate pairs, and fails closed if `prefix + ellipsis` synthesizes a secret
 * across the truncation boundary.
 */
export function redactAndTruncate(
  text: string | null | undefined,
  maxLen: number,
  secrets?: readonly (string | null | undefined)[],
  ellipsis = "...",
): string {
  if (!Number.isInteger(maxLen) || maxLen < 0) {
    throw new RangeError("maxLen must be a non-negative integer.");
  }
  if (typeof ellipsis !== "string" || containsLoneSurrogate(ellipsis)) {
    throw new TypeError("ellipsis must be a valid string without lone surrogates.");
  }
  if (maxLen === 0 || typeof text !== "string" || text.length === 0) return "";

  const sanitized = sanitizeForDisplay(text, secrets);
  if (sanitized.length <= maxLen) return sanitized;

  const scrubbedEllipsis = sanitizeForDisplay(ellipsis, secrets);
  const ellipsisWasRedacted =
    redactSecrets(ellipsis, secrets) !== ellipsis ||
    redactSecrets(scrubControlChars(ellipsis), secrets) !== scrubControlChars(ellipsis);
  const cleanEllipsis = ellipsisWasRedacted ? "..." : scrubbedEllipsis;
  const effEllipsis = cleanEllipsis.length <= maxLen ? cleanEllipsis : "";

  const cut = computeSafeSliceCut(sanitized, maxLen - effEllipsis.length, effEllipsis.length > 0);
  const combined = sanitized.slice(0, cut) + effEllipsis;

  if (!containsControlChar(combined) && redactSecrets(combined, secrets) === combined) {
    return combined;
  }

  return REDACTED.length <= maxLen ? REDACTED : "";
}
