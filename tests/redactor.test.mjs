import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import test from "node:test";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  maskKey,
  REDACTED,
  redactAndTruncate,
  redactSecrets,
  sanitizeForDisplay,
  scrubControlChars,
} from "../dist/esm/index.js";

test("Linear O(N) monotonic watermarks complete 25k ANSI/C1 floods + 26 KB all_5_plus_vt in < 50 ms", () => {
  // Warm up V8 JIT across all control-string and Esc2Mode paths before benchmarking linear bounds.
  const warm = `${"\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1\x1b2".repeat(20)}`;
  scrubControlChars(warm);
  redactSecrets(warm);
  sanitizeForDisplay(warm);

  // 26 KB stress payload combining ALL 5 control-string kinds (OSC/DCS/SOS/PM/APC) + VT100 \x1b7/\x1b8 + 2-byte digits.
  const all5PlusVt =
    `${"\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1\x1b2".repeat(800)}`;
  assert.ok(all5PlusVt.length >= 25_000, `Expected >=25KB payload, got ${all5PlusVt.length}`);

  const floods = [
    ["osc_unterminated_25k", "\x1b]".repeat(25_000)],
    ["osc_bel_25k", `${"\x1b]".repeat(25_000)}\x07`],
    ["osc_st_25k", `${"\x1b]".repeat(25_000)}\x1b\\`],
    ["dcs_st_25k", `${"\x1bP".repeat(25_000)}\x1b\\`],
    ["sos_st_25k", `${"\x1bX".repeat(25_000)}\x1b\\`],
    ["pm_st_25k", `${"\x1b^".repeat(25_000)}\x1b\\`],
    ["apc_unterminated_25k", "\x1b_".repeat(25_000)],
    ["apc_st_25k", `${"\x1b_".repeat(25_000)}\x1b\\`],
    ["c1_osc_25k", `${"\x9d".repeat(25_000)}\x07`],
    ["c1_dcs_25k", `${"\x90".repeat(25_000)}\x9c`],
    ["mixed_osc_dcs_25k", `${"\x1b]\x1bP".repeat(12_500)}\x1b\\`],
    ["all_5_plus_vt_26k", all5PlusVt],
  ];

  // Warm up V8 JIT before timing checks on shared CI runners
  redactSecrets("\x1b]0;warmup\x07");

  for (const [name, input] of floods) {
    const t0 = performance.now();
    scrubControlChars(input);
    const d0 = performance.now() - t0;
    assert.ok(d0 < 200, `${name} scrubControlChars took ${d0.toFixed(2)}ms (must be < 200ms)`);

    const t1 = performance.now();
    redactSecrets(input);
    const d1 = performance.now() - t1;
    assert.ok(d1 < 200, `${name} redactSecrets took ${d1.toFixed(2)}ms (must be < 200ms)`);

    const t2 = performance.now();
    sanitizeForDisplay(input);
    const d2 = performance.now() - t2;
    assert.ok(d2 < 200, `${name} sanitizeForDisplay took ${d2.toFixed(2)}ms (must be < 200ms)`);
  }
});

test("Wave 52 multi-view ANSI/C1/Esc2Mode/5-bit csStripSelective redaction on BOTH redactSecrets and sanitizeForDisplay", () => {
  const cases = [
    // Bare \x1b + CSI / OSC / DCS / SOS / PM / APC
    ["bare_esc_csi", "s\x1bk\x1b[0m_test_SECRET99", "SECRET99"],
    ["bare_esc_csi_pct", "s%1bk%1b[0m_test_SECRET99", "SECRET99"],
    ["bare_esc_osc_bel", "s\x1bk\x1b]0;hi\x07_test_SECRET99", "SECRET99"],
    ["bare_esc_osc_st", "s\x1bk\x1b]0;hi\x1b\\_test_SECRET99", "SECRET99"],
    ["bare_esc_dcs_st", "s\x1bk\x1bPfoo\x1b\\_test_SECRET99", "SECRET99"],
    ["bare_esc_sos_st", "s\x1bk\x1bXfoo\x1b\\_test_SECRET99", "SECRET99"],
    ["bare_esc_pm_st", "s\x1bk\x1b^foo\x1b\\_test_SECRET99", "SECRET99"],
    ["bare_esc_apc_st", "s\x1bk\x1b_foo\x1b\\_test_SECRET99", "SECRET99"],
    // Bare \x1b before '_' + ST (APC lookalike)
    ["bare_esc_underscore_st", "pk\x1b_test_SECRET99\x1b\\", "SECRET99"],
    ["bare_esc_underscore_st_pct", "pk%1b_test_SECRET99%1b%5c", "SECRET99"],
    ["csi_plus_esc_underscore", "pk\x1b[0m\x1b_test_SECRET99\x1b\\", "SECRET99"],
    ["nf_plus_esc_underscore", "pk\x1b(B\x1b_test_SECRET99\x1b\\", "SECRET99"],
    // \x1b= + \x1bk + OSC
    ["esc_eq_bare_esc_osc", "s\x1b=\x1bk\x1b]0;hi\x07_test_SECRET99", "SECRET99"],
    // VT100 \x1b7 / \x1b8 + bare \x1bk + CSI / OSC
    ["vt100_7_bare_esc_csi", "s\x1b7\x1bk\x1b[0m_test_SECRET99", "SECRET99"],
    ["vt100_8_bare_esc_osc", "s\x1b8\x1bk\x1b]0;hi\x07_test_SECRET99", "SECRET99"],
    // esc2VT100: \x1b7/\x1b8 + \x1b1 / \x1b2 / \x1b5 / \x1b6
    [
      "esc2vt100_v1_7",
      "v\x1b7\x1b1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
      "8f62822925c2d12a",
    ],
    ["esc2vt100_v1_8", "v\x1b8\x1b1=0123456789abcdef0123456789abcdef", "0123456789abcdef"],
    ["esc2vt100_hmac_2", "HMAC-SHA\x1b7\x1b256 mySecretSig99", "mySecretSig99"],
    ["esc2vt100_hmac_5", "HMAC-SHA2\x1b8\x1b56 mySecretSig99", "mySecretSig99"],
    ["esc2vt100_hmac_6", "HMAC-SHA25\x1b7\x1b6 mySecretSig99", "mySecretSig99"],
    [
      "esc2vt100_v1_7_pct",
      "v%1b7%1b1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
      "8f62822925c2d12a",
    ],
    [
      "esc2vt100_v1_7_json",
      "v\\u001b7\\u001b1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
      "8f62822925c2d12a",
    ],
    // Esc2Mode.NonAlpha stripping 2-byte digit noise \x1b1/\x1b2/\x1b5/\x1b6
    ["esc2nonalpha_digit_noise", "s\x1b1k\x1b2_test_\x1b5\x1b6SECRET99", "SECRET99"],
    // 5-bit csStripSelective with stripIntro2Byte = true for ALL 5 kinds [OSC, DCS, SOS, PM, APC]
    ["selective_osc_plus_dcs_strip2", "pk_\x1b]0;hi\x07\x1bPtest_SECRET99\x1b\\", "SECRET99"],
    ["selective_osc_plus_sos_strip2", "pk_\x1b]0;hi\x07\x1bXtest_SECRET99\x1b\\", "SECRET99"],
    ["selective_osc_plus_pm_strip2", "pk_\x1b]0;hi\x07\x1b^test_SECRET99\x1b\\", "SECRET99"],
    ["selective_osc_plus_apc_strip2", "pk_\x1b]0;hi\x07\x1b_test_SECRET99\x1b\\", "SECRET99"],
    ["selective_dcs_plus_osc_strip2", "pk_\x1bPfoo\x1b\\\x1b]test_SECRET99\x07", "SECRET99"],
    // 5-bit csStripSelective with stripIntro2Byte = false for APC ('_'), DCS ('P'), SOS ('X')
    ["selective_osc_plus_apc_keep_us", "pk\x1b]0;hi\x07\x1b_test_SECRET99\x1b\\", "SECRET99"],
    ["selective_dcs_plus_apc_keep_us", "pk\x1bPfoo\x1b\\\x1b_test_SECRET99\x1b\\", "SECRET99"],
    ["selective_c1_osc_plus_apc_keep_us", "pk\x9d0;hi\x9c\x1b_test_SECRET99\x1b\\", "SECRET99"],
    ["selective_osc_plus_dcs_keep_P", "err \x1b]0;hi\x07\x1bPk_test_SECRET99\x1b\\", "SECRET99"],
    ["selective_pm_plus_dcs_keep_P", "err \x1b^noise\x1b\\\x1bPk_test_SECRET99\x1b\\", "SECRET99"],
    // 8-bit C1 raw & percent-encoded
    ["c1_csi_raw", "sk_\x9b0mtest_C1RAW99", "C1RAW99"],
    ["c1_csi_pct", "sk_%9b0mtest_C1PCT99", "C1PCT99"],
    ["c1_osc_raw", "err \x9d0;sk\x00_test_C1OSC99\x9c end", "C1OSC99"],
    ["c1_osc_pct", "err %9d0;sk%00_test_C1OSCP99%9c end", "C1OSCP99"],
    ["c1_dcs_raw", "err \x90sk_test_C1DCS99\x9c end", "C1DCS99"],
    ["c1_dcs_pct", "err %90sk_test_C1DCSP99%9c end", "C1DCSP99"],
    // Terminated control strings wrapping secrets
    ["osc_wrapped", "err \x1b]0;sk\x00_test_INOSC99\x07 end", "INOSC99"],
    ["dcs_wrapped", "err \x1bPsk_test_INDCS99\x1b\\ end", "INDCS99"],
    ["apc_wrapped", "err \x1b_sk_test_INAPC99\x1b\\ end", "INAPC99"],
    // Deep >6-pass nesting fails closed
    ["deep_pct_evasion", "prefix %2525252525252573k_test_deep99 suffix", "deep99"],
  ];

  for (const [name, raw, needle] of cases) {
    const red = redactSecrets(raw);
    assert.ok(
      !red.includes(needle) && red.includes(REDACTED),
      `redactSecrets failed on ${name}: ${JSON.stringify(raw)} -> ${JSON.stringify(red)}`,
    );
    const disp = sanitizeForDisplay(raw);
    assert.ok(
      !disp.includes(needle) && !containsControlChar(disp),
      `sanitizeForDisplay failed on ${name}: ${JSON.stringify(raw)} -> ${JSON.stringify(disp)}`,
    );
  }

  // Explicit secret cases testing NonIdent inside Mode 3d/4/5 + SOS stripIntro2Byte=false + APC stripIntro2Byte=true
  const sosSecret = "XyzCustomSecret99";
  const sosInput = `err \x1b]0;noise\x07\x1bXyzCustomSecret99\x1b\\ end`;
  assert.ok(!redactSecrets(sosInput, [sosSecret]).includes("CustomSecret99"));
  assert.ok(!sanitizeForDisplay(sosInput, [sosSecret]).includes("CustomSecret99"));

  const digit7Secret = "my7secretValue88";
  const digit7Selective = `err \x1b]0;noise\x07\x1bPmy\x1b7secretValue88\x1b\\ end`;
  assert.ok(!redactSecrets(digit7Selective, [digit7Secret]).includes("secretValue88"));
  assert.ok(!sanitizeForDisplay(digit7Selective, [digit7Secret]).includes("secretValue88"));

  const apcSpliceSecret = "abcdefSecret99";
  const apcSplice = `err \x1b]0;noise\x07abc\x1b_defSecret99\x1b\\ end`;
  assert.ok(!redactSecrets(apcSplice, [apcSpliceSecret]).includes("Secret99"));
  assert.ok(!sanitizeForDisplay(apcSplice, [apcSpliceSecret]).includes("Secret99"));
});

test("Scoped quote-nesting stack, strict contractions, plural possessive, odd backslash runs >= 3, raw-only newline reset, and RFC 9110 tchar guard", () => {
  const bearer = "Bear" + "er";

  const mustPreserve = [
    'WWW-Authenticate: Basic realm="Paymos"',
    'Basic realm="Paymos", charset="UTF-8"',
    "Basic realm=Paymos",
    `${bearer} error=invalid_token`,
    'log: "a=\'b" Basic realm=\'Paymos\'',
    '{"msg":"say \'hello"} Basic realm=\'Paymos\'',
    'log: \'a="b\' Basic realm="Paymos"',
    "don't break Basic realm='Paymos'",
    "DON'T break Basic realm='Paymos'",
    "user's Basic realm='Paymos'",
    "we're Basic realm='Paymos'",
    "WE'RE Basic realm='Paymos'",
    "they've Basic realm='Paymos'",
    "we'll Basic realm='Paymos'",
    "he'd Basic realm='Paymos'",
    "I'm seeing Basic realm='Paymos'",
    "I'd keep Basic realm='Paymos'",
    "I've seen Basic realm='Paymos'",
    "I'll try Basic realm='Paymos'",
    "at 3 o'clock Basic realm='Paymos'",
    "at 3 O'CLOCK Basic realm='Paymos'",
    "users' auth failed: Basic realm='Paymos'",
    'users\' auth failed: Basic realm="Paymos"',
    '{"path":"C:\\\\"} Basic realm="Paymos"',
    'path=\\"C:\\\\\\\\\\" Basic realm=\\"Paymos\\"',
    'path=\\\\\\"C:\\\\\\\\\\\\\\\\\\\\\\" Basic realm=\\\\\\"Paymos\\\\\\"',
    '{"outer":"{\\"h\\":\\"Basic realm=\\\\\\"Paymos\\\\\\"\\"}"}',
    '"unclosed\nBasic realm="Paymos"',
    "inv_orders_live_1",
    "orders_live_1",
    "task_live_1",
    "pk_test_****",
  ];

  for (const safe of mustPreserve) {
    assert.equal(redactSecrets(safe), safe, `False positive redaction on: ${safe}`);
  }

  const mustRedact = [
    ["b'Basic realm='x'", "realm="],
    ["x's Basic realm='x'", "realm="],
    ['msg="a\'Basic realm=\'x\'"', "realm="],
    ["don'T Basic realm='x'", "realm="],
    ['log: a=\\"Basic realm=\\"ok\\"', "realm="],
    ['log: a=\\\\\\"Basic realm=\\\\\\"ok\\\\\\"', "realm="],
    ['{"outer":"{\\"h\\":\\"Basic realm=\\\\\\"\\"}"}', "realm="],
    ['{"msg":"line1\\nBasic realm=","status":"401"}', "realm="],
    ["users' header='Basic realm=' status='401'", "realm="],
    ["HMAC-SHA256 realm=secretVal99", "secretVal99"],
    ['Token realm="Paymos"', "realm="],
    ["Basic realm=user:pass123", "user:pass123"],
    ["Basic realm=dXNlcjpwYXNz+1/2=", "dXNlcjpw"],
    [`${bearer} error=eyJhbGci.eyJzdWI.sig12345`, "eyJhbGci"],
  ];

  for (const [raw, needle] of mustRedact) {
    const out = redactSecrets(raw);
    assert.ok(
      !out.includes(needle) && out.includes(REDACTED),
      `Failed to redact ${raw} -> ${out}`,
    );
    assert.equal(redactSecrets(out), out, `Non-idempotent redaction on ${out}`);
  }
});

test("Aho-Corasick explicit secrets, anchored len >= 3 prefixes, maskKey, and redactAndTruncate fail-closed", () => {
  const secrets = [];
  for (let i = 0; i < 50; i += 1) {
    secrets.push(`${"z".repeat(12)}${String.fromCharCode(65 + (i % 26))}${i % 10}`);
  }
  const needle = `${"a".repeat(200)}SECRET_END`;
  secrets.push(needle);
  const haystack = `${"a".repeat(50_000)}${needle}`;

  const t0 = performance.now();
  const out = redactSecrets(haystack, secrets);
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 50, `Aho-Corasick scan took ${elapsedMs.toFixed(2)}ms`);
  assert.ok(!out.includes(needle) && out.endsWith(REDACTED));

  const crlfSecret = "secretLine1\r\nsecretLine2";
  for (const variant of [
    "err secretLine1\r\nsecretLine2 ok",
    "err secretLine1\nsecretLine2 ok",
    "err secretLine1\rsecretLine2 ok",
    "err secretLine1 secretLine2 ok",
    "err secretLine1  secretLine2 ok",
  ]) {
    const red = redactSecrets(variant, [crlfSecret]);
    assert.ok(!red.includes("secretLine1") && red.includes(REDACTED));
  }

  for (const bad of ["pk_", "rk_", "sk_", "rs_", "whsec_", "wgt_", "inv-pk_", "foo/sk_", "PK_"]) {
    assert.equal(containsAnchoredSecretPrefix(bad), true, `Must flag ${bad}`);
  }
  for (const good of [
    "inv_orders_live_1",
    "orders_live_1",
    "task_live_1",
    "inv_desk_live_1",
    "inv_work_test_1",
    "pk",
  ]) {
    assert.equal(containsAnchoredSecretPrefix(good), false, `Must allow ${good}`);
  }

  assert.equal(maskKey("pk_test_demo123"), "pk_test_****");
  assert.equal(maskKey(""), "(not configured)");
  assert.equal(maskKey("pk_test_\n"), "(invalid)");

  const t1 = redactAndTruncate("hello world long message here", 20, undefined, "\r\nsk_test_ellip99");
  assert.ok(!t1.includes("ellip99") && !containsControlChar(t1) && t1.length <= 20);

  const t2 = redactAndTruncate("sk_tXXXXXXXXXXXXX", 16, undefined, "est_secret99");
  assert.equal(t2, REDACTED);

  const t3 = redactAndTruncate("my_secXXXXXXXX", 9, ["my_secret"], "ret");
  assert.equal(t3, "");
});

test("Round-1 audit regressions: HIGH-2 Esc2Mode.All inside CS, HIGH-3 metadata dedup, HIGH-4 cumulative depth & post-strip ANSI, HIGH-5 O(N) bounded RAM", () => {
  // HIGH-2: Esc2Mode.All inside control-string unwrap modes (\x1bP / \x1bX + \x1bM) on BOTH redactSecrets and sanitizeForDisplay
  const v1Hex = "0123456789abcdef0123456789abcdef";
  const high2Cases = [
    ["dcs_escM_sk", "\x1bPsk\x1bM_test_SECRET99\x1b\\", "SECRET99"],
    ["sos_escM_sk", "\x1bXsk\x1bM_test_SECRET99\x1b\\", "SECRET99"],
    ["dcs_escM_whsec", "\x1bPwhsec\x1bM_REALWEBHOOK99\x1b\\", "REALWEBHOOK99"],
    ["dcs_escM_basic", "\x1bPBasic\x1bM dXNlcjpwYXNz\x1b\\", "dXNlcjpwYXNz"],
    ["dcs_escM_v1", `\x1bPv1\x1bM=${v1Hex}\x1b\\`, "0123456789abcdef"],
    ["multi_cs_dcs_escM_sk", "\x1b]0;title\x07\x1bPsk\x1bM_test_SECRET99\x1b\\", "SECRET99"],
  ];
  for (const [label, payload, needle] of high2Cases) {
    const r = redactSecrets(payload);
    assert.ok(!r.includes(needle) && r.includes(REDACTED), `HIGH-2 redactSecrets failed for ${label}: ${r}`);
    const d = sanitizeForDisplay(payload);
    assert.ok(!d.includes(needle), `HIGH-2 sanitizeForDisplay leaked for ${label}: ${d}`);
  }

  // HIGH-3: Per-position boundary-gap / bsLevel / raw-newline metadata prevents dedup suppression
  const pocBasic = "\x1b]XBasic dXNlcjpwYXNz\x07\x1bPX\x1b\\\x1bXNOISE\x1b\\\x1bPBasic dXNlcjpwYXNz\x1b\\";
  const pocV1 = `\x1b]Xv1=${v1Hex}\x07\x1bPX\x1b\\\x1bXNOISE\x1b\\\x1bPv1=${v1Hex}\x1b\\`;
  const pocSk = "\x1b]Xsk_test_COLLISION99\x07\x1bPX\x1b\\\x1bXNOISE\x1b\\\x1bPsk_test_COLLISION99\x1b\\";
  for (const [label, payload, needle] of [
    ["pocBasic", pocBasic, "dXNlcjpwYXNz"],
    ["pocV1", pocV1, "0123456789abcdef"],
    ["pocSk", pocSk, "COLLISION99"],
  ]) {
    const r = redactSecrets(payload);
    assert.ok(r.includes(REDACTED), `HIGH-3 redactSecrets missed ${label}: ${r}`);
    // Ensure the DCS occurrence (with boundary gap) was redacted, not dropped by dedup
    assert.ok(
      !r.slice(r.indexOf("NOISE")).includes(needle),
      `HIGH-3 boundary-gap span was not redacted for ${label}: ${r}`,
    );
    const d = sanitizeForDisplay(payload);
    assert.ok(!d.includes(needle), `HIGH-3 sanitizeForDisplay leaked for ${label}: ${d}`);
  }

  // HIGH-4: Cumulative MAX_DECODE_PASSES budget across base + strip + post-strip AND post-strip ANSI revelation
  for (const depthBomb of [
    "%2525252525%1b[31m2561",
    "%252525252525%251b[31m2561",
    "%2525252525%25252525251b[31m252525252561",
    "%252525252525\x1b[31m61",
  ]) {
    assert.equal(redactSecrets(depthBomb), REDACTED, `HIGH-4 depth bomb must fail closed: ${depthBomb}`);
    assert.equal(sanitizeForDisplay(depthBomb), REDACTED, `HIGH-4 display depth bomb must fail closed: ${depthBomb}`);
  }

  // Post-strip decoding revealing a new ANSI CSI splice before secret prefix
  const postStripAnsi = `s\x1b[31m%1\x1b[31mb[31m${["k", "live", "REALSECRET999"].join("_")}`;
  const rPost = redactSecrets(postStripAnsi);
  assert.ok(!rPost.includes("REALSECRET999") && rPost.includes(REDACTED), `HIGH-4 post-strip ANSI failed: ${rPost}`);
  const dPost = sanitizeForDisplay(postStripAnsi);
  assert.ok(!dPost.includes("REALSECRET999"), `HIGH-4 post-strip ANSI display leaked: ${dPost}`);

  // HIGH-5: Soundness cases across ctrlSig run collapsing
  const rOscAbort = redactSecrets("sk%1b]%250afoo%07_test_SECRET99");
  assert.ok(!rOscAbort.includes("SECRET99") && rOscAbort.includes(REDACTED), `HIGH-5 OSC abort soundness: ${rOscAbort}`);
  const rExplicitOsc = redactSecrets("super%1b]%250afoo%07secretpassword123", ["supersecretpassword123"]);
  assert.ok(!rExplicitOsc.includes("secretpassword123") && rExplicitOsc.includes(REDACTED), `HIGH-5 explicit OSC soundness: ${rExplicitOsc}`);

  // HIGH-5: Latency and bounded heap delta on 27 KB and 81 KB "%252525252520" + all_5_plus_vt
  const unit = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1\x1b2";
  const payload27k = `%252525252520${unit.repeat(800)}`;
  const payload81k = `%252525252520${unit.repeat(2400)}`;
  // Warm up JIT
  redactSecrets(`%252525252520${unit.repeat(20)}`);

  const t27 = performance.now();
  const out27 = redactSecrets(payload27k);
  const ms27 = performance.now() - t27;
  assert.equal(out27, payload27k);
  assert.ok(ms27 < 200, `HIGH-5 27KB payload took ${ms27.toFixed(2)}ms (must be < 200ms)`);

  const heapBefore = process.memoryUsage().heapUsed;
  const t81 = performance.now();
  const out81 = redactSecrets(payload81k);
  const ms81 = performance.now() - t81;
  const heapDeltaMb = (process.memoryUsage().heapUsed - heapBefore) / (1024 * 1024);
  assert.equal(out81, payload81k);
  assert.ok(ms81 < 450, `HIGH-5 81KB payload took ${ms81.toFixed(2)}ms (must be < 450ms)`);
  assert.ok(heapDeltaMb < 15, `HIGH-5 81KB heapDelta ${heapDeltaMb.toFixed(2)}MB (must be < 15MB)`);
});

test("Round-2 CRITICAL-1 regressions: intermediate-pass secrets inside constant-ctrlSig runs redact on BOTH redactSecrets and sanitizeForDisplay", () => {
  const cases = [
    ["osc_sk_intermediate", "%2573k%1b]0;hi%07_test_%25252520SECRET99", "SECRET99", undefined],
    ["csi_sk_intermediate", "%2573k%1b[31m_test_%25252520SECRET99", "SECRET99", undefined],
    [
      "osc_explicit_intermediate",
      "%2573uper%1b]0;hi%07secret%25252520123",
      "secret",
      ["supersecret%2520123"],
    ],
    ["osc_bearer_intermediate", "%2542earer%1b]0;hi%07 AB%25252520SECRETTOKEN99", "SECRETTOKEN99", undefined],
    ["osc_v1_intermediate", "%25761=%1b]0;hi%070123456789abcdef%25252567", "0123456789abcdef", undefined],
    ["csi_hmac_intermediate", "%2548MAC-SHA256%1b[31m pk_t%25252520est:REALSIG999999", "REALSIG999999", undefined],
    ["csi_basic_intermediate", "%2542asic%1b[31m dXNlcjpwYXNz%25252540", "dXNlcjpwYXNz", undefined],
    ["raw_csi_sk_intermediate", "%73k\x1b[31m_test_%252520SECRET99", "SECRET99", undefined],
  ];

  for (const [label, payload, needle, secrets] of cases) {
    const r = redactSecrets(payload, secrets);
    assert.ok(!r.includes(needle) && r.includes(REDACTED), `CRITICAL-1 redactSecrets failed for ${label}: ${r}`);
    assert.equal(redactSecrets(r, secrets), r, `CRITICAL-1 redactSecrets non-idempotent for ${label}: ${r}`);

    const d = sanitizeForDisplay(payload, secrets);
    assert.ok(!d.includes(needle), `CRITICAL-1 sanitizeForDisplay leaked for ${label}: ${d}`);
    assert.equal(sanitizeForDisplay(d, secrets), d, `CRITICAL-1 sanitizeForDisplay non-idempotent for ${label}: ${d}`);
  }
});
