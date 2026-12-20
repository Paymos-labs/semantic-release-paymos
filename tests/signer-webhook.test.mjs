import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  assertKeyScopeForPath,
  buildPaymosWebhookSignatureHeader,
  buildProblemDetailsHttpResponse,
  createProblemDetails,
  hasDuplicateTimestampInSignatureHeader,
  isIdentityContentEncoding,
  isJsonWebhookContentType,
  isSafeProblemCode,
  normalizeApiBaseUrl,
  parsePaymosWebhookEvent,
  parsePaymosWebhookSignatureHeader,
  parseProblemDetails,
  parseStrictJsonObject,
  PAYMOS_API_BASE_URL,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PROBLEM_JSON_HEADERS,
  signPaymosRequest,
  trimAsciiOws,
  validateApiKeyPair,
  validateProblemTypeUri,
  verifyPaymosWebhookSignature,
  verifyWebhookHttpRequest,
} from "../dist/esm/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));

test("API base URL locks strictly to https://api.paymos.io with strict boolean loopback opt-in", () => {
  assert.equal(normalizeApiBaseUrl(), PAYMOS_API_BASE_URL);
  assert.equal(normalizeApiBaseUrl("https://api.paymos.io/"), PAYMOS_API_BASE_URL);
  assert.equal(normalizeApiBaseUrl("https://api.paymos.io", null), PAYMOS_API_BASE_URL);

  assert.throws(() => normalizeApiBaseUrl("http://127.0.0.1:8080"));
  assert.throws(() =>
    normalizeApiBaseUrl("http://127.0.0.1:8080", { allowLoopbackHttp: "true" }),
  );
  assert.equal(
    normalizeApiBaseUrl("http://127.0.0.1:8080", { allowLoopbackHttp: true }),
    "http://127.0.0.1:8080",
  );
  assert.equal(
    normalizeApiBaseUrl("http://127.0.0.2:9001/", { allowLoopbackHttp: true }),
    "http://127.0.0.2:9001",
  );
  assert.equal(
    normalizeApiBaseUrl("http://[::1]:9000/", { allowLoopbackHttp: true }),
    "http://[::1]:9000",
  );

  for (const bad of [
    "http://localhost:8080",
    "http://127.1:8080",
    "http://0177.0.0.1:8080",
    "http://0x7f.0.0.1:8080",
    "http://2130706433:8080",
    "http://127.00.0.1:8080",
    "http://[::ffff:127.0.0.1]:8080",
    "http://127.0.0.1:0",
    "http://127.0.0.1:70000",
    "http://127.0.0.1:8080/v1",
    "https://evil.example.com",
    "https://user@api.paymos.io",
  ]) {
    assert.throws(
      () => normalizeApiBaseUrl(bad, { allowLoopbackHttp: true }),
      `Should reject ${bad}`,
    );
  }
});

test("Request signer enforces 6-pass path decode, /v1/time* & /v1/sandbox/time*, /v1/sandbox/balances -> rk_test_*, and key rules", () => {
  const payTest = validateApiKeyPair("pk_test_demo", "sk_test_demo");
  const payoutTest = validateApiKeyPair("rk_test_demo", "rs_test_demo");
  const payLive = validateApiKeyPair("pk_live_demo", "sk_live_demo");
  const payoutLive = validateApiKeyPair("rk_live_demo", "rs_live_demo");

  assert.equal(payTest.scope, "payment");
  assert.equal(payoutTest.scope, "payout");
  assert.equal(payLive.environment, "live");
  assert.equal(payoutLive.environment, "live");

  assert.throws(() => validateApiKeyPair("wgt_abc123", "sk_test_demo"));
  assert.throws(() => validateApiKeyPair("pk_test_demo", "rs_test_demo"));
  assert.throws(() => validateApiKeyPair("pk_live_demo", "rs_live_demo"));
  assert.throws(() => validateApiKeyPair("pk_live_demo", "sk_test_demo"));
  assert.throws(() => validateApiKeyPair("pk_test_demo", "sk_live_demo"));
  assert.throws(() => validateApiKeyPair("PK_TEST_demo", "sk_test_demo"));

  for (const timePath of [
    "/v1/time",
    "/v1/time/",
    "/v1/time/now",
    "/v1/%74ime",
    "/v1/%2574ime",
    "/v1/sandbox/time",
    "/v1/sandbox/time/",
    "/v1/sandbox/%74ime",
    "/v1/sandbox/%2574ime",
  ]) {
    assert.throws(() => assertKeyScopeForPath(payTest, timePath), `Must reject ${timePath}`);
    assert.throws(() => assertKeyScopeForPath(payoutTest, timePath), `Must reject ${timePath}`);
  }

  for (const badPath of [
    "/v1/invoices;matrix=1",
    "/v1/invoices%3bmatrix=1",
    "/v1//invoices",
    "/v1/invoices/../balances",
    "/v1/invoices/pk_",
    "/v1/invoices/rk_",
    "/v1/invoices/sk_",
    "/v1/invoices/rs_",
    "/v1/invoices/wgt_abc",
    "/v1/invoices/%77hsec_demo",
    "/v1/invoices/%2525252525252570k_test",
  ]) {
    assert.throws(() => assertKeyScopeForPath(payTest, badPath), `Must reject ${badPath}`);
  }

  assert.doesNotThrow(() => assertKeyScopeForPath(payTest, "/v1/invoices/inv_orders_live_1"));
  assert.doesNotThrow(() => assertKeyScopeForPath(payTest, "/v1/invoices/task_live_1"));

  assert.doesNotThrow(() => assertKeyScopeForPath(payoutTest, "/v1/sandbox/balances"));
  assert.throws(() => assertKeyScopeForPath(payTest, "/v1/sandbox/balances"));
  assert.throws(() => assertKeyScopeForPath(payoutLive, "/v1/sandbox/balances"));
  assert.throws(() => assertKeyScopeForPath(payLive, "/v1/sandbox/invoices/inv_1/simulate-payment"));

  assert.doesNotThrow(() => assertKeyScopeForPath(payLive, "/v1/invoices"));
  assert.throws(() => assertKeyScopeForPath(payoutLive, "/v1/invoices"));
  assert.doesNotThrow(() => assertKeyScopeForPath(payoutLive, "/v1/balances"));
  assert.throws(() => assertKeyScopeForPath(payLive, "/v1/balances"));

  const signed = signPaymosRequest({
    apiKey: "pk_test_demo",
    apiSecret: "sk_test_demo",
    timestamp: 1700000000,
    method: "GET",
    path: "/v1/invoices",
    query: { note: "a!b'c(d)e*f", limit: 10 },
  });
  assert.equal(signed.query, "?limit=10&note=a%21b%27c%28d%29e%2Af");

  assert.throws(() =>
    signPaymosRequest({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_secret_xyz",
      timestamp: 1700000000,
      method: "GET",
      path: "/v1/invoices",
      query: { leak: "sk_test_secret_xyz" },
    }),
  );
});

test("Webhook verifier enforces branchless constant-time rotation, non-prefixed dummy key, primary-required fail-closed, 0..86400s tolerance, and strict HTTP framing", () => {
  // Confirm non-prefixed dummy HMAC key in source
  const webhookSrc = readFileSync(resolve(__dirname, "..", "src", "webhook.ts"), "utf8");
  const dummyLine = webhookSrc
    .split("\n")
    .find((line) => line.includes("DUMMY_TIMING_HMAC_KEY"));
  assert.ok(dummyLine && dummyLine.includes("paymos-semrel-constant-work-pad0"));
  assert.ok(!dummyLine.includes("whsec_"));

  const primary = "whsec_primary_demo";
  const previous = "whsec_rotated_demo";
  const rawBody = JSON.stringify({
    event_id: "evt_sec_1",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: 1700000000,
    data: { invoice_id: "inv_sec_1", status: "paid", nullable_field: null },
  });

  const primarySig = buildPaymosWebhookSignatureHeader({ secret: primary, timestamp: 1700000000, rawBody });
  const rotatedSig = buildPaymosWebhookSignatureHeader({ secret: previous, timestamp: 1700000000, rawBody });

  // Null preservation inside data
  const parsedEvent = parsePaymosWebhookEvent(rawBody);
  assert.equal(parsedEvent.ok, true);
  assert.equal(parsedEvent.event.data.nullable_field, null);
  assert.equal(Object.prototype.hasOwnProperty.call(parsedEvent.event.data, "nullable_field"), true);

  // Rotation succeeds when primary valid and previous matches
  const rotOk = verifyPaymosWebhookSignature({
    secret: primary,
    previousSecret: previous,
    signatureHeader: rotatedSig,
    rawBody,
    nowSeconds: 1700000000,
    toleranceSeconds: 0,
  });
  assert.equal(rotOk.valid, true);
  assert.equal(rotOk.matchedSecretIndex, 1);

  // Tolerance 0..86400s bounds
  assert.equal(
    verifyPaymosWebhookSignature({
      secret: primary,
      signatureHeader: primarySig,
      rawBody,
      nowSeconds: 1700000001,
      toleranceSeconds: 0,
    }).valid,
    false,
  );
  assert.equal(
    verifyPaymosWebhookSignature({
      secret: primary,
      signatureHeader: primarySig,
      rawBody,
      nowSeconds: 1700086400,
      toleranceSeconds: 86400,
    }).valid,
    true,
  );
  assert.equal(
    verifyPaymosWebhookSignature({
      secret: primary,
      signatureHeader: primarySig,
      rawBody,
      nowSeconds: 1700000000,
      toleranceSeconds: -1,
    }).reason,
    "invalid_tolerance",
  );
  assert.equal(
    verifyPaymosWebhookSignature({
      secret: primary,
      signatureHeader: primarySig,
      rawBody,
      nowSeconds: 1700000000,
      toleranceSeconds: 86401,
    }).reason,
    "invalid_tolerance",
  );

  // Fail-closed whenever primary secret is empty/null/invalid EVEN IF previousSecret is valid -> uniform 401
  for (const badPrimary of ["", undefined, null, "whsec_", "whsec_live_", "pk_test_wrong", "plain_secret"]) {
    const httpRes = verifyWebhookHttpRequest({
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: rotatedSig,
      },
      rawBody,
      secret: badPrimary,
      previousSecret: previous,
      nowSeconds: 1700000000,
    });
    assert.equal(httpRes.ok, false);
    assert.equal(httpRes.response.status, 401);
    assert.equal(httpRes.response.problem.code, "invalid_signature");
    assert.equal(httpRes.response.headers["Content-Type"], PROBLEM_JSON_HEADERS["Content-Type"]);
  }

  // Precedence 1: 405 + Allow: POST (case-sensitive "POST", method-override header, _method query param)
  for (const badMethod of ["GET", "PUT", "post", "Post"]) {
    const res405 = verifyWebhookHttpRequest({
      method: badMethod,
      headers: { "Content-Encoding": "gzip" },
      rawBody: "x".repeat(1_100_000),
      secret: primary,
      nowSeconds: 1700000000,
    });
    assert.equal(res405.ok, false, `Expected 405 for method=${badMethod}`);
    assert.equal(res405.response.status, 405);
    assert.equal(res405.response.headers.Allow, "POST");
  }

  const res405OverrideHeader = verifyWebhookHttpRequest({
    method: "POST",
    headers: { "X-HTTP-Method-Override": "DELETE", "Content-Type": "application/json" },
    rawBody,
    secret: primary,
    nowSeconds: 1700000000,
  });
  assert.equal(res405OverrideHeader.ok, false);
  assert.equal(res405OverrideHeader.response.status, 405);
  assert.equal(res405OverrideHeader.response.headers.Allow, "POST");

  for (const overrideUrl of ["/webhook?_method=DELETE", "/webhook?%5fmethod=PUT", "/webhook?a=1;%255fmethod=GET"]) {
    const res405OverrideQuery = verifyWebhookHttpRequest({
      method: "POST",
      url: overrideUrl,
      headers: { "Content-Type": "application/json" },
      rawBody,
      secret: primary,
      nowSeconds: 1700000000,
    });
    assert.equal(res405OverrideQuery.ok, false);
    assert.equal(res405OverrideQuery.response.status, 405);
    assert.equal(res405OverrideQuery.response.headers.Allow, "POST");
  }

  // Precedence 2: 413 1 MiB BEFORE 415 Content-Encoding
  const res413 = verifyWebhookHttpRequest({
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Content-Encoding": "gzip",
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: primarySig,
    },
    rawBody: "a".repeat(1_048_577),
    secret: primary,
    nowSeconds: 1700000000,
  });
  assert.equal(res413.ok, false);
  assert.equal(res413.response.status, 413);

  // Precedence 3: 415 Content-Encoding BEFORE 400 CL+TE
  for (const badCe of ["gzip", "br", "identity, gzip", "", "\u00a0identity"]) {
    const res415Ce = verifyWebhookHttpRequest({
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Content-Encoding": badCe,
        "Content-Length": "10",
        "Transfer-Encoding": "chunked",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: primarySig,
      },
      rawBody,
      secret: primary,
      nowSeconds: 1700000000,
    });
    assert.equal(res415Ce.ok, false);
    assert.equal(res415Ce.response.status, 415, `Expected 415 for Content-Encoding=${JSON.stringify(badCe)}`);
  }
  assert.equal(isIdentityContentEncoding(" \tIdentity\t "), true);
  assert.equal(isIdentityContentEncoding(""), false);
  assert.equal(trimAsciiOws("\u00a0identity\u00a0"), "\u00a0identity\u00a0");
  assert.equal(isJsonWebhookContentType("application/json; charset=utf-8"), true);
  assert.equal(isJsonWebhookContentType("text/plain"), false);

  // Precedence 4: 400 CL+TE, TE, CL mismatch, all 6 vendor aliases, duplicate headers & O(N) comma-joined
  const v = "Paymos";
  const aliases = [
    ["X", v, "Signature"].join("-"),
    ["X", v, "Signatures"].join("-"),
    ["X", v, "Webhook"].join("-"),
    ["X", v, "Webhook", "Signature"].join("-"),
    [v, "Webhook", "Signature"].join("-"),
    [v, "Signature"].join("-"),
  ];
  for (const alias of aliases) {
    const resAlias = verifyWebhookHttpRequest({
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [alias]: primarySig,
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: primarySig,
      },
      rawBody,
      secret: primary,
      nowSeconds: 1700000000,
    });
    assert.equal(resAlias.ok, false, `Must reject alias ${alias}`);
    assert.equal(resAlias.response.status, 400);
  }

  for (const headers of [
    {
      "Content-Type": "application/json",
      "Content-Length": String(Buffer.byteLength(rawBody)),
      "Transfer-Encoding": "chunked",
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: primarySig,
    },
    {
      "Content-Type": "application/json",
      "Transfer-Encoding": "gzip",
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: primarySig,
    },
    {
      "Content-Type": "application/json",
      "Content-Length": "999",
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: primarySig,
    },
    {
      "Content-Type": "application/json",
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: [primarySig, primarySig],
    },
    {
      "Content-Type": "application/json",
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: `${primarySig},${primarySig}`,
    },
  ]) {
    const res400 = verifyWebhookHttpRequest({
      method: "POST",
      headers,
      rawBody,
      secret: primary,
      nowSeconds: 1700000000,
    });
    assert.equal(res400.ok, false);
    assert.equal(res400.response.status, 400);
  }

  // O(N) comma-joined duplicate check stays < 20 ms on 25k segments
  const hugeSig = `t=1,${"v1=a,".repeat(25_000)}t=2`;
  const t0 = performance.now();
  assert.equal(hasDuplicateTimestampInSignatureHeader(hugeSig), true);
  assert.ok(performance.now() - t0 < 20);
  assert.equal(parsePaymosWebhookSignatureHeader(`\u00a0${primarySig}`), null);

  // Precedence 5 -> 6 -> 7: strict RFC 8259 JSON & event_id / event_type validation -> 400
  const badJsonPayloads = [
    '{"event_id":"e1","event_id":"e2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
    '{"event_id":"e1","\\u0065vent_id":"e2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
    '{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"__proto__":{"x":1}}}',
    `{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"x":${'{"a":'.repeat(34)}1${"}".repeat(34)}}}`,
    '{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"bad":"\\uD800"}}',
    '{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"n":1e999999}}',
    '{"event_id":" evt_1 ","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
    '{"event_id":"evt_1\\u2028x","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
    '{"event_id":"evt_1\\u2029x","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
    '{"event_id":"evt_1\\u200Bx","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
    '{"event_id":"evt_1\\u202Ex","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
    `{"event_id":"${"e".repeat(257)}","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}`,
    '{"event_id":"evt_1","event_type":" invoice.paid ","version":1,"occurred_at":1700000000,"data":{}}',
    '{"event_id":"evt_1","event_type":"invoice.\\u200Bpaid","version":1,"occurred_at":1700000000,"data":{}}',
    `{"event_id":"evt_1","event_type":"${"a".repeat(257)}","version":1,"occurred_at":1700000000,"data":{}}`,
  ];

  for (const badJson of badJsonPayloads) {
    assert.equal(parsePaymosWebhookEvent(badJson).ok, false, `Must reject ${badJson.slice(0, 80)}`);
    const sig = buildPaymosWebhookSignatureHeader({
      secret: primary,
      timestamp: 1700000000,
      rawBody: badJson,
    });
    const res = verifyWebhookHttpRequest({
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sig,
      },
      rawBody: badJson,
      secret: primary,
      nowSeconds: 1700000000,
    });
    assert.equal(res.ok, false);
    assert.equal(res.response.status, 400);
  }

  // Strict JSON rejects duplicate \uXXXX keys & BOM
  assert.equal(parseStrictJsonObject('{"a":1,"\\u0061":2}').ok, false);
  assert.equal(parseStrictJsonObject("\uFEFF{}").ok, false);
});

test("RFC 9457 ProblemDetails validateProblemTypeUri and isSafeProblemCode reject unsafe URIs and secrets", () => {
  assert.equal(validateProblemTypeUri("about:blank"), "about:blank");
  assert.equal(
    validateProblemTypeUri("https://paymos.io/docs/errors/codes#invalid_signature"),
    "https://paymos.io/docs/errors/codes#invalid_signature",
  );

  // Reject @ userinfo, ["<>'`{}^|\\], non-HTTPS, and secrets
  for (const badUri of [
    "javascript:alert(1)",
    "http://paymos.io/docs/errors/codes",
    "https://user@paymos.io/docs/errors/codes",
    "https://paymos.io/docs/errors/codes?email=a@b.com",
    'https://paymos.io/docs/errors/codes#"bad"',
    "https://paymos.io/docs/errors/codes#<tag>",
    "https://paymos.io/docs/errors/codes#'quote'",
    "https://paymos.io/docs/errors/codes#`tick`",
    "https://paymos.io/docs/errors/codes#{brace}",
    "https://paymos.io/docs/errors/codes#^caret",
    "https://paymos.io/docs/errors/codes#|pipe",
    "https://paymos.io/docs/errors/codes#\\slash",
    "https://paymos.io/docs/errors/codes#pk_test_leak",
  ]) {
    assert.equal(validateProblemTypeUri(badUri), null, `Must reject type URI: ${badUri}`);
  }

  // isSafeProblemCode rejects secrets & anchored credential prefixes
  assert.equal(isSafeProblemCode("validation_failed"), true);
  assert.equal(isSafeProblemCode("pk_test_leak"), false);
  assert.equal(isSafeProblemCode("sk_live_leak"), false);
  assert.equal(isSafeProblemCode("whsec_leak"), false);
  assert.equal(isSafeProblemCode("wgt_leak"), false);
  assert.equal(isSafeProblemCode("my_secret_code", ["my_secret_code"]), false);

  const prob = createProblemDetails({
    status: 400,
    code: "whsec_secret_code_99",
    title: "Bad Request",
    detail: "Rejected secret whsec_never_leak_999",
    errors: [
      { code: "sk_test_leak_code", field: "token", message: "Bad whsec_never_leak_999" },
    ],
    secrets: ["whsec_never_leak_999"],
  });
  assert.equal(prob.code, "internal_error");
  assert.equal(prob.type, "https://paymos.io/docs/errors/codes#internal_error");
  assert.ok(!prob.detail.includes("whsec_never_leak_999"));
  const firstItem = prob.errors?.at(0);
  assert.ok(firstItem !== undefined);
  assert.equal(firstItem.code, "invalid");
  assert.ok(!firstItem.message.includes("whsec_never_leak_999"));

  const httpProb = buildProblemDetailsHttpResponse({
    status: 400,
    code: "validation_failed",
    title: "Bad Request",
    detail: "Invalid payload",
  });
  assert.equal(httpProb.headers["Content-Type"], "application/problem+json; charset=utf-8");
  assert.equal(
    parseProblemDetails('{"type":"javascript:alert(1)","status":400,"title":"X","detail":"Y"}'),
    null,
  );
  const parsedWithSecretCode = parseProblemDetails(
    JSON.stringify({
      type: "about:blank",
      status: 400,
      title: "Bad Request",
      detail: "Failed",
      code: "pk_test_secret123",
      errors: [{ code: "whsec_leak123", message: "bad" }],
    }),
  );
  assert.ok(parsedWithSecretCode !== null);
  assert.equal(parsedWithSecretCode.code, undefined);
  assert.equal(parsedWithSecretCode.errors?.at(0)?.code, "invalid");
});

test("Round-1 audit regressions: HIGH-6 UTF-8 query params, MEDIUM-1 URI port/brackets/%00 & null guards, MEDIUM-3/LOW-2 null input & headers", () => {
  const secret = "whsec_round1_webhook_demo";
  const rawBody = JSON.stringify({
    event_id: "evt_r1_1",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: 1700000000,
    data: { invoice_id: "inv_r1_1", status: "paid" },
  });
  const sig = buildPaymosWebhookSignatureHeader({ secret, timestamp: 1700000000, rawBody });

  // HIGH-6: Valid UTF-8 & malformed %ZZ query params MUST NOT false-positive as 405
  for (const okUrl of [
    "/webhook?café%201=hello",
    "/webhook?caf%C3%A9%25201=hello",
    "/webhook?тест%20key=1",
    "/webhook?foo%ZZ=bar",
  ]) {
    const okRes = verifyWebhookHttpRequest({
      method: "POST",
      url: okUrl,
      headers: {
        "Content-Type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sig,
      },
      rawBody,
      secret,
      nowSeconds: 1700000000,
    });
    assert.equal(okRes.ok, true, `HIGH-6 must accept valid query URL ${okUrl}`);
  }

  // HIGH-6: _method override variants (including deeply nested %25) MUST still return 405
  for (const badUrl of [
    "/webhook?_method=DELETE",
    "/webhook?%5fmethod=PUT",
    "/webhook?%255fmethod=PATCH",
    "/webhook?%252525252525255fmethod=DELETE",
    "/webhook?a=1&%25%35%66method=GET",
  ]) {
    const res405 = verifyWebhookHttpRequest({
      method: "POST",
      url: badUrl,
      headers: {
        "Content-Type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sig,
      },
      rawBody,
      secret,
      nowSeconds: 1700000000,
    });
    assert.equal(res405.ok, false, `HIGH-6 must reject ${badUrl}`);
    assert.equal(res405.response.status, 405);
    assert.equal(res405.response.headers.Allow, "POST");
  }

  // MEDIUM-1: Strict raw authority port, bracket placement, and percent-encoded C0/DEL rejection
  for (const badUri of [
    "https://paymos.io:/docs/errors/codes",
    "https://paymos.io:00443/docs/errors/codes",
    "https://paymos.io:0/docs/errors/codes",
    "https://paymos.io:70000/docs/errors/codes",
    "https://paymos.io/docs/errors/codes?a[0]=1",
    "https://paymos.io/docs/errors/codes?a]=1",
    "https://paymos.io/docs/errors/codes%00",
    "https://paymos.io/docs/errors/codes%0a",
    "https://paymos.io/docs/errors/codes%1F",
    "https://paymos.io/docs/errors/codes%7f",
  ]) {
    assert.equal(validateProblemTypeUri(badUri), null, `MEDIUM-1 must reject URI: ${badUri}`);
  }
  assert.equal(
    validateProblemTypeUri("https://paymos.io:443/docs/errors/codes"),
    "https://paymos.io:443/docs/errors/codes",
  );

  // MEDIUM-1: createProblemDetails safely handles null/non-object input and null/non-object errors items
  const nullProb = createProblemDetails(null);
  assert.equal(nullProb.status, 500);
  assert.equal(nullProb.code, "internal_error");

  const mixedErrorsProb = createProblemDetails({
    status: 400,
    code: "validation_failed",
    title: "Bad Request",
    detail: "Invalid fields",
    errors: [null, 123, "bad", [], { code: "missing_field", field: "amount", message: "Required" }],
  });
  assert.equal(mixedErrorsProb.errors?.length, 1);
  assert.equal(mixedErrorsProb.errors?.at(0)?.code, "missing_field");

  // MEDIUM-3: verifyWebhookHttpRequest guards null / non-object input cleanly with 400
  for (const badInput of [null, undefined, "raw", []]) {
    const res = verifyWebhookHttpRequest(badInput);
    assert.equal(res.ok, false);
    assert.equal(res.response.status, 400);
    assert.equal(res.response.problem.code, "invalid_request");
  }

  // LOW-2: verifyWebhookHttpRequest returns 400 malformed_header when headers is null or non-object
  for (const badHeaders of [null, 123, "X-Webhook-Signature: t=1,v1=a", true]) {
    const res = verifyWebhookHttpRequest({
      method: "POST",
      headers: badHeaders,
      rawBody,
      secret,
      nowSeconds: 1700000000,
    });
    assert.equal(res.ok, false);
    assert.equal(res.response.status, 400);
    assert.equal(res.response.problem.code, "malformed_header");
  }
});
