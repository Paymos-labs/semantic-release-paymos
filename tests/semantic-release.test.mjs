import assert from "node:assert/strict";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  checkPaymosServerTime,
  isPublicGlobalIp,
  PAYMOS_API_BASE_URL,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_STABLECOINS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PaymosSemanticReleaseError,
  prepare,
  resolveContainedPath,
  scanPathsForPaymosHygiene,
  validatePluginConfig,
  verifyConditions,
  verifyRelease,
} from "../dist/esm/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CONTRACT_FIXTURE = resolve(__dirname, "fixtures", "contract.json");

function createTempWorkspace() {
  const dir = mkdtempSync(join(tmpdir(), "paymos-semrel-test-"));
  return {
    dir,
    cleanup() {
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

function makeCapturingLogger() {
  const logs = [];
  return {
    logs,
    logger: {
      log(msg) {
        logs.push(String(msg));
      },
      error(msg) {
        logs.push(String(msg));
      },
      warn(msg) {
        logs.push(String(msg));
      },
    },
  };
}

function tryCreateSymlink(target, linkPath, type = "file") {
  try {
    symlinkSync(target, linkPath, type);
    return true;
  } catch {
    return false;
  }
}

async function startMockTimeServer(handler) {
  const server = http.createServer(handler);
  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolveClose) => server.close(resolveClose)),
  };
}

test("verifyConditions strictly validates pluginConfig and accepts standard semantic-release core keys", async () => {
  const ws = createTempWorkspace();
  try {
    const { logger } = makeCapturingLogger();

    // Clean default config + standard semantic-release global options passes
    await assert.doesNotReject(
      verifyConditions(
        {
          branches: ["main"],
          repositoryUrl: "https://github.com/Paymos-labs/semantic-release-paymos.git",
          tagFormat: "v${version}",
          dryRun: true,
          ci: true,
          baseUrl: PAYMOS_API_BASE_URL,
          webhookToleranceSeconds: 0,
        },
        { cwd: ws.dir, env: {}, logger },
      ),
    );

    // Reject unknown/malformed keys
    await assert.rejects(
      verifyConditions({ unknownKnob: true, baseURL: PAYMOS_API_BASE_URL }, { cwd: ws.dir, env: {}, logger }),
      (err) => {
        assert.ok(err instanceof AggregateError);
        const first = err.errors.at(0);
        assert.ok(first instanceof PaymosSemanticReleaseError);
        assert.equal(first.semanticRelease, true);
        assert.equal(first.code, "EPAYMOSCONFIG");
        return true;
      },
    );

    // Reject invalid baseUrl, non-boolean allowLoopbackHttp, out-of-range tolerance & clock skew, path traversal
    for (const badConfig of [
      { baseUrl: "http://127.0.0.1:8080" },
      { baseUrl: "http://127.0.0.1:8080", allowLoopbackHttp: "true" },
      { baseUrl: "https://evil.example.com" },
      { webhookToleranceSeconds: -1 },
      { webhookToleranceSeconds: 86_401 },
      { checkServerTime: "yes" },
      { maxClockSkewSeconds: 0 },
      { maxClockSkewSeconds: 301 },
      { conformanceContractPath: "../outside.json" },
      { manifestPath: "../escape.json" },
      { scanPaths: ["../outside"] },
    ]) {
      await assert.rejects(
        verifyConditions(badConfig, { cwd: ws.dir, env: {}, logger }),
        (err) => err instanceof AggregateError && err.errors.at(0)?.code === "EPAYMOSCONFIG",
        `Should reject config: ${JSON.stringify(badConfig)}`,
      );
    }
  } finally {
    ws.cleanup();
  }
});

test("verifyConditions validates Paymos env vars for format & role/env consistency without EVER logging secrets", async () => {
  const ws = createTempWorkspace();
  try {
    const liveKey = ["pk", "live", "demo_key_123"].join("_");
    const liveSec = ["sk", "live", "demo_sec_123"].join("_");
    const testSec = ["sk", "test", "demo_sec_123"].join("_");
    const whPrimary = ["whsec", "primary", "env_secret_9876"].join("_");
    const whPrev = ["whsec", "previous", "env_secret_6543"].join("_");

    const { logger, logs } = makeCapturingLogger();
    await assert.doesNotReject(
      verifyConditions(
        { requireApiKey: true, requireWebhookSecret: true },
        {
          cwd: ws.dir,
          env: {
            PAYMOS_API_KEY: liveKey,
            PAYMOS_API_SECRET: liveSec,
            PAYMOS_WEBHOOK_SECRET: whPrimary,
            PAYMOS_PREVIOUS_WEBHOOK_SECRET: whPrev,
          },
          logger,
        },
      ),
    );
    const joinedLogs = logs.join("\n");
    for (const sec of [liveKey, liveSec, whPrimary, whPrev]) {
      assert.ok(!joinedLogs.includes(sec), "Logger must never contain raw secret values");
    }

    // Mismatched live key + test secret, and previous webhook secret without primary -> fail without leaking values
    await assert.rejects(
      verifyConditions(
        {},
        {
          cwd: ws.dir,
          env: {
            PAYMOS_API_KEY: liveKey,
            PAYMOS_API_SECRET: testSec,
            PAYMOS_PREVIOUS_WEBHOOK_SECRET: whPrev,
          },
          logger,
        },
      ),
      (err) => {
        assert.ok(err instanceof AggregateError);
        const dump = err.errors.map((e) => `${e.code}:${e.message}:${e.details}`).join("\n");
        assert.ok(dump.includes("EPAYMOSENV"));
        assert.ok(!dump.includes("demo_key_123"), "Must not leak raw PAYMOS_API_KEY suffix");
        assert.ok(!dump.includes("demo_sec_123"), "Must not leak raw PAYMOS_API_SECRET suffix");
        assert.ok(!dump.includes("env_secret_6543"), "Must not leak raw PAYMOS_PREVIOUS_WEBHOOK_SECRET");
        return true;
      },
    );
  } finally {
    ws.cleanup();
  }
});

test("verifyConditions static secret-hygiene scanner detects credentials, HMAC/v1 signatures, legacy headers, and enforces symlink/size bounds", async () => {
  const ws = createTempWorkspace();
  const outsideWs = createTempWorkspace();
  try {
    const srcDir = join(ws.dir, "src");
    mkdirSync(srcDir, { recursive: true });
    writeFileSync(
      join(srcDir, "clean.ts"),
      'export const apiHost = "https://api.paymos.io";\nexport const masked = "pk_test_****";\nexport const id = "inv_orders_live_1";\n',
      "utf8",
    );

    // Optional symlink pointing outside cwd must be safely skipped when walking a directory
    const outsideSecretFile = join(outsideWs.dir, "outside.txt");
    const dynLiveSecret = ["sk", "live", "outside_secret_999999"].join("_");
    writeFileSync(outsideSecretFile, `const leak = "${dynLiveSecret}";\n`, "utf8");
    const symlinkCreated = tryCreateSymlink(outsideSecretFile, join(srcDir, "linked.txt"), "file");

    // Clean directory scan passes (even if symlink exists inside scanned directory — never followed!)
    await assert.doesNotReject(
      verifyConditions({ scanPaths: ["src"] }, { cwd: ws.dir, env: {} }),
    );

    // Direct symlink target in scanPaths must be rejected
    if (symlinkCreated) {
      await assert.rejects(
        verifyConditions({ scanPaths: ["src/linked.txt"] }, { cwd: ws.dir, env: {} }),
        (err) => err instanceof AggregateError && err.errors.at(0)?.code === "EPAYMOSCONFIG",
      );
    }

    // Plant leaked credentials, HMAC auth header, v1= hex sig, and forbidden legacy header
    const leakedLiveKey = ["sk", "live", "accidental_leak_token_9999"].join("_");
    const leakedWhSecret = ["whsec", "accidental_webhook_9999"].join("_");
    const forbiddenLegacyHeader = ["X", "Paymos", "Signature"].join("-");
    writeFileSync(
      join(srcDir, "leaky.ts"),
      [
        `const key = "${leakedLiveKey}";`,
        `const wh = "${leakedWhSecret}";`,
        'const auth = "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=";',
        'const sig = "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";',
        `const badHeader = "${forbiddenLegacyHeader}";`,
      ].join("\n"),
      "utf8",
    );

    await assert.rejects(
      verifyConditions({ scanPaths: ["src"] }, { cwd: ws.dir, env: {} }),
      (err) => {
        assert.ok(err instanceof AggregateError);
        const codes = new Set(err.errors.map((e) => e.code));
        assert.ok(codes.has("EPAYMOSLEAK"));
        assert.ok(codes.has("EPAYMOSHEADER"));
        const dump = err.errors.map((e) => `${e.message} ${e.details}`).join("\n");
        assert.ok(!dump.includes("accidental_leak_token_9999"), "Must never leak matched key");
        assert.ok(!dump.includes("accidental_webhook_9999"), "Must never leak matched webhook secret");
        assert.ok(!dump.includes("AS+pbf8GlS"), "Must never leak HMAC signature");
        assert.ok(!dump.includes("8f62822925c2d12a"), "Must never leak v1 hex signature");
        return true;
      },
    );

    // Oversized file > maxScanFileBytes fails closed
    writeFileSync(join(srcDir, "huge.txt"), "a".repeat(2_048), "utf8");
    await assert.rejects(
      verifyConditions(
        { scanPaths: ["src/huge.txt"], maxScanFileBytes: 1_024 },
        { cwd: ws.dir, env: {} },
      ),
      (err) => err instanceof AggregateError && err.errors.at(0)?.code === "EPAYMOSLEAK",
    );
  } finally {
    ws.cleanup();
    outsideWs.cleanup();
  }
});

test("verifyConditions runs full 20/20 conformanceContractPath verification inside cwd", async () => {
  const ws = createTempWorkspace();
  try {
    mkdirSync(join(ws.dir, "fixtures"), { recursive: true });
    copyFileSync(CONTRACT_FIXTURE, join(ws.dir, "fixtures", "contract.json"));

    const { logger, logs } = makeCapturingLogger();
    await assert.doesNotReject(
      verifyConditions(
        { conformanceContractPath: "fixtures/contract.json" },
        { cwd: ws.dir, env: {}, logger },
      ),
    );
    assert.ok(logs.some((l) => l.includes("20 vector(s)") && l.includes("contract_file")));

    // Tampered contract vector fails cleanly with EPAYMOSCONFORMANCE
    const tampered = JSON.parse(readFileSync(CONTRACT_FIXTURE, "utf8"));
    tampered.vectors.post_signing.signature = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    writeFileSync(join(ws.dir, "fixtures", "tampered.json"), JSON.stringify(tampered), "utf8");

    await assert.rejects(
      verifyConditions(
        { conformanceContractPath: "fixtures/tampered.json" },
        { cwd: ws.dir, env: {} },
      ),
      (err) => err instanceof AggregateError && err.errors.at(0)?.code === "EPAYMOSCONFORMANCE",
    );
  } finally {
    ws.cleanup();
  }
});

test("SSRF-safe unsigned GET /v1/time check validates clock skew, rejects redirects/oversize/timeouts, and blocks non-public IPs", async () => {
  // SSRF IP classification checks
  for (const blocked of [
    "127.0.0.1",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "100.64.0.1",
    "169.254.169.254",
    "0.0.0.0",
    "224.0.0.1",
    "::1",
    "::",
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "fc00::1",
    "fd12::1",
    "fe80::1",
    "ff02::1",
    "2001:db8::1",
    "64:ff9b::1.1.1.1",
  ]) {
    assert.equal(isPublicGlobalIp(blocked), false, `Must block non-public IP: ${blocked}`);
  }
  assert.equal(isPublicGlobalIp("1.1.1.1"), true);
  assert.equal(isPublicGlobalIp("2606:4700:4700::1111"), true);

  let mode = "ok";
  let sawAuthHeader = false;
  let sawTsHeader = false;
  const mockServer = await startMockTimeServer((req, res) => {
    if (req.headers.authorization !== undefined) sawAuthHeader = true;
    if (req.headers["x-request-timestamp"] !== undefined) sawTsHeader = true;

    if (mode === "ok") {
      const now = Math.floor(Date.now() / 1000);
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ server_time: now }));
      return;
    }
    if (mode === "skew") {
      const skewed = Math.floor(Date.now() / 1000) - 500;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ server_time: skewed }));
      return;
    }
    if (mode === "redirect") {
      res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data/" });
      res.end();
      return;
    }
    if (mode === "oversize") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(`{"server_time":1700000000,"pad":"${"x".repeat(70_000)}"}`);
      return;
    }
    if (mode === "timeout") {
      // Intentionally do not respond until client times out
      return;
    }
  });

  const ws = createTempWorkspace();
  try {
    // 1. Valid unsigned GET /v1/time passes via verifyConditions
    await assert.doesNotReject(
      verifyConditions(
        {
          baseUrl: mockServer.baseUrl,
          allowLoopbackHttp: true,
          checkServerTime: true,
          maxClockSkewSeconds: 30,
        },
        { cwd: ws.dir, env: {} },
      ),
    );
    assert.equal(sawAuthHeader, false, "GET /v1/time must NEVER send Authorization");
    assert.equal(sawTsHeader, false, "GET /v1/time must NEVER send X-Request-Timestamp");

    // 2. Clock skew exceeded -> fails with EPAYMOSCLOCK
    mode = "skew";
    await assert.rejects(
      verifyConditions(
        {
          baseUrl: mockServer.baseUrl,
          allowLoopbackHttp: true,
          checkServerTime: true,
          maxClockSkewSeconds: 30,
        },
        { cwd: ws.dir, env: {} },
      ),
      (err) => err instanceof AggregateError && err.errors.at(0)?.code === "EPAYMOSCLOCK",
    );

    // 3. Redirect rejected
    mode = "redirect";
    const redirRes = await checkPaymosServerTime({
      baseUrl: mockServer.baseUrl,
      allowLoopbackHttp: true,
    });
    assert.equal(redirRes.ok, false);
    assert.equal(redirRes.reason, "redirect_rejected");

    // 4. Oversized > 64 KiB response rejected
    mode = "oversize";
    const sizeRes = await checkPaymosServerTime({
      baseUrl: mockServer.baseUrl,
      allowLoopbackHttp: true,
    });
    assert.equal(sizeRes.ok, false);
    assert.equal(sizeRes.reason, "response_too_large");

    // 5. Timeout enforced
    mode = "timeout";
    const timeoutRes = await checkPaymosServerTime({
      baseUrl: mockServer.baseUrl,
      allowLoopbackHttp: true,
      timeoutMs: 150,
    });
    assert.equal(timeoutRes.ok, false);
    assert.equal(timeoutRes.reason, "timeout");
  } finally {
    ws.cleanup();
    await mockServer.close();
  }
});

test("verifyRelease blocks leaked credentials, webhook secrets, HMAC headers, and env secrets in release notes", async () => {
  const ws = createTempWorkspace();
  try {
    const customEnvSecret = "whsec_ci_release_secret_987654";

    // Clean release notes pass
    await assert.doesNotReject(
      verifyRelease(
        {},
        {
          cwd: ws.dir,
          env: { PAYMOS_WEBHOOK_SECRET: customEnvSecret },
          nextRelease: {
            version: "1.2.0",
            gitTag: "v1.2.0",
            notes: "## 1.2.0\n\n- Added Paymos checkout helpers for USDT/USDC/USD1/DAI and XAUT.\n",
          },
        },
      ),
    );

    // Leaked secrets in nextRelease.notes fail closed without printing the secret
    const leakedLive = ["sk", "live", "release_note_leak_123456"].join("_");
    for (const badNotes of [
      `Fix signing with ${leakedLive}`,
      `Rotated secret ${customEnvSecret}`,
      "Header: Authorization: HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
      "Signature v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
      "ANSI splice s\x1bk\x1b[0m_test_ANSILEAK99",
    ]) {
      await assert.rejects(
        verifyRelease(
          {},
          {
            cwd: ws.dir,
            env: { PAYMOS_WEBHOOK_SECRET: customEnvSecret },
            nextRelease: { version: "1.2.0", notes: badNotes },
          },
        ),
        (err) => {
          assert.ok(err instanceof AggregateError);
          const first = err.errors.at(0);
          assert.equal(first?.code, "EPAYMOSNOTES");
          assert.ok(!first.message.includes("release_note_leak_123456"));
          assert.ok(!first.message.includes("ci_release_secret_987654"));
          return true;
        },
      );
    }
  } finally {
    ws.cleanup();
  }
});

test("prepare writes deterministic atomic release manifest inside cwd and fails closed on symlinks or secret leaks", async () => {
  const ws = createTempWorkspace();
  const outsideWs = createTempWorkspace();
  try {
    const manifestRel = "release/paymos-manifest.json";
    await prepare(
      { manifestPath: manifestRel },
      {
        cwd: ws.dir,
        env: {},
        nextRelease: {
          version: "1.0.0",
          gitHead: "abcdef0123456789abcdef0123456789abcdef01",
          channel: null,
        },
      },
    );

    const writtenPath = join(ws.dir, "release", "paymos-manifest.json");
    assert.equal(existsSync(writtenPath), true);
    const manifest = JSON.parse(readFileSync(writtenPath, "utf8"));
    assert.equal(manifest.schema, 1);
    assert.equal(manifest.plugin, "semantic-release-paymos");
    assert.equal(manifest.version, "1.0.0");
    assert.equal(manifest.gitHead, "abcdef0123456789abcdef0123456789abcdef01");
    assert.equal(manifest.channel, null);
    assert.equal(manifest.paymosApiBaseUrl, PAYMOS_API_BASE_URL);
    assert.deepEqual(manifest.supportedAssets.stablecoins, [...PAYMOS_STABLECOINS]);
    assert.deepEqual(manifest.supportedAssets.goldBacked, [...PAYMOS_GOLD_BACKED_ASSETS]);
    assert.deepEqual(manifest.depositNetworks, [...PAYMOS_DEPOSIT_NETWORKS]);
    assert.deepEqual(manifest.withdrawalNetworks, [...PAYMOS_WITHDRAWAL_NETWORKS]);
    assert.equal(manifest.depositNetworks.length, 13);
    assert.equal(manifest.withdrawalNetworks.length, 11);
    assert.ok(typeof manifest.verifiedAt === "string" && !Number.isNaN(Date.parse(manifest.verifiedAt)));

    // Fails closed without creating file if version/channel leaks a secret
    const blockedPath = "release/must-not-exist.json";
    await assert.rejects(
      prepare(
        { manifestPath: blockedPath },
        {
          cwd: ws.dir,
          env: { PAYMOS_WEBHOOK_SECRET: "whsec_secret_channel_99" },
          nextRelease: {
            version: "1.0.0",
            channel: "whsec_secret_channel_99",
          },
        },
      ),
      (err) => err instanceof AggregateError,
    );
    assert.equal(existsSync(join(ws.dir, blockedPath)), false);

    // Symlink target inside cwd must be rejected
    const outsideTarget = join(outsideWs.dir, "outside-manifest.json");
    writeFileSync(outsideTarget, "original", "utf8");
    const symPath = join(ws.dir, "symlink-manifest.json");
    if (tryCreateSymlink(outsideTarget, symPath, "file")) {
      await assert.rejects(
        prepare(
          { manifestPath: "symlink-manifest.json" },
          {
            cwd: ws.dir,
            env: {},
            nextRelease: { version: "1.0.0" },
          },
        ),
        (err) => err instanceof AggregateError,
      );
      assert.equal(readFileSync(outsideTarget, "utf8"), "original");
    }
  } finally {
    ws.cleanup();
    outsideWs.cleanup();
  }
});

test("Round-1 audit regressions: HIGH-1 plugins key, HIGH-4 post-strip ANSI in hooks/scanner, HIGH-7 SSRF/Slowloris/nowSeconds, MEDIUM-2..4, LOW-2 NUL-padded text", async () => {
  const ws = createTempWorkspace();
  try {
    // HIGH-1: semantic-release global "plugins" key is accepted by validatePluginConfig & verifyConditions
    const cfgRes = validatePluginConfig({ plugins: ["@semantic-release/npm"] }, ws.dir);
    assert.equal(cfgRes.errors.length, 0);
    assert.ok(cfgRes.config !== null);
    await assert.doesNotReject(
      verifyConditions({ plugins: ["@semantic-release/npm"] }, { cwd: ws.dir, env: {} }),
    );

    // HIGH-4: verifyRelease & scanPathsForPaymosHygiene catch post-strip ANSI revelation
    const postStripAnsi = `s\x1b[31m%1\x1b[31mb[31m${["k", "live", "REALSECRET999"].join("_")}`;
    await assert.rejects(
      verifyRelease(
        {},
        {
          cwd: ws.dir,
          env: {},
          nextRelease: { version: "1.0.1", notes: `Release note ${postStripAnsi}` },
        },
      ),
      (err) => err instanceof AggregateError && err.errors.at(0)?.code === "EPAYMOSNOTES",
    );
    mkdirSync(join(ws.dir, "src"), { recursive: true });
    writeFileSync(join(ws.dir, "src", "ansi-trick.ts"), `export const v = "${postStripAnsi}";\n`, "utf8");
    const ansiScan = scanPathsForPaymosHygiene({ cwd: ws.dir, scanPaths: ["src/ansi-trick.ts"] });
    assert.equal(ansiScan.ok, false);
    assert.ok(ansiScan.findings.some((f) => f.category === "paymos_secret_leak"));

    // HIGH-7: Block 192.88.99.0/24 (6to4 relay), 2002::/16 (6to4), 2001::/23 (Teredo/IETF/BMWG)
    for (const blocked of [
      "192.88.99.1",
      "192.88.99.254",
      "2002:c000:0201::1",
      "2001:0000::1",
      "2001:0002::1",
      "2001:01ff:ffff::1",
    ]) {
      assert.equal(isPublicGlobalIp(blocked), false, `HIGH-7 must block special IP: ${blocked}`);
    }
    assert.equal(isPublicGlobalIp("2001:0200::1"), true);

    // HIGH-7: Invalid nowSeconds (NaN / float / <= 0) rejected with invalid_config
    for (const badNow of [Number.NaN, 1700000000.5, 0, -5, Number.POSITIVE_INFINITY]) {
      const badNowRes = await checkPaymosServerTime({
        baseUrl: PAYMOS_API_BASE_URL,
        nowSeconds: badNow,
      });
      assert.equal(badNowRes.ok, false);
      assert.equal(badNowRes.reason, "invalid_config");
    }

    // HIGH-7: Wall-clock deadline kills Slowloris trickle server
    let trickleTimer = null;
    const slowlorisServer = await startMockTimeServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.write("{");
      trickleTimer = setInterval(() => {
        if (!res.destroyed) {
          try {
            res.write(" ");
          } catch {
            // ignore closed socket
          }
        }
      }, 40);
      res.on("close", () => {
        if (trickleTimer) {
          clearInterval(trickleTimer);
          trickleTimer = null;
        }
      });
    });
    try {
      const t0 = Date.now();
      const slowRes = await checkPaymosServerTime({
        baseUrl: slowlorisServer.baseUrl,
        allowLoopbackHttp: true,
        timeoutMs: 180,
      });
      const elapsed = Date.now() - t0;
      assert.equal(slowRes.ok, false);
      assert.equal(slowRes.reason, "timeout");
      assert.ok(elapsed < 1500, `Slowloris wall-clock timeout took too long (${elapsed}ms)`);
    } finally {
      if (trickleTimer) clearInterval(trickleTimer);
      await slowlorisServer.close();
    }

    // MEDIUM-2: Invalid PAYMOS_WEBHOOK_SECRET / PAYMOS_PREVIOUS_WEBHOOK_SECRET / unrecognized PAYMOS_API_KEY
    // must leak ZERO raw characters in error messages
    const rawBadWh = "raw_secret_value_XYZ987";
    const rawBadPrev = "prev_secret_value_QRS654";
    const rawBadKey = "custom_unrecognized_TOKEN555";
    await assert.rejects(
      verifyConditions(
        {},
        {
          cwd: ws.dir,
          env: {
            PAYMOS_API_KEY: rawBadKey,
            PAYMOS_WEBHOOK_SECRET: rawBadWh,
            PAYMOS_PREVIOUS_WEBHOOK_SECRET: rawBadPrev,
          },
        },
      ),
      (err) => {
        assert.ok(err instanceof AggregateError);
        const joined = err.errors.map((e) => `${e.message} ${e.details}`).join(" ");
        for (const fragment of ["raw_", "XYZ987", "prev_", "QRS654", "custom_", "TOKEN555"]) {
          assert.ok(!joined.includes(fragment), `MEDIUM-2 leaked "${fragment}" in: ${joined}`);
        }
        assert.ok(joined.includes("(unrecognized prefix)"));
        return true;
      },
    );

    // MEDIUM-3: pluginConfig === null, context === null / [], invalid context.cwd all throw AggregateError(EPAYMOSCONFIG)
    const nullCfg = validatePluginConfig(null, ws.dir);
    assert.equal(nullCfg.config, null);
    assert.equal(nullCfg.errors.at(0)?.code, "EPAYMOSCONFIG");

    for (const hook of [verifyConditions, verifyRelease, prepare]) {
      await assert.rejects(
        hook(null, { cwd: ws.dir, env: {} }),
        (err) => err instanceof AggregateError && err.errors.at(0)?.code === "EPAYMOSCONFIG",
      );
      await assert.rejects(
        hook({}, null),
        (err) => err instanceof AggregateError && err.errors.at(0)?.code === "EPAYMOSCONFIG",
      );
      await assert.rejects(
        hook({}, []),
        (err) => err instanceof AggregateError && err.errors.at(0)?.code === "EPAYMOSCONFIG",
      );
      await assert.rejects(
        hook({}, { cwd: "\x00bad" }),
        (err) => err instanceof AggregateError && err.errors.at(0)?.code === "EPAYMOSCONFIG",
      );
    }

    // MEDIUM-4: Path containment rejects ":" in any segment and trailing "/" on file paths
    assert.throws(() => resolveContainedPath(ws.dir, "sub/file:stream.txt", { allowRoot: false }), RangeError);
    assert.throws(() => resolveContainedPath(ws.dir, "release/manifest.json/", { allowRoot: false }), RangeError);
    assert.throws(() => resolveContainedPath(ws.dir, "release/manifest.json\\", { allowRoot: false }), RangeError);

    // MEDIUM-4: Large binary .png is skipped BEFORE maxFileBytes check
    const binDir = join(ws.dir, "assets");
    mkdirSync(binDir, { recursive: true });
    writeFileSync(join(binDir, "hero.png"), Buffer.alloc(16_384, 0x89));
    const binScan = scanPathsForPaymosHygiene({
      cwd: ws.dir,
      scanPaths: ["assets"],
      maxFileBytes: 1_024,
    });
    assert.equal(binScan.ok, true);
    assert.equal(binScan.filesScanned, 0);

    // MEDIUM-4: maxFiles aborts traversal immediately after recording a SINGLE scan_limit_exceeded finding
    const manyDir = join(ws.dir, "many");
    mkdirSync(manyDir, { recursive: true });
    for (let i = 0; i < 10; i += 1) {
      writeFileSync(join(manyDir, `file-${String(i).padStart(2, "0")}.txt`), `clean ${i}\n`, "utf8");
    }
    const limitScan = scanPathsForPaymosHygiene({
      cwd: ws.dir,
      scanPaths: ["many"],
      maxFiles: 2,
    });
    assert.equal(limitScan.ok, false);
    assert.equal(limitScan.filesScanned, 2);
    assert.equal(
      limitScan.findings.filter((f) => f.category === "scan_limit_exceeded").length,
      1,
      "Must abort immediately after single scan_limit_exceeded finding",
    );

    // LOW-2: NUL-prefixed (\x00sk_live_...) and UTF-16LE text files are caught, not silently skipped
    const nulDir = join(ws.dir, "nul-text");
    mkdirSync(nulDir, { recursive: true });
    const leakedLiveKey = ["sk", "live", "nul_padded_bypass_99"].join("_");
    writeFileSync(join(nulDir, "config.ts"), Buffer.from(`\x00export const k = "${leakedLiveKey}";\n`, "utf8"));
    writeFileSync(
      join(nulDir, ".env.prod"),
      Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`PAYMOS_API_SECRET=${leakedLiveKey}\n`, "utf16le")]),
    );
    const nulScan = scanPathsForPaymosHygiene({ cwd: ws.dir, scanPaths: ["nul-text"] });
    assert.equal(nulScan.ok, false);
    assert.equal(nulScan.filesScanned, 2);
    assert.equal(
      nulScan.findings.filter((f) => f.category === "paymos_secret_leak").length,
      2,
      "Both NUL-prefixed .ts and UTF-16LE .env.prod must be caught",
    );

    // Round-2 CRITICAL-1: intermediate-pass constant-ctrlSig secrets caught by verifyRelease & scanPathsForPaymosHygiene
    const intermediatePocs = [
      "%2573k%1b]0;hi%07_test_%25252520SECRET99",
      "%2573k%1b[31m_test_%25252520SECRET99",
      "%2542earer%1b]0;hi%07 AB%25252520SECRETTOKEN99",
      "%25761=%1b]0;hi%070123456789abcdef%25252567",
      "%2548MAC-SHA256%1b[31m pk_t%25252520est:REALSIG999999",
      "%2542asic%1b[31m dXNlcjpwYXNz%25252540",
      "%73k\x1b[31m_test_%252520SECRET99",
    ];
    for (const poc of intermediatePocs) {
      await assert.rejects(
        verifyRelease(
          {},
          {
            cwd: ws.dir,
            env: {},
            nextRelease: { version: "1.0.2", notes: `Change: ${poc}` },
          },
        ),
        (err) => err instanceof AggregateError && err.errors.at(0)?.code === "EPAYMOSNOTES",
      );
    }
    const interDir = join(ws.dir, "intermediate-pocs");
    mkdirSync(interDir, { recursive: true });
    writeFileSync(join(interDir, "leaks.txt"), `${intermediatePocs.join("\n")}\n`, "utf8");
    const interScan = scanPathsForPaymosHygiene({ cwd: ws.dir, scanPaths: ["intermediate-pocs"] });
    assert.equal(interScan.ok, false);
    assert.equal(
      interScan.findings.filter((f) => f.category === "paymos_secret_leak").length,
      intermediatePocs.length,
    );
  } finally {
    ws.cleanup();
  }
});
