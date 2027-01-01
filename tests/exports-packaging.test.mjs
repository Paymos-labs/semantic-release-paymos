import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import * as esmMod from "../dist/esm/index.js";

const require = createRequire(import.meta.url);
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");

function collectMapFiles(dir) {
  const found = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      found.push(...collectMapFiles(full));
    } else if (entry.name.endsWith(".map")) {
      found.push(full);
    }
  }
  return found;
}

test("Dual ESM and CJS entrypoints export identical semantic-release lifecycle hooks and core helpers", () => {
  const cjsMod = require(resolve(ROOT, "dist", "cjs", "index.js"));

  for (const exportName of [
    "verifyConditions",
    "verifyRelease",
    "prepare",
    "PaymosSemanticReleaseError",
    "validatePluginConfig",
    "signPaymosRequest",
    "verifyPaymosWebhook",
    "verifyWebhookHttpRequest",
    "parseStrictJsonObject",
    "createProblemDetails",
    "parseProblemDetails",
    "validateProblemTypeUri",
    "isSafeProblemCode",
    "redactSecrets",
    "sanitizeForDisplay",
    "redactAndTruncate",
    "PAYMOS_CATALOG",
    "PAYMOS_STABLECOINS",
    "PAYMOS_GOLD_BACKED_ASSETS",
    "PAYMOS_DEPOSIT_NETWORKS",
    "PAYMOS_WITHDRAWAL_NETWORKS",
  ]) {
    assert.ok(exportName in esmMod, `Missing ESM export: ${exportName}`);
    assert.ok(exportName in cjsMod, `Missing CJS export: ${exportName}`);
    assert.equal(typeof esmMod[exportName], typeof cjsMod[exportName]);
  }
});

test("package.json enforces zero runtime deps, MIT license, dual exports, Node >=20, and cross-platform test command", () => {
  const pkg = JSON.parse(readFileSync(resolve(ROOT, "package.json"), "utf8"));
  assert.equal(pkg.name, "semantic-release-paymos");
  assert.match(pkg.version, /^\d+\.\d+\.\d+$/);
  assert.equal(pkg.license, "MIT");
  assert.equal(pkg.author, "Paymos Labs <support@paymos.io>");
  assert.equal(pkg.homepage, "https://paymos.io/docs/webhooks/verify");
  assert.equal(pkg.repository.url, "git+https://github.com/Paymos-labs/semantic-release-paymos.git");
  assert.equal(pkg.sideEffects, false);
  assert.deepEqual(pkg.dependencies, {});
  assert.equal(pkg.peerDependencies["semantic-release"], ">=21.0.0 <26.0.0");
  assert.equal(pkg.engines.node, ">=20.0.0");
  assert.equal(pkg.scripts.test, "node --test");
  assert.equal(pkg.exports["."].import.default, "./dist/esm/index.js");
  assert.equal(pkg.exports["."].require.default, "./dist/cjs/index.js");
  assert.deepEqual(pkg.files, ["dist", "LICENSE", "README.md", "CHANGELOG.md", "SECURITY.md"]);

  // Zero source/declaration maps shipped in dist/
  assert.deepEqual(collectMapFiles(resolve(ROOT, "dist")), []);

  // LOW-1: CI uses npm install --omit=peer so generated package-lock.json omits peerDependencies (semantic-release)
  const lockPath = resolve(ROOT, "package-lock.json");
  if (existsSync(lockPath)) {
    const lock = JSON.parse(readFileSync(lockPath, "utf8"));
    const lockKeys = Object.keys(lock.packages ?? {});
    assert.ok(!lockKeys.some((k) => k.includes("semantic-release")), "package-lock.json must omit semantic-release peers");
    assert.ok(lockKeys.length <= 10, `Expected lean package-lock.json, got ${lockKeys.length} entries`);
  }
  const ciYml = readFileSync(resolve(ROOT, ".github", "workflows", "ci.yml"), "utf8");
  assert.ok(ciYml.includes("npm install --omit=peer"), "CI must install with npm install --omit=peer");
});
