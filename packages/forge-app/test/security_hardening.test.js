/**
 * Security Hardening Tests — VaultMask Forge App v2.3.1
 * Covers VM-SEC-01 through VM-SEC-09 remediation verification.
 */

import test from "node:test";
import assert from "node:assert/strict";
import zlib from "node:zlib";
import { kvs } from "@forge/kvs";
import { UndoVault } from "../src/vault.js";
import { maskValue, redactAdf, scanText } from "../src/detector.js";
import { adminResolver, ensureJiraOk, onAttachmentChunk } from "../src/index.js";

function installForgeHarness({ jiraHandler } = {}) {
  const kvStore = new Map();
  const kvWriteLog = [];
  const jiraCalls = [];

  const jsonResp = (status, body) => ({
    ok: status >= 200 && status < 300,
    status,
    headers: new Map([["content-type", "application/json"]]),
    async json() {
      return body;
    },
    async text() {
      return typeof body === "string" ? body : JSON.stringify(body ?? "");
    },
  });

  const prevFetch = global.__forge_fetch__;
  const prevRuntime = global.__forge_runtime__;

  global.__forge_runtime__ = {
    metrics: {
      counter: () => ({ incr() {} }),
      timing: () => ({ measure: () => ({ stop() {} }) }),
    },
  };

  global.__forge_fetch__ = async (target, reqPath, init = {}) => {
    const method = (init.method || "GET").toUpperCase();
    const bodyObj = init.body ? JSON.parse(init.body) : undefined;

    if (target?.type === "kvs") {
      if (reqPath === "/api/v1/get" || reqPath === "/api/v1/secret/get") {
        if (!kvStore.has(bodyObj.key)) {
          return jsonResp(404, { code: "KEY_NOT_FOUND", message: "Key not found" });
        }
        return jsonResp(200, { key: bodyObj.key, value: structuredClone(kvStore.get(bodyObj.key)) });
      }
      if (reqPath === "/api/v1/set" || reqPath === "/api/v1/secret/set") {
        kvWriteLog.push({ key: bodyObj.key, path: reqPath, options: bodyObj.options || null });
        if (bodyObj.options?.keyPolicy === "FAIL_IF_EXISTS" && kvStore.has(bodyObj.key)) {
          return jsonResp(409, { code: "KEY_ALREADY_EXISTS", message: "Key already exists" });
        }
        kvStore.set(bodyObj.key, structuredClone(bodyObj.value));
        return jsonResp(200, { key: bodyObj.key });
      }
      if (reqPath === "/api/v1/delete" || reqPath === "/api/v1/secret/delete") {
        kvStore.delete(bodyObj.key);
        return jsonResp(204, "");
      }
      return jsonResp(404, { message: `Unhandled KVS path: ${reqPath}` });
    }

    const call = { method, path: reqPath, body: bodyObj };
    jiraCalls.push(call);
    if (typeof jiraHandler === "function") {
      return jiraHandler(call, jsonResp);
    }
    if (method === "GET" && reqPath.startsWith("/rest/api/3/mypermissions")) {
      return jsonResp(200, { permissions: { ADMINISTER: { havePermission: true } } });
    }
    return jsonResp(204, "");
  };

  return {
    kvStore,
    kvWriteLog,
    jiraCalls,
    restore() {
      global.__forge_fetch__ = prevFetch;
      global.__forge_runtime__ = prevRuntime;
    },
  };
}

function createMemoryKv() {
  const store = new Map();
  return {
    store,
    async get(k) {
      return store.has(k) ? structuredClone(store.get(k)) : undefined;
    },
    async set(k, v) {
      store.set(k, structuredClone(v));
    },
    async delete(k) {
      store.delete(k);
    },
  };
}

test("[S1] Non-admin and unauthenticated callers are rejected with Forbidden across all 4 adminResolver methods", async () => {
  const methods = [
    ["getDashboard", {}],
    ["setMode", { mode: "auto_mask" }],
    ["restoreEntry", { entryId: "00000000-0000-4000-8000-000000000001" }],
    ["purgeEntry", { entryId: "00000000-0000-4000-8000-000000000001" }],
  ];

  // Missing context.accountId
  const h1 = installForgeHarness();
  try {
    for (const [fn, payload] of methods) {
      await assert.rejects(
        () => adminResolver({ call: { functionKey: fn, payload }, context: {} }),
        /Forbidden: missing caller identity/,
        `Expected Forbidden (missing caller identity) on ${fn}`,
      );
    }
  } finally {
    h1.restore();
  }

  // Authenticated non-admin (ADMINISTER.havePermission = false)
  const h2 = installForgeHarness({
    jiraHandler: (call, jsonResp) => {
      if (call.method === "GET" && call.path.startsWith("/rest/api/3/mypermissions")) {
        return jsonResp(200, { permissions: { ADMINISTER: { havePermission: false } } });
      }
      return jsonResp(204, "");
    },
  });
  try {
    for (const [fn, payload] of methods) {
      await assert.rejects(
        () =>
          adminResolver(
            {
              call: { functionKey: fn, payload },
              context: { accountId: "regular-user-123" },
            },
            { principal: { accountId: "regular-user-123" } },
          ),
        /Forbidden: Jira administrator permission required/,
        `Expected Forbidden (admin permission required) for non-admin user on ${fn}`,
      );
    }
  } finally {
    h2.restore();
  }
});

test("[S2] UndoVault stores tenant master key via @forge/kvs secret API with FAIL_IF_EXISTS", async () => {
  const h = installForgeHarness();
  try {
    const vault = new UndoVault(kvs);
    await vault.saveSnapshot({
      issueKey: "SEC-1",
      targetType: "description",
      targetId: "SEC-1",
      originalText: "AKIAIOSFODNN7EXAMPLE",
      findings: [{ ruleId: "aws_access_key" }],
    });

    const keyWrite = h.kvWriteLog.find((w) => w.key === "vaultmask:tenant:aes256_key");
    assert.ok(keyWrite, "Expected tenant AES-256 key write");
    assert.equal(keyWrite.path, "/api/v1/secret/set", "Expected key to use Forge KVS secret storage");
    assert.equal(
      keyWrite.options?.keyPolicy,
      "FAIL_IF_EXISTS",
      "Expected key creation to use FAIL_IF_EXISTS keyPolicy",
    );
  } finally {
    h.restore();
  }
});

test("[S3] AES-256-GCM AAD prevents cross-entry ciphertext swapping (tampered issueKey/targetId fails auth)", async () => {
  const kv = createMemoryKv();
  const vault = new UndoVault(kv);

  const { entryId } = await vault.saveSnapshot({
    issueKey: "SEC-10",
    targetType: "comment",
    targetId: "101",
    originalText: "sensitive payload AKIAIOSFODNN7EXAMPLE",
    findings: [{ ruleId: "aws_access_key" }],
  });

  // Tamper issueKey on stored record
  const key = `vaultmask:entry:${entryId}`;
  const rec = kv.store.get(key);
  kv.store.set(key, { ...rec, issueKey: "SEC-99" });
  await assert.rejects(() => vault.restoreSnapshot(entryId));

  // Restore issueKey, tamper targetId
  kv.store.set(key, { ...rec, targetId: "999" });
  await assert.rejects(() => vault.restoreSnapshot(entryId));
});

test("[S4] maskValue hides prefix/area/group of SSN/NRIC and generic_secret_assignment hides key label", () => {
  assert.equal(maskValue("123-45-6789"), "********789");
  assert.equal(maskValue("S1234567D"), "******67D");
  assert.equal(maskValue("short"), "******");

  const findings = scanText("password=SuperSecretValue987654!");
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, "generic_secret_assignment");
  assert.equal(findings[0].maskedPreview.includes("password"), false);
  assert.equal(findings[0].maskedPreview.includes("pass"), false);
  assert.ok(findings[0].maskedPreview.includes("*"));
});

test("[S5] ensureJiraOk does not leak raw Jira HTTP response body text in thrown errors", async () => {
  const sensitiveBody = JSON.stringify({ errorMessages: ["leaked-internal-token-xyz-99999"] });
  const fakeResp = {
    ok: false,
    status: 502,
    async text() {
      return sensitiveBody;
    },
  };

  let err;
  try {
    await ensureJiraOk(fakeResp, "PUT issue SEC-5");
  } catch (e) {
    err = e;
  }
  assert.ok(err, "Expected ensureJiraOk to throw");
  assert.match(err.message, /HTTP 502/);
  assert.equal(err.message.includes("leaked-internal-token-xyz-99999"), false);
});

test("[S6] scanText clones stateful /g allowlist regexes and supports 8192-bit RSA PEM blocks", () => {
  const statefulAllowlist = [/AKIAIOSFODNN7EXAMPLE/g];
  const r1 = scanText("AKIAIOSFODNN7EXAMPLE", { allowlist: statefulAllowlist });
  const r2 = scanText("AKIAIOSFODNN7EXAMPLE", { allowlist: statefulAllowlist });
  assert.equal(r1.length, 0);
  assert.equal(r2.length, 0);

  const bigBody = "A".repeat(6500);
  const bigPem = `-----BEGIN RSA PRIVATE KEY-----\n${bigBody}\n-----END RSA PRIVATE KEY-----`;
  const pemFindings = scanText(bigPem);
  assert.ok(pemFindings.some((f) => f.ruleId === "private_key_block"));
});

test("[S7] redactAdf redacts split inline secrets and omits emptied ADF text nodes", () => {
  const doc = {
    type: "doc",
    version: 1,
    content: [
      {
        type: "paragraph",
        content: [
          { type: "text", text: "4111-1111", marks: [{ type: "strong" }] },
          { type: "text", text: "-1111-1111" },
        ],
      },
    ],
  };

  const { redactedAdf, changed, findings } = redactAdf(doc);
  assert.equal(changed, true);
  assert.equal(findings.some((f) => f.ruleId === "credit_card_luhn"), true);
  const children = redactedAdf.content[0].content;
  assert.equal(children.every((n) => n.text.length > 0), true, "Empty ADF text node must be removed");
  assert.equal(JSON.stringify(redactedAdf).includes("4111-1111"), false);
});

test("[S8] Oversized (>2 MiB inflated) FlateDecode PDF stream is safely bounded without crashing onAttachmentChunk", async () => {
  const h = installForgeHarness();
  try {
    h.kvStore.set("vaultmask:policy:v1", { mode: "dry_run", allowlist: [], disabledRules: [] });
    const bombPayload = Buffer.alloc(3 * 1024 * 1024, "A"); // 3 MiB repetitive payload
    const compressed = zlib.deflateSync(bombPayload);
    const pdfBuffer = Buffer.concat([
      Buffer.from(`%PDF-1.4\n1 0 obj\n<< /Length ${compressed.length} /Filter /FlateDecode >>\nstream\n`),
      compressed,
      Buffer.from("\nendstream\nendobj\n%%EOF\n"),
    ]);

    const res = await onAttachmentChunk({
      body: {
        issueKey: "SEC-800",
        attachmentId: "att-bomb",
        filename: "bomb.pdf",
        textChunk: pdfBuffer.toString("latin1"),
      },
    });
    assert.ok(res && typeof res.status === "string", "Expected onAttachmentChunk to return cleanly without OOM");
    assert.equal(res.status, "clean");
  } finally {
    h.restore();
  }
});

test("[S9] Failed Jira PUT during restoreEntry leaves restoredAt === null so admin can retry restore", async () => {
  const h = installForgeHarness({
    jiraHandler: (call, jsonResp) => {
      if (call.method === "GET" && call.path.startsWith("/rest/api/3/mypermissions")) {
        return jsonResp(200, { permissions: { ADMINISTER: { havePermission: true } } });
      }
      if (call.method === "PUT") {
        return jsonResp(500, { errorMessages: ["transient failure"] });
      }
      return jsonResp(204, "");
    },
  });
  try {
    const vault = new UndoVault(kvs);
    const { entryId } = await vault.saveSnapshot({
      issueKey: "SEC-900",
      targetType: "description",
      targetId: "SEC-900",
      originalText: "AKIAIOSFODNN7EXAMPLE",
      findings: [{ ruleId: "aws_access_key" }],
    });

    await assert.rejects(
      () =>
        adminResolver(
          {
            call: { functionKey: "restoreEntry", payload: { entryId } },
            context: { accountId: "admin-test-user" },
          },
          { principal: { accountId: "admin-test-user" } },
        ),
      /HTTP 500/,
    );

    const meta = await vault.peekEntryMeta(entryId);
    assert.equal(meta.restoredAt, null, "restoredAt must remain null after failed Jira PUT");
    const listed = await vault.listEntries();
    const row = listed.find((e) => e.entryId === entryId);
    assert.equal(row?.restoredAt, null, "Index row restoredAt must remain null after failed Jira PUT");
    assert.equal(h.kvStore.has("vaultmask:restored:SEC-900:description:SEC-900"), false);
  } finally {
    h.restore();
  }
});
