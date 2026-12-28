/**
 * Pre-Launch QA Failing Regression Tests — VaultMask Forge App
 *
 * Every test in this file asserts the EXPECTED correct behavior for a confirmed
 * real bug found during the pre-launch audit. Tests are expected to FAIL today
 * and PASS once each underlying bug is fixed.
 *
 * Run: node --test test/qa_regression.test.js
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { UndoVault } from "../src/vault.js";
import { extractTextFromAdf, scanText } from "../src/detector.js";
import {
  onIssueEvent,
  onCommentEvent,
  onAttachmentChunk,
  adminResolver,
} from "../src/index.js";

const KVS_MAX_VALUE_BYTES = 240 * 1024; // 245,760 bytes (Forge KVS documented limit)

/**
 * Creates a realistic in-memory Forge runtime harness by hooking global.__forge_fetch__,
 * which both @forge/kvs and @forge/api call under the hood.
 */
function installForgeHarness({ jiraHandler, kvLatencyMs = 0, enforceKvLimit = false } = {}) {
  const kvStore = new Map();
  const kvMeta = new Map(); // key -> { options, sizeBytes }
  const kvWriteLog = [];
  const jiraCalls = [];

  const maybeDelay = async () => {
    if (kvLatencyMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, kvLatencyMs));
    } else {
      await Promise.resolve();
    }
  };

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
      await maybeDelay();
      if (reqPath === "/api/v1/get" || reqPath === "/api/v1/secret/get") {
        if (!kvStore.has(bodyObj.key)) {
          return jsonResp(404, { code: "KEY_NOT_FOUND", message: "Key not found" });
        }
        return jsonResp(200, { key: bodyObj.key, value: structuredClone(kvStore.get(bodyObj.key)) });
      }
      if (reqPath === "/api/v1/set" || reqPath === "/api/v1/secret/set") {
        const serialized = JSON.stringify(bodyObj.value);
        const sizeBytes = Buffer.byteLength(serialized, "utf8");
        kvWriteLog.push({ key: bodyObj.key, path: reqPath, sizeBytes, options: bodyObj.options || null });
        if (enforceKvLimit && sizeBytes > KVS_MAX_VALUE_BYTES) {
          return jsonResp(400, {
            code: "INVALID_VALUE",
            message: `Value size ${sizeBytes} exceeds maximum ${KVS_MAX_VALUE_BYTES} bytes`,
          });
        }
        if (bodyObj.options?.keyPolicy === "FAIL_IF_EXISTS" && kvStore.has(bodyObj.key)) {
          return jsonResp(409, { code: "KEY_ALREADY_EXISTS", message: "Key already exists" });
        }
        kvStore.set(bodyObj.key, structuredClone(bodyObj.value));
        kvMeta.set(bodyObj.key, { path: reqPath, options: bodyObj.options || null, sizeBytes });
        return jsonResp(200, { key: bodyObj.key });
      }
      if (reqPath === "/api/v1/delete" || reqPath === "/api/v1/secret/delete") {
        kvStore.delete(bodyObj.key);
        kvMeta.delete(bodyObj.key);
        return jsonResp(204, "");
      }
      return jsonResp(404, { message: `Unhandled KVS path: ${reqPath}` });
    }

    // Jira REST API call via @forge/api asApp()/asUser().requestJira()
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
    kvMeta,
    kvWriteLog,
    jiraCalls,
    restore() {
      global.__forge_fetch__ = prevFetch;
      global.__forge_runtime__ = prevRuntime;
    },
  };
}

function createMemoryKv({ latencyMs = 0 } = {}) {
  const store = new Map();
  const writes = [];
  const delay = async () => {
    if (latencyMs > 0) await new Promise((r) => setTimeout(r, latencyMs));
    else await Promise.resolve();
  };
  return {
    store,
    writes,
    async get(k) {
      await delay();
      return store.has(k) ? structuredClone(store.get(k)) : undefined;
    },
    async set(k, v, options) {
      await delay();
      const sizeBytes = Buffer.byteLength(JSON.stringify(v), "utf8");
      writes.push({ key: k, sizeBytes, options: options || null });
      store.set(k, structuredClone(v));
    },
    async delete(k) {
      await delay();
      store.delete(k);
    },
  };
}

function invokeAdmin(functionKey, payload = {}, context = { accountId: "admin-test-user" }) {
  const backendRuntimePayload = context?.accountId
    ? { principal: { accountId: context.accountId } }
    : undefined;
  return adminResolver(
    {
      call: { functionKey, payload },
      context,
    },
    backendRuntimePayload,
  );
}

function buildRichAdfDoc(secret) {
  return {
    type: "doc",
    version: 1,
    content: [
      {
        type: "heading",
        attrs: { level: 2 },
        content: [{ type: "text", text: "Production Incident Summary" }],
      },
      {
        type: "paragraph",
        content: [
          { type: "text", text: "Reported by " },
          { type: "mention", attrs: { id: "acc-123", text: "@alice" } },
          { type: "text", text: " with " },
          { type: "text", text: "urgent", marks: [{ type: "strong" }] },
          { type: "text", text: " key " },
          { type: "text", text: secret, marks: [{ type: "code" }] },
          { type: "text", text: " and " },
          {
            type: "text",
            text: "runbook",
            marks: [{ type: "link", attrs: { href: "https://wiki.example.com/runbook" } }],
          },
        ],
      },
      {
        type: "codeBlock",
        attrs: { language: "bash" },
        content: [{ type: "text", text: `export AWS_ACCESS_KEY_ID=${secret}` }],
      },
      {
        type: "panel",
        attrs: { panelType: "warning" },
        content: [
          {
            type: "paragraph",
            content: [{ type: "text", text: "Do not share externally", marks: [{ type: "em" }] }],
          },
        ],
      },
      {
        type: "bulletList",
        content: [
          {
            type: "listItem",
            content: [{ type: "paragraph", content: [{ type: "text", text: "Rotate credentials" }] }],
          },
        ],
      },
      {
        type: "table",
        attrs: { isNumberColumnEnabled: false, layout: "default" },
        content: [
          {
            type: "tableRow",
            content: [
              { type: "tableHeader", content: [{ type: "paragraph", content: [{ type: "text", text: "Field" }] }] },
              { type: "tableHeader", content: [{ type: "paragraph", content: [{ type: "text", text: "Value" }] }] },
            ],
          },
          {
            type: "tableRow",
            content: [
              { type: "tableCell", content: [{ type: "paragraph", content: [{ type: "text", text: "Key" }] }] },
              { type: "tableCell", content: [{ type: "paragraph", content: [{ type: "text", text: secret }] }] },
            ],
          },
        ],
      },
    ],
  };
}

// ============================================================================
// AREA A: ADF rich-text preservation when masking AND restoring
// ============================================================================

test("[A1] onIssueEvent preserves ADF rich-text structure, marks, links, tables, and mentions when masking", async () => {
  const h = installForgeHarness();
  try {
    h.kvStore.set("vaultmask:policy:v1", { mode: "auto_mask", allowlist: [], disabledRules: [] });
    const secret = "AKIAIOSFODNN7EXAMPLE";
    const richDoc = buildRichAdfDoc(secret);

    const res = await onIssueEvent({
      issue: { key: "SUP-101", fields: { description: richDoc } },
    });
    assert.equal(res.status, "masked");

    const putCall = h.jiraCalls.find((c) => c.method === "PUT" && c.path.includes("/rest/api/3/issue/SUP-101"));
    assert.ok(putCall, "expected PUT to update issue description");
    const updatedAdf = putCall.body.fields.description;
    const nodeTypes = updatedAdf.content.map((n) => n.type);

    assert.deepEqual(
      nodeTypes,
      ["heading", "paragraph", "codeBlock", "panel", "bulletList", "table"],
      `ADF top-level structure destroyed on mask; got: ${JSON.stringify(nodeTypes)}`,
    );
    const serialized = JSON.stringify(updatedAdf);
    assert.equal(serialized.includes(secret), false, "secret must be masked");
    assert.ok(serialized.includes('"type":"link"'), "link mark must be preserved");
    assert.ok(serialized.includes('"language":"bash"'), "codeBlock language attr must be preserved");
    assert.ok(serialized.includes('"type":"mention"'), "mention node must be preserved");
  } finally {
    h.restore();
  }
});

test("[A2] restoreEntry restores full original ADF rich-text document instead of flattened paragraphs", async () => {
  const h = installForgeHarness();
  try {
    h.kvStore.set("vaultmask:policy:v1", { mode: "auto_mask", allowlist: [], disabledRules: [] });
    const secret = "AKIAIOSFODNN7EXAMPLE";
    const richDoc = buildRichAdfDoc(secret);

    const maskRes = await onIssueEvent({
      issue: { key: "SUP-102", fields: { description: richDoc } },
    });
    assert.equal(maskRes.status, "masked");
    h.jiraCalls.length = 0;

    await invokeAdmin("restoreEntry", { entryId: maskRes.vaultedEntryId });
    const putCall = h.jiraCalls.find((c) => c.method === "PUT" && c.path.includes("/rest/api/3/issue/SUP-102"));
    assert.ok(putCall, "expected PUT to restore issue description");

    assert.deepEqual(
      putCall.body.fields.description,
      richDoc,
      "Restored ADF must match original rich-text document structure, marks, attrs, and tables",
    );
  } finally {
    h.restore();
  }
});

test("[A3] extractTextFromAdf detects secrets inside link mark attrs.href and inlineCard attrs.url", () => {
  const dbUri = "postgres://admin:Sup3rS3cret!@db.prod.internal:5432/app";
  const cardUrl = "https://api.example.com/hook?api_key=AbCdEfGhIjKlMnOpQrStUvWx1234";
  const adf = {
    type: "doc",
    version: 1,
    content: [
      {
        type: "paragraph",
        content: [
          {
            type: "text",
            text: "Connect to Prod DB",
            marks: [{ type: "link", attrs: { href: dbUri } }],
          },
          { type: "text", text: " or check " },
          { type: "inlineCard", attrs: { url: cardUrl } },
        ],
      },
    ],
  };

  const text = extractTextFromAdf(adf);
  const findings = scanText(text);
  const ruleIds = findings.map((f) => f.ruleId);

  assert.ok(
    ruleIds.includes("database_uri_credentials"),
    `Expected database_uri_credentials from link mark attrs.href; extracted=${JSON.stringify(text)}`,
  );
  assert.ok(
    ruleIds.includes("generic_secret_assignment"),
    `Expected generic_secret_assignment from inlineCard attrs.url; extracted=${JSON.stringify(text)}`,
  );
});

test("[A4] extractTextFromAdf detects secrets split across adjacent inline marks in a single paragraph", () => {
  const adf = {
    type: "doc",
    version: 1,
    content: [
      {
        type: "paragraph",
        content: [
          { type: "text", text: "Card: " },
          { type: "text", text: "4111-1111", marks: [{ type: "strong" }] },
          { type: "text", text: "-1111-1111" },
        ],
      },
    ],
  };

  const text = extractTextFromAdf(adf);
  const findings = scanText(text);
  assert.ok(
    findings.some((f) => f.ruleId === "credit_card_luhn"),
    `Expected credit_card_luhn across inline marks; extracted=${JSON.stringify(text)}`,
  );
});

// ============================================================================
// AREA B: Forge KVS 240 KiB per-key, concurrency, index truncation, and TTL
// ============================================================================

test("[B1] UndoVault.saveSnapshot keeps persisted KVS values within Forge's 240 KiB per-key limit", async () => {
  const kv = createMemoryKv();
  const vault = new UndoVault(kv);
  const largeText = `${"x".repeat(200 * 1024)} AKIAIOSFODNN7EXAMPLE`;

  await vault.saveSnapshot({
    issueKey: "SUP-201",
    targetType: "description",
    targetId: "SUP-201",
    originalText: largeText,
    findings: [{ ruleId: "aws_access_key" }],
  });

  const oversized = kv.writes.filter((w) => w.sizeBytes > KVS_MAX_VALUE_BYTES);
  assert.equal(
    oversized.length,
    0,
    `Persisted KVS value exceeded 240 KiB limit (${KVS_MAX_VALUE_BYTES} bytes): ${JSON.stringify(oversized)}`,
  );
});

test("[B2] UndoVault.saveSnapshot preserves all entries under concurrent writes (no lost index updates)", async () => {
  const kv = createMemoryKv({ latencyMs: 5 });
  const vault = new UndoVault(kv);

  const saved = await Promise.all(
    Array.from({ length: 10 }, (_, i) =>
      vault.saveSnapshot({
        issueKey: `SUP-${300 + i}`,
        targetType: "comment",
        targetId: String(1000 + i),
        originalText: `secret ${i} AKIAIOSFODNN7EXAMPLE`,
        findings: [{ ruleId: "aws_access_key" }],
      }),
    ),
  );

  const listedIds = new Set((await vault.listEntries()).map((e) => e.entryId));
  const missing = saved.map((s) => s.entryId).filter((id) => !listedIds.has(id));
  assert.equal(
    missing.length,
    0,
    `Lost ${missing.length}/10 entries from vaultmask:index:v1 under concurrent saveSnapshot calls`,
  );
});

test("[B3] UndoVault concurrent first writes do not overwrite tenant AES-256 key and corrupt snapshots", async () => {
  const kv = createMemoryKv({ latencyMs: 5 });
  const vault = new UndoVault(kv);

  const [a, b] = await Promise.all([
    vault.saveSnapshot({
      issueKey: "SUP-401",
      targetType: "description",
      targetId: "SUP-401",
      originalText: "first secret AKIAIOSFODNN7EXAMPLE",
      findings: [{ ruleId: "aws_access_key" }],
    }),
    vault.saveSnapshot({
      issueKey: "SUP-402",
      targetType: "description",
      targetId: "SUP-402",
      originalText: "second secret AKIAIOSFODNN7EXAMPLE",
      findings: [{ ruleId: "aws_access_key" }],
    }),
  ]);

  const restoredA = await vault.restoreSnapshot(a.entryId);
  const restoredB = await vault.restoreSnapshot(b.entryId);
  assert.equal(restoredA.originalText, "first secret AKIAIOSFODNN7EXAMPLE");
  assert.equal(restoredB.originalText, "second secret AKIAIOSFODNN7EXAMPLE");
});

test("[B4] UndoVault does not silently orphan active entries past the 500-entry index cap", async () => {
  const kv = createMemoryKv();
  const vault = new UndoVault(kv);

  const total = 505;
  for (let i = 0; i < total; i += 1) {
    await vault.saveSnapshot({
      issueKey: `SUP-${1000 + i}`,
      targetType: "comment",
      targetId: String(2000 + i),
      originalText: `secret ${i}`,
      findings: [{ ruleId: "aws_access_key" }],
    });
  }

  const storedEntryKeys = [...kv.store.keys()].filter((k) => k.startsWith("vaultmask:entry:"));
  const listed = await vault.listEntries();
  assert.equal(
    listed.length,
    storedEntryKeys.length,
    `${storedEntryKeys.length - listed.length} active Vault entries are orphaned in KVS and unreachable from Admin UI`,
  );
});

test("[B5] UndoVault.saveSnapshot passes native Forge KVS ttl option for 30-day auto-expiry", async () => {
  const kv = createMemoryKv();
  const vault = new UndoVault(kv);

  const { entryId } = await vault.saveSnapshot({
    issueKey: "SUP-501",
    targetType: "comment",
    targetId: "5001",
    originalText: "secret AKIAIOSFODNN7EXAMPLE",
    findings: [{ ruleId: "aws_access_key" }],
    ttlDays: 30,
  });

  const entryWrite = kv.writes.find((w) => w.key === `vaultmask:entry:${entryId}`);
  assert.ok(entryWrite?.options?.ttl, "Expected @forge/kvs ttl option to be passed on entry write");
});

test("[B6] UndoVault removes expired entry from index when restoreSnapshot rejects after TTL", async () => {
  const kv = createMemoryKv();
  const vault = new UndoVault(kv);
  const baseTime = Date.parse("2027-01-01T00:00:00Z");

  const { entryId } = await vault.saveSnapshot({
    issueKey: "SUP-502",
    targetType: "comment",
    targetId: "5002",
    originalText: "secret AKIAIOSFODNN7EXAMPLE",
    findings: [{ ruleId: "aws_access_key" }],
    nowMs: baseTime,
    ttlDays: 30,
  });

  await assert.rejects(
    () => vault.restoreSnapshot(entryId, { nowMs: baseTime + 31 * 24 * 60 * 60 * 1000 }),
    /expired after 30 days/,
  );

  const listed = await vault.listEntries();
  assert.equal(
    listed.some((e) => e.entryId === entryId),
    false,
    "Expired entry must be removed from vaultmask:index:v1 after deletion",
  );
});

test("[B7] UndoVault single-key index stays within 240 KiB even at 500 entries with many ruleIds", async () => {
  const kv = createMemoryKv();
  const vault = new UndoVault(kv);
  const allRuleIds = [
    "aws_access_key",
    "stripe_secret_key",
    "github_token",
    "google_api_key",
    "slack_token",
    "private_key_block",
    "database_uri_credentials",
    "jwt_token",
    "generic_secret_assignment",
    "credit_card_luhn",
    "us_ssn",
    "sg_nric_fin",
    "iban_account",
  ];

  for (let i = 0; i < 500; i += 1) {
    await vault.saveSnapshot({
      issueKey: `SUPPORTDESK-${100000 + i}`,
      targetType: "comment",
      targetId: `att-123e4567-e89b-12d3-a456-42661417${String(i).padStart(4, "0")}`,
      originalText: "payload",
      findings: allRuleIds.map((ruleId) => ({ ruleId })),
    });
  }

  const indexWrites = kv.writes.filter((w) => w.key === "vaultmask:index:v1");
  const maxIndexBytes = Math.max(...indexWrites.map((w) => w.sizeBytes));
  assert.ok(
    maxIndexBytes <= KVS_MAX_VALUE_BYTES,
    `vaultmask:index:v1 reached ${maxIndexBytes} bytes, exceeding Forge KVS 240 KiB limit (${KVS_MAX_VALUE_BYTES} bytes)`,
  );
});

// ============================================================================
// AREA C: selfGenerated event loop, restore re-masking, retries, error handling
// ============================================================================

test("[C1] restoreEntry prevents subsequent non-selfGenerated avi:jira:updated:issue from re-masking restored secret", async () => {
  const h = installForgeHarness();
  try {
    h.kvStore.set("vaultmask:policy:v1", { mode: "auto_mask", allowlist: [], disabledRules: [] });
    const secret = "AKIAIOSFODNN7EXAMPLE";

    const first = await onIssueEvent({
      issue: {
        key: "SUP-601",
        fields: {
          description: {
            type: "doc",
            version: 1,
            content: [{ type: "paragraph", content: [{ type: "text", text: `Approved key: ${secret}` }] }],
          },
        },
      },
    });
    assert.equal(first.status, "masked");

    await invokeAdmin("restoreEntry", { entryId: first.vaultedEntryId });
    h.jiraCalls.length = 0;

    // Simulate either a Jira update event missing selfGenerated OR a subsequent human edit to status/label
    const second = await onIssueEvent({
      selfGenerated: false,
      issue: {
        key: "SUP-601",
        fields: {
          description: {
            type: "doc",
            version: 1,
            content: [{ type: "paragraph", content: [{ type: "text", text: `Approved key: ${secret}` }] }],
          },
        },
      },
    });

    const putCalls = h.jiraCalls.filter((c) => c.method === "PUT");
    assert.equal(putCalls.length, 0, `Restored issue was re-masked (status=${second?.status})`);
    assert.equal(
      (h.kvStore.get("vaultmask:index:v1") || []).length,
      1,
      "Must not create a duplicate Vault entry for an admin-restored issue",
    );
  } finally {
    h.restore();
  }
});

test("[C2] onIssueEvent processes duplicate/retried trigger deliveries idempotently", async () => {
  const h = installForgeHarness();
  try {
    h.kvStore.set("vaultmask:policy:v1", { mode: "auto_mask", allowlist: [], disabledRules: [] });
    const event = {
      eventId: "evt-duplicate-001",
      issue: {
        key: "SUP-602",
        fields: {
          description: {
            type: "doc",
            version: 1,
            content: [{ type: "paragraph", content: [{ type: "text", text: "Key AKIAIOSFODNN7EXAMPLE" }] }],
          },
        },
      },
    };

    await onIssueEvent(event);
    await onIssueEvent(event);

    const index = h.kvStore.get("vaultmask:index:v1") || [];
    assert.equal(index.length, 1, `Expected 1 Vault entry for retried event, got ${index.length}`);
  } finally {
    h.restore();
  }
});

test("[C3] onIssueEvent cleans up orphaned Vault entry when Jira PUT fails", async () => {
  const h = installForgeHarness({
    jiraHandler: (call, jsonResp) => {
      if (call.method === "PUT") return jsonResp(500, { errorMessages: ["Internal server error"] });
      return jsonResp(204, "");
    },
  });
  try {
    h.kvStore.set("vaultmask:policy:v1", { mode: "auto_mask", allowlist: [], disabledRules: [] });

    await assert.rejects(() =>
      onIssueEvent({
        issue: {
          key: "SUP-603",
          fields: {
            description: {
              type: "doc",
              version: 1,
              content: [{ type: "paragraph", content: [{ type: "text", text: "Key AKIAIOSFODNN7EXAMPLE" }] }],
            },
          },
        },
      }),
    );

    const index = h.kvStore.get("vaultmask:index:v1") || [];
    assert.equal(
      index.length,
      0,
      "Failed Jira PUT must not leave an orphaned Vault snapshot claiming the ticket was masked",
    );
  } finally {
    h.restore();
  }
});

test("[C4] onIssueEvent throws on Jira GET failure instead of silently dropping the event", async () => {
  const h = installForgeHarness({
    jiraHandler: (call, jsonResp) => {
      if (call.method === "GET") return jsonResp(500, { errorMessages: ["Jira unavailable"] });
      return jsonResp(204, "");
    },
  });
  try {
    h.kvStore.set("vaultmask:policy:v1", { mode: "auto_mask", allowlist: [], disabledRules: [] });

    await assert.rejects(
      () => onIssueEvent({ issue: { key: "SUP-604", fields: {} } }),
      /500|Jira API/,
      "onIssueEvent must propagate Jira GET failure so Forge can retry/log it",
    );
  } finally {
    h.restore();
  }
});

test("[C5] onCommentEvent throws on Jira GET failure instead of silently dropping the event", async () => {
  const h = installForgeHarness({
    jiraHandler: (call, jsonResp) => {
      if (call.method === "GET") return jsonResp(429, { errorMessages: ["Rate limit exceeded"] });
      return jsonResp(204, "");
    },
  });
  try {
    h.kvStore.set("vaultmask:policy:v1", { mode: "auto_mask", allowlist: [], disabledRules: [] });

    await assert.rejects(
      () => onCommentEvent({ issue: { key: "SUP-605" }, comment: { id: "9001" } }),
      /429|Jira API/,
      "onCommentEvent must propagate Jira GET failure so Forge can retry/log it",
    );
  } finally {
    h.restore();
  }
});

test("[C6] manifest.yml declares filter.ignoreSelf: true on Jira triggers", () => {
  const manifestPath = path.resolve(new URL("../manifest.yml", import.meta.url).pathname);
  const manifestText = fs.readFileSync(manifestPath, "utf8");
  const triggerMatches = manifestText.match(/avi:jira:[a-z:]+/g) || [];
  const ignoreSelfMatches = manifestText.match(/ignoreSelf\s*:\s*true/g) || [];

  assert.equal(
    ignoreSelfMatches.length >= triggerMatches.length && triggerMatches.length > 0,
    true,
    `Expected ignoreSelf: true on all ${triggerMatches.length} Jira trigger(s); found ${ignoreSelfMatches.length}`,
  );
});

test("[C7] restoreEntry must not return restored: true for attachment entries without restoring them", async () => {
  const h = installForgeHarness();
  try {
    h.kvStore.set("vaultmask:policy:v1", { mode: "auto_mask", allowlist: [], disabledRules: [] });
    const vault = new UndoVault({
      get: async (k) => h.kvStore.get(k),
      set: async (k, v) => h.kvStore.set(k, v),
      delete: async (k) => h.kvStore.delete(k),
    });
    const { entryId } = await vault.saveSnapshot({
      issueKey: "SUP-607",
      targetType: "attachment",
      targetId: "att-99",
      originalText: "AKIAIOSFODNN7EXAMPLE",
      findings: [{ ruleId: "aws_access_key" }],
    });

    let threw = false;
    let res;
    try {
      res = await invokeAdmin("restoreEntry", { entryId });
    } catch {
      threw = true;
    }

    assert.equal(
      threw || h.jiraCalls.length > 0,
      true,
      `restoreEntry returned ${JSON.stringify(res)} for attachment targetType with 0 Jira API calls`,
    );
  } finally {
    h.restore();
  }
});

// ============================================================================
// AREA D: Attachment chunking & async queue worker (onAttachmentChunk)
// ============================================================================

test("[D1] onAttachmentChunk handles @forge/events v2 AsyncEvent payload shape (event.body)", async () => {
  const h = installForgeHarness();
  try {
    h.kvStore.set("vaultmask:policy:v1", { mode: "auto_mask", allowlist: [], disabledRules: [] });
    const res = await onAttachmentChunk({
      body: {
        issueKey: "SUP-701",
        attachmentId: "att-1",
        filename: "app.log",
        textChunk: "ERROR leaked AKIAIOSFODNN7EXAMPLE in logs",
      },
      jobId: "job-1",
    });

    assert.notEqual(
      res.status,
      "skipped_unsupported_binary",
      "onAttachmentChunk failed to read event.body from @forge/events v2 AsyncEvent",
    );
    assert.ok(res.findings?.length >= 1, "expected AWS key finding in app.log chunk");
  } finally {
    h.restore();
  }
});

test("[D2] onAttachmentChunk respects auto_mask policy instead of hardcoding dry_run", async () => {
  const h = installForgeHarness();
  try {
    h.kvStore.set("vaultmask:policy:v1", { mode: "auto_mask", allowlist: [], disabledRules: [] });
    const res = await onAttachmentChunk({
      payload: {
        issueKey: "SUP-702",
        attachmentId: "att-2",
        filename: "debug.log",
        textChunk: "token AKIAIOSFODNN7EXAMPLE",
      },
    });

    assert.equal(
      res.mode,
      "auto_mask",
      `Expected attachment worker to honor auto_mask policy, got mode=${res.mode} status=${res.status}`,
    );
  } finally {
    h.restore();
  }
});

test("[D3] onAttachmentChunk detects secrets split across consecutive chunk boundaries", async () => {
  const h = installForgeHarness();
  try {
    h.kvStore.set("vaultmask:policy:v1", { mode: "dry_run", allowlist: [], disabledRules: [] });
    const r1 = await onAttachmentChunk({
      payload: {
        issueKey: "SUP-703",
        attachmentId: "att-3",
        filename: "dump.log",
        chunkIndex: 0,
        totalChunks: 2,
        textChunk: `${"a".repeat(100)} AKIAIOSF`,
      },
    });
    const r2 = await onAttachmentChunk({
      payload: {
        issueKey: "SUP-703",
        attachmentId: "att-3",
        filename: "dump.log",
        chunkIndex: 1,
        totalChunks: 2,
        textChunk: `ODNN7EXAMPLE ${"b".repeat(100)}`,
      },
    });

    const totalFindings = (r1?.findings?.length || 0) + (r2?.findings?.length || 0);
    assert.ok(
      totalFindings >= 1,
      "Secret split across chunk 0 and chunk 1 boundary was completely missed",
    );
  } finally {
    h.restore();
  }
});

test("[D4] manifest.yml consumer module matches @forge/events v2 contract for attachment-scan-worker", () => {
  const manifestPath = path.resolve(new URL("../manifest.yml", import.meta.url).pathname);
  const manifestText = fs.readFileSync(manifestPath, "utf8");
  const hasDeprecatedResolverMethod = /consumer:[\s\S]*?resolver:\s*\n\s*function:\s*attachment-scan-worker\s*\n\s*method:\s*scan-chunk/.test(
    manifestText,
  );
  // Check whether onAttachmentChunk is a Resolver handler (takes (payload, runtime) expecting call.functionKey)
  assert.equal(
    hasDeprecatedResolverMethod,
    false,
    "manifest.yml uses deprecated @forge/events v1 consumer resolver.method syntax while package.json uses @forge/events ^2.0.0 and index.onAttachmentChunk is a plain function (not a Resolver)",
  );
});

test("[D5] onAttachmentChunk detects secrets inside FlateDecode-compressed PDF streams", async () => {
  const h = installForgeHarness();
  try {
    h.kvStore.set("vaultmask:policy:v1", { mode: "dry_run", allowlist: [], disabledRules: [] });
    const streamData = Buffer.from("BT /F1 12 Tf (AWS Key: AKIAIOSFODNN7EXAMPLE) Tj ET", "utf8");
    const compressed = zlib.deflateSync(streamData);
    const pdfBuffer = Buffer.concat([
      Buffer.from("%PDF-1.4\n1 0 obj\n<< /Length " + compressed.length + " /Filter /FlateDecode >>\nstream\n"),
      compressed,
      Buffer.from("\nendstream\nendobj\n%%EOF\n"),
    ]);

    const res = await onAttachmentChunk({
      payload: {
        issueKey: "SUP-705",
        attachmentId: "att-5",
        filename: "invoice.pdf",
        textChunk: pdfBuffer.toString("latin1"),
      },
    });

    assert.ok(
      res.findings?.some((f) => f.ruleId === "aws_access_key"),
      "Compressed PDF stream containing AWS key was not detected despite .pdf being in SUPPORTED_TEXT_ATTACHMENT_EXTS",
    );
  } finally {
    h.restore();
  }
});
