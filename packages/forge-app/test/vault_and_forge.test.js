import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { UndoVault } from "../src/vault.js";
import { buildAuditReceipt, isSupportedTextAttachment, processTicketContent } from "../src/redactor.js";

function createMemoryKv() {
  const store = new Map();
  return {
    async get(k) {
      return store.get(k);
    },
    async set(k, v) {
      store.set(k, v);
    },
    async delete(k) {
      store.delete(k);
    },
  };
}

test("manifest.yml enforces strict Runs on Atlassian zero-egress (no permissions.external)", () => {
  const manifestPath = path.resolve(new URL("../manifest.yml", import.meta.url).pathname);
  const manifestText = fs.readFileSync(manifestPath, "utf8");
  assert.equal(/^\s*external\s*:/m.test(manifestText), false, "manifest.yml must not declare external egress");
  assert.match(manifestText, /storage:app/);
  assert.match(manifestText, /read:jira-work/);
  assert.match(manifestText, /write:jira-work/);
});

test("Dry-Run Preview is the default and never mutates live Jira tickets", async () => {
  const kv = createMemoryKv();
  let mutated = false;
  const res = await processTicketContent({
    issueKey: "JSM-42",
    targetType: "comment",
    targetId: "10001",
    text: "Customer card 4111-1111-1111-1111 and AKIAIOSFODNN7EXAMPLE",
    kvStore: kv,
    applyMutation: async () => {
      mutated = true;
    },
  });

  assert.equal(res.status, "dry_run_flagged");
  assert.equal(res.findings.length, 2);
  assert.equal(mutated, false);
  assert.equal(res.vaultedEntryId, null);
});

test("auto_mask encrypts original snapshot in 30-day KVS Undo Vault and restores cleanly", async () => {
  const kv = createMemoryKv();
  const original = "Customer card 4111-1111-1111-1111 on order #9876543210123456";
  let writtenText = null;
  const baseTime = Date.parse("2027-01-05T00:00:00Z");

  const res = await processTicketContent({
    issueKey: "JSM-88",
    targetType: "comment",
    targetId: "10099",
    text: original,
    policy: { mode: "auto_mask" },
    kvStore: kv,
    nowMs: baseTime,
    applyMutation: async (redacted) => {
      writtenText = redacted;
    },
  });

  assert.equal(res.status, "masked");
  assert.equal(writtenText, "Customer card [REDACTED:CREDIT_CARD_LUHN] on order #9876543210123456");
  assert.ok(res.vaultedEntryId);

  // Verify stored ciphertext is NOT plaintext
  const rawStored = await kv.get(`vaultmask:entry:${res.vaultedEntryId}`);
  assert.equal(JSON.stringify(rawStored).includes("4111-1111-1111-1111"), false);

  // Restore within 30 days succeeds
  const vault = new UndoVault(kv);
  const restored = await vault.restoreSnapshot(res.vaultedEntryId, {
    nowMs: baseTime + 5 * 24 * 60 * 60 * 1000,
  });
  assert.equal(restored.originalText, original);

  // Restore after 30 days expires cleanly
  await assert.rejects(
    () =>
      vault.restoreSnapshot(res.vaultedEntryId, {
        nowMs: baseTime + 31 * 24 * 60 * 60 * 1000,
      }),
    /expired after 30 days/,
  );

  // Immediate purge permanently deletes the snapshot and removes it from the index
  const kv2 = createMemoryKv();
  const res2 = await processTicketContent({
    issueKey: "JSM-89",
    targetType: "description",
    targetId: "JSM-89",
    text: original,
    policy: { mode: "auto_mask" },
    kvStore: kv2,
    nowMs: baseTime,
  });
  const vault2 = new UndoVault(kv2);
  await vault2.purgeSnapshot(res2.vaultedEntryId);
  assert.equal(await kv2.get(`vaultmask:entry:${res2.vaultedEntryId}`), undefined);
  assert.equal((await vault2.listEntries()).length, 0);
});

test("attachment filter accepts text/log/CSV/PDF and rejects binary images in v1", () => {
  assert.equal(isSupportedTextAttachment("stacktrace.log"), true);
  assert.equal(isSupportedTextAttachment("invoice.pdf"), true);
  assert.equal(isSupportedTextAttachment("users.csv"), true);
  assert.equal(isSupportedTextAttachment("screenshot.png"), false);
  assert.equal(isSupportedTextAttachment("card_photo.jpg"), false);
});

test("Redaction audit log includes SHA-256 digest and JRACLOUD-78612 disclosure", () => {
  const receipt = buildAuditReceipt({
    tenantId: "cloud-123",
    issueKey: "JSM-88",
    targetType: "comment",
    targetId: "10099",
    findings: [{ ruleId: "credit_card_luhn" }],
    vaultedEntryId: "uuid-1",
  });
  assert.equal(receipt.sha256.length, 64);
  assert.match(receipt.jiraCloudChangelogDisclosure, /JRACLOUD-78612/);
  assert.equal(receipt.zeroEgressVerified, true);
});
