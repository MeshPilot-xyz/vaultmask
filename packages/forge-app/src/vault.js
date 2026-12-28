/**
 * VaultMask 30-Day Encrypted Undo / Quarantine Vault
 * Stores AES-256-GCM encrypted pre-redaction snapshots strictly inside tenant @forge/kvs.
 * Zero external egress. Fail-closed: redaction aborts if vault write fails.
 */

import crypto from "node:crypto";

const KEY_STORAGE_ID = "vaultmask:tenant:aes256_key";
const INDEX_STORAGE_ID = "vaultmask:index:v1";
const ENTRY_PREFIX = "vaultmask:entry:";
export const DEFAULT_TTL_DAYS = 30;

export class UndoVault {
  constructor(kvStore) {
    if (!kvStore || typeof kvStore.get !== "function" || typeof kvStore.set !== "function") {
      throw new Error("UndoVault requires a KV store implementing get/set/delete.");
    }
    this.kv = kvStore;
  }

  async _getOrCreateTenantKey() {
    let keyB64 = await this.kv.get(KEY_STORAGE_ID);
    if (!keyB64) {
      keyB64 = crypto.randomBytes(32).toString("base64");
      await this.kv.set(KEY_STORAGE_ID, keyB64);
    }
    return Buffer.from(keyB64, "base64");
  }

  async saveSnapshot({ issueKey, targetType, targetId, originalText, findings, nowMs = Date.now(), ttlDays = DEFAULT_TTL_DAYS }) {
    const key = await this._getOrCreateTenantKey();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const ciphertext = Buffer.concat([cipher.update(originalText, "utf8"), cipher.final()]);
    const authTag = cipher.getAuthTag();

    const entryId = crypto.randomUUID();
    const createdAt = new Date(nowMs).toISOString();
    const expiresAtMs = nowMs + ttlDays * 24 * 60 * 60 * 1000;
    const expiresAt = new Date(expiresAtMs).toISOString();

    const record = {
      entryId,
      issueKey,
      targetType, // "description" | "comment"
      targetId,
      createdAt,
      expiresAt,
      expiresAtMs,
      restoredAt: null,
      findingCount: findings.length,
      ruleIds: [...new Set(findings.map((f) => f.ruleId))],
      iv: iv.toString("base64"),
      authTag: authTag.toString("base64"),
      ciphertext: ciphertext.toString("base64"),
    };

    await this.kv.set(`${ENTRY_PREFIX}${entryId}`, record);

    const index = (await this.kv.get(INDEX_STORAGE_ID)) || [];
    index.unshift({
      entryId,
      issueKey,
      targetType,
      targetId,
      createdAt,
      expiresAt,
      findingCount: findings.length,
      ruleIds: record.ruleIds,
      restoredAt: null,
    });
    // Keep index compact inside KVS limits (latest 500 metadata rows)
    await this.kv.set(INDEX_STORAGE_ID, index.slice(0, 500));

    return { entryId, createdAt, expiresAt };
  }

  async restoreSnapshot(entryId, { nowMs = Date.now() } = {}) {
    const record = await this.kv.get(`${ENTRY_PREFIX}${entryId}`);
    if (!record) {
      throw new Error(`Vault entry not found: ${entryId}`);
    }
    if (nowMs > record.expiresAtMs) {
      await this.kv.delete(`${ENTRY_PREFIX}${entryId}`);
      throw new Error(`Vault entry expired after 30 days: ${entryId}`);
    }

    const key = await this._getOrCreateTenantKey();
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(record.iv, "base64"));
    decipher.setAuthTag(Buffer.from(record.authTag, "base64"));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(record.ciphertext, "base64")),
      decipher.final(),
    ]).toString("utf8");

    const restoredAt = new Date(nowMs).toISOString();
    record.restoredAt = restoredAt;
    await this.kv.set(`${ENTRY_PREFIX}${entryId}`, record);

    const index = (await this.kv.get(INDEX_STORAGE_ID)) || [];
    const updatedIndex = index.map((item) => (item.entryId === entryId ? { ...item, restoredAt } : item));
    await this.kv.set(INDEX_STORAGE_ID, updatedIndex);

    return {
      entryId,
      issueKey: record.issueKey,
      targetType: record.targetType,
      targetId: record.targetId,
      originalText: plaintext,
      restoredAt,
    };
  }

  async purgeSnapshot(entryId) {
    await this.kv.delete(`${ENTRY_PREFIX}${entryId}`);
    const index = (await this.kv.get(INDEX_STORAGE_ID)) || [];
    const filtered = index.filter((item) => item.entryId !== entryId);
    await this.kv.set(INDEX_STORAGE_ID, filtered);
    return { entryId, purged: true };
  }

  async listEntries() {
    return (await this.kv.get(INDEX_STORAGE_ID)) || [];
  }
}
