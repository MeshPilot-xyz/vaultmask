/**
 * VaultMask 30-Day Encrypted Undo / Quarantine Vault
 * Stores AES-256-GCM encrypted pre-redaction snapshots strictly inside tenant @forge/kvs.
 * Zero external egress. Fail-closed: redaction aborts if vault write fails.
 */

import crypto from "node:crypto";

const KEY_STORAGE_ID = "vaultmask:tenant:aes256_key";
const INDEX_STORAGE_ID = "vaultmask:index:v1";
const INDEX_META_ID = "vaultmask:index:meta";
const INDEX_PAGE_PREFIX = "vaultmask:index:v1:p:";
const ENTRY_PREFIX = "vaultmask:entry:";
const CHUNK_PREFIX = "vaultmask:chunk:";
const INDEX_PAGE_SIZE = 200;
const MAX_CIPHERTEXT_CHUNK_CHARS = 160_000;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const DEFAULT_TTL_DAYS = 30;

const kvLocks = new WeakMap();

async function withKvLock(kv, fn) {
  const prev = kvLocks.get(kv) || Promise.resolve();
  let release;
  const next = new Promise((resolve) => {
    release = resolve;
  });
  const chain = prev.then(() => next);
  kvLocks.set(kv, chain);
  await prev;
  try {
    return await fn();
  } finally {
    release();
    if (kvLocks.get(kv) === chain) {
      kvLocks.delete(kv);
    }
  }
}

function assertValidEntryId(entryId) {
  if (typeof entryId !== "string" || !UUID_RE.test(entryId)) {
    throw new Error(`Invalid vault entryId format: ${entryId}`);
  }
}

function buildAad(entryId, issueKey, targetType, targetId) {
  return Buffer.from(`${entryId}|${issueKey}|${targetType}|${targetId}`, "utf8");
}

function isKeyConflictError(err) {
  return (
    err?.code === "KEY_ALREADY_EXISTS" ||
    err?.responseDetails?.status === 409 ||
    err?.status === 409 ||
    /KEY_ALREADY_EXISTS|already exists|409/i.test(String(err?.message || ""))
  );
}

export class UndoVault {
  constructor(kvStore) {
    if (!kvStore || typeof kvStore.get !== "function" || typeof kvStore.set !== "function") {
      throw new Error("UndoVault requires a KV store implementing get/set/delete.");
    }
    this.kv = kvStore;
  }

  async _getOrCreateTenantKeyUnlocked() {
    const useSecret =
      typeof this.kv.getSecret === "function" && typeof this.kv.setSecret === "function";
    let keyB64 = useSecret
      ? await this.kv.getSecret(KEY_STORAGE_ID)
      : await this.kv.get(KEY_STORAGE_ID);

    if (!keyB64) {
      const candidate = crypto.randomBytes(32).toString("base64");
      try {
        if (useSecret) {
          await this.kv.setSecret(KEY_STORAGE_ID, candidate, { keyPolicy: "FAIL_IF_EXISTS" });
        } else {
          await this.kv.set(KEY_STORAGE_ID, candidate, { keyPolicy: "FAIL_IF_EXISTS" });
        }
        keyB64 = candidate;
      } catch (err) {
        if (!isKeyConflictError(err)) throw err;
        keyB64 = useSecret
          ? await this.kv.getSecret(KEY_STORAGE_ID)
          : await this.kv.get(KEY_STORAGE_ID);
        if (!keyB64) throw err;
      }
    }
    return Buffer.from(keyB64, "base64");
  }

  async _getOrCreateTenantKey() {
    return withKvLock(this.kv, () => this._getOrCreateTenantKeyUnlocked());
  }

  async _appendIndexRowUnlocked(row) {
    const page0 = (await this.kv.get(INDEX_STORAGE_ID)) || [];
    page0.unshift(row);

    if (page0.length > INDEX_PAGE_SIZE) {
      const spilled = page0.splice(INDEX_PAGE_SIZE);
      const meta = (await this.kv.get(INDEX_META_ID)) || { overflowPages: 0 };
      const overflowPages = meta.overflowPages || 0;

      if (overflowPages > 0) {
        const topPageKey = `${INDEX_PAGE_PREFIX}${overflowPages}`;
        const topPage = (await this.kv.get(topPageKey)) || [];
        if (topPage.length + spilled.length <= INDEX_PAGE_SIZE) {
          topPage.unshift(...spilled);
          await this.kv.set(topPageKey, topPage);
        } else {
          const nextPage = overflowPages + 1;
          await this.kv.set(`${INDEX_PAGE_PREFIX}${nextPage}`, spilled);
          await this.kv.set(INDEX_META_ID, { overflowPages: nextPage });
        }
      } else {
        await this.kv.set(`${INDEX_PAGE_PREFIX}1`, spilled);
        await this.kv.set(INDEX_META_ID, { overflowPages: 1 });
      }
    }

    await this.kv.set(INDEX_STORAGE_ID, page0);
  }

  async _updateIndexRowUnlocked(entryId, patch) {
    const page0 = (await this.kv.get(INDEX_STORAGE_ID)) || [];
    if (page0.some((item) => item.entryId === entryId)) {
      await this.kv.set(
        INDEX_STORAGE_ID,
        page0.map((item) => (item.entryId === entryId ? { ...item, ...patch } : item)),
      );
      return true;
    }

    const meta = (await this.kv.get(INDEX_META_ID)) || { overflowPages: 0 };
    for (let p = meta.overflowPages || 0; p >= 1; p -= 1) {
      const pageKey = `${INDEX_PAGE_PREFIX}${p}`;
      const page = (await this.kv.get(pageKey)) || [];
      if (page.some((item) => item.entryId === entryId)) {
        await this.kv.set(
          pageKey,
          page.map((item) => (item.entryId === entryId ? { ...item, ...patch } : item)),
        );
        return true;
      }
    }
    return false;
  }

  async _removeIndexRowUnlocked(entryId) {
    const page0 = (await this.kv.get(INDEX_STORAGE_ID)) || [];
    const filtered0 = page0.filter((item) => item.entryId !== entryId);
    if (filtered0.length !== page0.length) {
      await this.kv.set(INDEX_STORAGE_ID, filtered0);
      return true;
    }

    const meta = (await this.kv.get(INDEX_META_ID)) || { overflowPages: 0 };
    for (let p = meta.overflowPages || 0; p >= 1; p -= 1) {
      const pageKey = `${INDEX_PAGE_PREFIX}${p}`;
      const page = (await this.kv.get(pageKey)) || [];
      const filtered = page.filter((item) => item.entryId !== entryId);
      if (filtered.length !== page.length) {
        await this.kv.set(pageKey, filtered);
        return true;
      }
    }
    return false;
  }

  async _deleteChunksUnlocked(entryId, chunkCount) {
    const count = Number(chunkCount) || 0;
    for (let i = 0; i < count; i += 1) {
      await this.kv.delete(`${CHUNK_PREFIX}${entryId}:${i}`);
    }
  }

  async saveSnapshot({
    issueKey,
    targetType,
    targetId,
    originalText,
    originalAdf = null,
    findings,
    nowMs = Date.now(),
    ttlDays = DEFAULT_TTL_DAYS,
  }) {
    return withKvLock(this.kv, async () => {
      const entryId = crypto.randomUUID();
      const key = await this._getOrCreateTenantKeyUnlocked();
      const iv = crypto.randomBytes(12);
      const aad = buildAad(entryId, issueKey, targetType, targetId);
      const cipher = crypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
      cipher.setAAD(aad);

      const envelope = JSON.stringify({
        __vmEnvelope: 1,
        text: originalText,
        adf: originalAdf ?? null,
      });
      const ciphertextBuf = Buffer.concat([cipher.update(envelope, "utf8"), cipher.final()]);
      const authTag = cipher.getAuthTag();
      const ciphertextB64 = ciphertextBuf.toString("base64");

      const createdAt = new Date(nowMs).toISOString();
      const expiresAtMs = nowMs + ttlDays * 24 * 60 * 60 * 1000;
      const expiresAt = new Date(expiresAtMs).toISOString();
      const ttlOpts = { ttl: { value: ttlDays, unit: "DAYS" } };

      let chunkCount = 0;
      let storedCiphertext = ciphertextB64;
      if (ciphertextB64.length > MAX_CIPHERTEXT_CHUNK_CHARS) {
        const chunks = [];
        for (let i = 0; i < ciphertextB64.length; i += MAX_CIPHERTEXT_CHUNK_CHARS) {
          chunks.push(ciphertextB64.slice(i, i + MAX_CIPHERTEXT_CHUNK_CHARS));
        }
        chunkCount = chunks.length;
        storedCiphertext = null;
        for (let i = 0; i < chunks.length; i += 1) {
          await this.kv.set(`${CHUNK_PREFIX}${entryId}:${i}`, chunks[i], ttlOpts);
        }
      }

      const ruleIds = [...new Set((findings || []).map((f) => f.ruleId))];
      const record = {
        entryId,
        issueKey,
        targetType, // "description" | "comment" | "attachment"
        targetId,
        createdAt,
        expiresAt,
        expiresAtMs,
        restoredAt: null,
        findingCount: (findings || []).length,
        ruleIds,
        iv: iv.toString("base64"),
        authTag: authTag.toString("base64"),
        ciphertext: storedCiphertext,
        chunkCount,
      };

      await this.kv.set(`${ENTRY_PREFIX}${entryId}`, record, ttlOpts);

      await this._appendIndexRowUnlocked({
        entryId,
        issueKey,
        targetType,
        targetId,
        createdAt,
        expiresAt,
        expiresAtMs,
        findingCount: record.findingCount,
        ruleIds,
        restoredAt: null,
      });

      return { entryId, createdAt, expiresAt };
    });
  }

  async peekEntryMeta(entryId) {
    assertValidEntryId(entryId);
    const record = await this.kv.get(`${ENTRY_PREFIX}${entryId}`);
    if (!record) return null;
    return {
      entryId: record.entryId,
      issueKey: record.issueKey,
      targetType: record.targetType,
      targetId: record.targetId,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
      expiresAtMs: record.expiresAtMs,
      restoredAt: record.restoredAt,
      findingCount: record.findingCount,
      ruleIds: record.ruleIds,
    };
  }

  async restoreSnapshot(entryId, { nowMs = Date.now(), allowedTargetTypes = null, markRestored = true } = {}) {
    assertValidEntryId(entryId);
    return withKvLock(this.kv, async () => {
      const record = await this.kv.get(`${ENTRY_PREFIX}${entryId}`);
      if (!record) {
        throw new Error(`Vault entry not found: ${entryId}`);
      }
      if (nowMs > record.expiresAtMs) {
        await this.kv.delete(`${ENTRY_PREFIX}${entryId}`);
        await this._deleteChunksUnlocked(entryId, record.chunkCount);
        await this._removeIndexRowUnlocked(entryId);
        throw new Error(`Vault entry expired after 30 days: ${entryId}`);
      }
      if (Array.isArray(allowedTargetTypes) && !allowedTargetTypes.includes(record.targetType)) {
        throw new Error(`Unsupported restore targetType: ${record.targetType}`);
      }

      let ciphertextB64 = record.ciphertext;
      if (record.chunkCount > 0) {
        const parts = [];
        for (let i = 0; i < record.chunkCount; i += 1) {
          const chunk = await this.kv.get(`${CHUNK_PREFIX}${entryId}:${i}`);
          if (typeof chunk !== "string") {
            throw new Error(`Vault entry chunk missing: ${entryId}:${i}`);
          }
          parts.push(chunk);
        }
        ciphertextB64 = parts.join("");
      }

      const key = await this._getOrCreateTenantKeyUnlocked();
      const ivBuf = Buffer.from(record.iv, "base64");
      const tagBuf = Buffer.from(record.authTag, "base64");
      if (ivBuf.length !== 12) {
        throw new Error("Invalid vault IV length");
      }
      if (tagBuf.length !== 16) {
        throw new Error("Invalid vault authTag length");
      }

      const aad = buildAad(entryId, record.issueKey, record.targetType, record.targetId);
      const decipher = crypto.createDecipheriv("aes-256-gcm", key, ivBuf, { authTagLength: 16 });
      decipher.setAAD(aad);
      decipher.setAuthTag(tagBuf);
      const rawPlaintext = Buffer.concat([
        decipher.update(Buffer.from(ciphertextB64, "base64")),
        decipher.final(),
      ]).toString("utf8");

      let originalText = rawPlaintext;
      let originalAdf = null;
      try {
        const parsed = JSON.parse(rawPlaintext);
        if (parsed && parsed.__vmEnvelope === 1) {
          originalText = parsed.text;
          originalAdf = parsed.adf ?? null;
        }
      } catch {
        // Legacy plain UTF-8 snapshot fallback
      }

      let restoredAt = record.restoredAt || null;
      if (markRestored) {
        restoredAt = new Date(nowMs).toISOString();
        record.restoredAt = restoredAt;
        const remainingDays = Math.max(1, Math.ceil((record.expiresAtMs - nowMs) / (24 * 60 * 60 * 1000)));
        await this.kv.set(`${ENTRY_PREFIX}${entryId}`, record, {
          ttl: { value: remainingDays, unit: "DAYS" },
        });
        await this._updateIndexRowUnlocked(entryId, { restoredAt });
      }

      return {
        entryId,
        issueKey: record.issueKey,
        targetType: record.targetType,
        targetId: record.targetId,
        originalText,
        originalAdf,
        restoredAt,
      };
    });
  }

  async markSnapshotRestored(entryId, { nowMs = Date.now() } = {}) {
    assertValidEntryId(entryId);
    return withKvLock(this.kv, async () => {
      const record = await this.kv.get(`${ENTRY_PREFIX}${entryId}`);
      if (!record) {
        throw new Error(`Vault entry not found: ${entryId}`);
      }
      const restoredAt = new Date(nowMs).toISOString();
      record.restoredAt = restoredAt;
      const remainingDays = Math.max(1, Math.ceil((record.expiresAtMs - nowMs) / (24 * 60 * 60 * 1000)));
      await this.kv.set(`${ENTRY_PREFIX}${entryId}`, record, {
        ttl: { value: remainingDays, unit: "DAYS" },
      });
      await this._updateIndexRowUnlocked(entryId, { restoredAt });
      return { entryId, restoredAt };
    });
  }

  async purgeSnapshot(entryId) {
    assertValidEntryId(entryId);
    return withKvLock(this.kv, async () => {
      const record = await this.kv.get(`${ENTRY_PREFIX}${entryId}`);
      await this.kv.delete(`${ENTRY_PREFIX}${entryId}`);
      await this._deleteChunksUnlocked(entryId, record?.chunkCount || 0);
      await this._removeIndexRowUnlocked(entryId);
      return { entryId, purged: true };
    });
  }

  async listEntries({ nowMs = Date.now() } = {}) {
    const rows = [];
    const page0 = (await this.kv.get(INDEX_STORAGE_ID)) || [];
    rows.push(...page0);

    const meta = (await this.kv.get(INDEX_META_ID)) || { overflowPages: 0 };
    for (let p = meta.overflowPages || 0; p >= 1; p -= 1) {
      const page = (await this.kv.get(`${INDEX_PAGE_PREFIX}${p}`)) || [];
      rows.push(...page);
    }

    return rows.filter((row) => !(row.expiresAtMs && nowMs > row.expiresAtMs));
  }
}
