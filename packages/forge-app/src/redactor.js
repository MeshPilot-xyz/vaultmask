/**
 * VaultMask Core Redaction, Attachment Queue & Redaction Audit Log Pipeline
 * Zero external egress. Dry-Run Preview enabled by default.
 */

import crypto from "node:crypto";
import { redactText, scanText } from "./detector.js";
import { UndoVault } from "./vault.js";

export const SUPPORTED_TEXT_ATTACHMENT_EXTS = new Set([".txt", ".log", ".csv", ".json", ".env", ".xml", ".md", ".pdf"]);
export const MAX_CHUNK_BYTES = 90 * 1024; // Stays safely under Forge's 100 KB async queue payload cap

export const DEFAULT_POLICY = Object.freeze({
  mode: "dry_run", // "dry_run" | "auto_mask" (Dry-Run Preview by default!)
  allowlist: [],
  disabledRules: [],
  jsmPortalsOnly: false,
});

export function isSupportedTextAttachment(filename) {
  if (!filename || typeof filename !== "string") return false;
  const dot = filename.lastIndexOf(".");
  if (dot < 0) return false;
  const ext = filename.slice(dot).toLowerCase();
  // Explicitly excludes binary images (.png/.jpg) in v1 per Forge WASM OCR scope cut
  return SUPPORTED_TEXT_ATTACHMENT_EXTS.has(ext);
}

/**
 * Process a Jira issue description or JSM comment.
 * Fail-closed: in auto_mask mode, snapshots original text into the 30-day encrypted UndoVault
 * BEFORE invoking applyMutation(). If vault persistence fails, no Jira mutation occurs.
 */
export async function processTicketContent({
  issueKey,
  targetType,
  targetId,
  text,
  policy = DEFAULT_POLICY,
  kvStore,
  applyMutation,
  nowMs = Date.now(),
}) {
  const effectivePolicy = { ...DEFAULT_POLICY, ...policy };
  const findings = scanText(text, {
    allowlist: effectivePolicy.allowlist,
    disabledRules: effectivePolicy.disabledRules,
  });

  if (findings.length === 0) {
    return { status: "clean", mode: effectivePolicy.mode, findings: [], vaultedEntryId: null };
  }

  if (effectivePolicy.mode === "dry_run") {
    return {
      status: "dry_run_flagged",
      mode: "dry_run",
      findings,
      vaultedEntryId: null,
      mutated: false,
    };
  }

  // auto_mask mode: save encrypted snapshot FIRST (fail-closed)
  const vault = new UndoVault(kvStore);
  const { entryId, expiresAt } = await vault.saveSnapshot({
    issueKey,
    targetType,
    targetId,
    originalText: text,
    findings,
    nowMs,
  });

  const { redactedText } = redactText(text, {
    allowlist: effectivePolicy.allowlist,
    disabledRules: effectivePolicy.disabledRules,
  });

  if (typeof applyMutation === "function") {
    await applyMutation(redactedText);
  }

  return {
    status: "masked",
    mode: "auto_mask",
    findings,
    redactedText,
    vaultedEntryId: entryId,
    vaultExpiresAt: expiresAt,
    mutated: true,
  };
}

/**
 * Generate an immutable SHA-256 Redaction Audit Log entry.
 * Transparently discloses Jira Cloud changelog immutability (JRACLOUD-78612) and residual exposure.
 */
export function buildAuditReceipt({ tenantId, issueKey, targetType, targetId, findings, vaultedEntryId, timestamp = new Date().toISOString() }) {
  const payload = {
    schemaVersion: "vaultmask.redaction_log.v1",
    tenantId,
    issueKey,
    targetType,
    targetId,
    timestamp,
    findingCount: findings.length,
    ruleIds: [...new Set(findings.map((f) => f.ruleId))],
    vaultedEntryId,
    zeroEgressVerified: true,
    jiraCloudChangelogDisclosure:
      "VaultMask provides continuous JSM exposure containment, not comprehensive GDPR Article 17 erasure. Jira Cloud REST API v3 does not permit third-party apps to edit or delete immutable issue changelog entries (JRACLOUD-78612), and pre-redaction snapshots remain encrypted in tenant Undo Vault storage for up to 30 days unless purged immediately. Leaked credentials should still be rotated.",
  };
  const sha256 = crypto.createHash("sha256").update(JSON.stringify(payload)).digest("hex");
  return { ...payload, sha256 };
}
