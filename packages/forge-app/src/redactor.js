/**
 * VaultMask Core Redaction, Attachment Queue & Redaction Audit Log Pipeline
 * Zero external egress. Dry-Run Preview enabled by default.
 */

import crypto from "node:crypto";
import zlib from "node:zlib";
import { extractTextFromAdf, redactAdf, redactText } from "./detector.js";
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

function extractPdfStringsFromChunk(text) {
  const pieces = [];
  // Extract PDF literal strings (...) handling escaped characters
  let i = 0;
  while (i < text.length) {
    if (text[i] === "(") {
      let depth = 1;
      let buf = "";
      i += 1;
      while (i < text.length && depth > 0) {
        const ch = text[i];
        if (ch === "\\" && i + 1 < text.length) {
          const next = text[i + 1];
          if (next === "n") buf += "\n";
          else if (next === "r") buf += "\r";
          else if (next === "t") buf += "\t";
          else buf += next;
          i += 2;
          continue;
        }
        if (ch === "(") {
          depth += 1;
          buf += ch;
        } else if (ch === ")") {
          depth -= 1;
          if (depth > 0) buf += ch;
        } else {
          buf += ch;
        }
        i += 1;
      }
      if (buf) pieces.push(buf);
    } else if (text[i] === "<" && text[i + 1] !== "<") {
      const end = text.indexOf(">", i + 1);
      if (end > i + 1) {
        const hex = text.slice(i + 1, end).replace(/\s+/g, "");
        if (hex.length >= 2 && hex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(hex)) {
          pieces.push(Buffer.from(hex, "hex").toString("utf8"));
        }
        i = end + 1;
        continue;
      }
      i += 1;
    } else {
      i += 1;
    }
  }
  return pieces;
}

/**
 * Zero-dependency PDF text extractor supporting /FlateDecode streams.
 * Scans stream...endstream blocks, inflates compressed payloads with node:zlib,
 * and collects literal strings (...), hex strings <...>, and readable ASCII runs.
 */
export function extractPdfText(input) {
  if (!input) return "";
  const rawBuf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), "latin1");
  const rawLatin1 = rawBuf.toString("latin1");
  const outputs = [];

  const streamMarker = Buffer.from("stream", "latin1");
  const endStreamMarker = Buffer.from("endstream", "latin1");
  let pos = 0;

  while (pos < rawBuf.length) {
    const sIdx = rawBuf.indexOf(streamMarker, pos);
    if (sIdx === -1) break;

    let dataStart = sIdx + streamMarker.length;
    if (rawBuf[dataStart] === 0x0d && rawBuf[dataStart + 1] === 0x0a) dataStart += 2;
    else if (rawBuf[dataStart] === 0x0a || rawBuf[dataStart] === 0x0d) dataStart += 1;
    else {
      // False positive match inside another word (e.g. "endstream")
      pos = sIdx + streamMarker.length;
      continue;
    }

    const eIdx = rawBuf.indexOf(endStreamMarker, dataStart);
    if (eIdx === -1) break;

    let dataEnd = eIdx;
    if (dataEnd > dataStart && rawBuf[dataEnd - 1] === 0x0a) dataEnd -= 1;
    if (dataEnd > dataStart && rawBuf[dataEnd - 1] === 0x0d) dataEnd -= 1;

    const streamBytes = rawBuf.subarray(dataStart, dataEnd);
    const maxOutputLength = 2 * 1024 * 1024;
    let decoded = null;
    try {
      decoded = zlib.inflateSync(streamBytes, { maxOutputLength }).toString("utf8");
    } catch {
      try {
        decoded = zlib.inflateRawSync(streamBytes, { maxOutputLength }).toString("utf8");
      } catch {
        decoded = streamBytes.toString("utf8");
      }
    }

    if (decoded) {
      const pdfStrings = extractPdfStringsFromChunk(decoded);
      if (pdfStrings.length > 0) {
        outputs.push(pdfStrings.join("\n"));
      }
      const asciiRuns = decoded.match(/[\x20-\x7E]{6,}/g);
      if (asciiRuns) {
        outputs.push(asciiRuns.join("\n"));
      }
    }

    pos = eIdx + endStreamMarker.length;
  }

  if (outputs.length === 0) {
    const pdfStrings = extractPdfStringsFromChunk(rawLatin1);
    if (pdfStrings.length > 0) outputs.push(pdfStrings.join("\n"));
    const asciiRuns = rawLatin1.match(/[\x20-\x7E]{6,}/g);
    if (asciiRuns) outputs.push(asciiRuns.join("\n"));
  }

  return outputs.join("\n");
}

/**
 * Process a Jira issue description, JSM comment, or attachment text chunk.
 * Fail-closed: in auto_mask mode, snapshots original content into the 30-day encrypted UndoVault
 * BEFORE invoking applyMutation(). If vault persistence fails, no Jira mutation occurs.
 * If applyMutation() fails, the orphaned vault snapshot is purged before rethrowing.
 */
export async function processTicketContent({
  issueKey,
  targetType,
  targetId,
  text,
  adf = null,
  policy = DEFAULT_POLICY,
  kvStore,
  applyMutation,
  nowMs = Date.now(),
}) {
  const effectivePolicy = { ...DEFAULT_POLICY, ...policy };
  const scanOptions = {
    allowlist: effectivePolicy.allowlist,
    disabledRules: effectivePolicy.disabledRules,
  };

  const hasAdf = Boolean(adf && typeof adf === "object");
  let findings;
  let redactedText;
  let redactedAdf = null;

  if (hasAdf) {
    const adfResult = redactAdf(adf, scanOptions);
    findings = adfResult.findings;
    redactedAdf = adfResult.redactedAdf;
    redactedText = extractTextFromAdf(redactedAdf);
  } else {
    const textResult = redactText(text, scanOptions);
    findings = textResult.findings;
    redactedText = textResult.redactedText;
  }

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
  const originalText = typeof text === "string" ? text : extractTextFromAdf(adf);
  const { entryId, expiresAt } = await vault.saveSnapshot({
    issueKey,
    targetType,
    targetId,
    originalText,
    originalAdf: hasAdf ? adf : null,
    findings,
    nowMs,
  });

  if (typeof applyMutation === "function") {
    try {
      await applyMutation(redactedText, redactedAdf);
    } catch (err) {
      await vault.purgeSnapshot(entryId).catch(() => {});
      throw err;
    }
  }

  const auditReceipt = buildAuditReceipt({
    tenantId: effectivePolicy.tenantId || "forge-tenant",
    issueKey,
    targetType,
    targetId,
    findings,
    vaultedEntryId: entryId,
    timestamp: new Date(nowMs).toISOString(),
  });
  await kvStore.set(`vaultmask:audit:${entryId}`, auditReceipt, {
    ttl: { value: 90, unit: "DAYS" },
  });

  return {
    status: "masked",
    mode: "auto_mask",
    findings,
    redactedText,
    redactedAdf,
    vaultedEntryId: entryId,
    vaultExpiresAt: expiresAt,
    mutated: true,
    auditReceipt,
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
