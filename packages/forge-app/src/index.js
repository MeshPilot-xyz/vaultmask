/**
 * VaultMask Forge Entrypoint (Runs on Atlassian — Zero External Egress)
 * Wires Forge triggers, async attachment chunk consumer, and Admin UI resolvers.
 */

import crypto from "node:crypto";
import ResolverPkg from "@forge/resolver";
import { asApp, asUser, route } from "@forge/api";
import { Queue } from "@forge/events";
import { kvs } from "@forge/kvs";
import {
  processTicketContent,
  isSupportedTextAttachment,
  buildAuditReceipt,
  extractPdfText,
  MAX_CHUNK_BYTES,
  DEFAULT_POLICY,
} from "./redactor.js";
import { UndoVault } from "./vault.js";
import { extractTextFromAdf } from "./detector.js";

const Resolver = typeof ResolverPkg === "function" ? ResolverPkg : ResolverPkg.default;

const POLICY_KEY = "vaultmask:policy:v1";
const DEDUP_EVENT_PREFIX = "vaultmask:dedup:evt:";
const RESTORED_HASH_PREFIX = "vaultmask:restored:";
const ATT_TAIL_PREFIX = "vaultmask:att-tail:";
const ATT_QUEUED_PREFIX = "vaultmask:att-queued:";
const ATT_TAIL_OVERLAP_CHARS = 512;

function sha256(str) {
  return crypto.createHash("sha256").update(String(str || ""), "utf8").digest("hex");
}

export async function ensureJiraOk(resp, actionLabel) {
  if (!resp || !resp.ok) {
    const status = resp ? resp.status : "unknown";
    throw new Error(`Jira API ${actionLabel} failed (HTTP ${status})`);
  }
  return resp;
}

async function assertJiraAdmin(context) {
  const accountId = context?.accountId || context?.principalId;
  if (!accountId) {
    throw new Error("Forbidden: missing caller identity");
  }
  const resp = await asUser().requestJira(
    route`/rest/api/3/mypermissions?permissions=ADMINISTER`,
    { headers: { Accept: "application/json" } },
  );
  await ensureJiraOk(resp, "GET mypermissions");
  const data = await resp.json();
  if (data?.permissions?.ADMINISTER?.havePermission !== true) {
    throw new Error("Forbidden: Jira administrator permission required");
  }
  return accountId;
}

function buildAdfParagraph(text) {
  const lines = String(text || "").split(/\r?\n/);
  return {
    type: "doc",
    version: 1,
    content: lines.map((line) => ({
      type: "paragraph",
      content: line ? [{ type: "text", text: line }] : [],
    })),
  };
}

async function enqueueInlineAttachments(issueKey, attachments) {
  if (!Array.isArray(attachments) || attachments.length === 0) return;
  const queue = new Queue({ key: "vaultmask-attachment-scan" });
  const chunkChars = Math.max(1024, Math.floor(MAX_CHUNK_BYTES / 2));

  for (const att of attachments) {
    if (!att || !att.id || !isSupportedTextAttachment(att.filename)) continue;
    const inlineText =
      typeof att.inlineText === "string"
        ? att.inlineText
        : typeof att.text === "string"
          ? att.text
          : typeof att.content === "string" && !/^https?:\/\//i.test(att.content)
            ? att.content
            : null;
    if (!inlineText) continue;

    const dedupKey = `${ATT_QUEUED_PREFIX}${issueKey}:${att.id}`;
    if (await kvs.get(dedupKey)) continue;

    const chunks = [];
    for (let i = 0; i < inlineText.length; i += chunkChars) {
      chunks.push(inlineText.slice(i, i + chunkChars));
    }
    const events = chunks.map((textChunk, chunkIndex) => ({
      body: {
        issueKey,
        attachmentId: String(att.id),
        filename: att.filename,
        chunkIndex,
        totalChunks: chunks.length,
        textChunk,
      },
    }));
    await queue.push(events);
    await kvs.set(dedupKey, { queuedAt: new Date().toISOString() }, { ttl: { value: 1, unit: "DAYS" } });
  }
}

export async function onIssueEvent(event) {
  if (event?.selfGenerated) {
    console.log("VaultMask: skipping selfGenerated issue event");
    return { status: "skipped_self_generated" };
  }
  const issueKey = event?.issue?.key;
  if (!issueKey) return;

  const eventId = event?.eventId;
  if (eventId && (await kvs.get(`${DEDUP_EVENT_PREFIX}${eventId}`))) {
    return { status: "skipped_duplicate_event" };
  }

  const policy = (await kvs.get(POLICY_KEY)) || DEFAULT_POLICY;
  let rawDescription = event?.issue?.fields?.description;
  if (!rawDescription) {
    const resp = await asApp().requestJira(route`/rest/api/3/issue/${issueKey}?fields=description`, {
      headers: { Accept: "application/json" },
    });
    await ensureJiraOk(resp, `GET issue ${issueKey}`);
    const issueData = await resp.json();
    rawDescription = issueData?.fields?.description;
  }

  if (Array.isArray(event?.issue?.fields?.attachment)) {
    await enqueueInlineAttachments(issueKey, event.issue.fields.attachment);
  }

  const descriptionText = extractTextFromAdf(rawDescription);
  if (!descriptionText) return;

  const restoredHash = await kvs.get(`${RESTORED_HASH_PREFIX}${issueKey}:description:${issueKey}`);
  if (restoredHash && restoredHash === sha256(descriptionText)) {
    return { status: "skipped_admin_restored" };
  }

  const adfInput = rawDescription && typeof rawDescription === "object" ? rawDescription : null;
  const result = await processTicketContent({
    issueKey,
    targetType: "description",
    targetId: issueKey,
    text: descriptionText,
    adf: adfInput,
    policy,
    kvStore: kvs,
    applyMutation: async (redactedText, redactedAdf) => {
      const resp = await asApp().requestJira(route`/rest/api/3/issue/${issueKey}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fields: {
            description: redactedAdf || buildAdfParagraph(redactedText),
          },
        }),
      });
      await ensureJiraOk(resp, `PUT issue ${issueKey}`);
    },
  });

  if (eventId) {
    await kvs.set(`${DEDUP_EVENT_PREFIX}${eventId}`, { processedAt: new Date().toISOString() }, {
      ttl: { value: 1, unit: "DAYS" },
    });
  }

  console.log(JSON.stringify({ event: "onIssueEvent", issueKey, status: result.status, findings: result.findings?.length || 0 }));
  return result;
}

export async function onCommentEvent(event) {
  if (event?.selfGenerated) {
    console.log("VaultMask: skipping selfGenerated comment event");
    return { status: "skipped_self_generated" };
  }
  const issueKey = event?.issue?.key;
  const commentId = event?.comment?.id;
  if (!issueKey || !commentId) return;

  const eventId = event?.eventId;
  if (eventId && (await kvs.get(`${DEDUP_EVENT_PREFIX}${eventId}`))) {
    return { status: "skipped_duplicate_event" };
  }

  const policy = (await kvs.get(POLICY_KEY)) || DEFAULT_POLICY;
  let rawBody = event?.comment?.body;
  if (!rawBody) {
    const resp = await asApp().requestJira(route`/rest/api/3/issue/${issueKey}/comment/${commentId}`, {
      headers: { Accept: "application/json" },
    });
    await ensureJiraOk(resp, `GET comment ${issueKey}/${commentId}`);
    const commentData = await resp.json();
    rawBody = commentData?.body;
  }
  const commentText = extractTextFromAdf(rawBody);
  if (!commentText) return;

  const restoredHash = await kvs.get(`${RESTORED_HASH_PREFIX}${issueKey}:comment:${commentId}`);
  if (restoredHash && restoredHash === sha256(commentText)) {
    return { status: "skipped_admin_restored" };
  }

  const adfInput = rawBody && typeof rawBody === "object" ? rawBody : null;
  const result = await processTicketContent({
    issueKey,
    targetType: "comment",
    targetId: commentId,
    text: commentText,
    adf: adfInput,
    policy,
    kvStore: kvs,
    applyMutation: async (redactedText, redactedAdf) => {
      const resp = await asApp().requestJira(route`/rest/api/3/issue/${issueKey}/comment/${commentId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          body: redactedAdf || buildAdfParagraph(redactedText),
        }),
      });
      await ensureJiraOk(resp, `PUT comment ${issueKey}/${commentId}`);
    },
  });

  if (eventId) {
    await kvs.set(`${DEDUP_EVENT_PREFIX}${eventId}`, { processedAt: new Date().toISOString() }, {
      ttl: { value: 1, unit: "DAYS" },
    });
  }

  console.log(JSON.stringify({ event: "onCommentEvent", issueKey, commentId, status: result.status, findings: result.findings?.length || 0 }));
  return result;
}

export async function onAttachmentChunk(event) {
  const data = event?.body ?? event?.payload ?? {};
  const { issueKey, attachmentId, filename, textChunk, chunkIndex, totalChunks } = data;
  if (!isSupportedTextAttachment(filename)) {
    return { status: "skipped_unsupported_binary", filename };
  }

  let chunkText = textChunk || "";
  if (filename.toLowerCase().endsWith(".pdf")) {
    chunkText = extractPdfText(chunkText);
  }

  if (typeof chunkIndex === "number") {
    const baseTailKey = `${ATT_TAIL_PREFIX}${issueKey}:${attachmentId}:`;
    if (chunkIndex > 0) {
      const prevTail = await kvs.get(`${baseTailKey}${chunkIndex - 1}`);
      if (typeof prevTail === "string" && prevTail.length > 0) {
        chunkText = prevTail + chunkText;
      }
    }
    if (totalChunks == null || chunkIndex + 1 < totalChunks) {
      await kvs.set(
        `${baseTailKey}${chunkIndex}`,
        chunkText.slice(-ATT_TAIL_OVERLAP_CHARS),
        { ttl: { value: 1, unit: "HOURS" } },
      );
    }
  }

  const policy = (await kvs.get(POLICY_KEY)) || DEFAULT_POLICY;
  return processTicketContent({
    issueKey,
    targetType: "attachment",
    targetId: attachmentId,
    text: chunkText,
    policy,
    kvStore: kvs,
  });
}

const resolver = new Resolver();

resolver.define("getDashboard", async ({ context }) => {
  await assertJiraAdmin(context);
  const policy = (await kvs.get(POLICY_KEY)) || DEFAULT_POLICY;
  const vault = new UndoVault(kvs);
  const entries = await vault.listEntries();
  return { policy, entries };
});

resolver.define("setMode", async ({ payload, context }) => {
  await assertJiraAdmin(context);
  const mode = payload?.mode === "auto_mask" ? "auto_mask" : "dry_run";
  const current = (await kvs.get(POLICY_KEY)) || DEFAULT_POLICY;
  const next = { ...current, mode };
  await kvs.set(POLICY_KEY, next);
  return next;
});

resolver.define("restoreEntry", async ({ payload, context }) => {
  await assertJiraAdmin(context);
  const entryId = payload?.entryId;
  const vault = new UndoVault(kvs);
  const meta = await vault.peekEntryMeta(entryId);
  if (!meta) {
    throw new Error(`Vault entry not found: ${entryId}`);
  }
  if (meta.targetType === "attachment") {
    throw new Error("Unsupported restore targetType: attachment");
  }

  const restored = await vault.restoreSnapshot(entryId, {
    allowedTargetTypes: ["description", "comment"],
    markRestored: false,
  });
  const restoreBody = restored.originalAdf || buildAdfParagraph(restored.originalText);

  if (restored.targetType === "comment") {
    const resp = await asUser().requestJira(route`/rest/api/3/issue/${restored.issueKey}/comment/${restored.targetId}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        body: restoreBody,
      }),
    });
    await ensureJiraOk(resp, `restore comment ${restored.issueKey}/${restored.targetId}`);
  } else if (restored.targetType === "description") {
    const resp = await asUser().requestJira(route`/rest/api/3/issue/${restored.issueKey}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fields: {
          description: restoreBody,
        },
      }),
    });
    await ensureJiraOk(resp, `restore issue ${restored.issueKey}`);
  }

  await vault.markSnapshotRestored(entryId);
  const suppressionHash = sha256(extractTextFromAdf(restored.originalAdf || restored.originalText));
  await kvs.set(
    `${RESTORED_HASH_PREFIX}${restored.issueKey}:${restored.targetType}:${restored.targetId}`,
    suppressionHash,
    { ttl: { value: 30, unit: "DAYS" } },
  );

  console.log(JSON.stringify({ event: "restoreEntry", issueKey: restored.issueKey, targetType: restored.targetType }));
  return { restored: true, issueKey: restored.issueKey, targetType: restored.targetType };
});

resolver.define("purgeEntry", async ({ payload, context }) => {
  await assertJiraAdmin(context);
  const entryId = payload?.entryId;
  const vault = new UndoVault(kvs);
  const res = await vault.purgeSnapshot(entryId);
  console.log(JSON.stringify({ event: "purgeEntry", purged: Boolean(res?.purged) }));
  return res;
});

export const adminResolver = resolver.getDefinitions();
export { UndoVault, buildAuditReceipt };
