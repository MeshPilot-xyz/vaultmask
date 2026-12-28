/**
 * VaultMask Forge Entrypoint (Runs on Atlassian — Zero External Egress)
 * Wires Forge triggers, async attachment chunk consumer, and Admin UI resolvers.
 */

import ResolverPkg from "@forge/resolver";
import { asApp, route } from "@forge/api";
import { kvs } from "@forge/kvs";

const Resolver = typeof ResolverPkg === "function" ? ResolverPkg : ResolverPkg.default;
import { processTicketContent, isSupportedTextAttachment, buildAuditReceipt, DEFAULT_POLICY } from "./redactor.js";
import { UndoVault } from "./vault.js";
import { extractTextFromAdf } from "./detector.js";

const POLICY_KEY = "vaultmask:policy:v1";

async function ensureJiraOk(resp, actionLabel) {
  if (!resp || !resp.ok) {
    const status = resp ? resp.status : "unknown";
    const body = resp && typeof resp.text === "function" ? await resp.text() : "";
    throw new Error(`Jira API ${actionLabel} failed (HTTP ${status}): ${body.slice(0, 200)}`);
  }
  return resp;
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

export async function onIssueEvent(event) {
  if (event?.selfGenerated) {
    console.log("VaultMask: skipping selfGenerated issue event");
    return { status: "skipped_self_generated" };
  }
  const issueKey = event?.issue?.key;
  if (!issueKey) return;

  const policy = (await kvs.get(POLICY_KEY)) || DEFAULT_POLICY;
  let rawDescription = event?.issue?.fields?.description;
  if (!rawDescription) {
    const resp = await asApp().requestJira(route`/rest/api/3/issue/${issueKey}?fields=description`, {
      headers: { Accept: "application/json" },
    });
    if (resp.ok) {
      const issueData = await resp.json();
      rawDescription = issueData?.fields?.description;
    }
  }
  const descriptionText = extractTextFromAdf(rawDescription);
  if (!descriptionText) return;

  const result = await processTicketContent({
    issueKey,
    targetType: "description",
    targetId: issueKey,
    text: descriptionText,
    policy,
    kvStore: kvs,
    applyMutation: async (redactedText) => {
      const resp = await asApp().requestJira(route`/rest/api/3/issue/${issueKey}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fields: {
            description: buildAdfParagraph(redactedText),
          },
        }),
      });
      await ensureJiraOk(resp, `PUT issue ${issueKey}`);
    },
  });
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

  const policy = (await kvs.get(POLICY_KEY)) || DEFAULT_POLICY;
  let rawBody = event?.comment?.body;
  if (!rawBody) {
    const resp = await asApp().requestJira(route`/rest/api/3/issue/${issueKey}/comment/${commentId}`, {
      headers: { Accept: "application/json" },
    });
    if (resp.ok) {
      const commentData = await resp.json();
      rawBody = commentData?.body;
    }
  }
  const commentText = extractTextFromAdf(rawBody);
  if (!commentText) return;

  const result = await processTicketContent({
    issueKey,
    targetType: "comment",
    targetId: commentId,
    text: commentText,
    policy,
    kvStore: kvs,
    applyMutation: async (redactedText) => {
      const resp = await asApp().requestJira(route`/rest/api/3/issue/${issueKey}/comment/${commentId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          body: buildAdfParagraph(redactedText),
        }),
      });
      await ensureJiraOk(resp, `PUT comment ${issueKey}/${commentId}`);
    },
  });
  console.log(JSON.stringify({ event: "onCommentEvent", issueKey, commentId, status: result.status, findings: result.findings?.length || 0 }));
  return result;
}

export async function onAttachmentChunk({ payload }) {
  const { issueKey, attachmentId, filename, textChunk } = payload || {};
  if (!isSupportedTextAttachment(filename)) {
    return { status: "skipped_unsupported_binary", filename };
  }
  const policy = (await kvs.get(POLICY_KEY)) || DEFAULT_POLICY;
  return processTicketContent({
    issueKey,
    targetType: "attachment",
    targetId: attachmentId,
    text: textChunk || "",
    policy: { ...policy, mode: "dry_run" },
    kvStore: kvs,
  });
}

const resolver = new Resolver();

resolver.define("getDashboard", async () => {
  const policy = (await kvs.get(POLICY_KEY)) || DEFAULT_POLICY;
  const vault = new UndoVault(kvs);
  const entries = await vault.listEntries();
  return { policy, entries };
});

resolver.define("setMode", async ({ payload }) => {
  const mode = payload?.mode === "auto_mask" ? "auto_mask" : "dry_run";
  const current = (await kvs.get(POLICY_KEY)) || DEFAULT_POLICY;
  const next = { ...current, mode };
  await kvs.set(POLICY_KEY, next);
  return next;
});

resolver.define("restoreEntry", async ({ payload }) => {
  const entryId = payload?.entryId;
  const vault = new UndoVault(kvs);
  const restored = await vault.restoreSnapshot(entryId);
  if (restored.targetType === "comment") {
    const resp = await asApp().requestJira(route`/rest/api/3/issue/${restored.issueKey}/comment/${restored.targetId}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        body: buildAdfParagraph(restored.originalText),
      }),
    });
    await ensureJiraOk(resp, `restore comment ${restored.issueKey}/${restored.targetId}`);
  } else if (restored.targetType === "description") {
    const resp = await asApp().requestJira(route`/rest/api/3/issue/${restored.issueKey}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fields: {
          description: buildAdfParagraph(restored.originalText),
        },
      }),
    });
    await ensureJiraOk(resp, `restore issue ${restored.issueKey}`);
  }
  console.log(JSON.stringify({ event: "restoreEntry", issueKey: restored.issueKey, targetType: restored.targetType }));
  return { restored: true, issueKey: restored.issueKey, targetType: restored.targetType };
});

resolver.define("purgeEntry", async ({ payload }) => {
  const entryId = payload?.entryId;
  const vault = new UndoVault(kvs);
  const res = await vault.purgeSnapshot(entryId);
  console.log(JSON.stringify({ event: "purgeEntry", entryId }));
  return res;
});

export const adminResolver = resolver.getDefinitions();
export { UndoVault, buildAuditReceipt };
