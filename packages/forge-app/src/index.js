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

export async function onIssueEvent(event) {
  const issueKey = event?.issue?.key;
  if (!issueKey) return;

  const policy = (await kvs.get(POLICY_KEY)) || DEFAULT_POLICY;
  const descriptionText = extractTextFromAdf(event?.issue?.fields?.description);
  if (!descriptionText) return;

  return processTicketContent({
    issueKey,
    targetType: "description",
    targetId: issueKey,
    text: descriptionText,
    policy,
    kvStore: kvs,
    applyMutation: async (redactedText) => {
      await asApp().requestJira(route`/rest/api/3/issue/${issueKey}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fields: {
            description: {
              type: "doc",
              version: 1,
              content: [{ type: "paragraph", content: [{ type: "text", text: redactedText }] }],
            },
          },
        }),
      });
    },
  });
}

export async function onCommentEvent(event) {
  const issueKey = event?.issue?.key;
  const commentId = event?.comment?.id;
  if (!issueKey || !commentId) return;

  const policy = (await kvs.get(POLICY_KEY)) || DEFAULT_POLICY;
  const commentText = extractTextFromAdf(event?.comment?.body);
  if (!commentText) return;

  return processTicketContent({
    issueKey,
    targetType: "comment",
    targetId: commentId,
    text: commentText,
    policy,
    kvStore: kvs,
    applyMutation: async (redactedText) => {
      await asApp().requestJira(route`/rest/api/3/issue/${issueKey}/comment/${commentId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          body: {
            type: "doc",
            version: 1,
            content: [{ type: "paragraph", content: [{ type: "text", text: redactedText }] }],
          },
        }),
      });
    },
  });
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
    await asApp().requestJira(route`/rest/api/3/issue/${restored.issueKey}/comment/${restored.targetId}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        body: {
          type: "doc",
          version: 1,
          content: [{ type: "paragraph", content: [{ type: "text", text: restored.originalText }] }],
        },
      }),
    });
  } else if (restored.targetType === "description") {
    await asApp().requestJira(route`/rest/api/3/issue/${restored.issueKey}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fields: {
          description: {
            type: "doc",
            version: 1,
            content: [{ type: "paragraph", content: [{ type: "text", text: restored.originalText }] }],
          },
        },
      }),
    });
  }
  return { restored: true, issueKey: restored.issueKey, targetType: restored.targetType };
});

export const adminResolver = resolver.getDefinitions();
export { UndoVault, buildAuditReceipt };
