#!/usr/bin/env node
/**
 * jira-secret-check — Zero-Egress Local CLI Scanner by VaultMask (MeshPilot Pte. Ltd.)
 * Scans exported Jira JSON/text/log/CSV files OR read-only live Jira Cloud JQL results locally.
 * Zero data is ever sent to MeshPilot or any third-party AI API.
 */

import fs from "node:fs";
import path from "node:path";
import { extractTextFromAdf, scanText } from "./detector.js";

const SCAN_EXTENSIONS = new Set([".json", ".txt", ".log", ".csv", ".md", ".env", ".xml", ".yml", ".yaml"]);
const MAX_FILE_BYTES = 25 * 1024 * 1024;
const BINARY_PROBE_BYTES = 4096;

function printHelp() {
  console.log(`
jira-secret-check (by VaultMask — MeshPilot Pte. Ltd.)
Zero-egress local scanner for leaked API keys, passwords, credit cards & PII in Jira / JSM.

USAGE:
  npx jira-secret-check scan <file-or-dir> [--json] [--markdown] [--allow <regex>]
  npx jira-secret-check jql --url <https://your.atlassian.net> --email <email> --token <api-token> [--query "updated >= -30d"] [--max 100] [--json]

OPTIONS:
  --json            Output machine-readable JSON audit report (raw values are NEVER printed)
  --markdown        Output Markdown summary table for SOC 2 / GDPR review
  --allow <regex>   Repeatable regex pattern to ignore (e.g., internal order ID prefixes)
  --max <n>         Max Jira issues to fetch in read-only JQL mode (default: 100)
  -h, --help        Show this help message

PRIVACY GUARANTEE:
  100% local execution. Zero telemetry. Zero external LLM calls. Raw secrets are never printed.
`);
}

function parseArgs(argv) {
  const args = { command: null, target: null, json: false, markdown: false, allowlist: [], max: 100, query: "updated >= -30d" };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === "-h" || token === "--help") {
      args.help = true;
    } else if (token === "--json") {
      args.json = true;
    } else if (token === "--markdown") {
      args.markdown = true;
    } else if (token === "--allow" && argv[i + 1]) {
      args.allowlist.push(argv[++i]);
    } else if (token === "--url" && argv[i + 1]) {
      args.url = argv[++i].replace(/\/+$/, "");
    } else if (token === "--email" && argv[i + 1]) {
      args.email = argv[++i];
    } else if (token === "--token" && argv[i + 1]) {
      args.token = argv[++i];
    } else if (token === "--query" && argv[i + 1]) {
      args.query = argv[++i];
    } else if (token === "--max") {
      const rawMax = argv[i + 1];
      if (!rawMax || !/^[1-9]\d*$/.test(rawMax)) {
        throw new Error(`Invalid --max value: ${rawMax ?? "(missing)"}`);
      }
      const parsedMax = Number(rawMax);
      if (parsedMax < 1 || parsedMax > 10000) {
        throw new Error(`Invalid --max value: ${rawMax} (must be between 1 and 10000)`);
      }
      args.max = parsedMax;
      i += 1;
    } else if (!args.command) {
      args.command = token;
    } else if (!args.target) {
      args.target = token;
    }
  }
  return args;
}

function scanJiraIssueObject(issue, sourceLabel, options) {
  const key = issue.key || issue.id || sourceLabel;
  const fields = issue.fields || issue;
  const hits = [];

  const checkField = (fieldName, value) => {
    const text = extractTextFromAdf(value);
    if (!text) return;
    for (const f of scanText(text, options)) {
      hits.push({ source: `${key}:${fieldName}`, ...f });
    }
  };

  checkField("summary", fields.summary);
  checkField("description", fields.description);

  const comments = fields.comment?.comments || fields.comments || [];
  if (Array.isArray(comments)) {
    comments.forEach((c, idx) => checkField(`comment[${idx}]`, c.body ?? c));
  }
  return hits;
}

function collectFiles(targetPath) {
  const targetLstat = fs.lstatSync(targetPath);
  const rootReal = fs.realpathSync(targetPath);
  const rootStat = fs.statSync(rootReal);
  if (rootStat.isFile()) return [rootReal];
  if (!rootStat.isDirectory() && !targetLstat.isDirectory()) return [];

  const files = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const isEnvFile = entry.name === ".env" || entry.name.startsWith(".env.");
      if ((!isEnvFile && entry.name.startsWith(".")) || entry.name === "node_modules") continue;
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        let real;
        let st;
        try {
          real = fs.realpathSync(full);
          st = fs.statSync(real);
        } catch {
          continue;
        }
        if (real !== rootReal && !real.startsWith(rootReal + path.sep)) continue;
        if (!st.isFile()) continue;
        if (isEnvFile || SCAN_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
          files.push(real);
        }
        continue;
      }
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile() && (isEnvFile || SCAN_EXTENSIONS.has(path.extname(entry.name).toLowerCase()))) {
        files.push(full);
      }
    }
  };
  walk(rootReal);
  return files;
}

function isBinaryOrOversizedFile(file) {
  let st;
  try {
    st = fs.statSync(file);
  } catch {
    return true;
  }
  if (!st.isFile() || st.size > MAX_FILE_BYTES) return true;
  const probeLen = Math.min(BINARY_PROBE_BYTES, st.size);
  if (probeLen === 0) return false;
  const fd = fs.openSync(file, "r");
  try {
    const probe = Buffer.allocUnsafe(probeLen);
    const bytesRead = fs.readSync(fd, probe, 0, probeLen, 0);
    return probe.subarray(0, bytesRead).includes(0);
  } finally {
    fs.closeSync(fd);
  }
}

export function scanLocalPath(targetPath, options = {}) {
  const files = collectFiles(targetPath);
  const findings = [];
  let itemsScanned = 0;

  for (const file of files) {
    if (isBinaryOrOversizedFile(file)) continue;
    const content = fs.readFileSync(file, "utf8");
    const ext = path.extname(file).toLowerCase();
    const rel = path.relative(process.cwd(), file) || path.basename(file);

    if (ext === ".json") {
      try {
        const parsed = JSON.parse(content);
        const isSingleIssue =
          parsed &&
          typeof parsed === "object" &&
          ((parsed.fields && typeof parsed.fields === "object" && (typeof parsed.key === "string" || typeof parsed.id === "string")) ||
            (Array.isArray(parsed.comments) && typeof parsed.key === "string"));
        const issues = Array.isArray(parsed)
          ? parsed
          : parsed && Array.isArray(parsed.issues)
            ? parsed.issues
            : isSingleIssue
              ? [parsed]
              : null;
        if (issues) {
          for (const issue of issues) {
            itemsScanned += 1;
            findings.push(...scanJiraIssueObject(issue, rel, options));
          }
          continue;
        }
      } catch {
        // Fall through to raw text scanning if JSON is partial/NDJSON
      }
    }

    itemsScanned += 1;
    for (const f of scanText(content, options)) {
      findings.push({ source: rel, ...f });
    }
  }

  return { mode: "local", target: targetPath, filesScanned: files.length, itemsScanned, findings };
}

async function fetchWithRetry(url, init, { maxRetries = 3 } = {}) {
  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    const response = await fetch(url, init);
    if ((response.status === 429 || response.status === 503) && attempt < maxRetries) {
      const headerVal = response.headers.get("retry-after");
      let delaySec = headerVal !== null && headerVal !== "" ? Number(headerVal) : Number.NaN;
      if (!Number.isFinite(delaySec) || delaySec < 0) {
        delaySec = 0.2;
      }
      delaySec = Math.min(delaySec, 10);
      await new Promise((resolve) => setTimeout(resolve, Math.round(delaySec * 1000)));
      continue;
    }
    return response;
  }
}

async function fetchAllComments(baseUrl, issueKey, headers) {
  const allComments = [];
  let startAt = 0;
  const pageSize = 100;
  while (true) {
    const url = `${baseUrl}/rest/api/3/issue/${encodeURIComponent(issueKey)}/comment?startAt=${startAt}&maxResults=${pageSize}`;
    const response = await fetchWithRetry(url, {
      method: "GET",
      headers: {
        Authorization: headers.Authorization,
        Accept: "application/json",
      },
    });
    if (!response.ok) {
      throw new Error(`Jira API comment fetch returned HTTP ${response.status} for ${issueKey}: ${await response.text()}`);
    }
    const payload = await response.json();
    const comments = Array.isArray(payload.comments) ? payload.comments : [];
    allComments.push(...comments);
    const total = typeof payload.total === "number" ? payload.total : allComments.length;
    if (comments.length === 0 || allComments.length >= total) break;
    startAt = (typeof payload.startAt === "number" ? payload.startAt : startAt) + comments.length;
  }
  return allComments;
}

async function scanLiveJql(args) {
  if (!args.url || !args.email || !args.token) {
    throw new Error("jql mode requires --url, --email, and --token (read-only Jira Cloud API token).");
  }
  const auth = Buffer.from(`${args.email}:${args.token}`).toString("base64");
  const headers = {
    Authorization: `Basic ${auth}`,
    Accept: "application/json",
    "Content-Type": "application/json",
  };
  const endpoint = `${args.url}/rest/api/3/search/jql`;
  const allIssues = [];
  let nextPageToken;

  while (allIssues.length < args.max) {
    const remaining = args.max - allIssues.length;
    const bodyObj = {
      jql: args.query,
      maxResults: Math.min(100, remaining),
      fields: ["summary", "description", "comment"],
    };
    if (nextPageToken) bodyObj.nextPageToken = nextPageToken;

    const response = await fetchWithRetry(endpoint, {
      method: "POST",
      headers,
      body: JSON.stringify(bodyObj),
    });
    if (!response.ok) {
      throw new Error(`Jira API returned HTTP ${response.status}: ${await response.text()}`);
    }
    const payload = await response.json();
    const batch = Array.isArray(payload.issues) ? payload.issues : [];
    if (batch.length === 0) break;
    allIssues.push(...batch);
    if (payload.isLast === true || !payload.nextPageToken) break;
    nextPageToken = payload.nextPageToken;
  }

  const issues = allIssues.slice(0, args.max);
  const findings = [];
  for (const issue of issues) {
    const embeddedCount = issue.fields?.comment?.comments?.length || 0;
    const totalComments = issue.fields?.comment?.total || 0;
    if (issue.key && totalComments > embeddedCount) {
      const fullComments = await fetchAllComments(args.url, issue.key, headers);
      if (!issue.fields) issue.fields = {};
      if (!issue.fields.comment) issue.fields.comment = {};
      issue.fields.comment.comments = fullComments;
      issue.fields.comment.total = fullComments.length;
    }
    findings.push(...scanJiraIssueObject(issue, issue.key || "ISSUE", { allowlist: args.allowlist }));
  }
  return { mode: "jql", target: args.url, filesScanned: 0, itemsScanned: issues.length, findings };
}

function summarizeReport(report) {
  const byCategory = {};
  const byRule = {};
  for (const f of report.findings) {
    byCategory[f.category] = (byCategory[f.category] || 0) + 1;
    byRule[f.ruleId] = (byRule[f.ruleId] || 0) + 1;
  }
  return { ...report, totalFindings: report.findings.length, byCategory, byRule };
}

function renderHuman(summary) {
  console.log(`\nVaultMask — jira-secret-check (100% Local, Zero Egress)`);
  console.log(`Scanned: ${summary.itemsScanned} item(s) | Findings: ${summary.totalFindings}`);
  if (summary.totalFindings === 0) {
    console.log(`Status: CLEAN — no secrets or validated PII detected.\n`);
    return;
  }
  console.log("");
  for (const f of summary.findings) {
    console.log(`  [${f.severity}] ${f.label} (${f.ruleId}) @ ${f.source} -> ${f.maskedPreview}`);
  }
  console.log(`\nNext step:`);
  console.log(`  Want automatic real-time masking on Jira & JSM tickets + a 30-day encrypted Undo Vault`);
  console.log(`  with ZERO data leaving Atlassian ("Runs on Atlassian")?`);
  console.log(`  -> VaultMask for Jira & JSM (Free up to 10 users): https://meshpilot-xyz.github.io/vaultmask/\n`);
}

function renderMarkdown(summary) {
  const escapeCell = (val) => String(val ?? "").replace(/\|/g, "\\|");
  const lines = [
    `# Jira Secret & PII Audit Summary (jira-secret-check)`,
    ``,
    `- **Items Scanned:** ${summary.itemsScanned}`,
    `- **Total Findings:** ${summary.totalFindings}`,
    ``,
    `| Severity | Type | Location | Masked Preview |`,
    `|---|---|---|---|`,
    ...summary.findings.map(
      (f) => `| ${escapeCell(f.severity)} | ${escapeCell(f.label)} | \`${escapeCell(f.source)}\` | \`${escapeCell(f.maskedPreview)}\` |`,
    ),
  ];
  console.log(lines.join("\n"));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.command) {
    printHelp();
    process.exit(0);
  }

  let report;
  if (args.command === "scan") {
    if (!args.target) {
      console.error("Error: specify a file or directory to scan.");
      process.exit(2);
    }
    report = scanLocalPath(args.target, { allowlist: args.allowlist });
  } else if (args.command === "jql") {
    report = await scanLiveJql(args);
  } else {
    console.error(`Unknown command: ${args.command}`);
    printHelp();
    process.exit(2);
  }

  const summary = summarizeReport(report);
  if (args.json) {
    console.log(JSON.stringify(summary, null, 2));
  } else if (args.markdown) {
    renderMarkdown(summary);
  } else {
    renderHuman(summary);
  }

  process.exit(summary.totalFindings > 0 ? 1 : 0);
}

const isDirectRun = (() => {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(new URL(import.meta.url));
  } catch {
    return path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);
  }
})();
if (isDirectRun) {
  main().catch((err) => {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  });
}
