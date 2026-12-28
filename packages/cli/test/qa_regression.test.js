/**
 * Pre-Launch QA Failing Regression Tests — jira-secret-check CLI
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
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { scanLocalPath } from "../src/cli.js";
import { extractTextFromAdf, scanText } from "../src/detector.js";

const execFileAsync = promisify(execFile);
const CLI_PATH = path.resolve(new URL("../src/cli.js", import.meta.url).pathname);

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vaultmask-cli-qa-"));
  return Promise.resolve()
    .then(() => fn(dir))
    .finally(() => fs.rmSync(dir, { recursive: true, force: true }));
}

function startMockServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      encoding: "utf8",
      timeout: 10000,
    });
    return { exitCode: 0, stdout, stderr };
  } catch (err) {
    return {
      exitCode: err.code ?? err.status ?? -1,
      stdout: err.stdout || "",
      stderr: err.stderr || "",
    };
  }
}

// ============================================================================
// Filesystem & Symlink edge cases
// ============================================================================

test("[E1] scanLocalPath skips broken symlinks instead of crashing with ENOENT", () =>
  withTempDir((dir) => {
    fs.writeFileSync(path.join(dir, "ok.txt"), "hello world");
    fs.writeFileSync(path.join(dir, "secret.txt"), "AKIAIOSFODNN7EXAMPLE");
    fs.symlinkSync(path.join(dir, "does-not-exist.log"), path.join(dir, "broken.log"));

    const report = scanLocalPath(dir);
    assert.ok(
      report.findings.some((f) => f.ruleId === "aws_access_key"),
      "Should skip broken symlink and still scan secret.txt",
    );
  }));

test("[E2] scanLocalPath skips symlinks to directories named with a scan extension instead of crashing with EISDIR", () =>
  withTempDir((dir) => {
    const sub = path.join(dir, "subdir");
    fs.mkdirSync(sub);
    fs.writeFileSync(path.join(dir, "secret.txt"), "AKIAIOSFODNN7EXAMPLE");
    fs.symlinkSync(sub, path.join(dir, "dir-link.log"));

    const report = scanLocalPath(dir);
    assert.ok(
      report.findings.some((f) => f.ruleId === "aws_access_key"),
      "Should not crash with EISDIR when symlink with .log extension points to a directory",
    );
  }));

test("[E3] scanLocalPath does not follow symlinks escaping the target root directory", () =>
  withTempDir((root) => {
    const targetDir = path.join(root, "target");
    const outsideDir = path.join(root, "outside");
    fs.mkdirSync(targetDir);
    fs.mkdirSync(outsideDir);
    const outsideFile = path.join(outsideDir, "outside-secret.txt");
    fs.writeFileSync(outsideFile, "AKIAIOSFODNN7EXAMPLE");
    fs.symlinkSync(outsideFile, path.join(targetDir, "escape.txt"));

    const report = scanLocalPath(targetDir);
    assert.equal(
      report.findings.length,
      0,
      `Must not follow symlink escaping target root; got findings: ${JSON.stringify(report.findings)}`,
    );
  }));

test("[E4] scanLocalPath scans .env dotfiles inside a target directory", () =>
  withTempDir((dir) => {
    fs.writeFileSync(path.join(dir, ".env"), "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n");

    const report = scanLocalPath(dir);
    assert.ok(
      report.findings.some((f) => f.ruleId === "aws_access_key"),
      `Expected .env file to be scanned (SCAN_EXTENSIONS includes '.env'); filesScanned=${report.filesScanned}`,
    );
  }));

test("[E5] scanLocalPath scans all keys of non-issue JSON objects that happen to have a 'description' key", () =>
  withTempDir((dir) => {
    const configPath = path.join(dir, "service-config.json");
    fs.writeFileSync(
      configPath,
      JSON.stringify({
        description: "Production billing service configuration",
        aws_key: "AKIAIOSFODNN7EXAMPLE",
      }),
    );

    const report = scanLocalPath(configPath);
    assert.ok(
      report.findings.some((f) => f.ruleId === "aws_access_key"),
      "JSON config file with a 'description' key must not drop sibling keys like aws_key",
    );
  }));

// ============================================================================
// Live JQL REST API pagination, rate limits, argument validation
// ============================================================================

test("[E6] jql mode paginates with nextPageToken until isLast is true or --max is reached", async () => {
  const seenTokens = [];
  const server = await startMockServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      assert.equal(req.method, "POST");
      assert.equal(req.url, "/rest/api/3/search/jql");
      const parsed = JSON.parse(body || "{}");
      seenTokens.push(parsed.nextPageToken || null);

      res.writeHead(200, { "content-type": "application/json" });
      if (!parsed.nextPageToken) {
        res.end(
          JSON.stringify({
            issues: [{ key: "SUP-1", fields: { summary: "Clean issue", description: null, comment: { comments: [] } } }],
            isLast: false,
            nextPageToken: "cursor-page-2",
          }),
        );
      } else {
        res.end(
          JSON.stringify({
            issues: [
              {
                key: "SUP-2",
                fields: {
                  summary: "Leaked key AKIAIOSFODNN7EXAMPLE",
                  description: null,
                  comment: { comments: [] },
                },
              },
            ],
            isLast: true,
          }),
        );
      }
    });
  });

  try {
    const result = await runCli([
      "jql",
      "--url",
      server.url,
      "--email",
      "qa@example.com",
      "--token",
      "fake-token",
      "--max",
      "50",
      "--json",
    ]);

    assert.equal(result.exitCode, 1, `Expected exit code 1 (finding on page 2), got ${result.exitCode}: ${result.stderr}`);
    const parsed = JSON.parse(result.stdout);
    assert.equal(parsed.itemsScanned, 2, `Expected 2 issues across 2 pages, got ${parsed.itemsScanned}`);
    assert.equal(parsed.totalFindings, 1);
    assert.deepEqual(seenTokens, [null, "cursor-page-2"]);
  } finally {
    await server.close();
  }
});

test("[E7] jql mode retries on HTTP 429 rate-limit response with Retry-After", async () => {
  let attempts = 0;
  const server = await startMockServer((req, res) => {
    attempts += 1;
    if (attempts === 1) {
      res.writeHead(429, { "content-type": "application/json", "retry-after": "0" });
      res.end(JSON.stringify({ errorMessages: ["Rate limit exceeded"] }));
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ issues: [], isLast: true }));
  });

  try {
    const result = await runCli([
      "jql",
      "--url",
      server.url,
      "--email",
      "qa@example.com",
      "--token",
      "fake-token",
      "--json",
    ]);

    assert.equal(result.exitCode, 0, `Expected retry to succeed with exit 0, got ${result.exitCode}: ${result.stderr}`);
    assert.equal(attempts, 2);
  } finally {
    await server.close();
  }
});

test("[E8] jql mode rejects invalid --max values with exit code 2 instead of silently defaulting to 100", async () => {
  const server = await startMockServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ issues: [], isLast: true }));
  });

  try {
    const result = await runCli([
      "jql",
      "--url",
      server.url,
      "--email",
      "qa@example.com",
      "--token",
      "fake-token",
      "--max",
      "not-a-number",
    ]);

    assert.equal(
      result.exitCode,
      2,
      `Expected exit code 2 for invalid --max value, got ${result.exitCode} (stdout=${result.stdout})`,
    );
  } finally {
    await server.close();
  }
});

test("[E9] jql mode fetches remaining comments when fields.comment.total exceeds embedded comments", async () => {
  const server = await startMockServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    if (req.url === "/rest/api/3/search/jql") {
      res.end(
        JSON.stringify({
          issues: [
            {
              key: "SUP-9",
              fields: {
                summary: "Clean summary",
                description: null,
                comment: {
                  startAt: 0,
                  maxResults: 1,
                  total: 2,
                  comments: [{ id: "1", body: { type: "doc", content: [{ type: "text", text: "clean" }] } }],
                },
              },
            },
          ],
          isLast: true,
        }),
      );
      return;
    }
    if (req.url.startsWith("/rest/api/3/issue/SUP-9/comment")) {
      res.end(
        JSON.stringify({
          startAt: 0,
          maxResults: 50,
          total: 2,
          comments: [
            { id: "1", body: { type: "doc", content: [{ type: "text", text: "clean" }] } },
            { id: "2", body: { type: "doc", content: [{ type: "text", text: "Key AKIAIOSFODNN7EXAMPLE" }] } },
          ],
        }),
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const result = await runCli([
      "jql",
      "--url",
      server.url,
      "--email",
      "qa@example.com",
      "--token",
      "fake-token",
      "--json",
    ]);

    assert.equal(
      result.exitCode,
      1,
      `Expected truncated comment leak to be detected (exit 1), got ${result.exitCode}: ${result.stdout}`,
    );
  } finally {
    await server.close();
  }
});

// ============================================================================
// Shared ADF detector bugs in CLI package
// ============================================================================

test("[E10] extractTextFromAdf detects secrets inside link mark attrs.href", () => {
  const dbUri = "postgres://admin:Sup3rS3cret!@db.prod.internal:5432/app";
  const adf = {
    type: "doc",
    version: 1,
    content: [
      {
        type: "paragraph",
        content: [
          {
            type: "text",
            text: "Prod DB Link",
            marks: [{ type: "link", attrs: { href: dbUri } }],
          },
        ],
      },
    ],
  };

  const text = extractTextFromAdf(adf);
  const findings = scanText(text);
  assert.ok(
    findings.some((f) => f.ruleId === "database_uri_credentials"),
    `Expected database_uri_credentials from link mark attrs.href; extracted=${JSON.stringify(text)}`,
  );
});

test("[E11] extractTextFromAdf detects secrets split across adjacent inline marks in a single paragraph", () => {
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
