import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { scanLocalPath } from "../src/cli.js";

test("scans exported Jira Cloud JSON issues including ADF descriptions and comments", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vaultmask-cli-"));
  const exportFile = path.join(tmpDir, "jira-export.json");
  fs.writeFileSync(
    exportFile,
    JSON.stringify({
      issues: [
        {
          key: "SUP-101",
          fields: {
            summary: "Payment failed on 4111-1111-1111-1111",
            description: {
              type: "doc",
              content: [{ type: "paragraph", content: [{ type: "text", text: "Using AKIAIOSFODNN7EXAMPLE" }] }],
            },
            comment: {
              comments: [{ body: { type: "doc", content: [{ type: "text", text: "NRIC S1234567D" }] } }],
            },
          },
        },
      ],
    }),
  );

  const report = scanLocalPath(exportFile);
  assert.equal(report.itemsScanned, 1);
  assert.equal(report.findings.length, 3);
  assert.ok(report.findings.some((f) => f.source === "SUP-101:summary" && f.ruleId === "credit_card_luhn"));
  assert.ok(report.findings.some((f) => f.source === "SUP-101:description" && f.ruleId === "aws_access_key"));
  assert.ok(report.findings.some((f) => f.source === "SUP-101:comment[0]" && f.ruleId === "sg_nric_fin"));

  // CLI exits with code 1 when leaks are found and outputs valid JSON
  const cliPath = path.resolve(new URL("../src/cli.js", import.meta.url).pathname);
  let stdout = "";
  let exitCode = 0;
  try {
    stdout = execFileSync(process.execPath, [cliPath, "scan", exportFile, "--json"], { encoding: "utf8" });
  } catch (err) {
    exitCode = err.status;
    stdout = err.stdout;
  }
  assert.equal(exitCode, 1);
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.totalFindings, 3);
  assert.equal(stdout.includes("AKIAIOSFODNN7EXAMPLE"), false);

  fs.rmSync(tmpDir, { recursive: true, force: true });
});
