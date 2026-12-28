import test from "node:test";
import assert from "node:assert/strict";
import { extractTextFromAdf, maskValue, scanText } from "../src/detector.js";

test("maskValue hides prefixes on short/medium PII like SSN and NRIC (VM-SEC-04)", () => {
  assert.equal(maskValue(""), "[REDACTED]");
  assert.equal(maskValue(null), "[REDACTED]");
  assert.equal(maskValue("abc"), "******");
  assert.equal(maskValue("123456"), "******");
  assert.equal(maskValue("S1234567D"), "******67D");
  assert.equal(maskValue("123-45-6789"), "********789");
  assert.equal(maskValue("1234567890123"), "*********0123");
  assert.equal(maskValue("4111111111111111"), "************1111");
  assert.equal(maskValue("AKIAIOSFODNN7EXAMPLE"), "AKIA************MPLE");
});

test("generic_secret_assignment masks the secret value group instead of the key label", () => {
  const secretVal = "X9kQ2mP7vL4rT8nW3zB6yC1";
  const findings = scanText(`db_password="${secretVal}"`);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, "generic_secret_assignment");
  assert.equal(findings[0].maskedPreview, maskValue(secretVal));
  assert.equal(findings[0].maskedPreview.includes("db_p"), false);
  assert.equal(findings[0].maskedPreview.includes(secretVal), false);
});

test("allowlist RegExp with /g or /y flag is cloned safely without lastIndex flakiness (VM-SEC-09)", () => {
  const text = "First AKIAIOSFODNN7EXAMPLE and second AKIAIOSFODNN7EXAMPLE";
  const findings = scanText(text, { allowlist: [/AKIAIOSFODNN7EXAMPLE/g] });
  assert.equal(findings.length, 0);
});

test("private_key_block detects PEM keys larger than 4000 bytes up to 16384 bytes", () => {
  const body = "MIIEowIBAAKCAQEA" + "A".repeat(4500);
  const pem = `-----BEGIN RSA PRIVATE KEY-----\n${body}\n-----END RSA PRIVATE KEY-----`;
  const findings = scanText(pem);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, "private_key_block");
});

test("extractTextFromAdf extracts inlineCard/blockCard/embedCard urls and hardBreak newlines", () => {
  const adf = {
    type: "doc",
    content: [
      {
        type: "paragraph",
        content: [
          { type: "text", text: "Visit" },
          { type: "inlineCard", attrs: { url: "postgres://admin:Sup3rS3cret!@db.prod.internal:5432/app" } },
          { type: "hardBreak" },
          { type: "text", text: "done" },
        ],
      },
      {
        type: "blockCard",
        attrs: { url: "https://example.com?token=AKIAIOSFODNN7EXAMPLE" },
      },
    ],
  };
  const text = extractTextFromAdf(adf);
  const ids = scanText(text).map((f) => f.ruleId);
  assert.ok(ids.includes("database_uri_credentials"));
  assert.ok(ids.includes("aws_access_key"));
  assert.ok(text.includes("\ndone"));
});
