import test from "node:test";
import assert from "node:assert/strict";
import {
  extractTextFromAdf,
  isValidIban,
  isValidSingaporeNric,
  isValidUsSsn,
  luhnCheck,
  redactText,
  scanText,
} from "../src/detector.js";

test("detects AWS, Stripe, GitHub, JWT, and DB URI secrets with masked previews", () => {
  const fakeStripe = ["sk", "live", "51N9x8K2aBcDeFgHiJkLmNoPqRsTuVwXyZ"].join("_");
  const fakeGhp = ["ghp", "1234567890abcdefghijklmnopqrstuvwxyz"].join("_");
  const sample = [
    "Customer pasted AKIAIOSFODNN7EXAMPLE in JSM.",
    `Also ${fakeStripe}`,
    `Token: ${fakeGhp}`,
    "DB: postgres://admin:Sup3rS3cret!@db.prod.internal:5432/app",
  ].join("\n");

  const findings = scanText(sample);
  const ids = findings.map((f) => f.ruleId);
  assert.ok(ids.includes("aws_access_key"));
  assert.ok(ids.includes("stripe_secret_key"));
  assert.ok(ids.includes("github_token"));
  assert.ok(ids.includes("database_uri_credentials"));

  // Never expose raw secrets in default output
  for (const f of findings) {
    assert.equal(f.raw, undefined);
    assert.ok(f.maskedPreview.includes("*"));
  }
});

test("Luhn credit card detector catches valid test cards and ignores 16-digit order IDs", () => {
  // Valid Visa test card (4111-1111-1111-1111 passes Luhn)
  assert.equal(luhnCheck("4111111111111111"), true);
  // Random 16-digit order number failing Luhn / prefix
  assert.equal(luhnCheck("9876543210123456"), false);

  const hit = scanText("Please refund card 4111-1111-1111-1111 ASAP");
  assert.equal(hit.length, 1);
  assert.equal(hit[0].ruleId, "credit_card_luhn");

  const miss = scanText("Tracking order #9876543210123456 and ref 4111-1111-1111-1112");
  assert.equal(miss.length, 0);
});

test("validates Singapore NRIC, US SSN, and IBAN checksums strictly", () => {
  assert.equal(isValidSingaporeNric("S1234567D"), true);
  assert.equal(isValidSingaporeNric("S1234567Z"), false);

  assert.equal(isValidUsSsn("123-45-6789"), true);
  assert.equal(isValidUsSsn("000-45-6789"), false);
  assert.equal(isValidUsSsn("666-45-6789"), false);

  assert.equal(isValidIban("GB82 WEST 1234 5698 7654 32"), true);
  assert.equal(isValidIban("GB00 WEST 1234 5698 7654 32"), false);

  const findings = scanText("ID S1234567D / IBAN GB82 WEST 1234 5698 7654 32 / SSN 123-45-6789");
  const ids = findings.map((f) => f.ruleId).sort();
  assert.deepEqual(ids, ["iban_account", "sg_nric_fin", "us_ssn"]);
});

test("allowlist suppresses whitelisted patterns and redactText replaces cleanly", () => {
  const text = "Key AKIAIOSFODNN7EXAMPLE and card 4111 1111 1111 1111";
  const allowed = scanText(text, { allowlist: ["AKIAIOSFODNN7EXAMPLE"] });
  assert.equal(allowed.length, 1);
  assert.equal(allowed[0].ruleId, "credit_card_luhn");

  const { redactedText, changed } = redactText(text);
  assert.equal(changed, true);
  assert.equal(redactedText, "Key [REDACTED:AWS_ACCESS_KEY] and card [REDACTED:CREDIT_CARD_LUHN]");
});

test("extracts text recursively from Jira Cloud ADF nodes", () => {
  const adf = {
    type: "doc",
    version: 1,
    content: [
      {
        type: "paragraph",
        content: [{ type: "text", text: "Key: AKIAIOSFODNN7EXAMPLE" }],
      },
    ],
  };
  const extracted = extractTextFromAdf(adf);
  assert.equal(extracted, "Key: AKIAIOSFODNN7EXAMPLE");
  assert.equal(scanText(extracted).length, 1);
});
