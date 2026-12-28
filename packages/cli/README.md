# `jira-secret-check` (by VaultMask — MeshPilot Pte. Ltd.)

Zero-egress, zero-dependency local CLI scanner for leaked **AWS/Stripe/GitHub keys**, **database URIs**, **Luhn-validated credit cards**, **US SSNs**, **Singapore NRIC/FINs**, and **IBANs** inside Jira Cloud & Jira Service Management (JSM) exports.

## Why This Exists
Native Jira Cloud Automation `replaceAll()` regexes trigger noisy false positives on 16-digit order/tracking IDs, and sending raw support tickets to external AI tools violates PCI-DSS, GDPR, and SOC 2 boundaries.

`jira-secret-check` runs **100% locally** on your machine with deterministic checksum validation (Luhn, Mod-97 IBAN, weighted SG NRIC, Shannon entropy) and **never prints raw secrets**.

## Quick Start

```bash
# Scan an exported Jira JSON file or directory of logs/CSVs
npx jira-secret-check scan ./jira-export.json

# Output a Markdown audit table for SOC 2 / GDPR review
npx jira-secret-check scan ./jira-export.json --markdown

# Read-only live scan against your Jira Cloud instance (100% local, zero third-party egress)
npx jira-secret-check jql \
  --url https://your-org.atlassian.net \
  --email you@company.com \
  --token "$JIRA_API_TOKEN" \
  --query "project = SUP AND updated >= -30d"
```

## Need Automatic Real-Time Masking in Jira & JSM?
**VaultMask for Jira & JSM** runs **100% inside Atlassian's cloud (`Runs on Atlassian` zero-egress Forge app)**—no external servers, automatic JSM ticket & comment masking, supported text/log/CSV/JSON/text-PDF attachment scanning, and a **30-day encrypted Undo Vault** so false positives never wipe customer data irreversibly.

- Free up to 10 users; $0.90/user/mo for 11–100 users (progressive Marketplace pricing)
- Transparent disclosure: Jira Cloud's REST API does not permit third-party apps to edit immutable issue changelogs (`JRACLOUD-78612`); VaultMask provides **continuous JSM exposure containment** by masking live fields/comments, scanning supported text/PDF attachments, and exporting SHA-256 **Redaction Audit Logs** (leaked credentials should still be rotated).

License: MIT
