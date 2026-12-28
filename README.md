# VaultMask — Zero-Egress PII & Secret Guard for Jira Cloud & JSM

Published by **MESHPILOT PTE. LTD.** (Singapore, UEN `202513084Z`).

## Why "VaultMask"?
- **Mask:** Instant, deterministic masking of leaked API keys, database credentials, Luhn-validated credit cards, US SSNs, Singapore NRIC/FINs, and Mod-97 IBANs inside Jira & JSM tickets.
- **Vault:** Every masked field or comment is first snapshotted inside a **30-day AES-256-GCM encrypted Undo Vault** stored strictly in tenant `@forge/kvs`—so a false positive never wipes production customer data irreversibly.

## Repository Layout (Isolated from MeshPilot Core)
- `packages/cli/` — **`jira-secret-check@0.1.2`** (MIT open-source zero-egress local CLI scanner for exported Jira JSON/logs/CSVs and local read-only JQL audits).
- `packages/forge-app/` — **VaultMask Forge App (`v2.3.1`)** (`Runs on Atlassian` zero-egress Jira Cloud / JSM app with `permissions.external` omitted, Dry-Run Preview default, real-time rich-text ADF description & comment auto-masking, supported text/log/CSV/JSON/text-layer PDF attachment scanning, 30-day AES-256-GCM encrypted Undo Vault backed by `@forge/kvs` secret storage + native 30-day TTL, 1-click Admin Restore & Purge Now, and SHA-256 **Redaction Audit Logs** for continuous JSM exposure containment).

> **Platform Scope Disclosure (`JRACLOUD-78612`):** VaultMask provides **continuous JSM exposure containment**, not comprehensive GDPR Article 17 erasure. Jira Cloud's REST API v3 does not permit third-party apps to edit immutable issue changelog history (`JRACLOUD-78612`), and leaked credentials should still be rotated. Database-level history redaction requires Atlassian Guard Premium.

## Pricing (`Paid via Atlassian` — Progressive Per-User Rates)
- **1–10 Jira / JSM users:** `$0` (free forever)
- **11–100 users:** `$0.90 / user / month`
- **101–250 users:** `$0.70 / user / month`
- **251–1,000 users:** `$0.50 / user / month`
- Annual checkout (`10×` monthly progressive): `10: $0/yr` · `15: $135/yr` · `25: $225/yr` · `50: $450/yr` · `100: $900/yr` · `200: $1,600/yr` · `300: $2,200/yr` (~90% below Atlassian Guard Premium's `$8.55/user/mo` / `$4,275–$5,130/yr` at 50 JSM users). Every tier includes the complete VaultMask feature set.

## Running Tests
```bash
cd packages/cli && npm test
cd ../forge-app && npm test
```
