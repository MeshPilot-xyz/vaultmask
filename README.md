# VaultMask — Zero-Egress PII & Secret Guard for Jira Cloud & JSM

Published by **MESHPILOT PTE. LTD.** (Singapore, UEN `202513084Z`).

## Why "VaultMask"?
- **Mask:** Instant, deterministic masking of leaked API keys, database credentials, Luhn-validated credit cards, US SSNs, Singapore NRIC/FINs, and Mod-97 IBANs inside Jira & JSM tickets.
- **Vault:** Every masked field or comment is first snapshotted inside a **30-day AES-256-GCM encrypted Undo Vault** stored strictly in tenant `@forge/kvs`—so a false positive never wipes production customer data irreversibly.

## Repository Layout (Isolated from MeshPilot Core)
- `packages/cli/` — **`jira-secret-check`** (MIT open-source zero-egress local CLI scanner for exported Jira JSON/logs/CSVs and local read-only JQL audits).
- `packages/forge-app/` — **VaultMask Forge App** (`Runs on Atlassian` zero-egress Jira Cloud / JSM app with `permissions.external` omitted, Dry-Run Preview default, 30-day encrypted Undo Vault, and SHA-256 GDPR Article 17 receipts).

## Running Tests
```bash
cd packages/cli && npm test
cd ../forge-app && npm test
```
