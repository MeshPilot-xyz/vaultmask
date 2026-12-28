/**
 * VaultMask Deterministic Secret & PII Detection Engine
 * Zero external dependencies. Zero network egress.
 * Designed for Jira Cloud / JSM tickets, comments, and text/log/CSV/JSON attachments.
 */

export function luhnCheck(digits) {
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function isKnownCardPrefix(digits) {
  // Visa (4), Mastercard (51-55, 2221-2720), Amex (34, 37), Discover (6011, 65, 644-649), JCB (35), Diners (300-305, 36, 38)
  if (/^4\d{12}(\d{3})?(\d{3})?$/.test(digits)) return true;
  if (/^(5[1-5]\d{14}|2(22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12})$/.test(digits)) return true;
  if (/^3[47]\d{13}$/.test(digits)) return true;
  if (/^(6011\d{12}|65\d{14}|64[4-9]\d{13})$/.test(digits)) return true;
  if (/^35(2[89]|[3-8]\d)\d{12}$/.test(digits)) return true;
  if (/^(30[0-5]\d{11}|3[68]\d{12})$/.test(digits)) return true;
  return false;
}

export function isValidSingaporeNric(value) {
  const upper = value.toUpperCase();
  if (!/^[STFGM]\d{7}[A-Z]$/.test(upper)) return false;
  const weights = [2, 7, 6, 5, 4, 3, 2];
  let sum = 0;
  for (let i = 0; i < 7; i += 1) {
    sum += Number(upper[i + 1]) * weights[i];
  }
  const prefix = upper[0];
  if (prefix === "T" || prefix === "G") sum += 4;
  if (prefix === "M") sum += 3;

  const rem = sum % 11;
  const stTable = ["J", "Z", "I", "H", "G", "F", "E", "D", "C", "B", "A"];
  const fgTable = ["X", "W", "U", "T", "R", "Q", "P", "N", "M", "L", "K"];
  const mTable = ["X", "W", "U", "T", "R", "Q", "P", "N", "J", "L", "K"];

  const expected =
    prefix === "S" || prefix === "T"
      ? stTable[rem]
      : prefix === "F" || prefix === "G"
        ? fgTable[rem]
        : mTable[rem];
  return upper[8] === expected;
}

export function isValidIban(raw) {
  const cleaned = raw.replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(cleaned)) return false;
  const rearranged = cleaned.slice(4) + cleaned.slice(0, 4);
  let numeric = "";
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    if (code >= 65 && code <= 90) {
      numeric += String(code - 55);
    } else {
      numeric += ch;
    }
  }
  let remainder = 0;
  for (let i = 0; i < numeric.length; i += 1) {
    remainder = (remainder * 10 + Number(numeric[i])) % 97;
  }
  return remainder === 1;
}

export function isValidUsSsn(raw) {
  const m = /^(\d{3})-(\d{2})-(\d{4})$/.exec(raw);
  if (!m) return false;
  const area = Number(m[1]);
  const group = Number(m[2]);
  const serial = Number(m[3]);
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

export function shannonEntropy(str) {
  if (!str) return 0;
  const counts = new Map();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function maskValue(raw) {
  if (!raw) return "[REDACTED]";
  const trimmed = String(raw).trim();
  if (!trimmed) return "[REDACTED]";
  if (trimmed.length <= 6) return "******";
  if (trimmed.length <= 12) return `${"*".repeat(trimmed.length - 3)}${trimmed.slice(-3)}`;
  if (trimmed.length <= 16) return `${"*".repeat(trimmed.length - 4)}${trimmed.slice(-4)}`;
  return `${trimmed.slice(0, 4)}${"*".repeat(Math.min(12, trimmed.length - 8))}${trimmed.slice(-4)}`;
}

const DEFAULT_RULES = [
  {
    id: "aws_access_key",
    category: "SECRET",
    severity: "CRITICAL",
    label: "AWS Access Key ID",
    regex: /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g,
  },
  {
    id: "stripe_secret_key",
    category: "SECRET",
    severity: "CRITICAL",
    label: "Stripe Secret / Restricted Key",
    regex: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b/g,
  },
  {
    id: "github_token",
    category: "SECRET",
    severity: "CRITICAL",
    label: "GitHub Personal Access Token",
    regex: /\b(?:ghp_[0-9a-zA-Z]{36}|gho_[0-9a-zA-Z]{36}|ghs_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{22,})\b/g,
  },
  {
    id: "google_api_key",
    category: "SECRET",
    severity: "HIGH",
    label: "Google API Key",
    regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g,
  },
  {
    id: "slack_token",
    category: "SECRET",
    severity: "CRITICAL",
    label: "Slack API Token",
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,48}\b/g,
  },
  {
    id: "private_key_block",
    category: "SECRET",
    severity: "CRITICAL",
    label: "PEM Private Key Block",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]{10,16384}?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
  },
  {
    id: "database_uri_credentials",
    category: "SECRET",
    severity: "CRITICAL",
    label: "Database Connection URI with Credentials",
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/@]+:[^@\s/]+@[^\s"'`<>]+/gi,
  },
  {
    id: "jwt_token",
    category: "SECRET",
    severity: "HIGH",
    label: "JSON Web Token (JWT)",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    id: "generic_secret_assignment",
    category: "SECRET",
    severity: "HIGH",
    label: "High-Entropy Secret Assignment",
    regex: /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|db[_-]?password|password)\s*[:=]\s*["']?([A-Za-z0-9_\-/.+=]{16,})["']?/gi,
    validate: (match) => {
      const val = match[1] || "";
      if (/^(?:example|changeme|placeholder|your[_-]|xxxx|test)/i.test(val)) return false;
      return shannonEntropy(val) >= 3.3;
    },
  },
  {
    id: "credit_card_luhn",
    category: "PII",
    severity: "CRITICAL",
    label: "Credit Card Number (Luhn-Verified)",
    regex: /\b\d(?:[ -]?\d){12,18}\b/g,
    validate: (match) => {
      const digits = match[0].replace(/[ -]/g, "");
      if (digits.length < 13 || digits.length > 19) return false;
      return isKnownCardPrefix(digits) && luhnCheck(digits);
    },
  },
  {
    id: "us_ssn",
    category: "PII",
    severity: "HIGH",
    label: "US Social Security Number",
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    validate: (match) => isValidUsSsn(match[0]),
  },
  {
    id: "sg_nric_fin",
    category: "PII",
    severity: "HIGH",
    label: "Singapore NRIC / FIN (Checksum-Verified)",
    regex: /\b[STFGM]\d{7}[A-Z]\b/gi,
    validate: (match) => isValidSingaporeNric(match[0]),
  },
  {
    id: "iban_account",
    category: "PII",
    severity: "MEDIUM",
    label: "IBAN Bank Account (Mod-97 Verified)",
    regex: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
    validate: (match) => isValidIban(match[0]),
  },
];

/**
 * Scan text and return deterministic findings with byte offsets and safe masked previews.
 * Never returns raw secret values unless includeRaw === true (used internally for vaulting/redaction).
 */
export function scanText(text, options = {}) {
  if (typeof text !== "string" || text.length === 0) return [];
  const allowlist = (options.allowlist || []).map((pat) =>
    pat instanceof RegExp
      ? new RegExp(pat.source, pat.flags.replace(/[gy]/g, ""))
      : new RegExp(pat, "i"),
  );
  const disabledRules = new Set(options.disabledRules || []);
  const includeRaw = Boolean(options.includeRaw);

  const findings = [];
  const seenSpans = new Set();

  for (const rule of DEFAULT_RULES) {
    if (disabledRules.has(rule.id)) continue;
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(text)) !== null) {
      const raw = match[0];
      const start = match.index;
      const end = start + raw.length;
      const spanKey = `${start}:${end}`;
      if (seenSpans.has(spanKey)) continue;

      if (allowlist.some((re) => re.test(raw))) continue;
      if (rule.validate && !rule.validate(match)) continue;

      seenSpans.add(spanKey);
      const previewSource =
        rule.id === "generic_secret_assignment" && match[1] ? match[1] : raw;
      const item = {
        ruleId: rule.id,
        category: rule.category,
        severity: rule.severity,
        label: rule.label,
        start,
        end,
        maskedPreview: maskValue(previewSource),
      };
      if (includeRaw) item.raw = raw;
      findings.push(item);
    }
  }

  // Sort by start offset ascending, removing nested overlaps (keep earliest/longest)
  findings.sort((a, b) => a.start - b.start || b.end - a.end);
  const deduped = [];
  let lastEnd = -1;
  for (const f of findings) {
    if (f.start < lastEnd) continue;
    deduped.push(f);
    lastEnd = f.end;
  }
  return deduped;
}

/**
 * Deterministically mask all detected findings in a string.
 * Returns { redactedText, findings, changed }.
 */
export function redactText(text, options = {}) {
  const findings = scanText(text, { ...options, includeRaw: false });
  if (findings.length === 0) {
    return { redactedText: text, findings: [], changed: false };
  }
  let cursor = 0;
  let out = "";
  for (const f of findings) {
    out += text.slice(cursor, f.start);
    out += `[REDACTED:${f.ruleId.toUpperCase()}]`;
    cursor = f.end;
  }
  out += text.slice(cursor);
  return { redactedText: out, findings, changed: true };
}

const INLINE_BEARING_BLOCKS = new Set(["paragraph", "heading", "codeBlock"]);

function collectInlineContent(nodes, linkHrefs) {
  let text = "";
  for (const child of nodes) {
    if (!child || typeof child !== "object") continue;
    if (typeof child.text === "string") {
      text += child.text;
      if (Array.isArray(child.marks)) {
        for (const mark of child.marks) {
          if (typeof mark?.attrs?.href === "string" && mark.attrs.href) {
            linkHrefs.push(mark.attrs.href);
          }
        }
      }
    } else if (child.type === "hardBreak") {
      text += "\n";
    } else if (typeof child.attrs?.url === "string" && child.attrs.url) {
      text += ` ${child.attrs.url} `;
    } else if (Array.isArray(child.content)) {
      text += collectInlineContent(child.content, linkHrefs);
    }
  }
  return text;
}

/**
 * Extract plain text from Jira Cloud Atlassian Document Format (ADF) nodes recursively.
 * Joins inline siblings without inserting newlines so secrets split across marks stay intact,
 * and surfaces URLs from card attrs.url and link marks attrs.href for scanning.
 */
export function extractTextFromAdf(node) {
  if (!node) return "";
  if (typeof node === "string") return node;
  if (Array.isArray(node)) return node.map(extractTextFromAdf).filter(Boolean).join("\n");
  if (typeof node === "object") {
    if (node.type === "hardBreak") return "\n";
    if (INLINE_BEARING_BLOCKS.has(node.type)) {
      const linkHrefs = [];
      const inlineText = Array.isArray(node.content)
        ? collectInlineContent(node.content, linkHrefs)
        : "";
      const parts = [];
      if (inlineText) parts.push(inlineText);
      if (linkHrefs.length > 0) parts.push(linkHrefs.join("\n"));
      return parts.join("\n");
    }
    const parts = [];
    if (typeof node.text === "string") {
      parts.push(node.text);
      if (Array.isArray(node.marks)) {
        for (const mark of node.marks) {
          if (typeof mark?.attrs?.href === "string" && mark.attrs.href) {
            parts.push(mark.attrs.href);
          }
        }
      }
    }
    if (typeof node.attrs?.url === "string" && node.attrs.url) {
      parts.push(` ${node.attrs.url} `);
    }
    if (Array.isArray(node.content)) {
      const childText = node.content.map(extractTextFromAdf).filter(Boolean).join("\n");
      if (childText) parts.push(childText);
    }
    return parts.filter(Boolean).join("\n");
  }
  return "";
}

/**
 * Redact secrets/PII inside a Jira Cloud ADF document while preserving full rich-text structure,
 * marks, attrs, mentions, tables, codeBlock language, panels, and lists.
 * Handles secrets split across adjacent text sibling nodes and drops any emptied text nodes
 * (Jira ADF v1 forbids empty text nodes).
 */
export function redactAdf(adfNode, options = {}) {
  if (typeof adfNode === "string") {
    const res = redactText(adfNode, options);
    return { redactedAdf: res.redactedText, findings: res.findings, changed: res.changed };
  }
  if (!adfNode || typeof adfNode !== "object") {
    return { redactedAdf: adfNode, findings: [], changed: false };
  }

  const clone = structuredClone(adfNode);
  const allFindings = [];
  let changed = false;

  const redactAttrsAndMarks = (node) => {
    if (node.attrs && typeof node.attrs.url === "string") {
      const res = redactText(node.attrs.url, options);
      if (res.changed) {
        node.attrs.url = res.redactedText;
        allFindings.push(...res.findings);
        changed = true;
      }
    }
    if (Array.isArray(node.marks)) {
      for (const mark of node.marks) {
        if (mark?.attrs && typeof mark.attrs.href === "string") {
          const res = redactText(mark.attrs.href, options);
          if (res.changed) {
            mark.attrs.href = res.redactedText;
            allFindings.push(...res.findings);
            changed = true;
          }
        }
      }
    }
  };

  const redactTextRun = (runNodes) => {
    const segments = [];
    let joined = "";
    for (const textNode of runNodes) {
      redactAttrsAndMarks(textNode);
      const start = joined.length;
      joined += textNode.text;
      segments.push({ node: textNode, start, end: joined.length });
    }

    const runFindings = scanText(joined, { ...options, includeRaw: false });
    if (runFindings.length === 0) {
      return runNodes;
    }

    changed = true;
    allFindings.push(...runFindings);

    // Replace spans from end to start so earlier offsets inside each node remain exact.
    for (let fi = runFindings.length - 1; fi >= 0; fi -= 1) {
      const f = runFindings[fi];
      const replacement = `[REDACTED:${f.ruleId.toUpperCase()}]`;
      let placedReplacement = false;

      for (const seg of segments) {
        if (seg.end <= f.start || seg.start >= f.end) continue;
        const localStart = Math.max(0, f.start - seg.start);
        const localEnd = Math.min(seg.end - seg.start, f.end - seg.start);
        const insert = placedReplacement ? "" : replacement;
        seg.node.text =
          seg.node.text.slice(0, localStart) + insert + seg.node.text.slice(localEnd);
        placedReplacement = true;
      }
    }

    // Jira ADF v1 forbids empty text nodes.
    return runNodes.filter((n) => n.text.length > 0);
  };

  const walk = (node) => {
    if (!node || typeof node !== "object") return;
    redactAttrsAndMarks(node);
    if (!Array.isArray(node.content)) return;

    const nextContent = [];
    let i = 0;
    while (i < node.content.length) {
      const child = node.content[i];
      if (child && child.type === "text" && typeof child.text === "string") {
        const run = [];
        while (
          i < node.content.length &&
          node.content[i] &&
          node.content[i].type === "text" &&
          typeof node.content[i].text === "string"
        ) {
          run.push(node.content[i]);
          i += 1;
        }
        nextContent.push(...redactTextRun(run));
      } else {
        walk(child);
        nextContent.push(child);
        i += 1;
      }
    }
    node.content = nextContent;
  };

  if (clone.type === "text" && typeof clone.text === "string") {
    redactTextRun([clone]);
  } else {
    walk(clone);
  }

  return { redactedAdf: clone, findings: allFindings, changed };
}

export { DEFAULT_RULES };
