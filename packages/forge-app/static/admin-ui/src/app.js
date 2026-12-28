import { invoke } from "@forge/bridge";

const statusBanner = document.getElementById("status-banner");
const btnDryRun = document.getElementById("mode-dry-run");
const btnAutoMask = document.getElementById("mode-auto-mask");
const modeIndicator = document.getElementById("mode-indicator");
const vaultTbody = document.getElementById("vault-tbody");
const refreshBtn = document.getElementById("refresh-btn");

function showStatus(msg, isError = false) {
  statusBanner.textContent = msg;
  statusBanner.classList.remove("hidden", "status-err");
  if (isError) statusBanner.classList.add("status-err");
}

function formatDate(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
  } catch {
    return iso;
  }
}

function renderPolicy(policy) {
  const isAuto = policy?.mode === "auto_mask";
  btnDryRun.classList.toggle("btn-active", !isAuto);
  btnAutoMask.classList.toggle("btn-active", isAuto);
  modeIndicator.textContent = isAuto ? "Active: Auto-Mask + 30d Vault" : "Active: Dry-Run Preview";
  modeIndicator.classList.toggle("pill-on", isAuto);
}

function renderEntries(entries) {
  vaultTbody.textContent = "";
  if (!Array.isArray(entries) || entries.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.className = "empty";
    td.textContent = "No masked snapshots in the 30-day Undo Vault yet.";
    tr.appendChild(td);
    vaultTbody.appendChild(tr);
    return;
  }

  for (const entry of entries) {
    const tr = document.createElement("tr");

    const cells = [
      entry.issueKey || "—",
      entry.targetType || "—",
      Array.isArray(entry.ruleIds) ? entry.ruleIds.join(", ") : String(entry.findingCount || 0),
      formatDate(entry.createdAt),
      formatDate(entry.expiresAt),
    ];

    for (const val of cells) {
      const td = document.createElement("td");
      td.textContent = val;
      tr.appendChild(td);
    }

    const actionTd = document.createElement("td");
    const isExpired = Boolean(entry.expiresAt && Date.parse(entry.expiresAt) < Date.now());
    if (entry.restoredAt) {
      const span = document.createElement("span");
      span.className = "pill";
      span.textContent = `Restored ${formatDate(entry.restoredAt)}`;
      actionTd.appendChild(span);
    } else if (isExpired) {
      const span = document.createElement("span");
      span.className = "pill";
      span.textContent = "Expired";
      actionTd.appendChild(span);
    } else {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-restore";
      btn.textContent = "1-Click Undo";
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        btn.textContent = "Restoring…";
        try {
          const res = await invoke("restoreEntry", { entryId: entry.entryId });
          showStatus(`Restored original ${res.targetType} on ${res.issueKey}.`);
          await loadDashboard();
        } catch (err) {
          showStatus(`Restore failed: ${err?.message || err}`, true);
          btn.disabled = false;
          btn.textContent = "1-Click Undo";
        }
      });
      actionTd.appendChild(btn);
    }

    const purgeBtn = document.createElement("button");
    purgeBtn.type = "button";
    purgeBtn.className = "btn";
    purgeBtn.style.marginLeft = "6px";
    purgeBtn.textContent = "Purge Now";
    purgeBtn.addEventListener("click", async () => {
      purgeBtn.disabled = true;
      purgeBtn.textContent = "Purging…";
      try {
        await invoke("purgeEntry", { entryId: entry.entryId });
        showStatus(`Permanently purged Undo Vault snapshot for ${entry.issueKey}.`);
        await loadDashboard();
      } catch (err) {
        showStatus(`Purge failed: ${err?.message || err}`, true);
        purgeBtn.disabled = false;
        purgeBtn.textContent = "Purge Now";
      }
    });
    actionTd.appendChild(purgeBtn);

    tr.appendChild(actionTd);
    vaultTbody.appendChild(tr);
  }
}

async function loadDashboard() {
  try {
    const data = await invoke("getDashboard");
    renderPolicy(data?.policy);
    renderEntries(data?.entries || []);
  } catch (err) {
    showStatus(`Could not load VaultMask state: ${err?.message || err}`, true);
  }
}

async function updateMode(mode) {
  btnDryRun.disabled = true;
  btnAutoMask.disabled = true;
  try {
    const next = await invoke("setMode", { mode });
    renderPolicy(next);
    showStatus(
      mode === "auto_mask"
        ? "Auto-Mask enabled. New Jira/JSM leaks will be snapshotted to the 30-day encrypted Undo Vault before masking."
        : "Switched to Dry-Run Preview. Live Jira tickets will not be modified.",
    );
  } catch (err) {
    showStatus(`Failed to update mode: ${err?.message || err}`, true);
  } finally {
    btnDryRun.disabled = false;
    btnAutoMask.disabled = false;
  }
}

btnDryRun.addEventListener("click", () => updateMode("dry_run"));
btnAutoMask.addEventListener("click", () => updateMode("auto_mask"));
refreshBtn.addEventListener("click", () => loadDashboard());

loadDashboard();
