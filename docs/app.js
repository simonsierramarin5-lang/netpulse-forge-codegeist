import {
  analyzeIncident,
  buildTriageMarkdown,
  detectCidrOverlaps,
  parseCidr
} from "./forensics.js";

const SAMPLE_INCIDENTS = [
  {
    issueKey: "NET-402",
    priority: "Highest",
    summary: "Production API returning 502 Bad Gateway after firewalld reload on 10.20.4.18:8443",
    description:
      "After applying RHEL 9 security updates on api-edge-01.prod.internal (10.20.4.18), nginx.service logs 'connect() failed (111: Connection refused) while connecting to upstream 10.20.4.18:8443'. firewalld public zone was reloaded. Customers receive HTTP 502 across all regions."
  },
  {
    issueKey: "NET-425",
    priority: "High",
    summary: "VLAN 20 branch VPN routing blackhole — suspected CIDR overlap in 10.20.0.0/22",
    description:
      "Branch office hosts in 10.20.2.0/24 cannot reach database cluster at 10.20.1.44 port 5432 after provisioning new site-to-site VPN tunnel advertising 10.20.0.0/22 alongside legacy warehouse subnet 192.168.50.0/24. Packet loss 100% on gateway 10.20.2.1."
  },
  {
    issueKey: "NET-418",
    priority: "High",
    summary: "Split-horizon DNS NXDOMAIN resolving auth.corp.internal from Rionegro subnet",
    description:
      "Workstations on 192.168.10.0/24 receive NXDOMAIN when querying auth.corp.internal via 10.10.0.53 port 53. Public resolver 8.8.8.8 works for external domains, but internal CoreDNS forwarder returns SERVFAIL."
  },
  {
    issueKey: "NET-431",
    priority: "Critical",
    summary: "RHEL 9 worker node OOMKilled billing-api.service and SELinux AVC denials on port 8080",
    description:
      "billing-api.service entered failed state (exit-code) on rhel-worker-03.internal (172.16.8.14). dmesg reports Out of memory: Killed process on 172.16.8.14:8080. After restart, httpd.service reports Permission denied with SELinux enforcing AVC denial."
  }
];

let currentTriage = null;
let forgeInvoke = null;

async function detectForgeBridge() {
  try {
    if (window.__FORGE_BRIDGE__?.invoke) {
      forgeInvoke = window.__FORGE_BRIDGE__.invoke;
      return true;
    }
  } catch {}
  return false;
}

function setToast(msg, isError = false) {
  const el = document.getElementById("action-toast");
  if (!el) return;
  el.textContent = msg;
  el.style.color = isError ? "#de350b" : "#006644";
}

function renderChips(containerId, items, warn = false) {
  const el = document.getElementById(containerId);
  if (!el) return;
  if (!items.length) {
    el.innerHTML = `<span class="chip-empty">None detected</span>`;
    return;
  }
  el.innerHTML = items
    .map((item) => `<span class="chip ${warn ? "chip-warn" : ""}">${escapeHtml(item)}</span>`)
    .join("");
}

function renderTriage(triage) {
  currentTriage = triage;
  document.getElementById("issue-key-badge").textContent = triage.issueKey;
  document.getElementById("issue-summary").textContent = triage.summary || "(No issue summary)";
  document.getElementById("domain-badge").textContent = triage.primaryDomain;
  document.getElementById("conf-value").textContent = `${triage.confidence}%`;
  document.getElementById("root-cause-text").textContent = triage.rootCauseSummary;

  const sevEl = document.getElementById("severity-badge");
  sevEl.textContent = triage.severity;
  const sevClass = triage.severity.startsWith("P1")
    ? "sev-p1"
    : triage.severity.startsWith("P2")
      ? "sev-p2"
      : triage.severity.startsWith("P4")
        ? "sev-p4"
        : "sev-p3";
  sevEl.className = `sev-badge ${sevClass}`;

  const overlapEl = document.getElementById("overlap-alert");
  if (triage.artifacts.overlaps.length > 0) {
    overlapEl.classList.remove("hidden");
    overlapEl.innerHTML = `<strong>⚠ CIDR Overlap Conflict Detected:</strong> ${triage.artifacts.overlaps
      .map((o) => escapeHtml(o.reason))
      .join(" · ")}`;
  } else {
    overlapEl.classList.add("hidden");
    overlapEl.textContent = "";
  }

  renderChips("tel-ips", triage.artifacts.ips);
  renderChips(
    "tel-cidrs",
    triage.artifacts.cidrs.map((c) => `${c.canonical} (${c.usableHosts} hosts)`),
    triage.artifacts.overlaps.length > 0
  );
  renderChips(
    "tel-ports",
    triage.artifacts.ports.map((p) => `${p.port}/${p.service}`)
  );
  const misc = [
    ...triage.artifacts.services,
    ...triage.artifacts.domains,
    ...triage.artifacts.httpCodes.map((c) => `HTTP ${c}`)
  ];
  renderChips("tel-misc", misc);

  const checklistEl = document.getElementById("checklist-el");
  checklistEl.innerHTML = triage.checklist
    .map((item) => `<li><input type="checkbox" /><span>${escapeHtml(item)}</span></li>`)
    .join("");

  const cmdsEl = document.getElementById("commands-list");
  cmdsEl.innerHTML = triage.commands
    .map(
      (cmd, idx) => `
        <div class="cmd-row">
          <code>${escapeHtml(cmd)}</code>
          <button class="btn btn-mini" type="button" data-copy-idx="${idx}">Copy</button>
        </div>`
    )
    .join("");

  cmdsEl.querySelectorAll("[data-copy-idx]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const cmd = triage.commands[Number(btn.dataset.copyIdx)];
      try {
        await navigator.clipboard.writeText(cmd);
        btn.textContent = "Copied!";
        setTimeout(() => { btn.textContent = "Copy"; }, 1200);
      } catch {
        setToast("Copy failed — select command text manually.", true);
      }
    });
  });

  document.getElementById("rovo-md-preview").textContent = buildTriageMarkdown(triage);

  if (triage.artifacts.cidrs.length > 0) {
    document.getElementById("cidr-input").value = triage.artifacts.cidrs.map((c) => c.input).join(", ");
    runCidrLab();
  }
}

function runCidrLab() {
  const raw = document.getElementById("cidr-input").value;
  const list = raw.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
  const parsed = list.map(parseCidr).filter(Boolean);
  const overlaps = detectCidrOverlaps(parsed);

  const alertEl = document.getElementById("cidr-lab-alert");
  if (overlaps.length > 0) {
    alertEl.classList.remove("hidden");
    alertEl.innerHTML = `<strong>⚠ ${overlaps.length} Routing Overlap(s) Found:</strong> ${overlaps
      .map((o) => escapeHtml(o.reason))
      .join(" | ")}`;
  } else {
    alertEl.classList.add("hidden");
    alertEl.textContent = "";
  }

  const tbody = document.getElementById("cidr-tbody");
  if (!parsed.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="chip-empty">Enter valid IPv4 CIDR blocks (e.g., 10.20.0.0/22, 10.20.2.0/24).</td></tr>`;
    return;
  }
  tbody.innerHTML = parsed
    .map(
      (c) => `
      <tr>
        <td><code>${escapeHtml(c.canonical)}</code></td>
        <td><code>${escapeHtml(c.netmask)}</code></td>
        <td><code>${escapeHtml(c.firstHost)} – ${escapeHtml(c.lastHost)}</code></td>
        <td>${c.usableHosts.toLocaleString()}</td>
        <td>${escapeHtml(c.scope)}</td>
      </tr>`
    )
    .join("");
}

async function loadActiveIssue() {
  setToast("");
  if (forgeInvoke) {
    try {
      const triage = await forgeInvoke("getIssueTriage");
      renderTriage(triage);
      return;
    } catch (err) {
      setToast(`Forge error: ${err.message}`, true);
      return;
    }
  }
  const select = document.getElementById("sample-select");
  const idx = Number(select.value || 0);
  const sample = SAMPLE_INCIDENTS[idx] || SAMPLE_INCIDENTS[0];
  renderTriage(analyzeIncident(sample));
}

function bindEvents() {
  const select = document.getElementById("sample-select");
  select.innerHTML = SAMPLE_INCIDENTS.map(
    (s, i) => `<option value="${i}">${escapeHtml(s.issueKey)} — ${escapeHtml(s.summary)}</option>`
  ).join("");
  select.addEventListener("change", () => loadActiveIssue());

  document.getElementById("btn-toggle-custom").addEventListener("click", () => {
    document.getElementById("custom-editor").classList.toggle("hidden");
  });

  document.getElementById("btn-run-custom").addEventListener("click", () => {
    const issueKey = document.getElementById("custom-key").value.trim() || "NET-CUSTOM";
    const summary = document.getElementById("custom-summary").value.trim() || "Custom Network Incident";
    const description = document.getElementById("custom-desc").value.trim();
    renderTriage(analyzeIncident({ issueKey, summary, description, priority: "High" }));
    setToast(`Analyzed custom incident ${issueKey}.`);
  });

  document.getElementById("btn-reanalyze").addEventListener("click", () => {
    loadActiveIssue();
    setToast("Re-scanned issue telemetry.");
  });

  document.getElementById("btn-copy-md").addEventListener("click", async () => {
    if (!currentTriage) return;
    try {
      await navigator.clipboard.writeText(buildTriageMarkdown(currentTriage));
      setToast("Copied Markdown triage brief to clipboard!");
    } catch {
      setToast("Could not access clipboard.", true);
    }
  });

  document.getElementById("btn-copy-all-cmds").addEventListener("click", async () => {
    if (!currentTriage) return;
    try {
      await navigator.clipboard.writeText(currentTriage.commands.join("\n"));
      setToast("Copied all verification commands to clipboard!");
    } catch {
      setToast("Could not access clipboard.", true);
    }
  });

  document.getElementById("btn-post-jira").addEventListener("click", async () => {
    if (!currentTriage) return;
    if (forgeInvoke) {
      try {
        const res = await forgeInvoke("postTriageComment", {
          issueKey: currentTriage.issueKey,
          triage: currentTriage
        });
        setToast(`Posted ADF triage comment #${res.commentId} to ${res.issueKey}!`);
      } catch (err) {
        setToast(`Failed to post comment: ${err.message}`, true);
      }
      return;
    }
    try {
      await navigator.clipboard.writeText(buildTriageMarkdown(currentTriage));
    } catch {}
    setToast(`Sandbox Preview: Formatted Jira ADF comment ready & copied for ${currentTriage.issueKey}!`);
  });

  document.getElementById("btn-inspect-cidr").addEventListener("click", runCidrLab);

  document.querySelectorAll(".tab").forEach((tabBtn) => {
    tabBtn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      tabBtn.classList.add("active");
      const target = tabBtn.dataset.tab;
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
      document.getElementById(`tab-${target}`).classList.remove("hidden");
    });
  });
}

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function boot() {
  const isLiveForge = await detectForgeBridge();
  if (isLiveForge) {
    document.getElementById("env-badge").textContent = "Jira Cloud (Live Forge)";
    document.getElementById("sandbox-bar").classList.add("hidden");
  }
  bindEvents();
  await loadActiveIssue();
  runCidrLab();
}

boot();
