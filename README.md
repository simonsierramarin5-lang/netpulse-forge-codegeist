# ⚡ NetPulse Ops — Network & Red Hat Linux Incident Triage for Jira (Forge + Rovo)

**NetPulse Ops** is an Atlassian Forge app (`jira:issuePanel` + `rovo:agent` + `action`) built for **Codegeist 2026** (**Apps for Software Teams** + **Best Agents (Rovo)** bonus track).

It turns raw, noisy infrastructure and networking tickets inside Jira into instant, deterministic root-cause diagnostics, IPv4 CIDR overlap alerts, and copy-ready Red Hat Linux / network verification runbooks — with **zero external API keys** and full **Atlassian Rovo Agent** integration.

---

## ✨ Key Capabilities

1. **Instant Jira Issue Forensics (`jira:issuePanel`)**:
   - Reads any Jira issue's Atlassian Document Format (ADF) description, summary, priority, and comments via `@forge/api`.
   - Extracts IPv4 addresses, CIDR blocks, TCP/UDP ports (mapped to service protocols), `systemd` units, FQDNs, and HTTP 4xx/5xx error codes automatically.
   - Classifies the incident across 6 SRE playbooks (**DNS / Name Resolution**, **Firewall / Port Filtering**, **Linux systemd / OOM**, **SELinux / Permissions**, **TLS / Reverse Proxy 5xx**, **IPv4 Routing / CIDR Overlap**) with P1–P4 severity and confidence scoring.
2. **Bitwise IPv4 CIDR Calculator & Overlap Detector**:
   - Computes exact network address, netmask, broadcast, usable host range, and RFC1918/Public scope.
   - Automatically flags overlapping VPC, VPN, and VLAN CIDR allocations directly on the ticket and inside the interactive **CIDR Overlap Lab**.
3. **Atlassian Rovo Agent (`rovo:agent` + 3 `action` modules)**:
   - Registers **NetPulse Ops Triage Agent** with three reusable Forge actions:
     - `analyze-network-issue` (`GET`) — Full forensic triage of any Jira issue key.
     - `inspect-cidr-subnets` (`GET`) — Real-time IPv4 CIDR math & overlap detection.
     - `post-triage-brief` (`CREATE`) — Publishes a formatted ADF triage comment directly to the Jira issue.
4. **One-Click Jira ADF Comment Publishing**:
   - Support engineers can append a clean, structured triage brief (severity, hypothesis, bash code block, and remediation checklist) straight to the issue thread in one click.

---

## 🏗️ Architecture

```text
netpulse-forge-codegeist/
├── manifest.yml               # Atlassian Forge manifest (jira:issuePanel, rovo:agent, action, nodejs22.x)
├── package.json               # Forge dependencies & test/build/preview scripts
├── src/
│   ├── forensics.js           # Shared deterministic network/Linux forensics & CIDR math engine
│   └── index.js               # Forge Custom UI resolvers + Rovo Agent action handlers
├── static/panel/              # Forge Custom UI Jira Issue Panel (HTML/CSS/JS + Sandbox Simulator)
├── docs/                      # Mirrored interactive GitHub Pages sandbox demo
├── scripts/
│   ├── sync-static.mjs        # Syncs shared forensics module into static/panel/ and docs/
│   └── preview.mjs            # Zero-dependency local browser preview server
└── tests/
    └── forensics.test.mjs     # Automated Node unit tests (CIDR math, overlaps, ADF, playbooks)
```

---

## 🚀 Local Verification & Forge Deployment

### 1. Run Unit Tests & Local Interactive Preview
```bash
npm test
npm run build
npm run preview
# Open http://127.0.0.1:8789/
```

### 2. Deploy to Atlassian Cloud (Free Developer Instance)
```bash
npm install
npm install -g @forge/cli
forge login
forge register
forge lint
npm run deploy
forge install --product jira
```

To generate your **judge installation link** for Codegeist 2026:
1. Open the Atlassian Developer Console (`https://developer.atlassian.com/console/myapps/`).
2. Select **NetPulse Ops** → **Distribution** → enable **Sharing** and copy the installation URL.

---

## 📄 License

MIT License © 2026 Simón Sierra Marín.
