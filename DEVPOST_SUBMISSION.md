# Devpost Submission Kit — NetPulse Ops (Codegeist 2026)

**Hackathon**: Codegeist 2026: Build with context. Ship with confidence. (`https://codegeist2026.devpost.com`)  
**Total Prize Pool**: $120,000 USD  
**Target Main Track**: **Apps for Software Teams** ($15,000 / $8,000 / $5,000 USD)  
**Target Bonus Prize**: **Best Agents (Rovo)** (6 winners × $1,500 USD)  
**Submission Deadline**: December 22, 2026 @ 3:00 PM GMT-5  

---

## Step-by-Step Deployment Checklist (PowerShell)

Run these commands inside `C:\Users\HP\.gemini\antigravity\scratch\netpulse-forge-codegeist`:

```powershell
cd C:\Users\HP\.gemini\antigravity\scratch\netpulse-forge-codegeist
git push -u origin main
npm install
npm test
npm install -g @forge/cli
forge login
forge register
forge lint
npm run deploy
forge install --product jira
```

Then:
1. Open `https://developer.atlassian.com/console/myapps/`, select **NetPulse Ops** → **Distribution** → turn on **Sharing**, and copy the **Forge App Installation Link** for judges.
2. Record a **90-second SILENT screen recording** (NO voice or camera needed! Just use OBS or Windows Snipping Tool with clean on-screen text captions) showing:
   - `0:00–0:20` Opening a Jira issue (`NET-402` or a real Jira issue in your free developer site) with the **NetPulse Ops** panel showing P1 Critical verdict, extracted IP/port/systemd telemetry, and Linux runbook commands.
   - `0:20–0:45` Switching to the **CIDR Overlap Lab** tab showing automatic detection of overlapping subnets (`10.20.0.0/22` vs `10.20.2.0/24`).
   - `0:45–1:10` Clicking **Post Triage Brief to Jira Issue** and showing the formatted Atlassian Document Format (ADF) comment created on the ticket.
   - `1:10–1:30` Opening **Rovo Chat** (or the **Rovo Agent Actions** tab) showing the **NetPulse Ops Triage Agent** running `analyze-network-issue` and `inspect-cidr-subnets`.
3. Upload the video as **Public** on YouTube (under 5 minutes) and submit on `https://codegeist2026.devpost.com`.

---

## Copy-Paste Devpost Fields (English)

### Project Name
`NetPulse Ops`

### Tagline (max 60 chars)
`Jira panel + Rovo Agent for network & Linux incident triage.`

### Built With (Tags)
`atlassian-forge`, `jira`, `rovo`, `javascript`, `nodejs`, `html5`, `css3`, `linux`, `networking`

### About the Project (Paste directly into Devpost Story)

#### Inspiration
As a systems and data networks technician trained on Red Hat Linux (RH124) and IPv4 infrastructure, I noticed how much time software and SRE teams lose during P1 incidents copying IPs, subnet masks, `firewalld` errors, and `systemd` logs out of Jira tickets into separate calculators and runbooks. I built **NetPulse Ops** to bring deterministic network & Linux forensics directly into the Jira issue context — and expose those exact diagnostic capabilities to **Atlassian Rovo**.

#### What It Does
**NetPulse Ops** combines an Atlassian Forge **Jira Issue Panel (`jira:issuePanel`)** with a native **Rovo Agent (`rovo:agent`)** backed by three reusable Forge **Actions**:
- **Zero-Config Forensic Extraction**: Automatically parses any Jira issue's ADF description, summary, and comments to extract IPv4 addresses, CIDR blocks, TCP/UDP ports (with protocol identification), `systemd` units, hostnames, and HTTP 4xx/5xx codes.
- **6 Built-In SRE Playbooks**: Classifies root cause across DNS, Firewall/Port Filtering, Linux systemd/OOM, SELinux AVC, TLS/Reverse Proxy 5xx, and IPv4 Routing/CIDR Overlaps with P1–P4 severity and confidence scoring.
- **Bitwise IPv4 CIDR Overlap Detector**: Calculates exact network boundaries, broadcast addresses, usable host counts, RFC1918 scopes, and flags colliding VPC/VPN/VLAN subnets automatically.
- **Copy-Ready Red Hat / Linux Runbooks**: Generates targeted diagnostic commands (`ss -tulpn`, `firewall-cmd --list-all`, `dig +trace`, `journalctl -u`, `ausearch -m avc`, `ip route get`) pre-filled with the actual IPs, ports, and units from the Jira ticket.
- **1-Click Jira ADF Comment Publishing**: Posts a clean, formatted Atlassian Document Format triage summary directly into the issue comments via `@forge/api`.
- **Rovo Agent Integration**: Engineers can ask **NetPulse Ops Triage Agent** in Rovo Chat to triage a Jira key (`analyze-network-issue`), check CIDR collisions (`inspect-cidr-subnets`), or post the triage comment (`post-triage-brief`).

#### How I Built It
- **Shared Deterministic Engine (`src/forensics.js`)**: Pure Node.js ES module implementing unsigned 32-bit bitwise CIDR arithmetic, pairwise interval overlap detection, recursive Jira ADF text extraction, multi-domain regex/telemetry scoring, and ADF comment generation — requiring zero third-party LLM keys or external services.
- **Atlassian Forge Serverless Backend (`src/index.js`, `manifest.yml`)**: Runs on `nodejs22.x` with `@forge/resolver` and `@forge/api` (`read:jira-work`, `write:jira-work`), powering both the Custom UI panel resolvers and the three Rovo `action` functions.
- **Custom UI Panel + Interactive Sandbox (`static/panel/`)**: Clean Atlassian-styled UI that automatically connects to live Jira issues inside Forge and seamlessly switches into an interactive 4-incident sandbox + custom log analyzer when previewed standalone.

#### Challenges I Ran Into
Jira Cloud REST API v3 returns issue descriptions and comments in deeply nested Atlassian Document Format (ADF) JSON rather than plain text. Writing a resilient recursive ADF text extractor and an ADF comment builder — then verifying both with automated Node unit tests — ensured telemetry extraction and one-click comment posting work reliably on real Jira Cloud tickets.

#### Accomplishments That I'm Proud Of
- Zero external API keys or data egress: all log parsing and bitwise CIDR math execute securely inside Atlassian's Forge runtime.
- Dual-mode experience: full Jira + Rovo integration inside Forge, plus a zero-dependency interactive sandbox for instant evaluation.
- 100% passing automated unit test suite covering CIDR math, overlap collisions, ADF parsing, and incident classification.

#### What's Next for NetPulse Ops
- Integrating **Atlassian Teamwork Graph** to correlate recurring subnet/host incidents across linked Jira projects and Confluence postmortems.
- Adding IPv6 prefix calculation and BGP/OSPF route-table diff analysis.
- Publishing **NetPulse Ops** to the Atlassian Marketplace for IT & DevOps teams.
