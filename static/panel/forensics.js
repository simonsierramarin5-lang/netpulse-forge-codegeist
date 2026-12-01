// Deterministic Network & Red Hat Linux Incident Forensics Engine for NetPulse Ops (Atlassian Forge + Rovo)

const WELL_KNOWN_PORTS = {
  22: "SSH",
  25: "SMTP",
  53: "DNS",
  67: "DHCP",
  80: "HTTP",
  123: "NTP",
  389: "LDAP",
  443: "HTTPS",
  445: "SMB",
  636: "LDAPS",
  3306: "MySQL",
  3389: "RDP",
  5432: "PostgreSQL",
  6379: "Redis",
  8080: "HTTP-Alt",
  8443: "HTTPS-Alt",
  9090: "Prometheus",
  27017: "MongoDB"
};

export function ipToInt(ip) {
  const parts = String(ip).trim().split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0] << 24) >>> 0) + ((parts[1] << 16) >>> 0) + ((parts[2] << 8) >>> 0) + parts[3]) >>> 0;
}

export function intToIp(num) {
  const u = num >>> 0;
  return [(u >>> 24) & 255, (u >>> 16) & 255, (u >>> 8) & 255, u & 255].join(".");
}

export function classifyIpScope(ipInt) {
  const a = (ipInt >>> 24) & 255;
  const b = (ipInt >>> 16) & 255;
  if (a === 10) return "RFC1918 Private (10/8)";
  if (a === 172 && b >= 16 && b <= 31) return "RFC1918 Private (172.16/12)";
  if (a === 192 && b === 168) return "RFC1918 Private (192.168/16)";
  if (a === 127) return "Loopback (127/8)";
  if (a === 169 && b === 254) return "Link-Local (169.254/16)";
  if (a === 100 && b >= 64 && b <= 127) return "CGNAT (100.64/10)";
  return "Public IPv4";
}

export function parseCidr(cidrStr) {
  const match = String(cidrStr || "").trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
  if (!match) return null;
  const ipInt = ipToInt(match[1]);
  const prefix = Number(match[2]);
  if (ipInt === null || prefix < 0 || prefix > 32) return null;

  const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
  const networkInt = (ipInt & mask) >>> 0;
  const broadcastInt = (networkInt | (~mask >>> 0)) >>> 0;
  const totalAddresses = prefix === 32 ? 1 : Math.pow(2, 32 - prefix);
  const usableHosts = prefix >= 31 ? totalAddresses : Math.max(0, totalAddresses - 2);
  const firstHostInt = prefix >= 31 ? networkInt : (networkInt + 1) >>> 0;
  const lastHostInt = prefix >= 31 ? broadcastInt : (broadcastInt - 1) >>> 0;

  return {
    input: `${match[1]}/${prefix}`,
    canonical: `${intToIp(networkInt)}/${prefix}`,
    prefix,
    netmask: intToIp(mask),
    network: intToIp(networkInt),
    broadcast: intToIp(broadcastInt),
    firstHost: intToIp(firstHostInt),
    lastHost: intToIp(lastHostInt),
    usableHosts,
    networkInt,
    broadcastInt,
    scope: classifyIpScope(networkInt)
  };
}

export function detectCidrOverlaps(parsedCidrs) {
  const overlaps = [];
  for (let i = 0; i < parsedCidrs.length; i++) {
    for (let j = i + 1; j < parsedCidrs.length; j++) {
      const a = parsedCidrs[i];
      const b = parsedCidrs[j];
      if (a.canonical === b.canonical) continue;
      if (a.networkInt <= b.broadcastInt && b.networkInt <= a.broadcastInt) {
        overlaps.push({
          a: a.canonical,
          b: b.canonical,
          severity: "HIGH",
          reason: `${a.canonical} (${a.network}–${a.broadcast}) overlaps ${b.canonical} (${b.network}–${b.broadcast})`
        });
      }
    }
  }
  return overlaps;
}

export function extractTextFromAdf(node) {
  if (!node) return "";
  if (typeof node === "string") return node;
  if (Array.isArray(node)) return node.map(extractTextFromAdf).filter(Boolean).join("\n");
  if (typeof node === "object") {
    const parts = [];
    if (typeof node.text === "string") parts.push(node.text);
    if (Array.isArray(node.content)) {
      const childText = node.content.map(extractTextFromAdf).filter(Boolean).join(node.type === "paragraph" ? "" : "\n");
      if (childText) parts.push(childText);
    }
    return parts.join("\n").trim();
  }
  return "";
}

export function extractNetworkArtifacts(text) {
  const src = String(text || "");

  const cidrSet = new Set();
  for (const m of src.matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2})\b/g)) {
    if (parseCidr(m[1])) cidrSet.add(m[1]);
  }

  const ipSet = new Set();
  for (const m of src.matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g)) {
    if (ipToInt(m[1]) !== null) ipSet.add(m[1]);
  }

  const portSet = new Set();
  for (const m of src.matchAll(/(?:\bport\s*[:#=]?\s*|:\s*)(\d{2,5})\b/gi)) {
    const p = Number(m[1]);
    if (p >= 1 && p <= 65535 && !(p >= 1900 && p <= 2099)) {
      portSet.add(p);
    }
  }

  const serviceSet = new Set();
  for (const m of src.matchAll(/\b([a-z0-9@_-]+\.service)\b/gi)) {
    serviceSet.add(m[1].toLowerCase());
  }
  for (const m of src.matchAll(/\b(?:systemctl\s+\w+\s+|unit\s+)([a-z0-9_-]{3,32})\b/gi)) {
    serviceSet.add(m[1].toLowerCase().endsWith(".service") ? m[1].toLowerCase() : `${m[1].toLowerCase()}.service`);
  }

  const domainSet = new Set();
  for (const m of src.matchAll(/\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+)\b/gi)) {
    const host = m[1].toLowerCase();
    if (
      !/^\d+(?:\.\d+)+$/.test(host) &&
      !host.endsWith(".service") &&
      !host.endsWith(".log") &&
      !host.endsWith(".conf") &&
      !host.endsWith(".js") &&
      !host.endsWith(".json")
    ) {
      domainSet.add(host);
    }
  }

  const httpCodes = new Set();
  for (const m of src.matchAll(/\b(400|401|403|404|408|429|500|502|503|504)\b/g)) {
    httpCodes.add(Number(m[1]));
  }

  const parsedCidrs = [...cidrSet].map(parseCidr).filter(Boolean);
  const overlaps = detectCidrOverlaps(parsedCidrs);

  return {
    ips: [...ipSet],
    cidrs: parsedCidrs,
    overlaps,
    ports: [...portSet].map((port) => ({ port, service: WELL_KNOWN_PORTS[port] || "Custom" })),
    services: [...serviceSet],
    domains: [...domainSet].slice(0, 8),
    httpCodes: [...httpCodes]
  };
}

const PLAYBOOKS = [
  {
    id: "dns",
    domain: "DNS / Name Resolution",
    patterns: [/nxdomain/i, /servfail/i, /dns/i, /resolv\.conf/i, /could not resolve/i, /name or service not known/i, /split-horizon/i, /coredns/i],
    summary: "DNS lookup failure, stale zone record, or misconfigured resolver/upstream forwarder.",
    buildCommands: (a) => {
      const host = a.domains[0] || "api.internal.local";
      const ip = a.ips[0] || "8.8.8.8";
      return [
        `dig +trace ${host}`,
        `dig @${ip} ${host} A +short`,
        `cat /etc/resolv.conf && resolvectl status`,
        `nmcli dev show | grep -i dns`
      ];
    },
    checklist: [
      "Verify authoritative A/CNAME records and TTL propagation",
      "Check `/etc/resolv.conf` and `systemd-resolved` split-DNS rules",
      "Test UDP/TCP port 53 reachability to upstream DNS resolvers"
    ]
  },
  {
    id: "firewall",
    domain: "Firewall / Port Filtering",
    patterns: [/econnrefused/i, /connection refused/i, /timed?\s*out/i, /firewalld/i, /iptables/i, /nftables/i, /port\s+\d+\s+blocked/i, /security group/i, /acl/i, /drop/i],
    summary: "Traffic blocked by host firewall (`firewalld`/nftables), ACL, or target daemon not listening on expected interface/port.",
    buildCommands: (a) => {
      const targetIp = a.ips[0] || "10.0.10.25";
      const targetPort = a.ports[0]?.port || 443;
      return [
        `ss -tulpn | grep :${targetPort}`,
        `sudo firewall-cmd --list-all --zone=public`,
        `nc -zv -w 3 ${targetIp} ${targetPort}`,
        `sudo firewall-cmd --add-port=${targetPort}/tcp --permanent && sudo firewall-cmd --reload`
      ];
    },
    checklist: [
      "Confirm service listens on `0.0.0.0` (not only `127.0.0.1`) via `ss -tulpn`",
      "Inspect active `firewalld` zones and rich rules on host",
      "Validate upstream switch ACL / cloud Security Group ingress & egress"
    ]
  },
  {
    id: "linux_systemd",
    domain: "Linux systemd / OOM & Resource",
    patterns: [/oomkilled/i, /out of memory/i, /systemd/i, /\.service\b/i, /crashloop/i, /killed process/i, /exit-code/i, /disk full/i, /no space left/i, /cpu throttling/i],
    summary: "Linux service instability caused by OOM killer, failing systemd unit, or exhausted disk/memory quota.",
    buildCommands: (a) => {
      const svc = a.services[0] || "nginx.service";
      return [
        `systemctl status ${svc} --no-pager`,
        `journalctl -u ${svc} -n 80 --no-pager`,
        `dmesg -T | grep -iE "oom|killed process" | tail -n 20`,
        `df -hT && free -h`
      ];
    },
    checklist: [
      "Inspect last 80 journald lines and exit code for the failing unit",
      "Check kernel OOM killer events (`dmesg -T`) and cgroup memory limits",
      "Verify `/var/log` and root partition free space & inode usage (`df -i`)"
    ]
  },
  {
    id: "selinux",
    domain: "SELinux / Linux Permissions",
    patterns: [/selinux/i, /\bavc\b/i, /permission denied/i, /eacces/i, /enforcing/i, /restorecon/i, /setsebool/i],
    summary: "SELinux enforcing policy denial (AVC) or filesystem DAC permission mismatch blocking daemon access.",
    buildCommands: (a) => {
      const svc = a.services[0] || "httpd.service";
      return [
        `getenforce && sudo ausearch -m avc -ts recent`,
        `sudo sealert -a /var/log/audit/audit.log`,
        `ls -laZ /var/www /etc/${svc.replace(".service", "")}`,
        `sudo restorecon -Rv /var/www`
      ];
    },
    checklist: [
      "Review recent SELinux AVC denials with `ausearch -m avc -ts recent`",
      "Confirm required SELinux boolean (e.g., `httpd_can_network_connect`) without disabling Enforcing mode",
      "Restore expected file security contexts via `restorecon -Rv`"
    ]
  },
  {
    id: "tls_proxy",
    domain: "TLS / Reverse Proxy & 5xx",
    patterns: [/\b502\b/, /\b503\b/, /\b504\b/, /bad gateway/i, /gateway timeout/i, /cert_expired/i, /x509/i, /ssl/i, /tls/i, /nginx/i, /haproxy/i, /upstream/i],
    summary: "Reverse proxy upstream handshake failure, expired TLS certificate, or backend gateway timeout.",
    buildCommands: (a) => {
      const host = a.domains[0] || "api.company.com";
      const port = a.ports[0]?.port || 443;
      return [
        `openssl s_client -connect ${host}:${port} -servername ${host} </dev/null 2>/dev/null | openssl x509 -noout -dates -subject`,
        `curl -Iv --max-time 5 https://${host}`,
        `nginx -t && tail -n 50 /var/log/nginx/error.log`
      ];
    },
    checklist: [
      "Check certificate expiry and fullchain intermediate bundle",
      "Confirm reverse proxy upstream health and keepalive timeout settings",
      "Correlate 502/504 timestamps against backend service restarts"
    ]
  },
  {
    id: "routing_cidr",
    domain: "IPv4 Routing / CIDR Subnetting",
    patterns: [/overlap/i, /subnet/i, /cidr/i, /vlan/i, /bgp/i, /ospf/i, /route/i, /gateway/i, /packet loss/i, /dhcp/i, /arp/i],
    summary: "IPv4 subnet overlap, missing static route, VLAN trunk mismatch, or L2/L3 gateway reachability defect.",
    buildCommands: (a) => {
      const targetIp = a.ips[0] || "10.20.0.1";
      return [
        `ip -br addr && ip route show`,
        `ip route get ${targetIp}`,
        `mtr -rwzbc 10 ${targetIp}`,
        `ip neigh show`
      ];
    },
    checklist: [
      "Audit overlapping CIDR blocks across VPCs, VPN tunnels, and VLAN SVIs",
      "Trace active next-hop decision via `ip route get <target>`",
      "Verify asymmetric routing and ARP neighbor entries on default gateway"
    ]
  }
];

export function analyzeIncident({
  issueKey = "NET-000",
  summary = "",
  description = "",
  priority = "Medium",
  comments = []
}) {
  const plainDesc = extractTextFromAdf(description);
  const plainComments = (Array.isArray(comments) ? comments : [])
    .map((c) => extractTextFromAdf(typeof c === "string" ? c : c?.body))
    .filter(Boolean)
    .join("\n");
  const fullText = [summary, plainDesc, plainComments].filter(Boolean).join("\n");
  const artifacts = extractNetworkArtifacts(fullText);

  const scored = PLAYBOOKS.map((pb) => {
    let hits = 0;
    for (const rx of pb.patterns) {
      if (rx.test(fullText)) hits += 1;
    }
    if (pb.id === "routing_cidr" && artifacts.overlaps.length > 0) hits += 4;
    if (pb.id === "tls_proxy" && artifacts.httpCodes.some((c) => c >= 500)) hits += 2;
    if (pb.id === "linux_systemd" && artifacts.services.length > 0) hits += 2;
    return { pb, hits };
  }).sort((a, b) => b.hits - a.hits);

  const primary = scored[0].hits > 0 ? scored[0] : { pb: PLAYBOOKS[1], hits: 1 };
  const secondary = scored.slice(1).filter((s) => s.hits >= 2).slice(0, 2);

  // Severity calculation
  const sevCritical = /\b(prod|production|outage|down|p1|sev1|critical|502|503|504|oomkilled|all users)\b/i.test(fullText);
  const sevHigh =
    artifacts.overlaps.length > 0 ||
    /\b(high|p2|sev2|urgent|blocked|timeout|refused|nxdomain|expired)\b/i.test(fullText) ||
    /high|highest/i.test(String(priority));

  let severity = "P3 Medium";
  if (sevCritical) severity = "P1 Critical";
  else if (sevHigh) severity = "P2 High";
  else if (/low|lowest/i.test(String(priority))) severity = "P4 Low";

  const confidence = Math.min(98, 52 + primary.hits * 11 + (artifacts.ips.length ? 6 : 0) + (artifacts.ports.length ? 5 : 0));

  const commands = [
    ...primary.pb.buildCommands(artifacts),
    ...secondary.flatMap((s) => s.pb.buildCommands(artifacts).slice(0, 1))
  ].slice(0, 6);

  const checklist = [
    ...primary.pb.checklist,
    ...artifacts.overlaps.map((o) => `Resolve CIDR overlap: ${o.reason}`)
  ];

  const domainsMatched = [primary.pb.domain, ...secondary.map((s) => s.pb.domain)];

  return {
    issueKey,
    summary,
    severity,
    confidence,
    primaryDomain: primary.pb.domain,
    domainsMatched,
    rootCauseSummary: primary.pb.summary,
    artifacts,
    commands,
    checklist,
    analyzedAt: new Date().toISOString()
  };
}

export function buildTriageMarkdown(triage) {
  const lines = [
    `## NetPulse Ops — Incident Triage (${triage.issueKey})`,
    `- **Severity:** ${triage.severity} | **Confidence:** ${triage.confidence}%`,
    `- **Primary Domain:** ${triage.primaryDomain}`,
    `- **Hypothesis:** ${triage.rootCauseSummary}`
  ];

  if (triage.artifacts.overlaps.length > 0) {
    lines.push("", "### CIDR Overlap Alerts");
    for (const ov of triage.artifacts.overlaps) {
      lines.push(`- **[HIGH]** ${ov.reason}`);
    }
  }

  lines.push("", "### Extracted Network Telemetry");
  lines.push(`- **IPs:** ${triage.artifacts.ips.join(", ") || "None"}`);
  lines.push(`- **CIDRs:** ${triage.artifacts.cidrs.map((c) => `${c.canonical} (${c.usableHosts} hosts)`).join(", ") || "None"}`);
  lines.push(`- **Ports:** ${triage.artifacts.ports.map((p) => `${p.port}/${p.service}`).join(", ") || "None"}`);
  lines.push(`- **Services:** ${triage.artifacts.services.join(", ") || "None"}`);

  lines.push("", "### Recommended Linux / Network Verification Commands", "```bash");
  for (const cmd of triage.commands) lines.push(cmd);
  lines.push("```", "", "### Triage Checklist");
  for (const step of triage.checklist) lines.push(`- [ ] ${step}`);

  return lines.join("\n");
}

export function buildJiraAdfComment(triage) {
  const content = [
    {
      type: "heading",
      attrs: { level: 3 },
      content: [{ type: "text", text: `⚡ NetPulse Ops Triage Brief — ${triage.issueKey}` }]
    },
    {
      type: "paragraph",
      content: [
        { type: "text", text: "Severity: ", marks: [{ type: "strong" }] },
        { type: "text", text: `${triage.severity}   |   ` },
        { type: "text", text: "Domain: ", marks: [{ type: "strong" }] },
        { type: "text", text: `${triage.primaryDomain} (${triage.confidence}% confidence)` }
      ]
    },
    {
      type: "paragraph",
      content: [
        { type: "text", text: "Root-Cause Hypothesis: ", marks: [{ type: "strong" }] },
        { type: "text", text: triage.rootCauseSummary }
      ]
    }
  ];

  if (triage.artifacts.overlaps.length > 0) {
    content.push({
      type: "paragraph",
      content: [
        { type: "text", text: "CIDR Overlap Warning: ", marks: [{ type: "strong" }] },
        { type: "text", text: triage.artifacts.overlaps.map((o) => o.reason).join("; ") }
      ]
    });
  }

  content.push(
    {
      type: "codeBlock",
      attrs: { language: "bash" },
      content: [{ type: "text", text: triage.commands.join("\n") }]
    },
    {
      type: "bulletList",
      content: triage.checklist.map((item) => ({
        type: "listItem",
        content: [{ type: "paragraph", content: [{ type: "text", text: item }] }]
      }))
    }
  );

  return { type: "doc", version: 1, content };
}
