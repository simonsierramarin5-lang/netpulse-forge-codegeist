import test from "node:test";
import assert from "node:assert/strict";
import {
  analyzeIncident,
  buildJiraAdfComment,
  buildTriageMarkdown,
  detectCidrOverlaps,
  extractTextFromAdf,
  parseCidr
} from "../src/forensics.js";

test("parseCidr computes accurate IPv4 subnet boundaries and RFC1918 scope", () => {
  const sub = parseCidr("10.20.2.15/24");
  assert.equal(sub.canonical, "10.20.2.0/24");
  assert.equal(sub.netmask, "255.255.255.0");
  assert.equal(sub.network, "10.20.2.0");
  assert.equal(sub.broadcast, "10.20.2.255");
  assert.equal(sub.firstHost, "10.20.2.1");
  assert.equal(sub.lastHost, "10.20.2.254");
  assert.equal(sub.usableHosts, 254);
  assert.match(sub.scope, /RFC1918/);
  assert.equal(parseCidr("999.1.1.1/24"), null);
});

test("detectCidrOverlaps catches colliding subnets and ignores disjoint networks", () => {
  const parsed = ["10.20.0.0/22", "10.20.2.0/24", "192.168.50.0/24"].map(parseCidr);
  const overlaps = detectCidrOverlaps(parsed);
  assert.equal(overlaps.length, 1);
  assert.equal(overlaps[0].a, "10.20.0.0/22");
  assert.equal(overlaps[0].b, "10.20.2.0/24");
});

test("analyzeIncident extracts telemetry, classifies P1 firewall/502 outage, and builds valid ADF", () => {
  const adf = {
    type: "doc",
    version: 1,
    content: [
      {
        type: "paragraph",
        content: [
          {
            type: "text",
            text: "Production nginx.service returns 502 Bad Gateway connecting to 10.20.4.18:8443 after firewalld reload."
          }
        ]
      }
    ]
  };
  assert.match(extractTextFromAdf(adf), /nginx\.service/);

  const triage = analyzeIncident({
    issueKey: "NET-402",
    summary: "Prod API 502 outage",
    description: adf,
    priority: "Highest"
  });

  assert.equal(triage.severity, "P1 Critical");
  assert.ok(triage.artifacts.ips.includes("10.20.4.18"));
  assert.ok(triage.artifacts.ports.some((p) => p.port === 8443));
  assert.ok(triage.artifacts.services.includes("nginx.service"));
  assert.ok(triage.commands.length >= 3);

  const md = buildTriageMarkdown(triage);
  assert.match(md, /NetPulse Ops/);
  assert.match(md, /NET-402/);

  const comment = buildJiraAdfComment(triage);
  assert.equal(comment.type, "doc");
  assert.equal(comment.version, 1);
  assert.ok(comment.content.some((n) => n.type === "codeBlock"));
});

test("analyzeIncident flags CIDR overlap alerts in routing tickets", () => {
  const triage = analyzeIncident({
    issueKey: "NET-425",
    summary: "VPN routing failure",
    description: "Subnet 10.20.2.0/24 conflicts with new tunnel 10.20.0.0/22 on VLAN 20."
  });
  assert.equal(triage.artifacts.overlaps.length, 1);
  assert.equal(triage.primaryDomain, "IPv4 Routing / CIDR Subnetting");
});
