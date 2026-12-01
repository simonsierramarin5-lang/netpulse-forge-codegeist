import Resolver from "@forge/resolver";
import api, { route } from "@forge/api";
import {
  analyzeIncident,
  buildJiraAdfComment,
  buildTriageMarkdown,
  detectCidrOverlaps,
  parseCidr
} from "./forensics.js";

const resolver = new Resolver();

async function fetchJiraIssue(issueKey) {
  const response = await api
    .asApp()
    .requestJira(route`/rest/api/3/issue/${issueKey}?fields=summary,description,priority,status,labels,comment`, {
      headers: { Accept: "application/json" }
    });

  if (!response.ok) {
    const errText = await response.text();
    throw new Error(`Jira API ${response.status}: ${errText.slice(0, 200)}`);
  }
  return response.json();
}

async function analyzeJiraIssueByKey(issueKey) {
  const issue = await fetchJiraIssue(issueKey);
  const fields = issue.fields || {};
  const comments = fields.comment?.comments || [];
  return analyzeIncident({
    issueKey: issue.key || issueKey,
    summary: fields.summary || "",
    description: fields.description || "",
    priority: fields.priority?.name || "Medium",
    comments
  });
}

// --- Custom UI Panel Resolvers ---
resolver.define("getIssueTriage", async ({ context }) => {
  const issueKey = context?.extension?.issue?.key;
  if (!issueKey) {
    throw new Error("Missing Jira issue key in Forge context.");
  }
  return analyzeJiraIssueByKey(issueKey);
});

resolver.define("inspectCidr", async ({ payload }) => {
  const rawList = String(payload?.cidrs || "")
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const parsed = rawList.map(parseCidr).filter(Boolean);
  const overlaps = detectCidrOverlaps(parsed);
  return { parsed, overlaps };
});

resolver.define("postTriageComment", async ({ context, payload }) => {
  const issueKey = payload?.issueKey || context?.extension?.issue?.key;
  if (!issueKey) throw new Error("Missing Jira issue key.");

  const triage = payload?.triage || (await analyzeJiraIssueByKey(issueKey));
  const body = buildJiraAdfComment(triage);

  const response = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ body })
  });

  if (!response.ok) {
    const errText = await response.text();
    throw new Error(`Failed to post comment (${response.status}): ${errText.slice(0, 180)}`);
  }

  const created = await response.json();
  return { ok: true, commentId: created.id, issueKey };
});

export const handler = resolver.getDefinitions();

// --- Rovo Agent Actions ---
export async function analyzeNetworkIssueAction(payload) {
  const issueKey = String(payload?.issueKey || "").trim().toUpperCase();
  if (!issueKey) {
    return { error: "Please provide a valid Jira issue key (for example, NET-402)." };
  }
  const triage = await analyzeJiraIssueByKey(issueKey);
  return {
    issueKey: triage.issueKey,
    severity: triage.severity,
    confidence: triage.confidence,
    primaryDomain: triage.primaryDomain,
    rootCauseSummary: triage.rootCauseSummary,
    overlaps: triage.artifacts.overlaps,
    commands: triage.commands,
    markdownBrief: buildTriageMarkdown(triage)
  };
}

export async function inspectCidrSubnetsAction(payload) {
  const rawList = String(payload?.cidrs || "")
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const subnets = rawList.map(parseCidr).filter(Boolean);
  const overlaps = detectCidrOverlaps(subnets);
  return {
    count: subnets.length,
    subnets,
    overlaps,
    hasConflict: overlaps.length > 0
  };
}

export async function postTriageBriefAction(payload) {
  const issueKey = String(payload?.issueKey || "").trim().toUpperCase();
  if (!issueKey) {
    return { ok: false, error: "Please provide a valid Jira issue key." };
  }
  const triage = await analyzeJiraIssueByKey(issueKey);
  const body = buildJiraAdfComment(triage);
  const response = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ body })
  });

  if (!response.ok) {
    return { ok: false, status: response.status, error: "Could not post comment to Jira issue." };
  }
  const created = await response.json();
  return {
    ok: true,
    issueKey,
    commentId: created.id,
    severity: triage.severity,
    primaryDomain: triage.primaryDomain
  };
}
