import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");

const forensicsSrc = path.join(root, "src", "forensics.js");
const panelDir = path.join(root, "static", "panel");
const docsDir = path.join(root, "docs");

fs.copyFileSync(forensicsSrc, path.join(panelDir, "forensics.js"));
fs.mkdirSync(docsDir, { recursive: true });
for (const entry of fs.readdirSync(panelDir, { withFileTypes: true })) {
  if (entry.isFile()) {
    fs.copyFileSync(path.join(panelDir, entry.name), path.join(docsDir, entry.name));
  }
}
console.log("[sync-static] Synced src/forensics.js -> static/panel/ and mirrored -> docs/");
