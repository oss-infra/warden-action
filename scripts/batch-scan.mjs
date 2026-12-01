#!/usr/bin/env node
// Scan repositories listed in a GitHub org CSV export with the warden CLI,
// save one JSON report per repository, and append warden_* summary columns to the CSV.
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";

const HELP = `Usage: node scripts/batch-scan.mjs [options]

Options:
  --csv <file>           CSV to read and update (default: antgroup.csv)
  --out <dir>            Report directory (default: reports)
  --languages <list>     primary_language filter (default: Go,Python,Java,TypeScript)
  --concurrency <n>      Parallel scans, 1-3 (default: 3)
  --force                Rescan even if a report already exists
  --help                 Show help

Each repository is scanned at its default branch, taken from the CSV's
default_branch column. If default_branch is empty, main is tried first and
then master. The branch actually scanned is written to warden_branch.

Archived, private, forked, and empty repositories are skipped. GITHUB_TOKEN is
optional: when it is set (in the environment or .env), archived/private/fork
status is checked live through the GitHub API. When it is not set, no GitHub
API calls are made and the CSV's is_archived, visibility, and is_fork columns
are used instead.

Run from the repository root so the CLI loads YUANXI_TOKEN from .env.
Existing reports are reused, so an interrupted run can simply be restarted.
`;

const { values: opts } = parseArgs({
  options: {
    csv: { type: "string", default: "antgroup.csv" },
    out: { type: "string", default: "reports" },
    languages: { type: "string", default: "Go,Python,Java,TypeScript" },
    concurrency: { type: "string", default: "3" },
    force: { type: "boolean", default: false },
    help: { type: "boolean", default: false },
  },
});
if (opts.help) {
  process.stdout.write(HELP);
  process.exit(0);
}

const root = path.resolve(import.meta.dirname, "..");
const envFile = path.join(root, ".env");
if (fs.existsSync(envFile)) process.loadEnvFile(envFile);
const githubToken = process.env.GITHUB_TOKEN;
const cli = path.join(root, "dist/cli/index.js");
const csvPath = path.resolve(opts.csv);
const reportsDir = path.resolve(opts.out);
const languages = new Set(opts.languages.split(",").map((s) => s.trim()));
// Yuanxi has only three scan workers online.
const MAX_CONCURRENCY = 3;
const concurrency = Number(opts.concurrency);
if (
  !Number.isInteger(concurrency) ||
  concurrency < 1 ||
  concurrency > MAX_CONCURRENCY
)
  throw new Error(
    `--concurrency must be an integer from 1 to ${MAX_CONCURRENCY}`,
  );

const COLUMNS = [
  "warden_result",
  "warden_branch",
  "warden_security_risk",
  "warden_compliance_risk",
  "warden_vulnerabilities",
  "warden_critical",
  "warden_high",
  "warden_blocking_vulnerabilities",
  "warden_license_risks",
  "warden_license_conflicts",
  "warden_sensitive_risks",
  "warden_blocking_sensitive_risks",
  "warden_report",
  "warden_scanned_at",
  "warden_note",
];

function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') {
        field += '"';
        i += 1;
      } else if (c === '"') quoted = false;
      else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") {
      row.push(field);
      field = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i += 1;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else field += c;
  }
  if (field !== "" || row.length) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

const csvField = (v) => (/[",\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);

const log = (message) =>
  console.error(`${new Date().toISOString().slice(11, 19)} ${message}`);

// Returns { archived, private, fork } from GitHub, null if not found, or undefined on other failures.
async function githubRepo(nameWithOwner) {
  try {
    const response = await fetch(
      `https://api.github.com/repos/${nameWithOwner}`,
      {
        headers: {
          Accept: "application/vnd.github+json",
          Authorization: `Bearer ${githubToken}`,
          "X-GitHub-Api-Version": "2022-11-28",
        },
        signal: AbortSignal.timeout(30_000),
      },
    );
    if (response.status === 404) return null;
    if (!response.ok) {
      log(
        `GitHub API ${response.status} for ${nameWithOwner}; using CSV values`,
      );
      return undefined;
    }
    const repo = await response.json();
    return { archived: repo.archived, private: repo.private, fork: repo.fork };
  } catch (error) {
    log(
      `GitHub API failed for ${nameWithOwner} (${error.message}); using CSV values`,
    );
    return undefined;
  }
}

function scan(url, branch) {
  return new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [cli, "--repository", url, "--branch", branch, "--json"],
      { cwd: root, stdio: ["ignore", "pipe", "pipe"] },
    );
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

function summarize(file) {
  const report = JSON.parse(fs.readFileSync(file, "utf8"));
  const vulns = report.details?.vulnerabilities ?? [];
  const s = report.summary;
  // Reports older than schema 1.1 have no sensitive information fields.
  const blockingSensitive = s.blockingSensitiveRisks ?? 0;
  return {
    warden_result: report.result,
    warden_branch: report.target.branch,
    warden_security_risk:
      s.blockingVulnerabilities + blockingSensitive > 0 ? "是" : "否",
    warden_compliance_risk:
      s.licenseRisks + s.licenseConflicts > 0 ? "是" : "否",
    warden_vulnerabilities: String(s.vulnerabilities),
    warden_critical: String(vulns.filter((v) => v.rank === "严重").length),
    warden_high: String(vulns.filter((v) => v.rank === "高危").length),
    warden_blocking_vulnerabilities: String(s.blockingVulnerabilities),
    warden_license_risks: String(s.licenseRisks),
    warden_license_conflicts: String(s.licenseConflicts),
    warden_sensitive_risks: String(s.sensitiveRisks ?? ""),
    warden_blocking_sensitive_risks: String(s.blockingSensitiveRisks ?? ""),
    warden_report: path.relative(path.dirname(csvPath), file),
    warden_scanned_at: fs.statSync(file).mtime.toISOString(),
    warden_note: "",
  };
}

const rows = parseCsv(fs.readFileSync(csvPath, "utf8"));
const header = [...rows[0].filter((h) => !COLUMNS.includes(h)), ...COLUMNS];
const records = rows
  .slice(1)
  .map((r) => Object.fromEntries(rows[0].map((h, i) => [h, r[i] ?? ""])));

function writeCsv() {
  const text =
    [header, ...records.map((r) => header.map((h) => r[h] ?? ""))]
      .map((r) => r.map(csvField).join(","))
      .join("\n") + "\n";
  fs.writeFileSync(`${csvPath}.tmp`, text);
  fs.renameSync(`${csvPath}.tmp`, csvPath);
}

const backup = `${csvPath}.bak`;
if (!fs.existsSync(backup)) fs.copyFileSync(csvPath, backup);
fs.mkdirSync(reportsDir, { recursive: true });

log(
  githubToken
    ? "GITHUB_TOKEN set; checking archived/private/fork status via GitHub API"
    : "GITHUB_TOKEN not set; using CSV is_archived/visibility/is_fork",
);
const queue = [];
for (const rec of records) {
  for (const c of COLUMNS) rec[c] = "";
  if (!languages.has(rec.primary_language)) continue;
  let archived = rec.is_archived === "true";
  let isPrivate = rec.visibility !== "PUBLIC";
  let fork = rec.is_fork === "true";
  const live = githubToken ? await githubRepo(rec.name_with_owner) : undefined;
  if (live) ({ archived, private: isPrivate, fork } = live);
  if (live === null) rec.warden_note = "跳过：GitHub 上不存在或无权访问";
  else if (isPrivate) rec.warden_note = "跳过：私有仓库";
  else if (archived) rec.warden_note = "跳过：已归档仓库";
  else if (fork) rec.warden_note = "跳过：Fork 仓库";
  else if (rec.is_empty === "true") rec.warden_note = "跳过：空仓库";
  if (rec.warden_note) rec.warden_result = "SKIPPED";
  else queue.push(rec);
}
const total = queue.length;
log(`Selected ${total} repositories, concurrency ${concurrency}`);
writeCsv();

let done = 0;
async function worker() {
  for (let rec = queue.shift(); rec; rec = queue.shift()) {
    const name = rec.name_with_owner.replace("/", "__");
    const file = path.join(reportsDir, `${name}.json`);
    const errorFile = path.join(reportsDir, `${name}.error.txt`);
    const branches = rec.default_branch
      ? [rec.default_branch]
      : ["main", "master"];
    let target = `${rec.name_with_owner}@${branches.join("|")}`;
    if (opts.force || !fs.existsSync(file)) {
      let result;
      for (const branch of branches) {
        target = `${rec.name_with_owner}@${branch}`;
        log(`start ${target}`);
        result = await scan(rec.url, branch);
        if (!result.stderr.includes("分支不存在")) break;
      }
      const { code, stdout, stderr } = result;
      let ok = code === 0 || code === 1;
      if (ok) {
        try {
          JSON.parse(stdout);
        } catch {
          ok = false;
        }
      }
      if (ok) {
        fs.writeFileSync(file, stdout);
        fs.rmSync(errorFile, { force: true });
      } else {
        fs.rmSync(file, { force: true });
        fs.writeFileSync(errorFile, stderr);
        const message = stderr
          .split("\n")
          .filter((l) => l.startsWith("warden:"))
          .pop();
        rec.warden_result = "ERROR";
        rec.warden_branch = branches.join("|");
        rec.warden_note = message
          ? message.replace(/^warden:\s*/, "")
          : `exit ${code}`;
      }
    }
    if (fs.existsSync(file)) Object.assign(rec, summarize(file));
    done += 1;
    writeCsv();
    log(
      `[${done}/${total}] ${target}: ${rec.warden_result} ${rec.warden_note}`,
    );
  }
}

process.on("SIGINT", () => {
  writeCsv();
  log(`Interrupted after ${done}/${total}; rerun to resume`);
  process.exit(130);
});

await Promise.all(Array.from({ length: concurrency }, worker));
log(`Done. Updated ${csvPath}`);
