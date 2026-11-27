import crypto from "node:crypto";
import { scanIncludes } from "./config";
import type {
  License,
  LicenseConflict,
  LicensePageData,
  PageData,
  ScanConfig,
  ScannerClient,
  ScanResults,
  ScanStatus,
  SensitiveInfoPageData,
  SensitiveRisk,
  Vulnerability,
  VulnerabilityStatus,
} from "./types";

export const COMPLETE_STATUS = "扫描完成";
const DEFAULT_PAGE_SIZE = 300;
// /sensitive-info accepts at most 120 items per page.
const SENSITIVE_PAGE_SIZE = 120;
// Guards against endpoints that keep returning full pages without totalPages.
const MAX_PAGES = 1000;
const EXCLUDED_VULNERABILITY_STATUSES: ReadonlySet<string> =
  new Set<VulnerabilityStatus>(["已修复", "误报", "忽略"]);
// Sensitive-info status codes: 5 fixed, 6-7 false positive, 9 ignored.
const EXCLUDED_SENSITIVE_STATUSES: ReadonlySet<number> = new Set([5, 6, 7, 9]);
// Matched content Yuanxi may return; dropped so leaked secrets stay out of outputs and artifacts.
const EVIDENCE_FIELDS = ["evidence", "evidenceText", "highLightLineList"];

export function isCountedVulnerability(item: Vulnerability): boolean {
  return !item.status || !EXCLUDED_VULNERABILITY_STATUSES.has(item.status);
}

export function isCountedSensitiveRisk(item: SensitiveRisk): boolean {
  return !EXCLUDED_SENSITIVE_STATUSES.has(Number(item.status));
}

function withoutEvidence(item: SensitiveRisk): SensitiveRisk {
  if (!item.sensitiveInfo) return item;
  const sensitiveInfo = { ...item.sensitiveInfo };
  for (const field of EVIDENCE_FIELDS) delete sensitiveInfo[field];
  return { ...item, sensitiveInfo };
}

function sleep(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

export function normalizeRepository(repository: string): string {
  const value = repository.trim().replace(/\/+$/, "");
  if (
    /^https?:\/\/(?:www\.)?(?:github\.com|gitee\.com)\//i.test(value) &&
    !value.endsWith(".git")
  ) {
    return `${value}.git`;
  }
  return value;
}

export function makeProjectName(repository: string, branch: string): string {
  const repositoryName =
    repository
      .replace(/\.git$/, "")
      .split(/[/:]/)
      .pop() || "repository";
  const readable = `${repositoryName}-${branch}`.replace(
    /[^a-zA-Z0-9\u3400-\u9fff]/g,
    "-",
  );
  if (readable.length <= 30) return readable;
  const hash = crypto
    .createHash("sha256")
    .update(`${repository}:${branch}`)
    .digest("hex")
    .slice(0, 7);
  return `${readable.slice(0, 22)}-${hash}`;
}

export function validateProjectName(projectName: string): string {
  const length = Array.from(projectName).length;
  if (length < 1 || length > 30)
    throw new Error("project-name must contain 1 to 30 characters");
  return projectName;
}

function isLastPage(
  page: number,
  totalPages: PageData<unknown>["totalPages"],
  pageIsShort: boolean,
): boolean {
  const total = Number(totalPages);
  const last =
    totalPages != null && Number.isFinite(total) ? page >= total : pageIsShort;
  if (!last && page >= MAX_PAGES)
    throw new Error(`Pagination exceeded ${MAX_PAGES} pages; aborting`);
  return last;
}

export async function collectPages<T>(
  fetchPage: (page: number, size: number) => Promise<PageData<T>>,
  pageSize = DEFAULT_PAGE_SIZE,
): Promise<T[]> {
  const items: T[] = [];
  for (let page = 1; ; page += 1) {
    const data = await fetchPage(page, pageSize);
    const pageItems = data.itemList ?? [];
    items.push(...pageItems);
    if (isLastPage(page, data.totalPages, pageItems.length < pageSize)) break;
  }
  return items;
}

export interface WaitOptions {
  timeoutMs: number;
  pollIntervalMs: number;
  sleep: (milliseconds: number) => Promise<void>;
  onStatus?: (status: string) => void;
}

interface PollOptions<T> extends WaitOptions {
  fetch: () => Promise<T>;
  /** Short status passed to onStatus and quoted in the timeout error. */
  describe: (value: T) => string;
  /** Returns true when done; throws to stop polling with an error. */
  isDone: (value: T) => boolean;
  timeoutMessage: (lastStatus: string) => string;
}

// Always fetches at least once, even when no time is left.
async function poll<T>(options: PollOptions<T>): Promise<T> {
  const startedAt = Date.now();
  for (;;) {
    const value = await options.fetch();
    const status = options.describe(value);
    options.onStatus?.(status);
    if (options.isDone(value)) return value;
    const remaining = options.timeoutMs - (Date.now() - startedAt);
    if (remaining <= 0) throw new Error(options.timeoutMessage(status));
    await options.sleep(Math.min(options.pollIntervalMs, remaining));
  }
}

export function waitForScan(
  client: Pick<ScannerClient, "getStatus">,
  scanId: string,
  options: WaitOptions,
): Promise<ScanStatus> {
  return poll({
    ...options,
    fetch: () => client.getStatus(scanId),
    describe: (data) => String(data.status ?? "unknown"),
    isDone: (data) => {
      const status = String(data.status ?? "unknown");
      if (status.includes("失败")) throw new Error(`Scan failed: ${status}`);
      return status === COMPLETE_STATUS;
    },
    timeoutMessage: (status) =>
      `Scan timed out after ${Math.ceil(options.timeoutMs / 1000)} seconds (last status: ${status})`,
  });
}

interface Report {
  dataStatus?: string | undefined;
  scanJobId?: string | number | undefined;
}

// Both states mean Yuanxi has no successful report, so waiting cannot help.
const UNAVAILABLE_REPORT_REASONS: ReadonlyMap<string, string> = new Map([
  ["FAILED", "the latest detection failed or was cancelled"],
  ["NOT_SCANNED", "no detection has run for this project"],
]);

function describeReport(report: Report): string {
  const status = String(report.dataStatus ?? "unknown");
  return report.scanJobId == null
    ? status
    : `${status} (scanJobId ${report.scanJobId})`;
}

function waitForReport<T extends Report>(
  name: string,
  fetch: () => Promise<T>,
  isCurrent: (report: T) => boolean,
  options: WaitOptions,
): Promise<T> {
  return poll({
    ...options,
    fetch,
    describe: describeReport,
    isDone: (report) => {
      if (isCurrent(report)) return true;
      const reason = UNAVAILABLE_REPORT_REASONS.get(String(report.dataStatus));
      if (reason)
        throw new Error(
          `${name} is unavailable: ${reason} (${describeReport(report)})`,
        );
      return false;
    },
    timeoutMessage: (status) =>
      `${name} was not ready before the timeout (last report: ${status})`,
  });
}

export async function collectLicensePages(
  client: Pick<ScannerClient, "getLicenses">,
  repoId: string,
  options: WaitOptions,
  pageSize = DEFAULT_PAGE_SIZE,
): Promise<{
  licenses: License[];
  licenseConflicts: LicenseConflict[];
  licensePackage: string;
}> {
  // /lisense has no scanJobId, so only the report state can be checked.
  const isReady = (data: LicensePageData) =>
    data.dataStatus == null || data.dataStatus === "READY";
  const firstPage = await waitForReport(
    "License report",
    () => client.getLicenses(repoId, 1, pageSize),
    isReady,
    options,
  );
  const licenses: License[] = [];
  const licenseConflicts: LicenseConflict[] = [];
  const seenConflicts = new Set<string>();
  let licensePackage = "";
  for (let page = 1; ; page += 1) {
    const data =
      page === 1 ? firstPage : await client.getLicenses(repoId, page, pageSize);
    licensePackage ||= data.packageName ?? data.package ?? "";
    const pageLicenses = data.sbomLicense ?? [];
    licenses.push(...pageLicenses);
    // Conflicts are project-level and repeated on every page.
    for (const conflict of data.projectLicenseConflict ?? []) {
      const key = JSON.stringify(conflict);
      if (!seenConflicts.has(key)) {
        seenConflicts.add(key);
        licenseConflicts.push(conflict);
      }
    }
    // Yuanxi returns the sbomLicense count as `total` instead of totalPages.
    const totalPages =
      data.totalPages ??
      (data.total == null
        ? undefined
        : Math.ceil(Number(data.total) / pageSize));
    if (isLastPage(page, totalPages, pageLicenses.length < pageSize)) break;
  }
  return { licenses, licenseConflicts, licensePackage };
}

export async function collectSensitiveRisks(
  client: Pick<ScannerClient, "getSensitiveInfo">,
  repoId: string,
  scanId: string,
  options: WaitOptions,
  pageSize = SENSITIVE_PAGE_SIZE,
): Promise<SensitiveRisk[]> {
  const name = `Sensitive information report of scan ${scanId}`;
  // Yuanxi serves the last successful report until a newer scan replaces it.
  const isCurrent = (report: SensitiveInfoPageData) =>
    report.dataStatus === "READY" &&
    report.scanJobId != null &&
    String(report.scanJobId) === scanId;
  const firstPage = await waitForReport(
    name,
    () => client.getSensitiveInfo(repoId, 1, pageSize),
    isCurrent,
    options,
  );
  const risks = await collectPages(async (page, size) => {
    if (page === 1) return firstPage;
    const report = await client.getSensitiveInfo(repoId, page, size);
    if (!isCurrent(report))
      throw new Error(
        `${name} changed while reading page ${page} (got ${describeReport(report)})`,
      );
    return report;
  }, pageSize);
  return risks.map(withoutEvidence);
}

export type ScanInput = Pick<
  ScanConfig,
  | "repository"
  | "branch"
  | "projectName"
  | "scanType"
  | "timeoutMs"
  | "pollIntervalMs"
>;

interface ScanHooks {
  sleep?: (milliseconds: number) => Promise<void>;
  onStatus?: (status: string) => void;
}

export async function runScan(
  client: ScannerClient,
  input: ScanInput,
  hooks: ScanHooks = {},
): Promise<ScanResults> {
  const repository = normalizeRepository(input.repository);
  const projectName = validateProjectName(
    input.projectName || makeProjectName(repository, input.branch),
  );
  const task = await client.createScan({
    projectName,
    repository,
    branch: input.branch,
  });
  if (!task.scanId || !task.projectId)
    throw new Error("Yuanxi did not return scanId and projectId");
  const scanId = String(task.scanId);
  const projectId = String(task.projectId);

  // The scan and every report it waits for share one timeout-seconds budget.
  const deadline = Date.now() + input.timeoutMs;
  const { onStatus } = hooks;
  const waitOptions = (subject?: string): WaitOptions => ({
    timeoutMs: Math.max(0, deadline - Date.now()),
    pollIntervalMs: input.pollIntervalMs,
    sleep: hooks.sleep ?? sleep,
    ...(onStatus
      ? {
          onStatus: (status: string) =>
            onStatus(subject ? `${subject} ${status}` : status),
        }
      : {}),
  });

  const status = await waitForScan(client, scanId, waitOptions());
  const vulnerabilities = scanIncludes(input.scanType, "security")
    ? (
        await collectPages((page, size) =>
          // Without riskCategory, the list also contains sensitive information risks.
          client.getVulnerabilities(projectId, page, size, {
            riskCategory: "COMPONENT",
          }),
        )
      ).filter(isCountedVulnerability)
    : [];
  const licenseData = scanIncludes(input.scanType, "licenses")
    ? await collectLicensePages(
        client,
        projectId,
        waitOptions("license report"),
      )
    : { licenses: [], licenseConflicts: [], licensePackage: "" };
  const sensitiveRisks = scanIncludes(input.scanType, "sensitive")
    ? (
        await collectSensitiveRisks(
          client,
          projectId,
          scanId,
          waitOptions("sensitive information report"),
        )
      ).filter(isCountedSensitiveRisk)
    : [];

  return {
    vulnerabilities,
    ...licenseData,
    sensitiveRisks,
    projectName,
    projectId,
    scanId,
    status: status.status,
    projectPackage: status.projectPackage ?? "",
    shareLink: status.shareLink ?? "",
  };
}
