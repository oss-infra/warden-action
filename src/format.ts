import { scanIncludes } from "./config";
import { bySeverity } from "./policy";
import type {
  License,
  LicenseConflict,
  PolicyResult,
  ScanConfig,
  ScanResults,
  SensitiveRisk,
  Vulnerability,
} from "./types";

type ReportConfig = Pick<ScanConfig, "repository" | "branch" | "scanType">;
type ReportResults = Pick<
  ScanResults,
  | "status"
  | "projectName"
  | "projectId"
  | "scanId"
  | "shareLink"
  | "projectPackage"
  | "licensePackage"
  | "vulnerabilities"
  | "licenses"
  | "sensitiveRisks"
>;

export type ResultLabel = "FAILED" | "PASSED";

export function resultLabel(policy: Pick<PolicyResult, "failed">): ResultLabel {
  return policy.failed ? "FAILED" : "PASSED";
}

export function vulnerabilityMessage(item: Vulnerability): string {
  const proof = item.vulDependenceProofs?.[0];
  const details = [
    item.subject || item.cveNo || `Vulnerability ${item.id ?? "unknown"}`,
    `severity=${item.rank || "unknown"}`,
  ];
  if (proof?.vulComponent)
    details.push(
      `component=${proof.vulComponent}@${proof.vulCurrentVersion || "?"}`,
    );
  if (proof?.vulFixVersion) details.push(`fix=${proof.vulFixVersion}`);
  return details.join(" | ");
}

export function licenseRiskMessage(item: License): string {
  const component = `${item.name || "unknown"}@${item.version || "?"}`;
  return `License risk: ${component} | license=${item.license || "unknown"}`;
}

export function licenseConflictMessage(item: LicenseConflict): string {
  // Several components can conflict with the same project license.
  const component = item.name ? `${item.name}@${item.version || "?"} | ` : "";
  const message = `License conflict: ${component}${item.projectLicense || "?"} / ${item.sbomLicense || "?"}`;
  return item.explanation ? `${message} | ${item.explanation}` : message;
}

export function sensitiveRiskMessage(item: SensitiveRisk): string {
  const location = item.sensitiveInfo;
  const details = [
    `Sensitive information: ${item.subject || item.type || `risk ${item.id ?? "unknown"}`}`,
    `severity=${item.rank || "unknown"}`,
  ];
  if (item.type) details.push(`type=${item.type}`);
  if (location?.filePath) details.push(`file=${location.filePath}`);
  if (location?.ruleCode) details.push(`rule=${location.ruleCode}`);
  return details.join(" | ");
}

export interface Finding {
  message: string;
  /** Whether this finding makes the policy fail. */
  blocking: boolean;
}

/** One list per result category, with vulnerabilities and sensitive information risks most severe first. */
export function findingGroups(
  config: Pick<ScanConfig, "failOnLicenseRisk" | "failOnLicenseConflict">,
  results: Pick<ScanResults, "vulnerabilities" | "sensitiveRisks">,
  policy: PolicyResult,
): Finding[][] {
  const blockingVulnerabilities = new Set(policy.blockingVulnerabilities);
  const blockingSensitiveRisks = new Set(policy.blockingSensitiveRisks);
  return [
    bySeverity(results.vulnerabilities).map((item) => ({
      message: vulnerabilityMessage(item),
      blocking: blockingVulnerabilities.has(item),
    })),
    policy.licenseRisks.map((item) => ({
      message: licenseRiskMessage(item),
      blocking: config.failOnLicenseRisk,
    })),
    policy.licenseConflicts.map((item) => ({
      message: licenseConflictMessage(item),
      blocking: config.failOnLicenseConflict,
    })),
    bySeverity(results.sensitiveRisks).map((item) => ({
      message: sensitiveRiskMessage(item),
      blocking: blockingSensitiveRisks.has(item),
    })),
  ];
}

/** Plain-text summary that lists only the categories the scan type covers. */
export function summary(
  config: Pick<ScanConfig, "scanType">,
  results: Pick<
    ScanResults,
    "vulnerabilities" | "sensitiveRisks" | "shareLink"
  >,
  policy: PolicyResult,
): string {
  const includes = (category: "security" | "licenses" | "sensitive") =>
    scanIncludes(config.scanType, category);
  return [
    `Result: ${resultLabel(policy)}`,
    includes("security")
      ? `Vulnerabilities: ${results.vulnerabilities.length} (${policy.blockingVulnerabilities.length} blocking)`
      : null,
    includes("licenses")
      ? `License risks: ${policy.licenseRisks.length}`
      : null,
    includes("licenses")
      ? `License conflicts: ${policy.licenseConflicts.length}`
      : null,
    includes("sensitive")
      ? `Sensitive information risks: ${results.sensitiveRisks.length} (${policy.blockingSensitiveRisks.length} blocking)`
      : null,
    results.shareLink ? `Report: ${results.shareLink}` : null,
  ]
    .filter((line): line is string => line !== null)
    .join("\n");
}

export interface StructuredReport {
  schemaVersion: "1.1";
  target: ReportConfig;
  scan: Pick<
    ScanResults,
    "status" | "projectName" | "projectId" | "scanId" | "shareLink"
  > & {
    projectPackage: string;
    licensePackage: string;
  };
  result: ResultLabel;
  summary: {
    vulnerabilities: number;
    blockingVulnerabilities: number;
    licenseRisks: number;
    licenseConflicts: number;
    sensitiveRisks: number;
    blockingSensitiveRisks: number;
  };
  details: Omit<PolicyResult, "failed"> & {
    vulnerabilities: Vulnerability[];
    licenses: ScanResults["licenses"];
    sensitiveRisks: SensitiveRisk[];
  };
}

export function structuredReport(
  config: ReportConfig,
  results: ReportResults,
  policy: PolicyResult,
): StructuredReport {
  return {
    schemaVersion: "1.1",
    target: {
      repository: config.repository,
      branch: config.branch,
      scanType: config.scanType,
    },
    scan: {
      status: results.status,
      projectName: results.projectName,
      projectId: results.projectId,
      scanId: results.scanId,
      shareLink: results.shareLink,
      projectPackage: results.projectPackage,
      licensePackage: results.licensePackage,
    },
    result: resultLabel(policy),
    summary: {
      vulnerabilities: results.vulnerabilities.length,
      blockingVulnerabilities: policy.blockingVulnerabilities.length,
      licenseRisks: policy.licenseRisks.length,
      licenseConflicts: policy.licenseConflicts.length,
      sensitiveRisks: results.sensitiveRisks.length,
      blockingSensitiveRisks: policy.blockingSensitiveRisks.length,
    },
    details: {
      vulnerabilities: results.vulnerabilities,
      licenses: results.licenses,
      sensitiveRisks: results.sensitiveRisks,
      blockingVulnerabilities: policy.blockingVulnerabilities,
      licenseRisks: policy.licenseRisks,
      licenseConflicts: policy.licenseConflicts,
      blockingSensitiveRisks: policy.blockingSensitiveRisks,
    },
  };
}
