import { DEFAULT_BASE_URL } from "./api-client";
import { normalizeThreshold } from "./policy";
import type { ScanConfig, ScanType } from "./types";

const SCAN_TYPE_ALIASES: Readonly<Record<string, ScanType>> = {
  stc: "security",
  sca: "licenses",
};
const SCAN_TYPES: ReadonlySet<string> = new Set<ScanType>([
  "security",
  "licenses",
  "sensitive",
  "all",
]);

function isScanType(value: string): value is ScanType {
  return SCAN_TYPES.has(value);
}

export function normalizeScanType(value = "all"): ScanType {
  const key = value.trim().toLowerCase();
  const normalized = SCAN_TYPE_ALIASES[key] ?? key;
  if (!isScanType(normalized)) throw new Error(`Invalid scan type: ${value}`);
  return normalized;
}

/** Whether a scan of `scanType` collects and evaluates `category` results. */
export function scanIncludes(
  scanType: ScanType,
  category: Exclude<ScanType, "all">,
): boolean {
  return scanType === "all" || scanType === category;
}

export interface ConfigValues {
  token?: string | undefined;
  baseUrl?: string | undefined;
  repository?: string | undefined;
  branch?: string | undefined;
  projectName?: string | undefined;
  scanType?: string | undefined;
  debug?: boolean | string | undefined;
  failOnSeverity?: string | undefined;
  failOnLicenseConflict?: boolean | string | undefined;
  failOnLicenseRisk?: boolean | string | undefined;
  failOnSensitiveSeverity?: string | undefined;
  timeoutSeconds?: number | string | undefined;
  pollIntervalSeconds?: number | string | undefined;
}

export function parseBoolean(
  value: boolean | string | undefined,
  name: string,
  defaultValue = false,
): boolean {
  if (typeof value === "boolean") return value;
  const normalized = value?.trim().toLowerCase() ?? "";
  if (normalized === "") return defaultValue;
  if (normalized === "true") return true;
  if (normalized === "false") return false;
  throw new Error(`${name} must be true or false`);
}

export function parsePositiveNumber(
  value: number | string | undefined,
  name: string,
  defaultValue: number,
): number {
  const number =
    value === undefined || value === "" ? defaultValue : Number(value);
  if (!Number.isFinite(number) || number <= 0)
    throw new Error(`${name} must be a positive number`);
  return number;
}

export function buildConfig(values: ConfigValues): ScanConfig {
  if (!values.token) throw new Error("token is required");
  if (!values.repository) throw new Error("repository is required");
  if (!values.branch) throw new Error("branch is required");
  return {
    token: values.token,
    baseUrl: values.baseUrl || DEFAULT_BASE_URL,
    repository: values.repository,
    branch: values.branch,
    projectName: values.projectName || "",
    scanType: normalizeScanType(values.scanType || undefined),
    debug: parseBoolean(values.debug, "debug"),
    failOnSeverity: normalizeThreshold(values.failOnSeverity || undefined),
    failOnLicenseConflict: parseBoolean(
      values.failOnLicenseConflict,
      "fail-on-license-conflict",
      true,
    ),
    failOnLicenseRisk: parseBoolean(
      values.failOnLicenseRisk,
      "fail-on-license-risk",
    ),
    failOnSensitiveSeverity: normalizeThreshold(
      values.failOnSensitiveSeverity || undefined,
      "fail-on-sensitive-severity",
    ),
    timeoutMs:
      parsePositiveNumber(values.timeoutSeconds, "timeout-seconds", 1200) *
      1000,
    pollIntervalMs:
      parsePositiveNumber(
        values.pollIntervalSeconds,
        "poll-interval-seconds",
        10,
      ) * 1000,
  };
}
