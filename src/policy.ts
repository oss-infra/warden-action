import type { PolicyResult, ScanResults, Vulnerability } from "./types";

type Ranked = Pick<Vulnerability, "rank">;

// One row per level, lowest first: input value, vulnerability rank, and the
// sensitive information rank where it differs (Low/Medium/High match the input values).
const SEVERITY_LEVELS: readonly (readonly string[])[] = [
  ["warning", "警告", "warn"],
  ["low", "低危"],
  ["medium", "中危"],
  ["high", "高危"],
  ["critical", "严重", "urgent"],
];

const SEVERITY: ReadonlyMap<string, number> = new Map(
  SEVERITY_LEVELS.flatMap((names, index) =>
    names.map((name) => [name, index + 1] as const),
  ),
);

// Thresholds additionally accept "none"; it is never a valid rank.
const THRESHOLD: ReadonlyMap<string, number> = new Map([
  ...SEVERITY,
  ["none", Number.POSITIVE_INFINITY],
]);

export interface PolicyOptions {
  failOnSeverity?: string;
  failOnLicenseRisk?: boolean;
  failOnLicenseConflict?: boolean;
  failOnSensitiveSeverity?: string;
}

export function normalizeThreshold(
  value = "high",
  name = "fail-on-severity",
): string {
  const key = value.trim().toLowerCase();
  if (!THRESHOLD.has(key)) {
    throw new Error(`Invalid ${name}: ${value}`);
  }
  return key;
}

export function severityScore(item: Ranked): number {
  return (
    SEVERITY.get(
      String(item.rank ?? "")
        .trim()
        .toLowerCase(),
    ) ?? 0
  );
}

/** Most severe first; items of equal severity keep their order. */
export function bySeverity<T extends Ranked>(items: readonly T[]): T[] {
  return [...items].sort((a, b) => severityScore(b) - severityScore(a));
}

function atOrAbove<T extends Ranked>(
  items: readonly T[],
  threshold: string | undefined,
  name?: string,
): T[] {
  const minimum =
    THRESHOLD.get(normalizeThreshold(threshold, name)) ??
    Number.POSITIVE_INFINITY;
  return items.filter((item) => severityScore(item) >= minimum);
}

export function evaluatePolicy(
  results: Pick<
    ScanResults,
    "vulnerabilities" | "licenses" | "licenseConflicts" | "sensitiveRisks"
  >,
  options: PolicyOptions = {},
): PolicyResult {
  const blockingVulnerabilities = atOrAbove(
    results.vulnerabilities,
    options.failOnSeverity,
  );
  const blockingSensitiveRisks = atOrAbove(
    results.sensitiveRisks,
    options.failOnSensitiveSeverity,
    "fail-on-sensitive-severity",
  );
  const licenseRisks = results.licenses.filter(
    (item) => item.isRisk === true || item.isRisk === "true",
  );
  const licenseConflicts = results.licenseConflicts;
  const failed =
    blockingVulnerabilities.length > 0 ||
    blockingSensitiveRisks.length > 0 ||
    (options.failOnLicenseRisk === true && licenseRisks.length > 0) ||
    (options.failOnLicenseConflict === true && licenseConflicts.length > 0);

  return {
    failed,
    blockingVulnerabilities,
    licenseRisks,
    licenseConflicts,
    blockingSensitiveRisks,
  };
}
