import assert from "node:assert/strict";
import test from "node:test";
import {
  collectLicensePages,
  collectSensitiveRisks,
  isCountedSensitiveRisk,
  isCountedVulnerability,
  makeProjectName,
  normalizeRepository,
  runScan,
  validateProjectName,
  waitForScan,
} from "../src/scanner";
import type { ScannerClient, SensitiveInfoPageData } from "../src/types";

function sensitiveClient(
  ...reports: SensitiveInfoPageData[]
): Pick<ScannerClient, "getSensitiveInfo"> & { pages: number[] } {
  const pages: number[] = [];
  return {
    pages,
    // Replays the reports in order, then keeps returning the last one.
    getSensitiveInfo: async (_repoId, page) => {
      pages.push(page);
      const report = reports.length > 1 ? reports.shift() : reports[0];
      assert.ok(report);
      return report;
    },
  };
}

const noWait = {
  timeoutMs: 100,
  pollIntervalMs: 1,
  sleep: async () => {},
};

test("runs one scan and retrieves every result type", async () => {
  const calls: Array<[string, unknown]> = [];
  const statuses: string[] = [];
  const client: ScannerClient = {
    createScan: async (input) => {
      calls.push(["create", input]);
      return { scanId: "scan-1", projectId: "repo-1" };
    },
    getStatus: async () => ({
      status: "扫描完成",
      projectPackage: "JAVA(Maven)",
      shareLink: "https://example.test/report",
    }),
    getVulnerabilities: async () => ({
      totalPages: 1,
      itemList: [{ rank: "高危" }],
    }),
    getLicenses: async () => ({
      dataStatus: "READY",
      packageName: "maven",
      sbomLicense: [{ isRisk: true }],
      projectLicenseConflict: [{ sbomLicense: "GPL" }],
    }),
    getSensitiveInfo: async () => ({
      dataStatus: "READY",
      scanJobId: "scan-1",
      totalPages: 1,
      itemList: [
        { id: 1, rank: "High", status: 1 },
        { id: 2, rank: "High", status: 5 },
      ],
    }),
  };
  const result = await runScan(
    client,
    {
      repository: "https://github.com/acme/example.git",
      branch: "main",
      projectName: "",
      scanType: "all",
      timeoutMs: 100,
      pollIntervalMs: 1,
    },
    { sleep: async () => {}, onStatus: (status) => statuses.push(status) },
  );

  assert.equal(calls.length, 1);
  assert.equal(result.projectId, "repo-1");
  assert.equal(result.projectPackage, "JAVA(Maven)");
  assert.equal(result.licensePackage, "maven");
  assert.equal(result.vulnerabilities.length, 1);
  assert.equal(result.licenses.length, 1);
  assert.equal(result.licenseConflicts.length, 1);
  assert.deepEqual(result.sensitiveRisks, [{ id: 1, rank: "High", status: 1 }]);
  assert.deepEqual(statuses, [
    "扫描完成",
    "license report READY",
    "sensitive information report READY (scanJobId scan-1)",
  ]);
});

test("throws when polling reaches a failed state", async () => {
  const client: Pick<ScannerClient, "getStatus"> = {
    getStatus: async () => ({ status: "扫描失败" }),
  };
  await assert.rejects(
    waitForScan(client, "scan-1", {
      timeoutMs: 100,
      pollIntervalMs: 1,
      sleep: async () => {},
    }),
    /Scan failed/,
  );
});

test("times out when the scan never completes", async () => {
  const client: Pick<ScannerClient, "getStatus"> = {
    getStatus: async () => ({ status: "扫描中" }),
  };
  await assert.rejects(
    waitForScan(client, "scan-1", {
      timeoutMs: 5,
      pollIntervalMs: 1,
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    }),
    /timed out .*last status: 扫描中/,
  );
});

test("does not count resolved, false-positive, or ignored vulnerabilities", () => {
  const vulnerabilities = [
    { id: 1, status: "待处置" as const },
    { id: 2, status: "已修复" as const },
    { id: 3, status: "误报" as const },
    { id: 4, status: "忽略" as const },
    { id: 5 },
  ];

  assert.deepEqual(vulnerabilities.filter(isCountedVulnerability), [
    vulnerabilities[0],
    vulnerabilities[4],
  ]);
});

test("does not count fixed, false-positive, or ignored sensitive information risks", () => {
  const risks = [1, 2, 3, 5, 6, 7, 9].map((status) => ({ status }));

  assert.deepEqual([...risks, { id: 10 }].filter(isCountedSensitiveRisk), [
    { status: 1 },
    { status: 2 },
    { status: 3 },
    { id: 10 },
  ]);
});

test("collects all vulnerability pages before excluding statuses", async () => {
  const requestedPages: number[] = [];
  const filters: unknown[] = [];
  const client: ScannerClient = {
    createScan: async () => ({ scanId: "scan-1", projectId: "repo-1" }),
    getStatus: async () => ({ status: "扫描完成" }),
    getVulnerabilities: async (_repoId, page, size, filter) => {
      requestedPages.push(page);
      filters.push(filter);
      return page === 1
        ? {
            itemList: Array.from({ length: size }, () => ({
              status: "已修复" as const,
            })),
          }
        : { itemList: [{ status: "待处置" as const }] };
    },
    getLicenses: async () => ({}),
    getSensitiveInfo: async () =>
      assert.fail("security scans must not query sensitive information"),
  };

  const result = await runScan(
    client,
    {
      repository: "https://github.com/acme/example.git",
      branch: "main",
      projectName: "example-main",
      scanType: "security",
      timeoutMs: 100,
      pollIntervalMs: 1,
    },
    { sleep: async () => {} },
  );

  assert.deepEqual(requestedPages, [1, 2]);
  assert.deepEqual(result.vulnerabilities, [{ status: "待处置" }]);
  // Sensitive information risks are fetched from their own endpoint instead.
  assert.deepEqual(filters, [
    { riskCategory: "COMPONENT" },
    { riskCategory: "COMPONENT" },
  ]);
  assert.deepEqual(result.sensitiveRisks, []);
});

test("waits for this scan's sensitive information report and reads every page", async () => {
  const client = sensitiveClient(
    { dataStatus: "RUNNING" },
    {
      dataStatus: "READY",
      scanJobId: 1001,
      totalPages: 1,
      itemList: [{ id: 1 }],
    },
    {
      dataStatus: "READY",
      scanJobId: 1002,
      totalPages: 2,
      itemList: [{ id: 2 }],
    },
    {
      dataStatus: "READY",
      scanJobId: 1002,
      totalPages: 2,
      itemList: [{ id: 3 }],
    },
  );

  const risks = await collectSensitiveRisks(
    client,
    "repo-1",
    "1002",
    noWait,
    1,
  );

  assert.deepEqual(risks, [{ id: 2 }, { id: 3 }]);
  assert.deepEqual(client.pages, [1, 1, 1, 2]);
});

test("drops matched content from sensitive information risks", async () => {
  const location = {
    ruleCode: "AssetInsightCredentialHardcode_password_unknown",
    filePath: "config/db.yml",
  };
  const risks = await collectSensitiveRisks(
    sensitiveClient({
      dataStatus: "READY",
      scanJobId: 1002,
      totalPages: 1,
      itemList: [
        {
          id: 1,
          sensitiveInfo: {
            ...location,
            evidence: "password: hunter2",
            evidenceText: "hunter2",
            highLightLineList: ["password: hunter2"],
          },
        },
      ],
    }),
    "repo-1",
    "1002",
    noWait,
  );

  assert.deepEqual(risks, [{ id: 1, sensitiveInfo: location }]);
});

test("never treats a failed, missing, stale, or replaced sensitive report as zero risk", async () => {
  await assert.rejects(
    collectSensitiveRisks(
      sensitiveClient({ dataStatus: "FAILED" }),
      "repo-1",
      "1002",
      noWait,
    ),
    /Sensitive information report of scan 1002 is unavailable: the latest detection failed or was cancelled \(FAILED\)/,
  );
  await assert.rejects(
    collectSensitiveRisks(
      sensitiveClient({ dataStatus: "NOT_SCANNED" }),
      "repo-1",
      "1002",
      noWait,
    ),
    /is unavailable: no detection has run for this project \(NOT_SCANNED\)/,
  );
  await assert.rejects(
    collectSensitiveRisks(
      sensitiveClient({ dataStatus: "READY", scanJobId: 1001, itemList: [] }),
      "repo-1",
      "1002",
      {
        timeoutMs: 5,
        pollIntervalMs: 1,
        sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
      },
    ),
    /scan 1002 was not ready before the timeout \(last report: READY \(scanJobId 1001\)\)/,
  );
  await assert.rejects(
    collectSensitiveRisks(
      sensitiveClient(
        { dataStatus: "READY", scanJobId: 1002, totalPages: 2, itemList: [{}] },
        { dataStatus: "READY", scanJobId: 1003, totalPages: 2, itemList: [{}] },
      ),
      "repo-1",
      "1002",
      noWait,
      1,
    ),
    /scan 1002 changed while reading page 2 \(got READY \(scanJobId 1003\)\)/,
  );
});

test("paginates license responses when totalPages is omitted", async () => {
  const requestedPages: number[] = [];
  const client: Pick<ScannerClient, "getLicenses"> = {
    getLicenses: async (_repoId, page, size) => {
      requestedPages.push(page);
      return page === 1
        ? {
            sbomLicense: Array.from({ length: size }, () => ({
              isRisk: false,
            })),
            projectLicenseConflict: [],
          }
        : {
            sbomLicense: [{ isRisk: true }],
            projectLicenseConflict: [{ sbomLicense: "GPL" }],
          };
    },
  };
  const result = await collectLicensePages(client, "repo-1", noWait, 2);
  assert.deepEqual(requestedPages, [1, 2]);
  assert.equal(result.licenses.length, 3);
  assert.equal(result.licenseConflicts.length, 1);
});

test("pages licenses by their total, not by the conflicts repeated on every page", async () => {
  const requestedPages: number[] = [];
  const conflicts = [
    { projectLicense: "MIT", sbomLicense: "GPL-3.0" },
    { projectLicense: "MIT", sbomLicense: "AGPL-3.0" },
  ];
  const client: Pick<ScannerClient, "getLicenses"> = {
    getLicenses: async (_repoId, page) => {
      requestedPages.push(page);
      const names = page === 1 ? ["a", "b"] : page === 2 ? ["c", "d"] : [];
      return {
        dataStatus: "READY",
        total: 4,
        sbomLicense: names.map((name) => ({ name })),
        projectLicenseConflict: conflicts,
      };
    },
  };

  const result = await collectLicensePages(client, "repo-1", noWait, 2);

  assert.deepEqual(requestedPages, [1, 2]);
  assert.equal(result.licenses.length, 4);
  assert.deepEqual(result.licenseConflicts, conflicts);
});

test("waits for a running license report and rejects an unavailable one", async () => {
  const reports = [
    { dataStatus: "RUNNING" },
    { dataStatus: "READY", total: 1, sbomLicense: [{ name: "a" }] },
  ];
  const result = await collectLicensePages(
    {
      getLicenses: async () => reports.shift() ?? assert.fail("too many calls"),
    },
    "repo-1",
    noWait,
  );
  assert.deepEqual(result.licenses, [{ name: "a" }]);

  await assert.rejects(
    collectLicensePages(
      { getLicenses: async () => ({ dataStatus: "FAILED" }) },
      "repo-1",
      noWait,
    ),
    /License report is unavailable: the latest detection failed or was cancelled \(FAILED\)/,
  );
});

test("deduplicates license conflicts repeated across response pages", async () => {
  const conflict = {
    namespace: "npm",
    name: "example",
    version: "1.0.0",
    projectLicense: "MIT",
    sbomLicense: "GPL-3.0",
  };
  const client: Pick<ScannerClient, "getLicenses"> = {
    getLicenses: async (_repoId, page) => ({
      totalPages: 2,
      sbomLicense: [{ name: `component-${page}`, isRisk: false }],
      projectLicenseConflict: [conflict],
    }),
  };

  const result = await collectLicensePages(client, "repo-1", noWait, 1);

  assert.equal(result.licenses.length, 2);
  assert.deepEqual(result.licenseConflicts, [conflict]);
});

test("generated project names are stable and fit the API limit", () => {
  const name = makeProjectName(
    "https://github.com/acme/a-very-long-repository-name.git",
    "feature/a-long-branch",
  );
  assert.ok(name.length <= 30);
  assert.equal(
    name,
    makeProjectName(
      "https://github.com/acme/a-very-long-repository-name.git",
      "feature/a-long-branch",
    ),
  );
});

test("normalizes public GitHub and Gitee HTTPS repository URLs", () => {
  assert.equal(
    normalizeRepository("https://github.com/example/project"),
    "https://github.com/example/project.git",
  );
  assert.equal(
    normalizeRepository("https://gitee.com/example/project.git"),
    "https://gitee.com/example/project.git",
  );
  assert.equal(
    normalizeRepository("git@github.com:example/project.git"),
    "git@github.com:example/project.git",
  );
});

test("rejects explicit project names beyond the API limit", () => {
  assert.throws(
    () => validateProjectName("x".repeat(31)),
    /1 to 30 characters/,
  );
});
