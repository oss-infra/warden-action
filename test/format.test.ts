import assert from "node:assert/strict";
import test from "node:test";
import {
  findingGroups,
  licenseConflictMessage,
  licenseRiskMessage,
  sensitiveRiskMessage,
  structuredReport,
  summary,
} from "../src/format";

test("formats license conflicts with an optional component and explanation", () => {
  assert.equal(
    licenseConflictMessage({ projectLicense: "MIT", sbomLicense: "GPL-3.0" }),
    "License conflict: MIT / GPL-3.0",
  );
  assert.equal(
    licenseConflictMessage({ sbomLicense: "GPL-3.0", explanation: "copyleft" }),
    "License conflict: ? / GPL-3.0 | copyleft",
  );
  assert.equal(
    licenseConflictMessage({
      projectLicense: "Apache-2.0",
      sbomLicense: "EPL-1.0",
      namespace: "ch.qos.logback",
      name: "logback-core",
      version: "1.1.7",
    }),
    "License conflict: logback-core@1.1.7 | Apache-2.0 / EPL-1.0",
  );
});

test("formats license risks for action annotations", () => {
  assert.equal(
    licenseRiskMessage({ name: "dotenv", version: "17.4.2", isRisk: "true" }),
    "License risk: dotenv@17.4.2 | license=unknown",
  );
});

test("formats sensitive information risks with their reported location", () => {
  assert.equal(
    sensitiveRiskMessage({
      id: 20001,
      subject: "硬编码账密-application.yml",
      type: "账密泄漏",
      rank: "High",
      sensitiveInfo: {
        ruleCode: "SensitiveDataLeakage_password_block",
        filePath: "src/main/resources/application.yml",
      },
    }),
    "Sensitive information: 硬编码账密-application.yml | severity=High | type=账密泄漏 | file=src/main/resources/application.yml | rule=SensitiveDataLeakage_password_block",
  );
  assert.equal(
    sensitiveRiskMessage({ id: 7 }),
    "Sensitive information: risk 7 | severity=unknown",
  );
  assert.equal(
    sensitiveRiskMessage({}),
    "Sensitive information: risk unknown | severity=unknown",
  );
});

test("groups findings most severe first and marks the ones that fail the policy", () => {
  const low = { subject: "low", rank: "低危" };
  const critical = { subject: "critical", rank: "严重" };
  const warn = { subject: "warn", rank: "Warn" };
  const urgent = { subject: "urgent", rank: "Urgent" };
  const groups = findingGroups(
    { failOnLicenseRisk: false, failOnLicenseConflict: true },
    { vulnerabilities: [low, critical], sensitiveRisks: [warn, urgent] },
    {
      failed: true,
      blockingVulnerabilities: [critical],
      licenseRisks: [{ name: "lib", version: "1", isRisk: true }],
      licenseConflicts: [{ projectLicense: "MIT", sbomLicense: "GPL-3.0" }],
      blockingSensitiveRisks: [urgent],
    },
  );

  assert.deepEqual(
    groups.map((findings) =>
      findings.map(({ message, blocking }) => [
        message.split(" | ")[0],
        blocking,
      ]),
    ),
    [
      [
        ["critical", true],
        ["low", false],
      ],
      [["License risk: lib@1", false]],
      [["License conflict: MIT / GPL-3.0", true]],
      [
        ["Sensitive information: urgent", true],
        ["Sensitive information: warn", false],
      ],
    ],
  );
});

test("summarizes only the categories the scan type covers", () => {
  const results = {
    vulnerabilities: [],
    sensitiveRisks: [{ rank: "Medium" }],
    shareLink: "",
  };
  const policy = {
    failed: false,
    blockingVulnerabilities: [],
    licenseRisks: [],
    licenseConflicts: [],
    blockingSensitiveRisks: [],
  };

  assert.equal(
    summary({ scanType: "sensitive" }, results, policy),
    "Result: PASSED\nSensitive information risks: 1 (0 blocking)",
  );
  assert.equal(
    summary(
      { scanType: "all" },
      { ...results, shareLink: "https://r" },
      policy,
    ),
    [
      "Result: PASSED",
      "Vulnerabilities: 0 (0 blocking)",
      "License risks: 0",
      "License conflicts: 0",
      "Sensitive information risks: 1 (0 blocking)",
      "Report: https://r",
    ].join("\n"),
  );
});

test("builds a stable structured report for downstream integrations", () => {
  const vulnerability = { id: 1, rank: "高危" };
  const licenseRisk = { name: "example", isRisk: "true" };
  const conflict = { projectLicense: "MIT", sbomLicense: "GPL-3.0" };
  const sensitiveRisk = { id: 2, rank: "Urgent", status: 1 };
  const report = structuredReport(
    {
      repository: "https://github.com/acme/project.git",
      branch: "release",
      scanType: "all",
    },
    {
      status: "扫描完成",
      projectName: "project-release",
      projectId: "project-1",
      scanId: "scan-1",
      shareLink: "https://example.test/report",
      projectPackage: "JAVA(Maven)",
      licensePackage: "maven",
      vulnerabilities: [vulnerability],
      licenses: [licenseRisk],
      sensitiveRisks: [sensitiveRisk],
    },
    {
      failed: true,
      blockingVulnerabilities: [vulnerability],
      licenseRisks: [licenseRisk],
      licenseConflicts: [conflict],
      blockingSensitiveRisks: [sensitiveRisk],
    },
  );

  assert.deepEqual(report, {
    schemaVersion: "1.1",
    target: {
      repository: "https://github.com/acme/project.git",
      branch: "release",
      scanType: "all",
    },
    scan: {
      status: "扫描完成",
      projectName: "project-release",
      projectId: "project-1",
      scanId: "scan-1",
      shareLink: "https://example.test/report",
      projectPackage: "JAVA(Maven)",
      licensePackage: "maven",
    },
    result: "FAILED",
    summary: {
      vulnerabilities: 1,
      blockingVulnerabilities: 1,
      licenseRisks: 1,
      licenseConflicts: 1,
      sensitiveRisks: 1,
      blockingSensitiveRisks: 1,
    },
    details: {
      vulnerabilities: [vulnerability],
      licenses: [licenseRisk],
      sensitiveRisks: [sensitiveRisk],
      blockingVulnerabilities: [vulnerability],
      licenseRisks: [licenseRisk],
      licenseConflicts: [conflict],
      blockingSensitiveRisks: [sensitiveRisk],
    },
  });
});
