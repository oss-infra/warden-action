import assert from "node:assert/strict";
import test from "node:test";
import { WardenApiClient, type FetchImplementation } from "../src/api-client";

test("uses the documented status endpoint and keeps the token out of the body", async () => {
  let request:
    | {
        url: string;
        options: Parameters<FetchImplementation>[1];
      }
    | undefined;
  const client = new WardenApiClient({
    token: "secret-token",
    baseUrl: "https://scanner.example",
    fetchImpl: async (url, options) => {
      request = { url: String(url), options };
      return {
        ok: true,
        status: 200,
        json: async () => ({
          code: 0,
          success: true,
          data: { status: "排队中" },
        }),
      };
    },
  });
  await client.getStatus("scan-1");
  assert.ok(request);
  assert.equal(request.options.method, "GET");
  assert.match(request.url, /\/api\/sca\/open\/v1\/repo\/job\/status\?/);
  assert.match(request.url, /jobId=scan-1/);
  assert.match(request.url, /token=secret-token/);
  assert.equal(request.options.headers, undefined);
  assert.equal(request.options.body, undefined);
});

test("sends documented vulnerability filters and returns structured details", async () => {
  let requestBody: unknown;
  const client = new WardenApiClient({
    token: "token",
    fetchImpl: async (_url, options) => {
      requestBody = JSON.parse(options.body ?? "null");
      return {
        ok: true,
        status: 200,
        json: async () => ({
          code: 0,
          message: "成功",
          success: true,
          data: {
            currentPage: 1,
            totalPages: 1,
            totalElements: 1,
            itemList: [
              {
                id: 123456,
                rank: "严重",
                cveNo: "CVE-2017-18349",
                urgentlyFix: "是",
                accuracyTag: "潜在可达",
                directDepency: "直接依赖",
                vulDependenceProofs: [
                  {
                    vulComponent: "com.alibaba:fastjson",
                    vulCurrentVersion: "1.2.24",
                    vulFixVersion: "1.2.25",
                    vulUrgentlyFixVersion: "1.2.25",
                    vulLineNum: 16,
                  },
                ],
              },
            ],
          },
        }),
      };
    },
  });

  const result = await client.getVulnerabilities("repo-1", 1, 300, {
    rank: ["严重", "高危"],
    status: ["待处置"],
    urgentlyFix: "是",
    accuracyTag: ["潜在可达"],
    directDepency: "直接依赖",
  });

  assert.deepEqual(requestBody, {
    repoId: "repo-1",
    page: 1,
    size: 300,
    rank: ["严重", "高危"],
    status: ["待处置"],
    urgentlyFix: "是",
    accuracyTag: ["潜在可达"],
    directDepency: "直接依赖",
  });
  assert.equal(result.currentPage, 1);
  assert.equal(result.totalElements, 1);
  assert.equal(result.itemList?.[0]?.vulDependenceProofs?.[0]?.vulLineNum, 16);
});

test("returns documented status and license response fields", async () => {
  const responses = [
    {
      code: 0,
      success: true,
      data: {
        status: "扫描完成",
        projectPackage: "JAVA(Maven)",
        shareLink: "https://scanner.example/report",
      },
    },
    {
      code: 0,
      success: true,
      data: {
        packageName: "maven",
        sbomLicense: [
          {
            namespace: "javax.inject",
            name: "javax.inject",
            version: "1",
            license: "Apache-2.0",
            isRisk: false,
          },
        ],
        projectLicenseConflict: [
          {
            projectLicense: "Apache-2.0",
            sbomLicense: "CDDL-1.1",
            explanation: "Copyleft conflict",
          },
        ],
      },
    },
  ];
  const client = new WardenApiClient({
    token: "token",
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      json: async () => responses.shift(),
    }),
  });

  const status = await client.getStatus("scan-1");
  const licenses = await client.getLicenses("repo-1", 1, 300);

  assert.equal(status.projectPackage, "JAVA(Maven)");
  assert.equal(licenses.packageName, "maven");
  assert.equal(licenses.sbomLicense?.[0]?.license, "Apache-2.0");
  assert.equal(
    licenses.projectLicenseConflict?.[0]?.explanation,
    "Copyleft conflict",
  );
});

test("queries the documented sensitive information endpoint with optional filters", async () => {
  let request: { url: string; body: unknown; method: string } | undefined;
  const messages: string[] = [];
  const client = new WardenApiClient({
    token: "secret-token",
    baseUrl: "https://scanner.example",
    debug: true,
    logger: (message) => messages.push(message),
    fetchImpl: async (url, options) => {
      request = {
        url: String(url),
        body: JSON.parse(options.body ?? "null"),
        method: options.method,
      };
      return {
        ok: true,
        status: 200,
        json: async () => ({
          code: 0,
          message: "成功",
          success: true,
          data: {
            repoId: 12345,
            dataStatus: "READY",
            scanJobId: 1001,
            totalRiskCount: 1,
            rankCounts: { High: 1 },
            types: ["账密泄漏"],
            totalPages: 1,
            itemList: [
              {
                id: 20001,
                subject: "硬编码账密-application.yml",
                type: "账密泄漏",
                rank: "High",
                status: 1,
                sensitiveInfo: {
                  ruleCode: "SensitiveDataLeakage_password_block",
                  filePath: "src/main/resources/application.yml",
                },
              },
            ],
          },
        }),
      };
    },
  });

  const result = await client.getSensitiveInfo("12345", 1, 120, {
    type: "账密泄漏",
    rank: "High",
    status: 1,
  });

  assert.ok(request);
  assert.equal(request.method, "POST");
  assert.match(
    request.url,
    /^https:\/\/scanner\.example\/api\/sca\/open\/v1\/repo\/sensitive-info\?token=secret-token$/,
  );
  assert.deepEqual(request.body, {
    repoId: 12345,
    page: 1,
    size: 120,
    type: "账密泄漏",
    rank: "High",
    status: 1,
  });
  assert.equal(result.dataStatus, "READY");
  assert.equal(result.scanJobId, 1001);
  assert.equal(
    result.itemList?.[0]?.sensitiveInfo?.filePath,
    "src/main/resources/application.yml",
  );
  assert.match(
    messages.join("\n"),
    /data: dataStatus="READY" scanJobId=1001 totalRiskCount=1 totalPages=1 itemList=1/,
  );
});

test("rejects an unsuccessful API envelope", async () => {
  const client = new WardenApiClient({
    token: "token",
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ code: 400, success: false, message: "bad request" }),
    }),
  });
  await assert.rejects(
    client.createScan({
      projectName: "test",
      repository: "repo",
      branch: "main",
    }),
    /POST \/api\/sca\/open\/v1\/repo\/scan\/git: bad request/,
  );
});

test("rejects a malformed API envelope", async () => {
  const client = new WardenApiClient({
    token: "token",
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ status: "扫描完成" }),
    }),
  });

  await assert.rejects(
    client.getStatus("scan-1"),
    /invalid response envelope \(HTTP 200\)/,
  );
});

test("retries read-only requests after network failures and server errors", async () => {
  const delays: number[] = [];
  const retries: string[] = [];
  const responses: Array<() => ReturnType<FetchImplementation>> = [
    async () => {
      throw new TypeError("fetch failed", {
        cause: Object.assign(new Error("other side closed"), {
          code: "ECONNRESET",
        }),
      });
    },
    async () => ({
      ok: false,
      status: 502,
      json: async () => JSON.parse("<html>Bad Gateway</html>"),
    }),
    async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        code: 0,
        success: true,
        data: { status: "排队中" },
      }),
    }),
  ];
  const client = new WardenApiClient({
    token: "token",
    fetchImpl: () => (responses.shift() ?? assert.fail("too many requests"))(),
    sleep: async (milliseconds) => {
      delays.push(milliseconds);
    },
    onRetry: (message) => retries.push(message),
  });

  assert.deepEqual(await client.getStatus("scan-1"), { status: "排队中" });
  assert.deepEqual(delays, [2000, 4000]);
  assert.match(
    retries[0] ?? "",
    /^GET \/api\/sca\/open\/v1\/repo\/job\/status: request failed \(fetch failed: ECONNRESET\); retrying in 2 s \(attempt 2 of 3\)$/,
  );
  assert.match(
    retries[1] ?? "",
    /invalid JSON \(HTTP 502\); retrying in 4 s \(attempt 3 of 3\)$/,
  );
});

test("never retries scan creation or business errors and gives up after three attempts", async () => {
  let requests = 0;
  const client = (respond: () => ReturnType<FetchImplementation>) =>
    new WardenApiClient({
      token: "token",
      fetchImpl: () => {
        requests += 1;
        return respond();
      },
      sleep: async () => {},
    });
  const networkFailure = async () => {
    throw new TypeError("fetch failed");
  };

  await assert.rejects(
    client(networkFailure).createScan({
      projectName: "test",
      repository: "repo",
      branch: "main",
    }),
    /scan\/git: request failed \(fetch failed\)$/,
  );
  assert.equal(requests, 1);

  requests = 0;
  await assert.rejects(
    client(async () => ({
      ok: true,
      status: 200,
      json: async () => ({ code: 540001, success: false, message: "无权限" }),
    })).getLicenses("repo-1", 1, 300),
    /lisense: 无权限$/,
  );
  assert.equal(requests, 1);

  requests = 0;
  await assert.rejects(
    client(networkFailure).getStatus("scan-1"),
    /job\/status: request failed \(fetch failed\) after 3 attempts$/,
  );
  assert.equal(requests, 3);
});

test("debug logging includes request details without exposing the token", async () => {
  const messages: string[] = [];
  const client = new WardenApiClient({
    token: "secret-token",
    baseUrl: "https://scanner.example",
    debug: true,
    logger: (message) => messages.push(message),
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        code: 0,
        success: true,
        data: {
          itemList: [{ id: 1, subject: "Example vulnerability" }],
          totalPages: 1,
          shareLink:
            "https://scanner.example/report?id=1&stoken=response-secret",
          metadata: { authorization: "response-authorization" },
          sensitiveInfo: { evidence: "response-evidence", filePath: "a.yml" },
        },
      }),
    }),
  });

  await client.getVulnerabilities("repo-1", 2, 300);
  const [requestMessage, responseMessage] = messages;
  assert.ok(requestMessage);
  assert.ok(responseMessage);

  assert.match(
    requestMessage,
    /API request: POST https:\/\/scanner\.example\/api\/sca\/open\/v1\/repo\/vuls\/detail/,
  );
  assert.match(requestMessage, /"token": "\[REDACTED\]"/);
  assert.match(requestMessage, /"repoId": "repo-1"/);
  assert.match(requestMessage, /"page": 2/);
  assert.match(requestMessage, /"size": 300/);
  assert.match(requestMessage, /"content-type": "application\/json"/);
  assert.match(responseMessage, /durationMs: \d+/);
  assert.match(responseMessage, /httpStatus: 200/);
  assert.match(responseMessage, /data: totalPages=1 itemList=1/);
  assert.match(responseMessage, /payload: \{/);
  assert.match(responseMessage, /"subject": "Example vulnerability"/);
  assert.match(responseMessage, /stoken=\[REDACTED\]/);
  assert.match(responseMessage, /"authorization": "\[REDACTED\]"/);
  assert.match(responseMessage, /"evidence": "\[REDACTED\]"/);
  assert.match(responseMessage, /"filePath": "a\.yml"/);
  assert.doesNotMatch(messages.join("\n"), /secret-token/);
  assert.doesNotMatch(messages.join("\n"), /response-secret/);
  assert.doesNotMatch(messages.join("\n"), /response-authorization/);
  assert.doesNotMatch(messages.join("\n"), /response-evidence/);
});
