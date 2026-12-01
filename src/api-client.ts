import type {
  CreateScanInput,
  LicensePageData,
  PageData,
  ScanStatus,
  ScanTask,
  ScannerClient,
  SensitiveInfoPageData,
  SensitiveInfoQuery,
  Vulnerability,
  VulnerabilityQuery,
} from "./types";

export const DEFAULT_BASE_URL = "https://cybersec.antgroup.com";
const API_PREFIX = "/api/sca/open/v1/repo";
const REQUEST_TIMEOUT_MS = 60_000;
// Read-only requests are retried after network failures, HTTP 429, and 5xx responses.
const MAX_ATTEMPTS = 3;
const RETRY_DELAY_MS = 2_000;
// Also covers matched content that sensitive information risks may carry.
const SENSITIVE_KEY =
  /token|secret|authorization|private[_-]?key|^evidence(?:text)?$|^highlightlinelist$/i;
const SENSITIVE_QUERY_PARAMETER =
  /([?&](?:access_token|stoken|token|secret)=)[^&#\s"']*/gi;
// Fields and list lengths shown in the one-line debug summary of a response.
const SUMMARY_FIELDS = [
  "status",
  "scanId",
  "projectId",
  "dataStatus",
  "scanJobId",
  "totalRiskCount",
  "total",
  "totalPages",
];
const SUMMARY_LISTS = ["itemList", "sbomLicense", "projectLicenseConflict"];

export function redactSensitive(
  value: unknown,
  key = "",
  sensitiveValues: readonly string[] = [],
): unknown {
  if (SENSITIVE_KEY.test(key)) return "[REDACTED]";
  if (typeof value === "string") {
    let redacted = value.replace(SENSITIVE_QUERY_PARAMETER, "$1[REDACTED]");
    for (const sensitiveValue of sensitiveValues) {
      if (sensitiveValue)
        redacted = redacted.replaceAll(sensitiveValue, "[REDACTED]");
    }
    return redacted;
  }
  if (Array.isArray(value))
    return value.map((item) => redactSensitive(item, "", sensitiveValues));
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([childKey, childValue]) => [
        childKey,
        redactSensitive(childValue, childKey, sensitiveValues),
      ]),
    );
  }
  return value;
}

export function debugJson(
  value: unknown,
  sensitiveValues: readonly string[] = [],
): string {
  return JSON.stringify(redactSensitive(value, "", sensitiveValues), null, 2);
}

export function responseSummary(data: unknown): string {
  if (!data || typeof data !== "object") return "data=empty";
  const record = data as Record<string, unknown>;
  return [
    ...SUMMARY_FIELDS.filter((key) => key in record).map(
      (key) => `${key}=${JSON.stringify(record[key])}`,
    ),
    ...SUMMARY_LISTS.flatMap((key) => {
      const list = record[key];
      return Array.isArray(list) ? [`${key}=${list.length}`] : [];
    }),
  ].join(" ");
}

function isTransientStatus(status: number): boolean {
  return status === 429 || status >= 500;
}

export class WardenApiError extends Error {
  readonly status?: number;
  readonly code?: number;
  /** Network failures, HTTP 429, and 5xx responses, which may succeed when retried. */
  readonly transient: boolean;

  constructor(
    message: string,
    details: {
      cause?: unknown;
      status?: number;
      code?: number | undefined;
      transient?: boolean;
    } = {},
  ) {
    super(message);
    this.name = "WardenApiError";
    if ("cause" in details) this.cause = details.cause;
    if (details.status !== undefined) this.status = details.status;
    if (details.code !== undefined) this.code = details.code;
    this.transient =
      details.transient ??
      (details.status !== undefined && isTransientStatus(details.status));
  }
}

export interface ApiEnvelope<T> {
  code: number;
  success: boolean;
  message?: string;
  data?: T;
}

function isApiEnvelope(value: unknown): value is ApiEnvelope<unknown> {
  if (!value || typeof value !== "object") return false;
  const record = value as Record<string, unknown>;
  return typeof record.code === "number" && typeof record.success === "boolean";
}

interface FetchResponse {
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}

export interface FetchOptions {
  method: string;
  headers?: Record<string, string>;
  body?: string;
  signal?: AbortSignal;
}

export type FetchImplementation = (
  url: URL,
  options: FetchOptions,
) => Promise<FetchResponse>;

interface ClientOptions {
  token: string;
  baseUrl?: string;
  fetchImpl?: FetchImplementation;
  requestTimeoutMs?: number;
  debug?: boolean;
  logger?: (message: string) => void;
  sleep?: (milliseconds: number) => Promise<void>;
  onRetry?: (message: string) => void;
}

interface RequestOptions {
  query?: Record<string, string>;
  body?: object;
  /** Set to false for requests with side effects, such as creating a scan. */
  retry?: boolean;
}

export class WardenApiClient implements ScannerClient {
  private readonly token: string;
  private readonly baseUrl: string;
  private readonly fetch: FetchImplementation;
  private readonly requestTimeoutMs: number;
  private readonly debug: boolean;
  private readonly logger: (message: string) => void;
  private readonly sleep: (milliseconds: number) => Promise<void>;
  private readonly onRetry: (message: string) => void;

  constructor({
    token,
    baseUrl = DEFAULT_BASE_URL,
    fetchImpl = globalThis.fetch,
    requestTimeoutMs = REQUEST_TIMEOUT_MS,
    debug = false,
    logger = () => {},
    sleep = (milliseconds) =>
      new Promise((resolve) => setTimeout(resolve, milliseconds)),
    onRetry = () => {},
  }: ClientOptions) {
    if (!token) throw new Error("token is required");
    if (typeof fetchImpl !== "function")
      throw new Error("fetch is unavailable; Node.js 24 or later is required");
    this.token = token;
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.fetch = fetchImpl;
    this.requestTimeoutMs = requestTimeoutMs;
    this.debug = debug;
    this.logger = logger;
    this.sleep = sleep;
    this.onRetry = onRetry;
  }

  async createScan(input: CreateScanInput): Promise<ScanTask> {
    // A retry could start a second scan if the first request reached Yuanxi.
    return this.request("POST", `${API_PREFIX}/scan/git`, {
      body: input,
      retry: false,
    });
  }

  async getStatus(scanId: string): Promise<ScanStatus> {
    return this.request("GET", `${API_PREFIX}/job/status`, {
      query: { jobId: scanId },
    });
  }

  async getVulnerabilities(
    repoId: string,
    page: number,
    size: number,
    filters: VulnerabilityQuery = {},
  ): Promise<PageData<Vulnerability>> {
    return this.request("POST", `${API_PREFIX}/vuls/detail`, {
      body: { repoId, page, size, ...filters },
    });
  }

  async getLicenses(
    repoId: string,
    page: number,
    size: number,
  ): Promise<LicensePageData> {
    return this.request("POST", `${API_PREFIX}/lisense`, {
      body: { repoId, page, size },
    });
  }

  async getSensitiveInfo(
    repoId: string,
    page: number,
    size: number,
    filters: SensitiveInfoQuery = {},
  ): Promise<SensitiveInfoPageData> {
    // Unlike the older endpoints, /sensitive-info documents repoId as an integer.
    const id = /^\d+$/.test(repoId) ? Number(repoId) : repoId;
    return this.request("POST", `${API_PREFIX}/sensitive-info`, {
      body: { repoId: id, page, size, ...filters },
    });
  }

  private async request<T>(
    method: string,
    path: string,
    options: RequestOptions = {},
  ): Promise<T> {
    const attempts = options.retry === false ? 1 : MAX_ATTEMPTS;
    for (let attempt = 1; ; attempt += 1) {
      try {
        return await this.send<T>(method, path, options);
      } catch (error) {
        if (!(error instanceof WardenApiError) || !error.transient) throw error;
        if (attempt >= attempts) {
          if (attempts === 1) throw error;
          throw new WardenApiError(
            `${error.message} after ${attempts} attempts`,
            {
              cause: error.cause,
              ...(error.status !== undefined ? { status: error.status } : {}),
              code: error.code,
              transient: true,
            },
          );
        }
        const delay = RETRY_DELAY_MS * attempt;
        this.onRetry(
          `${error.message}; retrying in ${delay / 1000} s (attempt ${attempt + 1} of ${attempts})`,
        );
        await this.sleep(delay);
      }
    }
  }

  private async send<T>(
    method: string,
    path: string,
    { query = {}, body }: RequestOptions,
  ): Promise<T> {
    const label = `${method} ${path}`;
    const url = new URL(`${this.baseUrl}${path}`);
    const queryWithToken = { ...query, token: this.token };
    url.search = new URLSearchParams(queryWithToken).toString();
    const requestOptions: FetchOptions = {
      method,
      signal: AbortSignal.timeout(this.requestTimeoutMs),
    };
    if (body) {
      requestOptions.headers = { "content-type": "application/json" };
      requestOptions.body = JSON.stringify(body);
    }
    const startedAt = Date.now();
    if (this.debug) {
      const safeUrl = new URL(url);
      safeUrl.searchParams.set("token", "[REDACTED]");
      this.logger(
        [
          `API request: ${method} ${safeUrl.toString()}`,
          `  path: ${path}`,
          `  query: ${debugJson(queryWithToken)}`,
          `  headers: ${debugJson(requestOptions.headers ?? {})}`,
          `  body: ${body === undefined ? "none" : debugJson(body)}`,
        ].join("\n"),
      );
    }

    let response: FetchResponse;
    try {
      response = await this.fetch(url, requestOptions);
    } catch (error) {
      throw new WardenApiError(
        `${label}: request failed (${this.describeFetchError(error)})`,
        { cause: error, transient: true },
      );
    }

    let payload: unknown;
    try {
      payload = await response.json();
    } catch (error) {
      // Malformed JSON is final; a body cut off by the connection is not.
      throw new WardenApiError(
        `${label}: Yuanxi returned invalid JSON (HTTP ${response.status})`,
        {
          cause: error,
          status: response.status,
          transient:
            isTransientStatus(response.status) ||
            !(error instanceof SyntaxError),
        },
      );
    }
    if (!isApiEnvelope(payload)) {
      throw new WardenApiError(
        `${label}: Yuanxi returned an invalid response envelope (HTTP ${response.status})`,
        { status: response.status },
      );
    }

    if (this.debug) {
      this.logger(
        [
          `API response: ${label}`,
          `  durationMs: ${Date.now() - startedAt}`,
          `  httpStatus: ${response.status}`,
          `  code: ${String(payload.code)}`,
          `  success: ${String(payload.success)}`,
          `  message: ${payload.message ?? ""}`,
          `  data: ${responseSummary(payload.data)}`,
          `  payload: ${debugJson(payload, [this.token])}`,
        ].join("\n"),
      );
    }

    if (!response.ok || !payload.success || payload.code !== 0) {
      throw new WardenApiError(
        `${label}: ${payload.message || `Yuanxi request failed (HTTP ${response.status})`}`,
        { status: response.status, code: payload.code },
      );
    }
    if (payload.data === undefined) {
      throw new WardenApiError(
        `${label}: Yuanxi returned an invalid response envelope (HTTP ${response.status})`,
        { status: response.status, code: payload.code },
      );
    }
    // Endpoint methods define the expected data shape after the envelope is validated.
    return payload.data as T;
  }

  private describeFetchError(error: unknown): string {
    if (!(error instanceof Error)) return String(error);
    if (error.name === "TimeoutError")
      return `timed out after ${this.requestTimeoutMs} ms`;
    // undici reports socket and DNS failures as "fetch failed" with the system error code
    // on the cause. Only the code is used because cause messages may contain the request URL.
    const code = (error.cause as { code?: unknown } | undefined)?.code;
    return typeof code === "string"
      ? `${error.message}: ${code}`
      : error.message;
  }
}
