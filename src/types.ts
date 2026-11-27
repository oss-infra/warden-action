export type ScanType = "security" | "licenses" | "sensitive" | "all";

export type ScanStatusValue =
  | "排队中"
  | "组件依赖扫描中"
  | "可达分析扫描中"
  | "等待外部检测"
  | "扫描中"
  | "扫描完成"
  | "扫描失败";

export type ProjectPackage =
  | "JAVA(Maven)"
  | "Node(NPM)"
  | "GO(GoMod)"
  | "Python(PyPI)"
  | (string & {});

export type VulnerabilityRank = "严重" | "高危" | "中危" | "低危" | "警告";
export type VulnerabilityStatus = "待处置" | "已修复" | "误报" | "忽略";
export type AccuracyTag = "" | "潜在可达" | "确认可达";
export type DependencyType = "直接依赖" | "间接依赖";
export type RiskCategory = "ALL" | "COMPONENT" | "SENSITIVE_INFO";
export type PackageManager =
  "maven" | "pypi" | "npm" | "golang" | (string & {});

// Yuanxi can add response fields without notice; index signatures preserve them in reports.
export interface VulnerabilityProof {
  vulDependenceLink?: string;
  vulLineNum?: number;
  vulComponent?: string;
  vulCurrentVersion?: string;
  vulFixVersion?: string;
  vulUrgentlyFixVersion?: string;
  downloadPath?: string | null;
  introductionPath?: string;
  [key: string]: unknown;
}

export interface Vulnerability {
  id?: string | number;
  subject?: string;
  rank?: VulnerabilityRank | (string & {});
  vulType?: string;
  cwes?: string;
  vulDesciption?: string;
  vulImpactRange?: string;
  cveNo?: string | null;
  cnvdNo?: string | null;
  status?: VulnerabilityStatus | (string & {});
  urgentlyFix?: "是" | "否" | (string & {});
  accuracyTag?: AccuracyTag | (string & {});
  directDepency?: DependencyType | (string & {});
  riskCategory?: RiskCategory | (string & {});
  vulDependenceProofs?: VulnerabilityProof[];
  [key: string]: unknown;
}

export interface License {
  namespace?: string;
  name?: string;
  version?: string;
  license?: string | null;
  isRisk?: boolean | string;
  [key: string]: unknown;
}

export interface LicenseConflict {
  projectLicense?: string;
  sbomLicense?: string;
  explanation?: string;
  /** Conflicting component; returned by Yuanxi although undocumented. */
  namespace?: string;
  name?: string;
  version?: string;
  [key: string]: unknown;
}

export type SensitiveRiskRank =
  "Urgent" | "High" | "Medium" | "Low" | "Warn" | "Unknown";
/** Report state documented for /sensitive-info; /lisense returns it too, undocumented. */
export type ReportStatus = "READY" | "NOT_SCANNED" | "RUNNING" | "FAILED";

export interface SensitiveInfoLocation {
  ruleCode?: string;
  filePath?: string;
  [key: string]: unknown;
}

export interface SensitiveRisk {
  id?: string | number;
  subject?: string;
  type?: string;
  rank?: SensitiveRiskRank | (string & {});
  /** 1-2 pending, 5 fixed, 6-7 false positive, 9 ignored. */
  status?: number;
  detectTime?: number;
  remark?: string;
  sensitiveInfo?: SensitiveInfoLocation;
  [key: string]: unknown;
}

export interface ScanConfig {
  token: string;
  baseUrl: string;
  repository: string;
  branch: string;
  projectName: string;
  scanType: ScanType;
  debug: boolean;
  failOnSeverity: string;
  failOnLicenseConflict: boolean;
  failOnLicenseRisk: boolean;
  failOnSensitiveSeverity: string;
  timeoutMs: number;
  pollIntervalMs: number;
}

export interface ScanResults {
  vulnerabilities: Vulnerability[];
  licenses: License[];
  licenseConflicts: LicenseConflict[];
  sensitiveRisks: SensitiveRisk[];
  projectName: string;
  projectId: string;
  scanId: string;
  status: string;
  projectPackage: string;
  licensePackage: string;
  shareLink: string;
}

export interface PolicyResult {
  failed: boolean;
  blockingVulnerabilities: Vulnerability[];
  licenseRisks: License[];
  licenseConflicts: LicenseConflict[];
  blockingSensitiveRisks: SensitiveRisk[];
}

export interface Pagination {
  currentPage?: number;
  totalPages?: number | string;
  totalElements?: number;
}

export interface PageData<T> extends Pagination {
  itemList?: T[];
}

export interface LicensePageData extends Pagination {
  /** Documented field name; Yuanxi currently returns packageName instead. */
  package?: PackageManager | null;
  packageName?: PackageManager | null;
  /** License of the scanned project itself. */
  projectLicense?: string | null;
  dataStatus?: ReportStatus | (string & {});
  /** Number of sbomLicense entries across all pages. */
  total?: number;
  sbomLicense?: License[];
  /** Project-level conflicts, repeated on every page. */
  projectLicenseConflict?: LicenseConflict[];
}

export interface SensitiveInfoPageData extends PageData<SensitiveRisk> {
  repoId?: string | number;
  dataStatus?: ReportStatus | (string & {});
  /** Scan that produced the report; absent until a scan succeeds. */
  scanJobId?: string | number;
  completedAt?: number;
  /** Unfiltered risk count of the whole report. */
  totalRiskCount?: number;
  rankCounts?: Partial<Record<SensitiveRiskRank, number>>;
  types?: string[];
  pageSize?: number;
  hasNext?: boolean;
  hasPrevious?: boolean;
}

// Yuanxi returns numeric IDs; the scanner converts them to strings.
export interface ScanTask {
  scanId: string | number;
  projectId: string | number;
}

export interface CreateScanInput {
  projectName: string;
  repository: string;
  branch: string;
}

export interface ScanStatus {
  status: ScanStatusValue | (string & {});
  projectPackage?: ProjectPackage;
  shareLink?: string;
}

export interface VulnerabilityQuery {
  rank?: VulnerabilityRank[];
  vulType?: string[];
  cveNo?: string[];
  status?: VulnerabilityStatus[];
  urgentlyFix?: "是" | "否";
  accuracyTag?: Exclude<AccuracyTag, "">[];
  directDepency?: DependencyType;
  riskCategory?: RiskCategory;
}

// Sensitive-info filters are single values with English ranks and numeric statuses.
export interface SensitiveInfoQuery {
  type?: string;
  rank?: SensitiveRiskRank;
  status?: number;
}

export interface ScannerClient {
  createScan(input: CreateScanInput): Promise<ScanTask>;
  getStatus(scanId: string): Promise<ScanStatus>;
  getVulnerabilities(
    repoId: string,
    page: number,
    size: number,
    filters?: VulnerabilityQuery,
  ): Promise<PageData<Vulnerability>>;
  getLicenses(
    repoId: string,
    page: number,
    size: number,
  ): Promise<LicensePageData>;
  getSensitiveInfo(
    repoId: string,
    page: number,
    size: number,
    filters?: SensitiveInfoQuery,
  ): Promise<SensitiveInfoPageData>;
}
