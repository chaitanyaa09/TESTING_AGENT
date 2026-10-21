export type Severity = 'error' | 'warning' | 'info' | 'convention';
export type Confidence = 'high' | 'medium' | 'low';
export type FindingStatus = 'open' | 'acknowledged' | 'resolved' | 'ignored';
export type FindingType = 'confirmed_defect' | 'potential_risk';

export interface Finding {
  id?: string | null;
  rule: string;
  source: string;
  category: string;
  finding_type: FindingType;
  severity: Severity;
  file_path: string;
  line: number;
  end_line?: number | null;
  column?: number | null;
  end_column?: number | null;
  component?: string | null;
  user_impact?: string | null;
  why_it_matters?: string | null;
  reproduction_steps?: string | null;
  description: string;
  evidence: string;
  confidence: Confidence;
  status: FindingStatus;
  suggested_fix?: string | null;
  fix_example?: string | null;
  fix_verified?: boolean;
  related_findings?: string[];
}

export interface FileTreeNode {
  name: string;
  type: 'file' | 'directory';
  file_type?: 'python' | 'html' | 'css' | 'javascript' | 'json' | 'manifest' | 'asset' | 'ignored' | 'other';
  path?: string;
  size?: number;
  children?: FileTreeNode[];
}

export interface IgnoredEntry {
  path: string;
  reason: string;
}

export interface ProjectInventory {
  entry_points: string[];
  framework_indicators: string[];
  test_files: string[];
  manifest_files: string[];
  module_relationships: Record<string, string[]>;
  excluded_sensitive_files: string[];
  context_truncated: boolean;
  context_size_bytes: number;
  discovered_routes?: string[];
}

export interface ProjectSummary {
  total_files_extracted: number;
  total_size_bytes: number;
  python_files_count: number;
  html_files_count?: number;
  css_files_count?: number;
  js_files_count?: number;
  json_files_count?: number;
  manifest_files_count?: number;
  ignored_files_count: number;
  supported_files: string[];
  ignored_files: IgnoredEntry[];
  file_tree: FileTreeNode;
  ruff_available: boolean;
  ruff_version?: string | null;
  ruff_status?: string;
  ruff_error?: string | null;
  inventory?: ProjectInventory | null;
  analyzed_files?: string[];
  partially_analyzed_files?: IgnoredEntry[];
  ast_analyzed_files?: string[];
  unsupported_files?: IgnoredEntry[];
  discovered_pages?: string[];
  discovered_stylesheets?: string[];
  discovered_scripts?: string[];
  discovered_assets?: string[];
}

export interface StackFrameInfo {
  file_path: string;
  line: number;
  function?: string | null;
  code_line?: string | null;
}

export interface ConnectedEntity {
  file_path: string;
  symbol_or_function?: string | null;
  reason: string;
}

export interface InvestigatedIssue {
  title: string;
  impact: string;
  root_cause: string;
  is_root_cause_confirmed: boolean;
  evidence: string;
  file_path?: string | null;
  line_start?: number | null;
  line_end?: number | null;
  connected_entities: ConnectedEntity[];
  recommended_fix: string;
  severity: Severity;
  confidence: Confidence;
  verification_status: 'confirmed_static' | 'plausible_hypothesis' | 'unverified_claim';
  reproduction_status: 'traceback_correlated' | 'static_only' | 'unreproduced';
  missing_info_or_tests?: string | null;
}

export interface DiagnosisSummary {
  provider: string;
  is_llm_powered: boolean;
  status_message: string;
  ai_execution_status?: 'completed' | 'failed' | 'fallback' | 'unavailable' | 'not_requested' | 'consent_required';
  parsed_exception_type?: string | null;
  parsed_exception_message?: string | null;
  extracted_frames: StackFrameInfo[];
  matched_findings: Finding[];
  diagnosis_summary: string;
  recommendations: string[];
  investigated_issues?: InvestigatedIssue[];
  sensitive_files_excluded?: string[];
  context_truncated?: boolean;
  configuration_instructions?: string | null;
}

export type CoverageStatus =
  | 'Tested'
  | 'Partially tested'
  | 'Not implemented'
  | 'Not tested'
  | 'Blocked'
  | 'Not applicable';

export interface CoverageCategoryItem {
  category_id: string;
  name: string;
  status: CoverageStatus | string;
  exact_checks: string[];
  files_covered: string[];
  files_covered_count: number;
  coverage_denominator?: number | null;
  coverage_percentage?: number | null;
  passed_count: number;
  failed_count: number;
  warning_count: number;
  skipped_count: number;
  unavailable_count: number;
  evidence_locations: string[];
  why_skipped_or_blocked?: string | null;
  required_capability?: string | null;
  limitations_and_confidence: string;
}

export interface CoverageMatrix {
  overall_status_statement: string;
  categories: CoverageCategoryItem[];
  tested_categories_count: number;
  partially_tested_categories_count: number;
  blocked_or_unimplemented_categories_count: number;
  blocked_categories_count?: number;
  not_implemented_categories_count?: number;
  not_tested_categories_count?: number;
  not_applicable_categories_count?: number;
  total_categories_count: number;
  invalid_or_unknown_categories_count?: number;
  has_status_reconciliation_anomaly?: boolean;
  reconciliation_discrepancy_count?: number;
}

export interface FileCoverageTypeInfo {
  count: number;
  analyzer: string;
  status: string;
}

export interface AnalysisReport {
  project_name: string;
  summary: ProjectSummary;
  findings: Finding[];
  findings_count_by_severity: Record<string, number>;
  diagnosis_summary?: DiagnosisSummary | null;
  execution_time_ms: number;
  coverage_matrix?: CoverageMatrix | null;
  status_statement: string;
  confirmed_defects_count?: number;
  potential_risks_count?: number;
  category_counts?: Record<string, number>;
  unimplemented_capabilities?: string[];
  file_coverage_breakdown?: Record<string, FileCoverageTypeInfo>;
  browser_testing_summary?: BrowserTestingSummary | null;
}

export type BrowserWorkerStatus =
  | 'blocked'
  | 'unavailable'
  | 'disabled'
  | 'ready'
  | 'running'
  | 'completed'
  | 'failed'
  | 'timeout'
  | 'cancelled'
  | 'BLOCKED'
  | 'UNAVAILABLE'
  | 'DISABLED'
  | 'READY'
  | 'RUNNING'
  | 'COMPLETED'
  | 'FAILED'
  | 'TIMEOUT'
  | 'CANCELLED';

export type CheckStatus =
  | 'pass'
  | 'fail'
  | 'skipped'
  | 'error'
  | 'PASS'
  | 'FAIL'
  | 'SKIPPED'
  | 'ERROR';

export interface ViewportConfig {
  name: string;
  width: number;
  height: number;
  device_scale_factor?: number;
  is_mobile?: boolean;
}

export interface ScreenshotArtifact {
  page_path: string;
  viewport_name: string;
  width: number;
  height: number;
  relative_image_path: string;
  file_size_bytes: number;
  mime_type?: string;
  is_synthetic?: boolean;
}

export interface ConsoleErrorItem {
  page_path?: string;
  level: string;
  message: string;
  source?: string | null;
  line_number?: number | null;
  column_number?: number | null;
}

export interface FailedRequestItem {
  url: string;
  method: string;
  status_code?: number | null;
  failure_reason: string;
}

export interface BrowserCheckResult {
  check_id: string;
  check_name: string;
  target: string;
  viewport: string;
  status: CheckStatus;
  title: string;
  message: string;
  evidence: string;
  reason?: string | null;
  suggested_fix?: string | null;
  duration_ms?: number;
}

export interface SandboxSecurityAudit {
  docker_installed: boolean;
  docker_daemon_running: boolean;
  hardened_image_present: boolean;
  image_digest_verified: boolean;
  non_root_user_enforced: boolean;
  read_only_rootfs_enforced: boolean;
  dropped_caps_enforced: boolean;
  no_new_privileges_enforced: boolean;
  network_disabled_enforced: boolean;
  resource_limits_enforced: boolean;
  host_filesystem_isolated: boolean;
  audit_verdict: string;
  audit_timestamp_iso: string;
  cache_age_seconds?: number;
  reasons: string[];
}

export interface BrowserTestingSummary {
  status: BrowserWorkerStatus;
  status_message: string;
  status_statement: string;
  is_sandboxed: boolean;
  is_simulated: boolean;
  worker_type: string;
  security_audit: SandboxSecurityAudit;
  tested_pages_count: number;
  discovered_pages: string[];
  tested_pages: string[];
  skipped_pages: string[];
  screenshots: ScreenshotArtifact[];
  console_errors: ConsoleErrorItem[];
  failed_requests: FailedRequestItem[];
  checks: BrowserCheckResult[];
  passed_checks_count: number;
  failed_checks_count: number;
  skipped_checks_count: number;
  error_checks_count: number;
  execution_duration_ms: number;
  total_duration_ms: number;
  limitations?: string[];
}

export interface SystemHealth {
  status: string;
  app_name: string;
  version: string;
  ruff: {
    available: boolean;
    version?: string | null;
  };
  browser_worker?: {
    status: string;
    available: boolean;
    security_status: string;
    audit?: SandboxSecurityAudit;
  };
  ollama?: {
    reachable: boolean;
    model_available: boolean;
    endpoint: string;
    model: string;
    message?: string;
  };
  diagnosis_provider: {
    name: string;
    is_llm_powered: boolean;
    configured_llm: string;
  };
}

export interface SystemConfig {
  max_upload_size_bytes: number;
  max_extracted_size_bytes: number;
  max_file_count: number;
  max_single_file_size_bytes: number;
  max_compression_ratio: number;
  supported_extensions: string[];
  diagnosis_provider: string;
  is_llm_powered: boolean;
  llm_provider_configured: string;
  llm_available: boolean;
  browser_worker_status?: string;
  browser_worker_available?: boolean;
  browser_worker_simulation_allowed?: boolean;
  ollama_endpoint?: string;
  ollama_model?: string;
  ollama_reachable?: boolean;
  ollama_model_available?: boolean;
}
