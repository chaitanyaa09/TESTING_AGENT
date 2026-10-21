import React, { useState, useEffect, useRef } from 'react';
import { Header } from './components/Header';
import { UploadForm } from './components/UploadForm';
import { ProjectSummaryView } from './components/ProjectSummaryView';
import { FileTree } from './components/FileTree';
import { FindingsList } from './components/FindingsList';
import { DiagnosisView } from './components/DiagnosisView';
import { ProjectUnderstandingView } from './components/ProjectUnderstandingView';
import { CoverageMatrixView } from './components/CoverageMatrixView';
import { UnimplementedCapabilitiesBanner } from './components/UnimplementedCapabilitiesBanner';
import { FileCoverageBreakdownView } from './components/FileCoverageBreakdownView';
import { BrowserTestingView } from './components/BrowserTestingView';
import { AnalysisReport, SystemConfig, SystemHealth } from './types';
import {
  AlertCircle,
  RotateCcw,
  CheckCircle,
  Info,
  LayoutDashboard,
  Boxes,
  ShieldCheck,
  HelpCircle,
  Palette,
  Eye,
  ShieldAlert,
  Gauge,
  Layers,
  FolderTree,
  ServerOff,
  ListChecks,
  Wrench,
  MonitorPlay,
} from 'lucide-react';

type TabKey =
  | 'summary'
  | 'coverage'
  | 'confirmed_defects'
  | 'potential_risks'
  | 'visual_ui'
  | 'accessibility'
  | 'security'
  | 'performance'
  | 'architecture'
  | 'files_evidence'
  | 'unsupported_blocked'
  | 'browser_testing'
  | 'next_actions';

export const App: React.FC = () => {
  const [health, setHealth] = useState<SystemHealth | null>(null);
  const [config, setConfig] = useState<SystemConfig | null>(null);
  const [backendOnline, setBackendOnline] = useState<boolean>(false);
  const [report, setReport] = useState<AnalysisReport | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [infoMessage, setInfoMessage] = useState<string | null>(null);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<TabKey>('summary');

  const abortControllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    fetchSystemInfo();
  }, []);

  const fetchSystemInfo = async () => {
    try {
      const [healthRes, configRes] = await Promise.all([
        fetch('/api/health'),
        fetch('/api/config')
      ]);

      if (healthRes.ok && configRes.ok) {
        const healthData = await healthRes.json();
        const configData = await configRes.json();
        setHealth(healthData);
        setConfig(configData);
        setBackendOnline(true);
      } else {
        setBackendOnline(false);
      }
    } catch {
      setBackendOnline(false);
    }
  };

  const handleCancelAnalysis = () => {
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
      abortControllerRef.current = null;
    }
    setLoading(false);
    setInfoMessage('Analysis was cancelled by the user.');
  };

  const sanitizeErrorDetail = (status: number, detail?: string): string => {
    if (detail && typeof detail === 'string') {
      const sanitized = detail
        .replace(/[A-Za-z]:\\[\w\\\.-]+/g, '[redacted-path]')
        .replace(/\/[\w\.-]+(\/[\w\.-]+)+/g, '[redacted-path]');

      if (status === 413) return `Upload Limit Exceeded: ${sanitized}`;
      if (status === 400) return `Validation Violation: ${sanitized}`;
      if (status === 422) return `Unprocessable Request: ${sanitized}`;
      if (status === 429) return 'Too Many Requests: Please slow down and try again.';
      if (status >= 500) return 'Internal Server Error: Static analysis could not complete. No uploaded code was executed.';
      return sanitized;
    }

    if (status === 413) return 'Upload size exceeds maximum allowed limit.';
    if (status === 429) return 'Too Many Requests: Rate limit exceeded.';
    if (status >= 500) return 'Internal Server Error: Static analysis failed safely.';
    return `Server returned error status ${status}`;
  };

  const handleAnalyze = async (
    file: File,
    errorDesc: string,
    stackTrace: string,
    externalLLMConsent: boolean
  ) => {
    if (loading) return;

    setLoading(true);
    setErrorMessage(null);
    setInfoMessage(null);
    setSelectedFile(null);
    setActiveTab('summary');

    const controller = new AbortController();
    abortControllerRef.current = controller;

    const formData = new FormData();
    formData.append('file', file);
    if (errorDesc.trim()) {
      formData.append('error_description', errorDesc.trim());
    }
    if (stackTrace.trim()) {
      formData.append('stack_trace', stackTrace.trim());
    }
    formData.append('external_llm_consent', String(externalLLMConsent));

    try {
      const res = await fetch('/api/analyze', {
        method: 'POST',
        body: formData,
        signal: controller.signal,
      });

      if (!res.ok) {
        const errorData = await res.json().catch(() => ({ detail: undefined }));
        const cleanMsg = sanitizeErrorDetail(res.status, errorData.detail);
        setErrorMessage(cleanMsg);
        setReport(null);
      } else {
        const data: AnalysisReport = await res.json();
        setReport(data);
        fetchSystemInfo();
      }
    } catch (err: any) {
      if (err.name === 'AbortError') return;
      setErrorMessage(
        'Backend Unavailable: Cannot connect to FastAPI backend at http://127.0.0.1:8000. ' +
        'Ensure the backend server is running.'
      );
      setBackendOnline(false);
      setReport(null);
    } finally {
      setLoading(false);
      abortControllerRef.current = null;
    }
  };

  const handleReset = () => {
    setReport(null);
    setErrorMessage(null);
    setInfoMessage(null);
    setSelectedFile(null);
    setActiveTab('summary');
  };

  const tabButtons: { key: TabKey; label: string; icon: React.ReactNode; badge?: number | string }[] = report
    ? [
        { key: 'summary', label: '1. Executive Summary', icon: <LayoutDashboard size={14} /> },
        {
          key: 'coverage',
          label: '2. Coverage Matrix',
          icon: <Boxes size={14} />,
          badge: '16/16',
        },
        {
          key: 'confirmed_defects',
          label: '3. Confirmed Defects',
          icon: <ShieldCheck size={14} />,
          badge: report.confirmed_defects_count || 0,
        },
        {
          key: 'potential_risks',
          label: '4. Potential Risks',
          icon: <HelpCircle size={14} />,
          badge: report.potential_risks_count || 0,
        },
        {
          key: 'visual_ui',
          label: '5. Visual & UI',
          icon: <Palette size={14} />,
          badge: report.findings.filter((f) => f.category === 'visual_risk').length,
        },
        {
          key: 'accessibility',
          label: '6. Accessibility',
          icon: <Eye size={14} />,
          badge: report.findings.filter((f) => f.category === 'accessibility').length,
        },
        {
          key: 'security',
          label: '7. Security',
          icon: <ShieldAlert size={14} />,
          badge: report.findings.filter((f) => f.category === 'security').length,
        },
        {
          key: 'performance',
          label: '8. Performance',
          icon: <Gauge size={14} />,
          badge: report.findings.filter((f) => f.category === 'performance').length,
        },
        {
          key: 'architecture',
          label: '9. Architecture',
          icon: <Layers size={14} />,
        },
        {
          key: 'files_evidence',
          label: '10. Files & Evidence',
          icon: <FolderTree size={14} />,
          badge: report.summary.total_files_extracted,
        },
        {
          key: 'unsupported_blocked',
          label: '11. Blocked & Skipped',
          icon: <ServerOff size={14} />,
          badge: 4,
        },
        {
          key: 'browser_testing',
          label: '12. Sandbox Browser Worker',
          icon: <MonitorPlay size={14} />,
          badge: report.browser_testing_summary ? (report.browser_testing_summary.status || 'BLOCKED').toUpperCase() : 'BLOCKED',
        },
        {
          key: 'next_actions',
          label: '13. Next Actions',
          icon: <ListChecks size={14} />,
        },
      ]
    : [];

  return (
    <div className="app-container">
      <Header health={health} backendOnline={backendOnline} />

      {!backendOnline && (
        <div className="alert-banner warning" role="alert">
          <AlertCircle size={20} style={{ color: '#f59e0b', flexShrink: 0, marginTop: '2px' }} />
          <div style={{ flex: 1 }}>
            <strong>Backend Unreachable:</strong> The application cannot reach <code>/api/health</code>.
            Please start the backend server via PowerShell:
            <div style={{ marginTop: '0.25rem', fontFamily: 'monospace', fontSize: '0.8rem' }}>
              .\backend\venv\Scripts\uvicorn.exe backend.app.main:app --host 127.0.0.1 --port 8000 --reload
            </div>
          </div>
          <button
            type="button"
            className="btn-secondary"
            onClick={fetchSystemInfo}
            style={{ fontSize: '0.75rem', padding: '0.3rem 0.6rem' }}
          >
            <RotateCcw size={12} /> Retry
          </button>
        </div>
      )}

      {errorMessage && (
        <div className="alert-banner error" role="alert">
          <AlertCircle size={20} style={{ color: '#ef4444', flexShrink: 0, marginTop: '2px' }} />
          <div style={{ flex: 1 }}>
            <strong>Analysis Rejected:</strong> {errorMessage}
          </div>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => setErrorMessage(null)}
            style={{ fontSize: '0.75rem', padding: '0.3rem 0.6rem' }}
          >
            Dismiss
          </button>
        </div>
      )}

      {infoMessage && (
        <div className="alert-banner info" role="status">
          <Info size={20} style={{ color: '#38bdf8', flexShrink: 0, marginTop: '2px' }} />
          <div style={{ flex: 1 }}>{infoMessage}</div>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => setInfoMessage(null)}
            style={{ fontSize: '0.75rem', padding: '0.3rem 0.6rem' }}
          >
            Dismiss
          </button>
        </div>
      )}

      {report ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
          {/* Top Honest Status Bar */}
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', color: '#38bdf8', fontWeight: 600 }}>
              <CheckCircle size={18} style={{ color: '#38bdf8' }} />
              <span>{report.status_statement}</span>
            </div>
            <button
              type="button"
              className="btn-secondary"
              onClick={handleReset}
              title="Reset and analyze a new project archive"
            >
              <RotateCcw size={14} /> Analyze Another Project
            </button>
          </div>

          {/* Navigation Tabs (Phase 7: 12 Tabs) */}
          <div
            style={{
              display: 'flex',
              gap: '0.35rem',
              overflowX: 'auto',
              paddingBottom: '0.5rem',
              borderBottom: '1px solid rgba(255, 255, 255, 0.1)',
            }}
            role="tablist"
          >
            {tabButtons.map((tab) => (
              <button
                key={tab.key}
                type="button"
                className={`filter-btn ${activeTab === tab.key ? 'active' : ''}`}
                onClick={() => setActiveTab(tab.key)}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.35rem',
                  whiteSpace: 'nowrap',
                  fontSize: '0.76rem',
                  padding: '0.45rem 0.75rem',
                }}
                role="tab"
                aria-selected={activeTab === tab.key}
              >
                {tab.icon}
                <span>{tab.label}</span>
                {tab.badge !== undefined && (
                  <span
                    style={{
                      backgroundColor: 'rgba(255, 255, 255, 0.12)',
                      borderRadius: '0.25rem',
                      padding: '0.1rem 0.35rem',
                      fontSize: '0.68rem',
                      fontWeight: 600,
                    }}
                  >
                    {tab.badge}
                  </span>
                )}
              </button>
            ))}
          </div>

          {/* TAB 1: EXECUTIVE SUMMARY */}
          {activeTab === 'summary' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
              <UnimplementedCapabilitiesBanner
                unimplemented={report.unimplemented_capabilities}
                statusStatement={report.status_statement}
              />
              <ProjectSummaryView report={report} />
              {report.coverage_matrix && <CoverageMatrixView matrix={report.coverage_matrix} />}
            </div>
          )}

          {/* TAB 2: COVERAGE MATRIX */}
          {activeTab === 'coverage' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
              <UnimplementedCapabilitiesBanner
                unimplemented={report.unimplemented_capabilities}
                statusStatement={report.status_statement}
              />
              {report.coverage_matrix && <CoverageMatrixView matrix={report.coverage_matrix} />}
            </div>
          )}

          {/* TAB 3: CONFIRMED DEFECTS */}
          {activeTab === 'confirmed_defects' && (
            <div className="analysis-layout">
              <FileTree
                tree={report.summary.file_tree}
                selectedFile={selectedFile}
                onSelectFile={setSelectedFile}
              />
              <FindingsList
                findings={report.findings.filter((f) => f.finding_type === 'confirmed_defect')}
                selectedFile={selectedFile}
                activeTypeFilter="confirmed_defect"
              />
            </div>
          )}

          {/* TAB 4: POTENTIAL RISKS & HYPOTHESES */}
          {activeTab === 'potential_risks' && (
            <div className="analysis-layout">
              <FileTree
                tree={report.summary.file_tree}
                selectedFile={selectedFile}
                onSelectFile={setSelectedFile}
              />
              <FindingsList
                findings={report.findings.filter((f) => f.finding_type === 'potential_risk')}
                selectedFile={selectedFile}
                activeTypeFilter="potential_risk"
              />
            </div>
          )}

          {/* TAB 5: VISUAL / UI ANALYSIS */}
          {activeTab === 'visual_ui' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
              <div
                style={{
                  backgroundColor: 'rgba(236, 72, 153, 0.08)',
                  border: '1px solid rgba(236, 72, 153, 0.3)',
                  borderRadius: '0.5rem',
                  padding: '1rem',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.4rem' }}>
                  <Palette size={18} style={{ color: '#f472b6' }} />
                  <strong style={{ color: '#f9a8d4' }}>Visual & Layout Analysis (Static Risks Only)</strong>
                </div>
                <div style={{ fontSize: '0.8rem', color: '#cbd5e1', lineHeight: 1.45 }}>
                  The checks below represent static CSS and HTML layout observations (e.g. fixed pixel widths, scrollbar hazards, viewport configurations).
                  <br />
                  <strong>Rendered visual testing is BLOCKED:</strong> Headless browser execution, live screenshots, and pixel comparisons are not run without a verified isolated sandbox container.
                </div>
              </div>
              <FindingsList
                findings={report.findings.filter((f) => f.category === 'visual_risk')}
                selectedFile={selectedFile}
                activeCategoryFilter="visual_risk"
              />
            </div>
          )}

          {/* TAB 6: ACCESSIBILITY */}
          {activeTab === 'accessibility' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
              <div
                style={{
                  backgroundColor: 'rgba(56, 189, 248, 0.08)',
                  border: '1px solid rgba(56, 189, 248, 0.3)',
                  borderRadius: '0.5rem',
                  padding: '1rem',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.4rem' }}>
                  <Eye size={18} style={{ color: '#38bdf8' }} />
                  <strong style={{ color: '#7dd3fc' }}>Accessibility Audit (WCAG 2.1 Static Criteria)</strong>
                </div>
                <div style={{ fontSize: '0.8rem', color: '#cbd5e1' }}>
                  Verified deterministic checks for image alternative text (1.1.1), button accessible names (4.1.2), form-label associations (3.3.2), document language (3.1.1), and keyboard focus styles (2.4.7).
                </div>
              </div>
              <FindingsList
                findings={report.findings.filter((f) => f.category === 'accessibility')}
                selectedFile={selectedFile}
                activeCategoryFilter="accessibility"
              />
            </div>
          )}

          {/* TAB 7: SECURITY */}
          {activeTab === 'security' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
              <div
                style={{
                  backgroundColor: 'rgba(239, 68, 68, 0.08)',
                  border: '1px solid rgba(239, 68, 68, 0.3)',
                  borderRadius: '0.5rem',
                  padding: '1rem',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.4rem' }}>
                  <ShieldAlert size={18} style={{ color: '#ef4444' }} />
                  <strong style={{ color: '#fca5a5' }}>Static Security & Injection Defenses</strong>
                </div>
                <div style={{ fontSize: '0.8rem', color: '#cbd5e1' }}>
                  Defenses verified: archive path traversal protection, symlink rejection, sensitive secret/.env exclusion, dangerous eval/document.write sinks, and innerHTML assignment checks.
                </div>
              </div>
              <FindingsList
                findings={report.findings.filter((f) => f.category === 'security')}
                selectedFile={selectedFile}
                activeCategoryFilter="security"
              />
            </div>
          )}

          {/* TAB 8: PERFORMANCE */}
          {activeTab === 'performance' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
              <div
                style={{
                  backgroundColor: 'rgba(16, 185, 129, 0.08)',
                  border: '1px solid rgba(16, 185, 129, 0.3)',
                  borderRadius: '0.5rem',
                  padding: '1rem',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.4rem' }}>
                  <Gauge size={18} style={{ color: '#10b981' }} />
                  <strong style={{ color: '#6ee7b7' }}>Static Performance & Asset Weight</strong>
                </div>
                <div style={{ fontSize: '0.8rem', color: '#cbd5e1' }}>
                  Static checks identify unreferenced asset bloat, unminified files, and CSS redundancy.
                  Core Web Vitals (LCP, CLS, FID) require browser execution and are marked unmeasured.
                </div>
              </div>
              <FindingsList
                findings={report.findings.filter((f) => f.category === 'performance')}
                selectedFile={selectedFile}
                activeCategoryFilter="performance"
              />
            </div>
          )}

          {/* TAB 9: ARCHITECTURE & DEPENDENCIES */}
          {activeTab === 'architecture' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
              {report.summary.inventory && (
                <ProjectUnderstandingView inventory={report.summary.inventory} />
              )}
              <FindingsList
                findings={report.findings.filter((f) => f.category === 'dependencies')}
                selectedFile={selectedFile}
                activeCategoryFilter="dependencies"
              />
            </div>
          )}

          {/* TAB 10: FILES & EVIDENCE */}
          {activeTab === 'files_evidence' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
              <FileCoverageBreakdownView report={report} />
              <div className="analysis-layout">
                <FileTree
                  tree={report.summary.file_tree}
                  selectedFile={selectedFile}
                  onSelectFile={setSelectedFile}
                />
                <FindingsList
                  findings={report.findings}
                  selectedFile={selectedFile}
                />
              </div>
            </div>
          )}

          {/* TAB 11: UNSUPPORTED, SKIPPED & BLOCKED TESTS */}
          {activeTab === 'unsupported_blocked' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
              <UnimplementedCapabilitiesBanner
                unimplemented={report.unimplemented_capabilities}
                statusStatement={report.status_statement}
              />
              <div className="card">
                <h3 className="card-title" style={{ fontSize: '1rem', color: '#f87171' }}>
                  <ServerOff size={18} /> Detailed Reasons for Skipped / Blocked Checks
                </h3>
                <div style={{ fontSize: '0.8rem', color: '#cbd5e1', lineHeight: 1.5, marginTop: '0.5rem' }}>
                  <p>
                    <strong>1. Runtime Code Execution:</strong> Blocked because host execution of untrusted project files is strictly prohibited.
                    Windows host commands (e.g. <code>python manage.py runserver</code>, <code>npm run dev</code>, <code>pytest</code>) could allow remote code execution or malware persistence.
                  </p>
                  <p>
                    <strong>2. Rendered Browser & Visual Testing:</strong> Blocked because Docker daemon is not active on this host, meaning no verified disposable container sandbox exists.
                    Real visual inspection with Playwright will be enabled once the isolated container worker pipeline is deployed.
                  </p>
                  <p>
                    <strong>3. Vision AI Model Analysis:</strong> Blocked because local Ollama model is <code>qwen2.5-coder:1.5b</code> (a pure text/code model).
                    The system will not fake vision capabilities; a multimodal model (e.g. <code>llava</code>) is required for genuine screenshot interpretation.
                  </p>
                  <p>
                    <strong>4. Competitive Comparison:</strong> Not applicable for single-project analysis without user-supplied benchmark baselines.
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* TAB 12: SANDBOX BROWSER WORKER */}
          {activeTab === 'browser_testing' && (
            <BrowserTestingView summary={report.browser_testing_summary} />
          )}

          {/* TAB 13: RECOMMENDED NEXT ACTIONS */}
          {activeTab === 'next_actions' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
              {report.diagnosis_summary ? (
                <DiagnosisView diagnosis={report.diagnosis_summary} />
              ) : (
                <div className="card">
                  <h3 className="card-title" style={{ fontSize: '1rem', color: '#38bdf8' }}>
                    <Wrench size={18} /> Prioritized Remediation Roadmap
                  </h3>
                  <div style={{ fontSize: '0.82rem', color: '#cbd5e1', lineHeight: 1.5 }}>
                    <ol style={{ margin: '0.5rem 0 0 1.25rem', padding: 0 }}>
                      <li style={{ marginBottom: '0.4rem' }}>
                        <strong>Fix Confirmed Fatal / Syntax Errors:</strong> Address the {report.findings_count_by_severity['error'] || 0} syntax and security errors identified in the report.
                      </li>
                      <li style={{ marginBottom: '0.4rem' }}>
                        <strong>Remediate Accessibility Blockers:</strong> Add missing <code>alt</code> attributes to images, accessible labels to buttons, and form labels.
                      </li>
                      <li style={{ marginBottom: '0.4rem' }}>
                        <strong>Address Mobile Layout Risks:</strong> Replace fixed widths above 600px with responsive <code>max-width: 100%</code>.
                      </li>
                      <li style={{ marginBottom: '0.4rem' }}>
                        <strong>Resolve Missing Local Assets:</strong> Ensure all local stylesheet links, scripts, and image tags point to files present in the bundle.
                      </li>
                      <li style={{ marginBottom: '0.4rem' }}>
                        <strong>Complete Manifest Declarations:</strong> Pin unpinned dependencies in requirements.txt or package.json.
                      </li>
                    </ol>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      ) : (
        <UploadForm
          onAnalyze={handleAnalyze}
          onCancel={handleCancelAnalysis}
          isLoading={loading}
          config={config}
        />
      )}
    </div>
  );
};

export default App;
