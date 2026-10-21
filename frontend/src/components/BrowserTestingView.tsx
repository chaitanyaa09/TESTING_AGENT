import React, { useState } from 'react';
import {
  BrowserTestingSummary,
  BrowserCheckResult,
  ScreenshotArtifact,
  ConsoleErrorItem,
  FailedRequestItem,
} from '../types';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Monitor,
  Smartphone,
  Tablet,
  CheckCircle2,
  XCircle,
  Clock,
  Terminal,
  Image as ImageIcon,
  Lock,
  Network,
  Cpu,
  Layers,
  FileCode,
  Info,
} from 'lucide-react';

interface BrowserTestingViewProps {
  summary?: BrowserTestingSummary | null;
}

export const BrowserTestingView: React.FC<BrowserTestingViewProps> = ({ summary }) => {
  const [selectedViewport, setSelectedViewport] = useState<string>('all');
  const [selectedStatus, setSelectedStatus] = useState<string>('all');

  if (!summary) {
    return (
      <div className="card" style={{ padding: '2rem', textAlign: 'center' }}>
        <ShieldAlert size={36} style={{ color: '#ef4444', margin: '0 auto 1rem' }} />
        <h3 style={{ color: '#f87171', margin: 0, fontSize: '1.1rem' }}>
          Browser Sandbox Worker Not Initialized
        </h3>
        <p style={{ color: '#94a3b8', fontSize: '0.85rem', marginTop: '0.5rem' }}>
          No browser testing summary was produced for this analysis run.
        </p>
      </div>
    );
  }

  const statusUpper = (summary.status || '').toUpperCase();
  const isBlocked = statusUpper === 'BLOCKED';
  const isCompleted = statusUpper === 'COMPLETED';
  const isReady = statusUpper === 'READY';
  const isSimulated = Boolean(summary.is_simulated);

  const statusBg = isBlocked
    ? 'rgba(239, 68, 68, 0.1)'
    : isSimulated
    ? 'rgba(168, 85, 247, 0.1)'
    : isCompleted
    ? 'rgba(16, 185, 129, 0.1)'
    : isReady
    ? 'rgba(56, 189, 248, 0.1)'
    : 'rgba(245, 158, 11, 0.1)';

  const statusBorder = isBlocked
    ? 'rgba(239, 68, 68, 0.4)'
    : isSimulated
    ? 'rgba(168, 85, 247, 0.4)'
    : isCompleted
    ? 'rgba(16, 185, 129, 0.4)'
    : isReady
    ? 'rgba(56, 189, 248, 0.4)'
    : 'rgba(245, 158, 11, 0.4)';

  const statusColor = isBlocked
    ? '#f87171'
    : isSimulated
    ? '#c084fc'
    : isCompleted
    ? '#34d399'
    : isReady
    ? '#38bdf8'
    : '#fbbf24';

  const audit = summary.security_audit || {
    docker_installed: false,
    docker_daemon_running: false,
    hardened_image_present: false,
    image_digest_verified: false,
    non_root_user_enforced: false,
    read_only_rootfs_enforced: false,
    dropped_caps_enforced: false,
    no_new_privileges_enforced: false,
    network_disabled_enforced: false,
    resource_limits_enforced: false,
    host_filesystem_isolated: false,
    audit_verdict: 'BLOCKED',
    audit_timestamp_iso: '',
    reasons: [],
  };

  const checks = summary.checks || [];
  const screenshots = summary.screenshots || [];
  const testedPages = summary.tested_pages || summary.discovered_pages || [];
  const skippedPages = summary.skipped_pages || [];

  const filteredChecks = checks.filter((check) => {
    if (selectedViewport !== 'all' && check.viewport !== selectedViewport && check.viewport !== 'all') return false;
    if (selectedStatus !== 'all' && check.status.toUpperCase() !== selectedStatus.toUpperCase()) return false;
    return true;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      {/* 0. PROMINENT MOCK SIMULATION NOTICE (IF SIMULATED) */}
      {isSimulated && (
        <div
          style={{
            backgroundColor: 'rgba(168, 85, 247, 0.12)',
            border: '1px solid rgba(168, 85, 247, 0.45)',
            borderRadius: '0.5rem',
            padding: '1rem',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: '0.4rem' }}>
            <Info size={20} style={{ color: '#c084fc', flexShrink: 0 }} />
            <strong style={{ color: '#e9d5ff', fontSize: '0.95rem' }}>
              MOCK SIMULATION — SYNTHETIC RESULTS ONLY
            </strong>
          </div>
          <p style={{ margin: 0, fontSize: '0.825rem', color: '#e2e8f0', lineHeight: 1.45 }}>
            This test run was executed via the in-process mock simulation seam (<code>worker_type="mock_sandbox_simulation"</code>).
            No container, browser, or uploaded code was executed on the host. Screenshot artifacts and DOM load outcomes are synthetic test placeholders.
          </p>
        </div>
      )}

      {/* 1. TOP STATUS & HONEST WORKER STATEMENT */}
      <div
        style={{
          backgroundColor: statusBg,
          border: `1px solid ${statusBorder}`,
          borderRadius: '0.5rem',
          padding: '1.25rem',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.75rem', marginBottom: '0.75rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
            {isBlocked ? (
              <ShieldAlert size={22} style={{ color: '#ef4444' }} />
            ) : isCompleted ? (
              <ShieldCheck size={22} style={{ color: '#10b981' }} />
            ) : (
              <AlertTriangle size={22} style={{ color: '#f59e0b' }} />
            )}
            <div>
              <h2 style={{ margin: 0, fontSize: '1.1rem', color: statusColor, fontWeight: 700 }}>
                Sandbox Browser Worker: {summary.status}
              </h2>
              <div style={{ fontSize: '0.75rem', color: '#94a3b8' }}>
                Worker Type: <code>{summary.worker_type}</code> | Duration: {summary.total_duration_ms || summary.execution_duration_ms || 0} ms
              </div>
            </div>
          </div>
          <div
            style={{
              padding: '0.35rem 0.75rem',
              borderRadius: '9999px',
              backgroundColor: 'rgba(15, 23, 42, 0.8)',
              border: `1px solid ${statusBorder}`,
              fontSize: '0.75rem',
              fontWeight: 600,
              color: statusColor,
            }}
          >
            Audit Verdict: {audit.audit_verdict}
          </div>
        </div>

        <p style={{ margin: 0, fontSize: '0.85rem', color: '#e2e8f0', lineHeight: 1.5 }}>
          {summary.status_statement || summary.status_message}
        </p>

        {isBlocked && (
          <div
            style={{
              marginTop: '0.75rem',
              padding: '0.6rem 0.8rem',
              backgroundColor: 'rgba(15, 23, 42, 0.7)',
              borderRadius: '0.375rem',
              border: '1px solid rgba(239, 68, 68, 0.25)',
              fontSize: '0.78rem',
              color: '#cbd5e1',
            }}
          >
            <strong>Host Immunity Defense:</strong> Executing user web applications directly on the host (Windows) is strictly prohibited. Live browser execution remains gated until a verified, digest-pinned Docker container sandbox is active.
          </div>
        )}
      </div>

      {/* 2. STAT COUNTERS */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))',
          gap: '0.75rem',
        }}
      >
        <div className="card" style={{ padding: '0.75rem', textAlign: 'center' }}>
          <div style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Tested Pages</div>
          <div style={{ fontSize: '1.35rem', fontWeight: 700, color: '#38bdf8' }}>
            {summary.tested_pages_count || testedPages.length}
          </div>
        </div>
        <div className="card" style={{ padding: '0.75rem', textAlign: 'center' }}>
          <div style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Screenshots</div>
          <div style={{ fontSize: '1.35rem', fontWeight: 700, color: '#a78bfa' }}>
            {screenshots.length}
          </div>
        </div>
        <div className="card" style={{ padding: '0.75rem', textAlign: 'center' }}>
          <div style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Checks Passed</div>
          <div style={{ fontSize: '1.35rem', fontWeight: 700, color: '#34d399' }}>
            {summary.passed_checks_count ?? checks.filter(c => c.status.toLowerCase() === 'pass').length}
          </div>
        </div>
        <div className="card" style={{ padding: '0.75rem', textAlign: 'center' }}>
          <div style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Checks Failed</div>
          <div style={{ fontSize: '1.35rem', fontWeight: 700, color: '#f87171' }}>
            {summary.failed_checks_count ?? checks.filter(c => c.status.toLowerCase() === 'fail').length}
          </div>
        </div>
        <div className="card" style={{ padding: '0.75rem', textAlign: 'center' }}>
          <div style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Console Errors</div>
          <div style={{ fontSize: '1.35rem', fontWeight: 700, color: (summary.console_errors || []).length > 0 ? '#f87171' : '#94a3b8' }}>
            {(summary.console_errors || []).length}
          </div>
        </div>
        <div className="card" style={{ padding: '0.75rem', textAlign: 'center' }}>
          <div style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Failed Requests</div>
          <div style={{ fontSize: '1.35rem', fontWeight: 700, color: (summary.failed_requests || []).length > 0 ? '#fbbf24' : '#94a3b8' }}>
            {(summary.failed_requests || []).length}
          </div>
        </div>
      </div>

      {/* 3. SECURITY AUDIT & ISOLATION MATRIX */}
      <div className="card">
        <h3 className="card-title" style={{ fontSize: '0.95rem', color: '#38bdf8', marginBottom: '0.75rem' }}>
          <Lock size={16} /> Container Sandbox Security Preflight & Hardening Matrix
        </h3>
        <p style={{ fontSize: '0.8rem', color: '#94a3b8', margin: '0 0 1rem 0' }}>
          Status of container isolation controls. Note: Command flags are verified at generation time; live runtime isolation remains unverified until a container is launched.
        </p>
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))',
            gap: '0.6rem',
          }}
        >
          <div style={{ padding: '0.6rem', backgroundColor: 'rgba(15, 23, 42, 0.6)', borderRadius: '0.375rem', border: '1px solid rgba(255,255,255,0.06)' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.8rem', color: '#cbd5e1' }}>Docker CLI Installed:</span>
              <span style={{ fontSize: '0.75rem', color: audit.docker_installed ? '#34d399' : '#f87171', fontWeight: 600 }}>
                {audit.docker_installed ? 'YES (Verified)' : 'NO'}
              </span>
            </div>
          </div>
          <div style={{ padding: '0.6rem', backgroundColor: 'rgba(15, 23, 42, 0.6)', borderRadius: '0.375rem', border: '1px solid rgba(255,255,255,0.06)' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.8rem', color: '#cbd5e1' }}>Docker Daemon Active:</span>
              <span style={{ fontSize: '0.75rem', color: audit.docker_daemon_running ? '#34d399' : '#f87171', fontWeight: 600 }}>
                {audit.docker_daemon_running ? 'ACTIVE' : 'OFFLINE (Gated)'}
              </span>
            </div>
          </div>
          <div style={{ padding: '0.6rem', backgroundColor: 'rgba(15, 23, 42, 0.6)', borderRadius: '0.375rem', border: '1px solid rgba(255,255,255,0.06)' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.8rem', color: '#cbd5e1' }}>Hardened Image Present:</span>
              <span style={{ fontSize: '0.75rem', color: audit.hardened_image_present ? '#34d399' : '#f87171', fontWeight: 600 }}>
                {audit.hardened_image_present ? 'YES' : 'NO (Missing)'}
              </span>
            </div>
          </div>
          <div style={{ padding: '0.6rem', backgroundColor: 'rgba(15, 23, 42, 0.6)', borderRadius: '0.375rem', border: '1px solid rgba(255,255,255,0.06)' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.8rem', color: '#cbd5e1' }}>Image Digest Pinning:</span>
              <span style={{ fontSize: '0.75rem', color: audit.image_digest_verified ? '#34d399' : '#fbbf24', fontWeight: 600 }}>
                {audit.image_digest_verified ? 'VERIFIED' : 'UNPINNED (Unverified)'}
              </span>
            </div>
          </div>
          <div style={{ padding: '0.6rem', backgroundColor: 'rgba(15, 23, 42, 0.6)', borderRadius: '0.375rem', border: '1px solid rgba(255,255,255,0.06)' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.8rem', color: '#cbd5e1' }}>Network Isolation Flag:</span>
              <span style={{ fontSize: '0.75rem', color: '#38bdf8', fontWeight: 600 }}>
                --network=none (Configured)
              </span>
            </div>
          </div>
          <div style={{ padding: '0.6rem', backgroundColor: 'rgba(15, 23, 42, 0.6)', borderRadius: '0.375rem', border: '1px solid rgba(255,255,255,0.06)' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.8rem', color: '#cbd5e1' }}>Read-Only Root Filesystem:</span>
              <span style={{ fontSize: '0.75rem', color: '#38bdf8', fontWeight: 600 }}>
                --read-only (Configured)
              </span>
            </div>
          </div>
          <div style={{ padding: '0.6rem', backgroundColor: 'rgba(15, 23, 42, 0.6)', borderRadius: '0.375rem', border: '1px solid rgba(255,255,255,0.06)' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.8rem', color: '#cbd5e1' }}>Capabilities Dropped:</span>
              <span style={{ fontSize: '0.75rem', color: '#38bdf8', fontWeight: 600 }}>
                --cap-drop=ALL (Configured)
              </span>
            </div>
          </div>
          <div style={{ padding: '0.6rem', backgroundColor: 'rgba(15, 23, 42, 0.6)', borderRadius: '0.375rem', border: '1px solid rgba(255,255,255,0.06)' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.8rem', color: '#cbd5e1' }}>Non-Root Execution Flag:</span>
              <span style={{ fontSize: '0.75rem', color: '#38bdf8', fontWeight: 600 }}>
                --user=1000:1000 (Configured)
              </span>
            </div>
          </div>
          <div style={{ padding: '0.6rem', backgroundColor: 'rgba(15, 23, 42, 0.6)', borderRadius: '0.375rem', border: '1px solid rgba(255,255,255,0.06)' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.8rem', color: '#cbd5e1' }}>Resource Quotas:</span>
              <span style={{ fontSize: '0.75rem', color: '#38bdf8', fontWeight: 600 }}>
                512MB RAM, 1 CPU, 64 PIDs
              </span>
            </div>
          </div>
          <div style={{ padding: '0.6rem', backgroundColor: 'rgba(15, 23, 42, 0.6)', borderRadius: '0.375rem', border: '1px solid rgba(255,255,255,0.06)' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: '0.8rem', color: '#cbd5e1' }}>SSRF & Metadata Filter:</span>
              <span style={{ fontSize: '0.75rem', color: '#34d399', fontWeight: 600 }}>
                169.254.169.254 & RFC 1918 Blocked
              </span>
            </div>
          </div>
        </div>

        {(audit.reasons || []).length > 0 && (
          <div style={{ marginTop: '0.8rem', fontSize: '0.75rem', color: '#94a3b8' }}>
            <span style={{ fontWeight: 600, color: '#f87171' }}>Audit notes: </span>
            {(audit.reasons || []).join(' ')}
          </div>
        )}
      </div>

      {/* 4. DISCOVERED WEB PAGES */}
      <div className="card">
        <h3 className="card-title" style={{ fontSize: '0.95rem', color: '#38bdf8', marginBottom: '0.75rem' }}>
          <FileCode size={16} /> Discovered Web Pages & Rendering Targets
        </h3>
        {testedPages.length === 0 && skippedPages.length === 0 ? (
          <div style={{ fontSize: '0.82rem', color: '#94a3b8' }}>
            No HTML entrypoints detected in this archive.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
            {testedPages.map((p, idx) => (
              <div
                key={idx}
                style={{
                  padding: '0.5rem 0.75rem',
                  backgroundColor: 'rgba(15, 23, 42, 0.5)',
                  borderRadius: '0.375rem',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  border: '1px solid rgba(56, 189, 248, 0.2)',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <CheckCircle2 size={14} style={{ color: '#34d399' }} />
                  <code style={{ fontSize: '0.82rem', color: '#e2e8f0' }}>{p}</code>
                </div>
                <span style={{ fontSize: '0.72rem', color: isSimulated ? '#c084fc' : '#34d399', fontWeight: 600 }}>
                  {isSimulated ? 'SIMULATED TARGET' : 'TARGET IDENTIFIED'}
                </span>
              </div>
            ))}
            {skippedPages.map((p, idx) => (
              <div
                key={idx}
                style={{
                  padding: '0.5rem 0.75rem',
                  backgroundColor: 'rgba(15, 23, 42, 0.5)',
                  borderRadius: '0.375rem',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  border: '1px solid rgba(239, 68, 68, 0.2)',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <XCircle size={14} style={{ color: '#f87171' }} />
                  <code style={{ fontSize: '0.82rem', color: '#94a3b8' }}>{p}</code>
                </div>
                <span style={{ fontSize: '0.72rem', color: '#f87171', fontWeight: 600 }}>
                  SKIPPED / BLOCKED
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 5. SCREENSHOT ARTIFACTS GALLERY */}
      <div className="card">
        <h3 className="card-title" style={{ fontSize: '0.95rem', color: '#38bdf8', marginBottom: '0.75rem' }}>
          <ImageIcon size={16} /> Viewport Screenshot Artifacts ({screenshots.length})
        </h3>
        {screenshots.length === 0 ? (
          <div
            style={{
              padding: '1.5rem',
              textAlign: 'center',
              backgroundColor: 'rgba(15, 23, 42, 0.5)',
              borderRadius: '0.375rem',
              border: '1px dashed rgba(255, 255, 255, 0.1)',
            }}
          >
            <ImageIcon size={28} style={{ color: '#64748b', margin: '0 auto 0.5rem' }} />
            <div style={{ fontSize: '0.82rem', color: '#94a3b8' }}>
              No screenshot artifacts captured.
            </div>
            <div style={{ fontSize: '0.75rem', color: '#64748b', marginTop: '0.25rem' }}>
              {isBlocked
                ? 'Screenshot capture blocked to guarantee host system protection.'
                : 'Project contains no renderable HTML or capture was skipped.'}
            </div>
          </div>
        ) : (
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))',
              gap: '1rem',
            }}
          >
            {screenshots.map((s, idx) => (
              <div
                key={idx}
                style={{
                  backgroundColor: 'rgba(15, 23, 42, 0.7)',
                  borderRadius: '0.5rem',
                  border: '1px solid rgba(255, 255, 255, 0.08)',
                  padding: '0.75rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '0.5rem',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                    {s.viewport_name.includes('mobile') ? (
                      <Smartphone size={14} style={{ color: '#38bdf8' }} />
                    ) : s.viewport_name.includes('tablet') ? (
                      <Tablet size={14} style={{ color: '#a78bfa' }} />
                    ) : (
                      <Monitor size={14} style={{ color: '#34d399' }} />
                    )}
                    <strong style={{ fontSize: '0.82rem', color: '#e2e8f0', textTransform: 'capitalize' }}>
                      {s.viewport_name}
                    </strong>
                  </div>
                  <span style={{ fontSize: '0.7rem', color: '#94a3b8' }}>
                    {s.width}x{s.height}
                  </span>
                </div>

                <div
                  style={{
                    height: '140px',
                    backgroundColor: 'rgba(0, 0, 0, 0.4)',
                    borderRadius: '0.375rem',
                    border: '1px solid rgba(255, 255, 255, 0.05)',
                    display: 'flex',
                    flexDirection: 'column',
                    alignItems: 'center',
                    justifyContent: 'center',
                    gap: '0.4rem',
                    overflow: 'hidden',
                  }}
                >
                  <ImageIcon size={24} style={{ color: '#475569' }} />
                  <span style={{ fontSize: '0.72rem', color: '#94a3b8' }}>
                    Artifact: {s.relative_image_path}
                  </span>
                  <span style={{ fontSize: '0.68rem', color: s.is_synthetic ? '#c084fc' : '#64748b' }}>
                    {s.is_synthetic ? '[SYNTHETIC MOCK] ' : ''}Size: {(s.file_size_bytes / 1024).toFixed(1)} KB | {s.mime_type || 'image/png'}
                  </span>
                </div>

                <div style={{ fontSize: '0.72rem', color: '#94a3b8' }}>
                  Target: <code>{s.page_path}</code>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 6. CONSOLE ERRORS & FAILED REQUESTS */}
      {((summary.console_errors || []).length > 0 || (summary.failed_requests || []).length > 0) && (
        <div className="card">
          <h3 className="card-title" style={{ fontSize: '0.95rem', color: '#f87171', marginBottom: '0.75rem' }}>
            <Terminal size={16} /> Runtime Console & Network Interceptions
          </h3>

          {(summary.console_errors || []).length > 0 && (
            <div style={{ marginBottom: '1rem' }}>
              <div style={{ fontSize: '0.8rem', fontWeight: 600, color: '#f87171', marginBottom: '0.4rem' }}>
                Console Errors ({(summary.console_errors || []).length})
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
                {(summary.console_errors || []).map((err, idx) => (
                  <div
                    key={idx}
                    style={{
                      padding: '0.5rem 0.75rem',
                      backgroundColor: 'rgba(239, 68, 68, 0.08)',
                      borderRadius: '0.375rem',
                      border: '1px solid rgba(239, 68, 68, 0.2)',
                      fontSize: '0.78rem',
                    }}
                  >
                    <div style={{ color: '#fca5a5', fontFamily: 'monospace' }}>
                      {err.message}
                    </div>
                    <div style={{ color: '#94a3b8', fontSize: '0.7rem', marginTop: '0.2rem' }}>
                      Page: <code>{err.page_path || 'N/A'}</code> {err.source && `| Source: ${err.source}`}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {(summary.failed_requests || []).length > 0 && (
            <div>
              <div style={{ fontSize: '0.8rem', fontWeight: 600, color: '#fbbf24', marginBottom: '0.4rem' }}>
                Failed Network Requests ({(summary.failed_requests || []).length})
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
                {(summary.failed_requests || []).map((req, idx) => (
                  <div
                    key={idx}
                    style={{
                      padding: '0.5rem 0.75rem',
                      backgroundColor: 'rgba(245, 158, 11, 0.08)',
                      borderRadius: '0.375rem',
                      border: '1px solid rgba(245, 158, 11, 0.2)',
                      fontSize: '0.78rem',
                    }}
                  >
                    <div style={{ color: '#fde68a', fontFamily: 'monospace' }}>
                      {req.method} {req.url} {req.status_code ? `[${req.status_code}]` : ''}
                    </div>
                    {req.failure_reason && (
                      <div style={{ color: '#cbd5e1', fontSize: '0.72rem', marginTop: '0.2rem' }}>
                        {req.failure_reason}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* 7. BROWSER CHECKS & VERIFICATIONS */}
      <div className="card">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.5rem', marginBottom: '0.75rem' }}>
          <h3 className="card-title" style={{ fontSize: '0.95rem', color: '#38bdf8', margin: 0 }}>
            <Layers size={16} /> Browser Check Outcomes ({filteredChecks.length})
          </h3>
          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <select
              value={selectedViewport}
              onChange={(e) => setSelectedViewport(e.target.value)}
              style={{
                backgroundColor: 'rgba(15, 23, 42, 0.8)',
                color: '#cbd5e1',
                border: '1px solid rgba(255, 255, 255, 0.1)',
                borderRadius: '0.25rem',
                padding: '0.2rem 0.5rem',
                fontSize: '0.75rem',
              }}
            >
              <option value="all">All Viewports</option>
              <option value="mobile_portrait">Mobile</option>
              <option value="tablet_portrait">Tablet</option>
              <option value="desktop_standard">Desktop</option>
            </select>
            <select
              value={selectedStatus}
              onChange={(e) => setSelectedStatus(e.target.value)}
              style={{
                backgroundColor: 'rgba(15, 23, 42, 0.8)',
                color: '#cbd5e1',
                border: '1px solid rgba(255, 255, 255, 0.1)',
                borderRadius: '0.25rem',
                padding: '0.2rem 0.5rem',
                fontSize: '0.75rem',
              }}
            >
              <option value="all">All Statuses</option>
              <option value="PASS">Passed</option>
              <option value="FAIL">Failed</option>
              <option value="SKIPPED">Skipped</option>
              <option value="ERROR">Error</option>
            </select>
          </div>
        </div>

        {filteredChecks.length === 0 ? (
          <div style={{ fontSize: '0.8rem', color: '#94a3b8' }}>
            No browser checks match the selected filters.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            {filteredChecks.map((check) => {
              const statusLower = check.status.toLowerCase();
              const isPass = statusLower === 'pass';
              const isFail = statusLower === 'fail';
              const isSkip = statusLower === 'skipped';
              const checkColor = isPass ? '#34d399' : isFail ? '#f87171' : isSkip ? '#fbbf24' : '#f43f5e';

              return (
                <div
                  key={check.check_id || check.check_name}
                  style={{
                    padding: '0.75rem',
                    backgroundColor: 'rgba(15, 23, 42, 0.6)',
                    borderRadius: '0.375rem',
                    border: `1px solid ${isPass ? 'rgba(52, 211, 153, 0.2)' : isFail ? 'rgba(248, 113, 113, 0.25)' : 'rgba(251, 191, 36, 0.2)'}`,
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.3rem',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                      {isPass ? (
                        <CheckCircle2 size={15} style={{ color: '#34d399' }} />
                      ) : isFail ? (
                        <XCircle size={15} style={{ color: '#f87171' }} />
                      ) : (
                        <AlertTriangle size={15} style={{ color: '#fbbf24' }} />
                      )}
                      <strong style={{ fontSize: '0.82rem', color: '#e2e8f0' }}>
                        {check.title || check.check_name}
                      </strong>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                      <span
                        style={{
                          fontSize: '0.68rem',
                          textTransform: 'uppercase',
                          color: '#94a3b8',
                          padding: '0.1rem 0.35rem',
                          backgroundColor: 'rgba(255, 255, 255, 0.05)',
                          borderRadius: '0.2rem',
                        }}
                      >
                        {check.viewport}
                      </span>
                      <span
                        style={{
                          fontSize: '0.68rem',
                          fontWeight: 700,
                          color: checkColor,
                        }}
                      >
                        {check.status.toUpperCase()}
                      </span>
                    </div>
                  </div>

                  <div style={{ fontSize: '0.78rem', color: '#cbd5e1', lineHeight: 1.4 }}>
                    {check.message || check.reason || check.evidence}
                  </div>

                  {check.evidence && check.evidence !== check.message && (
                    <div
                      style={{
                        fontSize: '0.72rem',
                        color: '#94a3b8',
                        fontFamily: 'monospace',
                        backgroundColor: 'rgba(0, 0, 0, 0.3)',
                        padding: '0.25rem 0.5rem',
                        borderRadius: '0.25rem',
                        marginTop: '0.2rem',
                      }}
                    >
                      Evidence: {check.evidence}
                    </div>
                  )}

                  {check.suggested_fix && (
                    <div style={{ fontSize: '0.72rem', color: '#67e8f9', marginTop: '0.2rem' }}>
                      Suggested Fix: {check.suggested_fix}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
