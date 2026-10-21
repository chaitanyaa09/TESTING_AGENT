import React, { useState } from 'react';
import { Files, Clock, EyeOff, ChevronDown, ChevronUp, AlertTriangle, CheckCircle } from 'lucide-react';
import { AnalysisReport } from '../types';

interface ProjectSummaryViewProps {
  report: AnalysisReport;
}

export const ProjectSummaryView: React.FC<ProjectSummaryViewProps> = ({ report }) => {
  const [showIgnored, setShowIgnored] = useState(false);
  const { summary, findings_count_by_severity, execution_time_ms, project_name } = report;

  const totalErrors = findings_count_by_severity['error'] || 0;
  const totalWarnings = findings_count_by_severity['warning'] || 0;
  const totalConventions = findings_count_by_severity['convention'] || 0;

  const ruffUnavailableOrFailed =
    !summary.ruff_available || (summary.ruff_status && summary.ruff_status !== 'success');

  return (
    <div className="card">
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: '1rem',
          flexWrap: 'wrap',
          gap: '0.5rem',
        }}
      >
        <h2 className="card-title" style={{ margin: 0 }}>
          <Files size={20} style={{ color: '#38bdf8' }} />
          Project Summary: <span style={{ color: '#38bdf8' }}>{project_name}</span>
        </h2>
        <span
          style={{
            fontSize: '0.8rem',
            color: '#94a3b8',
            display: 'flex',
            alignItems: 'center',
            gap: '0.25rem',
          }}
        >
          <Clock size={14} /> Analyzed in {execution_time_ms} ms
        </span>
      </div>

      {/* Honest Status Subheader */}
      <div
        style={{
          backgroundColor: 'rgba(56, 189, 248, 0.08)',
          border: '1px solid rgba(56, 189, 248, 0.25)',
          borderRadius: '0.375rem',
          padding: '0.5rem 0.75rem',
          marginBottom: '1rem',
          fontSize: '0.8rem',
          color: '#7dd3fc',
          display: 'flex',
          alignItems: 'center',
          gap: '0.5rem',
        }}
      >
        <CheckCircle size={16} style={{ color: '#38bdf8', flexShrink: 0 }} />
        <span>
          <strong>Operational Reality:</strong> {report.status_statement || 'Static analysis completed; visual and runtime testing not performed.'}
        </span>
      </div>

      <div className="stats-grid">
        <div className="stat-card">
          <div className="stat-label">Source Files Analyzed</div>
          <div className="stat-value" style={{ color: '#38bdf8' }}>
            {summary.python_files_count +
              (summary.html_files_count || 0) +
              (summary.css_files_count || 0) +
              (summary.js_files_count || 0)}
          </div>
          <span style={{ fontSize: '0.72rem', color: '#94a3b8' }}>
            Py ({summary.python_files_count}) | HTML ({summary.html_files_count || 0}) | CSS ({summary.css_files_count || 0}) | JS ({summary.js_files_count || 0})
          </span>
        </div>

        <div className="stat-card">
          <div className="stat-label">Confirmed Defects</div>
          <div className={`stat-value ${(report.confirmed_defects_count || totalErrors) > 0 ? 'error' : ''}`}>
            {report.confirmed_defects_count !== undefined ? report.confirmed_defects_count : totalErrors}
          </div>
          <span style={{ fontSize: '0.72rem', color: '#94a3b8' }}>Factual syntax & rule violations</span>
        </div>

        <div className="stat-card">
          <div className="stat-label">Potential Risks & Hypotheses</div>
          <div className={`stat-value ${(report.potential_risks_count || totalWarnings) > 0 ? 'warning' : ''}`}>
            {report.potential_risks_count !== undefined ? report.potential_risks_count : totalWarnings}
          </div>
          <span style={{ fontSize: '0.72rem', color: '#94a3b8' }}>Layout & pattern heuristics</span>
        </div>

        <div className="stat-card">
          <div className="stat-label">Total Extracted</div>
          <div className="stat-value">{summary.total_files_extracted}</div>
          <span style={{ fontSize: '0.72rem', color: '#94a3b8' }}>
            {(summary.total_size_bytes / 1024).toFixed(1)} KB unpacked
          </span>
        </div>

        <div className="stat-card">
          <div className="stat-label">Ignored / Filtered</div>
          <div className="stat-value">{summary.ignored_files_count}</div>
          <span style={{ fontSize: '0.72rem', color: '#94a3b8' }}>Binaries & cache skipped</span>
        </div>

        <div className="stat-card">
          <div className="stat-label">Manifests & Configs</div>
          <div className="stat-value">{summary.manifest_files_count || 0}</div>
          <span style={{ fontSize: '0.72rem', color: '#94a3b8' }}>Dependencies inspected</span>
        </div>
      </div>

      {/* Honest Analyzer Visibility */}
      {ruffUnavailableOrFailed ? (
        <div
          style={{
            backgroundColor: 'rgba(245, 158, 11, 0.1)',
            border: '1px solid rgba(245, 158, 11, 0.3)',
            borderRadius: '0.375rem',
            padding: '0.6rem 0.85rem',
            marginBottom: '0.75rem',
            fontSize: '0.825rem',
            color: '#fcd34d',
            display: 'flex',
            alignItems: 'flex-start',
            gap: '0.5rem',
          }}
          role="status"
        >
          <AlertTriangle size={16} style={{ color: '#f59e0b', flexShrink: 0, marginTop: '2px' }} />
          <div>
            <strong>Partial Analysis Notice:</strong> Ruff findings could not be obtained (Status:{' '}
            <em>{summary.ruff_status || 'unavailable'}</em>
            {summary.ruff_error ? ` - ${summary.ruff_error}` : ''}). Only Python AST static parsing was performed. This
            project has <strong>not</strong> been verified with Ruff.
          </div>
        </div>
      ) : (
        <div
          style={{
            backgroundColor: 'rgba(16, 185, 129, 0.08)',
            border: '1px solid rgba(16, 185, 129, 0.25)',
            borderRadius: '0.375rem',
            padding: '0.5rem 0.85rem',
            marginBottom: '0.75rem',
            fontSize: '0.8rem',
            color: '#6ee7b7',
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem',
          }}
        >
          <CheckCircle size={15} style={{ color: '#10b981', flexShrink: 0 }} />
          <span>
            Comprehensive static analysis complete: verified by both Python AST and Ruff (
            {summary.ruff_version || 'active'}).
          </span>
        </div>
      )}

      {summary.ignored_files.length > 0 && (
        <div style={{ marginTop: '0.75rem', borderTop: '1px solid #212c3d', paddingTop: '0.75rem' }}>
          <button
            type="button"
            onClick={() => setShowIgnored(!showIgnored)}
            style={{
              background: 'transparent',
              border: 'none',
              color: '#94a3b8',
              fontSize: '0.8rem',
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: '0.35rem',
            }}
            aria-expanded={showIgnored}
          >
            <EyeOff size={14} />
            {showIgnored
              ? 'Hide excluded items'
              : `Show ${summary.ignored_files.length} safely ignored items (binaries/vcs/cache)`}
            {showIgnored ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
          </button>

          {showIgnored && (
            <div
              style={{
                maxHeight: '160px',
                overflowY: 'auto',
                marginTop: '0.5rem',
                fontSize: '0.78rem',
              }}
            >
              <table style={{ width: '100%', borderCollapse: 'collapse', color: '#94a3b8' }}>
                <thead>
                  <tr style={{ textAlign: 'left', borderBottom: '1px solid #2b3a4f' }}>
                    <th style={{ padding: '4px 8px' }}>Path</th>
                    <th style={{ padding: '4px 8px' }}>Safety Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.ignored_files.map((item, idx) => (
                    <tr key={idx} style={{ borderBottom: '1px solid #1c2738' }}>
                      <td style={{ padding: '4px 8px', fontFamily: 'monospace' }}>{item.path}</td>
                      <td style={{ padding: '4px 8px' }}>{item.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
