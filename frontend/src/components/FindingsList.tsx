import React, { useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Info,
  Wrench,
  ShieldCheck,
  CheckCircle2,
  HelpCircle,
  EyeOff,
  Tag,
  ExternalLink,
  Layers,
} from 'lucide-react';
import { Finding, FindingType, Severity } from '../types';

interface FindingsListProps {
  findings: Finding[];
  selectedFile: string | null;
  activeCategoryFilter?: string | null;
  activeTypeFilter?: FindingType | null;
}

export const FindingsList: React.FC<FindingsListProps> = ({
  findings,
  selectedFile,
  activeCategoryFilter = null,
  activeTypeFilter = null,
}) => {
  const [filterSeverity, setFilterSeverity] = useState<string>('all');
  const [filterCategory, setFilterCategory] = useState<string>(activeCategoryFilter || 'all');
  const [filterType, setFilterType] = useState<string>(activeTypeFilter || 'all');

  const filtered = findings.filter((f) => {
    if (selectedFile && f.file_path !== selectedFile) return false;
    if (filterSeverity !== 'all' && f.severity !== filterSeverity) return false;
    if (filterCategory !== 'all' && f.category !== filterCategory) return false;
    if (filterType !== 'all' && f.finding_type !== filterType) return false;
    return true;
  });

  const getSeverityIcon = (sev: Severity) => {
    switch (sev) {
      case 'error':
        return <AlertCircle size={16} style={{ color: '#ef4444' }} />;
      case 'warning':
        return <AlertTriangle size={16} style={{ color: '#f59e0b' }} />;
      case 'convention':
        return <Info size={16} style={{ color: '#a855f7' }} />;
      case 'info':
      default:
        return <Info size={16} style={{ color: '#3b82f6' }} />;
    }
  };

  const getCategoryColor = (cat: string) => {
    switch (cat) {
      case 'accessibility':
        return { bg: 'rgba(56, 189, 248, 0.12)', text: '#38bdf8', border: '#0284c7' };
      case 'visual_risk':
        return { bg: 'rgba(236, 72, 153, 0.12)', text: '#f472b6', border: '#db2777' };
      case 'security':
        return { bg: 'rgba(239, 68, 68, 0.12)', text: '#f87171', border: '#dc2626' };
      case 'syntax':
        return { bg: 'rgba(245, 158, 11, 0.12)', text: '#fbbf24', border: '#d97706' };
      case 'cross_reference':
        return { bg: 'rgba(168, 85, 247, 0.12)', text: '#c084fc', border: '#9333ea' };
      case 'dependencies':
        return { bg: 'rgba(16, 185, 129, 0.12)', text: '#34d399', border: '#059669' };
      default:
        return { bg: 'rgba(148, 163, 184, 0.1)', text: '#94a3b8', border: '#475569' };
    }
  };

  return (
    <div className="card">
      <div className="findings-toolbar" style={{ flexWrap: 'wrap', gap: '0.75rem' }}>
        <div style={{ marginRight: 'auto' }}>
          <h3 className="card-title" style={{ margin: 0 }}>
            Granular Findings ({filtered.length} of {findings.length})
            {selectedFile ? ` in ${selectedFile}` : ''}
          </h3>
          <div style={{ fontSize: '0.75rem', color: '#94a3b8', marginTop: '0.15rem' }}>
            Evidence-based observations. Distinguished by verified defect vs heuristic risk.
          </div>
        </div>

        <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }} role="toolbar" aria-label="Filter findings">
          {/* Finding Type Filter */}
          <select
            className="filter-select"
            value={filterType}
            onChange={(e) => setFilterType(e.target.value)}
            style={{
              backgroundColor: '#1e293b',
              color: '#f0f4f8',
              border: '1px solid #334155',
              borderRadius: '0.375rem',
              padding: '0.3rem 0.6rem',
              fontSize: '0.75rem',
            }}
          >
            <option value="all">All Types</option>
            <option value="confirmed_defect">Confirmed Defects Only</option>
            <option value="potential_risk">Potential Risks / Hypotheses</option>
          </select>

          {/* Category Filter */}
          <select
            className="filter-select"
            value={filterCategory}
            onChange={(e) => setFilterCategory(e.target.value)}
            style={{
              backgroundColor: '#1e293b',
              color: '#f0f4f8',
              border: '1px solid #334155',
              borderRadius: '0.375rem',
              padding: '0.3rem 0.6rem',
              fontSize: '0.75rem',
            }}
          >
            <option value="all">All Categories</option>
            <option value="syntax">Syntax & Parsing</option>
            <option value="code_quality">Code Quality & Lint</option>
            <option value="accessibility">Accessibility (WCAG)</option>
            <option value="visual_risk">Visual & UI Risks</option>
            <option value="security">Security</option>
            <option value="cross_reference">Cross-File & Assets</option>
            <option value="dependencies">Dependencies & Manifests</option>
          </select>

          {/* Severity Pills */}
          {['all', 'error', 'warning', 'convention'].map((s) => (
            <button
              key={s}
              type="button"
              className={`filter-btn ${filterSeverity === s ? 'active' : ''}`}
              onClick={() => setFilterSeverity(s)}
              aria-pressed={filterSeverity === s}
            >
              {s.toUpperCase()}
            </button>
          ))}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div style={{ textAlign: 'center', padding: '2.5rem 1rem', color: '#94a3b8' }}>
          <ShieldCheck size={36} style={{ margin: '0 auto 0.5rem auto', color: '#10b981' }} />
          <p style={{ fontWeight: 600, color: '#f0f4f8' }}>No findings matching current filters.</p>
          <p style={{ fontSize: '0.8rem' }}>
            The analyzed source files conform to active deterministic static rules.
          </p>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
          {filtered.map((item, idx) => {
            const catStyle = getCategoryColor(item.category);
            const isConfirmed = item.finding_type === 'confirmed_defect';

            return (
              <div key={item.id || idx} className={`finding-card severity-${item.severity}`}>
                <div className="finding-header">
                  <div className="finding-badges" style={{ flexWrap: 'wrap', gap: '0.35rem' }}>
                    {getSeverityIcon(item.severity)}
                    {item.id && (
                      <span className="badge" style={{ backgroundColor: '#1e293b', color: '#93c5fd', fontWeight: 700, border: '1px solid #3b82f6' }}>
                        {item.id}
                      </span>
                    )}
                    <span className={`badge ${item.severity}`}>{item.severity.toUpperCase()}</span>
                    <span className="badge rule">{item.rule}</span>

                    <span
                      className="badge"
                      style={{
                        backgroundColor: catStyle.bg,
                        color: catStyle.text,
                        border: `1px solid ${catStyle.border}`,
                        fontWeight: 600,
                      }}
                    >
                      {item.category.replace('_', ' ')}
                    </span>

                    {/* Confirmed vs Hypothesis distinction */}
                    {isConfirmed ? (
                      <span className="badge confirmed" title="Verified deterministic tool check">
                        <CheckCircle2 size={11} style={{ display: 'inline', marginRight: '3px' }} />
                        Confirmed Defect
                      </span>
                    ) : (
                      <span
                        className="badge"
                        style={{
                          backgroundColor: 'rgba(245, 158, 11, 0.15)',
                          color: '#f59e0b',
                          border: '1px solid #d97706',
                        }}
                        title="Heuristic observation / Potential risk requiring verification"
                      >
                        <HelpCircle size={11} style={{ display: 'inline', marginRight: '3px' }} />
                        Potential Risk / Hypothesis
                      </span>
                    )}

                    <span className="badge" style={{ backgroundColor: 'rgba(255,255,255,0.05)', color: '#94a3b8' }}>
                      analyzer: {item.source}
                    </span>

                    <span className={`badge confidence-${item.confidence || 'high'}`} title="Finding confidence level">
                      confidence: {item.confidence || 'high'}
                    </span>
                  </div>

                  <div className="finding-loc" title="Source location (relative path:line:col)">
                    {item.file_path}:{item.line}
                    {item.column ? `:${item.column}` : ''}
                    {item.end_line && item.end_line !== item.line ? ` - ${item.end_line}` : ''}
                  </div>
                </div>

                <div className="finding-desc" style={{ fontWeight: 600, fontSize: '0.9rem', color: '#f8fafc', margin: '0.4rem 0' }}>
                  {item.description}
                </div>

                {/* Component / Selector */}
                {item.component && (
                  <div style={{ fontSize: '0.75rem', color: '#94a3b8', marginBottom: '0.35rem' }}>
                    <strong style={{ color: '#cbd5e1' }}>Affected Element:</strong> <code>{item.component}</code>
                  </div>
                )}

                {/* User Impact */}
                {item.user_impact && (
                  <div style={{ fontSize: '0.78rem', color: '#e2e8f0', marginBottom: '0.35rem', backgroundColor: 'rgba(15, 23, 42, 0.4)', padding: '0.35rem 0.6rem', borderRadius: '0.25rem' }}>
                    <strong style={{ color: '#f87171' }}>User Impact:</strong> {item.user_impact}
                  </div>
                )}

                {/* Why it Matters & Reproduction Steps */}
                {item.why_it_matters && (
                  <div style={{ fontSize: '0.75rem', color: '#94a3b8', marginBottom: '0.35rem' }}>
                    <strong>Why it Matters:</strong> {item.why_it_matters}
                  </div>
                )}

                {item.reproduction_steps && (
                  <div style={{ fontSize: '0.75rem', color: '#94a3b8', marginBottom: '0.35rem' }}>
                    <strong>Reproduction Steps:</strong> {item.reproduction_steps}
                  </div>
                )}

                {/* Evidence snippet */}
                {item.evidence && (
                  <div className="evidence-block" title="Original source evidence snippet">
                    <span className="evidence-line-num">{item.line} |</span>
                    <code>{item.evidence}</code>
                  </div>
                )}

                {/* Suggested fix */}
                {item.suggested_fix && (
                  <div className="suggested-fix-box">
                    <Wrench size={14} style={{ flexShrink: 0 }} />
                    <div style={{ flex: 1 }}>
                      <strong>Suggested Fix:</strong> {item.suggested_fix}
                      {item.fix_example && (
                        <div style={{ marginTop: '0.25rem', fontFamily: 'monospace', fontSize: '0.75rem', backgroundColor: 'rgba(0, 0, 0, 0.3)', padding: '0.3rem 0.5rem', borderRadius: '0.25rem' }}>
                          <pre style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{item.fix_example}</pre>
                        </div>
                      )}
                      <div style={{ fontSize: '0.7rem', color: '#94a3b8', marginTop: '0.25rem' }}>
                        Verification: <em>Fix verified: false (read-only static analysis; no project files were modified)</em>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
