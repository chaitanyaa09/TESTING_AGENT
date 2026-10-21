import React, { useState } from 'react';
import {
  ShieldCheck,
  AlertTriangle,
  AlertOctagon,
  EyeOff,
  CheckCircle2,
  HelpCircle,
  ChevronDown,
  ChevronUp,
  Info,
  ServerOff,
  Boxes,
} from 'lucide-react';
import { CoverageCategoryItem, CoverageMatrix, CoverageStatus } from '../types';

interface CoverageMatrixViewProps {
  matrix: CoverageMatrix;
}

export const CoverageMatrixView: React.FC<CoverageMatrixViewProps> = ({ matrix }) => {
  const [expandedCat, setExpandedCat] = useState<string | null>(null);
  const [filterStatus, setFilterStatus] = useState<string>('all');

  const getStatusBadge = (status: CoverageStatus | string) => {
    switch (status) {
      case 'Tested':
        return (
          <span
            className="badge"
            style={{
              backgroundColor: 'rgba(16, 185, 129, 0.15)',
              color: '#34d399',
              border: '1px solid #059669',
              fontWeight: 600,
            }}
          >
            <CheckCircle2 size={12} style={{ display: 'inline', marginRight: '3px' }} />
            Tested
          </span>
        );
      case 'Partially tested':
        return (
          <span
            className="badge"
            style={{
              backgroundColor: 'rgba(245, 158, 11, 0.15)',
              color: '#fbbf24',
              border: '1px solid #d97706',
              fontWeight: 600,
            }}
          >
            <AlertTriangle size={12} style={{ display: 'inline', marginRight: '3px' }} />
            Partially tested
          </span>
        );
      case 'Blocked':
        return (
          <span
            className="badge"
            style={{
              backgroundColor: 'rgba(239, 68, 68, 0.15)',
              color: '#f87171',
              border: '1px solid #dc2626',
              fontWeight: 600,
            }}
          >
            <ServerOff size={12} style={{ display: 'inline', marginRight: '3px' }} />
            Blocked
          </span>
        );
      case 'Not implemented':
        return (
          <span
            className="badge"
            style={{
              backgroundColor: 'rgba(168, 85, 247, 0.15)',
              color: '#c084fc',
              border: '1px solid #9333ea',
              fontWeight: 600,
            }}
          >
            <EyeOff size={12} style={{ display: 'inline', marginRight: '3px' }} />
            Not implemented
          </span>
        );
      case 'Not tested':
        return (
          <span
            className="badge"
            style={{
              backgroundColor: 'rgba(148, 163, 184, 0.15)',
              color: '#cbd5e1',
              border: '1px solid #64748b',
              fontWeight: 600,
            }}
          >
            <HelpCircle size={12} style={{ display: 'inline', marginRight: '3px' }} />
            Not tested
          </span>
        );
      case 'Not applicable':
        return (
          <span
            className="badge"
            style={{
              backgroundColor: 'rgba(148, 163, 184, 0.12)',
              color: '#94a3b8',
              border: '1px solid #475569',
            }}
          >
            Not applicable
          </span>
        );
      default:
        return (
          <span
            className="badge"
            style={{
              backgroundColor: 'rgba(239, 68, 68, 0.15)',
              color: '#f87171',
              border: '1px solid #dc2626',
              fontWeight: 600,
            }}
          >
            <AlertOctagon size={12} style={{ display: 'inline', marginRight: '3px' }} />
            {status ? String(status) : 'Missing status'}
          </span>
        );
    }
  };

  const recognizedStatuses = ['Tested', 'Partially tested', 'Blocked', 'Not implemented', 'Not tested', 'Not applicable'];

  const filteredCategories = matrix.categories.filter((cat) => {
    if (filterStatus === 'all') return true;
    if (filterStatus === 'tested') return cat.status === 'Tested';
    if (filterStatus === 'partial') return cat.status === 'Partially tested';
    if (filterStatus === 'blocked') return cat.status === 'Blocked' || cat.status === 'Not implemented';
    if (filterStatus === 'not_tested') return cat.status === 'Not tested';
    if (filterStatus === 'not_applicable') return cat.status === 'Not applicable';
    if (filterStatus === 'invalid') return !recognizedStatuses.includes(cat.status as string);
    return true;
  });

  const notApplicableCount = matrix.not_applicable_categories_count ?? 
    matrix.categories.filter(c => c.status === 'Not applicable').length;
  const notTestedCount = matrix.not_tested_categories_count ??
    matrix.categories.filter(c => c.status === 'Not tested').length;
  const invalidCount = matrix.invalid_or_unknown_categories_count ??
    matrix.categories.filter(c => !recognizedStatuses.includes(c.status as string)).length;

  const filterButtons = [
    { id: 'all', label: `ALL (${matrix.total_categories_count})` },
    { id: 'tested', label: `TESTED (${matrix.tested_categories_count})` },
    { id: 'partial', label: `PARTIAL (${matrix.partially_tested_categories_count})` },
    { id: 'blocked', label: `BLOCKED/UNIMPLEMENTED (${matrix.blocked_or_unimplemented_categories_count})` },
    { id: 'not_applicable', label: `NOT APPLICABLE (${notApplicableCount})` },
  ];

  if (notTestedCount > 0) {
    filterButtons.push({ id: 'not_tested', label: `NOT TESTED (${notTestedCount})` });
  }

  if (invalidCount > 0) {
    filterButtons.push({ id: 'invalid', label: `INVALID STATUS (${invalidCount})` });
  }

  return (
    <div className="card" style={{ borderColor: 'rgba(56, 189, 248, 0.3)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem', flexWrap: 'wrap', gap: '0.5rem' }}>
        <div>
          <h2 className="card-title" style={{ margin: 0, fontSize: '1.1rem', color: '#f0f4f8' }}>
            <Boxes size={20} style={{ color: '#38bdf8' }} />
            Comprehensive Software QA Coverage Matrix
          </h2>
          <div style={{ fontSize: '0.8rem', color: '#94a3b8', marginTop: '0.2rem' }}>
            Truthful accounting of all {matrix.total_categories_count} testing dimensions. Distinguishes executed static checks from unavailable runtime/visual testing.
          </div>
        </div>

        <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }} role="toolbar" aria-label="Filter matrix by status">
          {filterButtons.map((btn) => (
            <button
              key={btn.id}
              type="button"
              className={`filter-btn ${filterStatus === btn.id ? 'active' : ''}`}
              onClick={() => setFilterStatus(btn.id)}
            >
              {btn.label}
            </button>
          ))}
        </div>
      </div>

      {/* Status Reconciliation Anomaly Banner */}
      {(matrix.has_status_reconciliation_anomaly || invalidCount > 0) && (
        <div style={{
          backgroundColor: 'rgba(239, 68, 68, 0.12)',
          border: '1px solid #dc2626',
          borderRadius: '0.375rem',
          padding: '0.75rem 1rem',
          marginBottom: '1.25rem',
          display: 'flex',
          alignItems: 'center',
          gap: '0.6rem',
          color: '#fca5a5'
        }}>
          <AlertOctagon size={18} style={{ color: '#ef4444', flexShrink: 0 }} />
          <div style={{ fontSize: '0.85rem' }}>
            <strong>Coverage Status Integrity Warning:</strong> {invalidCount || matrix.reconciliation_discrepancy_count} category record(s) contain unrecognized or invalid status values and were excluded from verified status counters.
          </div>
        </div>
      )}

      {/* Coverage Status Summary Cards */}
      <div className="stats-grid" style={{ marginBottom: '1.25rem' }}>
        <div className="stat-card">
          <div className="stat-label">Categories Tested</div>
          <div className="stat-value" style={{ color: '#34d399' }}>{matrix.tested_categories_count} / {matrix.total_categories_count}</div>
          <span style={{ fontSize: '0.72rem', color: '#94a3b8' }}>Verified static inspection</span>
        </div>

        <div className="stat-card">
          <div className="stat-label">Partially Tested</div>
          <div className="stat-value warning">{matrix.partially_tested_categories_count} / {matrix.total_categories_count}</div>
          <span style={{ fontSize: '0.72rem', color: '#94a3b8' }}>Static checks run; runtime blocked</span>
        </div>

        <div className="stat-card">
          <div className="stat-label">Blocked / Unimplemented</div>
          <div className="stat-value error">{matrix.blocked_or_unimplemented_categories_count} / {matrix.total_categories_count}</div>
          <span style={{ fontSize: '0.72rem', color: '#94a3b8' }}>Requires isolated container worker</span>
        </div>

        <div className="stat-card">
          <div className="stat-label">Not Applicable</div>
          <div className="stat-value" style={{ color: '#94a3b8' }}>{notApplicableCount} / {matrix.total_categories_count}</div>
          <span style={{ fontSize: '0.72rem', color: '#94a3b8' }}>Out-of-scope for upload</span>
        </div>
      </div>

      {/* Detailed Categories Table / Cards */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
        {filteredCategories.map((cat) => {
          const isExpanded = expandedCat === cat.category_id;
          return (
            <div
              key={cat.category_id}
              style={{
                backgroundColor: 'rgba(15, 23, 42, 0.65)',
                border: '1px solid rgba(255, 255, 255, 0.08)',
                borderRadius: '0.5rem',
                overflow: 'hidden',
              }}
            >
              <div
                style={{
                  padding: '0.75rem 1rem',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  cursor: 'pointer',
                  backgroundColor: isExpanded ? 'rgba(56, 189, 248, 0.05)' : 'transparent',
                }}
                onClick={() => setExpandedCat(isExpanded ? null : cat.category_id)}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                  {getStatusBadge(cat.status)}
                  <span style={{ fontWeight: 600, color: '#f0f4f8', fontSize: '0.9rem' }}>
                    {cat.name}
                  </span>
                  {cat.coverage_percentage !== null && cat.coverage_percentage !== undefined ? (
                    <span style={{ fontSize: '0.75rem', color: '#38bdf8', backgroundColor: 'rgba(56, 189, 248, 0.1)', padding: '0.1rem 0.4rem', borderRadius: '0.25rem' }}>
                      {cat.coverage_percentage}% covered {cat.coverage_denominator != null ? `(${cat.files_covered_count}/${cat.coverage_denominator})` : ''}
                    </span>
                  ) : cat.files_covered_count > 0 ? (
                    <span style={{ fontSize: '0.75rem', color: '#94a3b8', backgroundColor: 'rgba(148, 163, 184, 0.1)', padding: '0.1rem 0.4rem', borderRadius: '0.25rem' }}>
                      {cat.files_covered_count} files inspected
                    </span>
                  ) : null}
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
                  <div style={{ fontSize: '0.75rem', color: '#94a3b8', display: 'flex', gap: '0.5rem' }}>
                    {cat.failed_count > 0 && <span style={{ color: '#ef4444' }}>{cat.failed_count} errors</span>}
                    {cat.warning_count > 0 && <span style={{ color: '#f59e0b' }}>{cat.warning_count} warnings</span>}
                    {cat.passed_count > 0 && <span style={{ color: '#10b981' }}>{cat.passed_count} passed</span>}
                  </div>
                  {isExpanded ? <ChevronUp size={16} color="#94a3b8" /> : <ChevronDown size={16} color="#94a3b8" />}
                </div>
              </div>

              {isExpanded && (
                <div style={{ padding: '0.85rem 1rem', borderTop: '1px solid rgba(255, 255, 255, 0.06)', fontSize: '0.82rem', color: '#cbd5e1' }}>
                  {/* Checks performed */}
                  <div style={{ marginBottom: '0.6rem' }}>
                    <strong style={{ color: '#38bdf8' }}>Exact Checks Performed:</strong>
                    {cat.exact_checks.length > 0 ? (
                      <ul style={{ margin: '0.35rem 0 0 1.25rem', padding: 0 }}>
                        {cat.exact_checks.map((check, idx) => (
                          <li key={idx} style={{ marginBottom: '0.2rem' }}>{check}</li>
                        ))}
                      </ul>
                    ) : (
                      <div style={{ color: '#94a3b8', fontStyle: 'italic', marginTop: '0.2rem' }}>
                        None executed. (Runtime execution blocked)
                      </div>
                    )}
                  </div>

                  {/* Why Skipped or Blocked */}
                  {cat.why_skipped_or_blocked && (
                    <div style={{ marginBottom: '0.6rem', backgroundColor: 'rgba(239, 68, 68, 0.08)', padding: '0.5rem 0.75rem', borderRadius: '0.375rem', borderLeft: '3px solid #ef4444' }}>
                      <strong style={{ color: '#fca5a5' }}>Why Skipped or Blocked:</strong>
                      <div style={{ marginTop: '0.2rem', color: '#fecaca' }}>{cat.why_skipped_or_blocked}</div>
                    </div>
                  )}

                  {/* Required Capability */}
                  {cat.required_capability && (
                    <div style={{ marginBottom: '0.6rem', backgroundColor: 'rgba(56, 189, 248, 0.08)', padding: '0.5rem 0.75rem', borderRadius: '0.375rem', borderLeft: '3px solid #38bdf8' }}>
                      <strong style={{ color: '#7dd3fc' }}>Required Capability to Enable:</strong>
                      <div style={{ marginTop: '0.2rem', color: '#bae6fd' }}>{cat.required_capability}</div>
                    </div>
                  )}

                  {/* Limitations and Confidence */}
                  <div>
                    <strong style={{ color: '#e2e8f0' }}>Limitations & Confidence:</strong>
                    <div style={{ marginTop: '0.2rem', color: '#94a3b8' }}>{cat.limitations_and_confidence}</div>
                  </div>

                  {/* Evidence locations */}
                  {cat.evidence_locations.length > 0 && (
                    <div style={{ marginTop: '0.5rem', fontSize: '0.75rem', color: '#64748b' }}>
                      <strong>Evidence sample:</strong> {cat.evidence_locations.join(', ')}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
