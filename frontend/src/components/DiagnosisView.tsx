import React from 'react';
import {
  Sparkles,
  Terminal,
  CheckCircle,
  Info,
  Cpu,
  AlertTriangle,
  GitCommit,
  Wrench,
  Search,
  HelpCircle,
  ShieldCheck,
  ShieldAlert,
} from 'lucide-react';
import { DiagnosisSummary, InvestigatedIssue } from '../types';

interface DiagnosisViewProps {
  diagnosis: DiagnosisSummary;
}

export const DiagnosisView: React.FC<DiagnosisViewProps> = ({ diagnosis }) => {
  const issues = diagnosis.investigated_issues || [];

  const getAiStatusDetails = (status?: string) => {
    switch (status) {
      case 'completed':
        return {
          label: 'AI analysis completed',
          color: '#34d399',
          bg: 'rgba(16, 185, 129, 0.15)',
          border: '#059669',
        };
      case 'failed':
      case 'fallback':
        return {
          label: 'AI failed',
          color: '#f87171',
          bg: 'rgba(239, 68, 68, 0.15)',
          border: '#dc2626',
        };
      case 'unavailable':
        return {
          label: 'AI unavailable',
          color: '#fbbf24',
          bg: 'rgba(245, 158, 11, 0.15)',
          border: '#d97706',
        };
      case 'not_requested':
      case 'consent_required':
      default:
        return {
          label: 'AI not requested',
          color: '#94a3b8',
          bg: 'rgba(148, 163, 184, 0.12)',
          border: '#475569',
        };
    }
  };

  const aiStatus = getAiStatusDetails(diagnosis.ai_execution_status);

  return (
    <div className="diagnosis-card">
      <div className="diagnosis-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          {diagnosis.is_llm_powered ? (
            <Sparkles size={18} style={{ color: '#38bdf8' }} />
          ) : (
            <Cpu size={18} style={{ color: '#38bdf8' }} />
          )}
          <h3 style={{ fontSize: '1.05rem', fontWeight: 600, color: '#f0f4f8', margin: 0 }}>
            {diagnosis.is_llm_powered
              ? 'AI-Assisted Project Investigation & Root-Cause Analysis'
              : 'Deterministic Investigation & Traceback Correlation'}
          </h3>
        </div>

        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          <span
            className="badge"
            style={{
              backgroundColor: aiStatus.bg,
              color: aiStatus.color,
              border: `1px solid ${aiStatus.border}`,
              fontWeight: 600,
            }}
          >
            Status: {aiStatus.label}
          </span>
          <span
            className="badge"
            style={{
              backgroundColor: 'rgba(56, 189, 248, 0.1)',
              color: '#38bdf8',
              border: '1px solid #0284c7',
            }}
          >
            Provider: {diagnosis.provider}
          </span>
          <span
            className="badge"
            style={{
              backgroundColor: diagnosis.is_llm_powered
                ? 'rgba(16, 185, 129, 0.15)'
                : 'rgba(148, 163, 184, 0.1)',
              color: diagnosis.is_llm_powered ? '#34d399' : '#cbd5e1',
              border: `1px solid ${diagnosis.is_llm_powered ? '#059669' : '#475569'}`,
            }}
          >
            LLM Powered: {diagnosis.is_llm_powered ? 'Yes (Local Ollama)' : 'False (Rule-Based Analysis)'}
          </span>
        </div>
      </div>

      {/* Execution status & configuration guidance */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: '0.4rem',
          fontSize: '0.825rem',
          color: '#cbd5e1',
          marginBottom: '0.75rem',
        }}
      >
        <Info size={14} style={{ flexShrink: 0, color: '#38bdf8' }} />
        <span>{diagnosis.status_message}</span>
      </div>

      {diagnosis.configuration_instructions && (
        <div
          style={{
            backgroundColor: 'rgba(59, 130, 246, 0.08)',
            border: '1px solid rgba(59, 130, 246, 0.25)',
            borderRadius: '0.375rem',
            padding: '0.5rem 0.75rem',
            marginBottom: '0.75rem',
            fontSize: '0.78rem',
            color: '#93c5fd',
          }}
        >
          <strong>Configuration Note:</strong> {diagnosis.configuration_instructions}
        </div>
      )}

      {/* High-level synthesis */}
      <div style={{ backgroundColor: 'rgba(15, 23, 42, 0.6)', padding: '0.75rem', borderRadius: '0.375rem', marginBottom: '1rem' }}>
        <p className="diagnosis-text" style={{ margin: 0, fontWeight: 500 }}>
          {diagnosis.diagnosis_summary}
        </p>
      </div>

      {/* Runtime Exception & Traceback Display */}
      {diagnosis.parsed_exception_type && (
        <div
          style={{
            display: 'flex',
            gap: '0.5rem',
            alignItems: 'baseline',
            marginBottom: '0.5rem',
            fontFamily: 'monospace',
            fontSize: '0.85rem',
          }}
        >
          <span style={{ color: '#f87171', fontWeight: 600 }}>{diagnosis.parsed_exception_type}</span>
          {diagnosis.parsed_exception_message && (
            <span style={{ color: '#e2e8f0' }}>: {diagnosis.parsed_exception_message}</span>
          )}
        </div>
      )}

      {diagnosis.extracted_frames.length > 0 && (
        <div
          style={{
            marginBottom: '1rem',
            background: '#090d14',
            padding: '0.5rem 0.75rem',
            borderRadius: '0.375rem',
            fontSize: '0.8rem',
            fontFamily: 'monospace',
          }}
        >
          <div style={{ color: '#94a3b8', marginBottom: '0.25rem', display: 'flex', alignItems: 'center', gap: '0.3rem' }}>
            <Terminal size={12} />
            <span>Traceback Originating Frames:</span>
          </div>
          {diagnosis.extracted_frames.map((frame, idx) => (
            <div key={idx} style={{ color: '#e2e8f0', marginLeft: '0.5rem' }}>
              • {frame.file_path}:{frame.line} {frame.function ? `in ${frame.function}()` : ''}
              {frame.code_line && <span style={{ color: '#94a3b8' }}> → {frame.code_line}</span>}
            </div>
          ))}
        </div>
      )}

      {/* AI-Investigated Root-Cause Issues */}
      {issues.length > 0 && (
        <div style={{ marginBottom: '1rem' }}>
          <h4
            style={{
              fontSize: '0.925rem',
              fontWeight: 600,
              color: '#38bdf8',
              marginBottom: '0.6rem',
              display: 'flex',
              alignItems: 'center',
              gap: '0.4rem',
            }}
          >
            <Search size={15} />
            Investigated Root Causes & Issue Impact ({issues.length})
          </h4>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            {issues.map((issue, idx) => {
              const isConfirmed = issue.verification_status === 'confirmed_static';
              const isTracebackRepro = issue.reproduction_status === 'traceback_correlated';

              return (
                <div
                  key={idx}
                  style={{
                    backgroundColor: '#111827',
                    border: '1px solid #1f2937',
                    borderRadius: '0.5rem',
                    padding: '0.85rem',
                  }}
                >
                  {/* Issue Header */}
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '0.5rem', marginBottom: '0.5rem' }}>
                    <div style={{ fontWeight: 600, fontSize: '0.9rem', color: '#f0f4f8' }}>
                      {issue.title}
                    </div>

                    <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                      <span className={`badge ${issue.severity}`}>{issue.severity}</span>
                      <span
                        className="badge"
                        style={{
                          backgroundColor: 'rgba(56, 189, 248, 0.12)',
                          color: '#38bdf8',
                          border: '1px solid rgba(56, 189, 248, 0.3)',
                        }}
                      >
                        Confidence: {issue.confidence}
                      </span>
                      <span
                        className="badge"
                        style={{
                          backgroundColor: isConfirmed ? 'rgba(16, 185, 129, 0.15)' : 'rgba(245, 158, 11, 0.15)',
                          color: isConfirmed ? '#34d399' : '#fbbf24',
                          border: `1px solid ${isConfirmed ? 'rgba(16, 185, 129, 0.3)' : 'rgba(245, 158, 11, 0.3)'}`,
                        }}
                      >
                        {isConfirmed ? 'Confirmed Static Root Cause' : 'Plausible Hypothesis'}
                      </span>
                      <span
                        className="badge"
                        style={{
                          backgroundColor: isTracebackRepro ? 'rgba(168, 85, 247, 0.15)' : 'rgba(59, 130, 246, 0.15)',
                          color: isTracebackRepro ? '#c084fc' : '#93c5fd',
                        }}
                      >
                        {isTracebackRepro ? 'Traceback Correlated' : 'Static Only (Not Run)'}
                      </span>
                    </div>
                  </div>

                  {/* Impact */}
                  <div style={{ fontSize: '0.825rem', color: '#cbd5e1', marginBottom: '0.4rem' }}>
                    <strong style={{ color: '#94a3b8' }}>Impact: </strong>
                    {issue.impact}
                  </div>

                  {/* Root Cause */}
                  <div style={{ fontSize: '0.825rem', color: '#cbd5e1', marginBottom: '0.4rem' }}>
                    <strong style={{ color: '#94a3b8' }}>Root Cause: </strong>
                    {issue.root_cause}
                  </div>

                  {/* Grounded Evidence */}
                  {issue.evidence && (
                    <div className="evidence-block" style={{ margin: '0.4rem 0' }}>
                      {issue.file_path && (
                        <span className="evidence-line-num">
                          {issue.file_path}:{issue.line_start || 1} |
                        </span>
                      )}
                      <code>{issue.evidence}</code>
                    </div>
                  )}

                  {/* Connected Entities */}
                  {issue.connected_entities && issue.connected_entities.length > 0 && (
                    <div style={{ fontSize: '0.78rem', color: '#94a3b8', margin: '0.35rem 0' }}>
                      <strong style={{ color: '#38bdf8' }}>Connected Components: </strong>
                      {issue.connected_entities.map((ce, cIdx) => (
                        <span key={cIdx} style={{ marginRight: '0.5rem' }}>
                          <code>{ce.file_path}</code> ({ce.reason})
                        </span>
                      ))}
                    </div>
                  )}

                  {/* Recommended Fix */}
                  <div className="suggested-fix-box" style={{ marginTop: '0.5rem' }}>
                    <Wrench size={14} style={{ flexShrink: 0 }} />
                    <span style={{ fontSize: '0.825rem' }}>
                      <strong>Recommended Fix: </strong> {issue.recommended_fix}
                    </span>
                  </div>

                  {/* Missing Info or Tests Needed / Remaining Uncertainty */}
                  {issue.missing_info_or_tests && (
                    <div
                      style={{
                        fontSize: '0.78rem',
                        color: '#cbd5e1',
                        marginTop: '0.45rem',
                        display: 'flex',
                        alignItems: 'flex-start',
                        gap: '0.4rem',
                        backgroundColor: 'rgba(245, 158, 11, 0.08)',
                        padding: '0.4rem 0.6rem',
                        borderRadius: '0.25rem',
                        border: '1px solid rgba(245, 158, 11, 0.25)',
                      }}
                    >
                      <HelpCircle size={14} style={{ color: '#f59e0b', flexShrink: 0, marginTop: '1px' }} />
                      <span>
                        <strong style={{ color: '#fbbf24' }}>Remaining Uncertainty & Verification Step: </strong>
                        {issue.missing_info_or_tests}
                      </span>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Suggested Improvements and Proposed Fixes */}
      {diagnosis.recommendations.length > 0 && (
        <div style={{ marginTop: '0.75rem', borderTop: '1px solid #1e293b', paddingTop: '0.75rem' }}>
          <div
            style={{
              fontSize: '0.85rem',
              fontWeight: 600,
              color: '#6ee7b7',
              marginBottom: '0.35rem',
              display: 'flex',
              alignItems: 'center',
              gap: '0.35rem',
            }}
          >
            <CheckCircle size={14} /> Actionable Next Steps & Proposed Fixes:
          </div>
          <ul className="recommendations-list">
            {diagnosis.recommendations.map((rec, idx) => (
              <li key={idx}>{rec}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
};
