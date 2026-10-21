import React, { useState } from 'react';
import { Layers, GitBranch, ShieldAlert, FileText, CheckCircle2, ChevronDown, ChevronUp, Lock } from 'lucide-react';
import { ProjectInventory } from '../types';

interface ProjectUnderstandingProps {
  inventory: ProjectInventory;
}

export const ProjectUnderstandingView: React.FC<ProjectUnderstandingProps> = ({ inventory }) => {
  const [showImports, setShowImports] = useState(false);

  const hasFrameworks = inventory.framework_indicators.length > 0;
  const hasEntryPoints = inventory.entry_points.length > 0;
  const hasManifests = inventory.manifest_files.length > 0;
  const hasSensitiveExcluded = inventory.excluded_sensitive_files.length > 0;
  const importEntries = Object.entries(inventory.module_relationships);

  return (
    <div className="card" style={{ borderColor: 'rgba(56, 189, 248, 0.3)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem', flexWrap: 'wrap', gap: '0.5rem' }}>
        <h3 className="card-title" style={{ margin: 0, fontSize: '1rem', color: '#38bdf8' }}>
          <Layers size={18} style={{ color: '#38bdf8' }} />
          Project Architecture & Analysis Coverage
        </h3>
        <span style={{ fontSize: '0.75rem', color: '#94a3b8' }}>
          {inventory.context_truncated ? '⚠️ Context Bounded (Truncation Applied)' : 'Read-Only Static Survey'}
        </span>
      </div>

      <div className="stats-grid" style={{ marginBottom: '1rem' }}>
        {/* Frameworks */}
        <div className="stat-card">
          <div className="stat-label">Frameworks Detected</div>
          <div style={{ marginTop: '0.35rem', display: 'flex', gap: '0.3rem', flexWrap: 'wrap' }}>
            {hasFrameworks ? (
              inventory.framework_indicators.map((fw, idx) => (
                <span key={idx} className="badge" style={{ backgroundColor: 'rgba(56, 189, 248, 0.15)', color: '#38bdf8' }}>
                  {fw}
                </span>
              ))
            ) : (
              <span style={{ fontSize: '0.8rem', color: '#94a3b8' }}>Standard Python</span>
            )}
          </div>
        </div>

        {/* Entry Points */}
        <div className="stat-card">
          <div className="stat-label">Identified Entry Points</div>
          <div style={{ marginTop: '0.35rem', display: 'flex', gap: '0.3rem', flexWrap: 'wrap' }}>
            {hasEntryPoints ? (
              inventory.entry_points.map((ep, idx) => (
                <span key={idx} className="badge rule" style={{ color: '#e2e8f0' }}>
                  {ep}
                </span>
              ))
            ) : (
              <span style={{ fontSize: '0.8rem', color: '#94a3b8' }}>None identified</span>
            )}
          </div>
        </div>

        {/* Manifests & Config */}
        <div className="stat-card">
          <div className="stat-label">Manifests & Dependencies</div>
          <div style={{ marginTop: '0.35rem', display: 'flex', gap: '0.3rem', flexWrap: 'wrap' }}>
            {hasManifests ? (
              inventory.manifest_files.map((mf, idx) => (
                <span key={idx} className="badge" style={{ backgroundColor: 'rgba(16, 185, 129, 0.1)', color: '#34d399' }}>
                  {mf}
                </span>
              ))
            ) : (
              <span style={{ fontSize: '0.8rem', color: '#94a3b8' }}>No manifest</span>
            )}
          </div>
        </div>

        {/* Tests */}
        <div className="stat-card">
          <div className="stat-label">Test Suite Files</div>
          <div className="stat-value" style={{ fontSize: '1.1rem' }}>
            {inventory.test_files.length}
          </div>
          <span style={{ fontSize: '0.72rem', color: '#94a3b8' }}>
            {inventory.test_files.length > 0 ? inventory.test_files.slice(0, 2).join(', ') : 'No test files detected'}
          </span>
        </div>
      </div>

      {/* Excluded Sensitive Files Protection Notice */}
      {hasSensitiveExcluded && (
        <div
          style={{
            backgroundColor: 'rgba(239, 68, 68, 0.08)',
            border: '1px solid rgba(239, 68, 68, 0.25)',
            borderRadius: '0.375rem',
            padding: '0.5rem 0.75rem',
            marginBottom: '0.75rem',
            fontSize: '0.8rem',
            color: '#fca5a5',
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem',
          }}
        >
          <Lock size={15} style={{ color: '#ef4444', flexShrink: 0 }} />
          <div>
            <strong>Sensitive Content Redaction:</strong> Excluded {inventory.excluded_sensitive_files.length} secret/credential
            files ({inventory.excluded_sensitive_files.join(', ')}) from model context for safety.
          </div>
        </div>
      )}

      {/* Module Relationships / Import Map Toggle */}
      {importEntries.length > 0 && (
        <div style={{ borderTop: '1px solid #212c3d', paddingTop: '0.5rem' }}>
          <button
            type="button"
            onClick={() => setShowImports(!showImports)}
            style={{
              background: 'transparent',
              border: 'none',
              color: '#38bdf8',
              fontSize: '0.8rem',
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: '0.35rem',
              padding: 0,
            }}
          >
            <GitBranch size={13} />
            {showImports ? 'Hide internal module relationship graph' : `Show internal imports across ${importEntries.length} modules`}
            {showImports ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
          </button>

          {showImports && (
            <div style={{ marginTop: '0.5rem', maxHeight: '180px', overflowY: 'auto', background: '#090d14', padding: '0.6rem', borderRadius: '0.375rem', fontSize: '0.8rem', fontFamily: 'monospace' }}>
              {importEntries.map(([mod, imports], idx) => (
                <div key={idx} style={{ marginBottom: '0.3rem', color: '#cbd5e1' }}>
                  <span style={{ color: '#38bdf8' }}>{mod}</span>
                  <span style={{ color: '#64748b' }}> → imports: </span>
                  <span style={{ color: '#94a3b8' }}>{imports.join(', ')}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
