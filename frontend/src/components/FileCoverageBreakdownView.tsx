import React, { useState } from 'react';
import {
  FileText,
  FolderTree,
  Eye,
  EyeOff,
  Code2,
  FileCode,
  Globe,
  Palette,
  FileCheck,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import { AnalysisReport, ProjectSummary } from '../types';

interface FileCoverageBreakdownProps {
  report: AnalysisReport;
}

export const FileCoverageBreakdownView: React.FC<FileCoverageBreakdownProps> = ({ report }) => {
  const { summary, file_coverage_breakdown } = report;
  const [activeSubTab, setActiveSubTab] = useState<'types' | 'discovered' | 'ignored'>('types');

  const breakdownEntries = file_coverage_breakdown ? Object.entries(file_coverage_breakdown) : [];

  return (
    <div className="card" style={{ borderColor: 'rgba(56, 189, 248, 0.3)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem', flexWrap: 'wrap', gap: '0.5rem' }}>
        <div>
          <h2 className="card-title" style={{ margin: 0, fontSize: '1.05rem', color: '#f0f4f8' }}>
            <FolderTree size={20} style={{ color: '#38bdf8' }} />
            File & Asset Coverage Breakdown
          </h2>
          <div style={{ fontSize: '0.78rem', color: '#94a3b8', marginTop: '0.2rem' }}>
            Accounting of analyzed sources, discovered templates, stylesheets, scripts, and safely excluded files.
          </div>
        </div>

        <div style={{ display: 'flex', gap: '0.4rem' }}>
          <button
            type="button"
            className={`filter-btn ${activeSubTab === 'types' ? 'active' : ''}`}
            onClick={() => setActiveSubTab('types')}
          >
            File Types ({breakdownEntries.length})
          </button>
          <button
            type="button"
            className={`filter-btn ${activeSubTab === 'discovered' ? 'active' : ''}`}
            onClick={() => setActiveSubTab('discovered')}
          >
            Discovered Pages & Assets
          </button>
          <button
            type="button"
            className={`filter-btn ${activeSubTab === 'ignored' ? 'active' : ''}`}
            onClick={() => setActiveSubTab('ignored')}
          >
            Ignored & Excluded ({summary.ignored_files_count})
          </button>
        </div>
      </div>

      {/* Subtab 1: File Types & Analyzers */}
      {activeSubTab === 'types' && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '0.75rem' }}>
          {breakdownEntries.map(([key, info]) => (
            <div
              key={key}
              style={{
                backgroundColor: 'rgba(15, 23, 42, 0.65)',
                border: '1px solid rgba(255, 255, 255, 0.08)',
                borderRadius: '0.375rem',
                padding: '0.75rem',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontWeight: 600, color: '#f0f4f8', textTransform: 'capitalize', fontSize: '0.88rem' }}>
                  {key.replace('_', ' ')}
                </span>
                <span className="badge rule" style={{ fontSize: '0.75rem' }}>
                  {info.count} files
                </span>
              </div>
              <div style={{ fontSize: '0.75rem', color: '#38bdf8', marginTop: '0.35rem' }}>
                <strong>Analyzer:</strong> {info.analyzer}
              </div>
              <div style={{ fontSize: '0.72rem', color: '#94a3b8', marginTop: '0.2rem' }}>
                <strong>Status:</strong> {info.status}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Subtab 2: Discovered Pages, Routes, Stylesheets, Assets */}
      {activeSubTab === 'discovered' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          {/* Discovered HTML Pages */}
          <div>
            <div style={{ fontSize: '0.85rem', fontWeight: 600, color: '#38bdf8', marginBottom: '0.4rem', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
              <Globe size={15} />
              Discovered Web Pages & Templates ({summary.discovered_pages?.length || 0})
            </div>
            {summary.discovered_pages && summary.discovered_pages.length > 0 ? (
              <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                {summary.discovered_pages.map((p, idx) => (
                  <span key={idx} className="badge" style={{ backgroundColor: 'rgba(56, 189, 248, 0.1)', color: '#7dd3fc', border: '1px solid #0284c7' }}>
                    {p}
                  </span>
                ))}
              </div>
            ) : (
              <div style={{ fontSize: '0.78rem', color: '#94a3b8', fontStyle: 'italic' }}>
                No HTML pages or templates discovered in project.
              </div>
            )}
          </div>

          {/* Discovered Routes */}
          {summary.inventory?.discovered_routes && summary.inventory.discovered_routes.length > 0 && (
            <div>
              <div style={{ fontSize: '0.85rem', fontWeight: 600, color: '#34d399', marginBottom: '0.4rem', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                <Code2 size={15} />
                Discovered Application Routes ({summary.inventory.discovered_routes.length})
              </div>
              <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                {summary.inventory.discovered_routes.map((r, idx) => (
                  <span key={idx} className="badge" style={{ backgroundColor: 'rgba(16, 185, 129, 0.1)', color: '#6ee7b7', border: '1px solid #059669' }}>
                    {r}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Discovered Stylesheets */}
          <div>
            <div style={{ fontSize: '0.85rem', fontWeight: 600, color: '#f472b6', marginBottom: '0.4rem', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
              <Palette size={15} />
              Discovered Stylesheets ({summary.discovered_stylesheets?.length || 0})
            </div>
            {summary.discovered_stylesheets && summary.discovered_stylesheets.length > 0 ? (
              <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                {summary.discovered_stylesheets.map((s, idx) => (
                  <span key={idx} className="badge" style={{ backgroundColor: 'rgba(236, 72, 153, 0.1)', color: '#f9a8d4', border: '1px solid #db2777' }}>
                    {s}
                  </span>
                ))}
              </div>
            ) : (
              <div style={{ fontSize: '0.78rem', color: '#94a3b8', fontStyle: 'italic' }}>
                No CSS stylesheets discovered in project.
              </div>
            )}
          </div>

          {/* Discovered Scripts */}
          <div>
            <div style={{ fontSize: '0.85rem', fontWeight: 600, color: '#fbbf24', marginBottom: '0.4rem', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
              <FileCode size={15} />
              Discovered Scripts ({summary.discovered_scripts?.length || 0})
            </div>
            {summary.discovered_scripts && summary.discovered_scripts.length > 0 ? (
              <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                {summary.discovered_scripts.map((s, idx) => (
                  <span key={idx} className="badge" style={{ backgroundColor: 'rgba(245, 158, 11, 0.1)', color: '#fde68a', border: '1px solid #d97706' }}>
                    {s}
                  </span>
                ))}
              </div>
            ) : (
              <div style={{ fontSize: '0.78rem', color: '#94a3b8', fontStyle: 'italic' }}>
                No JavaScript/TypeScript files discovered in project.
              </div>
            )}
          </div>
        </div>
      )}

      {/* Subtab 3: Ignored & Excluded Files */}
      {activeSubTab === 'ignored' && (
        <div>
          <div style={{ fontSize: '0.78rem', color: '#94a3b8', marginBottom: '0.6rem' }}>
            Dependencies, cache directories, version control files, and binaries excluded from AST parsing:
          </div>
          <div style={{ maxHeight: '280px', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '0.3rem' }}>
            {summary.ignored_files.map((item, idx) => (
              <div
                key={idx}
                style={{
                  padding: '0.4rem 0.6rem',
                  backgroundColor: 'rgba(15, 23, 42, 0.5)',
                  borderRadius: '0.25rem',
                  fontSize: '0.75rem',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                }}
              >
                <code style={{ color: '#cbd5e1' }}>{item.path}</code>
                <span style={{ color: '#94a3b8', fontSize: '0.7rem' }}>{item.reason}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
