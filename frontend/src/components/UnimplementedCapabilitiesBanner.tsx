import React from 'react';
import { ShieldAlert, AlertTriangle, EyeOff, Layers, Terminal } from 'lucide-react';

interface UnimplementedBannerProps {
  unimplemented?: string[];
  statusStatement?: string;
}

export const UnimplementedCapabilitiesBanner: React.FC<UnimplementedBannerProps> = ({
  unimplemented = [
    'Rendered browser visual inspection: NOT IMPLEMENTED/BLOCKED',
    'Screenshot-based visual interpretation: NOT IMPLEMENTED/BLOCKED',
    'Responsive browser testing: NOT IMPLEMENTED/BLOCKED',
    'Real interaction/end-to-end testing: NOT IMPLEMENTED/BLOCKED',
  ],
  statusStatement = 'Static analysis completed; visual and runtime testing not performed.'
}) => {
  return (
    <div
      style={{
        backgroundColor: 'rgba(239, 68, 68, 0.08)',
        border: '1px solid rgba(239, 68, 68, 0.35)',
        borderRadius: '0.5rem',
        padding: '1rem',
        marginBottom: '1rem',
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: '0.5rem' }}>
        <ShieldAlert size={20} style={{ color: '#ef4444', flexShrink: 0 }} />
        <h3 style={{ margin: 0, fontSize: '0.95rem', color: '#f87171', fontWeight: 600 }}>
          Honest Status: {statusStatement}
        </h3>
      </div>

      <p style={{ fontSize: '0.825rem', color: '#cbd5e1', margin: '0 0 0.75rem 0', lineHeight: 1.45 }}>
        <strong>Host Safety Boundary:</strong> Uploaded application code was strictly parsed as untrusted read-only data.
        In compliance with host protection invariants, no Python scripts, npm commands, test runners, or web servers were launched on the Windows host.
      </p>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))',
          gap: '0.5rem',
        }}
      >
        {unimplemented.map((item, idx) => {
          const parts = item.split(':');
          const title = parts[0] || item;
          const status = parts[1] ? parts[1].trim() : 'BLOCKED';

          return (
            <div
              key={idx}
              style={{
                backgroundColor: 'rgba(15, 23, 42, 0.6)',
                border: '1px solid rgba(239, 68, 68, 0.25)',
                borderRadius: '0.375rem',
                padding: '0.5rem 0.75rem',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                fontSize: '0.78rem',
              }}
            >
              <span style={{ color: '#e2e8f0', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                <EyeOff size={13} style={{ color: '#f87171' }} />
                {title}
              </span>
              <span
                style={{
                  backgroundColor: 'rgba(239, 68, 68, 0.2)',
                  color: '#fca5a5',
                  padding: '0.15rem 0.4rem',
                  borderRadius: '0.25rem',
                  fontSize: '0.7rem',
                  fontWeight: 600,
                  letterSpacing: '0.02em',
                }}
              >
                {status}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
};
