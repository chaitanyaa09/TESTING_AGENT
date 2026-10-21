import React from 'react';
import { ShieldCheck, Cpu, Sparkles, Wifi, WifiOff } from 'lucide-react';
import { SystemHealth } from '../types';

interface HeaderProps {
  health: SystemHealth | null;
  backendOnline: boolean;
}

export const Header: React.FC<HeaderProps> = ({ health, backendOnline }) => {
  return (
    <header className="app-header">
      <div className="header-title-group">
        <h1>
          <ShieldCheck style={{ color: '#38bdf8' }} size={28} />
          Local AI Testing Agent
        </h1>
        <p>Local Ollama Inference & Read-Only AST/Ruff Static Analysis (Zero Cloud Spending)</p>
      </div>

      <div className="status-badges">
        {/* Backend Connectivity Status */}
        <div
          className={`status-badge ${backendOnline ? 'active' : ''}`}
          style={{ borderColor: backendOnline ? undefined : '#ef4444', color: backendOnline ? undefined : '#fca5a5' }}
          title={backendOnline ? 'FastAPI backend is reachable' : 'FastAPI backend is unreachable on /api/health'}
        >
          {backendOnline ? <Wifi size={14} /> : <WifiOff size={14} style={{ color: '#ef4444' }} />}
          {backendOnline ? 'Backend: Online' : 'Backend: Offline (Check port 8000)'}
        </div>

        {/* Ollama Local LLM Status */}
        <div
          className={`status-badge ${health?.ollama?.reachable && health?.ollama?.model_available ? 'active' : ''}`}
          style={{
            borderColor: health?.ollama?.reachable && health?.ollama?.model_available
              ? undefined
              : (health?.ollama?.reachable ? '#f59e0b' : '#64748b'),
            color: health?.ollama?.reachable && health?.ollama?.model_available
              ? undefined
              : (health?.ollama?.reachable ? '#fcd34d' : '#94a3b8')
          }}
          title={health?.ollama?.message || 'Local Ollama endpoint status'}
        >
          <Sparkles size={14} />
          {health?.ollama?.reachable && health?.ollama?.model_available
            ? `Ollama: ${health.ollama.model}`
            : health?.ollama?.reachable
              ? `Ollama: Online (${health?.ollama?.model || 'qwen2.5-coder'} not found)`
              : 'Ollama: Offline (127.0.0.1:11434)'}
        </div>

        {/* Ruff Linter Status */}
        <div className={`status-badge ${health?.ruff?.available ? 'active' : ''}`} title="Ruff Linter Integration">
          <Cpu size={14} />
          {health?.ruff?.available ? `Ruff: Active (${health.ruff.version || 'v0.17'})` : 'Ruff: Unavailable'}
        </div>

        {/* Sandbox Security */}
        <div className="status-badge notice" title="Sandbox Security Enforcement">
          <ShieldCheck size={14} />
          Sandbox: Zero Uploaded Code Execution
        </div>
      </div>
    </header>
  );
};
