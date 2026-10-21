import React, { useState, useRef } from 'react';
import { Upload, FileArchive, Terminal, AlertCircle, Play, X, ShieldAlert, Sparkles } from 'lucide-react';
import { SystemConfig } from '../types';

interface UploadFormProps {
  onAnalyze: (file: File, errorDesc: string, stackTrace: string, externalLLMConsent: boolean) => void;
  onCancel?: () => void;
  isLoading: boolean;
  config: SystemConfig | null;
}

export const UploadForm: React.FC<UploadFormProps> = ({
  onAnalyze,
  onCancel,
  isLoading,
  config,
}) => {
  const [file, setFile] = useState<File | null>(null);
  const [errorDesc, setErrorDesc] = useState('');
  const [stackTrace, setStackTrace] = useState('');
  const [externalConsent, setExternalConsent] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [isDragOver, setIsDragOver] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const maxUploadBytes = config?.max_upload_size_bytes || 25 * 1024 * 1024;
  const maxUploadMB = (maxUploadBytes / (1024 * 1024)).toFixed(0);

  const validateAndSetFile = (candidate: File | null) => {
    setValidationError(null);
    if (!candidate) {
      setFile(null);
      return;
    }

    if (!candidate.name.toLowerCase().endsWith('.zip')) {
      setValidationError('Only .zip project archives are supported for static analysis.');
      setFile(null);
      return;
    }

    if (candidate.size > maxUploadBytes) {
      const fileMB = (candidate.size / (1024 * 1024)).toFixed(1);
      setValidationError(
        `Selected file (${fileMB} MB) exceeds maximum upload limit of ${maxUploadMB} MB.`
      );
      setFile(null);
      return;
    }

    setFile(candidate);
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragOver(true);
  };

  const handleDragLeave = () => {
    setIsDragOver(false);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragOver(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      validateAndSetFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      validateAndSetFile(e.target.files[0]);
    }
  };

  const handleKeyDownDropzone = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      fileInputRef.current?.click();
    }
  };

  const handleClearFile = (e: React.MouseEvent) => {
    e.stopPropagation();
    setFile(null);
    setValidationError(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!file || isLoading) return;
    onAnalyze(file, errorDesc, stackTrace, externalConsent);
  };

  return (
    <div className="card">
      <h2 className="card-title">
        <Upload size={20} style={{ color: '#38bdf8' }} />
        Upload Project Archive & Run Analysis
      </h2>

      {validationError && (
        <div className="alert-banner error" style={{ marginBottom: '1rem' }} role="alert">
          <AlertCircle size={18} style={{ color: '#ef4444', flexShrink: 0, marginTop: '2px' }} />
          <div>
            <strong>Input Validation Error:</strong> {validationError}
          </div>
        </div>
      )}

      <form onSubmit={handleSubmit} noValidate>
        <div className="upload-grid">
          <div>
            <div
              className={`dropzone ${isDragOver ? 'active' : ''}`}
              onDragOver={handleDragOver}
              onDragLeave={handleDragLeave}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              onKeyDown={handleKeyDownDropzone}
              tabIndex={0}
              role="button"
              aria-label="Upload ZIP archive file dropzone"
            >
              <FileArchive className="dropzone-icon" />
              <p style={{ fontWeight: 600, color: '#f0f4f8' }}>
                Click to browse or drop ZIP archive here
              </p>
              <p style={{ fontSize: '0.8rem', color: '#94a3b8', marginTop: '0.25rem' }}>
                Safe read-only static analysis (Max {maxUploadMB}MB, up to {config?.max_file_count || 500} files)
              </p>

              <input
                type="file"
                ref={fileInputRef}
                className="file-input"
                accept=".zip"
                onChange={handleFileChange}
                disabled={isLoading}
                aria-label="Select ZIP file"
              />

              {file && (
                <div className="selected-file-pill">
                  <FileArchive size={16} />
                  <span>
                    {file.name} ({(file.size / 1024).toFixed(1)} KB)
                  </span>
                  <button
                    type="button"
                    onClick={handleClearFile}
                    title="Remove file"
                    style={{
                      background: 'transparent',
                      border: 'none',
                      color: '#94a3b8',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      padding: 0,
                    }}
                    aria-label="Remove selected archive file"
                  >
                    <X size={14} />
                  </button>
                </div>
              )}
            </div>
          </div>

          <div>
            <div className="form-group">
              <label className="form-label" htmlFor="errorDesc">
                Optional: Natural Language Error Description
              </label>
              <input
                id="errorDesc"
                type="text"
                className="form-input"
                placeholder="e.g. Broken authentication helper or unexpected syntax error"
                value={errorDesc}
                onChange={(e) => setErrorDesc(e.target.value)}
                disabled={isLoading}
              />
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="stackTrace">
                <Terminal size={14} style={{ display: 'inline', marginRight: '4px', verticalAlign: 'middle' }} />
                Optional: Python Stack Trace / Console Output
              </label>
              <textarea
                id="stackTrace"
                className="form-textarea"
                rows={3}
                placeholder="Paste Python traceback here..."
                value={stackTrace}
                onChange={(e) => setStackTrace(e.target.value)}
                disabled={isLoading}
              />
            </div>

            {/* Local Ollama LLM Opt-In & Disclosure */}
            <div className="consent-box">
              <label className="consent-label" htmlFor="externalConsentCheckbox">
                <input
                  id="externalConsentCheckbox"
                  type="checkbox"
                  className="consent-checkbox"
                  checked={externalConsent}
                  onChange={(e) => setExternalConsent(e.target.checked)}
                  disabled={isLoading}
                />
                <span>
                  <Sparkles size={14} style={{ display: 'inline', marginRight: '4px', color: '#38bdf8' }} />
                  Opt-in to Local Ollama AI Investigation ({config?.ollama_model || 'qwen2.5-coder:1.5b'})
                </span>
              </label>
              <div className="consent-disclosure">
                {externalConsent ? (
                  <>
                    <strong style={{ color: '#34d399' }}>✓ Local Inference Opt-in Active:</strong> Selected source excerpts,
                    traceback frames, and static findings will be processed by the <strong>local Ollama instance</strong> ({config?.ollama_model || 'qwen2.5-coder:1.5b'})
                    on this machine. <strong>Zero cloud calls, zero external transmission, and zero API spending.</strong> Sensitive files (e.g. <code>.env</code>, keys)
                    are automatically excluded. Uploaded code is <strong>never executed</strong>.
                  </>
                ) : (
                  <>
                    <span>Local AI Opt-in is disabled (Default).</span> Diagnosis runs strictly via offline deterministic rule-based
                    correlation. No source code will be passed to Ollama or any model.
                  </>
                )}
              </div>
            </div>

            <div className="btn-row">
              <button
                type="submit"
                className="btn-primary"
                disabled={!file || isLoading}
                style={{ flex: 1 }}
              >
                {isLoading ? (
                  <>
                    <span className="spinner" />
                    Analyzing archive & parsing syntax...
                  </>
                ) : (
                  <>
                    <Play size={18} />
                    Analyze Project (Safe & Read-Only)
                  </>
                )}
              </button>

              {isLoading && onCancel && (
                <button
                  type="button"
                  className="btn-danger"
                  onClick={onCancel}
                  title="Cancel in-flight analysis request"
                >
                  <X size={16} /> Cancel
                </button>
              )}
            </div>
          </div>
        </div>
      </form>
    </div>
  );
};
