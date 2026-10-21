import React from 'react';
import { Folder, FileCode, File, EyeOff } from 'lucide-react';
import { FileTreeNode } from '../types';

interface FileTreeProps {
  tree: FileTreeNode;
  selectedFile: string | null;
  onSelectFile: (filePath: string | null) => void;
}

const TreeNodeView: React.FC<{
  node: FileTreeNode;
  selectedFile: string | null;
  onSelectFile: (filePath: string | null) => void;
  depth?: number;
}> = ({ node, selectedFile, onSelectFile, depth = 0 }) => {
  if (node.type === 'directory') {
    return (
      <div style={{ marginLeft: depth > 0 ? '12px' : 0 }}>
        {depth > 0 && (
          <div className="tree-node" style={{ color: '#94a3b8', fontWeight: 600 }}>
            <Folder size={14} style={{ color: '#f59e0b' }} />
            <span>{node.name}</span>
          </div>
        )}
        <div>
          {node.children?.map((child, idx) => (
            <TreeNodeView
              key={idx}
              node={child}
              selectedFile={selectedFile}
              onSelectFile={onSelectFile}
              depth={depth + 1}
            />
          ))}
        </div>
      </div>
    );
  }

  const isPython = node.file_type === 'python';
  const isIgnored = node.file_type === 'ignored';
  const isSelected = node.path === selectedFile;

  return (
    <div
      style={{ marginLeft: `${depth * 10}px` }}
      className={`tree-node ${isSelected ? 'active' : ''} ${isPython ? 'python' : ''} ${isIgnored ? 'ignored' : ''}`}
      onClick={() => {
        if (!isIgnored && node.path) {
          onSelectFile(isSelected ? null : node.path);
        }
      }}
      title={isIgnored ? 'Ignored binary or non-source file' : node.path}
    >
      {isPython ? (
        <FileCode size={14} style={{ color: '#38bdf8' }} />
      ) : isIgnored ? (
        <EyeOff size={14} style={{ color: '#64748b' }} />
      ) : (
        <File size={14} style={{ color: '#94a3b8' }} />
      )}
      <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
        {node.name}
      </span>
      {node.size !== undefined && (
        <span style={{ fontSize: '0.7rem', color: '#64748b', marginLeft: 'auto' }}>
          {(node.size / 1024).toFixed(1)}k
        </span>
      )}
    </div>
  );
};

export const FileTree: React.FC<FileTreeProps> = ({ tree, selectedFile, onSelectFile }) => {
  return (
    <div className="card" style={{ height: 'fit-content' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem' }}>
        <h3 className="card-title" style={{ fontSize: '0.95rem', margin: 0 }}>
          <Folder size={16} /> File Explorer
        </h3>
        {selectedFile && (
          <button
            onClick={() => onSelectFile(null)}
            style={{
              background: 'transparent',
              border: 'none',
              color: '#38bdf8',
              fontSize: '0.75rem',
              cursor: 'pointer',
              textDecoration: 'underline',
            }}
          >
            Clear filter
          </button>
        )}
      </div>

      <div style={{ maxHeight: '450px', overflowY: 'auto' }}>
        <TreeNodeView node={tree} selectedFile={selectedFile} onSelectFile={onSelectFile} />
      </div>
    </div>
  );
};
