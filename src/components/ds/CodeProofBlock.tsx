import React, { useState } from 'react';
import { Check, Copy } from 'lucide-react';

export interface CodeProofBlockProps {
  code: string;
  title?: string;
  language?: string;
  copyable?: boolean;
  className?: string;
}

export const CodeProofBlock: React.FC<CodeProofBlockProps> = ({
  code,
  title,
  language,
  copyable = true,
  className = ''
}) => {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard API unavailable in non-HTTPS contexts
    }
  };

  const showHeader = Boolean(title || language || copyable);

  return (
    <div className={`ds-code-block ${className}`.trim()}>
      {showHeader && (
        <div className="ds-code-header">
          <div className="ds-code-meta">
            {language && <span className="ds-code-lang">{language}</span>}
            {title && <span className="ds-code-title">{title}</span>}
          </div>
          {copyable && (
            <button
              type="button"
              className="ds-code-copy"
              onClick={handleCopy}
              aria-label={copied ? 'Copied to clipboard' : 'Copy code'}
            >
              {copied ? <Check size={12} /> : <Copy size={12} />}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
          )}
        </div>
      )}
      <pre className="ds-code-pre">
        <code>{code}</code>
      </pre>
    </div>
  );
};
