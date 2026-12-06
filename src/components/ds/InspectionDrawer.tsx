import React, { useEffect } from 'react';
import { X } from 'lucide-react';

export interface InspectionDrawerProps {
  open: boolean;
  onClose: () => void;
  title: React.ReactNode;
  subtitle?: React.ReactNode;
  badge?: React.ReactNode;
  footer?: React.ReactNode;
  children: React.ReactNode;
}

export const InspectionDrawer: React.FC<InspectionDrawerProps> = ({
  open,
  onClose,
  title,
  subtitle,
  badge,
  footer,
  children
}) => {
  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        onClose();
      }
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => document.removeEventListener('keydown', handleKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="ds-slideover-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={typeof title === 'string' ? title : 'Inspection drawer'}
      onClick={onClose}
    >
      <aside
        className="ds-slideover-panel"
        onClick={(event) => event.stopPropagation()}
      >
        <header className="ds-slideover-header">
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
              <h2 className="ds-slideover-title">{title}</h2>
              {badge}
            </div>
            {subtitle && <p className="ds-slideover-subtitle">{subtitle}</p>}
          </div>
          <button
            type="button"
            className="ds-slideover-close"
            onClick={onClose}
            aria-label="Close inspection drawer"
          >
            <X size={16} />
          </button>
        </header>

        <div className="ds-slideover-body">{children}</div>

        {footer && <footer className="ds-slideover-footer">{footer}</footer>}
      </aside>
    </div>
  );
};
