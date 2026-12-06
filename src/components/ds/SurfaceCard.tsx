import React from 'react';

export interface SurfaceCardProps {
  title?: React.ReactNode;
  subtitle?: React.ReactNode;
  actions?: React.ReactNode;
  elevated?: boolean;
  flush?: boolean;
  className?: string;
  children: React.ReactNode;
}

export const SurfaceCard: React.FC<SurfaceCardProps> = ({
  title,
  subtitle,
  actions,
  elevated = false,
  flush = false,
  className = '',
  children
}) => {
  const hasHeader = Boolean(title || subtitle || actions);

  return (
    <section
      className={`ds-card ${elevated ? 'ds-card--elevated' : ''} ${className}`.trim()}
    >
      {hasHeader && (
        <header className="ds-card-header">
          <div>
            {title && <h3 className="ds-card-title">{title}</h3>}
            {subtitle && <p className="ds-card-subtitle">{subtitle}</p>}
          </div>
          {actions && <div className="ds-card-actions">{actions}</div>}
        </header>
      )}
      <div className={`ds-card-body ${flush ? 'ds-card-body--flush' : ''}`.trim()}>
        {children}
      </div>
    </section>
  );
};
