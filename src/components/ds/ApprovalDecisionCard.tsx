import React from 'react';
import { StatusBadge, StatusBadgeTone } from './StatusBadge';

export interface ApprovalDecisionCardProps {
  title: string;
  requester: string;
  resource: string;
  justification?: string;
  statusLabel: string;
  statusTone?: StatusBadgeTone;
  timestamp?: string;
  actions?: React.ReactNode;
  children?: React.ReactNode;
}

export const ApprovalDecisionCard: React.FC<ApprovalDecisionCardProps> = ({
  title,
  requester,
  resource,
  justification,
  statusLabel,
  statusTone = 'warn',
  timestamp,
  actions,
  children
}) => {
  const modifierClass =
    statusTone === 'allowed'
      ? 'ds-approval-card--allowed'
      : statusTone === 'blocked'
        ? 'ds-approval-card--blocked'
        : '';

  return (
    <article className={`ds-approval-card ${modifierClass}`.trim()}>
      <div className="ds-approval-header">
        <div>
          <h4 className="ds-card-title">{title}</h4>
          {timestamp && (
            <div className="ds-card-subtitle mono tabular">{timestamp}</div>
          )}
        </div>
        <StatusBadge tone={statusTone} dot pulse={statusTone === 'warn'}>
          {statusLabel}
        </StatusBadge>
      </div>

      <div className="ds-approval-meta">
        <div>
          <div className="ds-approval-meta-label">Requester</div>
          <div className="ds-approval-meta-value">{requester}</div>
        </div>
        <div>
          <div className="ds-approval-meta-label">Target Resource</div>
          <div className="ds-approval-meta-value mono">{resource}</div>
        </div>
      </div>

      {justification && (
        <p style={{ fontSize: '13px', color: 'var(--text-secondary)' }}>
          {justification}
        </p>
      )}

      {children}

      {actions && <div className="ds-approval-actions">{actions}</div>}
    </article>
  );
};
