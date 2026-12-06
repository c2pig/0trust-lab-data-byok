import React from 'react';

export type StatusBadgeTone = 'allowed' | 'blocked' | 'warn' | 'info' | 'neutral';

export interface StatusBadgeProps {
  tone: StatusBadgeTone;
  children: React.ReactNode;
  dot?: boolean;
  pulse?: boolean;
  mono?: boolean;
  size?: 'sm' | 'md';
  className?: string;
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({
  tone,
  children,
  dot = false,
  pulse = false,
  mono = false,
  size = 'md',
  className = ''
}) => {
  const classes = [
    'ds-badge',
    `ds-badge--${tone}`,
    size === 'sm' ? 'ds-badge--sm' : '',
    mono ? 'ds-badge--mono' : '',
    className
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <span className={classes}>
      {dot && (
        <span
          className={`ds-badge-dot ${pulse ? 'ds-badge-dot--pulse' : ''}`}
          aria-hidden="true"
        />
      )}
      <span>{children}</span>
    </span>
  );
};
