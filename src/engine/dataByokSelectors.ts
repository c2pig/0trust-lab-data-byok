/**
 * Pure, DOM-free UI selectors for Lab 7 (Data Classification, Masking & BYOK Crypto-Shredding).
 */

export type DataByokSeatId = 'customer-kyc' | 'ai-analyst' | 'dpo-kms';

export interface SeatBadgeDescriptor {
  text: string;
  tone: 'amber' | 'emerald' | 'crimson';
  pulse?: boolean;
}

export interface DataByokActionGates {
  canEncryptEnvelope: boolean;
  canRequestErasure: boolean;
  canRevokeKek: boolean;
}

export interface StatusBadgeDescriptor {
  label: string;
  tone: 'crimson' | 'emerald';
}

export function buildDataByokSeatBadges(
  erasureRequested: boolean,
  isKeyRevoked: boolean
): Record<DataByokSeatId, SeatBadgeDescriptor | null> {
  return {
    'customer-kyc': erasureRequested ? { text: 'Erasure Sent', tone: 'amber' } : null,
    'ai-analyst': null,
    'dpo-kms':
      erasureRequested && !isKeyRevoked
        ? { text: '1 Request', tone: 'amber', pulse: true }
        : null
  };
}

export function getDataByokActionGates(params: {
  isBusy: boolean;
  isKeyRevoked: boolean;
  erasureRequested: boolean;
}): DataByokActionGates {
  return {
    canEncryptEnvelope: !params.isBusy && !params.isKeyRevoked,
    canRequestErasure: !params.erasureRequested,
    canRevokeKek: !params.isBusy && !params.isKeyRevoked
  };
}

export function getEnvelopeStatusBadge(isKeyRevoked: boolean): StatusBadgeDescriptor {
  return isKeyRevoked
    ? { label: 'KEY REVOKED', tone: 'crimson' }
    : { label: 'ENCRYPTED', tone: 'emerald' };
}

export function getTenantKekBadge(isRevoked: boolean): StatusBadgeDescriptor {
  return isRevoked
    ? { label: 'REVOKED', tone: 'crimson' }
    : { label: 'ACTIVE', tone: 'emerald' };
}

export type DataByokLifecycleStage = 'active' | 'encrypted' | 'revoked';

export interface LifecycleStepDescriptor {
  id: DataByokLifecycleStage;
  label: string;
  state: 'completed' | 'current' | 'upcoming';
}

export interface DataByokLifecycleState {
  stage: DataByokLifecycleStage;
  steps: LifecycleStepDescriptor[];
  guidance: string;
}

/**
 * Derives the 3-stage BYOK key & data lifecycle state (`Active` -> `Encrypted` -> `Revoked`)
 * to orient learners across personas regardless of the order they inspect tabs.
 */
export function getDataByokLifecycleState(params: {
  hasEnvelope: boolean;
  erasureRequested: boolean;
  isKeyRevoked: boolean;
}): DataByokLifecycleState {
  if (params.isKeyRevoked) {
    return {
      stage: 'revoked',
      steps: [
        { id: 'active', label: 'Active', state: 'completed' },
        { id: 'encrypted', label: 'Encrypted', state: 'completed' },
        { id: 'revoked', label: 'Revoked', state: 'current' }
      ],
      guidance:
        'Tenant KEK permanently shredded. Switch to Devon Park (Data Analyst) to verify decryption fails closed (HTTP 410).'
    };
  }

  if (params.hasEnvelope) {
    return {
      stage: 'encrypted',
      steps: [
        { id: 'active', label: 'Active', state: 'completed' },
        { id: 'encrypted', label: 'Encrypted', state: 'current' },
        { id: 'revoked', label: 'Revoked', state: 'upcoming' }
      ],
      guidance: params.erasureRequested
        ? 'Erasure requested. Switch to Elena Rostova (DPO) to revoke and shred the Tenant KEK.'
        : 'PII tokenized & envelope-encrypted. Inspect masked analytics as Devon Park or request erasure as Mei-Ling Tan.'
    };
  }

  return {
    stage: 'active',
    steps: [
      { id: 'active', label: 'Active', state: 'current' },
      { id: 'encrypted', label: 'Encrypted', state: 'upcoming' },
      { id: 'revoked', label: 'Revoked', state: 'upcoming' }
    ],
    guidance: 'Tenant KEK active. Start as Mei-Ling Tan (Customer) to submit and encrypt the KYC profile.'
  };
}
