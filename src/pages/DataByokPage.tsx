import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowLeft, Compass, LayoutGrid, RotateCcw } from 'lucide-react';
import { driver, type DriveStep } from 'driver.js';
import 'driver.js/dist/driver.css';
import {
  DataByokSeatId,
  DecryptVerificationResult,
  DlpEvaluationResult,
  EncryptedEnvelopeRecord,
  LAB7_SAMPLE_PRESETS,
  SiblingTenantSummary,
  TenantKeyState
} from '../contracts/dataByokContract';
import {
  callDataByokApi,
  createDataByokLocalSpan,
  createDataByokSessionId,
  createTraceContext,
  resetByokEngineStore,
  revokeTenantKek
} from '../engine/dataByokEngine';
import {
  buildDataByokSeatBadges,
  getDataByokLifecycleState
} from '../engine/dataByokSelectors';
import { RoleSeatItem, RoleSwitcherBar } from '../components/RoleSwitcherBar';
import {
  XRayDecodedProofSection,
  XRayTelemetryDrawer
} from '../components/XRayTelemetryDrawer';
import { ObservabilitySpan } from '../types';

export interface DataByokPageProps {
  onBack: () => void;
  onOpenLabFlow?: () => void;
}

const TENANT_ID = 'tenant-apac-01';

const INITIAL_SIBLING_TENANTS: SiblingTenantSummary[] = [
  {
    tenant_id: 'tenant-apac-01',
    region_label: 'APAC Financial Holdings (Mei-Ling Tan)',
    key_id: 'kek-tenant-apac-01-v1',
    records_count: 1,
    status: 'ACTIVE'
  },
  {
    tenant_id: 'tenant-emea-99',
    region_label: 'EMEA Treasury Partners',
    key_id: 'kek-tenant-emea-99-v1',
    records_count: 8410,
    status: 'ACTIVE'
  },
  {
    tenant_id: 'tenant-amer-42',
    region_label: 'AMER Institutional Clearing',
    key_id: 'kek-tenant-amer-42-v1',
    records_count: 6410,
    status: 'ACTIVE'
  }
];

export function DataByokPage({ onBack, onOpenLabFlow }: DataByokPageProps) {
  const [sessionId, setSessionId] = useState<string>(() => createDataByokSessionId());
  const sessionIdRef = useRef<string>(sessionId);
  sessionIdRef.current = sessionId;

  const [activeSeat, setActiveSeat] = useState<DataByokSeatId>('customer-kyc');
  const [payloadDraft, setPayloadDraft] = useState<Record<string, string>>({
    ...LAB7_SAMPLE_PRESETS[0].payload
  });
  const [traceCtx, setTraceCtx] = useState(() => createTraceContext());
  const [tenantKey, setTenantKey] = useState<TenantKeyState | null>(null);
  const [dlpResult, setDlpResult] = useState<DlpEvaluationResult | null>(null);
  const [envelope, setEnvelope] = useState<EncryptedEnvelopeRecord | null>(null);
  const [decryptResult, setDecryptResult] = useState<DecryptVerificationResult | null>(null);
  const [erasureRequested, setErasureRequested] = useState<boolean>(false);
  const [spans, setSpans] = useState<ObservabilitySpan[]>([]);
  const [isBusy, setIsBusy] = useState<boolean>(false);
  const [campusUserName, setCampusUserName] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetch('/api/campus/me', { credentials: 'include', cache: 'no-store' })
      .then(async (res) => {
        if (!res.ok) return null;
        return (await res.json()) as { authenticated?: boolean; name?: string | null };
      })
      .then((data) => {
        if (!cancelled && data?.authenticated && typeof data.name === 'string' && data.name.trim()) {
          setCampusUserName(data.name.trim());
        }
      })
      .catch(() => {
        // Fail gracefully to null when running locally or unauthenticated
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const tourLaunchedRef = useRef<boolean>(false);

  const recordSpan = useCallback((span: ObservabilitySpan) => {
    setSpans((prev) => [span, ...prev].slice(0, 40));
  }, []);

  useEffect(() => {
    let mounted = true;
    resetByokEngineStore();
    void callDataByokApi<{ tenant_key?: TenantKeyState }>({
      sessionId: sessionIdRef.current,
      action: 'provision_kek',
      tenantId: TENANT_ID
    }).then((res) => {
      if (mounted && res.data.tenant_key) {
        setTenantKey(res.data.tenant_key);
      }
    });
    return () => {
      mounted = false;
      resetByokEngineStore();
    };
  }, []);

  const startLabTour = useCallback(() => {
    let driverObj: ReturnType<typeof driver> | null = null;
    const switchSeatAndAdvance = (nextSeat: DataByokSeatId, direction: 'next' | 'prev') => {
      setActiveSeat(nextSeat);
      window.setTimeout(() => {
        if (!driverObj) return;
        if (direction === 'next') {
          driverObj.moveNext();
        } else {
          driverObj.movePrevious();
        }
      }, 60);
    };

    const steps: DriveStep[] = [
      {
        element: '#tour-role-switcher',
        popover: {
          title: 'Role 1/3 · Mei-Ling Tan (Customer)',
          description:
            '<strong>Objective:</strong> Submit sensitive KYC data and see it tokenized &amp; encrypted with a per-tenant <code class="mono">AES-KW</code> + <code class="mono">AES-GCM</code> envelope.<br/>Switch roles anytime; notification dots signal pending erasure requests.'
        }
      },
      {
        element: '#tour-workspace',
        popover: {
          title: 'Task 1 · Submit KYC &amp; Request Erasure',
          description:
            'Submit Mei-Ling’s KYC profile to trigger Edge DLP tokenization + WebCrypto envelope encryption, then click <strong>Request Data Erasure</strong> when ready.',
          nextBtnText: 'Next: Devon →',
          onNextClick: () => switchSeatAndAdvance('ai-analyst', 'next')
        }
      },
      {
        element: '#tour-workspace',
        popover: {
          title: 'Role 2/3 · Devon Park (Data Analyst)',
          description:
            '<strong>Task:</strong> Analytics only sees masked <code class="mono">tok_...</code> pseudonyms. Click <strong>Run Authorized Read</strong> to verify real <code class="mono">unwrapKey</code> + <code class="mono">decrypt</code> (<code class="mono">200</code> before revocation, <code class="mono">410</code> after shredding).',
          onPrevClick: () => switchSeatAndAdvance('customer-kyc', 'prev'),
          nextBtnText: 'Next: Elena →',
          onNextClick: () => switchSeatAndAdvance('dpo-kms', 'next')
        }
      },
      {
        element: '#tour-workspace',
        popover: {
          title: 'Role 3/3 · Elena Rostova (DPO)',
          description:
            '<strong>Task:</strong> Click <strong>Revoke &amp; Shred Key</strong> for <code class="mono">tenant-apac-01</code> to delete the session KEK while leaving sibling tenants isolated.',
          onPrevClick: () => switchSeatAndAdvance('ai-analyst', 'prev')
        }
      },
      {
        element: '.xray-drawer',
        popover: {
          title: 'X-Ray Telemetry Drawer',
          description:
            'Expand this bottom drawer anytime to inspect live W3C <code class="mono">traceparent</code> spans, tokenized DLP outputs, and real <code class="mono">iv_b64</code> / <code class="mono">wrapped_dek_b64</code> / <code class="mono">ciphertext_b64</code> / <code class="mono">aad_b64</code> proofs.'
        }
      },
      {
        element: '#tour-lab-controls',
        popover: {
          title: 'Lab Controls',
          description:
            'Use <strong>Lab Tour</strong> to replay this walkthrough, <strong>Lab Brief</strong> for the Scenarios &amp; Objective diagrams, or <strong>Reset</strong> to provision a fresh tenant KEK.',
          doneBtnText: 'Done',
          onNextClick: () => {
            setActiveSeat('customer-kyc');
            driverObj?.destroy();
          }
        }
      }
    ];

    driverObj = driver({
      showProgress: true,
      animate: true,
      allowClose: true,
      overlayOpacity: 0.5,
      steps
    });
    driverObj.drive();
  }, []);

  useEffect(() => {
    if (tourLaunchedRef.current) return;
    tourLaunchedRef.current = true;
    const timer = window.setTimeout(() => {
      startLabTour();
    }, 300);
    return () => window.clearTimeout(timer);
  }, [startLabTour]);

  const handleReset = async () => {
    setIsBusy(false);
    resetByokEngineStore();

    const freshSid = createDataByokSessionId();
    sessionIdRef.current = freshSid;
    setSessionId(freshSid);

    const freshTrace = createTraceContext();
    const provRes = await callDataByokApi<{ tenant_key?: TenantKeyState }>({
      sessionId: freshSid,
      action: 'provision_kek',
      tenantId: TENANT_ID,
      correlationId: freshTrace.correlation_id,
      traceparent: freshTrace.traceparent
    });

    setActiveSeat('customer-kyc');
    setTraceCtx(freshTrace);
    setTenantKey(provRes.data.tenant_key ?? null);
    setPayloadDraft({ ...LAB7_SAMPLE_PRESETS[0].payload });
    setDlpResult(null);
    setEnvelope(null);
    setDecryptResult(null);
    setErasureRequested(false);
    setSpans([]);
  };

  // Seat 1: Tokenize + Encrypt KYC Profile
  const handleSubmitKyc = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tenantKey || tenantKey.status === 'REVOKED') return;
    const currentSid = sessionIdRef.current;
    setIsBusy(true);

    const apiRes = await callDataByokApi<DlpEvaluationResult>({
      sessionId: currentSid,
      action: 'tokenize',
      tenantId: TENANT_ID,
      correlationId: traceCtx.correlation_id,
      traceparent: traceCtx.traceparent,
      rawPayload: payloadDraft
    });

    if (sessionIdRef.current !== currentSid) return;
    recordSpan(apiRes.span);

    const result: DlpEvaluationResult = {
      correlation_id: apiRes.data.correlation_id || traceCtx.correlation_id,
      traceparent: apiRes.data.traceparent || traceCtx.traceparent,
      status: apiRes.data.status === 'BLOCK' ? 'BLOCK' : 'PASS',
      http_status: apiRes.status === 403 ? 403 : 200,
      findings: Array.isArray(apiRes.data.findings) ? apiRes.data.findings : [],
      raw_payload: apiRes.data.raw_payload || payloadDraft,
      sanitized_payload: apiRes.data.sanitized_payload || {},
      blocked_reason: apiRes.data.blocked_reason,
      evaluated_at: apiRes.data.evaluated_at || new Date().toISOString()
    };

    setDlpResult(result);
    setDecryptResult(null);

    if (result.status === 'PASS') {
      try {
        const encRes = await callDataByokApi<{
          envelope?: EncryptedEnvelopeRecord;
          tenant_key?: TenantKeyState;
        }>({
          sessionId: currentSid,
          action: 'encrypt',
          tenantId: tenantKey.tenant_id,
          correlationId: traceCtx.correlation_id,
          traceparent: traceCtx.traceparent,
          sanitizedPayload: result.sanitized_payload,
          dlpFindings: result.findings,
          tenantKeyState: tenantKey
        });
        if (sessionIdRef.current !== currentSid) return;
        recordSpan(encRes.span);
        if (encRes.ok && encRes.data.envelope) {
          setEnvelope(encRes.data.envelope);
          if (encRes.data.tenant_key) {
            setTenantKey(encRes.data.tenant_key);
          }
        } else {
          setEnvelope(null);
        }
      } catch {
        setEnvelope(null);
      }
    }

    setIsBusy(false);
  };

  // Seat 1: Request Data Erasure
  const handleRequestErasure = () => {
    setErasureRequested(true);
    const span = createDataByokLocalSpan({
      sessionId: sessionIdRef.current,
      method: 'POST',
      path: '/api/data-byok/erasure-request (gdpr-art-17)',
      status: 202,
      latencyMs: 4,
      traceparent: traceCtx.traceparent,
      responseSummary: {
        status: 'ERASURE_REQUEST_QUEUED',
        tenant_id: TENANT_ID,
        target_key_id: tenantKey?.key_id || 'kek-tenant-apac-01-v1'
      }
    });
    recordSpan(span);
  };

  // Seat 2: Analyst attempts authorized read via real WebCrypto unwrapKey + decrypt
  const handleAnalystRead = async () => {
    if (!envelope || !tenantKey) return;
    const currentSid = sessionIdRef.current;
    setIsBusy(true);

    const apiRes = await callDataByokApi<DecryptVerificationResult>({
      sessionId: currentSid,
      action: 'decrypt',
      tenantId: TENANT_ID,
      correlationId: traceCtx.correlation_id,
      traceparent: traceCtx.traceparent,
      envelope,
      tenantKeyState: tenantKey
    });

    if (sessionIdRef.current !== currentSid) return;
    setIsBusy(false);
    recordSpan(apiRes.span);
    setDecryptResult({
      ok: Boolean(apiRes.data.ok),
      status: apiRes.data.status || (apiRes.ok ? 'DECRYPTED' : 'CRYPTO_SHREDDED_KEY_REVOKED'),
      error_code: apiRes.data.error_code,
      error_detail: apiRes.data.error_detail,
      decrypted_payload: apiRes.data.decrypted_payload,
      correlation_id: apiRes.data.correlation_id || traceCtx.correlation_id,
      traceparent: apiRes.data.traceparent || traceCtx.traceparent,
      verified_at: apiRes.data.verified_at || new Date().toISOString()
    });
  };

  // Seat 3: DPO revokes per-tenant key (deletes KEK material)
  const handleRevokeKey = async () => {
    if (!tenantKey || tenantKey.status === 'REVOKED') return;
    const currentSid = sessionIdRef.current;
    setIsBusy(true);

    const revoked = revokeTenantKek(tenantKey);
    setTenantKey(revoked);
    setDecryptResult(null);

    const apiRes = await callDataByokApi({
      sessionId: currentSid,
      action: 'revoke_kek',
      tenantId: TENANT_ID,
      correlationId: traceCtx.correlation_id,
      traceparent: traceCtx.traceparent,
      tenantKeyState: tenantKey
    });

    if (sessionIdRef.current !== currentSid) return;
    recordSpan(apiRes.span);
    setIsBusy(false);
  };

  const isKeyRevoked = tenantKey?.status === 'REVOKED';

  const globalStatusLabel = isKeyRevoked
    ? 'Key Revoked (Shredded)'
    : erasureRequested
      ? 'Erasure Requested'
      : envelope
        ? 'Encrypted & Stored'
        : 'Ready';

  const seatBadges = buildDataByokSeatBadges(erasureRequested, isKeyRevoked);
  const lifecycle = getDataByokLifecycleState({
    hasEnvelope: Boolean(envelope),
    erasureRequested,
    isKeyRevoked
  });

  const seats: RoleSeatItem<DataByokSeatId>[] = [
    {
      id: 'customer-kyc',
      name: 'Mei-Ling Tan',
      roleLabel: 'Customer',
      appLabel: 'Privacy & KYC Portal',
      avatarInitials: 'MT',
      badge: seatBadges['customer-kyc']
    },
    {
      id: 'ai-analyst',
      name: 'Devon Park',
      roleLabel: 'Data Analyst',
      appLabel: 'Analytics Workbench',
      avatarInitials: 'DP',
      badge: seatBadges['ai-analyst']
    },
    {
      id: 'dpo-kms',
      name: 'Elena Rostova',
      roleLabel: 'Data Protection Officer',
      appLabel: 'BYOK Key Management',
      avatarInitials: 'ER',
      isAssignedSecurityRole: true,
      badge: seatBadges['dpo-kms']
    }
  ];

  const decodedProofSections: XRayDecodedProofSection[] = [
    ...(dlpResult
      ? [
          {
            id: 'dlp-eval',
            label: 'Edge DLP & Tokenization',
            payload: dlpResult.sanitized_payload
          }
        ]
      : []),
    ...(envelope
      ? [
          {
            id: 'webcrypto-env',
            label: 'WebCrypto Envelope',
            payload: {
              record_id: envelope.record_id,
              tenant_id: envelope.tenant_id,
              key_id: envelope.key_id,
              dek_algorithm: envelope.dek_algorithm,
              kek_algorithm: envelope.kek_algorithm,
              iv_b64: envelope.iv_b64,
              wrapped_dek_b64: envelope.wrapped_dek_b64,
              ciphertext_b64: envelope.ciphertext_b64,
              aad_b64: envelope.aad_b64,
              aad_text: envelope.aad_text
            }
          }
        ]
      : []),
    ...(tenantKey
      ? [
          {
            id: 'tenant-kek',
            label: 'Tenant KEK Status',
            payload: {
              key_id: tenantKey.key_id,
              status: tenantKey.status,
              extractable: tenantKey.extractable,
              revoked_at: tenantKey.revoked_at || null
            }
          }
        ]
      : [])
  ];

  const fieldEntries = Object.entries(payloadDraft);
  const sanitizedEntries = dlpResult ? Object.entries(dlpResult.sanitized_payload) : [];

  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        flexDirection: 'column',
        backgroundColor: 'var(--bg-canvas)',
        color: 'var(--text-primary)'
      }}
    >
      {/* 1. Compact AppShell Top Header */}
      <header
        style={{
          position: 'sticky',
          top: 0,
          zIndex: 40,
          backgroundColor: 'rgba(255, 255, 255, 0.96)',
          backdropFilter: 'blur(8px)',
          borderBottom: '1px solid var(--border-subtle)'
        }}
      >
        <div className="lab-topbar-inner">
          <div className="lab-topbar-left">
            <button
              type="button"
              onClick={onBack}
              className="btn btn-sm"
              style={{ padding: '5px 9px', flexShrink: 0 }}
              title="All Labs"
            >
              <ArrowLeft size={13} />
              <span>All Labs</span>
            </button>
            <span className="lab-topbar-title">
              Data Masking &amp; BYOK Crypto-Shredding
            </span>
            <span className="badge" style={{ whiteSpace: 'nowrap', fontSize: '12px', flexShrink: 0 }}>
              {globalStatusLabel}
            </span>
          </div>

          <div className="lab-topbar-right">
            <RoleSwitcherBar
              seats={seats}
              activeSeatId={activeSeat}
              onSelectSeat={setActiveSeat}
              variant="dropdown"
              currentUserName={campusUserName}
              ariaLabel="Switch workspace persona"
            />

            <div id="tour-lab-controls" style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <button
                type="button"
                onClick={startLabTour}
                className="btn btn-sm"
                style={{
                  backgroundColor: 'var(--accent-primary-dim)',
                  borderColor: 'var(--accent-primary-border)',
                  color: 'var(--accent-primary-ink)',
                  fontSize: '13px'
                }}
              >
                <Compass size={14} />
                <span>Lab Tour</span>
              </button>
              {onOpenLabFlow && (
                <button
                  type="button"
                  onClick={onOpenLabFlow}
                  className="btn btn-sm"
                  style={{ fontSize: '13px' }}
                >
                  <LayoutGrid size={14} />
                  <span>Lab Brief</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => void handleReset()}
                className="btn btn-sm"
                style={{ fontSize: '13px' }}
              >
                <RotateCcw size={14} />
                <span>Reset</span>
              </button>
            </div>
          </div>
        </div>
      </header>

      {/* 2. Center Role Workspace */}
      <main id="tour-workspace" className="lab-main-workspace">
        <div style={{ maxWidth: '1280px', margin: '0 auto', display: 'flex', flexDirection: 'column', gap: '12px' }}>
          {/* Lifecycle State Machine Stepper */}
          <nav className="lifecycle-stepper" aria-label="Key and data lifecycle state">
            <div className="lifecycle-steps-track">
              {lifecycle.steps.map((step, idx) => {
                const isRevokedCurrent = step.id === 'revoked' && step.state === 'current';
                const stepClass = isRevokedCurrent
                  ? 'lifecycle-step lifecycle-step--revoked'
                  : step.state === 'completed'
                    ? 'lifecycle-step lifecycle-step--completed'
                    : step.state === 'current'
                      ? 'lifecycle-step lifecycle-step--current'
                      : 'lifecycle-step';
                return (
                  <React.Fragment key={step.id}>
                    {idx > 0 && (
                      <span aria-hidden="true" style={{ color: 'var(--text-muted)', fontSize: '12px' }}>
                        →
                      </span>
                    )}
                    <span className={stepClass} aria-current={step.state === 'current' ? 'step' : undefined}>
                      <span>{idx + 1}.</span>
                      <span>{step.label}</span>
                    </span>
                  </React.Fragment>
                );
              })}
            </div>
            <p className="lifecycle-guidance">{lifecycle.guidance}</p>
          </nav>
          {/* ==================== SEAT 1: MEI-LING TAN — PRIVACY & KYC PORTAL ==================== */}
          {activeSeat === 'customer-kyc' && (
            <section
              aria-label="FinCore Privacy and KYC Portal"
              style={{
                backgroundColor: 'var(--bg-surface)',
                border: '1px solid var(--border-subtle)',
                borderRadius: 'var(--radius-lg)',
                boxShadow: 'var(--shadow-sm)',
                overflow: 'hidden'
              }}
            >
              <div
                style={{
                  padding: '10px 18px',
                  backgroundColor: '#0f172a',
                  color: '#ffffff',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '12px',
                  flexWrap: 'wrap'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <span
                    style={{
                      width: '26px',
                      height: '26px',
                      borderRadius: '5px',
                      backgroundColor: '#2563eb',
                      display: 'inline-flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      fontWeight: 700,
                      fontSize: '12px'
                    }}
                  >
                    FC
                  </span>
                  <span style={{ fontSize: '15px', fontWeight: 700 }}>
                    FinCore Privacy &amp; KYC Portal
                  </span>
                </div>
                <span style={{ fontSize: '13px', color: '#e2e8f0' }}>
                  Mei-Ling Tan · Customer
                </span>
              </div>

              <form onSubmit={(e) => void handleSubmitKyc(e)} style={{ padding: '18px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
                <div>
                  <h2 style={{ fontSize: '15.5px', fontWeight: 700 }}>Customer Onboarding Profile</h2>
                  <p style={{ fontSize: '13.5px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                    Sensitive identity and card fields are tokenized at the edge and encrypted with your tenant key.
                  </p>
                </div>

                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
                    gap: '12px'
                  }}
                >
                  {fieldEntries.map(([key, val]) => (
                    <div key={key}>
                      <label
                        style={{
                          display: 'block',
                          fontSize: '12.5px',
                          fontWeight: 600,
                          color: 'var(--text-secondary)',
                          marginBottom: '4px',
                          textTransform: 'capitalize'
                        }}
                      >
                        {key.replace(/_/g, ' ')}
                      </label>
                      <input
                        type="text"
                        value={val}
                        onChange={(e) =>
                          setPayloadDraft((prev) => ({ ...prev, [key]: e.target.value }))
                        }
                        className="input-control"
                        style={{ fontSize: '13.5px' }}
                        disabled={isKeyRevoked}
                      />
                    </div>
                  ))}
                </div>

                {envelope && !isKeyRevoked && (
                  <div
                    style={{
                      padding: '12px 14px',
                      borderRadius: '8px',
                      backgroundColor: 'var(--accent-emerald-dim)',
                      border: '1px solid var(--accent-emerald-border)',
                      color: 'var(--accent-emerald-ink)',
                      fontSize: '13.5px'
                    }}
                  >
                    <strong>Profile Encrypted &amp; Stored:</strong> {dlpResult?.findings.length || 0} sensitive fields
                    tokenized into record <code className="mono">{envelope.record_id}</code>.
                  </div>
                )}

                {erasureRequested && !isKeyRevoked && (
                  <div
                    style={{
                      padding: '12px 14px',
                      borderRadius: '8px',
                      backgroundColor: 'var(--accent-amber-dim)',
                      border: '1px solid var(--accent-amber-border)',
                      color: 'var(--accent-amber-ink)',
                      fontSize: '13.5px'
                    }}
                  >
                    <strong>Erasure Request Submitted:</strong> Queued for review by the Data Protection Officer.
                  </div>
                )}

                {isKeyRevoked && (
                  <div
                    style={{
                      padding: '12px 14px',
                      borderRadius: '8px',
                      backgroundColor: 'var(--accent-crimson-dim)',
                      border: '1px solid var(--accent-crimson-border)',
                      color: 'var(--accent-crimson-ink)',
                      fontSize: '13.5px'
                    }}
                  >
                    <strong>Data Permanently Shredded:</strong> Your tenant encryption key has been revoked. Stored records are unreadable.
                  </div>
                )}

                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px', flexWrap: 'wrap' }}>
                  {envelope && !isKeyRevoked && (
                    <button
                      type="button"
                      className="btn btn-amber-soft"
                      style={{ fontSize: '13.5px', padding: '9px 14px' }}
                      disabled={erasureRequested}
                      onClick={handleRequestErasure}
                    >
                      {erasureRequested ? 'Erasure Requested' : 'Request Data Erasure (GDPR / PDPA)'}
                    </button>
                  )}
                  <button
                    type="submit"
                    className="btn btn-primary"
                    style={{ fontSize: '13.5px', padding: '9px 16px' }}
                    disabled={isBusy || isKeyRevoked}
                  >
                    {isBusy ? 'Tokenizing & Encrypting…' : 'Submit & Encrypt KYC Profile'}
                  </button>
                </div>
              </form>
            </section>
          )}

          {/* ==================== SEAT 2: DEVON PARK — ANALYTICS WORKBENCH ==================== */}
          {activeSeat === 'ai-analyst' && (
            <section
              aria-label="Analytics Workbench"
              style={{
                backgroundColor: 'var(--bg-surface)',
                border: '1px solid var(--border-subtle)',
                borderRadius: 'var(--radius-lg)',
                boxShadow: 'var(--shadow-sm)',
                overflow: 'hidden'
              }}
            >
              <div
                style={{
                  padding: '10px 18px',
                  backgroundColor: 'var(--bg-canvas)',
                  borderBottom: '1px solid var(--border-subtle)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '12px'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <span
                    style={{
                      width: '26px',
                      height: '26px',
                      borderRadius: '5px',
                      backgroundColor: '#059669',
                      color: '#ffffff',
                      display: 'inline-flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      fontWeight: 700,
                      fontSize: '12px'
                    }}
                  >
                    BI
                  </span>
                  <span style={{ fontSize: '15px', fontWeight: 700 }}>Analytics Workbench</span>
                </div>
                <span style={{ fontSize: '13.5px', color: 'var(--text-secondary)', fontWeight: 600 }}>
                  Devon Park · Data Analyst
                </span>
              </div>

              <div style={{ padding: '18px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '10px' }}>
                  <div>
                    <h2 style={{ fontSize: '15.5px', fontWeight: 700 }}>Tokenized Customer Dataset</h2>
                    <p style={{ fontSize: '13.5px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                      Analytics queries only see masked pseudonyms; authorized decryption requires an active tenant key.
                    </p>
                  </div>
                  {envelope && (
                    <button
                      type="button"
                      className="btn btn-primary"
                      style={{ fontSize: '13.5px', padding: '9px 16px' }}
                      disabled={isBusy}
                      onClick={() => void handleAnalystRead()}
                    >
                      {isBusy ? 'Verifying Key…' : 'Run Authorized Read'}
                    </button>
                  )}
                </div>

                {!envelope ? (
                  <div
                    style={{
                      border: '1px dashed var(--border-strong)',
                      borderRadius: 'var(--radius-md)',
                      padding: '28px 16px',
                      textAlign: 'center',
                      backgroundColor: 'var(--bg-canvas)',
                      fontSize: '13.5px',
                      color: 'var(--text-secondary)'
                    }}
                  >
                    No customer records stored yet.
                  </div>
                ) : (
                  <div className="data-table-wrapper">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Field</th>
                          <th>Masked Value (Analytics View)</th>
                          <th>Encryption Status</th>
                        </tr>
                      </thead>
                      <tbody>
                        {sanitizedEntries.map(([field, maskedVal]) => (
                          <tr key={field}>
                            <td style={{ fontWeight: 600, textTransform: 'capitalize' }}>
                              {field.replace(/_/g, ' ')}
                            </td>
                            <td className="mono">{maskedVal}</td>
                            <td>
                              {isKeyRevoked ? (
                                <span className="badge badge-crimson">KEY REVOKED</span>
                              ) : (
                                <span className="badge badge-emerald">ENCRYPTED</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {decryptResult && (
                  <div
                    style={{
                      padding: '12px 14px',
                      borderRadius: '8px',
                      backgroundColor: decryptResult.ok
                        ? 'var(--accent-emerald-dim)'
                        : 'var(--accent-crimson-dim)',
                      border: `1px solid ${
                        decryptResult.ok
                          ? 'var(--accent-emerald-border)'
                          : 'var(--accent-crimson-border)'
                      }`,
                      color: decryptResult.ok
                        ? 'var(--accent-emerald-ink)'
                        : 'var(--accent-crimson-ink)',
                      fontSize: '13.5px'
                    }}
                  >
                    {decryptResult.ok ? (
                      <>
                        <strong>Authorized Read Succeeded (HTTP 200):</strong> Envelope unwrapped with active tenant key{' '}
                        <code className="mono">{tenantKey?.key_id}</code>.
                      </>
                    ) : (
                      <>
                        <strong>Access Denied — Key Revoked (HTTP 410):</strong>{' '}
                        {decryptResult.error_detail || 'Tenant encryption key was destroyed; data is permanently unreadable.'}
                      </>
                    )}
                  </div>
                )}
              </div>
            </section>
          )}

          {/* ==================== SEAT 3: ELENA ROSTOVA — BYOK KEY MANAGEMENT ==================== */}
          {activeSeat === 'dpo-kms' && (
            <section
              aria-label="BYOK Key Management Console"
              style={{
                backgroundColor: 'var(--bg-surface)',
                border: '1px solid var(--border-subtle)',
                borderRadius: 'var(--radius-lg)',
                boxShadow: 'var(--shadow-sm)',
                overflow: 'hidden'
              }}
            >
              <div
                style={{
                  padding: '10px 18px',
                  backgroundColor: 'var(--bg-canvas)',
                  borderBottom: '1px solid var(--border-subtle)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '12px'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <span
                    style={{
                      width: '26px',
                      height: '26px',
                      borderRadius: '5px',
                      backgroundColor: '#7c3aed',
                      color: '#ffffff',
                      display: 'inline-flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      fontWeight: 700,
                      fontSize: '12px'
                    }}
                  >
                    KM
                  </span>
                  <span style={{ fontSize: '15px', fontWeight: 700 }}>
                    BYOK Key Management Console
                  </span>
                </div>
                <span style={{ fontSize: '13.5px', color: 'var(--text-secondary)', fontWeight: 600 }}>
                  Elena Rostova · Data Protection Officer
                </span>
              </div>

              {erasureRequested && !isKeyRevoked && (
                <div
                  style={{
                    padding: '10px 18px',
                    backgroundColor: 'var(--accent-amber-dim)',
                    borderBottom: '1px solid var(--accent-amber-border)',
                    color: 'var(--accent-amber-ink)',
                    fontSize: '13.5px'
                  }}
                >
                  <strong>Erasure Request Pending:</strong> Mei-Ling Tan (APAC Financial Holdings) requested immediate GDPR/PDPA data erasure.
                </div>
              )}

              <div style={{ padding: '18px' }}>
                <div className="data-table-wrapper">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Tenant</th>
                        <th>Key ID</th>
                        <th>Records</th>
                        <th>Status</th>
                        <th style={{ textAlign: 'right' }}>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {INITIAL_SIBLING_TENANTS.map((row) => {
                        const isTarget = row.tenant_id === TENANT_ID;
                        const rowRevoked = isTarget && isKeyRevoked;
                        return (
                          <tr key={row.tenant_id}>
                            <td>
                              <div style={{ fontWeight: 700 }}>{row.region_label}</div>
                              <div className="mono" style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                                {row.tenant_id}
                              </div>
                            </td>
                            <td className="mono">{row.key_id}</td>
                            <td className="mono">{row.records_count.toLocaleString()}</td>
                            <td>
                              {rowRevoked ? (
                                <span className="badge badge-crimson">REVOKED</span>
                              ) : (
                                <span className="badge badge-emerald">ACTIVE</span>
                              )}
                            </td>
                            <td style={{ textAlign: 'right' }}>
                              {isTarget ? (
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  disabled={isBusy || rowRevoked}
                                  onClick={() => void handleRevokeKey()}
                                  style={{
                                    fontSize: '13px',
                                    padding: '6px 12px',
                                    backgroundColor: rowRevoked ? 'var(--bg-elevated)' : 'var(--accent-crimson)',
                                    borderColor: rowRevoked ? 'var(--border-strong)' : 'var(--accent-crimson)',
                                    color: rowRevoked ? 'var(--text-muted)' : '#ffffff'
                                  }}
                                >
                                  {rowRevoked ? 'Shredded' : 'Revoke & Shred Key'}
                                </button>
                              ) : (
                                <span style={{ color: 'var(--text-muted)', fontSize: '12.5px' }}>
                                  Isolated
                                </span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            </section>
          )}
        </div>
      </main>

      {/* 3. Original Sticky-Bottom X-Ray Telemetry Drawer */}
      <XRayTelemetryDrawer
        spans={spans}
        decodedProofSections={decodedProofSections}
        onClear={() => setSpans([])}
      />
    </div>
  );
}
