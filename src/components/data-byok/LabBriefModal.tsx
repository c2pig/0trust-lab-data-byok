import React, { useEffect, useState } from 'react';
import { LayoutGrid, X } from 'lucide-react';

export interface LabBriefModalProps {
  open: boolean;
  onClose: () => void;
  userName?: string | null;
}

type BriefTab = 'scenarios' | 'objective' | 'architecture';

function useCampusUserName(open: boolean, propUserName?: string | null): string | null {
  const [fetchedName, setFetchedName] = useState<string | null>(null);

  useEffect(() => {
    if (!open || propUserName !== undefined) return;
    let cancelled = false;
    fetch('/api/campus/me', { credentials: 'include', cache: 'no-store' })
      .then(async (res) => {
        if (!res.ok) return null;
        return (await res.json()) as { authenticated?: boolean; name?: string | null };
      })
      .then((data) => {
        if (!cancelled && data?.authenticated && typeof data.name === 'string' && data.name.trim()) {
          setFetchedName(data.name.trim());
        }
      })
      .catch(() => {
        // Ignore when running locally or unauthenticated
      });
    return () => {
      cancelled = true;
    };
  }, [open, propUserName]);

  return propUserName !== undefined ? propUserName : fetchedName;
}

export function LabBriefModal({ open, onClose, userName }: LabBriefModalProps): React.ReactElement | null {
  const [activeTab, setActiveTab] = useState<BriefTab>('scenarios');
  const resolvedUserName = useCampusUserName(open, userName);
  const defenderName = resolvedUserName || 'You';

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Lab Brief"
      onClick={onClose}
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 60,
        backgroundColor: 'rgba(15, 23, 42, 0.55)',
        backdropFilter: 'blur(3px)',
        overflowY: 'auto',
        WebkitOverflowScrolling: 'touch',
        display: 'flex',
        alignItems: 'flex-start',
        justifyContent: 'center',
        padding: '20px 16px'
      }}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        style={{
          width: '100%',
          maxWidth: '940px',
          margin: 'auto',
          backgroundColor: 'var(--bg-surface)',
          border: '1px solid var(--border-subtle)',
          borderRadius: 'var(--radius-lg)',
          boxShadow: 'var(--shadow-lg)',
          overflow: 'hidden'
        }}
      >
        {/* Modal Header */}
        <div
          style={{
            padding: '14px 18px',
            borderBottom: '1px solid var(--border-subtle)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '12px',
            backgroundColor: 'var(--bg-canvas)'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <span
              style={{
                width: '28px',
                height: '28px',
                borderRadius: '6px',
                backgroundColor: 'var(--accent-primary-dim)',
                color: 'var(--accent-primary-ink)',
                display: 'inline-flex',
                alignItems: 'center',
                justifyContent: 'center'
              }}
            >
              <LayoutGrid size={15} />
            </span>
            <div>
              <h2 style={{ fontSize: '15px', fontWeight: 700, color: 'var(--text-primary)', margin: 0 }}>
                Lab Brief · Data Classification, Masking &amp; BYOK Crypto-Shredding
              </h2>
              <div style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                Understand the 3-role scenarios, cryptographic envelope objective, and architecture.
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="btn btn-sm"
            aria-label="Close Lab Brief"
            style={{ padding: '4px 8px' }}
          >
            <X size={15} />
          </button>
        </div>

        {/* Tab Switcher */}
        <div
          style={{
            display: 'flex',
            gap: '4px',
            padding: '8px 18px',
            borderBottom: '1px solid var(--border-subtle)',
            backgroundColor: 'var(--bg-surface)',
            flexWrap: 'wrap'
          }}
        >
          <button
            type="button"
            onClick={() => setActiveTab('scenarios')}
            className="btn btn-sm"
            style={{
              backgroundColor: activeTab === 'scenarios' ? 'var(--accent-primary-dim)' : 'transparent',
              borderColor: activeTab === 'scenarios' ? 'var(--accent-primary-border)' : 'transparent',
              color: activeTab === 'scenarios' ? 'var(--accent-primary-ink)' : 'var(--text-secondary)',
              fontWeight: activeTab === 'scenarios' ? 700 : 500
            }}
          >
            1. Scenarios
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('objective')}
            className="btn btn-sm"
            style={{
              backgroundColor: activeTab === 'objective' ? 'var(--accent-primary-dim)' : 'transparent',
              borderColor: activeTab === 'objective' ? 'var(--accent-primary-border)' : 'transparent',
              color: activeTab === 'objective' ? 'var(--accent-primary-ink)' : 'var(--text-secondary)',
              fontWeight: activeTab === 'objective' ? 700 : 500
            }}
          >
            2. Objective
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('architecture')}
            className="btn btn-sm"
            style={{
              backgroundColor: activeTab === 'architecture' ? 'var(--accent-primary-dim)' : 'transparent',
              borderColor: activeTab === 'architecture' ? 'var(--accent-primary-border)' : 'transparent',
              color: activeTab === 'architecture' ? 'var(--accent-primary-ink)' : 'var(--text-secondary)',
              fontWeight: activeTab === 'architecture' ? 700 : 500
            }}
          >
            3. Architecture
          </button>
        </div>

        {/* Diagram Content */}
        <div style={{ padding: '16px 18px', backgroundColor: 'var(--bg-surface)' }}>
          {activeTab === 'scenarios' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <svg
                viewBox="0 0 880 340"
                style={{
                  width: '100%',
                  height: 'auto',
                  display: 'block',
                  borderRadius: '8px',
                  border: '1px solid var(--border-subtle)',
                  backgroundColor: '#f8fafc'
                }}
                role="img"
                aria-label="3-Role Scenarios Diagram"
              >
                <defs>
                  <marker id="lab7-arrow-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#2563eb" />
                  </marker>
                  <marker id="lab7-arrow-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#d97706" />
                  </marker>
                  <marker id="lab7-arrow-crimson" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#dc2626" />
                  </marker>
                </defs>

                {/* Role 1: Customer */}
                <rect x="24" y="24" width="252" height="290" rx="10" fill="#ffffff" stroke="#cbd5e1" strokeWidth="1.5" />
                <rect x="24" y="24" width="252" height="36" rx="10" fill="#1d4ed8" />
                <text x="38" y="47" fill="#ffffff" fontSize="12.5" fontWeight="700" fontFamily="sans-serif">1. Mei-Ling Tan · Customer</text>
                <text x="38" y="82" fill="#0f172a" fontSize="11.5" fontWeight="700" fontFamily="sans-serif">FinCore Privacy &amp; KYC Portal</text>
                <text x="38" y="102" fill="#475569" fontSize="10.5" fontFamily="sans-serif">• Submits NRIC, SSN, PAN, &amp; prompt</text>
                <text x="38" y="120" fill="#475569" fontSize="10.5" fontFamily="sans-serif">• Edge DLP tokenizes PII (tok_...)</text>
                <text x="38" y="138" fill="#475569" fontSize="10.5" fontFamily="sans-serif">• Raw secrets blocked (403 DLP-003)</text>
                <rect x="38" y="156" width="224" height="58" rx="6" fill="#eff6ff" stroke="#bfdbfe" />
                <text x="48" y="175" fill="#1e40af" fontSize="10.5" fontWeight="700" fontFamily="monospace">AES-GCM-256 DEK + 96-bit IV</text>
                <text x="48" y="192" fill="#1e3a8a" fontSize="10" fontFamily="monospace">AAD: tenant|record|v1</text>
                <text x="48" y="207" fill="#1e3a8a" fontSize="10" fontFamily="monospace">Wrapped by AES-KW-256 KEK</text>
                <rect x="38" y="232" width="224" height="62" rx="6" fill="#fffbeb" stroke="#fde68a" />
                <text x="48" y="252" fill="#92400e" fontSize="10.5" fontWeight="700" fontFamily="sans-serif">GDPR / PDPA Erasure Request</text>
                <text x="48" y="270" fill="#78350f" fontSize="10" fontFamily="sans-serif">Queues right-to-erasure notice</text>
                <text x="48" y="284" fill="#78350f" fontSize="10" fontFamily="sans-serif">for DPO key revocation</text>

                {/* Role 2: Data Analyst */}
                <rect x="314" y="24" width="252" height="290" rx="10" fill="#ffffff" stroke="#cbd5e1" strokeWidth="1.5" />
                <rect x="314" y="24" width="252" height="36" rx="10" fill="#059669" />
                <text x="328" y="47" fill="#ffffff" fontSize="12.5" fontWeight="700" fontFamily="sans-serif">2. Devon Park · Data Analyst</text>
                <text x="328" y="82" fill="#0f172a" fontSize="11.5" fontWeight="700" fontFamily="sans-serif">Analytics Workbench</text>
                <text x="328" y="102" fill="#475569" fontSize="10.5" fontFamily="sans-serif">• Sees only masked tok_... pseudonyms</text>
                <text x="328" y="120" fill="#475569" fontSize="10.5" fontFamily="sans-serif">• Runs real WebCrypto unwrapKey()</text>
                <text x="328" y="138" fill="#475569" fontSize="10.5" fontFamily="sans-serif">  + AES-GCM decrypt() verification</text>
                <rect x="328" y="156" width="224" height="58" rx="6" fill="#ecfdf5" stroke="#a7f3d0" />
                <text x="338" y="175" fill="#065f46" fontSize="10.5" fontWeight="700" fontFamily="sans-serif">Before Revocation (Active KEK)</text>
                <text x="338" y="193" fill="#047857" fontSize="10" fontFamily="monospace">200 OK · DECRYPTED</text>
                <text x="338" y="207" fill="#047857" fontSize="10" fontFamily="sans-serif">Unwraps DEK &amp; verifies GCM tag</text>
                <rect x="328" y="232" width="224" height="62" rx="6" fill="#fef2f2" stroke="#fecaca" />
                <text x="338" y="252" fill="#991b1b" fontSize="10.5" fontWeight="700" fontFamily="sans-serif">After Revocation (Shredded KEK)</text>
                <text x="338" y="270" fill="#b91c1c" fontSize="10" fontFamily="monospace">410 CRYPTO_SHREDDED_KEY_REVOKED</text>
                <text x="338" y="284" fill="#b91c1c" fontSize="10" fontFamily="sans-serif">KEK deleted; ciphertext undecryptable</text>

                {/* Role 3: DPO */}
                <rect x="604" y="24" width="252" height="290" rx="10" fill="#ffffff" stroke="#cbd5e1" strokeWidth="1.5" />
                <rect x="604" y="24" width="252" height="36" rx="10" fill="#7c3aed" />
                <text x="618" y="47" fill="#ffffff" fontSize="12.5" fontWeight="700" fontFamily="sans-serif">3. {defenderName} · DPO</text>
                <text x="618" y="82" fill="#0f172a" fontSize="11.5" fontWeight="700" fontFamily="sans-serif">BYOK Key Management Console</text>
                <text x="618" y="102" fill="#475569" fontSize="10.5" fontFamily="sans-serif">• Receives Mei-Ling’s erasure alert</text>
                <text x="618" y="120" fill="#475569" fontSize="10.5" fontFamily="sans-serif">• Isolates keys per tenant (0 blast radius)</text>
                <text x="618" y="138" fill="#475569" fontSize="10.5" fontFamily="sans-serif">• Revokes kek-tenant-apac-01-v1</text>
                <rect x="618" y="156" width="224" height="64" rx="6" fill="#f5f3ff" stroke="#ddd6fe" />
                <text x="628" y="175" fill="#5b21b6" fontSize="10.5" fontWeight="700" fontFamily="sans-serif">Per-Tenant KEK Purge</text>
                <text x="628" y="192" fill="#6d28d9" fontSize="10" fontFamily="monospace">DELETE lab7:byok:kek:&lt;sid&gt;:apac</text>
                <text x="628" y="208" fill="#6d28d9" fontSize="10" fontFamily="sans-serif">Sibling EMEA &amp; AMER keys stay ACTIVE</text>
                <rect x="618" y="232" width="224" height="62" rx="6" fill="#f8fafc" stroke="#cbd5e1" />
                <text x="628" y="252" fill="#334155" fontSize="10.5" fontWeight="700" fontFamily="sans-serif">Mathematical Irreversibility</text>
                <text x="628" y="270" fill="#475569" fontSize="10" fontFamily="sans-serif">Wrapped DEKs remain in KV/DB,</text>
                <text x="628" y="284" fill="#475569" fontSize="10" fontFamily="sans-serif">permanently unrecoverable</text>

                {/* Connectors */}
                <line x1="276" y1="185" x2="312" y2="185" stroke="#2563eb" strokeWidth="2" markerEnd="url(#lab7-arrow-blue)" />
                <line x1="276" y1="264" x2="602" y2="112" stroke="#d97706" strokeWidth="1.8" strokeDasharray="4 3" markerEnd="url(#lab7-arrow-amber)" />
                <line x1="604" y1="264" x2="568" y2="264" stroke="#dc2626" strokeWidth="2" markerEnd="url(#lab7-arrow-crimson)" />
              </svg>
              <p style={{ fontSize: '12.5px', color: 'var(--text-secondary)', margin: 0 }}>
                <strong>Flow:</strong> Encrypt Mei-Ling’s KYC profile with a real per-session `AES-KW` + `AES-GCM` envelope, verify Devon’s authorized read succeeds (`200`), then have {resolvedUserName || 'you'} shred `tenant-apac-01`’s KEK and re-run Devon’s read to prove `410 CRYPTO_SHREDDED_KEY_REVOKED`.
              </p>
            </div>
          )}

          {activeTab === 'objective' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <svg
                viewBox="0 0 880 320"
                style={{
                  width: '100%',
                  height: 'auto',
                  display: 'block',
                  borderRadius: '8px',
                  border: '1px solid var(--border-subtle)',
                  backgroundColor: '#f8fafc'
                }}
                role="img"
                aria-label="Envelope Encryption and Crypto-Shredding Objective Diagram"
              >
                <rect x="24" y="24" width="404" height="272" rx="10" fill="#ffffff" stroke="#cbd5e1" strokeWidth="1.5" />
                <rect x="24" y="24" width="404" height="36" rx="10" fill="#0f172a" />
                <text x="40" y="47" fill="#ffffff" fontSize="12.5" fontWeight="700" fontFamily="sans-serif">Real WebCrypto Envelope Encryption</text>
                <text x="40" y="84" fill="#0f172a" fontSize="11.5" fontWeight="700" fontFamily="sans-serif">1. Edge DLP &amp; Tokenization</text>
                <text x="40" y="102" fill="#475569" fontSize="10.5" fontFamily="sans-serif">Raw PII is tokenized (SHA-256 prefix) before encryption; secrets fail 403.</text>
                <text x="40" y="134" fill="#0f172a" fontSize="11.5" fontWeight="700" fontFamily="sans-serif">2. Ephemeral 256-bit AES-GCM DEK + 96-bit IV</text>
                <text x="40" y="152" fill="#475569" fontSize="10.5" fontFamily="sans-serif">Every record gets a fresh DEK + CSPRNG IV authenticated with tenant AAD:</text>
                <text x="40" y="170" fill="#1d4ed8" fontSize="10.5" fontFamily="monospace">aad_text = "tenant-apac-01|rec-xxxx|1"</text>
                <text x="40" y="202" fill="#0f172a" fontSize="11.5" fontWeight="700" fontFamily="sans-serif">3. Per-Session 256-bit AES-KW KEK Wrapping</text>
                <text x="40" y="220" fill="#475569" fontSize="10.5" fontFamily="sans-serif">DEK is wrapped via crypto.subtle.wrapKey(&apos;raw&apos;, dek, kek, &apos;AES-KW&apos;).</text>
                <text x="40" y="238" fill="#475569" fontSize="10.5" fontFamily="sans-serif">Plaintext DEK &amp; raw PII are never persisted in the envelope.</text>

                <rect x="452" y="24" width="404" height="272" rx="10" fill="#ffffff" stroke="#cbd5e1" strokeWidth="1.5" />
                <rect x="452" y="24" width="404" height="36" rx="10" fill="#dc2626" />
                <text x="468" y="47" fill="#ffffff" fontSize="12.5" fontWeight="700" fontFamily="sans-serif">Cryptographic Verification &amp; Shredding Guarantees</text>
                <rect x="468" y="76" width="372" height="44" rx="6" fill="#ecfdf5" stroke="#a7f3d0" />
                <text x="480" y="95" fill="#065f46" fontSize="11" fontWeight="700" fontFamily="monospace">DECRYPTED (200)</text>
                <text x="480" y="111" fill="#047857" fontSize="10" fontFamily="sans-serif">Valid KEK unwraps DEK and AES-GCM verifies ciphertext + AAD.</text>

                <rect x="468" y="130" width="372" height="44" rx="6" fill="#fef2f2" stroke="#fecaca" />
                <text x="480" y="149" fill="#991b1b" fontSize="11" fontWeight="700" fontFamily="monospace">CRYPTO_SHREDDED_KEY_REVOKED (410)</text>
                <text x="480" y="165" fill="#b91c1c" fontSize="10" fontFamily="sans-serif">KEK deleted from KV; unwrapKey cannot recover the DEK.</text>

                <rect x="468" y="184" width="372" height="44" rx="6" fill="#fffbeb" stroke="#fde68a" />
                <text x="480" y="203" fill="#92400e" fontSize="11" fontWeight="700" fontFamily="monospace">TENANT_KEY_MISMATCH (403)</text>
                <text x="480" y="219" fill="#78350f" fontSize="10" fontFamily="sans-serif">Foreign tenant KEK fails AES-KW integrity unwrap.</text>

                <rect x="468" y="238" width="372" height="44" rx="6" fill="#fff1f2" stroke="#fecdd3" />
                <text x="480" y="257" fill="#9f1239" fontSize="11" fontWeight="700" fontFamily="monospace">INTEGRITY_CHECK_FAILED (422)</text>
                <text x="480" y="273" fill="#be123c" fontSize="10" fontFamily="sans-serif">Tampered ciphertext, IV, or AAD fails AES-GCM auth tag.</text>
              </svg>
              <p style={{ fontSize: '12.5px', color: 'var(--text-secondary)', margin: 0 }}>
                <strong>Objective:</strong> Prove that GDPR/PDPA data erasure can be achieved instantaneously and deterministically by destroying a single tenant’s KEK—without scanning or rewriting immutable backups—while enforcing zero cross-tenant blast radius.
              </p>
            </div>
          )}

          {activeTab === 'architecture' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <svg
                viewBox="0 0 880 300"
                style={{
                  width: '100%',
                  height: 'auto',
                  display: 'block',
                  borderRadius: '8px',
                  border: '1px solid var(--border-subtle)',
                  backgroundColor: '#f8fafc'
                }}
                role="img"
                aria-label="Lab 7 Public Architecture Diagram"
              >
                <rect x="24" y="34" width="190" height="232" rx="10" fill="#ffffff" stroke="#cbd5e1" strokeWidth="1.5" />
                <text x="38" y="60" fill="#0f172a" fontSize="12" fontWeight="700" fontFamily="sans-serif">Browser SPA</text>
                <text x="38" y="80" fill="#475569" fontSize="10.5" fontFamily="sans-serif">3-Seat Role Switcher</text>
                <text x="38" y="98" fill="#475569" fontSize="10.5" fontFamily="sans-serif">+ X-Ray Telemetry Drawer</text>
                <text x="38" y="128" fill="#2563eb" fontSize="10" fontFamily="monospace">WebCrypto Fallback</text>
                <text x="38" y="146" fill="#64748b" fontSize="10" fontFamily="sans-serif">AES-KW + AES-GCM</text>

                <rect x="252" y="34" width="190" height="232" rx="10" fill="#ffffff" stroke="#cbd5e1" strokeWidth="1.5" />
                <text x="266" y="60" fill="#0f172a" fontSize="12" fontWeight="700" fontFamily="sans-serif">Edge Router</text>
                <text x="266" y="80" fill="#475569" fontSize="10.5" fontFamily="sans-serif">Turnstile + Lease Gate</text>
                <text x="266" y="98" fill="#475569" fontSize="10.5" fontFamily="sans-serif">W3C traceparent</text>
                <text x="266" y="128" fill="#0f766e" fontSize="10" fontFamily="monospace">POST /api/data-byok/tokenize</text>
                <text x="266" y="146" fill="#64748b" fontSize="10" fontFamily="sans-serif">Origin-authenticated proxy</text>

                <rect x="480" y="34" width="190" height="232" rx="10" fill="#ffffff" stroke="#cbd5e1" strokeWidth="1.5" />
                <text x="494" y="60" fill="#0f172a" fontSize="12" fontWeight="700" fontFamily="sans-serif">Cloud Run API</text>
                <text x="494" y="80" fill="#475569" fontSize="10.5" fontFamily="sans-serif">Edge DLP + WebCrypto</text>
                <text x="494" y="108" fill="#1d4ed8" fontSize="10" fontFamily="monospace">provision_kek</text>
                <text x="494" y="124" fill="#1d4ed8" fontSize="10" fontFamily="monospace">tokenize / encrypt</text>
                <text x="494" y="140" fill="#1d4ed8" fontSize="10" fontFamily="monospace">decrypt / revoke_kek</text>
                <text x="494" y="168" fill="#64748b" fontSize="10" fontFamily="sans-serif">OTLP Traces &amp; Logs</text>

                <rect x="708" y="34" width="148" height="232" rx="10" fill="#ffffff" stroke="#cbd5e1" strokeWidth="1.5" />
                <text x="722" y="60" fill="#0f172a" fontSize="12" fontWeight="700" fontFamily="sans-serif">Firestore KV</text>
                <text x="722" y="80" fill="#475569" fontSize="10.5" fontFamily="sans-serif">1h Synchronous TTL</text>
                <text x="722" y="110" fill="#7c3aed" fontSize="10" fontFamily="monospace">lab7:byok:&lt;sid&gt;</text>
                <text x="722" y="126" fill="#64748b" fontSize="9.5" fontFamily="sans-serif">Envelope &amp; DLP state</text>
                <text x="722" y="154" fill="#dc2626" fontSize="10" fontFamily="monospace">lab7:byok:kek:</text>
                <text x="722" y="168" fill="#dc2626" fontSize="10" fontFamily="monospace">&lt;sid&gt;:&lt;tenant&gt;</text>
                <text x="722" y="184" fill="#64748b" fontSize="9.5" fontFamily="sans-serif">Deleted on revoke_kek</text>

                <line x1="214" y1="150" x2="250" y2="150" stroke="#475569" strokeWidth="2" />
                <line x1="442" y1="150" x2="478" y2="150" stroke="#475569" strokeWidth="2" />
                <line x1="670" y1="150" x2="706" y2="150" stroke="#475569" strokeWidth="2" />
              </svg>
              <p style={{ fontSize: '12.5px', color: 'var(--text-secondary)', margin: 0 }}>
                <strong>Architecture:</strong> Session-scoped `AES-KW` KEKs live in `lab7:byok:kek:&lt;session&gt;:&lt;tenant&gt;` (1h TTL) and are physically purged on `revoke_kek`, while encrypted `AES-GCM` envelopes remain in `lab7:byok:&lt;session&gt;`.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
