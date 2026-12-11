interface KVNamespace {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
  delete(key: string): Promise<void>;
}

function sanitizeSessionId(raw: string | null | undefined): string {
  if (!raw || typeof raw !== 'string') return 'demo-visitor';
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64);
  return cleaned || 'demo-visitor';
}

import {
  LAB7_DLP_RULES,
  type DataByokApiAction,
  type DecryptVerificationResult,
  type DlpEvaluationResult,
  type DlpFinding,
  type EncryptedEnvelopeRecord,
  type SharedKeyTrapResult,
  type TenantKeyState
} from '../../src/contracts/dataByokContract';

export interface DataByokEnv {
  STATE_KV?: KVNamespace;
  ENVIRONMENT?: string;
}

interface StoredByokSessionRecord {
  session_id: string;
  tenant_id: string;
  kek_id: string;
  kek_status: 'ACTIVE' | 'REVOKED';
  dlp_result?: Omit<DlpEvaluationResult, 'raw_payload'>;
  envelope?: EncryptedEnvelopeRecord | null;
  revoked_at?: string;
  updated_at: string;
}

// C6: Stored per-session synthetic KEK enables key-rotation and cryptographic-shredding demos;
// raw_b64 holds synthetic lab key material only (never store real tenant keys or visitor secrets).
interface StoredTenantKekRecord {
  session_id: string;
  tenant_id: string;
  key_id: string;
  key_version: number;
  algorithm: 'AES-KW';
  length: 256;
  raw_b64: string;
  created_at: string;
}

const BYOK_KV_TTL_SECONDS = 3600;
const MAX_PAYLOAD_BYTES = 64 * 1024;
const MAX_EPHEMERAL_ENTRIES = 256;
const EPHEMERAL_TTL_MS = BYOK_KV_TTL_SECONDS * 1000;
const ephemeralByokStore = new Map<
  string,
  { record: StoredByokSessionRecord; expiresAt: number }
>();
const ephemeralKekStore = new Map<
  string,
  { record: StoredTenantKekRecord; expiresAt: number }
>();

function getEphemeralByok(key: string): StoredByokSessionRecord | null {
  const entry = ephemeralByokStore.get(key);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    ephemeralByokStore.delete(key);
    return null;
  }
  return entry.record;
}

function setEphemeralByok(key: string, record: StoredByokSessionRecord): void {
  const now = Date.now();
  for (const [k, v] of ephemeralByokStore) {
    if (now > v.expiresAt) ephemeralByokStore.delete(k);
  }
  if (ephemeralByokStore.has(key)) ephemeralByokStore.delete(key);
  while (ephemeralByokStore.size >= MAX_EPHEMERAL_ENTRIES) {
    const oldest = ephemeralByokStore.keys().next().value;
    if (oldest === undefined) break;
    ephemeralByokStore.delete(oldest);
  }
  ephemeralByokStore.set(key, { record, expiresAt: now + EPHEMERAL_TTL_MS });
}

function getEphemeralKek(key: string): StoredTenantKekRecord | null {
  const entry = ephemeralKekStore.get(key);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    ephemeralKekStore.delete(key);
    return null;
  }
  return entry.record;
}

function setEphemeralKek(key: string, record: StoredTenantKekRecord): void {
  const now = Date.now();
  for (const [k, v] of ephemeralKekStore) {
    if (now > v.expiresAt) ephemeralKekStore.delete(k);
  }
  if (ephemeralKekStore.has(key)) ephemeralKekStore.delete(key);
  while (ephemeralKekStore.size >= MAX_EPHEMERAL_ENTRIES) {
    const oldest = ephemeralKekStore.keys().next().value;
    if (oldest === undefined) break;
    ephemeralKekStore.delete(oldest);
  }
  ephemeralKekStore.set(key, { record, expiresAt: now + EPHEMERAL_TTL_MS });
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store'
    }
  });
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function sha256Prefix8(value: string): Promise<string> {
  const encoded = new TextEncoder().encode(`0trust-lab7-salt:${value}`);
  const digest = await crypto.subtle.digest('SHA-256', toArrayBuffer(encoded));
  return toHex(new Uint8Array(digest)).slice(0, 8);
}

function maskPreview(raw: string): string {
  if (raw.length <= 6) return '***';
  return `${raw.slice(0, 3)}***${raw.slice(-3)}`;
}

function resolveTraceparent(request: Request): string {
  const incoming = request.headers.get('traceparent');
  if (incoming && /^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/i.test(incoming.trim())) {
    return incoming.trim();
  }
  const traceBytes = crypto.getRandomValues(new Uint8Array(16));
  const spanBytes = crypto.getRandomValues(new Uint8Array(8));
  return `00-${toHex(traceBytes)}-${toHex(spanBytes)}-01`;
}

function kekKvKey(sessionId: string, tenantId: string): string {
  return `lab7:byok:kek:${sessionId}:${tenantId}`;
}

async function loadTenantKekRecord(
  env: DataByokEnv,
  sessionId: string,
  tenantId: string
): Promise<StoredTenantKekRecord | null> {
  const key = kekKvKey(sessionId, tenantId);
  if (env.STATE_KV) {
    try {
      const raw = await env.STATE_KV.get(key);
      return raw ? (JSON.parse(raw) as StoredTenantKekRecord) : null;
    } catch {
      // Fall back to bounded isolate-scoped Map on KV read failure
    }
  }
  return getEphemeralKek(key);
}

async function saveTenantKekRecord(
  env: DataByokEnv,
  sessionId: string,
  tenantId: string,
  record: StoredTenantKekRecord
): Promise<'cloudflare-kv' | 'ephemeral-edge'> {
  const key = kekKvKey(sessionId, tenantId);
  if (env.STATE_KV) {
    try {
      await env.STATE_KV.put(key, JSON.stringify(record), {
        expirationTtl: BYOK_KV_TTL_SECONDS
      });
      return 'cloudflare-kv';
    } catch {
      setEphemeralKek(key, record);
      return 'ephemeral-edge';
    }
  }
  setEphemeralKek(key, record);
  return 'ephemeral-edge';
}

async function deleteTenantKekRecord(
  env: DataByokEnv,
  sessionId: string,
  tenantId: string
): Promise<void> {
  const key = kekKvKey(sessionId, tenantId);
  ephemeralKekStore.delete(key);
  if (env.STATE_KV) {
    try {
      await env.STATE_KV.delete(key);
    } catch {
      // Best-effort delete on KV failure
    }
  }
}

async function provisionOrLoadTenantKek(
  env: DataByokEnv,
  sessionId: string,
  tenantId: string,
  keyVersion = 1
): Promise<{
  record: StoredTenantKekRecord;
  cryptoKey: CryptoKey;
  storage: 'cloudflare-kv' | 'ephemeral-edge';
}> {
  const existing = await loadTenantKekRecord(env, sessionId, tenantId);
  if (existing) {
    const imported = await crypto.subtle.importKey(
      'raw',
      toArrayBuffer(fromBase64(existing.raw_b64)),
      { name: 'AES-KW', length: 256 },
      false,
      ['wrapKey', 'unwrapKey']
    );
    return {
      record: existing,
      cryptoKey: imported,
      storage: env.STATE_KV ? 'cloudflare-kv' : 'ephemeral-edge'
    };
  }

  const generated = await crypto.subtle.generateKey(
    { name: 'AES-KW', length: 256 },
    true,
    ['wrapKey', 'unwrapKey']
  );
  const rawBuf = await crypto.subtle.exportKey('raw', generated);
  const record: StoredTenantKekRecord = {
    session_id: sessionId,
    tenant_id: tenantId,
    key_id: `kek-${tenantId}-v${keyVersion}`,
    key_version: keyVersion,
    algorithm: 'AES-KW',
    length: 256,
    raw_b64: toBase64(new Uint8Array(rawBuf)),
    created_at: new Date().toISOString()
  };
  const storage = await saveTenantKekRecord(env, sessionId, tenantId, record);
  const nonExtractableKey = await crypto.subtle.importKey(
    'raw',
    rawBuf,
    { name: 'AES-KW', length: 256 },
    false,
    ['wrapKey', 'unwrapKey']
  );
  return { record, cryptoKey: nonExtractableKey, storage };
}

function toPublicTenantKeyState(
  record: StoredTenantKekRecord,
  status: 'ACTIVE' | 'REVOKED' = 'ACTIVE',
  revokedAt?: string
): TenantKeyState {
  return {
    tenant_id: record.tenant_id,
    key_id: record.key_id,
    key_version: record.key_version,
    algorithm: 'AES-KW',
    length: 256,
    extractable: false,
    status,
    created_at: record.created_at,
    ...(revokedAt ? { revoked_at: revokedAt } : {})
  };
}

async function loadByokSession(
  env: DataByokEnv,
  sessionId: string
): Promise<StoredByokSessionRecord | null> {
  const kvKey = `lab7:byok:${sessionId}`;
  if (env.STATE_KV) {
    try {
      const raw = await env.STATE_KV.get(kvKey);
      return raw ? (JSON.parse(raw) as StoredByokSessionRecord) : null;
    } catch {
      // Fall back to bounded isolate-scoped Map on KV read failure
    }
  }
  return getEphemeralByok(kvKey);
}

async function saveByokSession(
  env: DataByokEnv,
  sessionId: string,
  record: StoredByokSessionRecord
): Promise<'cloudflare-kv' | 'ephemeral-edge'> {
  const kvKey = `lab7:byok:${sessionId}`;
  if (env.STATE_KV) {
    try {
      await env.STATE_KV.put(kvKey, JSON.stringify(record), {
        expirationTtl: BYOK_KV_TTL_SECONDS
      });
      return 'cloudflare-kv';
    } catch {
      setEphemeralByok(kvKey, record);
      return 'ephemeral-edge';
    }
  }
  setEphemeralByok(kvKey, record);
  return 'ephemeral-edge';
}

export async function onRequestPost(context: {
  request: Request;
  env: DataByokEnv;
}): Promise<Response> {
  const rawText = await context.request.text();
  if (rawText.length > MAX_PAYLOAD_BYTES) {
    return jsonResponse(
      {
        status: 'PAYLOAD_TOO_LARGE',
        http_status: 413,
        error_code: 'PAYLOAD_TOO_LARGE',
        message: 'Payload exceeds 64KB Edge DLP limit.'
      },
      413
    );
  }

  let body: {
    action?: DataByokApiAction;
    sessionId?: string;
    tenant_id?: string;
    decrypt_tenant_id?: string;
    correlation_id?: string;
    raw_payload?: Record<string, string>;
    sanitized_payload?: Record<string, string>;
    dlp_findings?: DlpFinding[];
    store_ciphertext?: boolean;
    envelope?: EncryptedEnvelopeRecord;
  } = {};

  if (rawText.trim()) {
    try {
      body = JSON.parse(rawText) as typeof body;
    } catch {
      return jsonResponse(
        {
          status: 'INVALID_JSON',
          http_status: 400,
          error_code: 'INVALID_JSON',
          message: 'Request body must be valid JSON.'
        },
        400
      );
    }
  }

  const sessionId = sanitizeSessionId(
    context.request.headers.get('X-Session-Id') || body.sessionId
  );
  const traceparent = resolveTraceparent(context.request);
  const traceParts = traceparent.split('-');
  const correlationId =
    typeof body.correlation_id === 'string' && body.correlation_id.trim()
      ? body.correlation_id.trim().slice(0, 64)
      : `corr-lab7-${(traceParts[1] || '000000000000').slice(0, 12)}`;
  const tenantId =
    typeof body.tenant_id === 'string' && body.tenant_id.trim()
      ? body.tenant_id.trim().slice(0, 64)
      : 'tenant-apac-01';
  const kekId = `kek-${tenantId}-v1`;
  const action: DataByokApiAction = body.action || 'tokenize';
  const nowIso = new Date().toISOString();

  // Action 0: Provision (or load) per-session 256-bit AES-KW Tenant KEK
  if (action === 'provision_kek') {
    const existingSession = await loadByokSession(context.env, sessionId);
    if (existingSession?.kek_status === 'REVOKED' && existingSession.tenant_id === tenantId) {
      return jsonResponse(
        {
          status: 'CRYPTO_SHREDDED_KEY_REVOKED',
          http_status: 403,
          error_code: 'CRYPTO_SHREDDED_KEY_REVOKED',
          tenant_key: {
            tenant_id: tenantId,
            key_id: kekId,
            key_version: 1,
            algorithm: 'AES-KW',
            length: 256,
            extractable: false,
            status: 'REVOKED',
            created_at: existingSession.updated_at,
            revoked_at: existingSession.revoked_at
          } satisfies TenantKeyState,
          correlation_id: correlationId,
          traceparent
        },
        403
      );
    }

    const { record, storage } = await provisionOrLoadTenantKek(context.env, sessionId, tenantId, 1);
    return jsonResponse(
      {
        status: 'KEK_ACTIVE',
        http_status: 200,
        tenant_key: toPublicTenantKeyState(record, 'ACTIVE'),
        storage,
        kv_ttl_seconds: BYOK_KV_TTL_SECONDS,
        correlation_id: correlationId,
        traceparent
      },
      200
    );
  }

  // Action 4: Shared Global KEK Blast-Radius Trap -> HTTP 409
  if (action === 'revoke_shared_kek_trap') {
    const trapPayload: SharedKeyTrapResult = {
      status: 'SHARED_KEY_BLAST_RADIUS_BLOCKED',
      http_status: 409,
      error_code: 'SHARED_KEK_COLLATERAL_BLAST_RADIUS',
      target_tenant: tenantId,
      collateral_tenants_affected: ['tenant-emea-99', 'tenant-amer-42'],
      collateral_records_at_risk: 14820,
      invariant: 'BYOK_PER_TENANT_KEK_ISOLATION',
      message:
        'Blast-Radius Trap Triggered: Revoking a Shared Global KEK to erase one customer destroys data for 2 innocent sibling tenants (tenant-emea-99, tenant-amer-42). Enforce per-tenant AES-KW-256 KEK isolation with tenant-bound AAD.',
      correlation_id: correlationId,
      traceparent,
      triggered_at: nowIso
    };
    return jsonResponse(trapPayload, 409);
  }

  // Action 3: Compliant Per-Tenant BYOK KEK Revocation (Real Crypto-Shredding: delete KEK material)
  if (action === 'revoke_kek') {
    const existing = await loadByokSession(context.env, sessionId);
    await deleteTenantKekRecord(context.env, sessionId, tenantId);
    const updated: StoredByokSessionRecord = {
      session_id: sessionId,
      tenant_id: tenantId,
      kek_id: kekId,
      kek_status: 'REVOKED',
      dlp_result: existing?.dlp_result,
      envelope: existing?.envelope ?? null,
      revoked_at: nowIso,
      updated_at: nowIso
    };
    const storage = await saveByokSession(context.env, sessionId, updated);
    return jsonResponse(
      {
        status: 'KEK_REVOKED',
        http_status: 200,
        tenant_id: tenantId,
        key_id: kekId,
        sibling_tenants_impacted: 0,
        sibling_tenants: [
          { tenant_id: 'tenant-emea-99', status: 'ACTIVE' },
          { tenant_id: 'tenant-amer-42', status: 'ACTIVE' }
        ],
        storage,
        kv_ttl_seconds: BYOK_KV_TTL_SECONDS,
        correlation_id: correlationId,
        traceparent,
        revoked_at: nowIso
      },
      200
    );
  }

  // Action 5: Real WebCrypto Envelope Encryption (AES-GCM 256 DEK + AES-KW 256 KEK wrapKey)
  if (action === 'encrypt') {
    const existing = await loadByokSession(context.env, sessionId);
    if (existing?.kek_status === 'REVOKED' && existing.tenant_id === tenantId) {
      return jsonResponse(
        {
          status: 'CRYPTO_SHREDDED_KEY_REVOKED',
          http_status: 403,
          error_code: 'CRYPTO_SHREDDED_KEY_REVOKED',
          message: `Tenant KEK ${kekId} has been revoked. Active Tenant KEK required to encrypt.`,
          correlation_id: correlationId,
          traceparent
        },
        403
      );
    }

    const payloadToEncrypt =
      body.sanitized_payload && typeof body.sanitized_payload === 'object'
        ? body.sanitized_payload
        : existing?.dlp_result?.sanitized_payload;

    if (!payloadToEncrypt || typeof payloadToEncrypt !== 'object') {
      return jsonResponse(
        {
          status: 'MISSING_PAYLOAD',
          http_status: 400,
          error_code: 'MISSING_PAYLOAD',
          message: 'sanitized_payload is required for encrypt.'
        },
        400
      );
    }

    const { record: kekRecord, cryptoKey: kekKey } = await provisionOrLoadTenantKek(
      context.env,
      sessionId,
      tenantId,
      1
    );

    const recordSuffix = toHex(crypto.getRandomValues(new Uint8Array(4)));
    const recordId = `rec-${recordSuffix}`;
    const aadText = `${kekRecord.tenant_id}|${recordId}|${kekRecord.key_version}`;
    const aadBytes = new TextEncoder().encode(aadText);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plaintextBytes = new TextEncoder().encode(JSON.stringify(payloadToEncrypt));

    const dek = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );

    const ciphertextBuf = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(aadBytes)
      },
      dek,
      toArrayBuffer(plaintextBytes)
    );

    const wrappedDekBuf = await crypto.subtle.wrapKey('raw', dek, kekKey, 'AES-KW');

    const envelope: EncryptedEnvelopeRecord = {
      record_id: recordId,
      tenant_id: kekRecord.tenant_id,
      key_id: kekRecord.key_id,
      key_version: kekRecord.key_version,
      dek_algorithm: 'AES-GCM',
      dek_length: 256,
      kek_algorithm: 'AES-KW',
      iv_b64: toBase64(iv),
      wrapped_dek_b64: toBase64(new Uint8Array(wrappedDekBuf)),
      ciphertext_b64: toBase64(new Uint8Array(ciphertextBuf)),
      aad_b64: toBase64(aadBytes),
      aad_text: aadText,
      dlp_findings: Array.isArray(body.dlp_findings)
        ? body.dlp_findings
        : existing?.dlp_result?.findings || [],
      encrypted_at: nowIso,
      correlation_id: correlationId,
      traceparent
    };

    const updated: StoredByokSessionRecord = {
      session_id: sessionId,
      tenant_id: kekRecord.tenant_id,
      kek_id: kekRecord.key_id,
      kek_status: 'ACTIVE',
      dlp_result: existing?.dlp_result,
      envelope,
      updated_at: nowIso
    };
    const storage = await saveByokSession(context.env, sessionId, updated);

    return jsonResponse(
      {
        status: 'ENVELOPE_ENCRYPTED',
        http_status: 200,
        record_id: envelope.record_id,
        tenant_id: envelope.tenant_id,
        key_id: envelope.key_id,
        tenant_key: toPublicTenantKeyState(kekRecord, 'ACTIVE'),
        envelope,
        storage,
        kv_ttl_seconds: BYOK_KV_TTL_SECONDS,
        correlation_id: correlationId,
        traceparent,
        encrypted_at: nowIso
      },
      200
    );
  }

  // Action 6: Real WebCrypto Envelope Decryption & Cryptographic Verification
  if (action === 'decrypt') {
    const existing = await loadByokSession(context.env, sessionId);
    const envelope = body.envelope && typeof body.envelope === 'object' ? body.envelope : existing?.envelope;

    if (!envelope) {
      return jsonResponse(
        {
          ok: false,
          status: 'MISSING_ENVELOPE',
          http_status: 400,
          error_code: 'MISSING_ENVELOPE',
          message: 'No encrypted envelope found for this session.',
          correlation_id: correlationId,
          traceparent,
          verified_at: nowIso
        },
        400
      );
    }

    const decryptTenantId =
      typeof body.decrypt_tenant_id === 'string' && body.decrypt_tenant_id.trim()
        ? body.decrypt_tenant_id.trim().slice(0, 64)
        : envelope.tenant_id;

    // Cross-tenant unwrap attempt: use foreign tenant's KEK
    if (decryptTenantId !== envelope.tenant_id) {
      const { cryptoKey: foreignKek } = await provisionOrLoadTenantKek(
        context.env,
        sessionId,
        decryptTenantId,
        1
      );
      try {
        await crypto.subtle.unwrapKey(
          'raw',
          toArrayBuffer(fromBase64(envelope.wrapped_dek_b64)),
          foreignKek,
          'AES-KW',
          { name: 'AES-GCM', length: 256 },
          false,
          ['decrypt']
        );
      } catch (err) {
        const result: DecryptVerificationResult = {
          ok: false,
          status: 'TENANT_KEY_MISMATCH',
          error_code: 'TENANT_KEY_MISMATCH',
          error_detail: `WebCrypto AES-KW unwrapKey failed with foreign KEK (${decryptTenantId}): ${err instanceof Error ? err.name : 'OperationError'}`,
          correlation_id: correlationId,
          traceparent,
          verified_at: nowIso
        };
        return jsonResponse({ ...result, http_status: 403 }, 403);
      }
      const mismatchResult: DecryptVerificationResult = {
        ok: false,
        status: 'TENANT_KEY_MISMATCH',
        error_code: 'TENANT_KEY_MISMATCH',
        error_detail: `Tenant mismatch: envelope belongs to ${envelope.tenant_id}, not ${decryptTenantId}.`,
        correlation_id: correlationId,
        traceparent,
        verified_at: nowIso
      };
      return jsonResponse({ ...mismatchResult, http_status: 403 }, 403);
    }

    // Load active KEK from session-scoped KV; if deleted/revoked, fail closed with 410
    const kekRecord = await loadTenantKekRecord(context.env, sessionId, envelope.tenant_id);
    if (!kekRecord || (existing?.kek_status === 'REVOKED' && existing.tenant_id === envelope.tenant_id)) {
      const revokedResult: DecryptVerificationResult = {
        ok: false,
        status: 'CRYPTO_SHREDDED_KEY_REVOKED',
        error_code: 'CRYPTO_SHREDDED_KEY_REVOKED',
        error_detail: `Tenant KEK ${envelope.key_id} has been permanently destroyed. Wrapped DEK cannot be unwrapped.`,
        correlation_id: correlationId,
        traceparent,
        verified_at: nowIso
      };
      return jsonResponse({ ...revokedResult, http_status: 410 }, 410);
    }

    try {
      const activeKek = await crypto.subtle.importKey(
        'raw',
        toArrayBuffer(fromBase64(kekRecord.raw_b64)),
        { name: 'AES-KW', length: 256 },
        false,
        ['unwrapKey']
      );

      const unwrappedDek = await crypto.subtle.unwrapKey(
        'raw',
        toArrayBuffer(fromBase64(envelope.wrapped_dek_b64)),
        activeKek,
        'AES-KW',
        { name: 'AES-GCM', length: 256 },
        false,
        ['decrypt']
      );

      const decryptedBuf = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: toArrayBuffer(fromBase64(envelope.iv_b64)),
          additionalData: toArrayBuffer(fromBase64(envelope.aad_b64))
        },
        unwrappedDek,
        toArrayBuffer(fromBase64(envelope.ciphertext_b64))
      );

      const decryptedPayload = JSON.parse(new TextDecoder().decode(decryptedBuf)) as Record<string, string>;
      const successResult: DecryptVerificationResult = {
        ok: true,
        status: 'DECRYPTED',
        decrypted_payload: decryptedPayload,
        correlation_id: correlationId,
        traceparent,
        verified_at: nowIso
      };
      return jsonResponse({ ...successResult, http_status: 200 }, 200);
    } catch (err) {
      const tamperResult: DecryptVerificationResult = {
        ok: false,
        status: 'INTEGRITY_CHECK_FAILED',
        error_code: 'INTEGRITY_CHECK_FAILED',
        error_detail: `WebCrypto AES-GCM authentication tag / AAD check failed (${err instanceof Error ? err.name : 'OperationError'}).`,
        correlation_id: correlationId,
        traceparent,
        verified_at: nowIso
      };
      return jsonResponse({ ...tamperResult, http_status: 422 }, 422);
    }
  }

  // Action 2: Persist Encrypted WebCrypto Envelope to STATE_KV (1h TTL)
  if (action === 'store_envelope') {
    if (!body.envelope || typeof body.envelope !== 'object') {
      return jsonResponse(
        {
          status: 'MISSING_ENVELOPE',
          http_status: 400,
          error_code: 'MISSING_ENVELOPE',
          message: 'Encrypted envelope record is required for store_envelope.'
        },
        400
      );
    }

    const existing = await loadByokSession(context.env, sessionId);
    if (existing?.kek_status === 'REVOKED') {
      return jsonResponse(
        {
          status: 'CRYPTO_SHREDDED_KEY_REVOKED',
          http_status: 403,
          error_code: 'CRYPTO_SHREDDED_KEY_REVOKED',
          message: `Tenant KEK ${kekId} has been revoked. Active Tenant KEK required to persist envelope.`,
          correlation_id: correlationId,
          traceparent
        },
        403
      );
    }

    const updated: StoredByokSessionRecord = {
      session_id: sessionId,
      tenant_id: body.envelope.tenant_id || tenantId,
      kek_id: body.envelope.key_id || kekId,
      kek_status: 'ACTIVE',
      dlp_result: existing?.dlp_result,
      envelope: body.envelope,
      updated_at: nowIso
    };
    const storage = await saveByokSession(context.env, sessionId, updated);

    return jsonResponse(
      {
        status: 'ENVELOPE_STORED',
        http_status: 200,
        record_id: body.envelope.record_id,
        tenant_id: updated.tenant_id,
        key_id: updated.kek_id,
        envelope: body.envelope,
        storage,
        kv_ttl_seconds: BYOK_KV_TTL_SECONDS,
        correlation_id: correlationId,
        traceparent,
        stored_at: nowIso
      },
      200
    );
  }

  // Action 1 (default): Edge DLP Classification & Deterministic SHA-256 Tokenization
  const rawPayload =
    body.raw_payload && typeof body.raw_payload === 'object' ? body.raw_payload : {};
  const findings: DlpFinding[] = [];
  const sanitizedPayload: Record<string, string> = {};
  let blockedReason: string | undefined;

  for (const [fieldPath, rawVal] of Object.entries(rawPayload)) {
    let currentValue = typeof rawVal === 'string' ? rawVal : String(rawVal ?? '');

    for (const rule of LAB7_DLP_RULES) {
      const regex = new RegExp(rule.patternSource, rule.flags || 'g');
      const matches = Array.from(currentValue.matchAll(regex));

      if (matches.length === 0) continue;

      if (rule.action === 'BLOCK') {
        for (const m of matches) {
          const matchedText = m[0];
          findings.push({
            rule_id: rule.id,
            rule_name: rule.name,
            classification: rule.classification,
            action: 'BLOCK',
            field_path: fieldPath,
            original_preview: maskPreview(matchedText),
            replacement: '[BLOCKED_AT_EDGE_DLP]'
          });
        }
        blockedReason = `${rule.id} (${rule.name}) triggered on field "${fieldPath}": raw secret/credential material is never tokenized or forwarded.`;
        currentValue = '[BLOCKED_AT_EDGE_DLP]';
      } else {
        for (const m of matches) {
          const matchedText = m[0];
          const hash8 = await sha256Prefix8(`${rule.id}:${matchedText}`);
          const token = `${rule.tokenPrefix || 'tok_'}${hash8}`;
          currentValue = currentValue.replace(matchedText, token);
          findings.push({
            rule_id: rule.id,
            rule_name: rule.name,
            classification: rule.classification,
            action: rule.action,
            field_path: fieldPath,
            original_preview: maskPreview(matchedText),
            replacement: token
          });
        }
      }
    }

    sanitizedPayload[fieldPath] = currentValue;
  }

  // C6: Echoes only the caller-submitted payload back to the same caller in the 403 response;
  // raw_payload is omitted from StoredByokSessionRecord and never persisted to KV.
  if (blockedReason) {
    return jsonResponse(
      {
        status: 'BLOCK',
        http_status: 403,
        error_code: 'DLP_SECRET_BLOCKED',
        blocked_reason: blockedReason,
        findings,
        raw_payload: rawPayload,
        sanitized_payload: sanitizedPayload,
        correlation_id: correlationId,
        traceparent,
        evaluated_at: nowIso
      },
      403
    );
  }

  const recordToStore: StoredByokSessionRecord = {
    session_id: sessionId,
    tenant_id: tenantId,
    kek_id: kekId,
    kek_status: 'ACTIVE',
    dlp_result: {
      correlation_id: correlationId,
      traceparent,
      status: 'PASS',
      http_status: 200,
      findings,
      sanitized_payload: sanitizedPayload,
      evaluated_at: nowIso
    },
    envelope: body.envelope ?? null,
    updated_at: nowIso
  };

  const storage = await saveByokSession(context.env, sessionId, recordToStore);

  return jsonResponse(
    {
      status: 'PASS',
      http_status: 200,
      findings,
      raw_payload: rawPayload,
      sanitized_payload: sanitizedPayload,
      storage,
      kv_ttl_seconds: BYOK_KV_TTL_SECONDS,
      correlation_id: correlationId,
      traceparent,
      evaluated_at: nowIso
    },
    200
  );
}
