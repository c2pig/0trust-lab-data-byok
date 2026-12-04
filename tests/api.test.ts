import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { onRequestPost } from '../functions/api/data-byok/tokenize.ts';
import { MemoryKvAdapter } from '../server/kvAdapter.ts';

function makeRequest(body: unknown, sessionId = 'api-test-session'): Request {
  return new Request('https://lab.0trust.dev/api/data-byok/tokenize', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Session-Id': sessionId
    },
    body: typeof body === 'string' ? body : JSON.stringify(body)
  });
}

describe('Lab 7 API (functions/api/data-byok/tokenize.ts) with MemoryKvAdapter', () => {
  it('tokenizes PII fields and masks sensitive values without returning raw PII', async () => {
    const kv = new MemoryKvAdapter({ labSlug: 'data-byok' });
    const res = await onRequestPost({
      request: makeRequest({
        action: 'tokenize',
        tenant_id: 'tenant-apac-01',
        raw_payload: {
          email: 'alice@example.com',
          ssn: '123-45-6789',
          mykad: '900101-14-5678'
        }
      }),
      env: { STATE_KV: kv }
    });

    assert.equal(res.status, 200);
    const data = (await res.json()) as {
      status: string;
      sanitized_payload: Record<string, string>;
      findings: Array<{ rule_id: string }>;
    };
    assert.equal(data.status, 'PASS');
    assert.ok(data.findings.length >= 2);
    assert.notEqual(data.sanitized_payload.ssn, '123-45-6789');
    assert.notEqual(data.sanitized_payload.mykad, '900101-14-5678');
  });

  it('blocks secrets (API keys / private keys) with 422 SECRET_POLICY_BLOCKED', async () => {
    const kv = new MemoryKvAdapter({ labSlug: 'data-byok' });
    const res = await onRequestPost({
      request: makeRequest({
        action: 'tokenize',
        tenant_id: 'tenant-apac-01',
        raw_payload: {
          aws_key: 'AKIAIOSFODNN7EXAMPLE'
        }
      }),
      env: { STATE_KV: kv }
    });

    assert.equal(res.status, 403);
    const data = (await res.json()) as { error_code: string };
    assert.equal(data.error_code, 'DLP_SECRET_BLOCKED');
  });

  it('persists multiple encrypted envelopes and enforces crypto-shredding on revoke_kek', async () => {
    const kv = new MemoryKvAdapter({ labSlug: 'data-byok' });
    const sessionId = 'sess-multi-record';

    for (const idx of [1, 2]) {
      const storeRes = await onRequestPost({
        request: makeRequest(
          {
            action: 'store_envelope',
            tenant_id: 'tenant-apac-01',
            envelope: {
              envelope_id: `env-${idx}`,
              tenant_id: 'tenant-apac-01',
              kek_id: 'kek-tenant-apac-01-v1',
              wrapped_dek_b64: 'd3JhcHBlZC1kZWs=',
              iv_b64: 'aXYtMTIzNDU2Nzg=',
              ciphertext_b64: `Y2lwaGVydGV4dC0ke2lkeH0=`,
              aad: 'tenant=tenant-apac-01',
              algorithm: 'AES-GCM-256 + AES-KW-256',
              created_at: new Date().toISOString()
            }
          },
          sessionId
        ),
        env: { STATE_KV: kv }
      });
      assert.equal(storeRes.status, 200);
    }

    const revokeRes = await onRequestPost({
      request: makeRequest({ action: 'revoke_kek', tenant_id: 'tenant-apac-01' }, sessionId),
      env: { STATE_KV: kv }
    });
    assert.equal(revokeRes.status, 200);
    const revokeData = (await revokeRes.json()) as { status: string; sibling_tenants_impacted: number };
    assert.equal(revokeData.status, 'KEK_REVOKED');
    assert.equal(revokeData.sibling_tenants_impacted, 0);

    const postRevokeRes = await onRequestPost({
      request: makeRequest(
        {
          action: 'store_envelope',
          tenant_id: 'tenant-apac-01',
          envelope: {
            envelope_id: 'env-3',
            tenant_id: 'tenant-apac-01',
            kek_id: 'kek-tenant-apac-01-v1',
            wrapped_dek_b64: 'd3JhcHBlZC1kZWs=',
            iv_b64: 'aXYtMTIzNDU2Nzg=',
            ciphertext_b64: 'Y2lwaGVydGV4dC0z',
            aad: 'tenant=tenant-apac-01',
            algorithm: 'AES-GCM-256 + AES-KW-256',
            created_at: new Date().toISOString()
          }
        },
        sessionId
      ),
      env: { STATE_KV: kv }
    });
    assert.equal(postRevokeRes.status, 403);
    const postRevokeData = (await postRevokeRes.json()) as { error_code: string };
    assert.equal(postRevokeData.error_code, 'CRYPTO_SHREDDED_KEY_REVOKED');
  });

  it('isolates KEK revocation state per session', async () => {
    const kv = new MemoryKvAdapter({ labSlug: 'data-byok' });

    const revokeA = await onRequestPost({
      request: makeRequest({ action: 'revoke_kek', tenant_id: 'tenant-apac-01' }, 'session-A'),
      env: { STATE_KV: kv }
    });
    assert.equal(revokeA.status, 200);

    const storeB = await onRequestPost({
      request: makeRequest(
        {
          action: 'store_envelope',
          tenant_id: 'tenant-apac-01',
          envelope: {
            envelope_id: 'env-b1',
            tenant_id: 'tenant-apac-01',
            kek_id: 'kek-tenant-apac-01-v1',
            wrapped_dek_b64: 'd3JhcHBlZC1kZWs=',
            iv_b64: 'aXYtMTIzNDU2Nzg=',
            ciphertext_b64: 'Y2lwaGVydGV4dC1iMQ==',
            aad: 'tenant=tenant-apac-01',
            algorithm: 'AES-GCM-256 + AES-KW-256',
            created_at: new Date().toISOString()
          }
        },
        'session-B'
      ),
      env: { STATE_KV: kv }
    });
    assert.equal(storeB.status, 200);
  });

  it('rejects negative/invalid requests (400 INVALID_JSON, 400 MISSING_ENVELOPE, 409 trap, 413 payload)', async () => {
    const kv = new MemoryKvAdapter({ labSlug: 'data-byok' });

    const badJson = await onRequestPost({
      request: makeRequest('{invalid-json'),
      env: { STATE_KV: kv }
    });
    assert.equal(badJson.status, 400);

    const missingEnv = await onRequestPost({
      request: makeRequest({ action: 'store_envelope', tenant_id: 'tenant-apac-01' }),
      env: { STATE_KV: kv }
    });
    assert.equal(missingEnv.status, 400);
    const missingEnvData = (await missingEnv.json()) as { error_code: string };
    assert.equal(missingEnvData.error_code, 'MISSING_ENVELOPE');

    const trapRes = await onRequestPost({
      request: makeRequest({ action: 'revoke_shared_kek_trap', tenant_id: 'tenant-apac-01' }),
      env: { STATE_KV: kv }
    });
    assert.equal(trapRes.status, 409);
    const trapData = (await trapRes.json()) as { error_code: string };
    assert.equal(trapData.error_code, 'SHARED_KEK_COLLATERAL_BLAST_RADIUS');

    const tooLarge = await onRequestPost({
      request: makeRequest({ action: 'tokenize', raw_payload: { blob: 'x'.repeat(66 * 1024) } }),
      env: { STATE_KV: kv }
    });
    assert.equal(tooLarge.status, 413);
  });

  it('proves real WebCrypto AES-KW + AES-GCM round-trip, tampering, cross-tenant mismatch, and KEK deletion on revoke', async () => {
    const kv = new MemoryKvAdapter({ labSlug: 'data-byok' });
    const sessionId = 'sess-real-webcrypto';
    const tenantId = 'tenant-apac-01';

    // 1. Provision real 256-bit AES-KW KEK in session-scoped KV
    const provRes = await onRequestPost({
      request: makeRequest({ action: 'provision_kek', tenant_id: tenantId }, sessionId),
      env: { STATE_KV: kv }
    });
    assert.equal(provRes.status, 200);
    const provData = (await provRes.json()) as {
      status: string;
      tenant_key: { algorithm: string; length: number; key_id: string; status: string };
    };
    assert.equal(provData.status, 'KEK_ACTIVE');
    assert.equal(provData.tenant_key.algorithm, 'AES-KW');
    assert.equal(provData.tenant_key.length, 256);

    const storedKekBefore = await kv.get(`lab7:byok:kek:${sessionId}:${tenantId}`);
    assert.ok(storedKekBefore, 'KEK material should be persisted in session-scoped KV while active');

    // 2. Tokenize + Encrypt with real AES-GCM 256 DEK wrapped by AES-KW KEK
    const tokRes = await onRequestPost({
      request: makeRequest(
        {
          action: 'tokenize',
          tenant_id: tenantId,
          raw_payload: {
            customer_name: 'Mei-Ling Tan',
            tax_ssn: '123-45-6789'
          }
        },
        sessionId
      ),
      env: { STATE_KV: kv }
    });
    assert.equal(tokRes.status, 200);
    const tokData = (await tokRes.json()) as {
      sanitized_payload: Record<string, string>;
      findings: unknown[];
    };

    const encRes = await onRequestPost({
      request: makeRequest(
        {
          action: 'encrypt',
          tenant_id: tenantId,
          sanitized_payload: tokData.sanitized_payload,
          dlp_findings: tokData.findings
        },
        sessionId
      ),
      env: { STATE_KV: kv }
    });
    assert.equal(encRes.status, 200);
    const encData = (await encRes.json()) as {
      status: string;
      envelope: {
        record_id: string;
        tenant_id: string;
        key_id: string;
        iv_b64: string;
        wrapped_dek_b64: string;
        ciphertext_b64: string;
        aad_b64: string;
        aad_text: string;
      };
    };
    assert.equal(encData.status, 'ENVELOPE_ENCRYPTED');
    assert.ok(encData.envelope.iv_b64.length > 0);
    assert.ok(encData.envelope.wrapped_dek_b64.length > 0);
    assert.ok(encData.envelope.ciphertext_b64.length > 0);
    assert.ok(encData.envelope.aad_b64.length > 0);
    assert.equal(
      Buffer.from(encData.envelope.ciphertext_b64, 'base64').toString('utf8').includes('Mei-Ling Tan'),
      false
    );

    // 3. Round-trip decrypt succeeds
    const decRes = await onRequestPost({
      request: makeRequest(
        {
          action: 'decrypt',
          tenant_id: tenantId,
          envelope: encData.envelope
        },
        sessionId
      ),
      env: { STATE_KV: kv }
    });
    assert.equal(decRes.status, 200);
    const decData = (await decRes.json()) as {
      ok: boolean;
      status: string;
      decrypted_payload: Record<string, string>;
    };
    assert.equal(decData.ok, true);
    assert.equal(decData.status, 'DECRYPTED');
    assert.deepEqual(decData.decrypted_payload, tokData.sanitized_payload);

    // 4. Tampering with ciphertext fails with INTEGRITY_CHECK_FAILED (422)
    const ctBytes = Buffer.from(encData.envelope.ciphertext_b64, 'base64');
    ctBytes[0] = ctBytes[0] ^ 0xff;
    const tamperCtRes = await onRequestPost({
      request: makeRequest(
        {
          action: 'decrypt',
          tenant_id: tenantId,
          envelope: { ...encData.envelope, ciphertext_b64: ctBytes.toString('base64') }
        },
        sessionId
      ),
      env: { STATE_KV: kv }
    });
    assert.equal(tamperCtRes.status, 422);
    const tamperCtData = (await tamperCtRes.json()) as { status: string; error_code: string };
    assert.equal(tamperCtData.status, 'INTEGRITY_CHECK_FAILED');

    // 5. Tampering with AAD fails with INTEGRITY_CHECK_FAILED (422)
    const aadBytes = Buffer.from(encData.envelope.aad_b64, 'base64');
    aadBytes[0] = aadBytes[0] ^ 0xff;
    const tamperAadRes = await onRequestPost({
      request: makeRequest(
        {
          action: 'decrypt',
          tenant_id: tenantId,
          envelope: { ...encData.envelope, aad_b64: aadBytes.toString('base64') }
        },
        sessionId
      ),
      env: { STATE_KV: kv }
    });
    assert.equal(tamperAadRes.status, 422);
    const tamperAadData = (await tamperAadRes.json()) as { status: string; error_code: string };
    assert.equal(tamperAadData.status, 'INTEGRITY_CHECK_FAILED');

    // 6. Cross-tenant key unwrap fails with TENANT_KEY_MISMATCH (403)
    const crossTenantRes = await onRequestPost({
      request: makeRequest(
        {
          action: 'decrypt',
          tenant_id: tenantId,
          decrypt_tenant_id: 'tenant-emea-99',
          envelope: encData.envelope
        },
        sessionId
      ),
      env: { STATE_KV: kv }
    });
    assert.equal(crossTenantRes.status, 403);
    const crossTenantData = (await crossTenantRes.json()) as { status: string; error_code: string };
    assert.equal(crossTenantData.status, 'TENANT_KEY_MISMATCH');

    // 7. Revoking KEK physically deletes KEK material and causes decrypt to fail with CRYPTO_SHREDDED_KEY_REVOKED (410)
    const revokeRes = await onRequestPost({
      request: makeRequest({ action: 'revoke_kek', tenant_id: tenantId }, sessionId),
      env: { STATE_KV: kv }
    });
    assert.equal(revokeRes.status, 200);

    const storedKekAfter = await kv.get(`lab7:byok:kek:${sessionId}:${tenantId}`);
    assert.equal(storedKekAfter, null, 'KEK material must be deleted from KV on revoke_kek');

    const postRevokeDecRes = await onRequestPost({
      request: makeRequest(
        {
          action: 'decrypt',
          tenant_id: tenantId
        },
        sessionId
      ),
      env: { STATE_KV: kv }
    });
    assert.equal(postRevokeDecRes.status, 410);
    const postRevokeDecData = (await postRevokeDecRes.json()) as {
      ok: boolean;
      status: string;
      error_code: string;
    };
    assert.equal(postRevokeDecData.ok, false);
    assert.equal(postRevokeDecData.status, 'CRYPTO_SHREDDED_KEY_REVOKED');
  });
});
