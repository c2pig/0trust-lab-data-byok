import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  buildOtlpLogPayload,
  buildOtlpTracePayload,
  redactSensitiveStrings,
  sanitizeErrorMessage
} from '../functions/api/_telemetry';
import { onRequest } from '../functions/api/_middleware';

const SAMPLE_JWT =
  'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
const SAMPLE_PEM =
  '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----';

describe('Telemetry & Error Sanitization', () => {
  it('redacts JWT signatures, Bearer/Basic/Authorization, PEM blocks, and secret key-value pairs', () => {
    const raw = [
      `jwt=${SAMPLE_JWT}`,
      'Bearer super-secret-bearer-token-123',
      'Basic dXNlcjpwYXNzd29yZA==',
      'Authorization: ApiKey custom-auth-secret-999',
      SAMPLE_PEM,
      'client_secret=my-client-secret-value',
      'api_key=ak_live_123456',
      'password=hunter2',
      'secret=topsecret',
      'token=tok_abc123'
    ].join(' | ');

    const result = redactSensitiveStrings(raw);
    assert.equal(result.changed, true);
    assert.ok(!result.redacted.includes('SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'));
    assert.ok(!result.redacted.includes('super-secret-bearer-token-123'));
    assert.ok(!result.redacted.includes('dXNlcjpwYXNzd29yZA=='));
    assert.ok(!result.redacted.includes('custom-auth-secret-999'));
    assert.ok(!result.redacted.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'));
    assert.ok(!result.redacted.includes('my-client-secret-value'));
    assert.ok(!result.redacted.includes('ak_live_123456'));
    assert.ok(!result.redacted.includes('hunter2'));
    assert.ok(!result.redacted.includes('topsecret'));
    assert.ok(!result.redacted.includes('tok_abc123'));

    assert.ok(result.redacted.includes('Bearer ***REDACTED***'));
    assert.ok(result.redacted.includes('Basic ***REDACTED***'));
    assert.ok(result.redacted.includes('***REDACTED_PEM***'));
    assert.ok(result.redacted.includes('client_secret=***REDACTED***'));
    assert.ok(result.redacted.includes('api_key=***REDACTED***'));
    assert.ok(result.redacted.includes('password=***REDACTED***'));
  });

  it('scrubs sensitive data in buildOtlpTracePayload and buildOtlpLogPayload', () => {
    const rawError = `Upstream failed: Bearer tok_secret_abc, jwt ${SAMPLE_JWT}, ${SAMPLE_PEM}, client_secret=cs_xyz_999`;

    const tracePayload = buildOtlpTracePayload({
      serviceName: 'test-service',
      scopeName: 'test-scope',
      traceId: '0123456789abcdef0123456789abcdef',
      spanId: '0123456789abcdef',
      method: 'POST',
      path: '/api/test',
      status: 500,
      latencyMs: 12,
      sessionId: 'sess-1',
      redactionApplied: false,
      startUnixNano: '1000',
      endUnixNano: '2000',
      errorMessage: rawError
    });

    const traceJson = JSON.stringify(tracePayload);
    assert.ok(!traceJson.includes('tok_secret_abc'));
    assert.ok(!traceJson.includes('SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'));
    assert.ok(!traceJson.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'));
    assert.ok(!traceJson.includes('cs_xyz_999'));

    const logPayload = buildOtlpLogPayload({
      serviceName: 'test-service',
      scopeName: 'test-scope',
      traceId: '0123456789abcdef0123456789abcdef',
      spanId: '0123456789abcdef',
      method: 'GET',
      path: '/api/test?token=query_tok_secret',
      status: 500,
      latencyMs: 15,
      sessionId: 'sess-1',
      redactionApplied: false,
      endUnixNano: '2000',
      errorMessage: rawError
    });

    const logJson = JSON.stringify(logPayload);
    assert.ok(!logJson.includes('tok_secret_abc'));
    assert.ok(!logJson.includes('SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'));
    assert.ok(!logJson.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'));
    assert.ok(!logJson.includes('cs_xyz_999'));
    assert.ok(!logJson.includes('query_tok_secret'));

    const logBody = String(
      (logPayload.resourceLogs[0].scopeLogs[0].logRecords[0].body as { stringValue: string })
        .stringValue
    );
    const parsedBody = JSON.parse(logBody) as { redaction_applied: boolean; error: string };
    assert.equal(parsedBody.redaction_applied, true);
    assert.ok(parsedBody.error.includes('Bearer ***REDACTED***'));
  });

  it('scrubs logs and OTLP exports and omits raw error details from HTTP 500 responses in _middleware', async () => {
    const rawSecretError = new Error(
      `Boom Bearer bearer_secret_123 jwt=${SAMPLE_JWT} ${SAMPLE_PEM} client_secret=cs_secret_456`
    );

    const consoleErrors: string[] = [];
    const originalConsoleError = console.error;
    console.error = (...args: unknown[]) => {
      consoleErrors.push(args.map((a) => String(a)).join(' '));
    };

    const otlpBodies: string[] = [];
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (_input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      if (init?.body) {
        otlpBodies.push(String(init.body));
      }
      return new Response(null, { status: 200 });
    }) as typeof fetch;

    const pending: Promise<unknown>[] = [];

    try {
      const res = await onRequest({
        request: new Request('https://lab.0trust.dev/api/fail', { method: 'POST' }),
        env: {
          ENVIRONMENT: 'test',
          OTLP_ENDPOINT: 'https://otlp.example.com'
        },
        next: async () => {
          throw rawSecretError;
        },
        waitUntil: (p) => {
          pending.push(p);
        }
      });

      await Promise.all(pending);

      assert.equal(res.status, 500);
      const resText = await res.text();
      const resJson = JSON.parse(resText) as { error: string; trace_id: string; message?: string };
      assert.equal(resJson.error, 'INTERNAL_EDGE_ERROR');
      assert.ok(resJson.trace_id);
      assert.equal(resJson.message, undefined);

      for (const secret of [
        'bearer_secret_123',
        'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
        'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7',
        'cs_secret_456'
      ]) {
        assert.ok(!resText.includes(secret), `HTTP 500 leaked secret: ${secret}`);
        assert.ok(!consoleErrors.join('\n').includes(secret), `console.error leaked secret: ${secret}`);
        assert.ok(!otlpBodies.join('\n').includes(secret), `OTLP payload leaked secret: ${secret}`);
      }

      assert.equal(consoleErrors.length, 1);
      assert.equal(otlpBodies.length, 2);
      assert.ok(sanitizeErrorMessage(rawSecretError).includes('***REDACTED***'));
    } finally {
      console.error = originalConsoleError;
      globalThis.fetch = originalFetch;
    }
  });
});
