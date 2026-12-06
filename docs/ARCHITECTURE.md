# Lab 7 Architecture: Data Classification, Masking & BYOK Crypto-Shredding (`/data-byok`)

> **Zoom Level:** 2.5 (Lab Assembly + 3-Seat Role-Play + Cryptographic Boundary Mapping)  
> **Parent Overview:** [`0trust.dev/docs/ARCHITECTURE.md`](https://github.com/c2pig/0trust.dev/blob/main/docs/ARCHITECTURE.md)  
> **Lab Manifest:** [`lab.manifest.json`](../lab.manifest.json)  
> **Architecture Diagram:** [`docs/diagrams/data_byok_architecture.svg`](diagrams/data_byok_architecture.svg)  
> **Experience Shell:** Compact AppShell with dropdown [`RoleSwitcherBar`](../src/components/RoleSwitcherBar.tsx) (*Mei-Ling Tan · Customer* ↔ *Devon Park · Data Analyst* ↔ *Elena Rostova · Data Protection Officer*), [`driver.js`](https://driverjs.com/) orientation tour (`Lab Tour`), and sticky-bottom [`XRayTelemetryDrawer`](../src/components/XRayTelemetryDrawer.tsx).

---

## 1. End-to-End 3-Seat Lab Architecture

```mermaid
flowchart TB
    subgraph Roles ["Archetype A: 3-Seat Role-Play (RoleSwitcherBar.tsx)"]
        S_Cust["Seat 1: Mei-Ling Tan (Customer · KYC & Privacy)"]
        S_Analyst["Seat 2: Devon Park (Data/AI Analyst · BI/LLM Workbench)"]
        S_DPO["Seat 3: Elena Rostova (DPO · KMS Console)"]
    end

    subgraph Edge ["Same-Origin Routing (0trust-lab-router @ lab.0trust.dev)"]
        Pages["Cloudflare Pages (Static SPA dist/ only)"]
        Router["0trust-lab-router (Injects X-Lab-Router-Secret + X-Forwarded-Host)"]
    end

    subgraph S1 ["Phase 1 (Discovery): Cloud Run DLP Classification & Tokenization"]
        EdgeAPI["POST /api/data-byok/tokenize (GCP Cloud Run Hono API + Firestore Native 1h TTL)"]
        DLP_Secret["Gate 1: Secret Scanner (DLP-003 -> HTTP 403 BLOCK)"]
        DLP_PII["Gate 2: PII / PCI Classifier (DLP-001 PAN, DLP-002 SSN, DLP-004 NRIC/MyKad)"]
        Tokenizer["Gate 3: Deterministic SHA-256 Tokenizer (tok_<type>_<8hex>)"]
        EdgeAPI --> DLP_Secret --> DLP_PII --> Tokenizer
    end

    subgraph S2 ["Phase 2 (Understanding): Server & Browser WebCrypto Envelope (AES-KW + AES-GCM)"]
        DEK["Ephemeral AES-GCM-256 DEK + 96-bit CSPRNG IV"]
        AAD["AAD Binding (tenant_id|record_id|key_version)"]
        KEK["Per-Session Tenant KEK (AES-KW-256) in lab7:byok:kek:<sid>:<tenant>"]
        Envelope["Encrypted Envelope in Firestore Native (kv_state / data-byok:lab7%3Abyok%3A<sid>, sync expireAt TTL)"]
        DEK --> AAD --> KEK --> Envelope
    end

    subgraph S3 ["Phase 3 & 4 (Practice & Reflection): BYOK Shredding vs. Shared-Key Trap"]
        Trap409["Shared Global KEK Trap -> HTTP 409 SHARED_KEK_COLLATERAL_BLAST_RADIUS"]
        Revoke["Revoke Per-Tenant KEK (DELETE lab7:byok:kek:<sid>:<tenant> -> 0 Sibling Impact)"]
        ShredCheck["Analyst Post-Revocation Read (action: decrypt -> unwrapKey fails)"]
        FailClosed["HTTP 410 CRYPTO_SHREDDED_KEY_REVOKED + Phase 4 Debrief"]
        Revoke --> ShredCheck --> FailClosed
    end

    S_Cust --> Router
    Router -->|"/data-byok/*"| Pages
    Router -->|"/api/data-byok/*"| EdgeAPI
    Tokenizer --> DEK
    Envelope --> S_Analyst
    S_Cust -->|GDPR Art. 17 / PDPA Erasure Request| S_DPO
    S_DPO --> Trap409
    S_DPO --> Revoke
```

---

## 2. Distributed Repo & Module Ownership

| Lab Stage & Seat | Plain-English Purpose | Owning File / Source |
| :--- | :--- | :--- |
| **Seat 1 (`customer-kyc`) — DLP & Tokenization API** | Classify PII/PCI/secrets on GCP Cloud Run (`0trust-lab-data-byok`); fail-closed block raw secrets (`DLP-003` → `HTTP 403`), tokenize PII, and encrypt with real `AES-GCM-256` DEK + `AES-KW-256` KEK (`1h` synchronous `expireAt` TTL) | `server/app.ts`, `server/routes/tokenize.ts`, `@c2pig/lab-runtime`, `src/contracts/dataByokContract.ts`, `src/engine/dataByokEngine.ts` (aligned with `agent-governance/policies/dlp-classification.json`) |
| **Seat 2 (`ai-analyst`) — WebCrypto Envelope & Verification** | Verify `action: 'decrypt'` (`crypto.subtle.unwrapKey` + `decrypt`) against persisted `iv_b64`, `wrapped_dek_b64`, `ciphertext_b64`, and `aad_b64`; return `DECRYPTED` (`200`), `CRYPTO_SHREDDED_KEY_REVOKED` (`410`), `TENANT_KEY_MISMATCH` (`403`), or `INTEGRITY_CHECK_FAILED` (`422`) | `server/routes/tokenize.ts`, `src/engine/dataByokEngine.ts`, `src/pages/DataByokPage.tsx` |
| **Seat 3 (`dpo-kms`) — BYOK Crypto-Shredding & Shared-Key Trap** | Physically delete `lab7:byok:kek:<sid>:<tenant>` on `revoke_kek` so wrapped DEKs are mathematically unrecoverable while contrasting against the `HTTP 409` Shared Global KEK blast-radius trap | `server/routes/tokenize.ts`, `src/engine/dataByokEngine.ts`, `src/pages/DataByokPage.tsx` |
| **Shared Shell, Lab Brief & Sticky X-Ray Telemetry** | 3-Seat `RoleSwitcherBar`, 3-tab `LabBriefModal` (landing + header), multi-seat `Lab Tour`, and sticky bottom `XRayTelemetryDrawer` | `@c2pig/lab-shell`, `src/components/data-byok/LabBriefModal.tsx`, `@c2pig/lab-runtime` |

---

## 3. Security Invariants Enforced

1. **Origin Protection & Fail-Closed Router Secret (`server/app.ts` → `@c2pig/lab-runtime`)**: All `/api/*` requests require a constant-time (`crypto.timingSafeEqual`) match on `X-Lab-Router-Secret` injected by `0trust-lab-router`; direct `*.run.app` calls fail closed with `HTTP 403 FORBIDDEN_DIRECT_ORIGIN`. `GET /healthz` is exempt and returns `200 { ok: true, lab: "data-byok" }` without touching Firestore or secrets.
2. **Synchronous Firestore TTL Enforcement (`@c2pig/lab-runtime` `FirestoreKvAdapter`)**: `FirestoreKvAdapter` stores documents in `kv_state` keyed as `data-byok:${encodeURIComponent(key)}` and synchronously returns `null` when `expireAt.toMillis() <= Date.now()` (with local `MemoryKvAdapter` fallback for zero-credential `npm run dev`).
3. **Fail-Closed Secret Blocking (`DLP-003`, Scenario 7A)**: Any payload containing raw API keys, bearer tokens, or AWS `AKIA...` credentials is blocked at the DLP gate (`HTTP 403`) and never tokenized, stored in Firestore, or forwarded.
4. **Per-Session `AES-KW-256` KEK & Physical Crypto-Shredding**: Session-scoped KEKs (`lab7:byok:kek:<session_id>:<tenant_id>`) are generated via `crypto.subtle.generateKey({ name: 'AES-KW', length: 256 }, ...)` and **deleted** immediately on `revoke_kek`, rendering persisted envelopes mathematically undecryptable (`410 CRYPTO_SHREDDED_KEY_REVOKED`).
5. **AAD & Integrity Binding (Scenario 7D)**: Every `AES-GCM` ciphertext is authenticated against `${tenant_id}|${record_id}|${key_version}` AAD; any tampering triggers `422 INTEGRITY_CHECK_FAILED`.
6. **Per-Tenant BYOK Isolation vs. Shared-Key Blast-Radius Trap**: Attempting to revoke a shared multi-tenant KEK fails closed with `HTTP 409 SHARED_KEK_COLLATERAL_BLAST_RADIUS` (protecting `14,820` records across `tenant-emea-99` and `tenant-amer-42`), whereas revoking `kek-tenant-apac-01-v1` crypto-shreds only `tenant-apac-01` (`Scenario 7B: CRYPTO_SHREDDED_KEY_REVOKED`) and rejects foreign tenant keys (`403 TENANT_KEY_MISMATCH`).
7. **Per-Visitor State Hygiene (`1h TTL`) & End-to-End Traceability**: All session state under `lab7:byok:${sessionId}` expires automatically in `3600s` (`1h TTL`), and every action streams an `ObservabilitySpan` with W3C `traceparent` to the sticky `XRayTelemetryDrawer` with JWT signature redaction (`***REDACTED***`) and zero leakage of `X-Lab-Router-Secret` or `OTLP_AUTH_HEADER`.
8. **Split Edge SPA + Cloud Run Hosting (`infra/terraform/`)**: Provisions the static Cloudflare Pages SPA (`0trust-lab-data-byok`, `dist/` only, `enable_custom_domain = false`) via `managed-infrastructure//modules/cloudflare-pages-lab` and the GCP Cloud Run API backend (`min_instance_count = 0`, `$0` idle cost) + Firestore Native state via `managed-infrastructure//modules/cloud-run-lab`, fronted by `0trust-lab-router` at `https://lab.0trust.dev/data-byok`.

---

## Wave 5 Shared Packages & CI/CD Consumption
- **Standalone Route**: Served at `https://lab.0trust.dev/data-byok` via `0trust-lab-router` (`c2pig/0trust.dev`).
- **Shared Packages (`@c2pig/*`)**: Consumes `@c2pig/lab-contracts`, `@c2pig/lab-shell` (`LabLeaseGuard`, `RoleSwitcherBar`, `XRayTelemetryDrawer`, `useVerifiedUser` via `/api/auth/me`, `createLabViteConfig`, shared styles), and `@c2pig/lab-runtime` (`createBaseLabApp`, `startLabServer`, `FirestoreKvAdapter`, `MemoryKvAdapter`, `resolvePublicOrigin`, OTLP telemetry middleware).
- **BuildKit Secret Mounts & Reusable Workflows**: `Dockerfile` uses `--mount=type=secret,id=npmrc,target=/root/.npmrc` (non-root `USER node`, port `8080`), and `.github/workflows/{ci,deploy,diagram-check}.yml` delegate to `c2pig/0trust.dev/.github/workflows/reusable-lab-*.yml@main`.
- **Remote Terraform State (`infra/terraform/backend.tf`)**: Declares `backend "gcs"` (`bucket = "0trust-dev-tfstate"`, `prefix = "labs/data-byok"`).
- **Hub Dispatch (`.github/workflows/sync-to-hub.yml`)**: Fires a `repository_dispatch` (`event_type: lab_contract_updated`) to `c2pig/0trust.dev` whenever `lab.manifest.json` or `docs/diagrams/*.svg` changes on `main`.

---

## End-to-End Grafana Cloud Observability (OTLP `/v1/traces` + `/v1/logs`)
- **Middleware (`@c2pig/lab-runtime`) & Cloud Run (`server/app.ts`)**: Exports non-blocking OTLP/HTTP `/v1/traces` and `/v1/logs` spans via `waitUntil` with `OTEL_SERVICE_NAME=zerotrust-lab-data-byok` (resolved via `resolveServiceName(env)`), W3C `traceparent` 2-hop correlation (`0trust-lab-router` → `zerotrust-lab-data-byok`), pathname-only `http.target`, and strict JWT signature redaction (`0trust.redaction_applied`).
- **Secret Hygiene**: `OTLP_AUTH_HEADER` is mounted from GCP Secret Manager secret `grafana-otlp-auth-header` (per-secret `roles/secretmanager.secretAccessor` on `sa-lab-data-byok`) and is never logged or returned in responses.
- **X-Ray Drawer (`@c2pig/lab-shell` `XRayTelemetryDrawer`)**: Includes the `"Global Live Dashboard ↗"` link to `https://0trust.dev/observability` alongside live `traceparent` and redaction proofs.

---

## Turnstile & 5-Minute Single-Session Lease Gate
- **Frontend Guard (`@c2pig/lab-shell` `LabLeaseGuard`)**: `src/App.tsx` wraps `<DataByokPage>` with `<LabLeaseGuard labSlug="data-byok" labTitle="Data Classification, Masking & BYOK Crypto-Shredding">`.
- **Edge Enforcement (`0trust-lab-router` + `LabLeaseDO`)**: Queries `GET /api/lease/data-byok/status`, renders the explicit Cloudflare Turnstile widget (`0x4AAAAAAGVF1oWC5CsFWn-J`) when available, acquires an `HttpOnly; Secure; SameSite=Lax` lease cookie (`lab_lease_data-byok`) via `POST /api/lease/data-byok/acquire` (300s hard cap, 25 calls/lease, 200 calls/UTC day), shows a countdown lock screen when occupied, and exposes a floating `MM:SS + End Lab` pill while active.
- **Zero Engine Changes**: All existing same-origin `/api/data-byok/*` requests carry the `HttpOnly` lease cookie automatically; local development (`localhost` / `127.0.0.1`) and disabled lease configs pass through transparently.

---

## 3-Layer Unit Testing Architecture
- **Layer 1 (`tests/server.test.ts`)**: Cloud Run Hono adapter, `X-Lab-Router-Secret` fail-closed `403`, `X-Forwarded-Host` validation, TTL expiry in `MemoryKvAdapter`/`FirestoreKvAdapter`, JWT redaction, `413 PAYLOAD_TOO_LARGE`, and `400 INVALID_JSON`.
- **Layer 2 (`tests/api.test.ts`)**: Direct `onRequestPost` (`server/routes/tokenize.ts`) tests with `MemoryKvAdapter` covering PII tokenization, `422 SECRET_POLICY_BLOCKED`, multi-record envelope persistence, `revoke_kek` crypto-shredding, `409 SHARED_KEK_COLLATERAL_BLAST_RADIUS`, and per-session isolation.
- **Layer 3 (`tests/engine.test.ts`, `tests/selectors.test.ts`)**: Pure DOM-free UI selectors (`src/engine/dataByokSelectors.ts`) and WebCrypto/Edge DLP engine (`src/engine/dataByokEngine.ts`) tested with `tsx --test` (`node:test`).
- **Lease-Boundary Store Reset**: `src/engine/dataByokEngine.ts` exports `resetByokEngineStore()` to clear module-level `tenantKekStore` and `tokenVault` `Map`s on `DataByokPage` mount/unmount/reset and via `<LabLeaseGuard onLeaseEnded={resetByokEngineStore}>`.
