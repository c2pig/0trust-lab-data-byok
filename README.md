# 0trust-lab-data-byok

**Lab 7 — Data Classification, Masking & BYOK Crypto-Shredding** for [`c2pig/0trust.dev`](https://0trust.dev) (`/data-byok`, Archetype A).

Edge PII/PCI tokenization, browser WebCrypto envelope encryption, and irreversible BYOK tenant crypto-shredding.

- **Live Endpoint**: `https://lab.0trust.dev/data-byok`
- **Local Dev URL**: `http://localhost:5176/data-byok/`
- **API Prefix**: `/api/data-byok`
- **Architecture & Diagrams**: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

## Role-Play Seats

- **Mei-Ling Tan** (`Customer · KYC & Privacy`) — *FinCore KYC & Privacy Center*
- **Devon Park** (`Data/AI Analyst · BI/LLM`) — *BI & LLM Risk Workbench*
- **Elena Rostova** (`DPO · KMS Console`) — *BYOK Key Management & Shredder*

## Quick Start (Local Development)

The sandbox runs out of the box with in-memory state (`KV_BACKEND=memory`) and no external cloud secrets required:

```bash
npm ci
cp .env.example .env
npm run dev
```

This starts both the Vite frontend (`http://localhost:5176/data-byok/`) and the local Hono API server (`http://127.0.0.1:8080`, proxied via `/api`).

## Verification & Build

```bash
npm run typecheck
npm test
npm run build
npm run preview   # Preview built SPA on http://localhost:4176/data-byok/
```

## API Surface

- `/api/data-byok/tokenize`

## Environment Variables

See [`.env.example`](.env.example) for all supported runtime, Firestore/KV, OTLP telemetry, and optional integration variables. Never commit `.env` or real credentials.
