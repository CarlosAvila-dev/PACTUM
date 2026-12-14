# SPEC.md — PACTUM (Programmable Escrow & Conditional Settlement Engine)

## 1. Stack & Reglas de Ingeniería
- **Runtime:** Node.js (v20+) con TypeScript (`tsx` para ejecución directa sin pasos de build).
- **Backend:** Express + TypeScript estricto (`strict: true`), `helmet`, `express-rate-limit` y límite de payload JSON de `5mb`.
- **Frontend:** Single-page Split-Screen responsivo en HTML5, CSS3 (Tailwind via CDN + Custom Properties) y Vanilla JS puro en `/public` (cero React/Vue/bundlers).
- **IA:** `@google/generative-ai` usando **`gemini-3.5-flashlight`** (parametrizado vía `process.env.GEMINI_MODEL || 'gemini-3.5-flashlight'`) con Structured Outputs JSON (`responseSchema`) para ambos agentes.
- **Pasarela:** API de pey (ambiente productivo `api.pey.mx`) — Mensajes de Cobro CoDi (QR/Push) + Standard Webhooks.
- **Criptografía:** `crypto` nativo (HMAC-SHA256 con tolerancia de ventana $T$ y $T-1$ y quema de tokens usados, SHA-256 encadenado y `crypto.timingSafeEqual` para firmas de webhooks).
- **Persistencia:** Archivo local atómico `/storage/db.json` (sin bases de datos externas ni Supabase) con mutex en memoria, escritura atómica (`writeFileSync` temporal + `renameSync`) y *Seed* automático inicial de 2 tratos históricos auditados.

## 2. Arquitectura de Archivos
/pactum
 ├── SPEC.md
 ├── package.json
 ├── tsconfig.json
 ├── .env.example
 ├── README.md
 ├── server.ts                  # Servidor Express, SSE (/api/stream), CORS, healthcheck (/health) y worker TTL 180s
 ├── test-core.ts               # Suite de pruebas unitarias (transiciones, idempotencia, HMAC T/T-1 y Tamper Test)
 ├── /core
 │    ├── types.ts              # Interfaces estrictas compartidas por todos los módulos
 │    ├── stateMachine.ts       # DRAFT -> AWAITING_CODI -> FUNDS_LOCKED -> EVIDENCE_SUBMITTED -> VERIFIED_RELEASED | REJECTED | EXPIRED
 │    ├── ledger.ts             # Libro mayor append-only encadenado por SHA-256 (doble partida en centavos) + verificador + tamper-test
 │    └── cryptoGuard.ts        # Verificación Standard Webhooks (±5 min, timingSafeEqual) + token/QR HMAC-SHA256 rotativo (30s, ventana T y T-1)
 ├── /integrations
 │    ├── peyGateway.ts         # Cliente HTTP api.pey.mx (QR/Push CoDi) + idempotencia estricta por webhook-id
 │    └── geminiOrchestrator.ts # Agente 1: parseContract (JSON) | Agente 2: auditEvidence (Visión + Código Reto) usando gemini-3.5-flashlight
 ├── /storage
 │    └── db.ts                 # Persistencia atómica en JSON con mutex y seed automático
 └── /public
      ├── /assets
      │    ├── pactum-mark.png        # Isotipo P aislado (favicon, vista móvil compacta y acta foliada)
      │    ├── pactum-horizontal.png  # Logotipo horizontal P + PACTUM (Topbar principal desktop, height: 34px)
      │    └── pactum-stacked.png     # Logotipo apilado P sobre PACTUM (Splash screen, modales y recibo final)
      ├── index.html            # Workspace Unificado Responsivo (Topbar limpia + Split/Rol/Ledger + Dock Flotante + Filtro SVG Motion Blur)
      ├── styles.css            # Sistema Visual PACTUM (Espectro Violeta Puro, Tipografía 3 voces, Motion Cinematográfico)
      └── app.js                # State-driven UI, SSE con reconexión, Handoff QR móvil, compresión <canvas>, FLIP y Cipher Scrambler

## 3. Contratos de Datos Estrictos (`/core/types.ts`)
```typescript
export type DealState =
  | 'DRAFT'
  | 'AWAITING_CODI'
  | 'FUNDS_LOCKED'
  | 'EVIDENCE_SUBMITTED'
  | 'VERIFIED_RELEASED'
  | 'REJECTED'
  | 'EXPIRED';

export interface Deal {
  id: string;
  title: string;
  rawPrompt: string;
  amountCents: number;          // Aritmética entera en centavos (ej. 100 = $1.00 MXN)
  criteria: string[];
  challengeCode: string;        // Código reto aleatorio de 4 chars (ej. "PT-42")
  state: DealState;
  qrPayload?: string;
  peyChargeId?: string;
  expiresAt?: string;           // ISO timestamp (TTL 180s desde fondeo)
  evidenceImageBase64?: string;
  aiAudit?: {
    approved: boolean;
    confidence: number;
    challengeDetected: boolean;
    reasoning: string;
    certificateText?: string;
  };
  createdAt: string;
  updatedAt: string;
}

export interface LedgerEntry {
  index: number;
  timestamp: string;
  dealId: string;
  event: string;
  debitAccount: 'EMISOR_EXTERNO' | 'CUSTODIA_ESCROW';
  creditAccount: 'CUSTODIA_ESCROW' | 'PROVEEDOR_LIBERADO';
  amountCents: number;
  requestId: string;
  prevHash: string;
  hash: string;                 // SHA-256(index + timestamp + dealId + event + amountCents + prevHash)
}