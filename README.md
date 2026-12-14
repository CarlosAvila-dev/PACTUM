# PACTUM — Motor de Custodia Programable y Liquidación Condicional (Escrow Engine)

PACTUM es un motor de custodia condicional (**Programmable Escrow**) construido sobre **CoDi / pey**, **Google Gemini 3.5 Flash-lite** (Structured Outputs + Visión Multimodal) y un **Libro Mayor de Doble Partida encadenado con SHA-256**. Permite estructurar acuerdos comerciales en lenguaje natural, custodiar fondos mediante cobros CoDi verificados criptográficamente y liberarlos únicamente cuando se cumple un **doble candado**: auditoría fotográfica con código reto físico + pase rotativo HMAC-SHA256 de un solo uso.

---

## Arquitectura del Sistema

```mermaid
flowchart TB
    subgraph UI["Frontend Split-Screen (/public)"]
        C["Vista Cliente (Ordenante)"]
        P["Vista Proveedor (Entregable)"]
        L["Bóveda Ledger SHA-256"]
    end

    subgraph API["Servidor Express + SSE (server.ts)"]
        ENV["Validación Fail-Fast de Entorno"]
        MW["Helmet + CORS + Rate Limit + Error Middleware"]
        ROUTES["REST API (/api/deals, /api/webhook-pey, /api/ledger)"]
        SSE["Canal Tiempo Real SSE (/api/stream)"]
        TTL["Worker TTL 300s + Graceful Shutdown"]
    end

    subgraph CORE["Núcleo Determinista (/core)"]
        SM["Máquina de Estados Estricta (stateMachine.ts)"]
        CG["CryptoGuard: Standard Webhooks + HMAC 30s T/T-1 (cryptoGuard.ts)"]
        LD["Ledger Doble Partida SHA-256 + Tamper Test (ledger.ts)"]
    end

    subgraph INT["Integraciones (/integrations)"]
        GM["Gemini 3.5 Flash-lite: parseContract & auditEvidence"]
        PEY["Pasarela CoDi pey (api.pey.mx) + Idempotencia webhook-id"]
    end

    subgraph STORE["Persistencia Local Atómica (/storage)"]
        DB["AsyncMutex FIFO + writeFileSync(.tmp) + renameSync -> db.json"]
    end

    C <-->|REST + SSE| ROUTES
    P <-->|REST + SSE| ROUTES
    L <-->|REST + SSE| ROUTES
    ROUTES <--> SSE
    ENV --> MW --> ROUTES
    ROUTES --> SM
    ROUTES --> CG
    ROUTES --> LD
    ROUTES --> GM
    ROUTES --> PEY
    PEY -->|Verifica firma + monto exacto| CG
    PEY -->|FUNDS_LOCKED| SM
    PEY -->|Asiento doble partida| LD
    SM --> DB
    LD --> DB
    TTL --> SM
    TTL -->|waitForDbIdle| DB
```

### Máquina de Estados del Escrow

```mermaid
stateDiagram-v2
    [*] --> DRAFT
    DRAFT --> AWAITING_CODI : Cobro CoDi QR/Push (TTL 300s)
    AWAITING_CODI --> FUNDS_LOCKED : Standard Webhook firmado + monto exacto
    AWAITING_CODI --> EXPIRED : TTL vencido
    FUNDS_LOCKED --> EVIDENCE_SUBMITTED : Evidencia fotográfica + código reto
    FUNDS_LOCKED --> EXPIRED : TTL vencido
    EVIDENCE_SUBMITTED --> READY_FOR_HANDSHAKE : Candado 1 (Gemini Vision aprueba)
    EVIDENCE_SUBMITTED --> REJECTED : Evidencia o código reto inválido
    EVIDENCE_SUBMITTED --> EXPIRED : TTL vencido
    READY_FOR_HANDSHAKE --> FULFILLED : Candado 2 (QR/NIP HMAC T/T-1 quemado)
    READY_FOR_HANDSHAKE --> EXPIRED : TTL vencido
    FULFILLED --> [*]
    REJECTED --> [*]
    EXPIRED --> [*]
```

---

## Decisiones Técnicas Clave

### 1. Aritmética Entera en Centavos (`amountCents`) y Doble Partida
- Todos los montos financieros se almacenan y operan exclusivamente como **enteros seguros en centavos MXN** (`Number.isSafeInteger`, ej. `$1,850.00 MXN = 185000`), eliminando errores de punto flotante IEEE-754.
- Cada movimiento contable genera un asiento de doble partida entre las cuentas `EMISOR_EXTERNO`, `CUSTODIA_ESCROW` y `PROVEEDOR_LIBERADO`. El invariante global `totalSumCents === 0` se verifica en cada escritura y lectura.
- Cada asiento se encadena criptográficamente con `SHA-256(index | timestamp | dealId | event | amountCents | prevHash)`. Alterar **1 solo centavo** rompe la cadena, bloquea nuevos asientos (`LedgerIntegrityError`) y se expone inmediatamente en la auditoría.

### 2. Persistencia Local con Mutex FIFO Atómico y Cierre Limpio
- `storage/db.ts` serializa toda lectura y escritura mediante un **mutex asíncrono FIFO en memoria (`AsyncMutex`)**, evitando condiciones de carrera ante webhooks concurrentes o múltiples clientes.
- Las escrituras nunca sobreescriben `storage/db.json` directamente: se escriben en un archivo temporal hermano (`.db.json.*.tmp`) con `fs.writeFileSync` y se reemplazan atómicamente con `fs.renameSync`.
- Ante señales `SIGTERM` o `SIGINT`, `server.ts` ejecuta un **graceful shutdown**: rechaza tráfico nuevo con `503`, cierra todos los streams SSE activos, espera las peticiones HTTP en vuelo, detiene el worker TTL y drena el mutex de `storage/db.ts` (`waitForDbIdle()`) antes de terminar el proceso.

### 3. Doble Candado de Liberación: Gemini Vision + HMAC-SHA256 Rotativo
- **Candado 1 (Prueba Física Anti-Replay con Gemini Vision):** Al crear un trato se genera un código reto aleatorio sin caracteres ambiguos (`XX-NN`, ej. `PT-42`). El proveedor debe fotografiar el entregable junto al código manuscrito. El agente `auditEvidence` (`gemini-3.5-flash-lite` con `responseSchema` estricto y `AbortController` de 10s) valida tanto los criterios contractuales como la presencia física real del código. Si aprueba, los fondos **permanecen retenidos** y el trato pasa a `READY_FOR_HANDSHAKE`.
- **Candado 2 (Presencia Mutua con HMAC-SHA256 cada 30s):** En `READY_FOR_HANDSHAKE`, el cliente genera un pase rotativo derivado con `HMAC-SHA256(secret, "pactum:handoff:v1:<dealId>:<windowIndex>")` expresado como QR firmado y NIP legible de 6 dígitos. La verificación acepta estrictamente la ventana actual **`T`** y la anterior **`T-1`** (tolerancia de transición de reloj) con `crypto.timingSafeEqual`, rechaza `T-2` y `T+1`, **quema el pase** en el primer uso para impedir ataques replay y solo entonces asienta la liberación definitiva hacia `PROVEEDOR_LIBERADO` (`FULFILLED`).

### 4. Webhooks Seguros, Observabilidad y Seguridad Operacional
- **Standard Webhooks (`POST /api/webhook-pey`):** Captura el `rawBody` intacto antes del parser JSON, valida firmas `v1,<base64>` con `timingSafeEqual` (soportando rotación de llaves), aplica ventana anti-replay de **±5 minutos**, verifica coincidencia exacta de `paidCents === expectedCents` y garantiza **idempotencia estricta por `webhook-id`**.
- **Logs JSON Estructurados y Validación Fail-Fast:** Los eventos críticos de arranque, cierre, webhooks, auditorías IA, liberación y errores se emiten en JSON de una línea (con redacción automática de llaves/secretos). Al iniciar, `validateEnvironment()` valida formatos críticos y exige secretos reales en `NODE_ENV=production` antes de abrir el puerto. El middleware global de errores nunca expone *stack traces* en producción.

---

## Variables de Entorno (`.env.example`)

Copia `.env.example` a `.env` y completa tus credenciales:

| Variable | Valor por defecto | Requerida en prod | Descripción |
| --- | --- | :---: | --- |
| `PORT` | `3000` | No | Puerto HTTP del servidor Express (`1`–`65535`). |
| `NODE_ENV` | `development` | Sí (`production`) | Entorno de ejecución. En `production` activa validación estricta fail-fast y oculta detalles internos/stack traces en respuestas HTTP. |
| `PUBLIC_BASE_URL` | `http://localhost:3000` | No | URL pública base utilizada para deep-links y enlaces QR compartibles. |
| `CORS_ORIGIN` | `*` | No | Lista de orígenes CORS permitidos separados por coma o `*`. |
| `DEAL_TTL_SECONDS` | `300` | No | Tiempo de vida (TTL) en segundos para cobros CoDi y ventanas activas de custodia. |
| `GEMINI_API_KEY` | *(placeholder)* | **Sí** | Llave de API de Google Gemini para estructurar contratos y auditar evidencia visual. |
| `GEMINI_MODEL` | `gemini-3.5-flash-lite` | No | Identificador del modelo Gemini utilizado por ambos agentes. |
| `PEY_API_BASE_URL` | `https://api.pey.mx` | No | URL base de la pasarela CoDi **pey**. |
| `PEY_API_KEY` | *(placeholder)* | No* | Llave API de **pey** para cobros CoDi en vivo. *Si se omite, el motor opera en modo sandbox determinista.* |
| `PEY_WEBHOOK_SECRET` | *(placeholder)* | **Sí** | Secreto Standard Webhooks (formato `whsec_<base64>`) para firmar/verificar `POST /api/webhook-pey`. |
| `PACTUM_HMAC_SECRET` | *(placeholder)* | **Sí** | Secreto criptográfico (mínimo 16 caracteres en producción) para tokens/NIPs rotativos HMAC-SHA256 cada 30s. |

---

## Guía Rápida de Prueba para el Jurado (3 minutos)

### Requisitos Previos
- **Node.js 20+** y **npm**.

### 1. Instalar dependencias y verificar la suite automatizada
```bash
npm ci
npx tsc --noEmit
npm test
```
La suite `test-core.ts` ejecuta **13 pruebas automatizadas** que verifican:
- Seed automático y consistencia de doble partida en `/storage/db.json`.
- Concurrencia de 20 escrituras simultáneas bajo mutex FIFO sin residuos `.tmp`.
- Bloqueo exhaustivo de transiciones ilegales en la máquina de estados y expiración TTL.
- Idempotencia estricta de `webhook-id` (secuencial y concurrente) y validación de monto exacto.
- Ventanas rotativas HMAC-SHA256 (`T`, `T-1`, expiración en `T-2`, quema anti-replay y NIP de 6 dígitos).
- Detección de corrupción de **1 centavo** en el Ledger SHA-256 (`tamperTest`) y restauración limpia (`resetSeed`).
- Drenaje del mutex en apagado (`waitForDbIdle`) y validación fail-fast de variables de entorno.

### 2. Iniciar el servidor localmente
```bash
cp .env.example .env
# (Opcional) Agrega GEMINI_API_KEY en .env para auditoría multimodal real con Gemini
npm run dev
```
Abre **http://localhost:3000** en el navegador (y verifica el healthcheck en **http://localhost:3000/health**).

### 3. Recorrido interactivo recomendado (Split-Screen)
1. **Crear un trato (Panel Cliente):** Escribe un acuerdo en lenguaje natural, por ejemplo:  
   `"Custodiar $1,500.00 MXN y liberar al entregar caja sellada con factura visible."`  
   PACTUM estructura el contrato, asigna un código reto único (ej. `PT-42`) y genera el QR CoDi con temporizador en vivo.
2. **Fondear el Escrow (Simulador Standard Webhooks):** Pulsa **"Simular pago CoDi"** (o escanea/paga en vivo si `PEY_API_KEY` está configurada). El servidor firma localmente un webhook Standard Webhooks auténtico, lo envía a `/api/webhook-pey`, verifica la firma y asienta `FUNDS_LOCKED` en tiempo real vía SSE.
3. **Subir evidencia con Código Reto (Panel Proveedor):** Captura o sube una fotografía que incluya el entregable y el código reto escrito físicamente. Gemini Vision emite el dictamen estructurado; si aprueba, el trato avanza a **`READY_FOR_HANDSHAKE`** manteniendo el dinero en custodia.
4. **Cerrar el Doble Candado (NIP / QR HMAC-SHA256):** El cliente visualiza el pase rotativo cada 30s (QR + NIP de 6 dígitos). Al validarlo desde el panel del proveedor, el pase se quema (impidiendo reuso), los fondos se liberan a `PROVEEDOR_LIBERADO` (`FULFILLED`) y se genera el **Acta Foliada**.
5. **Demostrar Inmutabilidad (Bóveda Ledger SHA-256):** Abre la pestaña **Ledger**, pulsa **"Simular Alteración (+1¢)"** para corroborar la alerta inmediata de ruptura criptográfica SHA-256 y pulsa **"Restaurar Seed"** para devolver la cadena a estado íntegro.

---

## Estructura del Repositorio

```text
pactum/
├── .github/workflows/ci.yml   # Pipeline CI en Node 20 (npm ci, tsc --noEmit, npm test)
├── core/
│   ├── cryptoGuard.ts         # SHA-256 encadenado, Standard Webhooks y HMAC rotativo 30s (T/T-1)
│   ├── ledger.ts              # Libro mayor append-only de doble partida + verificador + tamperTest
│   ├── stateMachine.ts        # Grafo estricto de transiciones y reglas de expiración TTL
│   └── types.ts               # Contratos de tipos TypeScript compartidos
├── integrations/
│   ├── geminiOrchestrator.ts  # Agentes Gemini 3.5 Flash-lite (parseContract / auditEvidence)
│   └── peyGateway.ts          # Cliente api.pey.mx (QR/Push CoDi) e idempotencia webhook-id
├── storage/
│   └── db.ts                  # Persistencia atómica JSON con AsyncMutex FIFO y seed inicial
├── public/                    # Interfaz Split-Screen responsiva (HTML5, CSS3, Vanilla JS)
├── server.ts                  # Express, SSE, logs JSON, fail-fast env, error middleware y graceful shutdown
├── test-core.ts               # Suite automatizada de verificación del núcleo
├── .env.example               # Plantilla documentada de variables de entorno
└── package.json               # Scripts (dev, start, test, typecheck)
```
