import 'dotenv/config';
import { randomBytes } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import cors from 'cors';
import express, {
  type NextFunction,
  type Request,
  type Response,
} from 'express';
import rateLimit from 'express-rate-limit';
import helmet from 'helmet';

import {
  deriveNipFromHmacToken,
  generateChallengeCode,
  generateRotatingHmacToken,
  verifyRotatingHmacPin,
  verifyRotatingHmacToken,
} from './core/cryptoGuard';
import {
  getLedger,
  getLedgerByDealId,
  LedgerError,
  LedgerIntegrityError,
  recordFundsReleased,
  recordPassBurned,
  resetSeed,
  tamperTest,
  verifyLedger,
} from './core/ledger';
import {
  computeExpiresAt,
  DealExpiredError,
  InvalidStateTransitionError,
  isDealExpired,
  isTerminalState,
  transitionDeal,
} from './core/stateMachine';
import type { Deal, RotatingHmacToken } from './core/types';
import {
  auditEvidence,
  GeminiOrchestratorError,
  parseContract,
  resolveGeminiModel,
} from './integrations/geminiOrchestrator';
import {
  buildSignedPeyWebhook,
  CODI_TTL_SECONDS,
  type CodiChargeMethod,
  createCodiCharge,
  PeyGatewayError,
  processPeyWebhook,
} from './integrations/peyGateway';
import {
  ensureDbInitialized,
  getAllDeals,
  getDealById,
  saveDeal,
  waitForDbIdle,
} from './storage/db';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, 'public');

const SSE_HEARTBEAT_INTERVAL_MS = 15_000;
const TTL_WORKER_INTERVAL_MS = 1_000;
const GRACEFUL_SHUTDOWN_TIMEOUT_MS = 10_000;

export type LogLevel = 'info' | 'warn' | 'error';

const SERVICE_NAME = 'pactum-escrow-engine';

function redactSensitiveString(value: string): string {
  return value
    .replace(/AIza[0-9A-Za-z_-]{20,}/g, '[REDACTED_GEMINI_KEY]')
    .replace(/whsec_[A-Za-z0-9+/=_-]+/g, '[REDACTED_WEBHOOK_SECRET]')
    .replace(/(Bearer\s+)[^\s"']+/gi, '$1[REDACTED]')
    .replace(/([?&]key=)[^&\s]+/gi, '$1[REDACTED]');
}

function formatErrorForLog(err: unknown, includeStack = true): Record<string, unknown> {
  if (err instanceof Error) {
    const record: Record<string, unknown> = {
      name: err.name,
      message: redactSensitiveString(err.message),
    };
    const maybeCode = (err as { code?: unknown }).code;
    if (typeof maybeCode === 'string' || typeof maybeCode === 'number') {
      record.code = maybeCode;
    }
    if (includeStack && typeof err.stack === 'string') {
      record.stack = redactSensitiveString(err.stack);
    }
    return record;
  }
  return {
    message: redactSensitiveString(String(err)),
  };
}

/**
 * Logger JSON estructurado estándar para eventos críticos de ciclo de vida,
 * seguridad, webhooks, auditoría IA y errores del servidor.
 */
export function logJson(
  level: LogLevel,
  event: string,
  context: Record<string, unknown> = {},
): void {
  const payload = {
    timestamp: new Date().toISOString(),
    level,
    service: SERVICE_NAME,
    event,
    ...context,
  };
  const serialized = JSON.stringify(payload);
  if (level === 'error') {
    console.error(serialized);
  } else if (level === 'warn') {
    console.warn(serialized);
  } else {
    console.log(serialized);
  }
}

export interface EnvValidationReport {
  nodeEnv: string;
  strict: boolean;
  valid: boolean;
  missing: string[];
  invalid: string[];
  warnings: string[];
}

export class EnvironmentValidationError extends Error {
  public readonly code = 'ENV_VALIDATION_FAILED';
  public readonly missing: string[];
  public readonly invalid: string[];
  public readonly warnings: string[];

  constructor(report: EnvValidationReport) {
    const parts: string[] = [];
    if (report.missing.length > 0) {
      parts.push(`missing=[${report.missing.join(', ')}]`);
    }
    if (report.invalid.length > 0) {
      parts.push(`invalid=[${report.invalid.join(', ')}]`);
    }
    super(`Environment validation failed (${parts.join('; ')})`);
    this.name = 'EnvironmentValidationError';
    this.missing = report.missing;
    this.invalid = report.invalid;
    this.warnings = report.warnings;
  }
}

const ENV_PLACEHOLDERS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  GEMINI_API_KEY: ['your_gemini_api_key_here', 'replace_with_gemini_api_key'],
  PEY_API_KEY: ['your_pey_api_key_here', 'replace_with_pey_api_key'],
  PEY_WEBHOOK_SECRET: [
    'whsec_replace_with_base64_encoded_webhook_secret',
    'your_pey_webhook_secret_here',
  ],
  PACTUM_HMAC_SECRET: [
    'replace_with_a_long_random_hex_secret_for_rotating_hmac_tokens',
    'your_hmac_secret_here',
  ],
});

function isMissingOrPlaceholder(name: string, value: string | undefined): boolean {
  const trimmed = (value ?? '').trim();
  if (trimmed.length === 0) {
    return true;
  }
  const placeholders = ENV_PLACEHOLDERS[name] ?? [];
  return placeholders.includes(trimmed);
}

/**
 * Validación fail-fast de variables de entorno críticas al iniciar el servidor.
 * - Siempre falla ante formatos inválidos (`PORT`, `DEAL_TTL_SECONDS`, `PEY_API_BASE_URL`, `whsec_`).
 * - En `NODE_ENV=production` (o `STRICT_ENV_VALIDATION=true`) exige secretos críticos reales
 *   (`GEMINI_API_KEY`, `PEY_WEBHOOK_SECRET`, `PACTUM_HMAC_SECRET`) sin placeholders.
 */
export function validateEnvironment(env: NodeJS.ProcessEnv = process.env): EnvValidationReport {
  const nodeEnv = (env.NODE_ENV ?? 'development').trim() || 'development';
  const strict =
    nodeEnv === 'production' ||
    (env.STRICT_ENV_VALIDATION ?? '').trim().toLowerCase() === 'true';

  const missing: string[] = [];
  const invalid: string[] = [];
  const warnings: string[] = [];

  const rawPort = (env.PORT ?? '').trim();
  if (rawPort.length > 0) {
    if (!/^\d+$/.test(rawPort)) {
      invalid.push('PORT (must be an integer between 1 and 65535)');
    } else {
      const parsedPort = Number.parseInt(rawPort, 10);
      if (parsedPort < 1 || parsedPort > 65535) {
        invalid.push('PORT (must be between 1 and 65535)');
      }
    }
  }

  const rawTtl = (env.DEAL_TTL_SECONDS ?? '').trim();
  if (rawTtl.length > 0) {
    if (!/^\d+$/.test(rawTtl) || Number.parseInt(rawTtl, 10) < 1) {
      invalid.push('DEAL_TTL_SECONDS (must be a positive integer)');
    }
  }

  const rawPeyBaseUrl = (env.PEY_API_BASE_URL ?? '').trim();
  if (rawPeyBaseUrl.length > 0) {
    try {
      const parsedUrl = new URL(rawPeyBaseUrl);
      if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
        invalid.push('PEY_API_BASE_URL (must use http or https protocol)');
      }
    } catch {
      invalid.push('PEY_API_BASE_URL (must be a valid URL)');
    }
  }

  const criticalSecrets = [
    'GEMINI_API_KEY',
    'PEY_WEBHOOK_SECRET',
    'PACTUM_HMAC_SECRET',
  ] as const;

  for (const key of criticalSecrets) {
    if (isMissingOrPlaceholder(key, env[key])) {
      if (strict) {
        missing.push(key);
      } else {
        warnings.push(`${key} no configurada o usa placeholder; operando con fallback de desarrollo`);
      }
    }
  }

  const webhookSecret = (env.PEY_WEBHOOK_SECRET ?? '').trim();
  if (!isMissingOrPlaceholder('PEY_WEBHOOK_SECRET', webhookSecret)) {
    if (webhookSecret.startsWith('whsec_')) {
      const rawSuffix = webhookSecret.slice('whsec_'.length);
      if (rawSuffix.length === 0 || Buffer.from(rawSuffix, 'base64').length === 0) {
        invalid.push('PEY_WEBHOOK_SECRET (invalid whsec_ Base64 payload)');
      }
    }
  }

  const hmacSecret = (env.PACTUM_HMAC_SECRET ?? '').trim();
  if (strict && !isMissingOrPlaceholder('PACTUM_HMAC_SECRET', hmacSecret) && hmacSecret.length < 16) {
    invalid.push('PACTUM_HMAC_SECRET (must be at least 16 characters in production)');
  }

  if (isMissingOrPlaceholder('PEY_API_KEY', env.PEY_API_KEY)) {
    warnings.push('PEY_API_KEY no configurada; cobros CoDi operarán en modo sandbox determinista');
  }

  const report: EnvValidationReport = {
    nodeEnv,
    strict,
    valid: missing.length === 0 && invalid.length === 0,
    missing,
    invalid,
    warnings,
  };

  if (!report.valid) {
    throw new EnvironmentValidationError(report);
  }

  return report;
}

interface RawBodyRequest extends Request {
  rawBody?: string;
}

interface SseClient {
  id: string;
  res: Response;
  dealFilter?: string;
  heartbeatTimer: NodeJS.Timeout;
}

export interface ReleasePassPayload extends RotatingHmacToken {
  numericCode: string;
  qrPayload: string;
}

const sseClients = new Map<string, SseClient>();
const activeAudits = new Set<string>();
let activeServer: Server | null = null;
let ttlWorkerTimer: NodeJS.Timeout | null = null;
let ttlSweepInFlight = false;
let ttlSweepPromise: Promise<Deal[]> | null = null;
let isShuttingDown = false;
let shutdownPromise: Promise<void> | null = null;

/**
 * Deriva un código numérico legible de 6 dígitos (ej. "482 917") sincronizado con la ventana
 * rotativa de 30s del token HMAC-SHA256 para el Pase de Liberación Dual.
 */
function buildReleasePass(dealId: string, nowMs: number = Date.now()): ReleasePassPayload {
  const rotating = generateRotatingHmacToken(dealId, { nowMs });
  const sixDigits = deriveNipFromHmacToken(rotating.token);
  const numericCode = `${sixDigits.slice(0, 3)} ${sixDigits.slice(3)}`;

  const qrPayload = JSON.stringify({
    protocol: 'PACTUM_RELEASE_V1',
    dealId: rotating.dealId,
    window: rotating.windowIndex,
    code: sixDigits,
    hmac: rotating.token,
    expiresAt: rotating.expiresAt,
  });

  return {
    ...rotating,
    numericCode,
    qrPayload,
  };
}

function writeSseFrame(res: Response, data: Record<string, unknown>, eventName?: string): void {
  if (res.writableEnded || res.destroyed) {
    return;
  }
  const serialized = JSON.stringify(data);
  if (eventName) {
    res.write(`event: ${eventName}\n`);
  }
  res.write(`data: ${serialized}\n\n`);
}

/**
 * Emite un evento en tiempo real a todos los suscriptores conectados a `GET /api/stream`.
 * Se envía como frame estándar (`data: ...`) con `type` explícito para evitar disparos duplicados
 * en clientes `EventSource` que escuchan tanto `onmessage` como eventos nombrados.
 */
export function broadcastSseEvent(
  type: string,
  payload: Record<string, unknown> = {},
  targetDealId?: string,
): void {
  const envelope: Record<string, unknown> = {
    type,
    timestamp: new Date().toISOString(),
    ...payload,
  };

  for (const [clientId, client] of sseClients.entries()) {
    if (client.res.writableEnded || client.res.destroyed) {
      clearInterval(client.heartbeatTimer);
      sseClients.delete(clientId);
      continue;
    }

    if (client.dealFilter && targetDealId && client.dealFilter !== targetDealId) {
      continue;
    }

    try {
      writeSseFrame(client.res, envelope);
    } catch {
      clearInterval(client.heartbeatTimer);
      sseClients.delete(clientId);
    }
  }
}

function sortDealsNewestFirst(deals: readonly Deal[]): Deal[] {
  return [...deals].sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
}

/**
 * Worker determinista de expiración TTL (300s):
 * Revisa tratos no terminales cuyo `expiresAt` haya vencido y los transiciona a `EXPIRED`.
 */
export async function sweepExpiredDeals(nowMs: number = Date.now()): Promise<Deal[]> {
  if (ttlSweepInFlight || isShuttingDown) {
    return [];
  }

  ttlSweepInFlight = true;
  const runSweep = async (): Promise<Deal[]> => {
    const expiredDeals: Deal[] = [];

    try {
      const deals = await getAllDeals();
      for (const deal of deals) {
        if (isTerminalState(deal.state)) {
          continue;
        }
        // No interrumpir un trato cuya auditoría multimodal Gemini está en vuelo
        if (activeAudits.has(deal.id)) {
          continue;
        }
        if (!isDealExpired(deal, nowMs)) {
          continue;
        }

        try {
          const latest = await getDealById(deal.id);
          if (!latest || isTerminalState(latest.state) || activeAudits.has(latest.id)) {
            continue;
          }
          if (!isDealExpired(latest, nowMs)) {
            continue;
          }

          const expired = transitionDeal(latest, 'EXPIRED', { now: nowMs });
          const saved = await saveDeal(expired);
          expiredDeals.push(saved);

          logJson('info', 'deal.expired', {
            dealId: saved.id,
            previousState: latest.state,
            expiresAt: saved.expiresAt,
          });

          broadcastSseEvent(
            'deal:expired',
            {
              deal: saved,
              dealId: saved.id,
              previousState: latest.state,
            },
            saved.id,
          );
        } catch {
          // Ignorar colisiones benignas si el trato cambió a estado terminal simultáneamente
        }
      }
    } finally {
      ttlSweepInFlight = false;
      ttlSweepPromise = null;
    }

    return expiredDeals;
  };

  ttlSweepPromise = runSweep();
  return ttlSweepPromise;
}

function getLocalBaseUrl(req: Request): string {
  if (activeServer) {
    const addr = activeServer.address() as AddressInfo | string | null;
    if (addr && typeof addr === 'object' && typeof addr.port === 'number') {
      return `http://127.0.0.1:${addr.port}`;
    }
  }
  const configuredPort = Number.parseInt(process.env.PORT ?? '3000', 10) || 3000;
  const hostHeader = req.get('host');
  if (hostHeader && /^(?:localhost|127\.0\.0\.1)(?::\d+)?$/i.test(hostHeader)) {
    return `http://${hostHeader}`;
  }
  return `http://127.0.0.1:${configuredPort}`;
}

export const app = express();

// Railway opera detrás de un reverse proxy; confiar en el primer salto para X-Forwarded-For / rate-limit
app.set('trust proxy', 1);

app.disable('x-powered-by');

// Rechazar nuevas peticiones de forma limpia durante graceful shutdown
app.use((_req: Request, res: Response, next: NextFunction) => {
  if (isShuttingDown) {
    res.setHeader('Connection', 'close');
    res.status(503).json({
      error: 'SERVER_SHUTTING_DOWN',
      message: 'El servidor está ejecutando un cierre limpio. Reintenta en unos segundos.',
    });
    return;
  }
  next();
});

// Helmet con Content-Security-Policy ajustada a los assets estáticos, Tailwind CDN, Google Fonts y QRCode de /public
app.use(
  helmet({
    crossOriginEmbedderPolicy: false,
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: [
          "'self'",
          "'unsafe-inline'",
          'https://cdn.tailwindcss.com',
          'https://cdn.jsdelivr.net',
        ],
        styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
        imgSrc: ["'self'", 'data:', 'blob:', 'https:'],
        mediaSrc: ["'self'", 'blob:', 'mediastream:'],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'self'"],
      },
    },
  }),
);

// Configuración CORS controlada por entorno
const corsOriginEnv = (process.env.CORS_ORIGIN ?? '*').trim();
app.use(
  cors({
    origin:
      corsOriginEnv === '*'
        ? true
        : corsOriginEnv.split(',').map((origin) => origin.trim()),
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'webhook-id',
      'webhook-timestamp',
      'webhook-signature',
    ],
  }),
);

// Captura exacta de `rawBody` antes del parseo JSON para validación criptográfica Standard Webhooks
app.use(
  express.json({
    limit: '5mb',
    type: ['application/json', 'application/*+json'],
    verify: (req, _res, buf) => {
      (req as RawBodyRequest).rawBody = buf.toString('utf8');
    },
  }),
);
app.use(express.urlencoded({ extended: true, limit: '5mb' }));

// Rate Limiting general para API REST (excluye canal persistente SSE y healthcheck)
const apiRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 240,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  skip: (req) => req.path === '/stream' || req.path === '/health',
  message: {
    error: 'RATE_LIMIT_EXCEEDED',
    message: 'Demasiadas solicitudes. Espera unos segundos antes de reintentar.',
  },
});

const aiRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 30,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: {
    error: 'AI_RATE_LIMIT_EXCEEDED',
    message: 'Límite de operaciones de IA alcanzado por minuto. Intenta nuevamente en breve.',
  },
});

app.use('/api', apiRateLimiter);

// Archivos estáticos de la interfaz Split-Screen en /public
app.use(express.static(PUBLIC_DIR));

// ============================================================================
// HEALTHCHECK: GET /health (y alias GET /api/health)
// ============================================================================
async function handleHealthCheck(_req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    await ensureDbInitialized();
    const [deals, integrity] = await Promise.all([getAllDeals(), verifyLedger()]);
    const geminiKey = (process.env.GEMINI_API_KEY ?? '').trim();
    const peyKey = (process.env.PEY_API_KEY ?? '').trim();

    res.status(200).json({
      status: 'ok',
      service: 'pactum-escrow-engine',
      timestamp: new Date().toISOString(),
      uptimeSeconds: Math.floor(process.uptime()),
      ttlSeconds: CODI_TTL_SECONDS,
      ai: {
        model: resolveGeminiModel(),
        configured:
          geminiKey.length > 0 && geminiKey !== 'your_gemini_api_key_here',
      },
      pey: {
        baseUrl: process.env.PEY_API_BASE_URL || 'https://api.pey.mx',
        liveConfigured: peyKey.length > 0 && peyKey !== 'your_pey_api_key_here',
      },
      ledger: {
        valid: integrity.valid,
        totalEntries: integrity.totalEntries,
        headHash: integrity.headHash,
        balances: integrity.balances,
      },
      deals: {
        total: deals.length,
        active: deals.filter((d) => !isTerminalState(d.state)).length,
      },
      sseClients: sseClients.size,
    });
  } catch (err) {
    next(err);
  }
}

app.get('/health', handleHealthCheck);
app.get('/api/health', handleHealthCheck);

// ============================================================================
// SERVER-SENT EVENTS (SSE): GET /api/stream (Heartbeats cada 15s)
// ============================================================================
app.get('/api/stream', async (req: Request, res: Response) => {
  res.status(200);
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders();

  const clientId = `sse_${randomBytes(6).toString('hex')}`;
  const dealFilter =
    typeof req.query.dealId === 'string' && req.query.dealId.trim().length > 0
      ? req.query.dealId.trim()
      : undefined;

  res.write('retry: 3000\n\n');

  const heartbeatTimer = setInterval(() => {
    if (res.writableEnded || res.destroyed) {
      clearInterval(heartbeatTimer);
      sseClients.delete(clientId);
      return;
    }
    const nowIso = new Date().toISOString();
    res.write(`: heartbeat ${nowIso}\n`);
    writeSseFrame(res, { type: 'heartbeat', timestamp: nowIso }, 'heartbeat');
  }, SSE_HEARTBEAT_INTERVAL_MS);

  sseClients.set(clientId, {
    id: clientId,
    res,
    dealFilter,
    heartbeatTimer,
  });

  try {
    await sweepExpiredDeals();
    const [deals, ledger, integrity] = await Promise.all([
      getAllDeals(),
      getLedger(),
      verifyLedger(),
    ]);
    const snapshotPayload = {
      type: 'snapshot',
      clientId,
      timestamp: new Date().toISOString(),
      deals: sortDealsNewestFirst(deals),
      ledger,
      integrity,
      balances: integrity.balances,
    };
    writeSseFrame(res, snapshotPayload);
  } catch {
    // Si falla la carga inicial, el canal SSE permanece vivo para eventos subsecuentes
  }

  req.on('close', () => {
    clearInterval(heartbeatTimer);
    sseClients.delete(clientId);
  });
});

// ============================================================================
// BOOTSTRAP SNAPSHOT: GET /api/state
// ============================================================================
async function handleBootstrapState(_req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    await sweepExpiredDeals();
    const [deals, ledger, integrity] = await Promise.all([
      getAllDeals(),
      getLedger(),
      verifyLedger(),
    ]);

    res.status(200).json({
      deals: sortDealsNewestFirst(deals),
      ledger,
      entries: ledger,
      integrity,
      balances: integrity.balances,
      ttlSeconds: CODI_TTL_SECONDS,
      serverTime: new Date().toISOString(),
    });
  } catch (err) {
    next(err);
  }
}

app.get('/api/state', handleBootstrapState);
app.get('/api/bootstrap', handleBootstrapState);

// ============================================================================
// TRATOS ESCROW (DEALS): Sección 5 de SPEC.md
// ============================================================================

// GET /api/deals — Lista todos los tratos (incluyendo los 2 seed históricos auditados)
app.get('/api/deals', async (_req: Request, res: Response, next: NextFunction) => {
  try {
    await sweepExpiredDeals();
    const deals = sortDealsNewestFirst(await getAllDeals());
    res.status(200).json({
      deals,
      total: deals.length,
      serverTime: new Date().toISOString(),
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/deals/:id — Detalle completo de un trato + asientos asociados + pase HMAC si fue liberado
app.get('/api/deals/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    await sweepExpiredDeals();
    const dealId = String(req.params.id ?? '').trim();
    const deal = await getDealById(dealId);
    if (!deal) {
      res.status(404).json({
        error: 'DEAL_NOT_FOUND',
        message: `No se encontró el trato "${dealId}".`,
      });
      return;
    }

    const dealLedger = await getLedgerByDealId(deal.id);
    const releasePass =
      (deal.state === 'READY_FOR_HANDSHAKE' || deal.state === 'VERIFIED_RELEASED') &&
      !deal.passBurned
        ? buildReleasePass(deal.id)
        : undefined;

    res.status(200).json({
      deal,
      ledger: dealLedger,
      releasePass,
      serverTime: new Date().toISOString(),
    });
  } catch (err) {
    next(err);
  }
});

// POST /api/deals/parse — Pre-estructuración opcional en seco con Agente 1
app.post(
  '/api/deals/parse',
  aiRateLimiter,
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const prompt = typeof req.body?.prompt === 'string' ? req.body.prompt : '';
      const parsed = await parseContract(prompt);
      res.status(200).json({
        contract: parsed,
        model: resolveGeminiModel(),
      });
    } catch (err) {
      next(err);
    }
  },
);

// POST /api/deals — Crea un trato estructurado por Gemini (DRAFT) y genera cobro CoDi 180s (AWAITING_CODI)
app.post(
  '/api/deals',
  aiRateLimiter,
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const rawPrompt =
        typeof req.body?.prompt === 'string'
          ? req.body.prompt
          : typeof req.body?.rawPrompt === 'string'
            ? req.body.rawPrompt
            : '';

      const phoneRaw =
        typeof req.body?.phoneNumber === 'string'
          ? req.body.phoneNumber.trim()
          : typeof req.body?.phone === 'string'
            ? req.body.phone.trim()
            : '';

      const requestedMethod =
        typeof req.body?.method === 'string' && req.body.method.toUpperCase() === 'PUSH'
          ? 'PUSH'
          : phoneRaw.length > 0
            ? 'PUSH'
            : 'QR';

      const draftOnly =
        req.body?.draftOnly === true || req.body?.autoCharge === false;

      // 1. Verificar integridad previa del Ledger antes de abrir nuevas órdenes financieras
      const ledgerCheck = await verifyLedger();
      if (!ledgerCheck.valid) {
        throw new LedgerIntegrityError(ledgerCheck);
      }

      // 2. Estructurar contrato con Gemini 3.5 Flashlight (blindado contra prompt injection en montos)
      const parsed = await parseContract(rawPrompt);

      // 3. Crear trato inicial en estado DRAFT con código reto criptográfico (ej. PT-42)
      const nowMs = Date.now();
      const nowIso = new Date(nowMs).toISOString();
      const dealId = `deal-${randomBytes(4).toString('hex')}`;
      const challengeCode = generateChallengeCode();

      const draftDeal: Deal = {
        id: dealId,
        title: parsed.title,
        rawPrompt: rawPrompt.trim(),
        amountCents: parsed.amountCents,
        criteria: parsed.criteria,
        challengeCode,
        state: 'DRAFT',
        createdAt: nowIso,
        updatedAt: nowIso,
      };

      await saveDeal(draftDeal);

      if (draftOnly) {
        broadcastSseEvent('deal:created', { deal: draftDeal, dealId }, dealId);
        res.status(201).json({
          deal: draftDeal,
          serverTime: nowIso,
        });
        return;
      }

      // 4. Emitir Mensaje de Cobro CoDi (QR o Push) hacia api.pey.mx con expiración de 180s
      const codiCharge = await createCodiCharge({
        dealId,
        amountCents: draftDeal.amountCents,
        concept: draftDeal.title,
        challengeCode: draftDeal.challengeCode,
        method: requestedMethod as CodiChargeMethod,
        phoneNumber: phoneRaw || undefined,
        expirationSeconds: CODI_TTL_SECONDS,
      });

      const awaitingDeal = transitionDeal(draftDeal, 'AWAITING_CODI', {
        now: nowMs,
        patch: {
          peyChargeId: codiCharge.peyChargeId,
          qrPayload: codiCharge.qrPayload,
          expiresAt: codiCharge.expiresAt,
        },
      });

      const savedDeal = await saveDeal(awaitingDeal);

      logJson('info', 'deal.created', {
        dealId: savedDeal.id,
        state: savedDeal.state,
        amountCents: savedDeal.amountCents,
        method: codiCharge.method,
        simulatedCodi: codiCharge.simulated,
      });

      broadcastSseEvent(
        'deal:created',
        {
          deal: savedDeal,
          dealId: savedDeal.id,
          codiCharge,
        },
        savedDeal.id,
      );

      res.status(201).json({
        deal: savedDeal,
        codiCharge,
        serverTime: new Date().toISOString(),
      });
    } catch (err) {
      next(err);
    }
  },
);

// POST /api/deals/:id/codi (y alias /charge) — Emite cobro CoDi 180s para un trato en DRAFT
async function handleCreateDealCodiCharge(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const dealId = String(req.params.id ?? '').trim();
    const deal = await getDealById(dealId);
    if (!deal) {
      res.status(404).json({
        error: 'DEAL_NOT_FOUND',
        message: `No se encontró el trato "${dealId}".`,
      });
      return;
    }

    if (deal.state !== 'DRAFT' && deal.state !== 'AWAITING_CODI') {
      res.status(409).json({
        error: 'INVALID_DEAL_STATE',
        message: `No se puede emitir cobro CoDi para un trato en estado ${deal.state}.`,
      });
      return;
    }

    const phoneRaw =
      typeof req.body?.phoneNumber === 'string'
        ? req.body.phoneNumber.trim()
        : typeof req.body?.phone === 'string'
          ? req.body.phone.trim()
          : '';

    const method: CodiChargeMethod =
      (typeof req.body?.method === 'string' && req.body.method.toUpperCase() === 'PUSH') ||
      phoneRaw.length > 0
        ? 'PUSH'
        : 'QR';

    const codiCharge = await createCodiCharge({
      dealId: deal.id,
      amountCents: deal.amountCents,
      concept: deal.title,
      challengeCode: deal.challengeCode,
      method,
      phoneNumber: phoneRaw || undefined,
      expirationSeconds: CODI_TTL_SECONDS,
    });

    const nowMs = Date.now();
    const updatedDeal =
      deal.state === 'DRAFT'
        ? transitionDeal(deal, 'AWAITING_CODI', {
            now: nowMs,
            patch: {
              peyChargeId: codiCharge.peyChargeId,
              qrPayload: codiCharge.qrPayload,
              expiresAt: codiCharge.expiresAt,
            },
          })
        : {
            ...deal,
            peyChargeId: codiCharge.peyChargeId,
            qrPayload: codiCharge.qrPayload,
            expiresAt: codiCharge.expiresAt,
            updatedAt: new Date(nowMs).toISOString(),
          };

    const savedDeal = await saveDeal(updatedDeal);

    broadcastSseEvent(
      'deal:updated',
      {
        deal: savedDeal,
        dealId: savedDeal.id,
        codiCharge,
      },
      savedDeal.id,
    );

    res.status(200).json({
      deal: savedDeal,
      codiCharge,
      serverTime: new Date().toISOString(),
    });
  } catch (err) {
    next(err);
  }
}

app.post('/api/deals/:id/codi', handleCreateDealCodiCharge);
app.post('/api/deals/:id/charge', handleCreateDealCodiCharge);
app.post('/api/deals/:id/fund', handleCreateDealCodiCharge);

// ============================================================================
// WEBHOOK STANDARD WEBHOOKS DE PEY: POST /api/webhook-pey
// ============================================================================
async function handlePeyWebhook(
  req: RawBodyRequest,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const rawBody =
    typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body ?? {});

  logJson('info', 'webhook.pey.received', {
    method: req.method,
    path: req.originalUrl,
    webhookId: req.headers['webhook-id'] ?? null,
    webhookTimestamp: req.headers['webhook-timestamp'] ?? null,
    hasSignature: Boolean(req.headers['webhook-signature']),
    contentType: req.headers['content-type'] ?? null,
    rawBodyLength: Buffer.byteLength(rawBody, 'utf8'),
  });

  try {
    const result = await processPeyWebhook(rawBody, req.headers);

    logJson('info', 'webhook.pey.processed', {
      webhookId: result.webhookId,
      event: result.event,
      dealId: result.deal.id,
      dealState: result.deal.state,
      idempotent: result.idempotent,
      paidCents: result.paidCents,
      expectedCents: result.expectedCents,
    });

    if (!result.idempotent) {
      const [ledger, integrity] = await Promise.all([getLedger(), verifyLedger()]);
      broadcastSseEvent(
        'deal:funded',
        {
          deal: result.deal,
          dealId: result.deal.id,
          webhookId: result.webhookId,
          ledgerEntry: result.ledgerEntry,
          ledger,
          integrity,
          balances: integrity.balances,
        },
        result.deal.id,
      );
    }

    res.status(200).json({
      ok: true,
      processed: result.processed,
      idempotent: result.idempotent,
      webhookId: result.webhookId,
      event: result.event,
      paidCents: result.paidCents,
      expectedCents: result.expectedCents,
      deal: result.deal,
      ledgerEntry: result.ledgerEntry,
      balances: result.balances,
    });
  } catch (err) {
    next(err);
  }
}

app.post('/api/webhook-pey', handlePeyWebhook);
app.post('/api/webhooks/pey', handlePeyWebhook);

// ============================================================================
// SANDBOX WEBHOOK SIMULATOR: POST /api/sandbox/simulate-webhook/:id
// Firma localmente un webhook real con PEY_WEBHOOK_SECRET y lo envía a /api/webhook-pey
// ============================================================================
async function handleSandboxSimulateWebhook(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const dealId = String(req.params.id ?? req.body?.dealId ?? '').trim();
    const deal = await getDealById(dealId);
    if (!deal) {
      res.status(404).json({
        error: 'DEAL_NOT_FOUND',
        message: `No se encontró el trato "${dealId}" para simular el webhook CoDi.`,
      });
      return;
    }

    const customPaidCents =
      typeof req.body?.paidCents === 'number' ? req.body.paidCents : undefined;
    const customWebhookId =
      typeof req.body?.webhookId === 'string' ? req.body.webhookId : undefined;

    const signedEnvelope = buildSignedPeyWebhook({
      deal,
      paidCents: customPaidCents,
      webhookId: customWebhookId,
    });

    const targetUrl = `${getLocalBaseUrl(req)}/api/webhook-pey`;
    const webhookResponse = await fetch(targetUrl, {
      method: 'POST',
      headers: signedEnvelope.headers,
      body: signedEnvelope.rawBody,
    });

    const responseJson = (await webhookResponse.json().catch(() => ({}))) as Record<
      string,
      unknown
    >;

    res.status(webhookResponse.status).json({
      simulated: true,
      dispatchedTo: '/api/webhook-pey',
      webhookHeaders: {
        'webhook-id': signedEnvelope.headers['webhook-id'],
        'webhook-timestamp': signedEnvelope.headers['webhook-timestamp'],
        'webhook-signature': signedEnvelope.headers['webhook-signature'],
      },
      webhookResponse: responseJson,
      ...responseJson,
    });
  } catch (err) {
    next(err);
  }
}

app.post('/api/sandbox/simulate-webhook/:id', handleSandboxSimulateWebhook);
app.post('/api/deals/:id/simulate-webhook', handleSandboxSimulateWebhook);
app.post('/api/deals/:id/simulate-codi', handleSandboxSimulateWebhook);

// ============================================================================
// AUDITORÍA MULTIMODAL & LIBERACIÓN CONDICIONAL: POST /api/deals/:id/evidence
// ============================================================================
async function handleDealEvidenceSubmission(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const dealId = String(req.params.id ?? '').trim();

  try {
    const deal = await getDealById(dealId);
    if (!deal) {
      res.status(404).json({
        error: 'DEAL_NOT_FOUND',
        message: `No se encontró el trato "${dealId}".`,
      });
      return;
    }

    const nowMs = Date.now();
    if (isDealExpired(deal, nowMs)) {
      if (!isTerminalState(deal.state)) {
        const expiredDeal = transitionDeal(deal, 'EXPIRED', { now: nowMs });
        await saveDeal(expiredDeal);
        broadcastSseEvent('deal:expired', { deal: expiredDeal, dealId }, dealId);
      }
      throw new DealExpiredError(deal.id, deal.expiresAt ?? new Date(nowMs).toISOString());
    }

    if (deal.state !== 'FUNDS_LOCKED') {
      res.status(409).json({
        error: 'INVALID_DEAL_STATE',
        message: `El trato debe estar en estado FUNDS_LOCKED para recibir evidencia (estado actual: ${deal.state}).`,
      });
      return;
    }

    // Verificar integridad de la cadena SHA-256 antes de procesar liberación
    const preAuditIntegrity = await verifyLedger();
    if (!preAuditIntegrity.valid) {
      throw new LedgerIntegrityError(preAuditIntegrity);
    }

    const imageBase64 =
      typeof req.body?.imageBase64 === 'string'
        ? req.body.imageBase64
        : typeof req.body?.evidenceImageBase64 === 'string'
          ? req.body.evidenceImageBase64
          : typeof req.body?.image === 'string'
            ? req.body.image
            : '';

    const mimeType =
      typeof req.body?.mimeType === 'string' && req.body.mimeType.trim().length > 0
        ? req.body.mimeType.trim()
        : 'image/jpeg';

    if (!imageBase64.trim()) {
      res.status(400).json({
        error: 'MISSING_EVIDENCE_IMAGE',
        message: 'Se requiere imageBase64 en el cuerpo de la petición.',
      });
      return;
    }

    const storedDataUrl = imageBase64.startsWith('data:')
      ? imageBase64
      : `data:${mimeType};base64,${imageBase64.trim()}`;

    // 1. Transición intermedia FUNDS_LOCKED -> EVIDENCE_SUBMITTED + notificación SSE para activar escáner láser
    activeAudits.add(deal.id);
    const submittedDeal = transitionDeal(deal, 'EVIDENCE_SUBMITTED', {
      now: nowMs,
      patch: {
        evidenceImageBase64: storedDataUrl,
      },
    });
    await saveDeal(submittedDeal);

    broadcastSseEvent(
      'deal:auditing',
      {
        deal: submittedDeal,
        dealId: submittedDeal.id,
      },
      submittedDeal.id,
    );

    // 2. Auditoría multimodal con Gemini 3.5 Flashlight (AbortController 10s + verificación física de código reto)
    const aiAudit = await auditEvidence(
      imageBase64,
      mimeType,
      submittedDeal.criteria,
      submittedDeal.challengeCode,
    );

    const finishedAtMs = Date.now();

    if (aiAudit.approved && aiAudit.challengeDetected) {
      // 3A. Doble candado: dejar fondos aún en CUSTODIA_ESCROW y habilitar READY_FOR_HANDSHAKE
      const readyDeal = transitionDeal(submittedDeal, 'READY_FOR_HANDSHAKE', {
        now: finishedAtMs,
        patch: {
          aiAudit,
          expiresAt: computeExpiresAt(finishedAtMs, CODI_TTL_SECONDS),
        },
      });
      const savedReady = await saveDeal(readyDeal);
      const releasePass = buildReleasePass(savedReady.id, finishedAtMs);

      logJson('info', 'deal.evidence.audited', {
        dealId: savedReady.id,
        state: savedReady.state,
        approved: true,
        challengeDetected: aiAudit.challengeDetected,
        confidence: aiAudit.confidence,
      });

      broadcastSseEvent(
        'deal:ready_for_handshake',
        {
          deal: savedReady,
          dealId: savedReady.id,
          aiAudit,
          releasePass,
        },
        savedReady.id,
      );

      res.status(200).json({
        approved: true,
        state: savedReady.state,
        deal: savedReady,
        aiAudit,
        releasePass,
      });
      return;
    }

    // 3B. Evidencia rechazada: retener fondos en CUSTODIA_ESCROW y transicionar a REJECTED
    const rejectedDeal = transitionDeal(submittedDeal, 'REJECTED', {
      now: finishedAtMs,
      patch: { aiAudit },
    });
    const savedRejected = await saveDeal(rejectedDeal);

    logJson('info', 'deal.evidence.audited', {
      dealId: savedRejected.id,
      state: savedRejected.state,
      approved: false,
      challengeDetected: aiAudit.challengeDetected,
      confidence: aiAudit.confidence,
    });

    broadcastSseEvent(
      'deal:rejected',
      {
        deal: savedRejected,
        dealId: savedRejected.id,
        aiAudit,
      },
      savedRejected.id,
    );

    res.status(200).json({
      approved: false,
      deal: savedRejected,
      aiAudit,
    });
  } catch (err) {
    // Si la llamada a Gemini falló por red/timeout/config después de pasar a EVIDENCE_SUBMITTED,
    // revertir de forma segura a FUNDS_LOCKED (si sigue dentro del TTL) para no dejar fondos bloqueados sin dictamen
    if (activeAudits.has(dealId)) {
      try {
        const current = await getDealById(dealId);
        if (current && current.state === 'EVIDENCE_SUBMITTED') {
          const rollbackState = isDealExpired(current) ? 'EXPIRED' : 'FUNDS_LOCKED';
          const recovered: Deal = {
            ...current,
            state: rollbackState,
            updatedAt: new Date().toISOString(),
          };
          const savedRecovered = await saveDeal(recovered);
          broadcastSseEvent('deal:updated', { deal: savedRecovered, dealId }, dealId);
        }
      } catch {
        // Ignorar error secundario en recuperación
      }
    }
    next(err);
  } finally {
    activeAudits.delete(dealId);
  }
}

app.post('/api/deals/:id/evidence', aiRateLimiter, handleDealEvidenceSubmission);
app.post('/api/deals/:id/audit', aiRateLimiter, handleDealEvidenceSubmission);

// ============================================================================
// PASE DE LIBERACIÓN DUAL HMAC-SHA256 ROTATIVO (30s, VENTANA T y T-1 + QUEMA)
// ============================================================================
async function handleGetDealHmacPass(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const dealId = String(req.params.id ?? '').trim();
    const deal = await getDealById(dealId);
    if (!deal) {
      res.status(404).json({
        error: 'DEAL_NOT_FOUND',
        message: `No se encontró el trato "${dealId}".`,
      });
      return;
    }

    if (deal.passBurned === true || deal.state === 'FULFILLED') {
      res.status(409).json({
        error: 'TOKEN_ALREADY_BURNED',
        message: 'El pase de liberación ya fue quemado y validado.',
        passBurned: true,
        burnedAt: deal.burnedAt,
      });
      return;
    }

    if (deal.state !== 'READY_FOR_HANDSHAKE' && deal.state !== 'VERIFIED_RELEASED') {
      res.status(409).json({
        error: 'DEAL_NOT_RELEASED',
        message: `El pase HMAC rotativo solo se emite en READY_FOR_HANDSHAKE o VERIFIED_RELEASED (actual: ${deal.state}).`,
      });
      return;
    }

    const releasePass = buildReleasePass(deal.id);
    res.status(200).json({
      releasePass,
      ...releasePass,
    });
  } catch (err) {
    next(err);
  }
}

app.get('/api/deals/:id/hmac', handleGetDealHmacPass);
app.get('/api/deals/:id/token', handleGetDealHmacPass);
app.get('/api/deals/:id/hmac-token', handleGetDealHmacPass);
app.get('/api/deals/:id/release-token', handleGetDealHmacPass);
app.get('/api/deals/:id/pass', handleGetDealHmacPass);
app.get('/api/tokens/:id', handleGetDealHmacPass);

async function handleVerifyAndBurnHmacPass(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const dealId = String(req.params.id ?? req.body?.dealId ?? '').trim();
    const deal = await getDealById(dealId);
    if (!deal) {
      res.status(404).json({
        error: 'DEAL_NOT_FOUND',
        message: `No se encontró el trato "${dealId}".`,
      });
      return;
    }

    if (deal.passBurned === true || deal.state === 'FULFILLED') {
      res.status(409).json({
        valid: false,
        dealId: deal.id,
        reason: 'TOKEN_ALREADY_BURNED',
        error: 'TOKEN_ALREADY_BURNED',
        message: 'El pase de liberación ya fue quemado y validado.',
        passBurned: true,
        burnedAt: deal.burnedAt,
      });
      return;
    }

    if (deal.state !== 'READY_FOR_HANDSHAKE' && deal.state !== 'VERIFIED_RELEASED') {
      res.status(409).json({
        error: 'DEAL_NOT_READY_FOR_HANDSHAKE',
        message: `Solo pueden validarse entregas en estado READY_FOR_HANDSHAKE o VERIFIED_RELEASED (actual: ${deal.state}).`,
      });
      return;
    }

    const rawQrPayload = typeof req.body?.qrPayload === 'string' ? req.body.qrPayload.trim() : '';
    const rawPin =
      typeof req.body?.pin === 'string'
        ? req.body.pin.trim()
        : typeof req.body?.nip === 'string'
          ? req.body.nip.trim()
          : typeof req.body?.code === 'string'
            ? req.body.code.trim()
            : '';
    const rawToken = typeof req.body?.token === 'string' ? req.body.token.trim() : '';

    let extractedToken = rawToken;
    let verificationMethod: 'QR' | 'NIP' | 'TOKEN' = rawPin ? 'NIP' : 'TOKEN';

    if (rawQrPayload) {
      verificationMethod = 'QR';
      try {
        const parsedQr = JSON.parse(rawQrPayload) as Record<string, unknown>;
        if (
          typeof parsedQr.dealId === 'string' &&
          parsedQr.dealId.trim().length > 0 &&
          parsedQr.dealId.trim() !== deal.id
        ) {
          res.status(401).json({
            valid: false,
            dealId: deal.id,
            reason: 'TOKEN_DEAL_MISMATCH',
            error: 'TOKEN_DEAL_MISMATCH',
            message: 'El código QR no corresponde a este trato.',
          });
          return;
        }
        if (typeof parsedQr.hmac === 'string' && parsedQr.hmac.trim().length > 0) {
          extractedToken = parsedQr.hmac.trim();
        } else if (typeof parsedQr.token === 'string' && parsedQr.token.trim().length > 0) {
          extractedToken = parsedQr.token.trim();
        } else {
          extractedToken = '';
        }
      } catch {
        // Si no es JSON, tratar como token HMAC crudo
        extractedToken = rawQrPayload;
      }
    }

    const consume = req.body?.consume !== false;
    const verification = rawQrPayload
      ? verifyRotatingHmacToken(deal.id, extractedToken, { consume })
      : rawPin
        ? verifyRotatingHmacPin(deal.id, rawPin, { consume })
        : verifyRotatingHmacToken(deal.id, extractedToken, { consume });

    if (!verification.valid) {
      // Para la ruta de UI (/verify-token) devolvemos 200 con valid:false para mostrar el dictamen estructurado;
      // para rutas REST estrictas (/verify-hmac, /burn-token, /confirm-handshake) devolvemos 409/401.
      const isUiVerdictRoute = req.path.endsWith('/verify-token') || req.path.endsWith('/token/verify');
      const status = isUiVerdictRoute
        ? 200
        : verification.reason === 'TOKEN_ALREADY_USED'
          ? 409
          : 401;
      res.status(status).json({
        ...verification,
        method: verificationMethod,
        error: verification.reason ?? 'TOKEN_INVALID',
        message: `Credencial rechazada: ${verification.reason ?? 'TOKEN_INVALID'}`,
        verification,
      });
      return;
    }

    if (consume) {
      const burnedAtMs = Date.now();
      const burnedAt = new Date(burnedAtMs).toISOString();

      let releaseLedgerEntry = undefined;
      if (deal.state === 'READY_FOR_HANDSHAKE') {
        const releaseLedger = await recordFundsReleased({
          dealId: deal.id,
          amountCents: deal.amountCents,
          requestId: `release-${deal.id}`,
          timestamp: burnedAt,
        });
        releaseLedgerEntry = releaseLedger.entry;
      }

      const burnLedger = await recordPassBurned({
        dealId: deal.id,
        requestId: `burn-${deal.id}`,
        timestamp: burnedAt,
      });

      const savedDeal =
        deal.state === 'READY_FOR_HANDSHAKE'
          ? await saveDeal(
              transitionDeal(deal, 'FULFILLED', {
                now: burnedAtMs,
                patch: {
                  passBurned: true,
                  burnedAt,
                },
              }),
            )
          : await saveDeal({
              ...deal,
              passBurned: true,
              burnedAt,
              updatedAt: burnedAt,
            });

      const [ledger, integrity] = await Promise.all([getLedger(), verifyLedger()]);

      logJson('info', 'deal.handshake.fulfilled', {
        dealId: savedDeal.id,
        state: savedDeal.state,
        method: verificationMethod,
        matchedWindow: verification.matchedWindow ?? null,
        amountCents: savedDeal.amountCents,
        ledgerValid: integrity.valid,
      });

      broadcastSseEvent(
        'deal:fulfilled',
        {
          deal: savedDeal,
          dealId: savedDeal.id,
          passBurned: true,
          burnedAt,
          method: verificationMethod,
          matchedWindow: verification.matchedWindow,
          consumed: verification.consumed,
          ledgerEntry: burnLedger.entry,
          releaseLedgerEntry,
          ledger,
          integrity,
          balances: integrity.balances,
        },
        savedDeal.id,
      );

      res.status(200).json({
        ...verification,
        method: verificationMethod,
        verification,
        passBurned: true,
        burnedAt,
        deal: savedDeal,
        ledgerEntry: burnLedger.entry,
        releaseLedgerEntry,
        ledger,
        integrity,
        balances: integrity.balances,
      });
      return;
    }

    res.status(200).json({
      ...verification,
      method: verificationMethod,
      verification,
    });
  } catch (err) {
    next(err);
  }
}

app.post('/api/deals/:id/confirm-handshake', handleVerifyAndBurnHmacPass);
app.post('/api/deals/:id/verify-hmac', handleVerifyAndBurnHmacPass);
app.post('/api/deals/:id/burn-token', handleVerifyAndBurnHmacPass);
app.post('/api/deals/:id/verify-token', handleVerifyAndBurnHmacPass);
app.post('/api/deals/:id/token/verify', handleVerifyAndBurnHmacPass);
app.post('/api/tokens/verify', handleVerifyAndBurnHmacPass);
app.post('/api/hmac/verify', handleVerifyAndBurnHmacPass);

// ============================================================================
// BÓVEDA LEDGER SHA-256, VERIFICADOR, TAMPER TEST Y RESET SEED
// ============================================================================
app.get('/api/ledger', async (_req: Request, res: Response, next: NextFunction) => {
  try {
    const [entries, integrity] = await Promise.all([getLedger(), verifyLedger()]);
    res.status(200).json({
      entries,
      ledger: entries,
      integrity,
      valid: integrity.valid,
      balances: integrity.balances,
      serverTime: new Date().toISOString(),
    });
  } catch (err) {
    next(err);
  }
});

app.get('/api/ledger/verify', async (_req: Request, res: Response, next: NextFunction) => {
  try {
    const integrity = await verifyLedger();
    res.status(200).json({
      valid: integrity.valid,
      integrity,
      balances: integrity.balances,
      serverTime: new Date().toISOString(),
    });
  } catch (err) {
    next(err);
  }
});

async function handleLedgerTamperTest(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const entryIndex =
      typeof req.body?.entryIndex === 'number' ? req.body.entryIndex : undefined;
    const deltaCents =
      typeof req.body?.deltaCents === 'number' ? req.body.deltaCents : 100;

    const tamperResult = await tamperTest({
      entryIndex,
      deltaCents,
      persist: true,
    });
    const entries = await getLedger();

    logJson('warn', 'ledger.tampered', {
      tamperedIndex: tamperResult.tamperedIndex,
      dealId: tamperResult.dealId,
      deltaCents,
      valid: tamperResult.integrityReport.valid,
      brokenAtIndex: tamperResult.integrityReport.brokenAtIndex,
    });

    broadcastSseEvent('ledger:tampered', {
      tamperResult,
      entries,
      ledger: entries,
      integrity: tamperResult.integrityReport,
      balances: tamperResult.integrityReport.balances,
    });

    res.status(200).json({
      tampered: true,
      tamperResult,
      entries,
      ledger: entries,
      integrity: tamperResult.integrityReport,
      valid: tamperResult.integrityReport.valid,
      balances: tamperResult.integrityReport.balances,
    });
  } catch (err) {
    next(err);
  }
}

app.post('/api/ledger/tamper', handleLedgerTamperTest);
app.post('/api/ledger/tamper-test', handleLedgerTamperTest);
app.post('/api/sandbox/tamper', handleLedgerTamperTest);
app.post('/api/sandbox/tamper-test', handleLedgerTamperTest);
app.post('/api/tamper', handleLedgerTamperTest);

async function handleLedgerReset(
  _req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const { db, integrity } = await resetSeed();
    const sortedDeals = sortDealsNewestFirst(db.deals);

    logJson('info', 'ledger.restored', {
      totalDeals: sortedDeals.length,
      totalEntries: db.ledger.length,
      valid: integrity.valid,
    });

    broadcastSseEvent('ledger:restored', {
      deals: sortedDeals,
      entries: db.ledger,
      ledger: db.ledger,
      integrity,
      balances: integrity.balances,
    });

    res.status(200).json({
      restored: true,
      deals: sortedDeals,
      entries: db.ledger,
      ledger: db.ledger,
      integrity,
      valid: integrity.valid,
      balances: integrity.balances,
    });
  } catch (err) {
    next(err);
  }
}

app.post('/api/ledger/reset', handleLedgerReset);
app.post('/api/ledger/restore', handleLedgerReset);
app.post('/api/ledger/reset-seed', handleLedgerReset);
app.post('/api/sandbox/reset', handleLedgerReset);
app.post('/api/reset', handleLedgerReset);

// Ruta raíz SPA (soporta deep-links /?deal=<id>&view=provider)
app.get('/', (_req: Request, res: Response) => {
  res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
});

// 404 JSON para rutas /api inexistentes
app.use('/api/*', (req: Request, res: Response) => {
  res.status(404).json({
    error: 'ENDPOINT_NOT_FOUND',
    message: `Ruta API no encontrada: ${req.method} ${req.originalUrl}`,
  });
});

// ============================================================================
// MANEJADOR GLOBAL DE ERRORES TIPADOS (CERO STACK TRACES EN PRODUCCIÓN)
// ============================================================================
app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
  if (res.headersSent) {
    return;
  }

  const isProduction = (process.env.NODE_ENV ?? '').trim() === 'production';
  const requestMeta = {
    method: req.method,
    path: req.originalUrl,
  };

  if (err instanceof PeyGatewayError) {
    logJson(err.statusCode >= 500 ? 'error' : 'warn', 'http.error', {
      ...requestMeta,
      statusCode: err.statusCode,
      errorCode: err.code,
      message: redactSensitiveString(err.message),
      upstreamStatus: err.upstreamStatus,
    });

    const errorResponse: Record<string, unknown> = {
      code: err.code,
      error: err.code,
      message: redactSensitiveString(err.message),
      details: err.details,
    };
    if (err.upstreamStatus !== undefined) {
      errorResponse.upstreamStatus = err.upstreamStatus;
    }
    if (!isProduction && err.upstreamBody !== undefined) {
      errorResponse.upstreamBody = err.upstreamBody;
    }
    res.status(err.statusCode).json(errorResponse);
    return;
  }

  if (err instanceof GeminiOrchestratorError) {
    logJson(err.statusCode >= 500 ? 'error' : 'warn', 'http.error', {
      ...requestMeta,
      statusCode: err.statusCode,
      errorCode: err.code,
      message: redactSensitiveString(err.message),
    });

    res.status(err.statusCode).json({
      code: err.code,
      error: err.message,
      errorCode: err.code,
      message: err.message,
    });
    return;
  }

  if (err instanceof InvalidStateTransitionError) {
    logJson('warn', 'http.error', {
      ...requestMeta,
      statusCode: 409,
      errorCode: err.code,
      fromState: err.fromState,
      toState: err.toState,
    });

    res.status(409).json({
      error: err.code,
      message: err.message,
      fromState: err.fromState,
      toState: err.toState,
    });
    return;
  }

  if (err instanceof DealExpiredError) {
    logJson('warn', 'http.error', {
      ...requestMeta,
      statusCode: 409,
      errorCode: err.code,
      dealId: err.dealId,
      expiresAt: err.expiresAt,
    });

    res.status(409).json({
      error: err.code,
      message: err.message,
      dealId: err.dealId,
      expiresAt: err.expiresAt,
    });
    return;
  }

  if (err instanceof LedgerIntegrityError) {
    logJson('error', 'http.error', {
      ...requestMeta,
      statusCode: 409,
      errorCode: err.code,
      brokenAtIndex: err.report.brokenAtIndex,
    });

    res.status(409).json({
      error: err.code,
      message: err.message,
      integrity: err.report,
    });
    return;
  }

  if (err instanceof LedgerError) {
    logJson('warn', 'http.error', {
      ...requestMeta,
      statusCode: 400,
      errorCode: err.code,
      message: err.message,
    });

    res.status(400).json({
      error: err.code,
      message: err.message,
    });
    return;
  }

  const maybeHttpError = err as Error & {
    status?: number;
    statusCode?: number;
    type?: string;
  };
  if (maybeHttpError?.type === 'entity.too.large') {
    logJson('warn', 'http.error', {
      ...requestMeta,
      statusCode: 413,
      errorCode: 'PAYLOAD_TOO_LARGE',
    });

    res.status(413).json({
      error: 'PAYLOAD_TOO_LARGE',
      message: 'El cuerpo JSON excede el límite máximo permitido de 5 MB.',
    });
    return;
  }

  if (maybeHttpError instanceof SyntaxError && maybeHttpError.status === 400) {
    logJson('warn', 'http.error', {
      ...requestMeta,
      statusCode: 400,
      errorCode: 'INVALID_JSON_BODY',
    });

    res.status(400).json({
      error: 'INVALID_JSON_BODY',
      message: 'El cuerpo de la petición no contiene JSON válido.',
    });
    return;
  }

  const explicitStatus =
    typeof maybeHttpError?.statusCode === 'number'
      ? maybeHttpError.statusCode
      : typeof maybeHttpError?.status === 'number'
        ? maybeHttpError.status
        : 500;
  const statusCode =
    explicitStatus >= 400 && explicitStatus <= 599 ? explicitStatus : 500;

  logJson('error', 'http.unhandled_error', {
    ...requestMeta,
    statusCode,
    error: formatErrorForLog(err, true),
  });

  if (isProduction) {
    res.status(statusCode).json({
      error: statusCode >= 500 ? 'INTERNAL_SERVER_ERROR' : 'REQUEST_ERROR',
      message:
        statusCode >= 500
          ? 'Error interno procesando la operación en PACTUM.'
          : 'No fue posible procesar la solicitud.',
    });
    return;
  }

  res.status(statusCode).json({
    error: statusCode >= 500 ? 'INTERNAL_SERVER_ERROR' : 'REQUEST_ERROR',
    message: 'Error interno procesando la operación en PACTUM.',
    detail:
      err instanceof Error
        ? redactSensitiveString(err.message)
        : redactSensitiveString(String(err)),
  });
});

// ============================================================================
// CICLO DE VIDA DEL SERVIDOR, VALIDACIÓN FAIL-FAST & GRACEFUL SHUTDOWN
// ============================================================================
export async function startServer(
  port: number = Number.parseInt(process.env.PORT ?? '3000', 10) || 3000,
): Promise<Server> {
  let envReport: EnvValidationReport;
  try {
    envReport = validateEnvironment(process.env);
  } catch (err) {
    if (err instanceof EnvironmentValidationError) {
      logJson('error', 'env.validation.failed', {
        nodeEnv: (process.env.NODE_ENV ?? 'development').trim() || 'development',
        missing: err.missing,
        invalid: err.invalid,
      });
    }
    throw err;
  }

  if (envReport.warnings.length > 0) {
    logJson('warn', 'env.validation.warn', {
      nodeEnv: envReport.nodeEnv,
      strict: envReport.strict,
      warnings: envReport.warnings,
    });
  } else {
    logJson('info', 'env.validation.ok', {
      nodeEnv: envReport.nodeEnv,
      strict: envReport.strict,
    });
  }

  isShuttingDown = false;
  await ensureDbInitialized();
  await sweepExpiredDeals();

  if (!ttlWorkerTimer) {
    ttlWorkerTimer = setInterval(() => {
      void sweepExpiredDeals();
    }, TTL_WORKER_INTERVAL_MS);
    ttlWorkerTimer.unref();
  }

  return new Promise<Server>((resolve, reject) => {
    const srv = app.listen(port, () => {
      activeServer = srv;
      const addr = srv.address() as AddressInfo | null;
      const boundPort = addr?.port ?? port;
      logJson('info', 'server.started', {
        port: boundPort,
        url: `http://localhost:${boundPort}`,
        nodeEnv: envReport.nodeEnv,
        geminiModel: resolveGeminiModel(),
        ttlSeconds: CODI_TTL_SECONDS,
      });
      resolve(srv);
    });
    srv.on('error', reject);
  });
}

/**
 * Cierre limpio (graceful shutdown):
 * 1. Marca el servidor en apagado (rechaza tráfico nuevo con 503).
 * 2. Detiene el worker de TTL y cierra todas las conexiones SSE activas.
 * 3. Cierra el servidor HTTP esperando peticiones en vuelo.
 * 4. Espera cualquier barrido TTL pendiente y drena el mutex de `/storage/db.ts`.
 */
export async function stopServer(reason = 'manual'): Promise<void> {
  if (shutdownPromise) {
    return shutdownPromise;
  }

  const startedAtMs = Date.now();
  isShuttingDown = true;

  shutdownPromise = (async () => {
    try {
      logJson('info', 'server.shutdown.start', {
        reason,
        activeSseClients: sseClients.size,
        activeAudits: activeAudits.size,
      });

      if (ttlWorkerTimer) {
        clearInterval(ttlWorkerTimer);
        ttlWorkerTimer = null;
      }

      let closedSseClients = 0;
      const shutdownIso = new Date().toISOString();
      for (const [clientId, client] of sseClients.entries()) {
        clearInterval(client.heartbeatTimer);
        if (!client.res.writableEnded && !client.res.destroyed) {
          try {
            writeSseFrame(client.res, {
              type: 'server:shutdown',
              reason,
              timestamp: shutdownIso,
            });
            client.res.end();
          } catch {
            // Ignorar error de socket ya cerrado por el cliente
          }
        }
        sseClients.delete(clientId);
        closedSseClients += 1;
      }

      logJson('info', 'server.shutdown.sse_closed', {
        closedClients: closedSseClients,
      });

      if (activeServer) {
        const srv = activeServer;
        activeServer = null;
        if (typeof srv.closeIdleConnections === 'function') {
          srv.closeIdleConnections();
        }
        await new Promise<void>((resolve, reject) => {
          srv.close((err) => (err ? reject(err) : resolve()));
        });
      }

      if (ttlSweepPromise) {
        await ttlSweepPromise.catch(() => undefined);
      }

      // Garantizar que ninguna escritura atómica en storage/db.ts quede a medias
      await waitForDbIdle();

      logJson('info', 'server.shutdown.db_drained', {
        reason,
      });

      logJson('info', 'server.shutdown.complete', {
        reason,
        durationMs: Date.now() - startedAtMs,
      });
    } finally {
      isShuttingDown = false;
      shutdownPromise = null;
    }
  })();

  return shutdownPromise;
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectExecution) {
  startServer().catch((err) => {
    logJson('error', 'server.startup.fatal', {
      error: formatErrorForLog(err, true),
    });
    process.exit(1);
  });

  const handleSignal = (signal: NodeJS.Signals): void => {
    const forceExitTimer = setTimeout(() => {
      logJson('error', 'server.shutdown.timeout', {
        signal,
        timeoutMs: GRACEFUL_SHUTDOWN_TIMEOUT_MS,
      });
      process.exit(1);
    }, GRACEFUL_SHUTDOWN_TIMEOUT_MS);
    forceExitTimer.unref();

    stopServer(signal)
      .then(() => {
        clearTimeout(forceExitTimer);
        process.exit(0);
      })
      .catch((err) => {
        clearTimeout(forceExitTimer);
        logJson('error', 'server.shutdown.error', {
          signal,
          error: formatErrorForLog(err, true),
        });
        process.exit(1);
      });
  };

  process.on('SIGINT', () => handleSignal('SIGINT'));
  process.on('SIGTERM', () => handleSignal('SIGTERM'));

  process.on('unhandledRejection', (reason) => {
    logJson('error', 'process.unhandled_rejection', {
      error: formatErrorForLog(reason, true),
    });
  });

  process.on('uncaughtException', (err) => {
    logJson('error', 'process.uncaught_exception', {
      error: formatErrorForLog(err, true),
    });
    stopServer('uncaughtException')
      .catch(() => undefined)
      .finally(() => process.exit(1));
  });
}
