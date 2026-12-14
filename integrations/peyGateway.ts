import { randomBytes } from 'node:crypto';
import { signStandardWebhook, verifyStandardWebhook } from '../core/cryptoGuard';
import { recordFundsLocked } from '../core/ledger';
import {
  computeExpiresAt,
  InvalidStateTransitionError,
  isDealExpired,
  transitionDeal,
} from '../core/stateMachine';
import type { Deal, LedgerBalances, LedgerEntry, WebhookHeaders } from '../core/types';
import {
  claimWebhookIdempotency,
  getAllDeals,
  getDealById,
  isWebhookProcessed,
  readDb,
  saveDeal,
} from '../storage/db';

export const CODI_TTL_SECONDS = 300;
export const PEY_MIN_EXPIRATION_SECONDS = 360;
export const DEFAULT_PEY_API_BASE_URL = 'https://api.pey.mx';
const PEY_HTTP_TIMEOUT_MS = 10_000;

const DEV_FALLBACK_WEBHOOK_SECRET = `whsec_${Buffer.from(
  'pactum-dev-standard-webhook-secret-key-32b',
  'utf8',
).toString('base64')}`;

const SUPPORTED_PAYMENT_EVENTS = new Set<string>([
  'codi.qr.payment_received',
  'codi.pn.payment_received',
  'codi.payment_received',
  'payment.succeeded',
]);

export type CodiChargeMethod = 'QR' | 'PUSH';

export interface CreateCodiChargeInput {
  dealId: string;
  amountCents: number;
  concept: string;
  challengeCode?: string;
  method?: CodiChargeMethod;
  /** Requerido cuando `method === 'PUSH'` (10 dígitos celular registrado en CoDi). */
  phoneNumber?: string;
  bankAccountId?: string;
  expirationSeconds?: number;
}

export interface CreateCodiChargeResult {
  peyChargeId: string;
  method: CodiChargeMethod;
  qrPayload?: string;
  amountCents: number;
  amountMxn: number;
  expirationSeconds: number;
  expiresAt: string;
  numRef: string;
  concept: string;
  simulated: boolean;
}

export interface PeyWebhookPayload {
  type?: string;
  amount?: number | string;
  amountCents?: number;
  paidCents?: number;
  concept?: string;
  numRef?: string;
  datePaid?: number;
  transactionId?: string;
  codiQrId?: string;
  peyChargeId?: string;
  dealId?: string;
  bankAccountId?: string;
  apiKeyId?: string;
  metadata?: {
    dealId?: string;
    amountCents?: number;
    trackingKey?: string;
    description?: string;
    externalMetadata?: {
      dealId?: string;
      orderId?: string;
      amountCents?: number;
      challengeCode?: string;
    };
  };
}

export interface ProcessPeyWebhookOptions {
  secret?: string;
  nowMs?: number;
}

export interface ProcessPeyWebhookResult {
  processed: boolean;
  idempotent: boolean;
  webhookId: string;
  event: string;
  deal: Deal;
  paidCents: number;
  expectedCents: number;
  ledgerEntry?: LedgerEntry;
  balances?: LedgerBalances;
}

export interface SignedWebhookEnvelope {
  rawBody: string;
  payload: PeyWebhookPayload;
  headers: {
    'content-type': 'application/json';
    'webhook-id': string;
    'webhook-timestamp': string;
    'webhook-signature': string;
  };
}

export class PeyGatewayError extends Error {
  public readonly code: string;
  public readonly statusCode: number;
  public readonly details?: unknown;
  public readonly upstreamStatus?: number;
  public readonly upstreamBody?: unknown;

  constructor(
    code: string,
    message: string,
    statusCode = 502,
    details?: unknown,
    upstreamStatus?: number,
    upstreamBody?: unknown,
  ) {
    super(message);
    this.name = 'PeyGatewayError';
    this.code = code;
    this.statusCode = statusCode;
    this.details = details;
    this.upstreamStatus = upstreamStatus;
    this.upstreamBody = upstreamBody;
  }
}

export class PeyAmountMismatchError extends PeyGatewayError {
  public readonly dealId: string;
  public readonly expectedCents: number;
  public readonly paidCents: number;

  constructor(dealId: string, expectedCents: number, paidCents: number) {
    super(
      'AMOUNT_MISMATCH',
      `Exact amount validation failed for deal ${dealId}: paidCents (${paidCents}) !== expectedCents (${expectedCents})`,
      422,
      { dealId, expectedCents, paidCents },
    );
    this.name = 'PeyAmountMismatchError';
    this.dealId = dealId;
    this.expectedCents = expectedCents;
    this.paidCents = paidCents;
  }
}

/**
 * Mutex FIFO en memoria para serializar el procesamiento de webhooks entrantes
 * y garantizar atomicidad estricta por `webhook-id` y estado del trato.
 */
class AsyncWebhookMutex {
  private tail: Promise<void> = Promise.resolve();

  public async runExclusive<T>(fn: () => Promise<T>): Promise<T> {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const prev = this.tail;
    this.tail = prev.then(() => gate);

    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

const webhookMutex = new AsyncWebhookMutex();

/**
 * Resuelve el secreto Standard Webhooks configurado en `PEY_WEBHOOK_SECRET`.
 * En producción falla cerrado si no está definido; en desarrollo provee un secreto `whsec_`
 * determinista cuando la variable falta o mantiene el placeholder de `.env.example`.
 */
export function resolvePeyWebhookSecret(explicitSecret?: string): string {
  if (explicitSecret !== undefined) {
    return explicitSecret.trim();
  }

  const envSecret = (process.env.PEY_WEBHOOK_SECRET ?? '').trim();
  const isPlaceholder =
    envSecret === 'whsec_replace_with_base64_encoded_webhook_secret' ||
    envSecret === 'your_pey_webhook_secret_here';

  if (envSecret.length > 0 && !isPlaceholder) {
    return envSecret;
  }

  if (process.env.NODE_ENV === 'production') {
    return '';
  }

  return DEV_FALLBACK_WEBHOOK_SECRET;
}

function isLivePeyApiKeyConfigured(apiKey: string): boolean {
  const trimmed = apiKey.trim();
  return (
    trimmed.length > 0 &&
    trimmed !== 'your_pey_api_key_here' &&
    trimmed !== 'replace_with_pey_api_key'
  );
}

function mapUpstreamStatus(status: number): number {
  return status === 401 || status === 403 ? 502 : status;
}

function redactPeySensitiveText(text: string): string {
  return text
    .replace(/(Bearer\s+)[^\s"']+/gi, '$1[REDACTED]')
    .replace(/whsec_[A-Za-z0-9+/=_-]+/g, '[REDACTED_WEBHOOK_SECRET]');
}

function redactPeySensitiveValue(value: unknown): unknown {
  if (typeof value === 'string') {
    return redactPeySensitiveText(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactPeySensitiveValue(item));
  }
  if (value && typeof value === 'object') {
    const sanitized: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (/^(authorization|x-api-key|apiKey|secret|webhookSecret)$/i.test(key)) {
        sanitized[key] = '[REDACTED]';
      } else {
        sanitized[key] = redactPeySensitiveValue(entry);
      }
    }
    return sanitized;
  }
  return value;
}

function extractPeyErrorMessage(parsedBody: unknown, status: number): string {
  if (typeof parsedBody === 'string' && parsedBody.trim().length > 0) {
    return parsedBody.trim();
  }
  if (parsedBody && typeof parsedBody === 'object' && !Array.isArray(parsedBody)) {
    const obj = parsedBody as Record<string, unknown>;
    if (typeof obj.message === 'string' && obj.message.trim().length > 0) {
      return obj.message.trim();
    }
    if (Array.isArray(obj.message) && obj.message.length > 0) {
      return obj.message.map((item) => String(item)).join('; ');
    }
    if (typeof obj.error === 'string' && obj.error.trim().length > 0) {
      return obj.error.trim();
    }
    if (obj.error && typeof obj.error === 'object') {
      const nestedError = obj.error as Record<string, unknown>;
      if (typeof nestedError.message === 'string' && nestedError.message.trim().length > 0) {
        return nestedError.message.trim();
      }
      return JSON.stringify(obj.error);
    }
    if (Object.keys(obj).length > 0) {
      return JSON.stringify(obj);
    }
  }
  return `api.pey.mx responded with HTTP ${status}`;
}

/**
 * Convierte centavos enteros a monto numérico MXN con máximo 2 decimales exactos para `api.pey.mx`.
 */
export function centsToMxnAmount(amountCents: number): number {
  if (!Number.isSafeInteger(amountCents) || amountCents <= 0) {
    throw new PeyGatewayError(
      'INVALID_AMOUNT_CENTS',
      `amountCents must be a positive safe integer, received: ${amountCents}`,
      400,
    );
  }
  const wholePesos = Math.floor(amountCents / 100);
  const centsRemainder = amountCents % 100;
  return Number(`${wholePesos}.${String(centsRemainder).padStart(2, '0')}`);
}

/**
 * Convierte un monto en pesos MXN (número o string decimal) a centavos enteros exactos
 * sin errores de redondeo en punto flotante IEEE-754.
 */
export function mxnToCentsExact(mxnValue: number | string): number {
  if (typeof mxnValue === 'number' && !Number.isFinite(mxnValue)) {
    throw new PeyGatewayError('INVALID_WEBHOOK_AMOUNT', 'Webhook amount must be finite', 400);
  }

  const raw = typeof mxnValue === 'number' ? mxnValue.toFixed(6) : String(mxnValue).trim();
  const normalized = raw.replace(/[$,\s_]/g, '');

  if (!/^\d+(?:\.\d+)?$/.test(normalized)) {
    throw new PeyGatewayError(
      'INVALID_WEBHOOK_AMOUNT',
      `Invalid MXN monetary amount in payload: "${String(mxnValue)}"`,
      400,
    );
  }

  const [wholeStr, decimalStr = ''] = normalized.split('.');
  const paddedDecimals = decimalStr.padEnd(2, '0');

  const subCentDigits = paddedDecimals.slice(2);
  if (subCentDigits.length > 0 && !/^0+$/.test(subCentDigits)) {
    throw new PeyGatewayError(
      'SUBCENT_AMOUNT_NOT_ALLOWED',
      `Fractional sub-cent amount is not allowed: "${String(mxnValue)}"`,
      400,
    );
  }

  const wholePesos = Number.parseInt(wholeStr, 10);
  const cents = Number.parseInt(paddedDecimals.slice(0, 2), 10);
  const totalCents = wholePesos * 100 + cents;

  if (!Number.isSafeInteger(totalCents) || totalCents <= 0) {
    throw new PeyGatewayError(
      'INVALID_WEBHOOK_AMOUNT',
      `Converted amountCents must be a positive safe integer, got: ${totalCents}`,
      400,
    );
  }

  return totalCents;
}

/**
 * Normaliza el concepto CoDi (Banxico exige máx. 40 caracteres imprimibles sin control chars).
 */
export function sanitizeCodiConcept(rawConcept: string, challengeCode?: string): string {
  const cleaned = rawConcept
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[\x00-\x1F\x7F]/g, ' ')
    .replace(/[^A-Za-z0-9 .,#:-]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  const prefix = challengeCode ? `PACTUM ${challengeCode} ` : 'PACTUM ';
  const maxBodyLength = Math.max(8, 40 - prefix.length);
  const body = (cleaned || 'CUSTODIA ESCROW').slice(0, maxBodyLength).trim();
  return `${prefix}${body}`.slice(0, 40);
}

/**
 * Genera una referencia numérica CoDi determinista de hasta 7 dígitos (estándar Banxico).
 */
export function deriveNumericReference(dealId: string): string {
  let acc = 0;
  for (let i = 0; i < dealId.length; i += 1) {
    acc = (acc * 31 + dealId.charCodeAt(i)) % 9_000_000;
  }
  return String(1_000_000 + acc).slice(0, 7);
}

function buildSandboxCodiCharge(
  input: CreateCodiChargeInput,
  method: CodiChargeMethod,
  amountMxn: number,
  concept: string,
  numRef: string,
  expirationSeconds: number,
  expiresAt: string,
): CreateCodiChargeResult {
  const randomSuffix = randomBytes(6).toString('hex');
  const peyChargeId = method === 'QR' ? `pey_qr_${randomSuffix}` : `pey_pn_${randomSuffix}`;

  const qrPayload =
    method === 'QR'
      ? JSON.stringify({
          TYP: 20,
          CRY: 'MXN',
          AMT: input.amountCents,
          MXN: amountMxn,
          REF: input.dealId,
          NUMREF: numRef,
          DES: concept,
          IDC: peyChargeId,
          EXP: Math.floor(Date.parse(expiresAt) / 1000),
        })
      : undefined;

  return {
    peyChargeId,
    method,
    qrPayload,
    amountCents: input.amountCents,
    amountMxn,
    expirationSeconds,
    expiresAt,
    numRef,
    concept,
    simulated: true,
  };
}

/**
 * Cliente HTTP hacia `https://api.pey.mx` para crear Mensajes de Cobro CoDi (QR o Push Notification)
 * con expiración estricta de 300 segundos.
 */
export async function createCodiCharge(
  input: CreateCodiChargeInput,
): Promise<CreateCodiChargeResult> {
  const dealId = input.dealId.trim();
  if (!dealId) {
    throw new PeyGatewayError('INVALID_DEAL_ID', 'dealId is required to create a CoDi charge', 400);
  }

  const amountMxn = centsToMxnAmount(input.amountCents);
  const method: CodiChargeMethod = input.method ?? 'QR';
  const expirationSeconds = input.expirationSeconds ?? CODI_TTL_SECONDS;

  if (
    !Number.isSafeInteger(expirationSeconds) ||
    expirationSeconds <= 0 ||
    expirationSeconds > CODI_TTL_SECONDS
  ) {
    throw new PeyGatewayError(
      'INVALID_EXPIRATION',
      `CoDi expiration must be an integer between 1 and ${CODI_TTL_SECONDS} seconds`,
      400,
    );
  }

  let cleanPhone: string | undefined;
  if (method === 'PUSH') {
    cleanPhone = (input.phoneNumber ?? '').replace(/\D/g, '');
    if (!/^\d{10}$/.test(cleanPhone)) {
      throw new PeyGatewayError(
        'INVALID_PHONE_NUMBER',
        'CoDi Push Notification requires a valid 10-digit Mexican mobile phoneNumber',
        400,
      );
    }
  }

  const concept = sanitizeCodiConcept(input.concept, input.challengeCode);
  const numRef = deriveNumericReference(dealId);
  const expiresAt = computeExpiresAt(Date.now(), expirationSeconds);

  const apiKey = (process.env.PEY_API_KEY ?? '').trim();
  const baseUrl = (process.env.PEY_API_BASE_URL || DEFAULT_PEY_API_BASE_URL)
    .trim()
    .replace(/\/+$/, '');
  const bankAccountId = (input.bankAccountId ?? process.env.PEY_BANK_ACCOUNT_ID ?? '').trim();

  if (!isLivePeyApiKeyConfigured(apiKey)) {
    if (process.env.NODE_ENV === 'production') {
      throw new PeyGatewayError(
        'MISSING_PEY_API_KEY',
        'PEY_API_KEY must be configured in production to communicate with api.pey.mx',
        500,
      );
    }
    return buildSandboxCodiCharge(
      input,
      method,
      amountMxn,
      concept,
      numRef,
      expirationSeconds,
      expiresAt,
    );
  }

  const endpoint = method === 'QR' ? '/codi/qr' : '/codi/pn';
  // api.pey.mx exige expiration === 0 (sin expiración) o >= 360 segundos (6 min);
  // PACTUM mantiene su TTL interno de custodia (300s) de forma independiente.
  const peyExpirationSeconds = Math.max(expirationSeconds, PEY_MIN_EXPIRATION_SECONDS);
  // api.pey.mx solo acepta valores escalares planos en metadata (sin objetos anidados)
  // y los devuelve dentro de payload.metadata.externalMetadata en webhooks.
  const metadata: Record<string, string | number> = {
    dealId,
    amountCents: input.amountCents,
  };
  if (input.challengeCode) {
    metadata.challengeCode = input.challengeCode;
  }

  const requestBody: Record<string, unknown> = {
    amount: amountMxn,
    concept,
    expiration: peyExpirationSeconds,
    numRef,
    metadata,
  };

  if (method === 'PUSH' && cleanPhone) {
    requestBody.phoneNumber = cleanPhone;
  }
  if (bankAccountId) {
    requestBody.bankAccountId = bankAccountId;
  }

  const controller = new AbortController();
  const timeoutHandle = setTimeout(() => controller.abort(), PEY_HTTP_TIMEOUT_MS);

  try {
    const response = await fetch(`${baseUrl}${endpoint}`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(requestBody),
      signal: controller.signal,
    });

    const rawText = await response.text();
    let parsedBody: unknown = {};
    if (rawText.trim().length > 0) {
      try {
        parsedBody = JSON.parse(rawText) as unknown;
      } catch {
        parsedBody = { raw: rawText };
      }
    }

    if (!response.ok) {
      const sanitizedBody = redactPeySensitiveValue(parsedBody);
      const remoteMessage = redactPeySensitiveText(
        extractPeyErrorMessage(sanitizedBody, response.status),
      );
      const errorDetails = {
        endpoint,
        upstreamStatus: response.status,
        upstreamBody: sanitizedBody,
      };

      console.error('[PACTUM][pey] Upstream error', errorDetails);

      throw new PeyGatewayError(
        'PEY_UPSTREAM_ERROR',
        `Error creating CoDi ${method} charge at api.pey.mx (HTTP ${response.status}): ${remoteMessage}`,
        response.status >= 400 && response.status < 500
          ? mapUpstreamStatus(response.status)
          : 502,
        errorDetails,
        response.status,
        sanitizedBody,
      );
    }

    const parsedData =
      parsedBody && typeof parsedBody === 'object' && !Array.isArray(parsedBody)
        ? (parsedBody as Record<string, unknown>)
        : {};

    const nestedData =
      parsedData.data && typeof parsedData.data === 'object'
        ? (parsedData.data as Record<string, unknown>)
        : parsedData;

    const peyChargeIdCandidate =
      nestedData.codiQrId ??
      nestedData.transactionId ??
      nestedData.id ??
      nestedData.chargeId;

    const peyChargeId =
      typeof peyChargeIdCandidate === 'string' && peyChargeIdCandidate.trim().length > 0
        ? peyChargeIdCandidate.trim()
        : `pey_${method.toLowerCase()}_${randomBytes(6).toString('hex')}`;

    const qrCandidate =
      nestedData.qrString ??
      nestedData.qr ??
      nestedData.qrCode ??
      nestedData.qrImage ??
      nestedData.payload;

    const qrPayload =
      typeof qrCandidate === 'string' && qrCandidate.trim().length > 0
        ? qrCandidate.trim()
        : method === 'QR'
          ? JSON.stringify({
              TYP: 20,
              CRY: 'MXN',
              AMT: input.amountCents,
              REF: dealId,
              IDC: peyChargeId,
            })
          : undefined;

    return {
      peyChargeId,
      method,
      qrPayload,
      amountCents: input.amountCents,
      amountMxn,
      expirationSeconds,
      expiresAt,
      numRef,
      concept,
      simulated: false,
    };
  } catch (err) {
    if (err instanceof PeyGatewayError) {
      throw err;
    }
    if ((err as Error)?.name === 'AbortError') {
      throw new PeyGatewayError(
        'PEY_TIMEOUT',
        `Request to ${baseUrl}${endpoint} timed out after ${PEY_HTTP_TIMEOUT_MS}ms`,
        504,
      );
    }
    throw new PeyGatewayError(
      'PEY_NETWORK_ERROR',
      `Failed connecting to api.pey.mx: ${redactPeySensitiveText((err as Error)?.message ?? 'Unknown network error')}`,
      502,
    );
  } finally {
    clearTimeout(timeoutHandle);
  }
}

function extractPaidCentsFromPayload(payload: PeyWebhookPayload): number {
  if (payload.paidCents !== undefined) {
    if (!Number.isSafeInteger(payload.paidCents) || payload.paidCents <= 0) {
      throw new PeyGatewayError(
        'INVALID_WEBHOOK_AMOUNT',
        `paidCents must be a positive safe integer, got: ${String(payload.paidCents)}`,
        400,
      );
    }
    return payload.paidCents;
  }

  if (payload.amountCents !== undefined) {
    if (!Number.isSafeInteger(payload.amountCents) || payload.amountCents <= 0) {
      throw new PeyGatewayError(
        'INVALID_WEBHOOK_AMOUNT',
        `amountCents must be a positive safe integer, got: ${String(payload.amountCents)}`,
        400,
      );
    }
    return payload.amountCents;
  }

  if (payload.amount !== undefined) {
    return mxnToCentsExact(payload.amount);
  }

  throw new PeyGatewayError(
    'MISSING_WEBHOOK_AMOUNT',
    'Webhook payload must include paid amount (amount, amountCents, or paidCents)',
    400,
  );
}

async function resolveDealForWebhook(payload: PeyWebhookPayload): Promise<Deal | undefined> {
  const directDealId =
    payload.dealId ??
    payload.metadata?.externalMetadata?.dealId ??
    payload.metadata?.externalMetadata?.orderId ??
    payload.metadata?.dealId;

  if (typeof directDealId === 'string' && directDealId.trim().length > 0) {
    const foundById = await getDealById(directDealId.trim());
    if (foundById) {
      return foundById;
    }
  }

  const allDeals = await getAllDeals();

  const chargeCandidates = [
    payload.codiQrId,
    payload.peyChargeId,
    payload.transactionId,
  ].filter((val): val is string => typeof val === 'string' && val.trim().length > 0);

  if (chargeCandidates.length > 0) {
    const foundByCharge = allDeals.find(
      (deal) => deal.peyChargeId && chargeCandidates.includes(deal.peyChargeId),
    );
    if (foundByCharge) {
      return foundByCharge;
    }
  }

  if (typeof payload.numRef === 'string' && payload.numRef.trim().length > 0) {
    const targetRef = payload.numRef.trim();
    const matchingRefDeals = allDeals.filter(
      (deal) => deriveNumericReference(deal.id) === targetRef,
    );
    return (
      matchingRefDeals.find((deal) => deal.state === 'AWAITING_CODI') ?? matchingRefDeals[0]
    );
  }

  return undefined;
}

/**
 * Verifica criptográficamente un webhook entrante de Pey conforme a Standard Webhooks,
 * aplica idempotencia estricta por `webhook-id`, valida monto exacto (`paidCents === expectedCents`),
 * bloquea los fondos en `CUSTODIA_ESCROW` con TTL de 300s y asienta en el Ledger SHA-256.
 */
export async function processPeyWebhook(
  rawBody: string | Buffer,
  headers: WebhookHeaders,
  options: ProcessPeyWebhookOptions = {},
): Promise<ProcessPeyWebhookResult> {
  const effectiveSecret = resolvePeyWebhookSecret(options.secret);
  const verification = verifyStandardWebhook(rawBody, headers, effectiveSecret, {
    nowMs: options.nowMs,
  });

  if (!verification.valid || !verification.webhookId) {
    throw new PeyGatewayError(
      verification.reason ?? 'INVALID_WEBHOOK_SIGNATURE',
      `Standard Webhooks verification failed: ${verification.reason ?? 'INVALID_SIGNATURE'}`,
      401,
    );
  }

  const webhookId = verification.webhookId;
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : rawBody;

  let payload: PeyWebhookPayload;
  try {
    payload = JSON.parse(bodyStr) as PeyWebhookPayload;
  } catch {
    throw new PeyGatewayError('INVALID_WEBHOOK_JSON', 'Webhook body is not valid JSON', 400);
  }

  if (!payload || typeof payload !== 'object') {
    throw new PeyGatewayError('INVALID_WEBHOOK_PAYLOAD', 'Webhook body must be a JSON object', 400);
  }

  const eventType =
    typeof payload.type === 'string' && payload.type.trim().length > 0
      ? payload.type.trim()
      : 'codi.qr.payment_received';

  if (!SUPPORTED_PAYMENT_EVENTS.has(eventType)) {
    throw new PeyGatewayError(
      'UNSUPPORTED_WEBHOOK_EVENT',
      `Unsupported CoDi webhook event type: "${eventType}"`,
      400,
    );
  }

  return webhookMutex.runExclusive(async () => {
    // 1. Idempotencia estricta por `webhook-id` antes de cualquier mutación de estado o saldo
    if (await isWebhookProcessed(webhookId)) {
      const db = await readDb();
      const previousRecord = db.processedWebhooks[webhookId];
      const existingDeal =
        (previousRecord?.dealId ? await getDealById(previousRecord.dealId) : undefined) ??
        (await resolveDealForWebhook(payload));

      if (!existingDeal) {
        throw new PeyGatewayError(
          'DEAL_NOT_FOUND',
          `Duplicate webhook ${webhookId} references a deal that no longer exists`,
          404,
        );
      }

      return {
        processed: false,
        idempotent: true,
        webhookId,
        event: eventType,
        deal: existingDeal,
        paidCents: existingDeal.amountCents,
        expectedCents: existingDeal.amountCents,
      };
    }

    // 2. Resolución del trato asociado
    const deal = await resolveDealForWebhook(payload);
    if (!deal) {
      throw new PeyGatewayError(
        'DEAL_NOT_FOUND',
        'No matching deal found for incoming CoDi webhook',
        404,
      );
    }

    // 3. Validación estricta de monto exacto en centavos enteros
    const paidCents = extractPaidCentsFromPayload(payload);
    const expectedCents = deal.amountCents;

    if (paidCents !== expectedCents) {
      throw new PeyAmountMismatchError(deal.id, expectedCents, paidCents);
    }
    // Invariante explícito requerido: paidCents === expectedCents
    const exactMatchVerified: boolean = paidCents === expectedCents;
    if (!exactMatchVerified) {
      throw new PeyAmountMismatchError(deal.id, expectedCents, paidCents);
    }

    const nowMs = options.nowMs ?? Date.now();

    // 4. Control de expiración previa del cobro CoDi (TTL 300s)
    if (isDealExpired(deal, nowMs)) {
      if (deal.state === 'AWAITING_CODI') {
        const expiredDeal = transitionDeal(deal, 'EXPIRED', { now: nowMs });
        await saveDeal(expiredDeal);
      }
      throw new PeyGatewayError(
        'DEAL_EXPIRED',
        `CoDi charge for deal ${deal.id} expired at ${deal.expiresAt ?? 'TTL limit'}`,
        409,
      );
    }

    // 5. Transición estricta AWAITING_CODI -> FUNDS_LOCKED con ventana fresca de 300s para evidencia
    let lockedDeal: Deal;
    try {
      lockedDeal = transitionDeal(deal, 'FUNDS_LOCKED', {
        now: nowMs,
        ttlSeconds: CODI_TTL_SECONDS,
        patch: {
          expiresAt: computeExpiresAt(nowMs, CODI_TTL_SECONDS),
          peyChargeId:
            deal.peyChargeId ??
            payload.codiQrId ??
            payload.transactionId ??
            payload.peyChargeId,
        },
      });
    } catch (err) {
      if (err instanceof InvalidStateTransitionError) {
        throw new PeyGatewayError(
          'INVALID_DEAL_STATE',
          err.message,
          409,
          { dealId: deal.id, currentState: deal.state },
        );
      }
      throw err;
    }

    // 6. Asiento contable de doble partida SHA-256 (EMISOR_EXTERNO -> CUSTODIA_ESCROW)
    const ledgerResult = await recordFundsLocked({
      dealId: deal.id,
      amountCents: paidCents,
      requestId: webhookId,
      timestamp: new Date(nowMs).toISOString(),
    });

    // 7. Persistencia atómica del trato y registro de idempotencia del `webhook-id`
    const savedDeal = await saveDeal(lockedDeal);
    await claimWebhookIdempotency(webhookId, {
      dealId: deal.id,
      event: 'FUNDS_LOCKED',
    });

    return {
      processed: true,
      idempotent: false,
      webhookId,
      event: eventType,
      deal: savedDeal,
      paidCents,
      expectedCents,
      ledgerEntry: ledgerResult.entry,
      balances: ledgerResult.balances,
    };
  });
}

export interface BuildSignedWebhookOptions {
  deal: Deal;
  paidCents?: number;
  webhookId?: string;
  timestampSeconds?: number;
  secret?: string;
  eventType?: 'codi.qr.payment_received' | 'codi.pn.payment_received';
}

/**
 * Construye y firma localmente un webhook Standard Webhooks auténtico con `PEY_WEBHOOK_SECRET`
 * para el simulador sandbox (`POST /api/sandbox/simulate-webhook/:id`).
 */
export function buildSignedPeyWebhook(
  options: BuildSignedWebhookOptions,
): SignedWebhookEnvelope {
  const { deal } = options;
  const amountCents = options.paidCents ?? deal.amountCents;
  const amountMxn = centsToMxnAmount(amountCents);
  const webhookId = options.webhookId?.trim() || `msg_${randomBytes(12).toString('hex')}`;
  const timestampSeconds = options.timestampSeconds ?? Math.floor(Date.now() / 1000);
  const secret = resolvePeyWebhookSecret(options.secret);

  if (!secret) {
    throw new PeyGatewayError(
      'MISSING_WEBHOOK_SECRET',
      'PEY_WEBHOOK_SECRET must be configured to sign Standard Webhooks',
      500,
    );
  }

  const payload: PeyWebhookPayload = {
    type: options.eventType ?? 'codi.qr.payment_received',
    amount: amountMxn,
    codiQrId: deal.peyChargeId ?? `pey_qr_${randomBytes(6).toString('hex')}`,
    transactionId: `01PACTUM${randomBytes(8).toString('hex').toUpperCase()}`,
    concept: sanitizeCodiConcept(deal.title, deal.challengeCode),
    numRef: deriveNumericReference(deal.id),
    datePaid: timestampSeconds,
    metadata: {
      description: deal.title,
      trackingKey: `CODI${randomBytes(6).toString('hex').toUpperCase()}`,
      externalMetadata: {
        dealId: deal.id,
        amountCents,
        challengeCode: deal.challengeCode,
      },
    },
  };

  const rawBody = JSON.stringify(payload);
  const signature = signStandardWebhook(rawBody, webhookId, timestampSeconds, secret);

  return {
    rawBody,
    payload,
    headers: {
      'content-type': 'application/json',
      'webhook-id': webhookId,
      'webhook-timestamp': String(timestampSeconds),
      'webhook-signature': signature,
    },
  };
}
