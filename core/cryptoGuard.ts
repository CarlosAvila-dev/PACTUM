import { createHash, createHmac, randomInt, timingSafeEqual } from 'node:crypto';
import type {
  HmacTokenVerificationResult,
  LedgerEntry,
  RotatingHmacToken,
  WebhookHeaders,
  WebhookVerificationResult,
} from './types';

export const GENESIS_PREV_HASH = '0'.repeat(64);
export const WEBHOOK_TOLERANCE_SECONDS = 300; // ±5 minutos anti-replay
export const HMAC_WINDOW_SECONDS = 30;        // Rotación cada 30 segundos

// Alfabeto sin caracteres ambiguos (sin I, L, O) para lectura fiable por IA de visión
const CHALLENGE_LETTERS = 'ABCDEFGHJKMNPQRSTUVWXYZ';
const CHALLENGE_DIGITS = '0123456789';
const CHALLENGE_CODE_REGEX = /^[A-Z]{2}-\d{2}$/;

const DEV_FALLBACK_HMAC_SECRET = 'pactum-dev-hmac-secret-do-not-use-in-production';

/**
 * Mapa de tokens HMAC quemados (consumidos).
 * Clave: `${dealId}:${token}` -> índice de ventana a partir del cual ya expiró naturalmente (windowIndex + 2).
 */
const burnedHmacTokens = new Map<string, number>();

/**
 * Comparación en tiempo constante protegida contra longitudes distintas.
 */
export function safeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

/**
 * Calcula SHA-256 en hexadecimal minúscula para un texto UTF-8.
 */
export function sha256Hex(payload: string): string {
  return createHash('sha256').update(payload, 'utf8').digest('hex');
}

/**
 * Calcula el hash criptográfico encadenado de un asiento del Ledger:
 * SHA-256(index + timestamp + dealId + event + amountCents + prevHash)
 */
export function computeLedgerEntryHash(
  entry: Pick<LedgerEntry, 'index' | 'timestamp' | 'dealId' | 'event' | 'amountCents' | 'prevHash'>,
): string {
  const canonicalPayload = [
    entry.index,
    entry.timestamp,
    entry.dealId,
    entry.event,
    entry.amountCents,
    entry.prevHash,
  ].join('|');

  return sha256Hex(canonicalPayload);
}

/**
 * Decodifica el secreto de Standard Webhooks.
 * Si tiene prefijo `whsec_`, decodifica el sufijo como Base64 según especificación Standard Webhooks.
 */
export function decodeWebhookSecret(secret: string): Buffer {
  const trimmed = secret.trim();
  if (!trimmed) {
    throw new Error('Webhook secret must be a non-empty string');
  }

  if (trimmed.startsWith('whsec_')) {
    const rawBase64 = trimmed.slice('whsec_'.length);
    const decoded = Buffer.from(rawBase64, 'base64');
    if (decoded.length === 0) {
      throw new Error('Invalid whsec_ Base64 webhook secret');
    }
    return decoded;
  }

  return Buffer.from(trimmed, 'utf8');
}

function getHeaderCaseInsensitive(headers: WebhookHeaders, targetName: string): string | undefined {
  const lowerTarget = targetName.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lowerTarget) {
      if (Array.isArray(value)) {
        return value.find((item) => item.trim().length > 0)?.trim();
      }
      return typeof value === 'string' ? value.trim() : undefined;
    }
  }
  return undefined;
}

/**
 * Firma un payload siguiendo la especificación Standard Webhooks (`v1,<base64-hmac-sha256>`).
 * Útil para pruebas automatizadas y simulación controlada.
 */
export function signStandardWebhook(
  rawBody: string | Buffer,
  webhookId: string,
  timestampSeconds: number,
  secret: string,
): string {
  if (!webhookId.trim()) {
    throw new Error('webhookId must be a non-empty string');
  }
  if (!Number.isSafeInteger(timestampSeconds) || timestampSeconds < 0) {
    throw new Error('timestampSeconds must be a non-negative integer');
  }

  const keyBytes = decodeWebhookSecret(secret);
  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : rawBody;
  const signedContent = `${webhookId}.${timestampSeconds}.${bodyStr}`;
  const signature = createHmac('sha256', keyBytes).update(signedContent, 'utf8').digest('base64');

  return `v1,${signature}`;
}

export interface VerifyStandardWebhookOptions {
  nowMs?: number;
  toleranceSeconds?: number;
}

/**
 * Verifica un webhook entrante conforme a Standard Webhooks:
 * - Cabeceras requeridas: `webhook-id`, `webhook-timestamp`, `webhook-signature`
 * - Ventana anti-replay de ±5 min (±300s por defecto)
 * - Firma HMAC-SHA256 (`v1,<base64>`) validada con `crypto.timingSafeEqual`
 * - Soporta rotación de claves con múltiples firmas separadas por espacio
 */
export function verifyStandardWebhook(
  rawBody: string | Buffer,
  headers: WebhookHeaders,
  secret: string = process.env.PEY_WEBHOOK_SECRET ?? '',
  options: VerifyStandardWebhookOptions = {},
): WebhookVerificationResult {
  if (!secret || !secret.trim()) {
    return { valid: false, reason: 'MISSING_WEBHOOK_SECRET' };
  }

  const webhookId = getHeaderCaseInsensitive(headers, 'webhook-id');
  const webhookTimestampRaw = getHeaderCaseInsensitive(headers, 'webhook-timestamp');
  const webhookSignatureHeader = getHeaderCaseInsensitive(headers, 'webhook-signature');

  if (!webhookId) {
    return { valid: false, reason: 'MISSING_WEBHOOK_ID' };
  }
  if (!webhookTimestampRaw) {
    return { valid: false, reason: 'MISSING_WEBHOOK_TIMESTAMP' };
  }
  if (!webhookSignatureHeader) {
    return { valid: false, reason: 'MISSING_WEBHOOK_SIGNATURE' };
  }

  if (!/^\d+$/.test(webhookTimestampRaw)) {
    return { valid: false, webhookId, reason: 'INVALID_WEBHOOK_TIMESTAMP' };
  }

  const timestampSeconds = Number.parseInt(webhookTimestampRaw, 10);
  if (!Number.isSafeInteger(timestampSeconds)) {
    return { valid: false, webhookId, reason: 'INVALID_WEBHOOK_TIMESTAMP' };
  }

  const nowMs = options.nowMs ?? Date.now();
  const nowSeconds = Math.floor(nowMs / 1000);
  const toleranceSeconds = options.toleranceSeconds ?? WEBHOOK_TOLERANCE_SECONDS;
  const skewSeconds = Math.abs(nowSeconds - timestampSeconds);

  if (skewSeconds > toleranceSeconds) {
    return {
      valid: false,
      webhookId,
      timestamp: timestampSeconds,
      reason:
        timestampSeconds < nowSeconds
          ? 'TIMESTAMP_EXPIRED_REPLAY_WINDOW'
          : 'TIMESTAMP_FUTURE_REPLAY_WINDOW',
    };
  }

  let keyBytes: Buffer;
  try {
    keyBytes = decodeWebhookSecret(secret);
  } catch {
    return { valid: false, webhookId, timestamp: timestampSeconds, reason: 'INVALID_WEBHOOK_SECRET' };
  }

  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : rawBody;
  const signedContent = `${webhookId}.${webhookTimestampRaw}.${bodyStr}`;
  const expectedSignature = createHmac('sha256', keyBytes)
    .update(signedContent, 'utf8')
    .digest('base64');

  const candidateTokens = webhookSignatureHeader.split(/\s+/).filter(Boolean);
  let matched = false;

  for (const token of candidateTokens) {
    const commaIdx = token.indexOf(',');
    if (commaIdx <= 0) {
      continue;
    }
    const version = token.slice(0, commaIdx);
    const providedSig = token.slice(commaIdx + 1);
    if (version !== 'v1' || !providedSig) {
      continue;
    }
    if (safeEqualStrings(providedSig, expectedSignature)) {
      matched = true;
    }
  }

  if (!matched) {
    return {
      valid: false,
      webhookId,
      timestamp: timestampSeconds,
      reason: 'SIGNATURE_MISMATCH',
    };
  }

  return {
    valid: true,
    webhookId,
    timestamp: timestampSeconds,
  };
}

/**
 * Genera un código reto criptográficamente aleatorio de 4 caracteres alfanuméricos
 * con formato legible XX-NN (ej. "PT-42") para verificación visual contra fraude.
 */
export function generateChallengeCode(): string {
  const l1 = CHALLENGE_LETTERS[randomInt(0, CHALLENGE_LETTERS.length)];
  const l2 = CHALLENGE_LETTERS[randomInt(0, CHALLENGE_LETTERS.length)];
  const d1 = CHALLENGE_DIGITS[randomInt(0, CHALLENGE_DIGITS.length)];
  const d2 = CHALLENGE_DIGITS[randomInt(0, CHALLENGE_DIGITS.length)];
  return `${l1}${l2}-${d1}${d2}`;
}

export function isValidChallengeCode(code: string): boolean {
  return CHALLENGE_CODE_REGEX.test(code);
}

function resolveHmacSecret(secret?: string): string {
  const candidate = secret ?? process.env.PACTUM_HMAC_SECRET;
  if (candidate && candidate.trim().length > 0) {
    return candidate.trim();
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error('PACTUM_HMAC_SECRET must be configured in production');
  }
  return DEV_FALLBACK_HMAC_SECRET;
}

export function getHmacWindowIndex(
  nowMs: number = Date.now(),
  windowSeconds: number = HMAC_WINDOW_SECONDS,
): number {
  return Math.floor(nowMs / (windowSeconds * 1000));
}

function computeHmacForWindow(dealId: string, windowIndex: number, secret: string): string {
  const message = `pactum:handoff:v1:${dealId}:${windowIndex}`;
  return createHmac('sha256', secret).update(message, 'utf8').digest('hex');
}

function getBurnKey(dealId: string, token: string): string {
  return `${dealId}:${token}`;
}

function pruneExpiredBurnedTokens(currentWindow: number): void {
  for (const [key, expiresAfterWindow] of burnedHmacTokens.entries()) {
    if (currentWindow >= expiresAfterWindow) {
      burnedHmacTokens.delete(key);
    }
  }
}

export interface GenerateHmacTokenOptions {
  secret?: string;
  nowMs?: number;
  windowSeconds?: number;
}

/**
 * Genera un token HMAC-SHA256 rotativo cada 30 segundos ligado a un `dealId`.
 * El token es aceptado durante la ventana T actual y la siguiente ventana (como T-1).
 */
export function generateRotatingHmacToken(
  dealId: string,
  options: GenerateHmacTokenOptions = {},
): RotatingHmacToken {
  const normalizedDealId = dealId.trim();
  if (!normalizedDealId) {
    throw new Error('dealId must be a non-empty string');
  }

  const nowMs = options.nowMs ?? Date.now();
  const windowSeconds = options.windowSeconds ?? HMAC_WINDOW_SECONDS;
  const secret = resolveHmacSecret(options.secret);
  const windowIndex = getHmacWindowIndex(nowMs, windowSeconds);
  const token = computeHmacForWindow(normalizedDealId, windowIndex, secret);

  const elapsedInWindow = Math.floor(nowMs / 1000) % windowSeconds;
  const remainingSecondsInWindow = windowSeconds - elapsedInWindow;
  const expiresAtMs = (windowIndex + 2) * windowSeconds * 1000;

  return {
    dealId: normalizedDealId,
    token,
    windowIndex,
    windowSeconds,
    issuedAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(expiresAtMs).toISOString(),
    remainingSecondsInWindow,
  };
}

export interface VerifyHmacTokenOptions {
  secret?: string;
  nowMs?: number;
  windowSeconds?: number;
  /** Por defecto `true`: quema el token tras validarse para evitar replays. */
  consume?: boolean;
}

/**
 * Valida un token HMAC-SHA256 rotativo (30s) con tolerancia estricta de ventana T y T-1
 * usando `crypto.timingSafeEqual` y quema de tokens ya usados.
 */
export function verifyRotatingHmacToken(
  dealId: string,
  token: string,
  options: VerifyHmacTokenOptions = {},
): HmacTokenVerificationResult {
  const normalizedDealId = dealId.trim();
  if (!normalizedDealId) {
    return { valid: false, dealId: '', reason: 'DEAL_ID_MISSING' };
  }

  const normalizedToken = token.trim();
  if (!normalizedToken) {
    return { valid: false, dealId: normalizedDealId, reason: 'TOKEN_MISSING' };
  }

  const nowMs = options.nowMs ?? Date.now();
  const windowSeconds = options.windowSeconds ?? HMAC_WINDOW_SECONDS;
  const currentWindow = getHmacWindowIndex(nowMs, windowSeconds);
  const secret = resolveHmacSecret(options.secret);
  const shouldConsume = options.consume ?? true;

  pruneExpiredBurnedTokens(currentWindow);

  const burnKey = getBurnKey(normalizedDealId, normalizedToken);
  if (burnedHmacTokens.has(burnKey)) {
    return {
      valid: false,
      dealId: normalizedDealId,
      reason: 'TOKEN_ALREADY_USED',
    };
  }

  const expectedCurrent = computeHmacForWindow(normalizedDealId, currentWindow, secret);
  const expectedPrevious = computeHmacForWindow(normalizedDealId, currentWindow - 1, secret);

  const matchesCurrent = safeEqualStrings(normalizedToken, expectedCurrent);
  const matchesPrevious = safeEqualStrings(normalizedToken, expectedPrevious);

  if (!matchesCurrent && !matchesPrevious) {
    return {
      valid: false,
      dealId: normalizedDealId,
      reason: 'TOKEN_EXPIRED_OR_INVALID',
    };
  }

  const matchedWindow: 'T' | 'T-1' = matchesCurrent ? 'T' : 'T-1';
  const matchedWindowIndex = matchesCurrent ? currentWindow : currentWindow - 1;

  if (shouldConsume) {
    burnedHmacTokens.set(burnKey, matchedWindowIndex + 2);
  }

  return {
    valid: true,
    dealId: normalizedDealId,
    matchedWindow,
    windowIndex: matchedWindowIndex,
    consumed: shouldConsume,
  };
}

/**
 * Deriva el NIP numérico de 6 dígitos sincronizado con un token HMAC-SHA256 de 30s.
 */
export function deriveNipFromHmacToken(token: string): string {
  const cleanHex = token.replace(/[^0-9a-fA-F]/g, '').padEnd(8, '0');
  return String(Number.parseInt(cleanHex.slice(0, 8), 16) % 1_000_000).padStart(6, '0');
}

/**
 * Valida un NIP numérico de 6 dígitos contra las ventanas HMAC-SHA256 T y T-1
 * usando `crypto.timingSafeEqual` y quema del token asociado anti-replay.
 */
export function verifyRotatingHmacPin(
  dealId: string,
  pin: string,
  options: VerifyHmacTokenOptions = {},
): HmacTokenVerificationResult {
  const normalizedDealId = dealId.trim();
  if (!normalizedDealId) {
    return { valid: false, dealId: '', reason: 'DEAL_ID_MISSING' };
  }

  const cleanPin = pin.replace(/[\s-]+/g, '').trim();
  if (!/^\d{6}$/.test(cleanPin)) {
    return { valid: false, dealId: normalizedDealId, reason: 'TOKEN_MISSING' };
  }

  const nowMs = options.nowMs ?? Date.now();
  const windowSeconds = options.windowSeconds ?? HMAC_WINDOW_SECONDS;
  const currentWindow = getHmacWindowIndex(nowMs, windowSeconds);
  const secret = resolveHmacSecret(options.secret);
  const shouldConsume = options.consume ?? true;

  pruneExpiredBurnedTokens(currentWindow);

  const expectedCurrentToken = computeHmacForWindow(normalizedDealId, currentWindow, secret);
  const expectedPreviousToken = computeHmacForWindow(normalizedDealId, currentWindow - 1, secret);
  const expectedCurrentPin = deriveNipFromHmacToken(expectedCurrentToken);
  const expectedPreviousPin = deriveNipFromHmacToken(expectedPreviousToken);

  const matchesCurrent = safeEqualStrings(cleanPin, expectedCurrentPin);
  const matchesPrevious = safeEqualStrings(cleanPin, expectedPreviousPin);

  if (!matchesCurrent && !matchesPrevious) {
    return {
      valid: false,
      dealId: normalizedDealId,
      reason: 'TOKEN_EXPIRED_OR_INVALID',
    };
  }

  const matchedWindow: 'T' | 'T-1' = matchesCurrent ? 'T' : 'T-1';
  const matchedWindowIndex = matchesCurrent ? currentWindow : currentWindow - 1;
  const matchedToken = matchesCurrent ? expectedCurrentToken : expectedPreviousToken;
  const burnKey = getBurnKey(normalizedDealId, matchedToken);

  if (burnedHmacTokens.has(burnKey)) {
    return {
      valid: false,
      dealId: normalizedDealId,
      reason: 'TOKEN_ALREADY_USED',
    };
  }

  if (shouldConsume) {
    burnedHmacTokens.set(burnKey, matchedWindowIndex + 2);
  }

  return {
    valid: true,
    dealId: normalizedDealId,
    matchedWindow,
    windowIndex: matchedWindowIndex,
    consumed: shouldConsume,
  };
}

/**
 * Quema manualmente un token HMAC para impedir cualquier uso posterior.
 */
export function burnHmacToken(
  dealId: string,
  token: string,
  nowMs: number = Date.now(),
  windowSeconds: number = HMAC_WINDOW_SECONDS,
): void {
  const burnKey = getBurnKey(dealId.trim(), token.trim());
  const currentWindow = getHmacWindowIndex(nowMs, windowSeconds);
  burnedHmacTokens.set(burnKey, currentWindow + 2);
}

/**
 * Consulta si un token específico ya fue quemado.
 */
export function isHmacTokenBurned(dealId: string, token: string): boolean {
  return burnedHmacTokens.has(getBurnKey(dealId.trim(), token.trim()));
}

/**
 * Limpia el registro en memoria de tokens quemados (útil en resetSeed o pruebas).
 */
export function clearBurnedHmacTokens(): void {
  burnedHmacTokens.clear();
}
