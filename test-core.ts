import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  clearBurnedHmacTokens,
  computeLedgerEntryHash,
  deriveNipFromHmacToken,
  generateChallengeCode,
  generateRotatingHmacToken,
  GENESIS_PREV_HASH,
  isValidChallengeCode,
  signStandardWebhook,
  verifyRotatingHmacPin,
  verifyRotatingHmacToken,
  verifyStandardWebhook,
} from './core/cryptoGuard';
import {
  computeAccountBalances,
  getLedger,
  LedgerError,
  LedgerIdempotencyConflictError,
  LedgerInsufficientBalanceError,
  LedgerIntegrityError,
  recordFundsLocked,
  recordFundsReleased,
  resetSeed,
  tamperTest,
  verifyLedger,
  verifyLedgerEntries,
} from './core/ledger';
import {
  assertTransition,
  canTransition,
  DEAL_STATES,
  DealExpiredError,
  InvalidStateTransitionError,
  transitionDeal,
} from './core/stateMachine';
import type { Deal, DealState } from './core/types';
import {
  buildSignedPeyWebhook,
  PeyAmountMismatchError,
  processPeyWebhook,
} from './integrations/peyGateway';
import { EnvironmentValidationError, validateEnvironment } from './server';
import {
  claimWebhookIdempotency,
  ensureDbInitialized,
  getAllDeals,
  getDbFilePath,
  isWebhookProcessed,
  saveDeal,
  waitForDbIdle,
  withDbTransaction,
} from './storage/db';

interface TestCase {
  name: string;
  fn: () => void | Promise<void>;
}

const tests: TestCase[] = [];

function test(name: string, fn: () => void | Promise<void>): void {
  tests.push({ name, fn });
}

function buildSampleDeal(overrides: Partial<Deal> = {}): Deal {
  const now = '2026-04-01T12:00:00.000Z';
  return {
    id: overrides.id ?? 'deal-test-001',
    title: overrides.title ?? 'Entrega de prototipo electrónico certificado',
    rawPrompt: overrides.rawPrompt ?? 'Liberar $2,500.00 MXN al entregar equipo funcionando.',
    amountCents: overrides.amountCents ?? 250000,
    criteria: overrides.criteria ?? ['Equipo encendido', 'Código reto manuscrito visible'],
    challengeCode: overrides.challengeCode ?? generateChallengeCode(),
    state: overrides.state ?? 'DRAFT',
    createdAt: overrides.createdAt ?? now,
    updatedAt: overrides.updatedAt ?? now,
    ...overrides,
  };
}

// ============================================================================
// 1. PERSISTENCIA ATÓMICA Y SEED AUTOMÁTICO (/storage/db.ts)
// ============================================================================

test('DB: seed automático crea /storage/db.json con 2 tratos históricos auditados e integridad SHA-256', async () => {
  const dbPath = getDbFilePath();
  if (fs.existsSync(dbPath)) {
    fs.unlinkSync(dbPath);
  }

  const db = await ensureDbInitialized();
  assert.equal(fs.existsSync(dbPath), true, 'db.json debe crearse automáticamente');
  assert.equal(db.deals.length, 2, 'El seed debe contener exactamente 2 tratos históricos');

  for (const deal of db.deals) {
    assert.equal(deal.state, 'VERIFIED_RELEASED');
    assert.equal(Number.isSafeInteger(deal.amountCents) && deal.amountCents > 0, true);
    assert.equal(isValidChallengeCode(deal.challengeCode), true);
    assert.ok(deal.aiAudit, 'Los tratos históricos deben incluir auditoría IA');
    assert.equal(deal.aiAudit.approved, true);
    assert.equal(deal.aiAudit.challengeDetected, true);
  }

  assert.equal(db.ledger.length, 5, 'Seed ledger: 1 bloque génesis + 4 asientos de doble partida');
  assert.equal(db.ledger[0].index, 0);
  assert.equal(db.ledger[0].prevHash, GENESIS_PREV_HASH);

  const report = await verifyLedger();
  assert.equal(report.valid, true);
  assert.equal(report.balances.CUSTODIA_ESCROW, 0);
  assert.equal(report.balances.EMISOR_EXTERNO, -605000);
  assert.equal(report.balances.PROVEEDOR_LIBERADO, 605000);
  assert.equal(report.balances.totalSumCents, 0);
  assert.equal(report.balances.balanced, true);
});

test('DB: mutex en memoria y escritura atómica resisten 20 escrituras concurrentes sin pérdida ni archivos .tmp', async () => {
  await resetSeed();

  const parallelDeals = Array.from({ length: 20 }, (_, i) =>
    buildSampleDeal({
      id: `deal-concurrent-${i}`,
      amountCents: (i + 1) * 1000,
    }),
  );

  await Promise.all(parallelDeals.map((deal) => saveDeal(deal)));

  const allDeals = await getAllDeals();
  assert.equal(allDeals.length, 22, '2 tratos seed + 20 tratos concurrentes sin pérdida');

  const storageDir = path.dirname(getDbFilePath());
  const leftoverTmp = fs.readdirSync(storageDir).filter((file) => file.endsWith('.tmp'));
  assert.equal(leftoverTmp.length, 0, 'No deben quedar archivos temporales .tmp tras renameSync');
});

// ============================================================================
// 2. MÁQUINA DE ESTADOS ESTRICTA (/core/stateMachine.ts)
// ============================================================================

test('StateMachine: permite el flujo legal completo y asigna TTL de 300s al fondear', () => {
  const t0 = Date.parse('2026-04-01T12:00:00.000Z');
  const draft = buildSampleDeal({ state: 'DRAFT' });

  const awaiting = transitionDeal(draft, 'AWAITING_CODI', {
    now: t0 + 1000,
    patch: { peyChargeId: 'pey_123', qrPayload: '{"AMT":250000}' },
  });
  assert.equal(awaiting.state, 'AWAITING_CODI');
  assert.equal(draft.state, 'DRAFT', 'transitionDeal no debe mutar el objeto original');

  const locked = transitionDeal(awaiting, 'FUNDS_LOCKED', { now: t0 + 5000, ttlSeconds: 300 });
  assert.equal(locked.state, 'FUNDS_LOCKED');
  assert.equal(locked.expiresAt, new Date(t0 + 5000 + 300_000).toISOString());

  const submitted = transitionDeal(locked, 'EVIDENCE_SUBMITTED', {
    now: t0 + 60_000,
    patch: { evidenceImageBase64: 'data:image/jpeg;base64,AAAA' },
  });
  assert.equal(submitted.state, 'EVIDENCE_SUBMITTED');

  const released = transitionDeal(submitted, 'VERIFIED_RELEASED', {
    now: t0 + 65_000,
    patch: {
      aiAudit: {
        approved: true,
        confidence: 0.98,
        challengeDetected: true,
        reasoning: 'Evidencia completa y código reto verificado.',
        certificateText: 'ACTA CERTIFICADA',
      },
    },
  });
  assert.equal(released.state, 'VERIFIED_RELEASED');
});

test('StateMachine: bloquea todas las transiciones ilegales (saltos, retrocesos, auto-transiciones y terminales)', () => {
  const illegalPairs: Array<[DealState, DealState]> = [
    // Saltos ilegales hacia adelante
    ['DRAFT', 'FUNDS_LOCKED'],
    ['DRAFT', 'EVIDENCE_SUBMITTED'],
    ['DRAFT', 'READY_FOR_HANDSHAKE'],
    ['DRAFT', 'FULFILLED'],
    ['DRAFT', 'VERIFIED_RELEASED'],
    ['DRAFT', 'REJECTED'],
    ['DRAFT', 'EXPIRED'],
    ['AWAITING_CODI', 'EVIDENCE_SUBMITTED'],
    ['AWAITING_CODI', 'READY_FOR_HANDSHAKE'],
    ['AWAITING_CODI', 'FULFILLED'],
    ['AWAITING_CODI', 'VERIFIED_RELEASED'],
    ['AWAITING_CODI', 'REJECTED'],
    ['FUNDS_LOCKED', 'READY_FOR_HANDSHAKE'],
    ['FUNDS_LOCKED', 'FULFILLED'],
    ['FUNDS_LOCKED', 'VERIFIED_RELEASED'],
    ['FUNDS_LOCKED', 'REJECTED'],
    ['EVIDENCE_SUBMITTED', 'FULFILLED'],
    // Retrocesos ilegales
    ['AWAITING_CODI', 'DRAFT'],
    ['FUNDS_LOCKED', 'AWAITING_CODI'],
    ['FUNDS_LOCKED', 'DRAFT'],
    ['EVIDENCE_SUBMITTED', 'FUNDS_LOCKED'],
    ['EVIDENCE_SUBMITTED', 'AWAITING_CODI'],
    ['EVIDENCE_SUBMITTED', 'DRAFT'],
    ['READY_FOR_HANDSHAKE', 'EVIDENCE_SUBMITTED'],
    ['READY_FOR_HANDSHAKE', 'FUNDS_LOCKED'],
    ['READY_FOR_HANDSHAKE', 'AWAITING_CODI'],
    ['READY_FOR_HANDSHAKE', 'DRAFT'],
    ['READY_FOR_HANDSHAKE', 'REJECTED'],
  ];

  // Auto-transiciones ilegales
  for (const state of DEAL_STATES) {
    illegalPairs.push([state, state]);
  }

  // Estados terminales: ninguna salida permitida
  for (const terminal of ['FULFILLED', 'VERIFIED_RELEASED', 'REJECTED', 'EXPIRED'] as const) {
    for (const target of DEAL_STATES) {
      illegalPairs.push([terminal, target]);
    }
  }

  for (const [from, to] of illegalPairs) {
    assert.equal(canTransition(from, to), false, `Debe prohibir ${from} -> ${to}`);
    assert.throws(
      () => assertTransition(from, to, 'deal-illegal'),
      InvalidStateTransitionError,
      `assertTransition debe lanzar InvalidStateTransitionError para ${from} -> ${to}`,
    );
  }
});

test('StateMachine: bloquea liberación con auditoría rechazada y evidencia tras expirar TTL de 300s', () => {
  const t0 = Date.parse('2026-04-01T12:00:00.000Z');
  const locked = transitionDeal(
    transitionDeal(buildSampleDeal(), 'AWAITING_CODI', { now: t0 }),
    'FUNDS_LOCKED',
    { now: t0, ttlSeconds: 300 },
  );

  // Evidencia fuera de TTL (301 segundos después)
  assert.throws(
    () =>
      transitionDeal(locked, 'EVIDENCE_SUBMITTED', {
        now: t0 + 301_000,
        patch: { evidenceImageBase64: 'data:image/jpeg;base64,BBBB' },
      }),
    DealExpiredError,
  );

  // Pero transicionar a EXPIRED sí está permitido
  const expired = transitionDeal(locked, 'EXPIRED', { now: t0 + 301_000 });
  assert.equal(expired.state, 'EXPIRED');

  // Liberación con auditoría reprobada o sin código reto -> bloqueada
  const submitted = transitionDeal(locked, 'EVIDENCE_SUBMITTED', {
    now: t0 + 30_000,
    patch: { evidenceImageBase64: 'data:image/jpeg;base64,CCCC' },
  });

  assert.throws(
    () =>
      transitionDeal(submitted, 'VERIFIED_RELEASED', {
        now: t0 + 35_000,
        patch: {
          aiAudit: {
            approved: true,
            confidence: 0.4,
            challengeDetected: false,
            reasoning: 'No se detectó el código reto.',
          },
        },
      }),
    InvalidStateTransitionError,
  );

  // Rechazo legítimo desde EVIDENCE_SUBMITTED
  const rejected = transitionDeal(submitted, 'REJECTED', {
    now: t0 + 35_000,
    patch: {
      aiAudit: {
        approved: false,
        confidence: 0.91,
        challengeDetected: false,
        reasoning: 'Código reto ausente en la fotografía.',
      },
    },
  });
  assert.equal(rejected.state, 'REJECTED');
});

// ============================================================================
// 3. LEDGER DOBLE PARTIDA, IDEMPOTENCIA Y TAMPER TEST (/core/ledger.ts)
// ============================================================================

test('Ledger: doble partida en centavos enteros, idempotencia estricta y protección de saldo', async () => {
  await resetSeed();

  // Rechazar montos flotantes o no positivos
  await assert.rejects(
    () =>
      recordFundsLocked({
        dealId: 'deal-float',
        amountCents: 100.5,
        requestId: 'req-float-1',
      }),
    LedgerError,
  );
  await assert.rejects(
    () =>
      recordFundsLocked({
        dealId: 'deal-zero',
        amountCents: 0,
        requestId: 'req-zero-1',
      }),
    LedgerError,
  );

  // Fondeo legítimo: EMISOR_EXTERNO -> CUSTODIA_ESCROW
  const lock1 = await recordFundsLocked({
    dealId: 'deal-live-001',
    amountCents: 250000,
    requestId: 'wh_codi_idemp_001',
  });
  assert.equal(lock1.idempotentHit, false);
  assert.equal(lock1.entry.index, 5);
  assert.equal(lock1.balances.CUSTODIA_ESCROW, 250000);
  assert.equal(lock1.balances.totalSumCents, 0);

  // Reintento idempotente con el mismo requestId -> NO duplica asiento ni duplica fondos
  const lock1Replay = await recordFundsLocked({
    dealId: 'deal-live-001',
    amountCents: 250000,
    requestId: 'wh_codi_idemp_001',
  });
  assert.equal(lock1Replay.idempotentHit, true);
  assert.equal(lock1Replay.entry.hash, lock1.entry.hash);
  assert.equal(lock1Replay.balances.CUSTODIA_ESCROW, 250000);
  assert.equal((await getLedger()).length, 6);

  // Conflicto de idempotencia: mismo requestId con distinto monto -> error
  await assert.rejects(
    () =>
      recordFundsLocked({
        dealId: 'deal-live-001',
        amountCents: 999999,
        requestId: 'wh_codi_idemp_001',
      }),
    LedgerIdempotencyConflictError,
  );

  // Idempotencia de webhook-id concurrente en /storage/db.ts
  const concurrentClaims = await Promise.all(
    Array.from({ length: 10 }, () =>
      claimWebhookIdempotency('msg_pey_concurrent_001', {
        dealId: 'deal-live-001',
        event: 'payment.completed',
      }),
    ),
  );
  const freshClaims = concurrentClaims.filter((c) => !c.isDuplicate);
  assert.equal(freshClaims.length, 1, 'Solo una petición concurrente puede reclamar el webhook-id');
  assert.equal(await isWebhookProcessed('msg_pey_concurrent_001'), true);

  // Protección contra sobre-liberación
  await assert.rejects(
    () =>
      recordFundsReleased({
        dealId: 'deal-live-001',
        amountCents: 300000,
        requestId: 'rel_over_001',
      }),
    LedgerInsufficientBalanceError,
  );

  // Liberación exacta: CUSTODIA_ESCROW -> PROVEEDOR_LIBERADO
  const release1 = await recordFundsReleased({
    dealId: 'deal-live-001',
    amountCents: 250000,
    requestId: 'rel_live_001',
  });
  assert.equal(release1.idempotentHit, false);
  assert.equal(release1.balances.CUSTODIA_ESCROW, 0);
  assert.equal(release1.balances.PROVEEDOR_LIBERADO, 605000 + 250000);
  assert.equal(release1.balances.EMISOR_EXTERNO, -(605000 + 250000));
  assert.equal(release1.balances.totalSumCents, 0);

  // Reintento idempotente de liberación -> devuelve el mismo asiento
  const release1Replay = await recordFundsReleased({
    dealId: 'deal-live-001',
    amountCents: 250000,
    requestId: 'rel_live_001',
  });
  assert.equal(release1Replay.idempotentHit, true);
  assert.equal(release1Replay.entry.hash, release1.entry.hash);

  // Doble liberación con distinto requestId -> bloqueada por saldo 0 en escrow del trato
  await assert.rejects(
    () =>
      recordFundsReleased({
        dealId: 'deal-live-001',
        amountCents: 250000,
        requestId: 'rel_live_001_second_attempt',
      }),
    LedgerInsufficientBalanceError,
  );

  const report = await verifyLedger();
  assert.equal(report.valid, true);
  assert.equal(report.totalEntries, 7);
});

test('Ledger: tamperTest() detecta alteración de 1 centavo, bloquea nuevos asientos y resetSeed() restaura', async () => {
  await resetSeed();

  const before = await verifyLedger();
  assert.equal(before.valid, true);

  // Simular alteración de +1 centavo en el asiento histórico #1
  const tamperResult = await tamperTest({
    entryIndex: 1,
    deltaCents: 1,
    persist: true,
  });

  assert.equal(tamperResult.tamperedIndex, 1);
  assert.equal(tamperResult.tamperedAmountCents, tamperResult.originalAmountCents + 1);
  assert.notEqual(tamperResult.storedHash, tamperResult.recomputedHash);
  assert.equal(tamperResult.integrityReport.valid, false);
  assert.equal(tamperResult.integrityReport.brokenAtIndex, 1);
  assert.equal(
    tamperResult.integrityReport.issues.some((i) => i.code === 'HASH_MISMATCH' && i.index === 1),
    true,
  );

  // Verificación independiente sobre disco debe confirmar corrupción
  const afterTamper = await verifyLedger();
  assert.equal(afterTamper.valid, false);
  assert.equal(afterTamper.brokenAtIndex, 1);

  // Cualquier intento de asentar nuevos movimientos sobre un ledger corrupto debe ser bloqueado
  await assert.rejects(
    () =>
      recordFundsLocked({
        dealId: 'deal-blocked-on-tamper',
        amountCents: 10000,
        requestId: 'req-blocked-tamper',
      }),
    LedgerIntegrityError,
  );

  // Probar también detección de ruptura de encadenamiento (recalcular hash #1 sin encadenar #2)
  const cloned = structuredClone(await getLedger());
  cloned[1].hash = computeLedgerEntryHash(cloned[1]);
  const chainBreakReport = verifyLedgerEntries(cloned);
  assert.equal(chainBreakReport.valid, false);
  assert.equal(
    chainBreakReport.issues.some((i) => i.code === 'BROKEN_PREV_HASH' && i.index === 2),
    true,
    'Recalcular el hash de #1 sin re-encadenar #2 debe ser detectado como BROKEN_PREV_HASH en #2',
  );

  // resetSeed() restaura la integridad completa desde génesis
  const restored = await resetSeed();
  assert.equal(restored.integrity.valid, true);
  assert.equal(restored.db.deals.length, 2);
  assert.equal(restored.db.ledger.length, 5);
  assert.equal(computeAccountBalances(restored.db.ledger).balanced, true);
});

// ============================================================================
// 4. CRYPTOGUARD: STANDARD WEBHOOKS, CÓDIGO RETO Y HMAC-SHA256 (/core/cryptoGuard.ts)
// ============================================================================

test('CryptoGuard: Standard Webhooks con timingSafeEqual, rotación de llaves y anti-replay ±5 min', () => {
  const secret = `whsec_${Buffer.from('pactum-super-secret-webhook-key-32b').toString('base64')}`;
  const rawBody = JSON.stringify({
    event: 'codi.charge.paid',
    chargeId: 'pey_codi_999',
    amountCents: 150000,
  });
  const nowMs = 1_750_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);
  const webhookId = 'msg_2KWPBgLlAfxdpx2AI54pPJ85f4W';

  const validSignature = signStandardWebhook(rawBody, webhookId, nowSec, secret);

  // Caso válido (incluyendo cabeceras con mayúsculas mixtas)
  const ok = verifyStandardWebhook(
    rawBody,
    {
      'Webhook-Id': webhookId,
      'Webhook-Timestamp': String(nowSec),
      'Webhook-Signature': validSignature,
    },
    secret,
    { nowMs },
  );
  assert.equal(ok.valid, true);
  assert.equal(ok.webhookId, webhookId);
  assert.equal(ok.timestamp, nowSec);

  // Rotación de claves: múltiples firmas v1 separadas por espacio
  const rotatedOk = verifyStandardWebhook(
    rawBody,
    {
      'webhook-id': webhookId,
      'webhook-timestamp': String(nowSec),
      'webhook-signature': `v1,invalidOldKeySignature== ${validSignature}`,
    },
    secret,
    { nowMs },
  );
  assert.equal(rotatedOk.valid, true);

  // Payload alterado 1 byte -> SIGNATURE_MISMATCH
  const tamperedBody = rawBody.replace('150000', '150001');
  const badBody = verifyStandardWebhook(
    tamperedBody,
    {
      'webhook-id': webhookId,
      'webhook-timestamp': String(nowSec),
      'webhook-signature': validSignature,
    },
    secret,
    { nowMs },
  );
  assert.equal(badBody.valid, false);
  assert.equal(badBody.reason, 'SIGNATURE_MISMATCH');

  // Ventana anti-replay: ±299s aceptado, ±301s rechazado
  const withinPastSec = nowSec - 299;
  assert.equal(
    verifyStandardWebhook(
      rawBody,
      {
        'webhook-id': webhookId,
        'webhook-timestamp': String(withinPastSec),
        'webhook-signature': signStandardWebhook(rawBody, webhookId, withinPastSec, secret),
      },
      secret,
      { nowMs },
    ).valid,
    true,
  );

  const expiredSec = nowSec - 301;
  const expiredRes = verifyStandardWebhook(
    rawBody,
    {
      'webhook-id': webhookId,
      'webhook-timestamp': String(expiredSec),
      'webhook-signature': signStandardWebhook(rawBody, webhookId, expiredSec, secret),
    },
    secret,
    { nowMs },
  );
  assert.equal(expiredRes.valid, false);
  assert.equal(expiredRes.reason, 'TIMESTAMP_EXPIRED_REPLAY_WINDOW');

  const futureSec = nowSec + 301;
  const futureRes = verifyStandardWebhook(
    rawBody,
    {
      'webhook-id': webhookId,
      'webhook-timestamp': String(futureSec),
      'webhook-signature': signStandardWebhook(rawBody, webhookId, futureSec, secret),
    },
    secret,
    { nowMs },
  );
  assert.equal(futureRes.valid, false);
  assert.equal(futureRes.reason, 'TIMESTAMP_FUTURE_REPLAY_WINDOW');
});

test('CryptoGuard: generación de código reto aleatorio de 4 caracteres formato XX-NN (ej. PT-42)', () => {
  const generated = new Set<string>();
  for (let i = 0; i < 100; i += 1) {
    const code = generateChallengeCode();
    assert.equal(isValidChallengeCode(code), true, `Formato inválido: ${code}`);
    assert.equal(/[ILO]/.test(code), false, `No debe incluir letras ambiguas I/L/O: ${code}`);
    generated.add(code);
  }
  assert.equal(generated.size > 80, true, 'Los códigos reto deben ser aleatorios y variados');
});

test('CryptoGuard: tokens HMAC-SHA256 rotativos (30s) con ventana T / T-1, expiración T-2 y quema de tokens usados', () => {
  clearBurnedHmacTokens();

  const secret = 'test-rotating-hmac-secret-2026';
  // Alineado al inicio de una ventana exacta de 30s
  const windowTStartMs = 1_750_000_020_000 - (1_750_000_020_000 % 30_000);

  // 1) Token válido en ventana T + quema inmediata
  const tokA = generateRotatingHmacToken('deal-hmac-A', { secret, nowMs: windowTStartMs + 2_000 });
  const verifyT = verifyRotatingHmacToken('deal-hmac-A', tokA.token, {
    secret,
    nowMs: windowTStartMs + 10_000,
  });
  assert.equal(verifyT.valid, true);
  assert.equal(verifyT.matchedWindow, 'T');
  assert.equal(verifyT.consumed, true);

  // Replay inmediato en ventana T -> rechazado (TOKEN_ALREADY_USED)
  const replayInT = verifyRotatingHmacToken('deal-hmac-A', tokA.token, {
    secret,
    nowMs: windowTStartMs + 12_000,
  });
  assert.equal(replayInT.valid, false);
  assert.equal(replayInT.reason, 'TOKEN_ALREADY_USED');

  // Replay en ventana T+1 (donde normalmente coincidiría con T-1) -> sigue rechazado por quema
  const replayInNextWindow = verifyRotatingHmacToken('deal-hmac-A', tokA.token, {
    secret,
    nowMs: windowTStartMs + 35_000,
  });
  assert.equal(replayInNextWindow.valid, false);
  assert.equal(replayInNextWindow.reason, 'TOKEN_ALREADY_USED');

  // 2) Tolerancia de ventana T-1 (token emitido en T, validado en T+1)
  const tokB = generateRotatingHmacToken('deal-hmac-B', { secret, nowMs: windowTStartMs + 28_000 });
  const verifyTMinus1 = verifyRotatingHmacToken('deal-hmac-B', tokB.token, {
    secret,
    nowMs: windowTStartMs + 35_000, // ya estamos en ventana T+1
  });
  assert.equal(verifyTMinus1.valid, true);
  assert.equal(verifyTMinus1.matchedWindow, 'T-1');
  assert.equal(verifyTMinus1.consumed, true);

  // Replay del token consumido en T-1 -> rechazado
  const replayB = verifyRotatingHmacToken('deal-hmac-B', tokB.token, {
    secret,
    nowMs: windowTStartMs + 36_000,
  });
  assert.equal(replayB.valid, false);
  assert.equal(replayB.reason, 'TOKEN_ALREADY_USED');

  // 3) Expiración estricta en ventana T+2 (token de T ya queda en T-2 -> rechazado)
  const tokExpired = generateRotatingHmacToken('deal-hmac-C', {
    secret,
    nowMs: windowTStartMs + 5_000,
  });
  const verifyTMinus2 = verifyRotatingHmacToken('deal-hmac-C', tokExpired.token, {
    secret,
    nowMs: windowTStartMs + 60_000, // ventana T+2
  });
  assert.equal(verifyTMinus2.valid, false);
  assert.equal(verifyTMinus2.reason, 'TOKEN_EXPIRED_OR_INVALID');

  // 4) Ventana futura T+1 rechazada
  const tokFuture = generateRotatingHmacToken('deal-hmac-D', {
    secret,
    nowMs: windowTStartMs + 30_000, // ventana T+1
  });
  const verifyFuture = verifyRotatingHmacToken('deal-hmac-D', tokFuture.token, {
    secret,
    nowMs: windowTStartMs + 5_000, // reloj aún en ventana T
  });
  assert.equal(verifyFuture.valid, false);
  assert.equal(verifyFuture.reason, 'TOKEN_EXPIRED_OR_INVALID');

  // 5) Aislamiento entre tratos distintos (token de deal-hmac-E no sirve para deal-hmac-F)
  const tokE = generateRotatingHmacToken('deal-hmac-E', { secret, nowMs: windowTStartMs + 1_000 });
  const crossDeal = verifyRotatingHmacToken('deal-hmac-F', tokE.token, {
    secret,
    nowMs: windowTStartMs + 2_000,
  });
  assert.equal(crossDeal.valid, false);
  assert.equal(crossDeal.reason, 'TOKEN_EXPIRED_OR_INVALID');

  // 6) Modo lectura previa (consume: false) seguido de consumo definitivo
  const preflight = verifyRotatingHmacToken('deal-hmac-E', tokE.token, {
    secret,
    nowMs: windowTStartMs + 3_000,
    consume: false,
  });
  assert.equal(preflight.valid, true);
  assert.equal(preflight.consumed, false);

  const finalUse = verifyRotatingHmacToken('deal-hmac-E', tokE.token, {
    secret,
    nowMs: windowTStartMs + 4_000,
  });
  assert.equal(finalUse.valid, true);
  assert.equal(finalUse.consumed, true);

  const afterFinalUse = verifyRotatingHmacToken('deal-hmac-E', tokE.token, {
    secret,
    nowMs: windowTStartMs + 5_000,
  });
  assert.equal(afterFinalUse.valid, false);
  assert.equal(afterFinalUse.reason, 'TOKEN_ALREADY_USED');
});

test('DoubleLock: READY_FOR_HANDSHAKE -> FULFILLED y validación de NIP 6 dígitos (T / T-1 + anti-replay)', () => {
  clearBurnedHmacTokens();
  const t0 = Date.parse('2026-04-01T12:00:00.000Z');
  const submitted = transitionDeal(
    transitionDeal(
      transitionDeal(buildSampleDeal({ id: 'deal-dbl-lock' }), 'AWAITING_CODI', { now: t0 }),
      'FUNDS_LOCKED',
      { now: t0 },
    ),
    'EVIDENCE_SUBMITTED',
    { now: t0 + 5_000, patch: { evidenceImageBase64: 'data:image/jpeg;base64,AAAA' } },
  );

  const ready = transitionDeal(submitted, 'READY_FOR_HANDSHAKE', {
    now: t0 + 8_000,
    patch: {
      aiAudit: {
        approved: true,
        confidence: 0.96,
        challengeDetected: true,
        reasoning: 'OK',
      },
    },
  });
  assert.equal(ready.state, 'READY_FOR_HANDSHAKE');

  const fulfilled = transitionDeal(ready, 'FULFILLED', {
    now: t0 + 15_000,
    patch: { passBurned: true, burnedAt: new Date(t0 + 15_000).toISOString() },
  });
  assert.equal(fulfilled.state, 'FULFILLED');
  assert.equal(canTransition('FULFILLED', 'READY_FOR_HANDSHAKE'), false);

  const secret = 'test-nip-hmac-secret-2026';
  const windowTStartMs = 1_750_000_020_000 - (1_750_000_020_000 % 30_000);
  const tokT = generateRotatingHmacToken('deal-nip-1', { secret, nowMs: windowTStartMs + 2_000 });
  const pinT = deriveNipFromHmacToken(tokT.token);

  assert.equal(
    verifyRotatingHmacPin('deal-nip-1', '000000' === pinT ? '111111' : '000000', {
      secret,
      nowMs: windowTStartMs + 5_000,
    }).valid,
    false,
  );

  const okT1 = verifyRotatingHmacPin('deal-nip-1', `${pinT.slice(0, 3)} ${pinT.slice(3)}`, {
    secret,
    nowMs: windowTStartMs + 35_000,
  });
  assert.equal(okT1.valid, true);
  assert.equal(okT1.matchedWindow, 'T-1');

  const replayPin = verifyRotatingHmacPin('deal-nip-1', pinT, {
    secret,
    nowMs: windowTStartMs + 36_000,
  });
  assert.equal(replayPin.valid, false);
  assert.equal(replayPin.reason, 'TOKEN_ALREADY_USED');
});

// ============================================================================
// 5. IDEMPOTENCIA E2E DE WEBHOOK-ID, MUTEX DRAIN Y FAIL-FAST DE ENTORNO
// ============================================================================

test('PeyGateway: idempotencia estricta de webhook-id (replay secuencial y concurrente) y monto exacto', async () => {
  await resetSeed();

  const secret = `whsec_${Buffer.from('pactum-webhook-idempotency-test-32b').toString('base64')}`;
  const nowMs = Date.now();
  const timestampSeconds = Math.floor(nowMs / 1000);
  const awaitingDeal = transitionDeal(
    buildSampleDeal({
      id: 'deal-wh-idemp-001',
      amountCents: 150000,
    }),
    'AWAITING_CODI',
    {
      now: nowMs,
      patch: {
        peyChargeId: 'pey_codi_idemp_001',
        expiresAt: new Date(nowMs + 300_000).toISOString(),
      },
    },
  );
  await saveDeal(awaitingDeal);

  // 1) Monto alterado (149999 vs 150000) -> rechazado con PeyAmountMismatchError
  const wrongAmountEnvelope = buildSignedPeyWebhook({
    deal: awaitingDeal,
    paidCents: 149999,
    webhookId: 'msg_pey_wrong_amount_001',
    secret,
    timestampSeconds,
  });
  await assert.rejects(
    () => processPeyWebhook(wrongAmountEnvelope.rawBody, wrongAmountEnvelope.headers, { secret, nowMs }),
    PeyAmountMismatchError,
  );

  // 2) Dos entregas simultáneas del mismo webhook-id -> exactamente 1 procesada y 1 idempotente
  const signedEnvelope = buildSignedPeyWebhook({
    deal: awaitingDeal,
    webhookId: 'msg_pey_replay_exact_001',
    secret,
    timestampSeconds,
  });

  const [res1, res2] = await Promise.all([
    processPeyWebhook(signedEnvelope.rawBody, signedEnvelope.headers, { secret, nowMs }),
    processPeyWebhook(signedEnvelope.rawBody, signedEnvelope.headers, { secret, nowMs }),
  ]);

  const freshCount = [res1, res2].filter((r) => !r.idempotent).length;
  const idempotentCount = [res1, res2].filter((r) => r.idempotent).length;
  assert.equal(freshCount, 1, 'Solo una entrega concurrente debe asentar fondos');
  assert.equal(idempotentCount, 1, 'La segunda entrega concurrente debe responder idempotent=true');

  // 3) Replay posterior secuencial -> idempotent=true sin duplicar asiento en ledger
  const res3 = await processPeyWebhook(signedEnvelope.rawBody, signedEnvelope.headers, {
    secret,
    nowMs: nowMs + 1_000,
  });
  assert.equal(res3.idempotent, true);
  assert.equal(res3.deal.state, 'FUNDS_LOCKED');

  const ledger = await getLedger();
  const entriesForDeal = ledger.filter((e) => e.dealId === 'deal-wh-idemp-001');
  assert.equal(entriesForDeal.length, 1, 'El ledger debe contener exactamente un asiento FUNDS_LOCKED');
  assert.equal((await verifyLedger()).valid, true);
});

test('DB & Server: waitForDbIdle espera transacciones en vuelo y validateEnvironment aplica fail-fast', async () => {
  await resetSeed();

  // Verificar que waitForDbIdle espera hasta que finalice una transacción activa en el mutex
  let txCompleted = false;
  const inFlightTx = withDbTransaction(async () => {
    await new Promise((resolve) => setTimeout(resolve, 40));
    txCompleted = true;
  });

  await waitForDbIdle();
  assert.equal(txCompleted, true, 'waitForDbIdle debe resolver solo cuando el mutex queda libre');
  await inFlightTx;

  // Fail-fast en producción ante secretos faltantes o placeholders
  assert.throws(
    () =>
      validateEnvironment({
        NODE_ENV: 'production',
        PORT: '3000',
        GEMINI_API_KEY: 'your_gemini_api_key_here',
        PEY_WEBHOOK_SECRET: '',
        PACTUM_HMAC_SECRET: 'replace_with_a_long_random_hex_secret_for_rotating_hmac_tokens',
      }),
    (err: unknown) => {
      assert.ok(err instanceof EnvironmentValidationError);
      assert.deepEqual(err.missing, ['GEMINI_API_KEY', 'PEY_WEBHOOK_SECRET', 'PACTUM_HMAC_SECRET']);
      return true;
    },
  );

  // Fail-fast ante PORT inválido incluso en desarrollo
  assert.throws(
    () =>
      validateEnvironment({
        NODE_ENV: 'development',
        PORT: '99999',
      }),
    EnvironmentValidationError,
  );

  // Configuración válida de producción pasa sin errores
  const validProd = validateEnvironment({
    NODE_ENV: 'production',
    PORT: '8080',
    DEAL_TTL_SECONDS: '300',
    GEMINI_API_KEY: 'AIzaSyTestValidProductionKey123456',
    PEY_API_BASE_URL: 'https://api.pey.mx',
    PEY_WEBHOOK_SECRET: `whsec_${Buffer.from('prod-webhook-key-32bytes-exact!!').toString('base64')}`,
    PACTUM_HMAC_SECRET: '0123456789abcdef0123456789abcdef',
  });
  assert.equal(validProd.valid, true);
  assert.equal(validProd.strict, true);
});

// ============================================================================
// RUNNER
// ============================================================================

async function run(): Promise<void> {
  console.log('==================================================================');
  console.log(' PACTUM Core Verification Suite (test-core.ts)');
  console.log('==================================================================');

  let passed = 0;
  let failed = 0;

  try {
    for (const tc of tests) {
      const start = Date.now();
      try {
        await tc.fn();
        passed += 1;
        console.log(`  [PASS] ${tc.name} (${Date.now() - start}ms)`);
      } catch (err) {
        failed += 1;
        console.error(`  [FAIL] ${tc.name}`);
        console.error(err);
      }
    }
  } finally {
    // Dejar /storage/db.json restaurado al seed limpio y verificado
    await resetSeed();
  }

  console.log('------------------------------------------------------------------');
  console.log(` Resultado: ${passed} passed, ${failed} failed (total: ${tests.length})`);
  console.log('==================================================================');

  if (failed > 0) {
    process.exitCode = 1;
  }
}

void run();
