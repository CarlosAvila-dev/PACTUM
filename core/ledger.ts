import {
  clearBurnedHmacTokens,
  computeLedgerEntryHash,
  GENESIS_PREV_HASH,
} from './cryptoGuard';
import { readDb, resetDatabaseToSeed, withDbTransaction } from '../storage/db';
import type {
  DatabaseSchema,
  LedgerBalances,
  LedgerCreditAccount,
  LedgerDebitAccount,
  LedgerEntry,
  LedgerIntegrityIssue,
  LedgerIntegrityReport,
  TamperTestResult,
} from './types';

export { GENESIS_PREV_HASH, computeLedgerEntryHash };
export const computeLedgerHash = computeLedgerEntryHash;

export class LedgerError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'LedgerError';
    this.code = code;
  }
}

export class LedgerIdempotencyConflictError extends LedgerError {
  public readonly requestId: string;

  constructor(requestId: string, message: string) {
    super('LEDGER_IDEMPOTENCY_CONFLICT', message);
    this.name = 'LedgerIdempotencyConflictError';
    this.requestId = requestId;
  }
}

export class LedgerInsufficientBalanceError extends LedgerError {
  public readonly dealId: string;
  public readonly requestedCents: number;
  public readonly availableCents: number;

  constructor(dealId: string, requestedCents: number, availableCents: number) {
    super(
      'LEDGER_INSUFFICIENT_BALANCE',
      `Insufficient escrow balance for deal ${dealId}: requested ${requestedCents} cents, available ${availableCents} cents`,
    );
    this.name = 'LedgerInsufficientBalanceError';
    this.dealId = dealId;
    this.requestedCents = requestedCents;
    this.availableCents = availableCents;
  }
}

export class LedgerIntegrityError extends LedgerError {
  public readonly report: LedgerIntegrityReport;

  constructor(report: LedgerIntegrityReport) {
    super(
      'LEDGER_INTEGRITY_COMPROMISED',
      `Ledger integrity verification failed at index ${report.brokenAtIndex ?? 'unknown'}: ${report.issues.map((i) => i.message).join('; ')}`,
    );
    this.name = 'LedgerIntegrityError';
    this.report = report;
  }
}

function isValidAccountPair(
  debitAccount: LedgerDebitAccount,
  creditAccount: LedgerCreditAccount,
): boolean {
  return (
    (debitAccount === 'EMISOR_EXTERNO' && creditAccount === 'CUSTODIA_ESCROW') ||
    (debitAccount === 'CUSTODIA_ESCROW' && creditAccount === 'PROVEEDOR_LIBERADO')
  );
}

/**
 * Calcula los saldos en centavos enteros para las 3 cuentas de doble partida:
 * EMISOR_EXTERNO, CUSTODIA_ESCROW y PROVEEDOR_LIBERADO.
 * La suma global de las 3 cuentas siempre debe ser exactamente 0.
 */
export function computeAccountBalances(entries: readonly LedgerEntry[]): LedgerBalances {
  let emisorExterno = 0;
  let custodiaEscrow = 0;
  let proveedorLiberado = 0;

  for (const entry of entries) {
    const amount = entry.amountCents;

    if (entry.debitAccount === 'EMISOR_EXTERNO') {
      emisorExterno -= amount;
    } else if (entry.debitAccount === 'CUSTODIA_ESCROW') {
      custodiaEscrow -= amount;
    }

    if (entry.creditAccount === 'CUSTODIA_ESCROW') {
      custodiaEscrow += amount;
    } else if (entry.creditAccount === 'PROVEEDOR_LIBERADO') {
      proveedorLiberado += amount;
    }
  }

  const totalSumCents = emisorExterno + custodiaEscrow + proveedorLiberado;

  return {
    EMISOR_EXTERNO: emisorExterno,
    CUSTODIA_ESCROW: custodiaEscrow,
    PROVEEDOR_LIBERADO: proveedorLiberado,
    totalSumCents,
    balanced: totalSumCents === 0,
  };
}

/**
 * Calcula el saldo actualmente custodiado en `CUSTODIA_ESCROW` para un trato específico.
 */
export function getDealEscrowBalanceCents(entries: readonly LedgerEntry[], dealId: string): number {
  let balance = 0;
  for (const entry of entries) {
    if (entry.dealId !== dealId) {
      continue;
    }
    if (entry.creditAccount === 'CUSTODIA_ESCROW') {
      balance += entry.amountCents;
    }
    if (entry.debitAccount === 'CUSTODIA_ESCROW') {
      balance -= entry.amountCents;
    }
  }
  return balance;
}

/**
 * Verifica criptográficamente y contablemente toda la cadena del Ledger desde el bloque génesis (#0).
 * Comprueba: índices secuenciales, prevHash encadenado desde GENESIS_PREV_HASH, recalculo SHA-256,
 * aritmética entera en centavos, pares de cuentas válidos, unicidad de requestId y balance cero.
 */
export function verifyLedgerEntries(entries: readonly LedgerEntry[]): LedgerIntegrityReport {
  const issues: LedgerIntegrityIssue[] = [];
  const seenRequestIds = new Set<string>();
  let runningEscrowBalance = 0;

  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];

    if (entry.index !== i) {
      issues.push({
        index: i,
        code: 'INVALID_INDEX',
        message: `Entry at position ${i} has invalid index ${entry.index}`,
        expected: i,
        actual: entry.index,
      });
    }

    if (i === 0) {
      if (entry.prevHash !== GENESIS_PREV_HASH) {
        issues.push({
          index: i,
          code: 'INVALID_GENESIS_PREV_HASH',
          message: 'Genesis entry prevHash does not match GENESIS_PREV_HASH',
          expected: GENESIS_PREV_HASH,
          actual: entry.prevHash,
        });
      }
    } else {
      const previousHash = entries[i - 1].hash;
      if (entry.prevHash !== previousHash) {
        issues.push({
          index: i,
          code: 'BROKEN_PREV_HASH',
          message: `Entry #${i} prevHash does not match hash of entry #${i - 1}`,
          expected: previousHash,
          actual: entry.prevHash,
        });
      }
    }

    if (!Number.isSafeInteger(entry.amountCents) || entry.amountCents < 0) {
      issues.push({
        index: i,
        code: 'INVALID_AMOUNT_CENTS',
        message: `Entry #${i} amountCents must be a non-negative safe integer`,
        actual: entry.amountCents,
      });
    }

    if (!isValidAccountPair(entry.debitAccount, entry.creditAccount)) {
      issues.push({
        index: i,
        code: 'INVALID_ACCOUNT_PAIR',
        message: `Entry #${i} has invalid double-entry account pair ${entry.debitAccount} -> ${entry.creditAccount}`,
        actual: `${entry.debitAccount} -> ${entry.creditAccount}`,
      });
    }

    if (!entry.requestId || seenRequestIds.has(entry.requestId)) {
      issues.push({
        index: i,
        code: 'DUPLICATE_REQUEST_ID',
        message: `Entry #${i} has missing or duplicate requestId "${entry.requestId}"`,
        actual: entry.requestId,
      });
    } else {
      seenRequestIds.add(entry.requestId);
    }

    const expectedHash = computeLedgerEntryHash(entry);
    if (entry.hash !== expectedHash) {
      issues.push({
        index: i,
        code: 'HASH_MISMATCH',
        message: `Entry #${i} hash mismatch (possible data tampering)`,
        expected: expectedHash,
        actual: entry.hash,
      });
    }

    if (Number.isSafeInteger(entry.amountCents) && entry.amountCents >= 0) {
      if (entry.creditAccount === 'CUSTODIA_ESCROW') {
        runningEscrowBalance += entry.amountCents;
      }
      if (entry.debitAccount === 'CUSTODIA_ESCROW') {
        runningEscrowBalance -= entry.amountCents;
      }
      if (runningEscrowBalance < 0) {
        issues.push({
          index: i,
          code: 'NEGATIVE_ESCROW_BALANCE',
          message: `Entry #${i} caused negative CUSTODIA_ESCROW balance (${runningEscrowBalance} cents)`,
          actual: runningEscrowBalance,
        });
      }
    }
  }

  const balances = computeAccountBalances(entries);
  if (!balances.balanced) {
    issues.push({
      index: Math.max(0, entries.length - 1),
      code: 'UNBALANCED_LEDGER',
      message: `Double-entry zero-sum invariant violated: sum=${balances.totalSumCents} cents`,
      expected: 0,
      actual: balances.totalSumCents,
    });
  }

  const brokenAtIndex = issues.length > 0 ? issues[0].index : null;

  return {
    valid: issues.length === 0,
    totalEntries: entries.length,
    genesisHash: entries.length > 0 ? entries[0].hash : null,
    headHash: entries.length > 0 ? entries[entries.length - 1].hash : null,
    brokenAtIndex,
    balances,
    issues,
  };
}

export async function getLedger(): Promise<LedgerEntry[]> {
  const db = await readDb();
  return db.ledger;
}

export async function getLedgerByDealId(dealId: string): Promise<LedgerEntry[]> {
  const db = await readDb();
  return db.ledger.filter((entry) => entry.dealId === dealId);
}

export async function getAccountBalances(): Promise<LedgerBalances> {
  const db = await readDb();
  return computeAccountBalances(db.ledger);
}

export async function verifyLedger(): Promise<LedgerIntegrityReport> {
  const db = await readDb();
  return verifyLedgerEntries(db.ledger);
}

export interface RecordLedgerEntryInput {
  dealId: string;
  event: string;
  debitAccount: LedgerDebitAccount;
  creditAccount: LedgerCreditAccount;
  amountCents: number;
  requestId: string;
  timestamp?: string;
}

export interface RecordLedgerEntryResult {
  entry: LedgerEntry;
  idempotentHit: boolean;
  balances: LedgerBalances;
}

/**
 * Registra un asiento contable de doble partida append-only encadenado por SHA-256.
 * Garantiza idempotencia estricta por `requestId`, aritmética entera en centavos
 * e integridad previa del libro mayor.
 */
export async function recordLedgerEntry(
  input: RecordLedgerEntryInput,
): Promise<RecordLedgerEntryResult> {
  const dealId = input.dealId.trim();
  const event = input.event.trim();
  const requestId = input.requestId.trim();

  if (!dealId) {
    throw new LedgerError('INVALID_DEAL_ID', 'dealId must be a non-empty string');
  }
  if (!event) {
    throw new LedgerError('INVALID_EVENT', 'event must be a non-empty string');
  }
  if (!requestId) {
    throw new LedgerError('INVALID_REQUEST_ID', 'requestId must be a non-empty string');
  }
  if (!Number.isSafeInteger(input.amountCents) || input.amountCents <= 0) {
    throw new LedgerError(
      'INVALID_AMOUNT_CENTS',
      `amountCents must be a positive safe integer, received: ${input.amountCents}`,
    );
  }
  if (!isValidAccountPair(input.debitAccount, input.creditAccount)) {
    throw new LedgerError(
      'INVALID_ACCOUNT_PAIR',
      `Invalid double-entry pair: ${input.debitAccount} -> ${input.creditAccount}`,
    );
  }

  return withDbTransaction((db) => {
    // 1. Verificar integridad antes de permitir nuevos movimientos financieros
    const preCheck = verifyLedgerEntries(db.ledger);
    if (!preCheck.valid) {
      throw new LedgerIntegrityError(preCheck);
    }

    // 2. Idempotencia estricta por requestId
    const existing = db.ledger.find((entry) => entry.requestId === requestId);
    if (existing) {
      const samePayload =
        existing.dealId === dealId &&
        existing.event === event &&
        existing.debitAccount === input.debitAccount &&
        existing.creditAccount === input.creditAccount &&
        existing.amountCents === input.amountCents;

      if (!samePayload) {
        throw new LedgerIdempotencyConflictError(
          requestId,
          `requestId "${requestId}" already used with different ledger parameters`,
        );
      }

      return {
        entry: structuredClone(existing),
        idempotentHit: true,
        balances: computeAccountBalances(db.ledger),
      };
    }

    // 3. Control de saldo suficiente en CUSTODIA_ESCROW antes de liberar
    if (input.debitAccount === 'CUSTODIA_ESCROW') {
      const dealEscrowBalance = getDealEscrowBalanceCents(db.ledger, dealId);
      if (dealEscrowBalance < input.amountCents) {
        throw new LedgerInsufficientBalanceError(dealId, input.amountCents, dealEscrowBalance);
      }
      if (preCheck.balances.CUSTODIA_ESCROW < input.amountCents) {
        throw new LedgerInsufficientBalanceError(
          dealId,
          input.amountCents,
          preCheck.balances.CUSTODIA_ESCROW,
        );
      }
    }

    // 4. Encadenamiento criptográfico SHA-256
    const index = db.ledger.length;
    const prevHash = index === 0 ? GENESIS_PREV_HASH : db.ledger[index - 1].hash;
    const timestamp = input.timestamp ?? new Date().toISOString();

    const unsignedEntry = {
      index,
      timestamp,
      dealId,
      event,
      debitAccount: input.debitAccount,
      creditAccount: input.creditAccount,
      amountCents: input.amountCents,
      requestId,
      prevHash,
    };

    const newEntry: LedgerEntry = {
      ...unsignedEntry,
      hash: computeLedgerEntryHash(unsignedEntry),
    };

    db.ledger.push(newEntry);

    return {
      entry: structuredClone(newEntry),
      idempotentHit: false,
      balances: computeAccountBalances(db.ledger),
    };
  });
}

/**
 * Asiento de fondeo CoDi: EMISOR_EXTERNO -> CUSTODIA_ESCROW.
 */
export async function recordFundsLocked(params: {
  dealId: string;
  amountCents: number;
  requestId: string;
  timestamp?: string;
}): Promise<RecordLedgerEntryResult> {
  return recordLedgerEntry({
    dealId: params.dealId,
    event: 'FUNDS_LOCKED',
    debitAccount: 'EMISOR_EXTERNO',
    creditAccount: 'CUSTODIA_ESCROW',
    amountCents: params.amountCents,
    requestId: params.requestId,
    timestamp: params.timestamp,
  });
}

/**
 * Asiento de liberación verificada: CUSTODIA_ESCROW -> PROVEEDOR_LIBERADO.
 */
export async function recordFundsReleased(params: {
  dealId: string;
  amountCents: number;
  requestId: string;
  timestamp?: string;
}): Promise<RecordLedgerEntryResult> {
  return recordLedgerEntry({
    dealId: params.dealId,
    event: 'VERIFIED_RELEASED',
    debitAccount: 'CUSTODIA_ESCROW',
    creditAccount: 'PROVEEDOR_LIBERADO',
    amountCents: params.amountCents,
    requestId: params.requestId,
    timestamp: params.timestamp,
  });
}

/**
 * Asiento de cierre criptográfico (0 centavos) al quemar/validar el pase HMAC-SHA256.
 * Mantiene intacto el invariante de suma cero y la cadena SHA-256 sin volver a mover fondos.
 */
export async function recordPassBurned(params: {
  dealId: string;
  requestId?: string;
  timestamp?: string;
}): Promise<RecordLedgerEntryResult> {
  const dealId = params.dealId.trim();
  const requestId = (params.requestId ?? `burn-${dealId}`).trim();
  if (!dealId) {
    throw new LedgerError('INVALID_DEAL_ID', 'dealId must be a non-empty string');
  }
  if (!requestId) {
    throw new LedgerError('INVALID_REQUEST_ID', 'requestId must be a non-empty string');
  }

  return withDbTransaction((db) => {
    const preCheck = verifyLedgerEntries(db.ledger);
    if (!preCheck.valid) {
      throw new LedgerIntegrityError(preCheck);
    }

    const existing = db.ledger.find((entry) => entry.requestId === requestId);
    if (existing) {
      return {
        entry: structuredClone(existing),
        idempotentHit: true,
        balances: computeAccountBalances(db.ledger),
      };
    }

    const index = db.ledger.length;
    const prevHash = index === 0 ? GENESIS_PREV_HASH : db.ledger[index - 1].hash;
    const timestamp = params.timestamp ?? new Date().toISOString();

    const unsignedEntry = {
      index,
      timestamp,
      dealId,
      event: 'PASS_BURNED',
      debitAccount: 'CUSTODIA_ESCROW' as const,
      creditAccount: 'PROVEEDOR_LIBERADO' as const,
      amountCents: 0,
      requestId,
      prevHash,
    };

    const newEntry: LedgerEntry = {
      ...unsignedEntry,
      hash: computeLedgerEntryHash(unsignedEntry),
    };

    db.ledger.push(newEntry);

    return {
      entry: structuredClone(newEntry),
      idempotentHit: false,
      balances: computeAccountBalances(db.ledger),
    };
  });
}

export interface TamperTestOptions {
  /** Índice del asiento a alterar. Por defecto el último asiento con monto > 0. */
  entryIndex?: number;
  /** Delta entero en centavos a inyectar (por defecto +100 centavos = +$1.00 MXN). */
  deltaCents?: number;
  /** Por defecto `true`: persiste la alteración en db.json hasta invocar `resetSeed()`. */
  persist?: boolean;
}

/**
 * Simula una alteración maliciosa directa en un asiento histórico del Ledger sin recalcular
 * los hashes SHA-256 y ejecuta inmediatamente el verificador completo de integridad.
 */
export async function tamperTest(options: TamperTestOptions = {}): Promise<TamperTestResult> {
  const deltaCents = options.deltaCents ?? 100;
  const persist = options.persist ?? true;

  if (!Number.isSafeInteger(deltaCents) || deltaCents === 0) {
    throw new LedgerError('INVALID_TAMPER_DELTA', 'deltaCents must be a non-zero safe integer');
  }

  const applyTamper = (entries: LedgerEntry[]): TamperTestResult => {
    if (entries.length === 0) {
      throw new LedgerError('EMPTY_LEDGER', 'Cannot run tamperTest on an empty ledger');
    }

    let targetIndex = options.entryIndex;
    if (targetIndex === undefined) {
      for (let i = entries.length - 1; i >= 0; i -= 1) {
        if (entries[i].amountCents > 0) {
          targetIndex = i;
          break;
        }
      }
      if (targetIndex === undefined) {
        targetIndex = entries.length - 1;
      }
    }

    if (!Number.isSafeInteger(targetIndex) || targetIndex < 0 || targetIndex >= entries.length) {
      throw new LedgerError(
        'INVALID_ENTRY_INDEX',
        `entryIndex ${targetIndex} out of bounds (ledger length: ${entries.length})`,
      );
    }

    const target = entries[targetIndex];
    const originalAmountCents = target.amountCents;
    const tamperedAmountCents = Math.max(0, originalAmountCents + deltaCents);
    const finalTamperedAmount =
      tamperedAmountCents === originalAmountCents
        ? originalAmountCents + Math.abs(deltaCents)
        : tamperedAmountCents;

    target.amountCents = finalTamperedAmount;

    const recomputedHash = computeLedgerEntryHash(target);
    const integrityReport = verifyLedgerEntries(entries);

    return {
      tamperedIndex: targetIndex,
      dealId: target.dealId,
      originalAmountCents,
      tamperedAmountCents: finalTamperedAmount,
      storedHash: target.hash,
      recomputedHash,
      persisted: persist,
      integrityReport,
    };
  };

  if (persist) {
    return withDbTransaction((db) => applyTamper(db.ledger));
  }

  const snapshot = await readDb();
  return applyTamper(snapshot.ledger);
}

/**
 * Restaura `/storage/db.json` al seed inicial íntegro (2 tratos históricos auditados
 * y cadena SHA-256 verificada desde el bloque génesis) y limpia tokens HMAC quemados.
 */
export async function resetSeed(): Promise<{
  db: DatabaseSchema;
  integrity: LedgerIntegrityReport;
}> {
  const db = await resetDatabaseToSeed();
  clearBurnedHmacTokens();
  const integrity = verifyLedgerEntries(db.ledger);
  return { db, integrity };
}
