import type { Deal, DealState } from './types';

export const DEFAULT_DEAL_TTL_SECONDS = 300;

export const DEAL_STATES: readonly DealState[] = Object.freeze([
  'DRAFT',
  'AWAITING_CODI',
  'FUNDS_LOCKED',
  'EVIDENCE_SUBMITTED',
  'READY_FOR_HANDSHAKE',
  'FULFILLED',
  'VERIFIED_RELEASED',
  'REJECTED',
  'EXPIRED',
] as const);

/**
 * Grafo estricto de transiciones permitidas:
 * DRAFT -> AWAITING_CODI -> FUNDS_LOCKED -> EVIDENCE_SUBMITTED -> READY_FOR_HANDSHAKE -> FULFILLED
 * (Mantiene VERIFIED_RELEASED como estado terminal legado para registros históricos seeded.)
 */
export const VALID_TRANSITIONS: Readonly<Record<DealState, readonly DealState[]>> = Object.freeze({
  DRAFT: Object.freeze(['AWAITING_CODI'] as const),
  AWAITING_CODI: Object.freeze(['FUNDS_LOCKED', 'EXPIRED'] as const),
  FUNDS_LOCKED: Object.freeze(['EVIDENCE_SUBMITTED', 'EXPIRED'] as const),
  EVIDENCE_SUBMITTED: Object.freeze([
    'READY_FOR_HANDSHAKE',
    'VERIFIED_RELEASED',
    'REJECTED',
    'EXPIRED',
  ] as const),
  READY_FOR_HANDSHAKE: Object.freeze(['FULFILLED', 'VERIFIED_RELEASED', 'EXPIRED'] as const),
  FULFILLED: Object.freeze([] as const),
  VERIFIED_RELEASED: Object.freeze([] as const),
  REJECTED: Object.freeze([] as const),
  EXPIRED: Object.freeze([] as const),
});

export const TERMINAL_STATES: ReadonlySet<DealState> = new Set<DealState>([
  'FULFILLED',
  'VERIFIED_RELEASED',
  'REJECTED',
  'EXPIRED',
]);

export class InvalidStateTransitionError extends Error {
  public readonly code = 'INVALID_STATE_TRANSITION';
  public readonly fromState: DealState;
  public readonly toState: DealState;
  public readonly dealId?: string;

  constructor(fromState: DealState, toState: DealState, dealId?: string, detail?: string) {
    const prefix = dealId ? `[Deal ${dealId}] ` : '';
    const extra = detail ? ` (${detail})` : '';
    super(`${prefix}Illegal state transition: ${fromState} -> ${toState}${extra}`);
    this.name = 'InvalidStateTransitionError';
    this.fromState = fromState;
    this.toState = toState;
    this.dealId = dealId;
  }
}

export class DealExpiredError extends Error {
  public readonly code = 'DEAL_EXPIRED';
  public readonly dealId: string;
  public readonly expiresAt: string;

  constructor(dealId: string, expiresAt: string) {
    super(`[Deal ${dealId}] Escrow TTL expired at ${expiresAt}`);
    this.name = 'DealExpiredError';
    this.dealId = dealId;
    this.expiresAt = expiresAt;
  }
}

export function isTerminalState(state: DealState): boolean {
  return TERMINAL_STATES.has(state);
}

export function getAllowedTransitions(state: DealState): readonly DealState[] {
  return VALID_TRANSITIONS[state];
}

export function canTransition(from: DealState, to: DealState): boolean {
  const allowed = VALID_TRANSITIONS[from];
  if (!allowed) {
    return false;
  }
  return allowed.includes(to);
}

export function assertTransition(from: DealState, to: DealState, dealId?: string): void {
  if (!canTransition(from, to)) {
    const allowedList = getAllowedTransitions(from).join(', ') || 'NONE (terminal state)';
    throw new InvalidStateTransitionError(from, to, dealId, `allowed: ${allowedList}`);
  }
}

export function computeExpiresAt(
  from: Date | number = Date.now(),
  ttlSeconds?: number,
): string {
  const envTtl = Number.parseInt(process.env.DEAL_TTL_SECONDS ?? '', 10);
  const resolvedTtl =
    ttlSeconds ?? (Number.isSafeInteger(envTtl) && envTtl > 0 ? envTtl : DEFAULT_DEAL_TTL_SECONDS);

  if (!Number.isSafeInteger(resolvedTtl) || resolvedTtl <= 0) {
    throw new Error(`Invalid TTL seconds: ${resolvedTtl}`);
  }

  const baseMs = typeof from === 'number' ? from : from.getTime();
  return new Date(baseMs + resolvedTtl * 1000).toISOString();
}

export function isDealExpired(deal: Pick<Deal, 'state' | 'expiresAt'>, now: Date | number = Date.now()): boolean {
  if (isTerminalState(deal.state) || !deal.expiresAt) {
    return false;
  }
  const nowMs = typeof now === 'number' ? now : now.getTime();
  const expiresMs = Date.parse(deal.expiresAt);
  if (Number.isNaN(expiresMs)) {
    return false;
  }
  return nowMs >= expiresMs;
}

export interface TransitionDealOptions {
  patch?: Partial<Omit<Deal, 'id' | 'state' | 'createdAt' | 'updatedAt'>>;
  now?: Date | number;
  ttlSeconds?: number;
}

/**
 * Ejecuta una transición de estado estricta sobre un `Deal` devolviendo una copia inmutable.
 * Valida reglas del ciclo de vida, TTL de 300s desde fondeo, aritmética entera en centavos y auditoría IA.
 */
export function transitionDeal(
  deal: Deal,
  nextState: DealState,
  options: TransitionDealOptions = {},
): Deal {
  assertTransition(deal.state, nextState, deal.id);

  const nowMs =
    options.now === undefined
      ? Date.now()
      : typeof options.now === 'number'
        ? options.now
        : options.now.getTime();
  const nowIso = new Date(nowMs).toISOString();
  const patch = options.patch ?? {};

  if (patch.amountCents !== undefined) {
    if (!Number.isSafeInteger(patch.amountCents) || patch.amountCents <= 0) {
      throw new Error(`amountCents must be a positive safe integer, received: ${patch.amountCents}`);
    }
  }

  // Impide aceptar evidencia si el TTL del escrow ya venció
  if (nextState === 'EVIDENCE_SUBMITTED' && isDealExpired(deal, nowMs)) {
    throw new DealExpiredError(deal.id, deal.expiresAt as string);
  }

  const nextDeal: Deal = {
    ...deal,
    ...patch,
    criteria: patch.criteria ? [...patch.criteria] : [...deal.criteria],
    aiAudit: patch.aiAudit
      ? { ...patch.aiAudit }
      : deal.aiAudit
        ? { ...deal.aiAudit }
        : undefined,
    state: nextState,
    updatedAt: nowIso,
  };

  // Al fondear (FUNDS_LOCKED), fijar automáticamente el TTL de 300s si no se especificó
  if (nextState === 'FUNDS_LOCKED' && !nextDeal.expiresAt) {
    nextDeal.expiresAt = computeExpiresAt(nowMs, options.ttlSeconds);
  }

  // Seguridad de liberación: nunca avanzar al handshake ni liberar si la auditoría IA reprobó o no detectó el código reto
  if (
    (nextState === 'READY_FOR_HANDSHAKE' ||
      nextState === 'FULFILLED' ||
      nextState === 'VERIFIED_RELEASED') &&
    nextDeal.aiAudit
  ) {
    if (!nextDeal.aiAudit.approved || !nextDeal.aiAudit.challengeDetected) {
      throw new InvalidStateTransitionError(
        deal.state,
        nextState,
        deal.id,
        'aiAudit must have approved=true and challengeDetected=true to release funds',
      );
    }
  }

  return nextDeal;
}
