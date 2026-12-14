export type DealState =
  | 'DRAFT'
  | 'AWAITING_CODI'
  | 'FUNDS_LOCKED'
  | 'EVIDENCE_SUBMITTED'
  | 'READY_FOR_HANDSHAKE'
  | 'FULFILLED'
  | 'VERIFIED_RELEASED'
  | 'REJECTED'
  | 'EXPIRED';

export interface AiAuditResult {
  approved: boolean;
  confidence: number;
  challengeDetected: boolean;
  reasoning: string;
  certificateText?: string;
}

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
  expiresAt?: string;           // ISO timestamp (TTL 300s desde fondeo)
  passBurned?: boolean;
  burnedAt?: string;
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

export type LedgerDebitAccount = 'EMISOR_EXTERNO' | 'CUSTODIA_ESCROW';
export type LedgerCreditAccount = 'CUSTODIA_ESCROW' | 'PROVEEDOR_LIBERADO';
export type LedgerAccount = LedgerDebitAccount | LedgerCreditAccount;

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

export interface LedgerBalances {
  EMISOR_EXTERNO: number;
  CUSTODIA_ESCROW: number;
  PROVEEDOR_LIBERADO: number;
  totalSumCents: number;        // Siempre debe ser 0 en contabilidad de doble partida
  balanced: boolean;
}

export interface LedgerIntegrityIssue {
  index: number;
  code:
    | 'INVALID_INDEX'
    | 'INVALID_GENESIS_PREV_HASH'
    | 'BROKEN_PREV_HASH'
    | 'HASH_MISMATCH'
    | 'INVALID_AMOUNT_CENTS'
    | 'INVALID_ACCOUNT_PAIR'
    | 'DUPLICATE_REQUEST_ID'
    | 'NEGATIVE_ESCROW_BALANCE'
    | 'UNBALANCED_LEDGER';
  message: string;
  expected?: string | number;
  actual?: string | number;
}

export interface LedgerIntegrityReport {
  valid: boolean;
  totalEntries: number;
  genesisHash: string | null;
  headHash: string | null;
  brokenAtIndex: number | null;
  balances: LedgerBalances;
  issues: LedgerIntegrityIssue[];
}

export interface TamperTestResult {
  tamperedIndex: number;
  dealId: string;
  originalAmountCents: number;
  tamperedAmountCents: number;
  storedHash: string;
  recomputedHash: string;
  persisted: boolean;
  integrityReport: LedgerIntegrityReport;
}

export interface ProcessedWebhookRecord {
  webhookId: string;
  processedAt: string;
  dealId?: string;
  event?: string;
}

export interface DatabaseSchema {
  version: number;
  seededAt: string;
  deals: Deal[];
  ledger: LedgerEntry[];
  processedWebhooks: Record<string, ProcessedWebhookRecord>;
}

export type WebhookHeaders = Record<string, string | string[] | undefined>;

export interface WebhookVerificationResult {
  valid: boolean;
  webhookId?: string;
  timestamp?: number;
  reason?: string;
}

export interface RotatingHmacToken {
  dealId: string;
  token: string;
  windowIndex: number;
  windowSeconds: number;
  issuedAt: string;
  expiresAt: string;
  remainingSecondsInWindow: number;
}

export interface HmacTokenVerificationResult {
  valid: boolean;
  dealId: string;
  matchedWindow?: 'T' | 'T-1';
  windowIndex?: number;
  consumed?: boolean;
  reason?:
    | 'TOKEN_MISSING'
    | 'DEAL_ID_MISSING'
    | 'TOKEN_ALREADY_USED'
    | 'TOKEN_EXPIRED_OR_INVALID';
}
