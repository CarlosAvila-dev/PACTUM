import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { computeLedgerEntryHash, GENESIS_PREV_HASH } from '../core/cryptoGuard';
import type { DatabaseSchema, Deal, LedgerEntry, ProcessedWebhookRecord } from '../core/types';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const DEFAULT_DB_FILE_PATH = path.resolve(__dirname, 'db.json');

let tempFileSequence = 0;

/**
 * Mutex asíncrono en memoria (FIFO) para serializar transacciones sobre db.json
 * y prevenir condiciones de carrera en lecturas/escrituras concurrentes.
 */
class AsyncMutex {
  private tail: Promise<void> = Promise.resolve();

  public async runExclusive<T>(task: () => T | Promise<T>): Promise<T> {
    let release!: () => void;
    const current = new Promise<void>((resolve) => {
      release = resolve;
    });

    const previous = this.tail;
    this.tail = previous.then(() => current);

    await previous;
    try {
      return await task();
    } finally {
      release();
    }
  }

  public async waitUntilIdle(): Promise<void> {
    await this.runExclusive(() => undefined);
  }
}

const dbMutex = new AsyncMutex();

/**
 * Espera a que todas las operaciones encoladas en el mutex de `/storage/db.json`
 * concluyan de forma atómica antes de finalizar el proceso (graceful shutdown).
 */
export async function waitForDbIdle(): Promise<void> {
  await dbMutex.waitUntilIdle();
}

export function getDbFilePath(): string {
  if (process.env.PACTUM_DB_PATH && process.env.PACTUM_DB_PATH.trim().length > 0) {
    return path.resolve(process.env.PACTUM_DB_PATH.trim());
  }
  return DEFAULT_DB_FILE_PATH;
}

function buildChainedSeedLedger(): LedgerEntry[] {
  const rawEntries: Array<Omit<LedgerEntry, 'index' | 'prevHash' | 'hash'>> = [
    {
      timestamp: '2026-03-01T00:00:00.000Z',
      dealId: 'GENESIS',
      event: 'GENESIS',
      debitAccount: 'EMISOR_EXTERNO',
      creditAccount: 'CUSTODIA_ESCROW',
      amountCents: 0,
      requestId: 'seed-genesis-0',
    },
    {
      timestamp: '2026-03-10T16:00:00.000Z',
      dealId: 'deal-seed-001',
      event: 'FUNDS_LOCKED',
      debitAccount: 'EMISOR_EXTERNO',
      creditAccount: 'CUSTODIA_ESCROW',
      amountCents: 185000,
      requestId: 'seed-wh-001-lock',
    },
    {
      timestamp: '2026-03-10T16:01:45.000Z',
      dealId: 'deal-seed-001',
      event: 'VERIFIED_RELEASED',
      debitAccount: 'CUSTODIA_ESCROW',
      creditAccount: 'PROVEEDOR_LIBERADO',
      amountCents: 185000,
      requestId: 'seed-rel-001-release',
    },
    {
      timestamp: '2026-03-12T18:15:00.000Z',
      dealId: 'deal-seed-002',
      event: 'FUNDS_LOCKED',
      debitAccount: 'EMISOR_EXTERNO',
      creditAccount: 'CUSTODIA_ESCROW',
      amountCents: 420000,
      requestId: 'seed-wh-002-lock',
    },
    {
      timestamp: '2026-03-12T18:16:30.000Z',
      dealId: 'deal-seed-002',
      event: 'VERIFIED_RELEASED',
      debitAccount: 'CUSTODIA_ESCROW',
      creditAccount: 'PROVEEDOR_LIBERADO',
      amountCents: 420000,
      requestId: 'seed-rel-002-release',
    },
  ];

  const chained: LedgerEntry[] = [];
  for (let i = 0; i < rawEntries.length; i += 1) {
    const prevHash = i === 0 ? GENESIS_PREV_HASH : chained[i - 1].hash;
    const base = {
      index: i,
      ...rawEntries[i],
      prevHash,
    };
    const hash = computeLedgerEntryHash(base);
    chained.push({ ...base, hash });
  }

  return chained;
}

/**
 * Construye el estado inicial determinista (Seed) con 2 tratos históricos auditados
 * y su cadena criptográfica SHA-256 completa desde el bloque génesis.
 */
export function createSeedData(): DatabaseSchema {
  const deals: Deal[] = [
    {
      id: 'deal-seed-001',
      title: 'Instalación de Kit Fotovoltaico 2kW — Bodega Querétaro',
      rawPrompt:
        'Liberar $1,850.00 MXN al instalador cuando entregue foto del inversor encendido con lectura activa y el código reto PT-42 escrito a mano junto al tablero.',
      amountCents: 185000,
      criteria: [
        'Inversor solar montado y encendido con indicador LED operativo',
        'Cableado canalizado sin conexiones expuestas',
        'Código reto manuscrito legible dentro de la misma toma fotográfica',
      ],
      challengeCode: 'PT-42',
      state: 'VERIFIED_RELEASED',
      qrPayload: '{"TYP":20,"CRY":"MXN","AMT":185000,"REF":"deal-seed-001"}',
      peyChargeId: 'pey_codi_seed_001',
      expiresAt: '2026-03-10T16:03:00.000Z',
      aiAudit: {
        approved: true,
        confidence: 0.97,
        challengeDetected: true,
        reasoning:
          'Se confirma inversor encendido con lectura operativa, canalización segura y código reto PT-42 manuscrito sin indicios de edición.',
        certificateText:
          'ACTA FOLIADA PACTUM #PT-42 — Liberación condicional de $1,850.00 MXN auditada y asentada en libro mayor SHA-256.',
      },
      createdAt: '2026-03-10T15:58:00.000Z',
      updatedAt: '2026-03-10T16:01:45.000Z',
    },
    {
      id: 'deal-seed-002',
      title: 'Entrega de Lote 25 Cajas Café de Especialidad Chiapas — CDMX',
      rawPrompt:
        'Custodiar $4,200.00 MXN y liberar al proveedor al confirmar foto de las 25 cajas selladas en andén de recepción con el código reto MK-89 visible.',
      amountCents: 420000,
      criteria: [
        'Estiba completa de 25 cajas con sellos de seguridad intactos',
        'Etiquetas de lote y fecha de tueste legibles',
        'Código reto manuscrito adherido sobre el empaque superior',
      ],
      challengeCode: 'MK-89',
      state: 'VERIFIED_RELEASED',
      qrPayload: '{"TYP":20,"CRY":"MXN","AMT":420000,"REF":"deal-seed-002"}',
      peyChargeId: 'pey_codi_seed_002',
      expiresAt: '2026-03-12T18:18:00.000Z',
      aiAudit: {
        approved: true,
        confidence: 0.95,
        challengeDetected: true,
        reasoning:
          'Evidencia fotográfica valida lote completo de 25 cajas selladas en andén de recepción y presencia auténtica del código reto MK-89.',
        certificateText:
          'ACTA FOLIADA PACTUM #MK-89 — Liberación condicional de $4,200.00 MXN auditada y asentada en libro mayor SHA-256.',
      },
      createdAt: '2026-03-12T18:12:00.000Z',
      updatedAt: '2026-03-12T18:16:30.000Z',
    },
  ];

  const ledger = buildChainedSeedLedger();

  const processedWebhooks: Record<string, ProcessedWebhookRecord> = {
    'seed-wh-001-lock': {
      webhookId: 'seed-wh-001-lock',
      processedAt: '2026-03-10T16:00:00.000Z',
      dealId: 'deal-seed-001',
      event: 'FUNDS_LOCKED',
    },
    'seed-wh-002-lock': {
      webhookId: 'seed-wh-002-lock',
      processedAt: '2026-03-12T18:15:00.000Z',
      dealId: 'deal-seed-002',
      event: 'FUNDS_LOCKED',
    },
  };

  return {
    version: 1,
    seededAt: '2026-03-12T18:16:30.000Z',
    deals,
    ledger,
    processedWebhooks,
  };
}

/**
 * Escritura atómica en disco: crea un archivo temporal en el mismo directorio
 * mediante `writeFileSync` y reemplaza el archivo destino con `renameSync`.
 */
function atomicWriteJsonSync(dbPath: string, data: DatabaseSchema): void {
  const dir = path.dirname(dbPath);
  fs.mkdirSync(dir, { recursive: true });

  tempFileSequence += 1;
  const tmpPath = path.join(
    dir,
    `.${path.basename(dbPath)}.${process.pid}.${Date.now()}.${tempFileSequence}.tmp`,
  );
  const serialized = `${JSON.stringify(data, null, 2)}\n`;

  try {
    fs.writeFileSync(tmpPath, serialized, 'utf8');

    // Reintento acotado para mitigar bloqueos transitorios de indexadores/AV en Windows
    let lastError: unknown;
    for (let attempt = 0; attempt < 4; attempt += 1) {
      try {
        fs.renameSync(tmpPath, dbPath);
        return;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if ((code === 'EPERM' || code === 'EBUSY') && attempt < 3) {
          lastError = err;
          continue;
        }
        throw err;
      }
    }
    throw lastError;
  } catch (err) {
    if (fs.existsSync(tmpPath)) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignorar fallo secundario al limpiar archivo temporal
      }
    }
    throw err;
  }
}

function readOrSeedSync(dbPath: string): DatabaseSchema {
  if (!fs.existsSync(dbPath)) {
    const seed = createSeedData();
    atomicWriteJsonSync(dbPath, seed);
    return seed;
  }

  const raw = fs.readFileSync(dbPath, 'utf8');
  if (raw.trim().length === 0) {
    const seed = createSeedData();
    atomicWriteJsonSync(dbPath, seed);
    return seed;
  }

  const parsed = JSON.parse(raw) as Partial<DatabaseSchema>;
  if (!Array.isArray(parsed.deals) || !Array.isArray(parsed.ledger)) {
    throw new Error(`Corrupted database schema at ${dbPath}: missing deals or ledger arrays`);
  }

  return {
    version: typeof parsed.version === 'number' ? parsed.version : 1,
    seededAt: typeof parsed.seededAt === 'string' ? parsed.seededAt : new Date().toISOString(),
    deals: parsed.deals,
    ledger: parsed.ledger,
    processedWebhooks:
      parsed.processedWebhooks && typeof parsed.processedWebhooks === 'object'
        ? parsed.processedWebhooks
        : {},
  };
}

/**
 * Garantiza que `/storage/db.json` exista e incluya el seed inicial si estaba ausente.
 */
export async function ensureDbInitialized(): Promise<DatabaseSchema> {
  return dbMutex.runExclusive(() => {
    const db = readOrSeedSync(getDbFilePath());
    return structuredClone(db);
  });
}

/**
 * Lee una instantánea clonada de `/storage/db.json` bajo el mutex en memoria.
 */
export async function readDb(): Promise<DatabaseSchema> {
  return ensureDbInitialized();
}

/**
 * Ejecuta una transacción atómica (lectura -> mutación -> escritura temporal + renameSync)
 * protegida por el mutex en memoria. Si el callback lanza error, no se persiste nada.
 */
export async function withDbTransaction<T>(
  mutator: (db: DatabaseSchema) => T | Promise<T>,
): Promise<T> {
  return dbMutex.runExclusive(async () => {
    const dbPath = getDbFilePath();
    const db = readOrSeedSync(dbPath);
    const result = await mutator(db);
    atomicWriteJsonSync(dbPath, db);
    return result;
  });
}

/**
 * Restaura atómicamente `/storage/db.json` al seed inicial de 2 tratos históricos auditados.
 */
export async function resetDatabaseToSeed(): Promise<DatabaseSchema> {
  return dbMutex.runExclusive(() => {
    const dbPath = getDbFilePath();
    const seed = createSeedData();
    atomicWriteJsonSync(dbPath, seed);
    return structuredClone(seed);
  });
}

export async function getAllDeals(): Promise<Deal[]> {
  const db = await readDb();
  return db.deals;
}

export async function getDealById(dealId: string): Promise<Deal | undefined> {
  const db = await readDb();
  return db.deals.find((deal) => deal.id === dealId);
}

export async function saveDeal(deal: Deal): Promise<Deal> {
  if (!Number.isSafeInteger(deal.amountCents) || deal.amountCents <= 0) {
    throw new Error(`Deal amountCents must be a positive safe integer, received: ${deal.amountCents}`);
  }

  return withDbTransaction((db) => {
    const copy = structuredClone(deal);
    const existingIndex = db.deals.findIndex((item) => item.id === copy.id);
    if (existingIndex >= 0) {
      db.deals[existingIndex] = copy;
    } else {
      db.deals.push(copy);
    }
    return structuredClone(copy);
  });
}

export async function updateDeal(
  dealId: string,
  updater: (current: Deal) => Deal,
): Promise<Deal> {
  return withDbTransaction((db) => {
    const idx = db.deals.findIndex((item) => item.id === dealId);
    if (idx < 0) {
      throw new Error(`Deal not found: ${dealId}`);
    }
    const updated = updater(structuredClone(db.deals[idx]));
    if (!Number.isSafeInteger(updated.amountCents) || updated.amountCents <= 0) {
      throw new Error(
        `Updated deal amountCents must be a positive safe integer, received: ${updated.amountCents}`,
      );
    }
    db.deals[idx] = structuredClone(updated);
    return structuredClone(updated);
  });
}

export async function isWebhookProcessed(webhookId: string): Promise<boolean> {
  const normalized = webhookId.trim();
  if (!normalized) {
    return false;
  }
  const db = await readDb();
  return Object.prototype.hasOwnProperty.call(db.processedWebhooks, normalized);
}

/**
 * Comprueba y registra atómicamente un `webhook-id` para garantizar idempotencia estricta.
 * Si ya fue procesado antes, devuelve `{ isDuplicate: true, record }` sin sobrescribirlo.
 */
export async function claimWebhookIdempotency(
  webhookId: string,
  metadata: { dealId?: string; event?: string } = {},
): Promise<{ isDuplicate: boolean; record: ProcessedWebhookRecord }> {
  const normalized = webhookId.trim();
  if (!normalized) {
    throw new Error('webhookId must be a non-empty string');
  }

  return withDbTransaction((db) => {
    const existing = db.processedWebhooks[normalized];
    if (existing) {
      return {
        isDuplicate: true,
        record: structuredClone(existing),
      };
    }

    const record: ProcessedWebhookRecord = {
      webhookId: normalized,
      processedAt: new Date().toISOString(),
      dealId: metadata.dealId,
      event: metadata.event,
    };
    db.processedWebhooks[normalized] = record;

    return {
      isDuplicate: false,
      record: structuredClone(record),
    };
  });
}
