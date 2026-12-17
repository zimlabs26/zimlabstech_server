import { timingSafeEqual } from 'node:crypto'
import { Router } from 'express'
import { db } from './db.js'
import { captureError } from './errorlog.js'
import { rateLimit } from './middleware/rateLimit.js'
import { runAudit } from './routes/audits.js'

/**
 * Agenda de auditorias: cada empresa tiene una auditoria programada cada 14 dias, con sus proximas fechas ya escritas
 * en la tabla `scheduled_audits`. Se suma a la revision automatica de cada empresa (su frecuencia no cambia).
 * El servidor de un cliente puede preguntar sus fechas en GET /api/audit-schedule (con la clave AUDIT_FEED_KEY).
 */

const EVERY_MS = 14 * 86_400_000
const AHEAD = 6

db.exec(`
  CREATE TABLE IF NOT EXISTS scheduled_audits (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id     INTEGER NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    scheduled_at TEXT NOT NULL,
    done_at      TEXT,                             -- NULL = pendiente
    UNIQUE (audit_id, scheduled_at)
  );
`)

const pendingOf = (auditId: number) =>
  db.prepare('SELECT id, scheduled_at FROM scheduled_audits WHERE audit_id = ? AND done_at IS NULL ORDER BY scheduled_at').all(auditId) as {
    id: number
    scheduled_at: string
  }[]

/** Deja siempre escritas las proximas fechas de cada empresa. */
export function fillSchedule(now = Date.now()): void {
  const ids = db.prepare('SELECT id FROM audits').all() as { id: number }[]
  const insert = db.prepare('INSERT OR IGNORE INTO scheduled_audits (audit_id, scheduled_at) VALUES (?, ?)')
  for (const { id } of ids) {
    const pending = pendingOf(id)
    let last = pending.length ? Date.parse(pending[pending.length - 1].scheduled_at) : now
    for (let i = pending.length; i < AHEAD; i++) {
      last += EVERY_MS
      insert.run(id, new Date(last).toISOString())
    }
  }
}

let ticking = false
/** Lo llama el reloj del servidor: corre las auditorias cuya fecha llego y agrega las que faltan. */
export async function tickAgenda(): Promise<void> {
  if (ticking) return
  ticking = true
  try {
    fillSchedule()
    const due = db
      .prepare('SELECT id, audit_id FROM scheduled_audits WHERE done_at IS NULL AND scheduled_at <= ?')
      .all(new Date().toISOString()) as { id: number; audit_id: number }[]
    for (const row of due) {
      await runAudit(row.audit_id)
      db.prepare('UPDATE scheduled_audits SET done_at = ? WHERE id = ?').run(new Date().toISOString(), row.id)
    }
    fillSchedule()
  } catch (error) {
    captureError(error, { kind: 'server', message: 'No se pudo correr la agenda de auditorias', alert: false })
  } finally {
    ticking = false
  }
}

const originOf = (raw: unknown) => {
  try {
    return new URL(String(raw)).origin
  } catch {
    return ''
  }
}

const validKey = (sent: string) => {
  const key = process.env.AUDIT_FEED_KEY ?? ''
  if (key.length < 32) return false // sin clave configurada la ruta queda cerrada
  const a = Buffer.from(sent)
  const b = Buffer.from(key)
  return a.length === b.length && timingSafeEqual(a, b)
}

export const agendaRouter = Router()

/** `url` = direccion del servidor auditado. Solo devuelve fechas: ningun dato de la empresa ni de sus resultados. */
agendaRouter.get('/', rateLimit({ windowMs: 15 * 60 * 1000, max: 60 }), (req, res) => {
  if (!validKey(String(req.get('x-audit-key') ?? ''))) return res.status(401).json({ error: 'unauthorized' })
  const origin = originOf(req.query.url)
  const audits = db.prepare('SELECT id, crm_url, store_url FROM audits').all() as { id: number; crm_url: string | null; store_url: string | null }[]
  const found = origin ? audits.find((a) => originOf(a.crm_url) === origin || originOf(a.store_url) === origin) : undefined
  if (!found) return res.status(404).json({ error: 'not_found' })
  fillSchedule()
  res.json({ fechas: pendingOf(found.id).map((p) => p.scheduled_at) })
})
