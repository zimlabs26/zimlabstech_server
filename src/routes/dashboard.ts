import { Router } from 'express'
import { z } from 'zod'
import type { SessionUser } from '../auth/sessions.js'
import { db } from '../db.js'
import { captureError } from '../errorlog.js'
import { mpEnabled } from '../mercadopago.js'
import { getMpSummary, isSyncing, syncError, startSync, type MpSummary } from '../mpreports.js'
import { requireAdmin, requireUser, sameOrigin } from '../middleware/guards.js'
import { rateLimit } from '../middleware/rateLimit.js'
import { adjustmentsByMonth, getGoal, getInitialResult, getPipeline, setGoal, setInitialResult } from '../pipeline.js'
import { emit } from '../realtime.js'
import { arDate, arMonthSql } from '../time.js'
import { costsForMonth, type ExpenseRow } from './expenses.js'

export const dashboardRouter = Router()

// Cualquier usuario con sesion ve lo de clientes; pagos y debitos son solo para administradores.
dashboardRouter.use(requireUser)

type Currency = 'ARS' | 'USD'
const DAY = 24 * 60 * 60 * 1000

/**
 * Ingresos de un mes: los de los reportes de Mercado Pago mas los cobros del CRM posteriores al ultimo reporte (si no, lo
 * cobrado hoy no aparece hasta manana). Sin reporte de ese mes, los pagos del CRM. Se resta lo que entro pero no es
 * ganancia (aportes de los socios, dinero que entro y salio).
 */
function incomeReader(): (month: string, crmTotal: number) => number {
  const summary = getMpSummary()
  const later = new Map(
    summary
      ? (
          db
            .prepare(`SELECT ${arMonthSql('paid_at')} AS m, SUM(amount) AS total FROM payments WHERE status = 'paid' AND currency = 'ARS' AND paid_at > ? GROUP BY m`)
            .all(summary.asOf) as { m: string; total: number }[]
        ).map((r) => [r.m, r.total])
      : [],
  )
  const adjustments = adjustmentsByMonth()
  return (month, crmTotal) => {
    const mp = summary?.income[month]
    return Math.max(0, (mp === undefined ? crmTotal : mp + (later.get(month) ?? 0)) - (adjustments[month] ?? 0))
  }
}

const money = (rows: { currency: Currency; total: number }[]): Record<Currency, number> => {
  const out: Record<Currency, number> = { ARS: 0, USD: 0 }
  for (const r of rows) out[r.currency] = r.total
  return out
}

/**
 * Todo lo de un ano: objetivos, pipeline y mes a mes. Cobrado (ya sin los ajustes): de los reportes de Mercado Pago, y de
 * los pagos del CRM en los meses que no estan en ellos. Un ano futuro todavia no tiene cobrado ni costos.
 */
function yearData(year: number) {
  const todayYear = arDate()
  const current = Number(todayYear.slice(0, 4))
  const shown = year === current ? Number(todayYear.slice(5, 7)) : 12
  const paid = (join: string) =>
    new Map(
      (
        db
          .prepare(`SELECT ${arMonthSql('p.paid_at')} AS m, SUM(p.amount) AS total FROM payments p ${join} WHERE p.status = 'paid' AND p.currency = 'ARS' AND substr(${arMonthSql('p.paid_at')}, 1, 4) = ? GROUP BY m`)
          .all(String(year)) as { m: string; total: number }[]
      ).map((r) => [r.m, r.total]),
    )
  const crm = paid('')
  const debit = paid(`JOIN subscriptions s ON s.id = p.subscription_id AND s.kind = 'maintenance'`)
  const incomeOf = incomeReader()
  const expenses = db.prepare('SELECT id, name, amount, frequency, start_month, end_month, note FROM expenses').all() as unknown as ExpenseRow[]
  const yearly = Array.from({ length: shown }, (_, i) => {
    const month = `${year}-${String(i + 1).padStart(2, '0')}`
    const future = year > current
    const collected = future ? 0 : incomeOf(month, crm.get(month) ?? 0)
    return { month, paid: collected, maintenance: Math.min(debit.get(month) ?? 0, collected), expected: 0, costs: future ? 0 : costsForMonth(expenses, month) }
  })
  const sum = (key: 'paid' | 'maintenance' | 'costs') => yearly.reduce((s, m) => s + m[key], 0)
  const goal = {
    year,
    amount: getGoal(year),
    maintAmount: getGoal(year, 'maint'),
    collectedYear: sum('paid'),
    maintCollected: sum('maintenance'),
    costsYear: sum('costs'),
    initial: getInitialResult(year),
  }
  return { goal, pipeline: getPipeline(year), yearly }
}

const yearSchema = z.coerce.number().int().min(2026).max(2100)

/** Una sola respuesta con todo lo que dibuja el dashboard. Importes en centavos. */
dashboardRouter.get('/', (_req, res) => {
  const user = res.locals.user as SessionUser

  /* ---------- Clientes (todos los usuarios) ---------- */

  const byCategory: Record<string, number> = { bronze: 0, silver: 0, gold: 0, diamond: 0 }
  let total = 0
  // Las estadisticas cuentan clientes de verdad: los posibles clientes (prospect = 1) quedan afuera.
  for (const r of db.prepare('SELECT category, COUNT(*) AS n FROM clients WHERE prospect = 0 GROUP BY category').all() as { category: string; n: number }[]) {
    byCategory[r.category] = r.n
    total += r.n
  }
  const byPlan: Record<string, number> = { static: 0, server: 0, crmb: 0, crmf: 0, none: 0 }
  for (const r of db.prepare('SELECT maintenance_plan AS plan, COUNT(*) AS n FROM clients WHERE prospect = 0 GROUP BY maintenance_plan').all() as {
    plan: string | null
    n: number
  }[]) {
    byPlan[r.plan ?? 'none'] = r.n
  }
  const clients = { total, byCategory, byPlan }

  if (user.role !== 'admin') {
    res.json({ clients })
    return
  }

  /* ---------- Debitos automaticos ---------- */

  const debits = { none: 0, pending: 0, authorized: 0, paused: 0 }
  for (const r of db
    .prepare(`SELECT status, COUNT(DISTINCT client_id) AS n FROM subscriptions WHERE status != 'cancelled' AND kind = 'maintenance' GROUP BY status`)
    .all() as { status: 'pending' | 'authorized' | 'paused'; n: number }[]) {
    debits[r.status] = r.n
  }
  // "Sin debito" = clientes con mantenimiento a los que se les podria activar; los que no tienen plan no cuentan.
  debits.none = (
    db
      .prepare(
        `SELECT COUNT(*) AS n FROM clients c WHERE c.prospect = 0 AND c.maintenance_plan IS NOT NULL
         AND NOT EXISTS (SELECT 1 FROM subscriptions s WHERE s.client_id = c.id AND s.status != 'cancelled' AND s.kind = 'maintenance')`,
      )
      .get() as { n: number }
  ).n

  /* ---------- Plata ---------- */

  const now = new Date()
  const today = arDate(now)
  const month = today.slice(0, 7)

  const collectedMonth = money(
    db
      .prepare(`SELECT currency, SUM(amount) AS total FROM payments WHERE status = 'paid' AND ${arMonthSql('paid_at')} = ? GROUP BY currency`)
      .all(month) as { currency: Currency; total: number }[],
  )
  const pending = money(
    db.prepare(`SELECT currency, SUM(amount) AS total FROM payments WHERE status = 'pending' GROUP BY currency`).all() as {
      currency: Currency
      total: number
    }[],
  )
  const overdue = money(
    db
      .prepare(`SELECT currency, SUM(amount) AS total FROM payments WHERE status = 'pending' AND due_date < ? GROUP BY currency`)
      .all(today) as { currency: Currency; total: number }[],
  )
  // Ingreso mensual recurrente: lo que cobran por mes los debitos activos (siempre en pesos).
  const mrr = (db.prepare(`SELECT COALESCE(SUM(amount), 0) AS total FROM subscriptions WHERE status = 'authorized' AND kind = 'maintenance'`).get() as { total: number }).total
  const counts = db
    .prepare(
      `SELECT SUM(CASE WHEN rejected = 1 THEN 1 ELSE 0 END) AS rejected,
              SUM(CASE WHEN due_date < ? THEN 1 ELSE 0 END) AS overdue
       FROM payments WHERE status = 'pending'`,
    )
    .get(today) as { rejected: number | null; overdue: number | null }

  /* ---------- Proximos cobros (30 dias) ---------- */

  const horizon = arDate(new Date(now.getTime() + 30 * DAY))
  const next = db
    .prepare(
      `SELECT s.next_payment_date AS date, s.amount, c.name AS clientName
       FROM subscriptions s JOIN clients c ON c.id = s.client_id
       WHERE s.status = 'authorized' AND s.next_payment_date BETWEEN ? AND ?
       ORDER BY s.next_payment_date, s.id LIMIT 8`,
    )
    .all(today, horizon) as { date: string; amount: number; clientName: string }[]

  /* ---------- Cobrado por mes (ultimos 6, en pesos) ---------- */

  const months: string[] = []
  for (let i = 5; i >= 0; i--) {
    months.push(new Date(Date.UTC(Number(month.slice(0, 4)), Number(month.slice(5, 7)) - 1 - i, 1)).toISOString().slice(0, 7))
  }
  const paidBy = new Map(
    (
      db
        .prepare(
          `SELECT ${arMonthSql('paid_at')} AS m, SUM(amount) AS total FROM payments
           WHERE status = 'paid' AND currency = 'ARS' AND ${arMonthSql('paid_at')} BETWEEN ? AND ? GROUP BY m`,
        )
        .all(months[0], months[5]) as { m: string; total: number }[]
    ).map((r) => [r.m, r.total]),
  )
  const dueBy = new Map(
    (
      db
        .prepare(
          `SELECT substr(due_date, 1, 7) AS m, SUM(amount) AS total FROM payments
           WHERE currency = 'ARS' AND substr(due_date, 1, 7) BETWEEN ? AND ? GROUP BY m`,
        )
        .all(months[0], months[5]) as { m: string; total: number }[]
    ).map((r) => [r.m, r.total]),
  )
  // Costos fijos cargados por el equipo: se restan de lo cobrado para mostrar la ganancia o la perdida de cada mes.
  const expenseRows = db
    .prepare('SELECT id, name, amount, frequency, start_month, end_month, note FROM expenses')
    .all() as unknown as ExpenseRow[]
  const incomeOf = incomeReader()
  // De lo cobrado, lo que es mantenimiento: los cobros del debito automatico mensual (MP no informa de que es cada ingreso).
  const maintBy = new Map(
    (
      db
        .prepare(
          `SELECT ${arMonthSql('p.paid_at')} AS m, SUM(p.amount) AS total FROM payments p
           JOIN subscriptions s ON s.id = p.subscription_id AND s.kind = 'maintenance'
           WHERE p.status = 'paid' AND p.currency = 'ARS' AND ${arMonthSql('p.paid_at')} BETWEEN ? AND ? GROUP BY m`,
        )
        .all(months[0], months[5]) as { m: string; total: number }[]
    ).map((r) => [r.m, r.total]),
  )
  const monthly = months.map((m) => ({
    month: m,
    maintenance: Math.min(maintBy.get(m) ?? 0, incomeOf(m, paidBy.get(m) ?? 0)),
    // Los ingresos salen de los reportes de Mercado Pago (todo lo que entro: pagos y transferencias); sin datos, de los pagos del CRM.
    paid: incomeOf(m, paidBy.get(m) ?? 0),
    expected: dueBy.get(m) ?? 0,
    costs: costsForMonth(expenseRows, m),
  }))
  const costsMonth = costsForMonth(expenseRows, month)
  const collectedNow = incomeOf(month, collectedMonth.ARS)

  /* ---------- Objetivo anual y pipeline ---------- */

  // El resultado del ano (cobrado menos costos) puede ser negativo: la plata que pusieron los socios no es ganancia.
  // `initial`: contador con el que arranca el resultado del ano (puede ser negativo).
  const ofYear = yearData(Number(today.slice(0, 4)))

  /* ---------- Requiere atencion ---------- */

  // Links de debito generados hace 3 dias o mas que el cliente todavia no activo.
  const cutoff = new Date(now.getTime() - 3 * DAY).toISOString()
  const staleLinks = (
    db
      .prepare(
        `SELECT c.id, c.name, s.created_at AS createdAt FROM subscriptions s JOIN clients c ON c.id = s.client_id
         WHERE s.status = 'pending' AND s.created_at < ? ORDER BY s.created_at LIMIT 5`,
      )
      .all(cutoff) as { id: number; name: string; createdAt: string }[]
  ).map((r) => ({ id: r.id, name: r.name, days: Math.floor((now.getTime() - Date.parse(r.createdAt)) / DAY) }))

  // Clientes con plan a los que todavia no se les puede generar el debito (falta correo, costo o esta en dolares).
  const notReady = (
    db
      .prepare(
        `SELECT c.id, c.name, c.email, c.maintenance_price AS price FROM clients c
         WHERE c.maintenance_plan IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM subscriptions s WHERE s.client_id = c.id AND s.status != 'cancelled' AND s.kind = 'maintenance')
           AND (c.email IS NULL OR c.email = '' OR c.maintenance_price IS NULL OR c.maintenance_price <= 0 OR c.maintenance_currency != 'ARS')
         ORDER BY c.id DESC LIMIT 5`,
      )
      .all() as { id: number; name: string; email: string | null; price: number | null }[]
  ).map((r) => ({
    id: r.id,
    name: r.name,
    missing: !r.email ? 'email' : !r.price || r.price <= 0 ? 'price' : 'currency',
  }))

  res.json({
    clients,
    admin: {
      ...ofYear,
      debits,
      // Resultado del mes (en pesos): lo cobrado menos los costos fijos. Puede ser negativo (perdida).
      money: { collectedMonth: { ...collectedMonth, ARS: collectedNow }, pending, overdue, mrr, costsMonth, resultMonth: collectedNow - costsMonth },
      counts: { rejected: counts.rejected ?? 0, overdue: counts.overdue ?? 0 },
      next,
      monthly,
      attention: { staleLinks, notReady },
    },
  })
})

/* ---------- Saldo de la cuenta de Mercado Pago ---------- */

type BalanceReply =
  | {
      status: 'ok'
      balance: { available: number; unavailable: number; total: number; currency: string }
      asOf: string
      updatedAt: string
      refreshing: boolean
      /** El ultimo intento de actualizar fallo: el saldo mostrado es el anterior. */
      failed: string | null
    }
  | { status: 'syncing' | 'disabled' }
  | { status: 'none' | 'error'; failed: string | null }

const toReply = (s: MpSummary): BalanceReply => ({
  status: 'ok',
  balance: { available: s.balance, unavailable: 0, total: s.balance, currency: 'ARS' },
  asOf: s.asOf,
  updatedAt: s.updatedAt,
  refreshing: isSyncing(),
  failed: syncError(),
})

/** Lo guardado, sin pedir nada a Mercado Pago. */
function balanceReply(): BalanceReply {
  if (!mpEnabled()) return { status: 'disabled' }
  const summary = getMpSummary()
  if (summary) return toReply(summary)
  if (isSyncing()) return { status: 'syncing' }
  // Nunca se actualizo: 'none' invita a tocar "Actualizar"; si el ultimo intento fallo, 'error'.
  return { status: syncError() ? 'error' : 'none', failed: syncError() }
}

/**
 * Saldo disponible, leido de los reportes de Mercado Pago. Devuelve lo ultimo guardado sin pedir nada: los reportes se
 * piden a las 00:00 (ver `syncIfDue`) y con POST /balance/refresh. Es solo lectura: nunca mueve plata.
 */
dashboardRouter.get('/balance', requireAdmin, (_req, res) => {
  res.json(balanceReply())
})

/**
 * El administrador pide actualizar el saldo: se piden los reportes en segundo plano (tardan unos minutos). Sin limite de
 * veces; si ya hay una actualizacion en curso no se pide otra.
 */
dashboardRouter.post('/balance/refresh', requireAdmin, sameOrigin, (_req, res) => {
  startSync() // sin Mercado Pago o con una en curso no hace nada
  res.json(balanceReply())
})

/* ---------- Objetivo anual ---------- */

const limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 240 })

/**
 * Objetivo del ano en curso (centavos de ARS; 0 = sin objetivo) y, opcional, el contador inicial del resultado del ano
 * (puede ser negativo; 0 = sin contador inicial).
 */
dashboardRouter.get('/goal', requireAdmin, (req, res) => {
  const year = yearSchema.safeParse(req.query.year)
  if (!year.success) {
    res.status(400).json({ error: 'invalid_input', field: 'year' })
    return
  }
  res.json(yearData(year.data))
})

dashboardRouter.put('/goal', requireAdmin, sameOrigin, limiter, (req, res) => {
  const parsed = z
    .object({
      amount: z.number().int().min(0).max(100_000_000_000_00),
      initial: z.number().int().min(-100_000_000_000_00).max(100_000_000_000_00).optional(),
      maintAmount: z.number().int().min(0).max(100_000_000_000_000_00).optional(),
      /** Ano del objetivo; sin esto, el actual. */
      year: yearSchema.optional(),
    })
    .safeParse(req.body)
  if (!parsed.success) {
    res.status(400).json({ error: 'invalid_input', field: String(parsed.error.issues[0]?.path[0] ?? 'amount') })
    return
  }
  const year = parsed.data.year ?? Number(arDate().slice(0, 4))
  setGoal(year, parsed.data.amount)
  if (parsed.data.maintAmount !== undefined) setGoal(year, parsed.data.maintAmount, 'maint')
  if (parsed.data.initial !== undefined) setInitialResult(year, parsed.data.initial)
  emit('payments', { adminsOnly: true, exceptCid: res.locals.cid })
  res.json({ goal: { year, amount: getGoal(year), initial: getInitialResult(year) } })
})

/* ---------- Ajustes de ingresos ---------- */

interface AdjustmentRow {
  id: number
  month: string
  amount: number
  note: string
}

const toAdjustment = (r: AdjustmentRow) => ({ id: r.id, month: r.month, amount: r.amount, note: r.note })

const adjustmentSchema = z.object({
  month: z.string().regex(/^\d{4}-(0[1-9]|1[0-2])$/),
  /** Centavos de ARS. */
  amount: z.number().int().positive().max(100_000_000_000_00),
  note: z.string().trim().max(300).optional(),
})

/** Dinero que entro a Mercado Pago y no es ganancia (aportes, plata que entro y salio). Se resta de los ingresos de su mes. */
dashboardRouter.get('/adjustments', requireAdmin, (_req, res) => {
  const rows = db.prepare('SELECT id, month, amount, note FROM income_adjustments ORDER BY month DESC, id DESC LIMIT 500').all() as unknown as AdjustmentRow[]
  res.json({ adjustments: rows.map(toAdjustment) })
})

dashboardRouter.post('/adjustments', requireAdmin, sameOrigin, limiter, (req, res) => {
  const parsed = adjustmentSchema.safeParse(req.body)
  if (!parsed.success) {
    res.status(400).json({ error: 'invalid_input', field: String(parsed.error.issues[0]?.path[0] ?? 'amount') })
    return
  }
  const a = parsed.data
  const user = res.locals.user as SessionUser
  const result = db.prepare('INSERT INTO income_adjustments (month, amount, note, created_by) VALUES (?, ?, ?, ?)').run(a.month, a.amount, a.note ?? '', user.id)
  const row = db.prepare('SELECT id, month, amount, note FROM income_adjustments WHERE id = ?').get(Number(result.lastInsertRowid)) as unknown as AdjustmentRow
  emit('payments', { adminsOnly: true, exceptCid: res.locals.cid })
  res.status(201).json({ adjustment: toAdjustment(row) })
})

dashboardRouter.delete('/adjustments/:id', requireAdmin, sameOrigin, limiter, (req, res) => {
  const id = z.coerce.number().int().positive().safeParse(req.params.id)
  if (!id.success) {
    res.status(400).json({ error: 'invalid_input' })
    return
  }
  const result = db.prepare('DELETE FROM income_adjustments WHERE id = ?').run(id.data)
  if (result.changes === 0) {
    res.status(404).json({ error: 'not_found' })
    return
  }
  emit('payments', { adminsOnly: true, exceptCid: res.locals.cid })
  res.status(204).end()
})
