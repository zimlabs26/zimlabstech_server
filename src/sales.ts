import { db } from './db.js'

/** Planes de mantenimiento, su categoria y el cierre de una venta pagada por debito automatico. */

export const plans = ['static', 'server', 'crmb', 'crmf'] as const
export type Plan = (typeof plans)[number]
export type Category = 'bronze' | 'silver' | 'gold' | 'diamond'
const categoryOfPlan: Record<Plan, Category> = { static: 'bronze', server: 'silver', crmb: 'gold', crmf: 'diamond' }
export const categoryFor = (plan: Plan | null): Category => (plan ? categoryOfPlan[plan] : 'bronze')

/** Mantenimiento contratado -> plan del cliente. */
export const planOfService: Partial<Record<string, Plan>> = { maint_page: 'static', maint_store: 'server', maint_crmb: 'crmb', maint_crm: 'crmf' }
export const planRank: Record<Plan, number> = { static: 1, server: 2, crmb: 3, crmf: 4 }

export interface MaintenanceService {
  product: string
  status: string
  price: number
  currency: 'ARS' | 'USD'
}

/**
 * El mantenimiento que se cobra por debito automatico. Sale de los SERVICIOS del cliente (uno que todavia esta como
 * "posible cliente" o "propuesta" igual se puede activar). Prefiere el que ya es "cliente" y, entre varios, el de plan mas
 * alto. Los rechazados no cuentan.
 */
export function maintenanceOf(clientId: number): MaintenanceService | undefined {
  const rows = db
    .prepare("SELECT product, status, price, currency FROM client_services WHERE client_id = ? AND substr(product, 1, 6) = 'maint_' AND status != 'rejected'")
    .all(clientId) as unknown as MaintenanceService[]
  const rank = (s: MaintenanceService) => (s.status === 'client' ? 10 : 0) + (planRank[planOfService[s.product]!] ?? 0)
  return rows.sort((a, b) => rank(b) - rank(a))[0]
}

/**
 * La venta se cierra cuando el cliente activa el debito (no al generar el link): el servicio pasa a "cliente" y, en un
 * mantenimiento, la ficha toma su plan y el precio que se esta cobrando.
 */
export function closeSale(sub: { client_id: number; kind: string; product: string | null; amount: number; full_amount: number | null }): void {
  db.prepare('UPDATE clients SET prospect = 0 WHERE id = ?').run(sub.client_id)
  if (sub.kind === 'installments') {
    db.prepare("UPDATE client_services SET status = 'client' WHERE client_id = ? AND product = ? AND status != 'client'").run(sub.client_id, sub.product)
    return
  }
  const service = sub.product
    ? (db.prepare('SELECT product, status, price, currency FROM client_services WHERE client_id = ? AND product = ?').get(sub.client_id, sub.product) as
        | MaintenanceService
        | undefined)
    : maintenanceOf(sub.client_id)
  const plan = service ? planOfService[service.product] : undefined
  if (!service || !plan || service.status === 'client') return
  const price = sub.full_amount ?? sub.amount
  db.prepare("UPDATE client_services SET status = 'client', price = ? WHERE client_id = ? AND product = ?").run(price, sub.client_id, service.product)
  db.prepare('UPDATE clients SET maintenance_plan = ?, maintenance_price = ?, maintenance_currency = ?, category = ? WHERE id = ?').run(
    plan,
    price,
    service.currency,
    categoryFor(plan),
    sub.client_id,
  )
}
