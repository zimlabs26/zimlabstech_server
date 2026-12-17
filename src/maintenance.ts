/**
 * Aviso de mantenimiento del CRM: hasta que hora dura. Deja de avisarse solo al llegar ese momento.
 * Para programar otro: variable de entorno MAINTENANCE_UNTIL (ej. 2027-01-10T18:00:00-03:00) o cambiar la fecha de aca.
 * MAINTENANCE_UNTIL vacia = sin aviso.
 */
const DEFAULT_UNTIL = '2026-12-17T14:24:00-03:00'

export function currentMaintenance(now = Date.now()): { until: string } | null {
  const end = Date.parse(process.env.MAINTENANCE_UNTIL ?? DEFAULT_UNTIL)
  return Number.isFinite(end) && end > now ? { until: new Date(end).toISOString() } : null
}
