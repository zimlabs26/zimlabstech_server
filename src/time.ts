/** Argentina es UTC-3 todo el ano (sin horario de verano): "hoy" y "este mes" se calculan con su hora, no con UTC. */
export const arDate = (date: Date = new Date()): string => new Date(date.getTime() - 3 * 3_600_000).toISOString().slice(0, 10)

/** Mes (AAAA-MM) en Argentina de una columna guardada en UTC. */
export const arMonthSql = (column: string): string => `substr(datetime(${column}, '-3 hours'), 1, 7)`
