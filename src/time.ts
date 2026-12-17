/** Argentina es UTC-3 todo el ano (sin horario de verano): "hoy" y "este mes" se calculan con su hora, no con UTC. */
export const arDate = (date: Date = new Date()): string => new Date(date.getTime() - 3 * 3_600_000).toISOString().slice(0, 10)

/**
 * Mes (AAAA-MM) en Argentina de una columna guardada en UTC. Solo las primeras 3 horas UTC del dia 1 caen en el mes
 * anterior: convertir unicamente esas evita calcular la fecha fila por fila (en el tablero son miles).
 */
export const arMonthSql = (column: string): string =>
  `CASE WHEN substr(${column}, 9, 5) < '01T03' THEN substr(datetime(${column}, '-3 hours'), 1, 7) ELSE substr(${column}, 1, 7) END`
