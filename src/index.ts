// Debe ir primero: hace que un error dentro de una ruta asincrona llegue al manejador de errores (Express 4 no lo hace solo).
import 'express-async-errors'
import cookieParser from 'cookie-parser'
import cors from 'cors'
import express, { type NextFunction, type Request, type Response } from 'express'
import helmet from 'helmet'
import { purgeExpiredSessions, sessionIdOf, type SessionUser } from './auth/sessions.js'
import { bootstrapSuperAdmin } from './bootstrap.js'
import { config } from './config.js'
import { db } from './db.js'
import { rateLimit } from './middleware/rateLimit.js'
import { captureError } from './errorlog.js'
import { requireUser } from './middleware/guards.js'
import { openConnection } from './realtime.js'
import { adminRouter } from './routes/admin.js'
import { analyticsRouter } from './routes/analytics.js'
import { authRouter } from './routes/auth.js'
import { passkeysRouter } from './routes/passkeys.js'
import { quotesRouter } from './routes/quotes.js'
import { clientsRouter } from './routes/clients.js'
import { dashboardRouter } from './routes/dashboard.js'
import { errorsRouter } from './routes/errors.js'
import { exportRouter } from './routes/export.js'
import { expensesRouter } from './routes/expenses.js'
import { pricingRouter, promotionsRouter } from './routes/promotions.js'
import { reconcile } from './billing.js'
import { sendBillingNotices } from './notices.js'
import { auditsRouter, tickAuditSchedule } from './routes/audits.js'
import { agendaRouter, tickAgenda } from './agenda.js'
import { paymentsRouter } from './routes/payments.js'
import { subscriptionsRouter } from './routes/subscriptions.js'
import { tasksRouter } from './routes/tasks.js'
import { webhooksRouter } from './routes/webhooks.js'
import { inlineScriptHashes, mountSite } from './site.js'
import { syncIfDue } from './mpreports.js'

const app = express()

// Detras del proxy del hosting la IP real viene en X-Forwarded-For: se confia solo en esa cantidad de proxies.
if (config.trustProxy > 0) app.set('trust proxy', config.trustProxy)

app.use(
  helmet({
    // La web (zimlabstech.com) muestra la foto de perfil que sirve este servidor (server.zimlabstech.com): mismo sitio.
    crossOriginResourcePolicy: { policy: 'same-site' },
    contentSecurityPolicy: {
      directives: {
        // Los scripts en linea de las paginas (tema antes del primer dibujo) se permiten por su hash, no en general.
        // Google Tag Manager / Analytics (la web publica los carga; el CRM y el login no).
        'script-src': ["'self'", 'https://www.googletagmanager.com', ...inlineScriptHashes()],
        'connect-src': ["'self'", 'https://*.google-analytics.com', 'https://*.analytics.google.com', 'https://*.googletagmanager.com'],
        'frame-src': ['https://www.googletagmanager.com'],
        // Ninguna pagina se muestra dentro de otra (ni de este mismo sitio): evita el clickjacking.
        'frame-ancestors': ["'none'"],
        // blob: para la vista previa del recorte de la foto de perfil.
        'img-src': ["'self'", 'data:', 'blob:', 'https://*.google-analytics.com', 'https://*.googletagmanager.com'],
        // En desarrollo (http://localhost) el navegador no debe forzar https.
        'upgrade-insecure-requests': config.isProd ? [] : null,
      },
    },
  }),
)
// Mismo criterio para navegadores viejos que no leen frame-ancestors.
app.use((_req, res, next) => {
  res.setHeader('X-Frame-Options', 'DENY')
  // La web no usa camara, microfono, ubicacion ni pagos del navegador: se cortan por si alguien inyectara algo.
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=(), serial=()')
  next()
})
// Las respuestas de la API llevan datos de clientes y de sesion: ningun navegador ni proxy debe guardarlas.
app.use('/api', (_req, res, next) => {
  res.setHeader('Cache-Control', 'no-store')
  next()
})
app.use(cors({ origin: config.webOrigins, credentials: true }))
// La foto de perfil (ya reducida) tiene su propio limite en routes/auth.ts; la importacion de clientes lleva muchas
// filas y admite hasta 1 MB. Todo lo demas, 10 KB.
const smallJson = express.json({ limit: '10kb' })
const importJson = express.json({ limit: '1mb' })
app.use((req, res, next) => {
  if (req.path === '/api/auth/avatar') return next()
  // Auditoria: alta y edicion pueden llevar el logo (ya reducido); esas rutas tienen su propio limite en routes/audits.ts.
  if ((req.method === 'POST' || req.method === 'PUT') && /^\/api\/audits(\/\d+)?$/.test(req.path)) return next()
  return (req.path === '/api/clients/import' ? importJson : smallJson)(req, res, next)
})
app.use(cookieParser())

// Cada pestana del CRM se identifica con un id propio (cabecera X-Client-Id): el servidor no le devuelve el aviso
// de un cambio que ella misma origino, porque ya lo refleja sola.
app.use((req, res, next) => {
  res.locals.cid = String(req.get('x-client-id') ?? '').slice(0, 64)
  next()
})

/**
 * Salud del servidor: la usa la auditoria (y cualquier monitor). No alcanza con que el servidor conteste: tambien se
 * comprueba la base de datos, leyendola y ESCRIBIENDO en ella (una escritura sin cambios detecta una base bloqueada,
 * de solo lectura o con el disco lleno). Es publica, asi que solo informa si esta bien y cuanto tardo, nada mas, y la
 * escritura se hace como mucho una vez cada 10 segundos aunque la consulten mas seguido.
 */
let dbHealth: { at: number; ok: boolean; ms: number } | null = null
function checkDatabase(): { ok: boolean; ms: number } {
  const now = Date.now()
  if (dbHealth && now - dbHealth.at < 10_000) return dbHealth
  let ok = false
  try {
    db.prepare('SELECT COUNT(*) AS n FROM sqlite_master').get() // lectura
    db.prepare('UPDATE audit_settings SET id = id WHERE id = 1').run() // escritura (no cambia ningun dato)
    ok = true
  } catch {
    ok = false
  }
  dbHealth = { at: now, ok, ms: Date.now() - now }
  return dbHealth
}
app.get('/api/health', rateLimit({ windowMs: 60_000, max: 60 }), (_req, res) => {
  const { ok, ms } = checkDatabase()
  res.status(ok ? 200 : 503).json({ ok, db: { ok, ms } })
})

// Tiempo real: la conexion queda abierta y el servidor avisa cuando algo cambia (ver realtime.ts).
app.get('/api/events', requireUser, (req, res) => {
  const user = res.locals.user as SessionUser
  openConnection(res, {
    userId: user.id,
    role: user.role,
    sessionId: sessionIdOf(req.cookies?.[config.cookieName]),
    cid: String(req.query.cid ?? '').slice(0, 64),
  })
})

app.use('/api/auth', authRouter)
app.use('/api/auth', passkeysRouter)
app.use('/api/admin', adminRouter)
app.use('/api/clients', clientsRouter)
// Publico: pedido de cotizacion desde la web (crea un posible cliente; limitado por IP).
app.use('/api/quotes', quotesRouter)
app.use('/api/dashboard', dashboardRouter)
app.use('/api/export', exportRouter)
app.use('/api/errors', errorsRouter)
app.use('/api/tasks', tasksRouter)
app.use('/api/payments', paymentsRouter)
app.use('/api/expenses', expensesRouter)
app.use('/api/pricing', pricingRouter) // publico: lo que muestra la web
app.use('/api/promotions', promotionsRouter)
app.use('/api/subscriptions', subscriptionsRouter)
app.use('/api/audits', auditsRouter)
app.use('/api/audit-schedule', agendaRouter) // servidores de clientes: con clave, solo fechas
app.use('/api/analytics', analyticsRouter) // solo administradores: resumen de Google Analytics
// Publico (lo llama Mercado Pago): cada aviso se valida con la firma del webhook.
app.use('/api/webhooks', webhooksRouter)

app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'not_found' })
})

// La web (si esta la carpeta public/) se entrega desde aqui: mismo origen que la API.
mountSite(app)

// Nunca se filtra el detalle del error al cliente: solo un codigo de referencia para buscarlo en el registro de errores.
app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
  // Pedidos mal formados: no son un fallo del servidor, se contestan con un 4xx claro y no se registran como error.
  const known = err as { type?: string; status?: number; statusCode?: number }
  if (known.type === 'entity.parse.failed') {
    res.status(400).json({ error: 'invalid_input' })
    return
  }
  if (known.type === 'entity.too.large') {
    res.status(413).json({ error: 'payload_too_large' })
    return
  }
  const clientStatus = known.status ?? known.statusCode
  if (typeof clientStatus === 'number' && clientStatus >= 400 && clientStatus < 500) {
    res.status(clientStatus).json({ error: 'invalid_input' })
    return
  }

  const user = res.locals.user as SessionUser | undefined
  const ref = captureError(err, { kind: 'http_500', path: req.path, method: req.method, status: 500, userEmail: user?.email })
  if (res.headersSent) return
  res.status(500).json({ error: 'server_error', ref })
})

// Fallos fuera de una peticion (una promesa sin atender, una excepcion suelta): se registran y el servidor sigue en pie.
process.on('unhandledRejection', (reason) => {
  captureError(reason, { kind: 'unhandled_rejection' })
})
process.on('uncaughtException', (error) => {
  captureError(error, { kind: 'uncaught_exception' })
})

purgeExpiredSessions()
// Hosting sin consola: si la base esta vacia, crea el super admin desde las variables BOOTSTRAP_SUPER_* (ver bootstrap.ts).
void bootstrapSuperAdmin()
setInterval(purgeExpiredSessions, 60 * 60 * 1000).unref()
// Debito automatico: conciliacion de respaldo con Mercado Pago (por si se perdio algun aviso): al arrancar y cada hora.
setTimeout(() => void reconcile(), 30_000).unref()
setInterval(() => void reconcile(), 60 * 60 * 1000).unref()
// Avisos por correo al cliente: recordatorio una semana antes del cobro y confirmacion el dia del cobro (ver notices.ts).
setTimeout(() => void sendBillingNotices(), 45_000).unref()
setInterval(() => void sendBillingNotices(), 60 * 60 * 1000).unref()
// Auditoria: la corrida de todo es a pedido o programada (cada dia, 7 dias, 15 dias o 1 mes); cada 15 minutos se mira si toca.
setTimeout(() => void tickAuditSchedule(), 60_000).unref()
setInterval(() => void tickAuditSchedule(), 15 * 60 * 1000).unref()
setTimeout(() => void tickAgenda(), 90_000).unref()
setInterval(() => void tickAgenda(), 15 * 60 * 1000).unref()
// Saldo de Mercado Pago: todos los dias a las 00:00 de Argentina (se revisa cada 5 minutos, y al arrancar).
setTimeout(() => syncIfDue(), 75_000).unref()
setInterval(() => syncIfDue(), 5 * 60 * 1000).unref()

app.listen(config.port, () => {
  console.log(`Server escuchando en http://localhost:${config.port}`)
})
