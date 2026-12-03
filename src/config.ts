import 'dotenv/config'
import crypto from 'node:crypto'
import path from 'node:path'

const isProd = process.env.NODE_ENV === 'production'

/**
 * Limpia una direccion cargada en el panel del hosting (comillas, espacios, barra final) y la valida.
 * Devuelve solo el origen ("https://dominio") o '' si no es una URL http(s) valida.
 */
const cleanOrigin = (value: string | undefined): string => {
  const text = (value ?? '').trim().replace(/^["'`]+|["'`]+$/g, '').trim()
  try {
    const url = new URL(text)
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.origin : ''
  } catch {
    return ''
  }
}

/**
 * "https://zimlabstech.com" y "https://www.zimlabstech.com" son la misma web: si se configura una, se acepta tambien la
 * otra. Sin esto, quien entra por la direccion con (o sin) www ve bloqueado el login por CORS. Solo se amplian los
 * dominios "raiz" de dos partes (o el mismo con www); localhost, IPs y subdominios como server.dominio.com quedan igual.
 */
const withWwwVariant = (origins: string[]): string[] => {
  const all = new Set(origins)
  for (const origin of origins) {
    try {
      const url = new URL(origin)
      if (url.hostname === 'localhost' || /^[\d.]+$/.test(url.hostname) || url.hostname.includes(':')) continue
      const labels = url.hostname.split('.')
      const port = url.port ? `:${url.port}` : ''
      if (labels.length === 2) all.add(`${url.protocol}//www.${url.hostname}${port}`)
      else if (labels.length === 3 && labels[0] === 'www') all.add(`${url.protocol}//${labels.slice(1).join('.')}${port}`)
    } catch {
      /* origen mal escrito: se deja como esta */
    }
  }
  return [...all]
}

/**
 * Clave privada de la cuenta de servicio de Google, tal como se pego en el panel del hosting, en formato PEM valido.
 * Acepta: con "\n" literales, con los saltos de linea convertidos en espacios, con comillas alrededor, sin las lineas
 * BEGIN/END (solo el cuerpo en base64) o el JSON completo de la cuenta de servicio. Si no es una clave valida devuelve ''
 * (Analiticas queda como "no configurado") y lo avisa una sola vez en el log con un mensaje claro.
 */
function cleanPrivateKey(value: string | undefined): string {
  let text = (value ?? '').trim().replace(/^["'`]+|["'`]+$/g, '').trim()
  if (!text) return ''
  // Se pego el archivo JSON entero de la cuenta de servicio: se toma su "private_key".
  if (text.startsWith('{')) {
    try {
      text = String((JSON.parse(text) as { private_key?: unknown }).private_key ?? '')
    } catch {
      /* no era JSON valido: se sigue como texto */
    }
  }
  const body = text
    .replace(/\\n/g, '\n')
    .replace(/-----(BEGIN|END)[A-Z ]*PRIVATE KEY-----/g, '')
    .replace(/[^A-Za-z0-9+/=]/g, '')
  const pem = `-----BEGIN PRIVATE KEY-----\n${body.match(/.{1,64}/g)?.join('\n') ?? ''}\n-----END PRIVATE KEY-----\n`
  try {
    crypto.createPrivateKey(pem)
    return pem
  } catch {
    console.error('[config] GA_PRIVATE_KEY no es una clave privada valida: Analiticas queda desactivado. Pega el valor de "private_key" del JSON de la cuenta de servicio.')
    return ''
  }
}

export const config = {
  isProd,
  port: Number(process.env.PORT ?? 3000),
  /**
   * Origenes permitidos para las peticiones con cookies (la web). Admite varios separados por comas, por ejemplo
   * "https://zimlabstech.com,https://otra-direccion.com" si la web tiene mas de una direccion.
   */
  webOrigins: withWwwVariant(
    (process.env.WEB_ORIGIN ?? 'http://localhost:7777')
      .split(',')
      .map((o) => o.trim().replace(/\/$/, ''))
      .filter(Boolean),
  ),
  /** Carpeta con la web compilada (el contenido de web/dist). Si no existe, el servidor solo responde la API. */
  staticDir: process.env.STATIC_DIR ?? path.join(process.cwd(), 'public'),
  dbPath: process.env.DB_PATH ?? path.join(process.cwd(), 'data', 'app.db'),
  /**
   * Cuantos proxies hay delante del servidor (el hosting pone uno; si ademas otro servicio reenvia /api, son dos).
   * Sin esto, detras de un proxy todas las peticiones parecen venir de la misma IP y el limite de intentos se
   * comparte entre todos. En desarrollo no hay proxy (0).
   */
  trustProxy: Number(process.env.TRUST_PROXY ?? (isProd ? 1 : 0)),
  /** Mercado Pago. Sin token el debito automatico queda desactivado (el resto del CRM funciona igual). */
  mpAccessToken: process.env.MP_ACCESS_TOKEN?.trim() ?? '',
  mpWebhookSecret: process.env.MP_WEBHOOK_SECRET?.trim() ?? '',
  // Adonde vuelve el cliente desde Mercado Pago. Si PUBLIC_URL falta o es invalida se usa la direccion de la web (WEB_ORIGIN).
  publicUrl:
    cleanOrigin(process.env.PUBLIC_URL) ||
    cleanOrigin((process.env.WEB_ORIGIN ?? '').split(',')[0]) ||
    'http://localhost:7777',
  /** Correo saliente por Gmail (contrasena de aplicacion, sin espacios). Sin estos datos no se envian avisos. */
  mailUser: process.env.MAIL_USER?.trim() ?? '',
  mailPass: (process.env.MAIL_PASS ?? '').replace(/\s+/g, ''),
  mailFromName: process.env.MAIL_FROM_NAME?.trim() || 'Zim Labs',
  /** Casilla que recibe el aviso de cada pedido de proyecto que llega desde la web. */
  salesEmail: process.env.SALES_EMAIL?.trim() || 'ventas@zimlabstech.com',
  /**
   * Google Analytics 4 (solo lectura, para la seccion Analiticas del CRM). Hace falta el ID numerico de la propiedad y una
   * cuenta de servicio con acceso de "Lector" a esa propiedad. La clave privada puede pegarse con "\n" literales.
   */
  gaPropertyId: (process.env.GA_PROPERTY_ID ?? '').replace(/\D/g, ''),
  gaClientEmail: process.env.GA_CLIENT_EMAIL?.trim() ?? '',
  gaPrivateKey: cleanPrivateKey(process.env.GA_PRIVATE_KEY),
  cookieName: 'zsid',
  sessionDays: 7,
} as const
