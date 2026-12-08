const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, x-api-key",
};
const PBKDF2_ITERATIONS = 100000; // Workers maximum
const TOKEN_TTL = 7 * 24 * 60 * 60;
const OTP_TTL_MS = 300000;
const OTP_MAX_ATTEMPTS = 5;
const OTP_MAX_REQUESTS = 3;
const RESERVED = new Set(["welcome", "security", "admin", "administrator", "root", "system", "support", "zentora", "noreply", "no.reply", "postmaster", "help"]);
const enc = new TextEncoder();

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { ...CORS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });

const b64url = (bytes) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const unb64url = (str) =>
  Uint8Array.from(atob(str.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function pbkdf2(password, salt, iterations) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256));
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(password, salt, PBKDF2_ITERATIONS);
  return `pbkdf2$${PBKDF2_ITERATIONS}$${b64url(salt)}$${b64url(hash)}`;
}

async function verifyPassword(password, stored) {
  const [scheme, iterations, salt, hash] = String(stored).split("$");
  if (scheme !== "pbkdf2" || !hash) return false;
  return safeEqual(await pbkdf2(password, unb64url(salt), Number(iterations)), unb64url(hash));
}

async function hmacKey(env) {
  if (!env.JWT_SECRET || env.JWT_SECRET.length < 32) {
    throw new HttpError(500, "Server misconfigured: set the JWT_SECRET secret (32+ characters)");
  }
  return crypto.subtle.importKey("raw", enc.encode(env.JWT_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

async function signJwt(env, sub) {
  const now = Math.floor(Date.now() / 1000);
  const part = (obj) => b64url(enc.encode(JSON.stringify(obj)));
  const data = `${part({ alg: "HS256", typ: "JWT" })}.${part({ sub, iat: now, exp: now + TOKEN_TTL })}`;
  const sig = await crypto.subtle.sign("HMAC", await hmacKey(env), enc.encode(data));
  return `${data}.${b64url(sig)}`;
}

async function requireUser(request, env) {
  const match = /^Bearer\s+([\w-]+)\.([\w-]+)\.([\w-]+)$/i.exec(request.headers.get("Authorization") || "");
  if (!match) throw new HttpError(401, "Missing or malformed Bearer token");
  const key = await hmacKey(env);
  const [, header, payload, signature] = match;
  let claims;
  try {
    const valid = await crypto.subtle.verify("HMAC", key, unb64url(signature), enc.encode(`${header}.${payload}`));
    if (valid) claims = JSON.parse(new TextDecoder().decode(unb64url(payload)));
  } catch {
    claims = undefined;
  }
  if (!claims || !claims.sub || !(claims.exp > Date.now() / 1000)) throw new HttpError(401, "Invalid or expired token");
  const user = await findUser(env, claims.sub);
  if (!user) throw new HttpError(401, "User no longer exists");
  return user;
}

async function readBody(request) {
  const text = await request.text();
  if (text.length > 100000) throw new HttpError(413, "Request body too large");
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    throw new HttpError(400, "Invalid JSON body");
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new HttpError(400, "JSON object expected");
  return body;
}

function text(value, name, max) {
  if (typeof value !== "string" || !value.trim()) throw new HttpError(400, `${name} is required`);
  if (value.trim().length > max) throw new HttpError(400, `${name} must be at most ${max} characters`);
  return value.trim();
}

function toZentoraId(value) {
  const id = text(value, "zentora_id", 60).toLowerCase();
  return id.includes("@") ? id : `${id}@zentora`;
}

const findUser = (env, zentoraId) =>
  env.DB.prepare("SELECT id, zentora_id, display_name, password_hash FROM users WHERE zentora_id = ?").bind(zentoraId).first();

const publicUser = (u) => ({ zentora_id: u.zentora_id, display_name: u.display_name });

const insertMailSql =
  "INSERT INTO mails (sender_id, receiver_id, subject, body, is_otp, is_read, created_at) VALUES (?, ?, ?, ?, ?, 0, CURRENT_TIMESTAMP)";

async function register(request, env) {
  const body = await readBody(request);
  const username = text(body.username, "username", 30).toLowerCase();
  if (!/^[a-z0-9_.]{3,30}$/.test(username)) throw new HttpError(400, "username must be 3-30 characters: a-z, 0-9, _ or .");
  if (RESERVED.has(username)) throw new HttpError(409, "This username is reserved");
  const displayName = text(body.display_name, "display_name", 60);
  const password = body.password;
  if (typeof password !== "string" || password.length < 8 || password.length > 128) {
    throw new HttpError(400, "password must be 8-128 characters");
  }
  await hmacKey(env); // fail before writing if the secret is missing

  const zentoraId = `${username}@zentora`;
  const passwordHash = await hashPassword(password);
  const [created] = await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO users (zentora_id, display_name, password_hash, created_at) SELECT ?1, ?2, ?3, CURRENT_TIMESTAMP WHERE NOT EXISTS (SELECT 1 FROM users WHERE zentora_id = ?1)"
    ).bind(zentoraId, displayName, passwordHash),
    env.DB.prepare(
      "INSERT INTO mails (sender_id, receiver_id, subject, body, is_otp, is_read, created_at) SELECT 'welcome@zentora', ?1, ?2, ?3, 0, 0, CURRENT_TIMESTAMP WHERE EXISTS (SELECT 1 FROM users WHERE zentora_id = ?1 AND password_hash = ?4)"
    ).bind(
      zentoraId,
      "Welcome to Zentora Mail",
      `Hello ${displayName},\n\nYour Zentora ID ${zentoraId} is ready.\n\nZentora CLC`,
      passwordHash
    ),
  ]);
  if (!created.meta.changes) throw new HttpError(409, "This Zentora ID is already taken");
  return json({ success: true, token: await signJwt(env, zentoraId), user: { zentora_id: zentoraId, display_name: displayName } }, 201);
}

async function login(request, env) {
  const body = await readBody(request);
  const zentoraId = toZentoraId(body.zentora_id);
  const password = body.password;
  if (typeof password !== "string" || !password || password.length > 128) throw new HttpError(400, "password is required");
  const user = await findUser(env, zentoraId);
  let valid = false;
  if (user) valid = await verifyPassword(password, user.password_hash);
  else await pbkdf2(password, crypto.getRandomValues(new Uint8Array(16)), PBKDF2_ITERATIONS); // equalize timing
  if (!valid) throw new HttpError(401, "Invalid Zentora ID or password");
  return json({ success: true, token: await signJwt(env, user.zentora_id), user: publicUser(user) });
}

async function sendMail(request, env) {
  const user = await requireUser(request, env);
  const body = await readBody(request);
  const receiver = toZentoraId(body.receiver_id);
  const subject = text(body.subject, "subject", 200);
  const content = text(body.body, "body", 20000);
  if (!(await findUser(env, receiver))) throw new HttpError(404, "Receiver not found");
  const result = await env.DB.prepare(insertMailSql).bind(user.zentora_id, receiver, subject, content, 0).run();
  return json({ success: true, mail_id: result.meta.last_row_id }, 201);
}

async function listMails(request, env, column) {
  const user = await requireUser(request, env);
  const { results } = await env.DB.prepare(
    `SELECT id, sender_id, receiver_id, subject, body, is_otp, is_read, created_at FROM mails WHERE ${column} = ? ORDER BY id DESC`
  ).bind(user.zentora_id).all();
  return json({ success: true, mails: results });
}

async function markRead(request, env) {
  const user = await requireUser(request, env);
  const mailId = Number((await readBody(request)).mail_id);
  if (!Number.isSafeInteger(mailId) || mailId < 1) throw new HttpError(400, "mail_id must be a positive integer");
  const result = await env.DB.prepare("UPDATE mails SET is_read = 1 WHERE id = ? AND receiver_id = ?").bind(mailId, user.zentora_id).run();
  if (!result.meta.changes) throw new HttpError(404, "Mail not found");
  return json({ success: true });
}

async function createApp(request, env) {
  const user = await requireUser(request, env);
  const appName = text((await readBody(request)).app_name, "app_name", 60);
  if (/[\r\n]/.test(appName)) throw new HttpError(400, "app_name must be a single line");
  const random = crypto.getRandomValues(new Uint8Array(16));
  const apiKey = "znt_live_" + [...random].map((b) => b.toString(16).padStart(2, "0")).join("");
  // Names must be unique: login_codes identifies an app by its name.
  const result = await env.DB.prepare(
    "INSERT INTO client_apps (app_name, api_key, owner_id, created_at) SELECT ?1, ?2, ?3, CURRENT_TIMESTAMP WHERE NOT EXISTS (SELECT 1 FROM client_apps WHERE lower(app_name) = lower(?1))"
  ).bind(appName, apiKey, user.zentora_id).run();
  if (!result.meta.changes) throw new HttpError(409, "This app_name is already registered");
  return json({ success: true, app: { app_name: appName, api_key: apiKey } }, 201);
}

async function listApps(request, env) {
  const user = await requireUser(request, env);
  const { results } = await env.DB.prepare(
    "SELECT id, app_name, api_key, owner_id, created_at FROM client_apps WHERE owner_id = ? ORDER BY id DESC"
  ).bind(user.zentora_id).all();
  return json({ success: true, apps: results });
}

async function requireApp(request, env) {
  const apiKey = request.headers.get("x-api-key") || "";
  if (!/^znt_live_[0-9a-f]{32}$/.test(apiKey)) throw new HttpError(401, "Missing or invalid x-api-key");
  const app = await env.DB.prepare("SELECT app_name FROM client_apps WHERE api_key = ?").bind(apiKey).first();
  if (!app) throw new HttpError(401, "Missing or invalid x-api-key");
  return app;
}

function generateOtp() {
  const buf = new Uint32Array(1);
  const limit = 4294000000; // rejection sampling avoids modulo bias
  do crypto.getRandomValues(buf);
  while (buf[0] >= limit);
  return String(buf[0] % 1000000).padStart(6, "0");
}

async function requestCode(request, env) {
  const app = await requireApp(request, env);
  const zentoraId = toZentoraId((await readBody(request)).zentora_id);
  if (!(await findUser(env, zentoraId))) throw new HttpError(404, "User not found");
  const otp = generateOtp();
  const now = Date.now();
  const expiresAt = now + OTP_TTL_MS;
  const [inserted] = await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO login_codes (zentora_id, app_name, otp_code, expires_at, used) SELECT ?1, ?2, ?3, ?4, 0 WHERE (SELECT COUNT(*) FROM login_codes WHERE zentora_id = ?1 AND app_name = ?2 AND CAST(expires_at AS INTEGER) > ?5) < ?6"
    ).bind(zentoraId, app.app_name, otp, expiresAt, now, OTP_MAX_REQUESTS),
    // Only the newest code stays valid.
    env.DB.prepare(
      "UPDATE login_codes SET used = 1 WHERE zentora_id = ?1 AND app_name = ?2 AND id < (SELECT MAX(id) FROM login_codes WHERE zentora_id = ?1 AND app_name = ?2)"
    ).bind(zentoraId, app.app_name),
    env.DB.prepare(
      "INSERT INTO mails (sender_id, receiver_id, subject, body, is_otp, is_read, created_at) SELECT 'security@zentora', ?1, ?2, ?3, 1, 0, CURRENT_TIMESTAMP WHERE EXISTS (SELECT 1 FROM login_codes WHERE zentora_id = ?1 AND app_name = ?4 AND otp_code = ?5 AND CAST(expires_at AS INTEGER) = ?6)"
    ).bind(zentoraId, `Login Code for ${app.app_name}`, `Your Zentora verification code is: ${otp}`, app.app_name, otp, expiresAt),
  ]);
  if (!inserted.meta.changes) throw new HttpError(429, "Too many code requests. Try again in 5 minutes");
  return json({ success: true, expires_at: expiresAt });
}

async function verifyCode(request, env) {
  const app = await requireApp(request, env);
  const body = await readBody(request);
  const zentoraId = toZentoraId(body.zentora_id);
  const otp = text(body.otp_code, "otp_code", 6);
  // used: 1 = consumed; 0 to -5 = unused, counting attempts.
  // An attempt is counted atomically before the code is compared.
  const row = await env.DB.prepare(
    "UPDATE login_codes SET used = used - 1 WHERE id = (SELECT MAX(id) FROM login_codes WHERE zentora_id = ?1 AND app_name = ?2) AND used <= 0 AND used > ?3 AND CAST(expires_at AS INTEGER) > ?4 RETURNING id, otp_code"
  ).bind(zentoraId, app.app_name, -OTP_MAX_ATTEMPTS, Date.now()).first();
  const invalid = new HttpError(401, "Invalid or expired code");
  if (!row || !safeEqual(enc.encode(String(row.otp_code).padStart(6, "0")), enc.encode(otp))) throw invalid;
  const consumed = await env.DB.prepare("UPDATE login_codes SET used = 1 WHERE id = ? AND used <> 1").bind(row.id).run();
  if (!consumed.meta.changes) throw invalid;
  const user = await findUser(env, zentoraId);
  if (!user) throw invalid;
  return json({ success: true, verified: true, user: publicUser(user) });
}

const health = () =>
  json({ status: "ok", service: "Zentora ID & Mail Server", developer: "Zentora", organization: "Zentora CLC" });

const ROUTES = {
  "GET /": health,
  "GET /health": health,
  "POST /api/auth/register": register,
  "POST /api/auth/login": login,
  "POST /api/mail/send": sendMail,
  "GET /api/mail/inbox": (req, env) => listMails(req, env, "receiver_id"),
  "GET /api/mail/sent": (req, env) => listMails(req, env, "sender_id"),
  "POST /api/mail/read": markRead,
  "POST /api/developer/create-app": createApp,
  "GET /api/developer/apps": listApps,
  "POST /api/sso/request-code": requestCode,
  "POST /api/sso/verify-code": verifyCode,
};

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    const path = new URL(request.url).pathname.replace(/(.)\/+$/, "$1");
    const handler = ROUTES[`${request.method} ${path}`];
    if (!handler) return json({ success: false, error: "Not found" }, 404);
    try {
      return await handler(request, env);
    } catch (err) {
      if (err instanceof HttpError) return json({ success: false, error: err.message }, err.status);
      console.error(err);
      return json({ success: false, error: "Internal server error" }, 500);
    }
  },
};
