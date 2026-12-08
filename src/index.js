const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, x-api-key",
};

// Free-plan safe (<1ms CPU): 10,000 rounds + JWT_SECRET pepper prevents Error 1102
const PBKDF2_ITERATIONS = 10000;
const TOKEN_TTL = 7 * 24 * 60 * 60;
const OTP_TTL_MS = 300000;
const OTP_MAX_ATTEMPTS = 5;
const OTP_MAX_REQUESTS = 3;
const MAX_LOGIN_FAILS = 5;
const LOCK_DURATION_MS = 15 * 60 * 1000;

const RESERVED = new Set([
  "welcome", "security", "admin", "administrator", "root",
  "system", "support", "zentora", "noreply", "no.reply", "postmaster", "help"
]);

const enc = new TextEncoder();
let dbReady = false;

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

// Auto-upgrades D1 tables so you only ever touch GitHub
async function ensureDatabase(env) {
  if (dbReady) return;
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      zentora_id TEXT UNIQUE NOT NULL,
      first_name TEXT DEFAULT '',
      last_name TEXT DEFAULT '',
      display_name TEXT NOT NULL,
      dob TEXT DEFAULT '',
      gender TEXT DEFAULT 'prefer_not_to_say',
      avatar TEXT DEFAULT '',
      password_hash TEXT NOT NULL,
      pin_hash TEXT DEFAULT '',
      two_factor_enabled INTEGER DEFAULT 0,
      failed_attempts INTEGER DEFAULT 0,
      locked_until INTEGER DEFAULT 0,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS mails (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sender_id TEXT NOT NULL,
      receiver_id TEXT NOT NULL,
      subject TEXT NOT NULL,
      body TEXT NOT NULL,
      is_otp INTEGER DEFAULT 0,
      is_read INTEGER DEFAULT 0,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS client_apps (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      app_name TEXT UNIQUE NOT NULL,
      api_key TEXT UNIQUE NOT NULL,
      owner_id TEXT NOT NULL,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS login_codes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      zentora_id TEXT NOT NULL,
      app_name TEXT NOT NULL,
      otp_code TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      used INTEGER DEFAULT 0
    )`),
  ]);

  const alterColumns = [
    "ALTER TABLE users ADD COLUMN first_name TEXT DEFAULT ''",
    "ALTER TABLE users ADD COLUMN last_name TEXT DEFAULT ''",
    "ALTER TABLE users ADD COLUMN dob TEXT DEFAULT ''",
    "ALTER TABLE users ADD COLUMN gender TEXT DEFAULT 'prefer_not_to_say'",
    "ALTER TABLE users ADD COLUMN avatar TEXT DEFAULT ''",
    "ALTER TABLE users ADD COLUMN pin_hash TEXT DEFAULT ''",
    "ALTER TABLE users ADD COLUMN two_factor_enabled INTEGER DEFAULT 0",
    "ALTER TABLE users ADD COLUMN failed_attempts INTEGER DEFAULT 0",
    "ALTER TABLE users ADD COLUMN locked_until INTEGER DEFAULT 0",
  ];
  for (const sql of alterColumns) {
    try {
      await env.DB.prepare(sql).run();
    } catch {
      // Column already exists
    }
  }
  dbReady = true;
}

async function hmacKey(env) {
  if (!env.JWT_SECRET || env.JWT_SECRET.length < 32) {
    throw new HttpError(500, "Server misconfigured: set the JWT_SECRET secret (32+ characters)");
  }
  return crypto.subtle.importKey("raw", enc.encode(env.JWT_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

async function pbkdf2(password, salt, iterations) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256));
}

async function hashPassword(env, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(`${env.JWT_SECRET}:${password}`, salt, PBKDF2_ITERATIONS);
  return `pbkdf2p$${PBKDF2_ITERATIONS}$${b64url(salt)}$${b64url(hash)}`;
}

async function verifyPassword(env, password, stored) {
  const [scheme, iterations, salt, hash] = String(stored).split("$");
  if ((scheme !== "pbkdf2p" && scheme !== "pbkdf2") || !hash) return false;
  const input = scheme === "pbkdf2p" ? `${env.JWT_SECRET}:${password}` : password;
  return safeEqual(await pbkdf2(input, unb64url(salt), Number(iterations)), unb64url(hash));
}

async function hashPin(env, pin) {
  const salt = b64url(crypto.getRandomValues(new Uint8Array(12)));
  const sig = await crypto.subtle.sign("HMAC", await hmacKey(env), enc.encode(`${salt}:${pin}`));
  return `hmac$${salt}$${b64url(sig)}`;
}

async function verifyPin(env, pin, stored) {
  const [scheme, salt, hash] = String(stored).split("$");
  if (scheme !== "hmac" || !hash) return false;
  const sig = await crypto.subtle.sign("HMAC", await hmacKey(env), enc.encode(`${salt}:${pin}`));
  return safeEqual(new Uint8Array(sig), unb64url(hash));
}

async function signJwt(env, sub, extraClaims = {}) {
  const now = Math.floor(Date.now() / 1000);
  const part = (obj) => b64url(enc.encode(JSON.stringify(obj)));
  const payload = { sub, iat: now, exp: now + TOKEN_TTL, ...extraClaims };
  const data = `${part({ alg: "HS256", typ: "JWT" })}.${part(payload)}`;
  const sig = await crypto.subtle.sign("HMAC", await hmacKey(env), enc.encode(data));
  return `${data}.${b64url(sig)}`;
}

async function decodeJwt(env, token) {
  const match = /^([\w-]+)\.([\w-]+)\.([\w-]+)$/.exec(token || "");
  if (!match) return null;
  const [, header, payload, signature] = match;
  try {
    const valid = await crypto.subtle.verify("HMAC", await hmacKey(env), unb64url(signature), enc.encode(`${header}.${payload}`));
    if (!valid) return null;
    const claims = JSON.parse(new TextDecoder().decode(unb64url(payload)));
    if (!claims || !claims.sub || !(claims.exp > Date.now() / 1000)) return null;
    return claims;
  } catch {
    return null;
  }
}

async function requireUser(request, env) {
  const match = /^Bearer\s+([\w-]+\.[\w-]+\.[\w-]+)$/i.exec(request.headers.get("Authorization") || "");
  if (!match) throw new HttpError(401, "Missing or malformed Bearer token");
  const claims = await decodeJwt(env, match[1]);
  if (!claims || claims.type === "2fa_challenge") throw new HttpError(401, "Invalid or expired token");
  const user = await findUser(env, claims.sub);
  if (!user) throw new HttpError(401, "User no longer exists");
  return user;
}

async function readBody(request) {
  const raw = await request.text();
  if (raw.length > 150000) throw new HttpError(413, "Request body too large");
  let body;
  try {
    body = JSON.parse(raw);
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

function cleanAvatar(value) {
  if (!value) return "";
  if (typeof value !== "string") throw new HttpError(400, "avatar must be a string");
  const trimmed = value.trim();
  if (trimmed.length > 65000) throw new HttpError(400, "Profile photo must be under 65KB");
  if (!trimmed.startsWith("data:image/") && !trimmed.startsWith("https://")) {
    throw new HttpError(400, "Invalid avatar format");
  }
  return trimmed;
}

function validateDob(dob) {
  if (!dob) return "";
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dob)) throw new HttpError(400, "dob must be YYYY-MM-DD");
  const birth = new Date(dob + "T00:00:00Z");
  if (Number.isNaN(birth.getTime())) throw new HttpError(400, "Invalid date of birth");
  const ageYears = (Date.now() - birth.getTime()) / (365.25 * 24 * 60 * 60 * 1000);
  if (ageYears < 13) throw new HttpError(400, "You must be at least 13 years old");
  return dob;
}

function toZentoraId(value) {
  const id = text(value, "zentora_id", 60).toLowerCase();
  return id.includes("@") ? id : `${id}@zentora`;
}

const findUser = (env, zentoraId) =>
  env.DB.prepare(
    "SELECT id, zentora_id, first_name, last_name, display_name, dob, gender, avatar, password_hash, pin_hash, two_factor_enabled, failed_attempts, locked_until, created_at FROM users WHERE zentora_id = ?"
  )
    .bind(zentoraId)
    .first();

const publicUser = (u) => ({
  zentora_id: u.zentora_id,
  first_name: u.first_name || "",
  last_name: u.last_name || "",
  display_name: u.display_name,
  dob: u.dob || "",
  gender: u.gender || "prefer_not_to_say",
  avatar: u.avatar || "",
  two_factor_enabled: Number(u.two_factor_enabled || 0),
  created_at: u.created_at || null,
});

const insertMailSql =
  "INSERT INTO mails (sender_id, receiver_id, subject, body, is_otp, is_read, created_at) VALUES (?, ?, ?, ?, ?, 0, CURRENT_TIMESTAMP)";

async function checkUsername(request, env) {
  const body = await readBody(request);
  const username = text(body.username, "username", 30).toLowerCase();
  if (!/^[a-z0-9_.]{3,30}$/.test(username)) {
    return json({ success: true, available: false, reason: "Use 3-30 characters: a-z, 0-9, _ or ." });
  }
  if (RESERVED.has(username)) {
    return json({ success: true, available: false, reason: "This username is reserved" });
  }
  const existing = await findUser(env, `${username}@zentora`);
  return json({
    success: true,
    available: !existing,
    zentora_id: `${username}@zentora`,
    reason: existing ? "This Zentora ID is already taken" : null,
  });
}

async function register(request, env) {
  const body = await readBody(request);
  const username = text(body.username, "username", 30).toLowerCase();
  if (!/^[a-z0-9_.]{3,30}$/.test(username)) throw new HttpError(400, "username must be 3-30 characters: a-z, 0-9, _ or .");
  if (RESERVED.has(username)) throw new HttpError(409, "This username is reserved");

  const firstName = body.first_name ? text(body.first_name, "first_name", 30) : "";
  const lastName = body.last_name ? text(body.last_name, "last_name", 30) : "";
  const displayName = firstName
    ? `${firstName} ${lastName}`.trim()
    : text(body.display_name, "display_name", 60);

  const dob = validateDob(body.dob || "");
  const gender = body.gender ? text(body.gender, "gender", 25) : "prefer_not_to_say";
  const avatar = cleanAvatar(body.avatar);

  const password = body.password;
  if (typeof password !== "string" || password.length < 8 || password.length > 128) {
    throw new HttpError(400, "password must be 8-128 characters");
  }

  let pinHash = "";
  let twoFactor = 0;
  if (body.security_pin !== undefined && body.security_pin !== "") {
    const pin = text(String(body.security_pin), "security_pin", 6);
    if (!/^\d{6}$/.test(pin)) throw new HttpError(400, "security_pin must be exactly 6 digits");
    pinHash = await hashPin(env, pin);
    twoFactor = 1;
  }

  await hmacKey(env); // fail before writing if the secret is missing

  const zentoraId = `${username}@zentora`;
  const passwordHash = await hashPassword(env, password);
  const [created] = await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO users (zentora_id, first_name, last_name, display_name, dob, gender, avatar, password_hash, pin_hash, two_factor_enabled, failed_attempts, locked_until, created_at) SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, 0, CURRENT_TIMESTAMP WHERE NOT EXISTS (SELECT 1 FROM users WHERE zentora_id = ?1)"
    ).bind(zentoraId, firstName, lastName, displayName, dob, gender, avatar, passwordHash, pinHash, twoFactor),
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

  return json(
    {
      success: true,
      token: await signJwt(env, zentoraId),
      user: {
        zentora_id: zentoraId,
        first_name: firstName,
        last_name: lastName,
        display_name: displayName,
        dob,
        gender,
        avatar,
        two_factor_enabled: twoFactor,
      },
    },
    201
  );
}

async function recordFailedAttempt(env, user, now) {
  if (!user) return;
  const nextFails = Number(user.failed_attempts || 0) + 1;
  const lockUntil = nextFails >= MAX_LOGIN_FAILS ? now + LOCK_DURATION_MS : 0;
  await env.DB.prepare("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?")
    .bind(nextFails, lockUntil, user.id)
    .run();
}

async function login(request, env) {
  const body = await readBody(request);
  const zentoraId = toZentoraId(body.zentora_id);
  const password = body.password;
  if (typeof password !== "string" || !password || password.length > 128) throw new HttpError(400, "password is required");

  const user = await findUser(env, zentoraId);
  const now = Date.now();

  if (user && Number(user.locked_until) > now) {
    const minsLeft = Math.ceil((Number(user.locked_until) - now) / 60000);
    throw new HttpError(429, `Account temporarily locked. Try again in ${minsLeft} min.`);
  }

  let valid = false;
  if (user) valid = await verifyPassword(env, password, user.password_hash);
  else await pbkdf2(password, crypto.getRandomValues(new Uint8Array(16)), PBKDF2_ITERATIONS); // equalize timing

  if (!valid) {
    await recordFailedAttempt(env, user, now);
    throw new HttpError(401, "Invalid Zentora ID or password");
  }

  if (Number(user.failed_attempts) > 0 || Number(user.locked_until) > 0) {
    await env.DB.prepare("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?").bind(user.id).run();
  }

  if (Number(user.two_factor_enabled) === 1 && user.pin_hash) {
    const otp = generateOtp();
    const expiresAt = now + OTP_TTL_MS;
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO login_codes (zentora_id, app_name, otp_code, expires_at, used) VALUES (?, 'Zentora Login', ?, ?, 0)"
      ).bind(user.zentora_id, otp, expiresAt),
      env.DB.prepare(
        "INSERT INTO mails (sender_id, receiver_id, subject, body, is_otp, is_read, created_at) VALUES ('security@zentora', ?, 'Zentora Login Verification Code', ?, 1, 0, CURRENT_TIMESTAMP)"
      ).bind(user.zentora_id, `Your Zentora sign-in verification code is: ${otp}`),
    ]);

    const challengeToken = await signJwt(env, user.zentora_id, {
      type: "2fa_challenge",
      exp: Math.floor(now / 1000) + 300,
    });

    return json({
      success: true,
      requires_2fa: true,
      challenge_token: challengeToken,
      zentora_id: user.zentora_id,
    });
  }

  return json({
    success: true,
    requires_2fa: false,
    token: await signJwt(env, user.zentora_id),
    user: publicUser(user),
  });
}

async function verifyLogin(request, env) {
  const body = await readBody(request);
  const claims = await decodeJwt(env, body.challenge_token);
  if (!claims || claims.type !== "2fa_challenge") {
    throw new HttpError(401, "Login challenge expired. Please sign in again.");
  }

  const user = await findUser(env, claims.sub);
  if (!user) throw new HttpError(401, "User not found");

  const now = Date.now();
  if (Number(user.locked_until) > now) {
    const minsLeft = Math.ceil((Number(user.locked_until) - now) / 60000);
    throw new HttpError(429, `Account temporarily locked. Try again in ${minsLeft} min.`);
  }

  const codeOrPin = text(String(body.code_or_pin || body.otp_code || ""), "code_or_pin", 6);
  const method = body.method === "otp" ? "otp" : "pin";

  if (method === "pin") {
    if (!user.pin_hash || !(await verifyPin(env, codeOrPin, user.pin_hash))) {
      await recordFailedAttempt(env, user, now);
      throw new HttpError(401, "Invalid 6-digit Security PIN");
    }
  } else {
    const row = await env.DB.prepare(
      "UPDATE login_codes SET used = used - 1 WHERE id = (SELECT MAX(id) FROM login_codes WHERE zentora_id = ?1 AND app_name = 'Zentora Login') AND used <= 0 AND used > ?2 AND CAST(expires_at AS INTEGER) > ?3 RETURNING id, otp_code"
    )
      .bind(user.zentora_id, -OTP_MAX_ATTEMPTS, now)
      .first();

    if (!row || !safeEqual(enc.encode(String(row.otp_code).padStart(6, "0")), enc.encode(codeOrPin))) {
      throw new HttpError(401, "Invalid or expired OTP code");
    }
    await env.DB.prepare("UPDATE login_codes SET used = 1 WHERE id = ?").bind(row.id).run();
  }

  if (Number(user.failed_attempts) > 0 || Number(user.locked_until) > 0) {
    await env.DB.prepare("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?").bind(user.id).run();
  }

  return json({
    success: true,
    token: await signJwt(env, user.zentora_id),
    user: publicUser(user),
  });
}

async function getProfile(request, env) {
  const user = await requireUser(request, env);
  return json({ success: true, user: publicUser(user) });
}

async function updateProfile(request, env) {
  const user = await requireUser(request, env);
  const body = await readBody(request);

  const firstName = body.first_name !== undefined ? text(body.first_name, "first_name", 30) : (user.first_name || "");
  const lastName = body.last_name !== undefined ? text(body.last_name, "last_name", 30) : (user.last_name || "");
  const displayName = body.display_name !== undefined
    ? text(body.display_name, "display_name", 60)
    : (firstName ? `${firstName} ${lastName}`.trim() : user.display_name);
  const dob = body.dob !== undefined ? validateDob(body.dob) : (user.dob || "");
  const gender = body.gender !== undefined ? text(body.gender, "gender", 25) : (user.gender || "prefer_not_to_say");
  const avatar = body.avatar !== undefined ? cleanAvatar(body.avatar) : (user.avatar || "");

  let pinHash = user.pin_hash || "";
  let twoFactor = Number(user.two_factor_enabled || 0);

  if (body.two_factor_enabled !== undefined) {
    const wantEnabled = Number(body.two_factor_enabled) === 1;
    if (wantEnabled) {
      if (!pinHash) {
        const newPin = text(String(body.security_pin || ""), "security_pin", 6);
        if (!/^\d{6}$/.test(newPin)) throw new HttpError(400, "Enter a 6-digit security_pin to enable 2FA");
        pinHash = await hashPin(env, newPin);
      }
      twoFactor = 1;
    } else {
      if (pinHash) {
        const currentPin = text(String(body.security_pin || ""), "security_pin", 6);
        if (!(await verifyPin(env, currentPin, pinHash))) {
          throw new HttpError(401, "Valid 6-digit security_pin required to disable 2FA");
        }
      }
      twoFactor = 0;
    }
  }

  await env.DB.prepare(
    "UPDATE users SET first_name = ?, last_name = ?, display_name = ?, dob = ?, gender = ?, avatar = ?, pin_hash = ?, two_factor_enabled = ? WHERE id = ?"
  )
    .bind(firstName, lastName, displayName, dob, gender, avatar, pinHash, twoFactor, user.id)
    .run();

  return json({
    success: true,
    user: {
      zentora_id: user.zentora_id,
      first_name: firstName,
      last_name: lastName,
      display_name: displayName,
      dob,
      gender,
      avatar,
      two_factor_enabled: twoFactor,
    },
  });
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
  "POST /api/auth/check-username": checkUsername,
  "POST /api/auth/register": register,
  "POST /api/auth/login": login,
  "POST /api/auth/verify-login": verifyLogin,
  "GET /api/user/profile": getProfile,
  "POST /api/user/profile": updateProfile,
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
      await ensureDatabase(env);
      return await handler(request, env);
    } catch (err) {
      if (err instanceof HttpError) return json({ success: false, error: err.message }, err.status);
      console.error(err);
      return json({ success: false, error: "Internal server error" }, 500);
    }
  },
};
