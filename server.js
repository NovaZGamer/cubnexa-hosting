const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const { rateLimit } = require("express-rate-limit");

const app = express();
const PORT = process.env.PORT || 10000;
const {
  DATABASE_URL,
  JWT_SECRET,
  CLIENT_ORIGIN,
  ADMIN_EMAIL
} = process.env;

if (!DATABASE_URL) throw new Error("DATABASE_URL environment variable is required.");
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error("JWT_SECRET must be at least 32 characters long.");
}
if (!CLIENT_ORIGIN) throw new Error("CLIENT_ORIGIN environment variable is required.");

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : undefined
});

app.set("trust proxy", 1);
app.use(helmet());
app.use(cors({
  origin: CLIENT_ORIGIN.split(",").map(value => value.trim()),
  credentials: true,
  methods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type"]
}));
app.use(express.json({ limit: "2mb" }));
app.use(cookieParser());

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

const COOKIE_NAME = "cubnexa_session";
const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: true,
  sameSite: "none",
  path: "/",
  maxAge: 7 * 24 * 60 * 60 * 1000
};

function cleanEmail(value) {
  return String(value || "").trim().toLowerCase();
}

function validEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

function setSession(res, user) {
  const token = jwt.sign(
    { sub: String(user.id), email: user.email },
    JWT_SECRET,
    { expiresIn: "7d", issuer: "cubnexa-auth" }
  );
  res.cookie(COOKIE_NAME, token, COOKIE_OPTIONS);
}

function clearSession(res) {
  res.clearCookie(COOKIE_NAME, {
    httpOnly: true,
    secure: true,
    sameSite: "none",
    path: "/"
  });
}

async function requireAuth(req, res, next) {
  try {
    const token = req.cookies[COOKIE_NAME];
    if (!token) return res.status(401).json({ ok: false, error: "Please log in." });

    const payload = jwt.verify(token, JWT_SECRET, { issuer: "cubnexa-auth" });
    const result = await pool.query(
      `SELECT id, name, email, role, created_at
       FROM users WHERE id = $1`,
      [payload.sub]
    );

    if (!result.rowCount) {
      clearSession(res);
      return res.status(401).json({ ok: false, error: "Account not found." });
    }

    req.user = result.rows[0];
    await pool.query(
      `INSERT INTO user_profiles (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING`,
      [req.user.id]
    );
    await pool.query(
      `INSERT INTO user_credits (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING`,
      [req.user.id]
    );
    next();
  } catch (error) {
    clearSession(res);
    return res.status(401).json({ ok: false, error: "Session expired. Please log in again." });
  }
}

function requireAdmin(req, res, next) {
  if (req.user?.role !== "admin") {
    return res.status(403).json({ ok: false, error: "Admin access required." });
  }
  next();
}

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      name VARCHAR(60) NOT NULL,
      email VARCHAR(254) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role VARCHAR(20) NOT NULL DEFAULT 'client',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    ALTER TABLE users
      ADD COLUMN IF NOT EXISTS role VARCHAR(20) NOT NULL DEFAULT 'client';

    CREATE TABLE IF NOT EXISTS customer_servers (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name VARCHAR(60) NOT NULL,
      software VARCHAR(40) NOT NULL,
      version VARCHAR(30) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS support_tickets (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      subject VARCHAR(120) NOT NULL,
      message TEXT NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'open',
      admin_reply TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS user_profiles (
      user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      bio VARCHAR(240) NOT NULL DEFAULT '',
      avatar_url TEXT NOT NULL DEFAULT '',
      banner_url TEXT NOT NULL DEFAULT '',
      ring_style VARCHAR(20) NOT NULL DEFAULT 'blue',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    ALTER TABLE user_profiles ADD COLUMN IF NOT EXISTS ring_style VARCHAR(20) NOT NULL DEFAULT 'blue';

    CREATE TABLE IF NOT EXISTS chat_messages (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      message VARCHAR(500) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS chat_messages_created_idx ON chat_messages(created_at DESC);

    CREATE TABLE IF NOT EXISTS user_credits (
      user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      balance INTEGER NOT NULL DEFAULT 0 CHECK (balance >= 0),
      online_earned_today INTEGER NOT NULL DEFAULT 0,
      online_day DATE NOT NULL DEFAULT CURRENT_DATE,
      chat_earned_today INTEGER NOT NULL DEFAULT 0,
      chat_day DATE NOT NULL DEFAULT CURRENT_DATE,
      last_heartbeat_at TIMESTAMPTZ,
      last_chat_reward_at TIMESTAMPTZ,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS credit_ledger (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      amount INTEGER NOT NULL,
      reason VARCHAR(40) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  if (ADMIN_EMAIL && validEmail(cleanEmail(ADMIN_EMAIL))) {
    const promoted = await pool.query(
      "UPDATE users SET role = 'admin' WHERE email = $1",
      [cleanEmail(ADMIN_EMAIL)]
    );
    if (!promoted.rowCount) {
      console.log("ADMIN_EMAIL account not found yet. Register that email, then redeploy.");
    }
  }
}

app.get("/health", (_req, res) => {
  res.json({ ok: true, service: "CUBNEXA Auth API" });
});

/* AUTH */
app.post("/api/auth/register", authLimiter, async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const email = cleanEmail(req.body.email);
    const password = String(req.body.password || "");

    if (name.length < 2 || name.length > 60) {
      return res.status(400).json({ ok: false, error: "Name must be 2 to 60 characters." });
    }
    if (!validEmail(email)) {
      return res.status(400).json({ ok: false, error: "Enter a valid email address." });
    }
    if (password.length < 10 || password.length > 72) {
      return res.status(400).json({ ok: false, error: "Password must be 10 to 72 characters." });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      `INSERT INTO users (name, email, password_hash)
       VALUES ($1, $2, $3)
       RETURNING id, name, email, role, created_at`,
      [name, email, passwordHash]
    );

    setSession(res, result.rows[0]);
    res.status(201).json({ ok: true, user: result.rows[0] });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({ ok: false, error: "This email is already registered." });
    }
    console.error("Register error:", error);
    res.status(500).json({ ok: false, error: "Could not create account." });
  }
});

app.post("/api/auth/login", authLimiter, async (req, res) => {
  try {
    const email = cleanEmail(req.body.email);
    const password = String(req.body.password || "");
    const result = await pool.query(
      `SELECT id, name, email, password_hash, role, created_at
       FROM users WHERE email = $1`,
      [email]
    );

    if (!result.rowCount || !(await bcrypt.compare(password, result.rows[0].password_hash))) {
      return res.status(401).json({ ok: false, error: "Email or password is incorrect." });
    }

    const user = result.rows[0];
    delete user.password_hash;
    setSession(res, user);
    res.json({ ok: true, user });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({ ok: false, error: "Could not log in." });
  }
});

app.get("/api/auth/me", requireAuth, (req, res) => {
  res.json({ ok: true, user: req.user });
});

app.post("/api/auth/logout", (_req, res) => {
  clearSession(res);
  res.json({ ok: true });
});

/* ACCOUNT */

app.post("/api/account/change-password", requireAuth, authLimiter, async (req, res) => {
  try {
    const currentPassword = String(req.body.currentPassword || "");
    const newPassword = String(req.body.newPassword || "");

    if (newPassword.length < 10 || newPassword.length > 72) {
      return res.status(400).json({ ok: false, error: "New password must be 10 to 72 characters." });
    }

    const result = await pool.query(
      "SELECT password_hash FROM users WHERE id = $1",
      [req.user.id]
    );
    if (!result.rowCount || !(await bcrypt.compare(currentPassword, result.rows[0].password_hash))) {
      return res.status(400).json({ ok: false, error: "Current password is incorrect." });
    }

    const passwordHash = await bcrypt.hash(newPassword, 12);
    await pool.query("UPDATE users SET password_hash = $1 WHERE id = $2", [passwordHash, req.user.id]);
    clearSession(res);
    res.json({ ok: true, message: "Password changed. Please log in again." });
  } catch (error) {
    console.error("Change password error:", error);
    res.status(500).json({ ok: false, error: "Could not change password." });
  }
});

/* CLIENT PANEL: DATABASE-BACKED DEMO SERVER RECORDS ONLY.
   These records do NOT create or control real Minecraft servers. */
app.get("/api/servers", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, name, software, version, created_at
       FROM customer_servers WHERE user_id = $1 ORDER BY id DESC`,
      [req.user.id]
    );
    res.json({ ok: true, servers: result.rows, mode: "demo-records" });
  } catch (error) {
    console.error("List servers error:", error);
    res.status(500).json({ ok: false, error: "Could not load servers." });
  }
});

app.post("/api/servers", requireAuth, async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const software = String(req.body.software || "").trim();
    const version = String(req.body.version || "").trim();

    const allowedSoftware = [
      "Paper", "Purpur", "Spigot", "Fabric", "Forge", "NeoForge",
      "Quilt", "Velocity", "BungeeCord", "Bedrock Dedicated Server",
      "PocketMine-MP", "Nukkit"
    ];

    if (name.length < 2 || name.length > 60) {
      return res.status(400).json({ ok: false, error: "Server name must be 2 to 60 characters." });
    }
    if (!allowedSoftware.includes(software)) {
      return res.status(400).json({ ok: false, error: "Select a supported Minecraft software." });
    }
    if (!/^[A-Za-z0-9._-]{1,30}$/.test(version)) {
      return res.status(400).json({ ok: false, error: "Enter a valid version." });
    }

    const result = await pool.query(
      `INSERT INTO customer_servers (user_id, name, software, version)
       VALUES ($1, $2, $3, $4)
       RETURNING id, name, software, version, created_at`,
      [req.user.id, name, software, version]
    );
    res.status(201).json({
      ok: true,
      server: result.rows[0],
      mode: "demo-record-only",
      notice: "This saves a panel record only. It does not provision a live Minecraft server."
    });
  } catch (error) {
    console.error("Create server record error:", error);
    res.status(500).json({ ok: false, error: "Could not save server record." });
  }
});

app.delete("/api/servers/:id", requireAuth, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) {
      return res.status(400).json({ ok: false, error: "Invalid server ID." });
    }
    const result = await pool.query(
      "DELETE FROM customer_servers WHERE id = $1 AND user_id = $2 RETURNING id",
      [req.params.id, req.user.id]
    );
    if (!result.rowCount) return res.status(404).json({ ok: false, error: "Server record not found." });
    res.json({ ok: true });
  } catch (error) {
    console.error("Delete server record error:", error);
    res.status(500).json({ ok: false, error: "Could not delete server record." });
  }
});

/* SUPPORT TICKETS */
app.get("/api/tickets", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, subject, message, status, admin_reply, created_at, updated_at
       FROM support_tickets WHERE user_id = $1 ORDER BY id DESC`,
      [req.user.id]
    );
    res.json({ ok: true, tickets: result.rows });
  } catch (error) {
    console.error("List tickets error:", error);
    res.status(500).json({ ok: false, error: "Could not load tickets." });
  }
});

app.post("/api/tickets", requireAuth, async (req, res) => {
  try {
    const subject = String(req.body.subject || "").trim();
    const message = String(req.body.message || "").trim();

    if (subject.length < 4 || subject.length > 120) {
      return res.status(400).json({ ok: false, error: "Subject must be 4 to 120 characters." });
    }
    if (message.length < 10 || message.length > 5000) {
      return res.status(400).json({ ok: false, error: "Message must be 10 to 5000 characters." });
    }

    const result = await pool.query(
      `INSERT INTO support_tickets (user_id, subject, message)
       VALUES ($1, $2, $3)
       RETURNING id, subject, message, status, admin_reply, created_at, updated_at`,
      [req.user.id, subject, message]
    );
    res.status(201).json({ ok: true, ticket: result.rows[0] });
  } catch (error) {
    console.error("Create ticket error:", error);
    res.status(500).json({ ok: false, error: "Could not create ticket." });
  }
});


/* GLOBAL CHAT, PUBLIC PROFILES & CREDITS */
const chatLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 8,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

app.get("/api/chat/messages", requireAuth, async (req, res) => {
  try {
    const before = String(req.query.before || "");
    const params = [];
    let where = "";
    if (before && /^\d+$/.test(before)) {
      params.push(before);
      where = "WHERE m.id < $1";
    }
    const result = await pool.query(
      `SELECT m.id, m.message, m.created_at,
              u.id AS user_id, u.name AS user_name,
              p.avatar_url
       FROM chat_messages m
       JOIN users u ON u.id = m.user_id
       LEFT JOIN user_profiles p ON p.user_id = u.id
       ${where}
       ORDER BY m.id DESC
       LIMIT 50`,
      params
    );
    res.json({ ok: true, messages: result.rows.reverse() });
  } catch (error) {
    console.error("Chat load error:", error);
    res.status(500).json({ ok: false, error: "Could not load chat." });
  }
});

app.post("/api/chat/messages", requireAuth, chatLimiter, async (req, res) => {
  try {
    const message = String(req.body.message || "").trim();
    if (message.length < 1 || message.length > 500) {
      return res.status(400).json({ ok: false, error: "Message must be 1 to 500 characters." });
    }
    const result = await pool.query(
      `INSERT INTO chat_messages (user_id, message)
       VALUES ($1, $2)
       RETURNING id, message, created_at`,
      [req.user.id, message]
    );

    // Reward a limited number of meaningful chat days, not every message.
    const reward = await pool.query(
      `UPDATE user_credits
       SET balance = balance + 5,
           chat_earned_today = CASE WHEN chat_day = CURRENT_DATE THEN chat_earned_today + 5 ELSE 5 END,
           chat_day = CURRENT_DATE,
           last_chat_reward_at = NOW(),
           updated_at = NOW()
       WHERE user_id = $1
         AND (chat_day <> CURRENT_DATE OR chat_earned_today < 20)
         AND (last_chat_reward_at IS NULL OR last_chat_reward_at < NOW() - INTERVAL '5 minutes')
       RETURNING balance`,
      [req.user.id]
    );

    res.status(201).json({
      ok: true,
      message: { ...result.rows[0], user_id: req.user.id, user_name: req.user.name },
      credit_reward: reward.rowCount ? 5 : 0,
      balance: reward.rows[0]?.balance ?? null
    });
  } catch (error) {
    console.error("Chat send error:", error);
    res.status(500).json({ ok: false, error: "Could not send message." });
  }
});

app.get("/api/profiles/:id", requireAuth, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) {
      return res.status(400).json({ ok: false, error: "Invalid profile ID." });
    }
    const result = await pool.query(
      `SELECT u.id, u.name, u.created_at,
              p.bio, p.avatar_url, p.banner_url, p.ring_style,
              c.balance AS credits
       FROM users u
       LEFT JOIN user_profiles p ON p.user_id = u.id
       LEFT JOIN user_credits c ON c.user_id = u.id
       WHERE u.id = $1`,
      [req.params.id]
    );
    if (!result.rowCount) return res.status(404).json({ ok: false, error: "Profile not found." });
    res.json({ ok: true, profile: result.rows[0] });
  } catch (error) {
    console.error("Public profile error:", error);
    res.status(500).json({ ok: false, error: "Could not load profile." });
  }
});

app.patch("/api/account/profile", requireAuth, async (req, res, next) => {
  // The original name-only handler below is replaced by the extended profile handler.
  try {
    const name = String(req.body.name || req.user.name).trim();
    const bio = String(req.body.bio || "").trim();
    const avatarUrl = String(req.body.avatarUrl || "").trim();
    const bannerUrl = String(req.body.bannerUrl || "").trim();

    if (name.length < 2 || name.length > 60) {
      return res.status(400).json({ ok: false, error: "Name must be 2 to 60 characters." });
    }
    if (bio.length > 240) {
      return res.status(400).json({ ok: false, error: "Bio must be 240 characters or fewer." });
    }
    const ringStyle = String(req.body.ringStyle || "blue");
    const validImage = value => !value || /^https:\/\/\S+$/i.test(value) || /^data:image\/jpeg;base64,[A-Za-z0-9+/]+=*$/.test(value);
    if (!validImage(avatarUrl) || !validImage(bannerUrl)) return res.status(400).json({ ok:false, error:"Choose a valid image file or HTTPS image URL." });
    for (const image of [avatarUrl,bannerUrl]) if (image && image.length > 1400000) return res.status(413).json({ok:false,error:"Image is too large. Choose a smaller image."});
    if (!/^(blue|purple|fire|rainbow|pulse|none)$/.test(ringStyle)) return res.status(400).json({ok:false,error:"Invalid avatar ring style."});

    const updated = await pool.query(
      `UPDATE users SET name = $1 WHERE id = $2
       RETURNING id, name, email, role, created_at`,
      [name, req.user.id]
    );
    await pool.query(
      `INSERT INTO user_profiles (user_id, bio, avatar_url, banner_url, ring_style, updated_at)
       VALUES ($1, $2, $3, $4, $5, NOW())
       ON CONFLICT (user_id) DO UPDATE
       SET bio = EXCLUDED.bio, avatar_url = EXCLUDED.avatar_url,
           banner_url = EXCLUDED.banner_url, ring_style = EXCLUDED.ring_style, updated_at = NOW()`,
      [req.user.id, bio, avatarUrl, bannerUrl, ringStyle]
    );
    res.json({ ok: true, user: updated.rows[0], profile: { bio, avatar_url: avatarUrl, banner_url: bannerUrl, ring_style: ringStyle } });
  } catch (error) {
    console.error("Extended profile update error:", error);
    res.status(500).json({ ok: false, error: "Could not update profile." });
  }
});

app.post("/api/credits/heartbeat", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `UPDATE user_credits
       SET balance = balance + CASE WHEN eligible THEN 10 ELSE 0 END,
           online_earned_today = CASE WHEN online_day = CURRENT_DATE THEN online_earned_today ELSE 0 END + CASE WHEN eligible THEN 10 ELSE 0 END,
           online_day = CURRENT_DATE,
           last_heartbeat_at = CASE WHEN eligible THEN NOW() ELSE last_heartbeat_at END,
           updated_at = NOW()
       FROM (SELECT (online_day <> CURRENT_DATE OR online_earned_today < 100)
                    AND (last_heartbeat_at IS NULL OR last_heartbeat_at < NOW() - INTERVAL '5 minutes') AS eligible
             FROM user_credits WHERE user_id = $1) gate
       WHERE user_id = $1
       RETURNING balance, online_earned_today, last_heartbeat_at`,
      [req.user.id]
    );
    res.json({ ok: true, balance: result.rows[0].balance, online_earned_today: result.rows[0].online_earned_today, last_heartbeat_at: result.rows[0].last_heartbeat_at });
  } catch (error) {
    console.error("Credits heartbeat error:", error);
    res.status(500).json({ ok: false, error: "Could not update credits." });
  }
});

app.get("/api/credits", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT balance, online_earned_today, chat_earned_today, last_heartbeat_at,
              CASE WHEN last_heartbeat_at IS NULL THEN NOW()
                   ELSE last_heartbeat_at + INTERVAL '5 minutes' END AS next_online_reward_at
       FROM user_credits WHERE user_id = $1`,
      [req.user.id]
    );
    res.json({ ok: true, credits: result.rows[0] || { balance: 0, online_earned_today: 0, chat_earned_today: 0 } });
  } catch (error) {
    console.error("Credits load error:", error);
    res.status(500).json({ ok: false, error: "Could not load credits." });
  }
});

/* ADMIN */
app.get("/api/admin/overview", requireAuth, requireAdmin, async (_req, res) => {
  try {
    const [users, servers, tickets] = await Promise.all([
      pool.query("SELECT COUNT(*)::int AS total_users FROM users"),
      pool.query("SELECT COUNT(*)::int AS saved_server_records FROM customer_servers"),
      pool.query("SELECT COUNT(*)::int AS open_tickets FROM support_tickets WHERE status = 'open'")
    ]);
    res.json({
      ok: true,
      total_users: users.rows[0].total_users,
      saved_server_records: servers.rows[0].saved_server_records,
      open_tickets: tickets.rows[0].open_tickets,
      live_minecraft_servers: null,
      notice: "Live Minecraft server metrics require a VPS/node and panel integration."
    });
  } catch (error) {
    console.error("Admin overview error:", error);
    res.status(500).json({ ok: false, error: "Could not load admin overview." });
  }
});

app.get("/api/admin/users", requireAuth, requireAdmin, async (_req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, name, email, role, created_at
       FROM users ORDER BY id DESC LIMIT 100`
    );
    res.json({ ok: true, users: result.rows });
  } catch (error) {
    console.error("Admin users error:", error);
    res.status(500).json({ ok: false, error: "Could not load users." });
  }
});

app.get("/api/admin/tickets", requireAuth, requireAdmin, async (_req, res) => {
  try {
    const result = await pool.query(
      `SELECT t.id, t.subject, t.message, t.status, t.admin_reply,
              t.created_at, t.updated_at, u.name AS user_name, u.email AS user_email
       FROM support_tickets t
       JOIN users u ON u.id = t.user_id
       ORDER BY t.id DESC LIMIT 200`
    );
    res.json({ ok: true, tickets: result.rows });
  } catch (error) {
    console.error("Admin tickets error:", error);
    res.status(500).json({ ok: false, error: "Could not load tickets." });
  }
});

app.patch("/api/admin/tickets/:id", requireAuth, requireAdmin, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) {
      return res.status(400).json({ ok: false, error: "Invalid ticket ID." });
    }
    const status = String(req.body.status || "").trim();
    const reply = String(req.body.adminReply || "").trim();

    if (!["open", "in_progress", "closed"].includes(status)) {
      return res.status(400).json({ ok: false, error: "Invalid ticket status." });
    }
    if (reply.length > 5000) {
      return res.status(400).json({ ok: false, error: "Reply is too long." });
    }

    const result = await pool.query(
      `UPDATE support_tickets
       SET status = $1, admin_reply = $2, updated_at = NOW()
       WHERE id = $3
       RETURNING id, subject, status, admin_reply, updated_at`,
      [status, reply || null, req.params.id]
    );
    if (!result.rowCount) return res.status(404).json({ ok: false, error: "Ticket not found." });
    res.json({ ok: true, ticket: result.rows[0] });
  } catch (error) {
    console.error("Update ticket error:", error);
    res.status(500).json({ ok: false, error: "Could not update ticket." });
  }
});

app.use((req, res) => {
  res.status(404).json({ ok: false, error: "Route not found." });
});

app.use((error, _req, res, _next) => {
  console.error("Unhandled API error:", error);
  res.status(500).json({ ok: false, error: "Internal server error." });
});

initDatabase()
  .then(() => {
    app.listen(PORT, () => console.log(`CUBNEXA Auth API running on port ${PORT}`));
  })
  .catch(error => {
    console.error("Database initialization failed:", error);
    process.exit(1);
  });
