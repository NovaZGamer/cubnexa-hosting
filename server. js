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
app.use(express.json({ limit: "100kb" }));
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
app.patch("/api/account/profile", requireAuth, async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    if (name.length < 2 || name.length > 60) {
      return res.status(400).json({ ok: false, error: "Name must be 2 to 60 characters." });
    }

    const result = await pool.query(
      `UPDATE users SET name = $1 WHERE id = $2
       RETURNING id, name, email, role, created_at`,
      [name, req.user.id]
    );
    res.json({ ok: true, user: result.rows[0] });
  } catch (error) {
    console.error("Profile update error:", error);
    res.status(500).json({ ok: false, error: "Could not update profile." });
  }
});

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
