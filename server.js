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
const { DATABASE_URL, JWT_SECRET, CLIENT_ORIGIN } = process.env;
const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || "").trim().toLowerCase();

if (!DATABASE_URL || !JWT_SECRET || !CLIENT_ORIGIN || JWT_SECRET.length < 32) {
  console.error("Set DATABASE_URL, CLIENT_ORIGIN, and JWT_SECRET (32+ characters).");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.PGSSLMODE === "require" ? { rejectUnauthorized: false } : undefined
});

app.set("trust proxy", 1);
app.use(helmet());
app.use(cors({ origin: CLIENT_ORIGIN, credentials: true }));
app.use(express.json({ limit: "10kb" }));
app.use(cookieParser());

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

const adminLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 60,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

const cookieOptions = {
  httpOnly: true,
  secure: true,
  sameSite: "none",
  path: "/",
  maxAge: 7 * 24 * 60 * 60 * 1000
};

async function initDb() {
  await pool.query(`CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR(60) NOT NULL,
    email VARCHAR(254) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);

  // Safe migration: existing accounts become ordinary client accounts.
  await pool.query(`
    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS role VARCHAR(20) NOT NULL DEFAULT 'client'
  `);

  // Only promote an account that already exists when the server starts.
  // This avoids granting admin privileges during public registration.
  if (ADMIN_EMAIL) {
    const result = await pool.query(
      "UPDATE users SET role='admin' WHERE email=$1 RETURNING id",
      [ADMIN_EMAIL]
    );
    if (result.rowCount) {
      console.log("Configured CUBNEXA administrator account.");
    } else {
      console.log("ADMIN_EMAIL is set, but that account does not exist yet. Create the account first, then redeploy/restart the API.");
    }
  }
}

function tokenFor(user) {
  // Role is deliberately NOT trusted from the token. Admin permission is
  // checked against the database on every admin API request.
  return jwt.sign(
    { sub: String(user.id), email: user.email },
    JWT_SECRET,
    { expiresIn: "7d", issuer: "cubnexa-auth" }
  );
}

function safeUser(row) {
  return {
    id: String(row.id),
    name: row.name,
    email: row.email,
    role: row.role || "client"
  };
}

function requireAuth(req, res, next) {
  const token = req.cookies.cubnexa_session;
  if (!token) return res.status(401).json({ error: "Please log in." });

  try {
    req.auth = jwt.verify(token, JWT_SECRET, { issuer: "cubnexa-auth" });
    next();
  } catch {
    res.clearCookie("cubnexa_session", cookieOptions);
    return res.status(401).json({ error: "Session expired. Please log in again." });
  }
}

async function requireAdmin(req, res, next) {
  try {
    const result = await pool.query(
      "SELECT id,name,email,role FROM users WHERE id=$1",
      [req.auth.sub]
    );
    const user = result.rows[0];

    if (!user) return res.status(401).json({ error: "Account not found." });
    if (user.role !== "admin") {
      return res.status(403).json({ error: "Admin access not enabled for this account." });
    }

    req.adminUser = user;
    next();
  } catch (e) {
    console.error("Admin authorization error:", e.message);
    return res.status(500).json({ error: "Could not verify administrator access." });
  }
}

app.get("/health", (_req, res) => {
  res.json({ ok: true, service: "CUBNEXA Auth API" });
});

app.post("/api/auth/register", authLimiter, async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    if (name.length < 2 || name.length > 60)
      return res.status(400).json({ error: "Name must be 2–60 characters." });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254)
      return res.status(400).json({ error: "Enter a valid email address." });
    if (password.length < 10 || password.length > 72)
      return res.status(400).json({ error: "Password must be 10–72 characters." });

    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      `INSERT INTO users (name,email,password_hash,role)
       VALUES ($1,$2,$3,'client')
       RETURNING id,name,email,role`,
      [name, email, hash]
    );

    const user = result.rows[0];
    res.cookie("cubnexa_session", tokenFor(user), cookieOptions);
    return res.status(201).json({ user: safeUser(user) });
  } catch (e) {
    if (e.code === "23505")
      return res.status(409).json({ error: "An account with this email already exists." });
    console.error("Register error:", e.message);
    return res.status(500).json({ error: "Could not create account." });
  }
});

app.post("/api/auth/login", authLimiter, async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    if (!email || !password)
      return res.status(400).json({ error: "Enter email and password." });

    const result = await pool.query(
      "SELECT id,name,email,password_hash,role FROM users WHERE email=$1",
      [email]
    );
    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password, user.password_hash)))
      return res.status(401).json({ error: "Incorrect email or password." });

    res.cookie("cubnexa_session", tokenFor(user), cookieOptions);
    return res.json({ user: safeUser(user) });
  } catch (e) {
    console.error("Login error:", e.message);
    return res.status(500).json({ error: "Could not log in." });
  }
});

app.get("/api/auth/me", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id,name,email,role FROM users WHERE id=$1",
      [req.auth.sub]
    );
    if (!result.rowCount)
      return res.status(401).json({ error: "Account not found." });

    return res.json({ user: safeUser(result.rows[0]) });
  } catch (e) {
    console.error("Session error:", e.message);
    return res.status(500).json({ error: "Could not check session." });
  }
});

app.post("/api/auth/logout", (_req, res) => {
  res.clearCookie("cubnexa_session", cookieOptions);
  res.json({ ok: true });
});

// Admin APIs: every route verifies the current database role.
app.get("/api/admin/overview", requireAuth, adminLimiter, requireAdmin, async (_req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        COUNT(*)::int AS total_users,
        COUNT(*) FILTER (WHERE role='admin')::int AS total_admins,
        COUNT(*) FILTER (WHERE role='client')::int AS total_clients,
        COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '7 days')::int AS new_users_7d
      FROM users
    `);

    return res.json({
      overview: {
        ...result.rows[0],
        total_servers: null,
        server_note: "No server nodes are connected yet."
      }
    });
  } catch (e) {
    console.error("Admin overview error:", e.message);
    return res.status(500).json({ error: "Could not load admin overview." });
  }
});

app.get("/api/admin/users", requireAuth, adminLimiter, requireAdmin, async (req, res) => {
  try {
    const requestedLimit = Number.parseInt(req.query.limit, 10);
    const limit = Number.isFinite(requestedLimit)
      ? Math.min(Math.max(requestedLimit, 1), 100)
      : 50;

    const result = await pool.query(
      `SELECT id,name,email,role,created_at
       FROM users
       ORDER BY created_at DESC
       LIMIT $1`,
      [limit]
    );

    return res.json({
      users: result.rows.map(row => ({
        id: String(row.id),
        name: row.name,
        email: row.email,
        role: row.role,
        created_at: row.created_at
      }))
    });
  } catch (e) {
    console.error("Admin users error:", e.message);
    return res.status(500).json({ error: "Could not load users." });
  }
});

app.use((_req, res) => res.status(404).json({ error: "API route not found." }));

initDb()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log(`CUBNEXA Auth API listening on ${PORT}`);
    });
  })
  .catch(e => {
    console.error("Database initialization failed:", e.message);
    process.exit(1);
  });
