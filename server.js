
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");

const app = express();

app.set("trust proxy", 1);

app.use(helmet({ crossOriginResourcePolicy: false }));
app.use(cors({
  origin: [
    "https://vinu-js-frontend.vercel.app",
    "http://localhost:3000",
    "http://127.0.0.1:5500"
  ],
  methods: ["GET", "POST", "PATCH", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"]
}));

app.use(express.json({ limit: "2mb" }));

app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: true,
  legacyHeaders: false
}));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL
    ? { rejectUnauthorized: false }
    : false,
  connectionTimeoutMillis: 15000,
  idleTimeoutMillis: 30000,
  max: 10
});

const SECRET = process.env.JWT_SECRET;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();

if (!SECRET || !process.env.DATABASE_URL) {
  console.error("DATABASE_URL and JWT_SECRET are required");
}

async function db(sql, params = []) {
  return pool.query(sql, params);
}

function auth(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.replace(/^Bearer\s+/i, "");
    if (!token) {
      return res.status(401).json({ error: "Login required" });
    }
    req.user = jwt.verify(token, SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired login" });
  }
}

function admin(req, res, next) {
  if (!ADMIN_EMAIL || req.user.email !== ADMIN_EMAIL) {
    return res.status(403).json({ error: "Admin access denied" });
  }
  next();
}

function tokenFor(user) {
  return jwt.sign(
    { id: user.id, email: user.email },
    SECRET,
    { expiresIn: "7d" }
  );
}

function asyncRoute(fn) {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

// DATABASE SETUP AND MIGRATION

async function setup() {
  await db(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      referral_code TEXT UNIQUE NOT NULL,
      referred_by INTEGER REFERENCES users(id),
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS posts (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      content TEXT NOT NULL DEFAULT '',
      image_url TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS follows (
      follower_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      following_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      PRIMARY KEY (follower_id, following_id),
      CHECK (follower_id <> following_id)
    );

    CREATE TABLE IF NOT EXISTS likes (
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      PRIMARY KEY (user_id, post_id)
    );

    CREATE TABLE IF NOT EXISTS wallet (
      user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      balance NUMERIC(12,2) NOT NULL DEFAULT 0
        CHECK (balance >= 0)
    );

    CREATE TABLE IF NOT EXISTS transactions (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      amount NUMERIC(12,2) NOT NULL,
      type TEXT NOT NULL,
      description TEXT NOT NULL,
      reference TEXT UNIQUE NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS withdrawals (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      amount NUMERIC(12,2) NOT NULL,
      method TEXT NOT NULL,
      account_details TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'Pending',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS ad_events (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      provider TEXT NOT NULL,
      event_id TEXT UNIQUE NOT NULL,
      amount NUMERIC(12,2) NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  await migrateDatabase();
}

async function migrateDatabase() {
  await db(`
    ALTER TABLE posts
    ADD COLUMN IF NOT EXISTS content TEXT NOT NULL DEFAULT '';

    ALTER TABLE posts
    ADD COLUMN IF NOT EXISTS image_url TEXT DEFAULT '';

    ALTER TABLE posts
    ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW();

    ALTER TABLE posts
    ADD COLUMN IF NOT EXISTS user_id INTEGER REFERENCES users(id);

    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS referral_code TEXT;

    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS referred_by INTEGER REFERENCES users(id);

    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW();

    ALTER TABLE wallet
    ADD COLUMN IF NOT EXISTS balance NUMERIC(12,2) DEFAULT 0;

    ALTER TABLE withdrawals
    ADD COLUMN IF NOT EXISTS status TEXT DEFAULT 'Pending';

    CREATE INDEX IF NOT EXISTS posts_created_idx
    ON posts(created_at DESC);

    CREATE INDEX IF NOT EXISTS transactions_user_idx
    ON transactions(user_id,id DESC);

    CREATE INDEX IF NOT EXISTS withdrawals_user_idx
    ON withdrawals(user_id,id DESC);
  `);

  console.log("Database migration completed");
}

// HOME AND HEALTH

app.get("/", (req, res) => {
  res.json({
    app: "VINOD AVJS ENTERTAINMENT",
    status: "Live",
    version: "4.0.0"
  });
});

app.get("/api/health", asyncRoute(async (req, res) => {
  await db("SELECT 1");
  res.json({
    status: "ok",
    database: "connected"
  });
}));

// REGISTRATION

app.post("/api/register", asyncRoute(async (req, res) => {
  const { name, email, password, referralCode } = req.body;

  if (
    !name || !email || !password ||
    String(password).length < 8 ||
    String(name).trim().length > 100
  ) {
    return res.status(400).json({
      error: "Valid name, email and password of at least 8 characters required"
    });
  }

  const cleanEmail = String(email).trim().toLowerCase();

  const existing = await db(
    "SELECT id FROM users WHERE email=$1",
    [cleanEmail]
  );

  if (existing.rowCount) {
    return res.status(409).json({
      error: "Email already registered"
    });
  }

  let referredBy = null;

  if (referralCode) {
    const ref = await db(
      "SELECT id FROM users WHERE referral_code=$1",
      [String(referralCode).trim().toUpperCase()]
    );
    if (ref.rowCount) referredBy = ref.rows[0].id;
  }

  const hash = await bcrypt.hash(password, 12);
  const code = crypto.randomBytes(5).toString("hex").toUpperCase();

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const result = await client.query(
      `INSERT INTO users
       (name,email,password,referral_code,referred_by)
       VALUES($1,$2,$3,$4,$5)
       RETURNING id,name,email,referral_code`,
      [String(name).trim(), cleanEmail, hash, code, referredBy]
    );

    const user = result.rows[0];

    await client.query(
      "INSERT INTO wallet(user_id,balance) VALUES($1,0)",
      [user.id]
    );

    await client.query("COMMIT");

    res.status(201).json({
      message: "Registration successful",
      token: tokenFor(user),
      user
    });

  } catch (e) {
    await client.query("ROLLBACK");
    throw e;
  } finally {
    client.release();
  }
}));

// LOGIN

app.post("/api/login", asyncRoute(async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");

  const result = await db(
    "SELECT * FROM users WHERE email=$1",
    [email]
  );

  if (!result.rowCount) {
    return res.status(401).json({ error: "Invalid login" });
  }

  const user = result.rows[0];

  if (!await bcrypt.compare(password, user.password)) {
    return res.status(401).json({ error: "Invalid login" });
  }

  res.json({
    token: tokenFor(user),
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      referral_code: user.referral_code
    }
  });
}));

// PROFILE

app.get("/api/me", auth, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT u.id,u.name,u.email,u.referral_code,
    COALESCE(w.balance,0) AS balance
    FROM users u
    LEFT JOIN wallet w ON w.user_id=u.id
    WHERE u.id=$1
  `, [req.user.id]);

  if (!r.rowCount) {
    return res.status(404).json({ error: "User not found" });
  }

  res.json(r.rows[0]);
}));

// COMMUNITY FEED

app.get("/api/posts", asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT
      p.id,
      p.content,
      p.image_url,
      p.created_at,
      u.id AS user_id,
      u.name,
      COUNT(DISTINCT l.user_id)::int AS likes
    FROM posts p
    JOIN users u ON u.id=p.user_id
    LEFT JOIN likes l ON l.post_id=p.id
    GROUP BY p.id,u.id
    ORDER BY p.created_at DESC
    LIMIT 100
  `);

  res.json(r.rows);
}));

// CREATE POST

app.post("/api/posts", auth, asyncRoute(async (req, res) => {
  const content = String(req.body.content || "").trim();
  const image = String(req.body.image_url || "").trim();

  if (!content && !image) {
    return res.status(400).json({ error: "Post content required" });
  }

  if (content.length > 5000 || image.length > 2000) {
    return res.status(400).json({ error: "Post too long" });
  }

  const r = await db(
    `INSERT INTO posts(user_id,content,image_url)
     VALUES($1,$2,$3) RETURNING *`,
    [req.user.id, content, image]
  );

  res.status(201).json(r.rows[0]);
}));

// LIKE AND UNLIKE

app.post("/api/posts/:id/like", auth, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isInteger(id) || id <= 0) {
    return res.status(400).json({ error: "Invalid post" });
  }

  const exists = await db(
    "SELECT id FROM posts WHERE id=$1",
    [id]
  );

  if (!exists.rowCount) {
    return res.status(404).json({ error: "Post not found" });
  }

  const old = await db(
    "SELECT 1 FROM likes WHERE user_id=$1 AND post_id=$2",
    [req.user.id, id]
  );

  if (old.rowCount) {
    await db(
      "DELETE FROM likes WHERE user_id=$1 AND post_id=$2",
      [req.user.id, id]
    );
    return res.json({ liked: false });
  }

  await db(
    "INSERT INTO likes(user_id,post_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
    [req.user.id, id]
  );

  res.json({ liked: true });
}));

// FOLLOW AND UNFOLLOW

app.post("/api/users/:id/follow", auth, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isInteger(id) || id <= 0 || id === req.user.id) {
    return res.status(400).json({ error: "Invalid user" });
  }

  const exists = await db(
    "SELECT id FROM users WHERE id=$1",
    [id]
  );

  if (!exists.rowCount) {
    return res.status(404).json({ error: "User not found" });
  }

  const old = await db(
    "SELECT 1 FROM follows WHERE follower_id=$1 AND following_id=$2",
    [req.user.id, id]
  );

  if (old.rowCount) {
    await db(
      "DELETE FROM follows WHERE follower_id=$1 AND following_id=$2",
      [req.user.id, id]
    );
    return res.json({ following: false });
  }

  await db(
    "INSERT INTO follows(follower_id,following_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
    [req.user.id, id]
  );

  res.json({ following: true });
}));

// WALLET AND TRANSACTIONS

app.get("/api/wallet", auth, asyncRoute(async (req, res) => {
  const [w, t] = await Promise.all([
    db("SELECT balance FROM wallet WHERE user_id=$1", [req.user.id]),
    db(`
      SELECT amount,type,description,created_at
      FROM transactions
      WHERE user_id=$1
      ORDER BY id DESC LIMIT 50
    `, [req.user.id])
  ]);

  res.json({
    balance: w.rows[0]?.balance || 0,
    transactions: t.rows
  });
}));

// WITHDRAWAL REQUEST

app.post("/api/withdraw", auth, asyncRoute(async (req, res) => {
  const amount = Number(req.body.amount);
  const method = String(req.body.method || "");
  const details = String(req.body.account_details || "").trim();

  if (!Number.isFinite(amount) || amount < 100 || amount > 100000) {
    return res.status(400).json({
      error: "Minimum withdrawal is ₹100"
    });
  }

  if (
    !["UPI", "Bank"].includes(method) ||
    details.length < 5 ||
    details.length > 500
  ) {
    return res.status(400).json({
      error: "Valid UPI or bank details required"
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const w = await client.query(
      "SELECT balance FROM wallet WHERE user_id=$1 FOR UPDATE",
      [req.user.id]
    );

    if (!w.rowCount || Number(w.rows[0].balance) < amount) {
      throw new Error("Insufficient wallet balance");
    }

    await client.query(
      "UPDATE wallet SET balance=balance-$1 WHERE user_id=$2",
      [amount, req.user.id]
    );

    const r = await client.query(
      `INSERT INTO withdrawals(user_id,amount,method,account_details)
       VALUES($1,$2,$3,$4) RETURNING id,status`,
      [req.user.id, amount, method, details]
    );

    await client.query(
      `INSERT INTO transactions
       (user_id,amount,type,description,reference)
       VALUES($1,$2,'withdrawal','Withdrawal request',$3)`,
      [req.user.id, -amount, "WD-" + r.rows[0].id]
    );

    await client.query("COMMIT");

    res.status(201).json({
      message: "Withdrawal request submitted",
      withdrawal: r.rows[0]
    });

  } catch (e) {
    await client.query("ROLLBACK");

    if (e.message === "Insufficient wallet balance") {
      return res.status(400).json({ error: e.message });
    }

    throw e;
  } finally {
    client.release();
  }
}));

// WITHDRAWAL HISTORY

app.get("/api/withdrawals", auth, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT id,amount,method,status,created_at
    FROM withdrawals
    WHERE user_id=$1
    ORDER BY id DESC
  `, [req.user.id]);

  res.json(r.rows);
}));

// ADMIN DASHBOARD

app.get("/api/admin/dashboard", auth, admin, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT
      (SELECT COUNT(*) FROM users)::int AS users,
      (SELECT COUNT(*) FROM posts)::int AS posts,
      (SELECT COALESCE(SUM(balance),0) FROM wallet) AS wallet_balance,
      (SELECT COUNT(*) FROM withdrawals WHERE status='Pending')::int
        AS pending_withdrawals
  `);

  res.json(r.rows[0]);
}));

// ADMIN: CREDIT VERIFIED EARNINGS

app.post("/api/admin/credit", auth, admin, asyncRoute(async (req, res) => {
  const userId = Number(req.body.user_id);
  const amount = Number(req.body.amount);
  const description = String(req.body.description || "Verified earning").slice(0, 200);
  const reference = String(req.body.reference || "").trim();

  if (
    !Number.isInteger(userId) ||
    !Number.isFinite(amount) ||
    amount <= 0 ||
    amount > 100000 ||
    !reference
  ) {
    return res.status(400).json({
      error: "Valid user, amount and reference required"
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const user = await client.query(
      "SELECT id FROM users WHERE id=$1",
      [userId]
    );

    if (!user.rowCount) throw new Error("User not found");

    const r = await client.query(
      `INSERT INTO transactions
       (user_id,amount,type,description,reference)
       VALUES($1,$2,'earning',$3,$4)
       ON CONFLICT(reference) DO NOTHING
       RETURNING id`,
      [userId, amount, description, reference]
    );

    if (!r.rowCount) {
      throw new Error("Duplicate earning reference");
    }

    await client.query(
      "INSERT INTO wallet(user_id,balance) VALUES($1,$2) ON CONFLICT(user_id) DO UPDATE SET balance=wallet.balance+EXCLUDED.balance",
      [userId, amount]
    );

    await client.query("COMMIT");

    res.json({ message: "Verified earning credited" });

  } catch (e) {
    await client.query("ROLLBACK");
    throw e;
  } finally {
    client.release();
  }
}));

// ADMIN: VIEW WITHDRAWALS

app.get("/api/admin/withdrawals", auth, admin, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT w.id,w.user_id,w.amount,w.method,w.status,w.created_at,
    u.name,u.email
    FROM withdrawals w
    JOIN users u ON u.id=w.user_id
    ORDER BY w.id DESC LIMIT 200
  `);

  res.json(r.rows);
}));

// ADMIN: UPDATE WITHDRAWAL

app.patch("/api/admin/withdrawals/:id", auth, admin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  const status = req.body.status;

  if (!Number.isInteger(id) || id <= 0 ||
      !["Approved", "Paid", "Rejected"].includes(status)) {
    return res.status(400).json({ error: "Invalid request" });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const r = await client.query(
      "SELECT * FROM withdrawals WHERE id=$1 FOR UPDATE",
      [id]
    );

    if (!r.rowCount) throw new Error("Withdrawal not found");

    const item = r.rows[0];

    if (item.status === "Paid" || item.status === "Rejected") {
      throw new Error("Withdrawal already closed");
    }

    if (status === "Rejected") {
      await client.query(
        `UPDATE wallet SET balance=balance+$1 WHERE user_id=$2`,
        [item.amount, item.user_id]
      );

      await client.query(
        `INSERT INTO transactions
         (user_id,amount,type,description,reference)
         VALUES($1,$2,'refund','Withdrawal rejected',$3)
         ON CONFLICT(reference) DO NOTHING`,
        [item.user_id, item.amount, "WR-" + item.id]
      );
    }

    await client.query(
      "UPDATE withdrawals SET status=$1 WHERE id=$2",
      [status, id]
    );

    await client.query("COMMIT");

    res.json({ message: "Withdrawal updated", status });

  } catch (e) {
    await client.query("ROLLBACK");
    throw e;
  } finally {
    client.release();
  }
}));

// 404

app.use((req, res) => {
  res.status(404).json({ error: "API route not found" });
});

// CENTRAL ERROR HANDLER

app.use((err, req, res, next) => {
  console.error("API error:", err);

  if (res.headersSent) return next(err);

  res.status(500).json({
    error: "Server error. Please try again."
  });
});

// START SERVER

const PORT = process.env.PORT || 10000;

async function start() {
  try {
    if (!SECRET || !process.env.DATABASE_URL) {
      throw new Error("Missing DATABASE_URL or JWT_SECRET");
    }

    await setup();

    app.listen(PORT, "0.0.0.0", () => {
      console.log("VINOD AVJS ENTERTAINMENT running on " + PORT);
    });
  } catch (err) {
    console.error("Database setup failed:", err);
    process.exit(1);
  }
}

start();
