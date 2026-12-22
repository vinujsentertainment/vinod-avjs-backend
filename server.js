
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

app.use(helmet());
app.use(cors());
app.use(express.json({ limit: "1mb" }));

app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 200
}));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL?.includes("localhost")
    ? false
    : { rejectUnauthorized: false }
});

const SECRET = process.env.JWT_SECRET;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").toLowerCase();

if (!SECRET || !process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL and JWT_SECRET are required");
}

const money = n => Math.round(Number(n) * 100) / 100;

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name VARCHAR(80) NOT NULL,
      email VARCHAR(180) UNIQUE NOT NULL,
      password TEXT NOT NULL,
      role VARCHAR(20) DEFAULT 'user',
      referral_code VARCHAR(20) UNIQUE NOT NULL,
      referred_by INTEGER REFERENCES users(id),
      upi_id VARCHAR(100),
      bank_details TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS wallets (
      user_id INTEGER PRIMARY KEY REFERENCES users(id),
      balance NUMERIC(12,2) NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS ledger (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      amount NUMERIC(12,2) NOT NULL,
      type VARCHAR(30) NOT NULL,
      description TEXT,
      reference VARCHAR(100) UNIQUE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS posts (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      content TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS withdrawals (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      amount NUMERIC(12,2) NOT NULL,
      method VARCHAR(20) NOT NULL,
      payment_details TEXT NOT NULL,
      status VARCHAR(20) DEFAULT 'pending',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
}

function tokenFor(user) {
  return jwt.sign(
    { id: user.id, role: user.role },
    SECRET,
    { expiresIn: "7d" }
  );
}

async function auth(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ")
      ? header.slice(7)
      : "";

    if (!token) {
      return res.status(401).json({ error: "Login required" });
    }

    req.user = jwt.verify(token, SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Invalid or expired token" });
  }
}

function adminOnly(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "Admin access required" });
  }
  next();
}

app.get("/", (req, res) => {
  res.json({
    app: "VINOD AVJS ROYAL SOCIAL",
    status: "LIVE",
    version: "2.0.0"
  });
});

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "ok", database: "connected" });
  } catch {
    res.status(503).json({ status: "database_error" });
  }
});

// REGISTER
app.post("/api/register", async (req, res) => {
  try {
    const { name, email, password, referralCode } = req.body;

    if (!name || !email || !password ||
        String(name).length > 80 ||
        String(password).length < 8) {
      return res.status(400).json({
        error: "Name, email and password (8+ characters) required"
      });
    }

    const cleanEmail = String(email).trim().toLowerCase();

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return res.status(400).json({ error: "Invalid email" });
    }

    const hash = await bcrypt.hash(password, 12);
    const code = crypto.randomBytes(5).toString("hex").toUpperCase();

    let referrer = null;

    if (referralCode) {
      const r = await pool.query(
        "SELECT id FROM users WHERE referral_code=$1",
        [String(referralCode).trim().toUpperCase()]
      );
      if (r.rowCount) referrer = r.rows[0].id;
    }

    const client = await pool.connect();

    try {
      await client.query("BEGIN");

      const result = await client.query(
        `INSERT INTO users
        (name,email,password,role,referral_code,referred_by)
        VALUES ($1,$2,$3,$4,$5,$6)
        RETURNING id,name,email,role,referral_code`,
        [
          String(name).trim(),
          cleanEmail,
          hash,
          cleanEmail === ADMIN_EMAIL && ADMIN_EMAIL
            ? "admin" : "user",
          code,
          referrer
        ]
      );

      const user = result.rows[0];

      await client.query(
        "INSERT INTO wallets(user_id,balance) VALUES($1,0)",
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
      if (e.code === "23505") {
        return res.status(409).json({ error: "Email already registered" });
      }
      throw e;
    } finally {
      client.release();
    }
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Registration failed" });
  }
});

// LOGIN
app.post("/api/login", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = req.body.password || "";

    const result = await pool.query(
      "SELECT * FROM users WHERE email=$1",
      [email]
    );

    if (!result.rowCount ||
        !(await bcrypt.compare(password, result.rows[0].password))) {
      return res.status(401).json({ error: "Wrong email or password" });
    }

    const u = result.rows[0];
    const user = {
      id: u.id,
      name: u.name,
      email: u.email,
      role: u.role,
      referral_code: u.referral_code
    };

    res.json({ token: tokenFor(user), user });
  } catch (e) {
    res.status(500).json({ error: "Login failed" });
  }
});

// PROFILE
app.get("/api/me", auth, async (req, res) => {
  const r = await pool.query(
    `SELECT id,name,email,role,referral_code,upi_id,
    created_at FROM users WHERE id=$1`,
    [req.user.id]
  );
  if (!r.rowCount) return res.status(404).json({ error: "User not found" });
  res.json(r.rows[0]);
});

// SAVE PAYMENT DETAILS
app.post("/api/payment-details", auth, async (req, res) => {
  const { upiId, bankDetails } = req.body;

  if (upiId && String(upiId).length > 100) {
    return res.status(400).json({ error: "UPI ID too long" });
  }

  if (bankDetails && String(bankDetails).length > 500) {
    return res.status(400).json({ error: "Bank details too long" });
  }

  await pool.query(
    "UPDATE users SET upi_id=$1, bank_details=$2 WHERE id=$3",
    [upiId || null, bankDetails || null, req.user.id]
  );

  res.json({ message: "Payment details saved" });
});

// CREATE POST
app.post("/api/posts", auth, async (req, res) => {
  const content = String(req.body.content || "").trim();

  if (!content || content.length > 3000) {
    return res.status(400).json({ error: "Post must be 1-3000 characters" });
  }

  const r = await pool.query(
    `INSERT INTO posts(user_id,content)
     VALUES($1,$2)
     RETURNING id,content,created_at`,
    [req.user.id, content]
  );

  res.status(201).json(r.rows[0]);
});

// FEED
app.get("/api/posts", async (req, res) => {
  const r = await pool.query(`
    SELECT p.id,p.content,p.created_at,u.name,u.id AS user_id
    FROM posts p
    JOIN users u ON u.id=p.user_id
    ORDER BY p.created_at DESC
    LIMIT 100
  `);
  res.json(r.rows);
});

// WALLET
app.get("/api/wallet", auth, async (req, res) => {
  const w = await pool.query(
    "SELECT balance FROM wallets WHERE user_id=$1",
    [req.user.id]
  );

  const history = await pool.query(
    `SELECT amount,type,description,created_at
     FROM ledger WHERE user_id=$1
     ORDER BY id DESC LIMIT 50`,
    [req.user.id]
  );

  res.json({
    balance: w.rows[0]?.balance || 0,
    history: history.rows
  });
});

// REQUEST WITHDRAWAL
app.post("/api/withdraw", auth, async (req, res) => {
  const amount = money(req.body.amount);
  const method = req.body.method;
  const details = String(req.body.details || "").trim();

  if (!Number.isFinite(amount) || amount < 100 || amount > 100000) {
    return res.status(400).json({
      error: "Minimum withdrawal is ₹100"
    });
  }

  if (!["upi", "bank"].includes(method) ||
      !details || details.length > 500) {
    return res.status(400).json({
      error: "Valid UPI or bank details required"
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const w = await client.query(
      "SELECT balance FROM wallets WHERE user_id=$1 FOR UPDATE",
      [req.user.id]
    );

    if (!w.rowCount || Number(w.rows[0].balance) < amount) {
      throw new Error("Insufficient wallet balance");
    }

    await client.query(
      "UPDATE wallets SET balance=balance-$1 WHERE user_id=$2",
      [amount, req.user.id]
    );

    const r = await client.query(
      `INSERT INTO withdrawals
       (user_id,amount,method,payment_details)
       VALUES($1,$2,$3,$4) RETURNING id,status`,
      [req.user.id, amount, method, details]
    );

    await client.query(
      `INSERT INTO ledger(user_id,amount,type,description,reference)
       VALUES($1,$2,'withdrawal_hold','Withdrawal requested',$3)`,
      [req.user.id, -amount, "WD-" + r.rows[0].id]
    );

    await client.query("COMMIT");
    res.status(201).json({
      message: "Withdrawal request submitted",
      withdrawal: r.rows[0]
    });
  } catch (e) {
    await client.query("ROLLBACK");
    res.status(400).json({ error: e.message });
  } finally {
    client.release();
  }
});

// USER WITHDRAWAL HISTORY
app.get("/api/withdrawals", auth, async (req, res) => {
  const r = await pool.query(
    `SELECT id,amount,method,status,created_at
     FROM withdrawals WHERE user_id=$1 ORDER BY id DESC`,
    [req.user.id]
  );
  res.json(r.rows);
});

// ADMIN DASHBOARD
app.get("/api/admin/summary", auth, adminOnly, async (req, res) => {
  const [users, posts, wallets, pending] = await Promise.all([
    pool.query("SELECT COUNT(*) FROM users"),
    pool.query("SELECT COUNT(*) FROM posts"),
    pool.query("SELECT COALESCE(SUM(balance),0) AS total FROM wallets"),
    pool.query("SELECT COUNT(*) FROM withdrawals WHERE status='pending'")
  ]);

  res.json({
    users: Number(users.rows[0].count),
    posts: Number(posts.rows[0].count),
    walletLiability: wallets.rows[0].total,
    pendingWithdrawals: Number(pending.rows[0].count)
  });
});

// ADMIN: VIEW WITHDRAWAL REQUESTS
app.get("/api/admin/withdrawals", auth, adminOnly, async (req, res) => {
  const r = await pool.query(`
    SELECT w.id,w.user_id,u.name,u.email,w.amount,
    w.method,w.payment_details,w.status,w.created_at
    FROM withdrawals w JOIN users u ON u.id=w.user_id
    ORDER BY w.id DESC LIMIT 200
  `);
  res.json(r.rows);
});

// ADMIN: APPROVE / MARK PAID / REJECT
app.post("/api/admin/withdrawals/:id/status", auth, adminOnly,
async (req, res) => {
  const { status } = req.body;

  if (!["approved", "paid", "rejected"].includes(status)) {
    return res.status(400).json({ error: "Invalid status" });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const r = await client.query(
      "SELECT * FROM withdrawals WHERE id=$1 FOR UPDATE",
      [req.params.id]
    );

    if (!r.rowCount) throw new Error("Withdrawal not found");

    const w = r.rows[0];

    if (w.status !== "pending" && status !== "paid") {
      throw new Error("Request already processed");
    }

    if (w.status === "paid" || w.status === "rejected") {
      throw new Error("Request already closed");
    }

    if (status === "rejected") {
      await client.query(
        "UPDATE wallets SET balance=balance+$1 WHERE user_id=$2",
        [w.amount, w.user_id]
      );

      await client.query(
        `INSERT INTO ledger(user_id,amount,type,description,reference)
         VALUES($1,$2,'refund','Withdrawal rejected and refunded',$3)`,
        [w.user_id, w.amount, "RF-" + w.id]
      );
    }

    await client.query(
      "UPDATE withdrawals SET status=$1 WHERE id=$2",
      [status, w.id]
    );

    await client.query("COMMIT");
    res.json({ message: "Withdrawal status updated", status });
  } catch (e) {
    await client.query("ROLLBACK");
    res.status(400).json({ error: e.message });
  } finally {
    client.release();
  }
});

// ADMIN: VERIFIED EARNING CREDIT
app.post("/api/admin/credit", auth, adminOnly, async (req, res) => {
  const userId = Number(req.body.userId);
  const amount = money(req.body.amount);
  const description = String(req.body.description || "").trim();
  const reference = String(req.body.reference || "").trim();

  if (!Number.isInteger(userId) || userId <= 0 ||
      !Number.isFinite(amount) || amount <= 0 ||
      amount > 100000 || !description ||
      !reference || reference.length > 100) {
    return res.status(400).json({ error: "Invalid credit details" });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const existing = await client.query(
      "SELECT id FROM ledger WHERE reference=$1",
      [reference]
    );

    if (existing.rowCount) throw new Error("Duplicate reference");

    const w = await client.query(
      "SELECT user_id FROM wallets WHERE user_id=$1 FOR UPDATE",
      [userId]
    );

    if (!w.rowCount) throw new Error("User not found");

    await client.query(
      "UPDATE wallets SET balance=balance+$1 WHERE user_id=$2",
      [amount, userId]
    );

    await client.query(
      `INSERT INTO ledger(user_id,amount,type,description,reference)
       VALUES($1,$2,'earning',$3,$4)`,
      [userId, amount, description, reference]
    );

    await client.query("COMMIT");
    res.json({ message: "Verified earning credited" });
  } catch (e) {
    await client.query("ROLLBACK");
    res.status(400).json({ error: e.message });
  } finally {
    client.release();
  }
});

const PORT = process.env.PORT || 10000;

initDB().then(() => {
  app.listen(PORT, () => {
    console.log("ROYAL SOCIAL running on port " + PORT);
  });
}).catch(err => {
  console.error("Database initialization failed:", err);
  process.exit(1);
});
