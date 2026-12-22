
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");
const { Pool } = require("pg");
require("dotenv").config();

const app = express();
const PORT = process.env.PORT || 10000;

if (!process.env.DATABASE_URL || !process.env.JWT_SECRET) {
  console.error("Missing DATABASE_URL or JWT_SECRET");
  process.exit(1);
}

if (!process.env.ADMIN_API_KEY) {
  console.error("Missing ADMIN_API_KEY");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  connectionTimeoutMillis: 10000
});

app.use(helmet());
app.use(cors({
  origin: process.env.CORS_ORIGIN
    ? process.env.CORS_ORIGIN.split(",")
    : true
}));
app.use(express.json({ limit: "1mb" }));

app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 200
}));

const authLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 15
});

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name VARCHAR(100) NOT NULL,
      email VARCHAR(255) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS posts (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      content TEXT NOT NULL,
      image_url TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS likes (
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      PRIMARY KEY(user_id, post_id)
    );

    CREATE TABLE IF NOT EXISTS comments (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      content TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS wallet_transactions (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      amount NUMERIC(12,2) NOT NULL,
      type VARCHAR(20) NOT NULL,
      description TEXT,
      status VARCHAR(20) DEFAULT 'completed',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS withdrawals (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      amount NUMERIC(12,2) NOT NULL,
      method VARCHAR(30) NOT NULL,
      payment_details TEXT NOT NULL,
      status VARCHAR(20) DEFAULT 'pending',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS posts_created_idx
    ON posts(created_at DESC);

    CREATE INDEX IF NOT EXISTS transactions_user_idx
    ON wallet_transactions(user_id);
  `);
}

function createToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email },
    process.env.JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : null;

  if (!token) {
    return res.status(401).json({ error: "Login required" });
  }

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

app.get("/", (req, res) => {
  res.json({
    app: "VINOD AVJS ROYAL SOCIAL",
    status: "running"
  });
});

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({
      status: "ok",
      database: "connected"
    });
  } catch (error) {
    console.error("Health check:", error.message);
    res.status(503).json({
      status: "error",
      database: "disconnected"
    });
  }
});

// REGISTER
app.post("/api/auth/register", authLimit, async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (
      !name || !email || !password ||
      typeof name !== "string" ||
      typeof email !== "string" ||
      typeof password !== "string"
    ) {
      return res.status(400).json({
        error: "Name, email and password are required"
      });
    }

    const cleanEmail = email.trim().toLowerCase();

    if (!validEmail(cleanEmail)) {
      return res.status(400).json({ error: "Invalid email" });
    }

    if (password.length < 8 || password.length > 72) {
      return res.status(400).json({
        error: "Password must be 8 to 72 characters"
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users(name,email,password_hash)
       VALUES($1,$2,$3)
       RETURNING id,name,email,created_at`,
      [name.trim(), cleanEmail, passwordHash]
    );

    const user = result.rows[0];

    res.status(201).json({
      message: "Registration successful",
      token: createToken(user),
      user
    });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "Email already registered"
      });
    }

    console.error("Register error:", error.message);
    res.status(500).json({ error: "Registration failed" });
  }
});

// LOGIN
app.post("/api/auth/login", authLimit, async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        error: "Email and password required"
      });
    }

    const result = await pool.query(
      "SELECT * FROM users WHERE email=$1",
      [String(email).trim().toLowerCase()]
    );

    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({
        error: "Invalid email or password"
      });
    }

    res.json({
      message: "Login successful",
      token: createToken(user),
      user: {
        id: user.id,
        name: user.name,
        email: user.email
      }
    });
  } catch (error) {
    console.error("Login error:", error.message);
    res.status(500).json({ error: "Login failed" });
  }
});

// MY PROFILE
app.get("/api/users/me", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id,name,email,created_at FROM users WHERE id=$1",
      [req.user.id]
    );

    if (!result.rows.length) {
      return res.status(404).json({ error: "User not found" });
    }

    res.json({ user: result.rows[0] });
  } catch {
    res.status(500).json({ error: "Profile unavailable" });
  }
});

// CREATE POST
app.post("/api/posts", requireAuth, async (req, res) => {
  try {
    const { content, image_url } = req.body;

    if (!content || typeof content !== "string" || content.length > 5000) {
      return res.status(400).json({ error: "Invalid post content" });
    }

    const result = await pool.query(
      `INSERT INTO posts(user_id,content,image_url)
       VALUES($1,$2,$3) RETURNING *`,
      [req.user.id, content.trim(), image_url || null]
    );

    res.status(201).json({
      message: "Post created",
      post: result.rows[0]
    });
  } catch (error) {
    console.error("Post error:", error.message);
    res.status(500).json({ error: "Post creation failed" });
  }
});

// FEED
app.get("/api/posts", async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT p.id,p.content,p.image_url,p.created_at,
        u.id AS user_id,u.name,
        (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) AS likes,
        (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) AS comments
      FROM posts p
      JOIN users u ON u.id=p.user_id
      ORDER BY p.created_at DESC
      LIMIT 50
    `);

    res.json({ posts: result.rows });
  } catch {
    res.status(500).json({ error: "Feed unavailable" });
  }
});

// LIKE / UNLIKE
app.post("/api/posts/:id/like", requireAuth, async (req, res) => {
  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const post = await client.query(
      "SELECT id FROM posts WHERE id=$1",
      [req.params.id]
    );

    if (!post.rows.length) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "Post not found" });
    }

    const existing = await client.query(
      "SELECT 1 FROM likes WHERE user_id=$1 AND post_id=$2",
      [req.user.id, req.params.id]
    );

    let liked;

    if (existing.rows.length) {
      await client.query(
        "DELETE FROM likes WHERE user_id=$1 AND post_id=$2",
        [req.user.id, req.params.id]
      );
      liked = false;
    } else {
      await client.query(
        "INSERT INTO likes(user_id,post_id) VALUES($1,$2)",
        [req.user.id, req.params.id]
      );
      liked = true;
    }

    await client.query("COMMIT");
    res.json({ liked });
  } catch (error) {
    await client.query("ROLLBACK");
    res.status(500).json({ error: "Like failed" });
  } finally {
    client.release();
  }
});

// COMMENT
app.post("/api/posts/:id/comments", requireAuth, async (req, res) => {
  try {
    const { content } = req.body;

    if (!content || typeof content !== "string" || content.length > 2000) {
      return res.status(400).json({ error: "Invalid comment" });
    }

    const result = await pool.query(
      `INSERT INTO comments(user_id,post_id,content)
       SELECT $1,id,$3 FROM posts WHERE id=$2
       RETURNING *`,
      [req.user.id, req.params.id, content.trim()]
    );

    if (!result.rows.length) {
      return res.status(404).json({ error: "Post not found" });
    }

    res.status(201).json({ comment: result.rows[0] });
  } catch {
    res.status(500).json({ error: "Comment failed" });
  }
});

// WALLET BALANCE
app.get("/api/wallet", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT COALESCE(SUM(
        CASE
          WHEN type='credit' AND status='completed' THEN amount
          WHEN type='debit' AND status='completed' THEN -amount
          ELSE 0
        END
      ),0) AS balance
      FROM wallet_transactions WHERE user_id=$1`,
      [req.user.id]
    );

    const history = await pool.query(
      `SELECT id,amount,type,description,status,created_at
       FROM wallet_transactions WHERE user_id=$1
       ORDER BY created_at DESC LIMIT 50`,
      [req.user.id]
    );

    res.json({
      balance: Number(result.rows[0].balance),
      transactions: history.rows
    });
  } catch {
    res.status(500).json({ error: "Wallet unavailable" });
  }
});

// WITHDRAWAL REQUEST
app.post("/api/withdrawals", requireAuth, async (req, res) => {
  const client = await pool.connect();

  try {
    const { amount, method, payment_details } = req.body;
    const value = Number(amount);

    if (
      !Number.isFinite(value) ||
      value < 100 ||
      !["UPI", "BANK"].includes(method) ||
      typeof payment_details !== "string" ||
      payment_details.trim().length < 4 ||
      payment_details.length > 500
    ) {
      return res.status(400).json({
        error: "Minimum withdrawal ₹100. Select UPI or BANK and enter valid details."
      });
    }

    await client.query("BEGIN");

    const balanceResult = await client.query(
      `SELECT COALESCE(SUM(
        CASE
          WHEN type='credit' AND status='completed' THEN amount
          WHEN type='debit' AND status='completed' THEN -amount
          ELSE 0
        END
      ),0) AS balance
      FROM wallet_transactions WHERE user_id=$1`,
      [req.user.id]
    );

    const balance = Number(balanceResult.rows[0].balance);

    if (balance < value) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "Insufficient wallet balance" });
    }

    const pending = await client.query(
      `SELECT COALESCE(SUM(amount),0) AS total
       FROM withdrawals WHERE user_id=$1 AND status='pending'`,
      [req.user.id]
    );

    if (balance - Number(pending.rows[0].total) < value) {
      await client.query("ROLLBACK");
      return res.status(400).json({
        error: "Insufficient available balance"
      });
    }

    const result = await client.query(
      `INSERT INTO withdrawals(user_id,amount,method,payment_details)
       VALUES($1,$2,$3,$4) RETURNING id,amount,method,status,created_at`,
      [req.user.id, value, method, payment_details.trim()]
    );

    await client.query("COMMIT");

    res.status(201).json({
      message: "Withdrawal request submitted for review",
      withdrawal: result.rows[0]
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Withdrawal error:", error.message);
    res.status(500).json({ error: "Withdrawal request failed" });
  } finally {
    client.release();
  }
});

// MY WITHDRAWALS
app.get("/api/withdrawals", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id,amount,method,status,created_at
       FROM withdrawals WHERE user_id=$1
       ORDER BY created_at DESC`,
      [req.user.id]
    );

    res.json({ withdrawals: result.rows });
  } catch {
    res.status(500).json({ error: "Could not load withdrawals" });
  }
});

// ADMIN DASHBOARD
app.get("/api/admin/dashboard", async (req, res) => {
  try {
    if (
      req.headers["x-admin-key"] !== process.env.ADMIN_API_KEY
    ) {
      return res.status(403).json({ error: "Access denied" });
    }

    const users = await pool.query(
      "SELECT COUNT(*) AS total_users FROM users"
    );

    const posts = await pool.query(
      "SELECT COUNT(*) AS total_posts FROM posts"
    );

    const withdrawals = await pool.query(
      `SELECT status,COUNT(*) AS count,
       COALESCE(SUM(amount),0) AS amount
       FROM withdrawals GROUP BY status`
    );

    res.json({
      users: Number(users.rows[0].total_users),
      posts: Number(posts.rows[0].total_posts),
      withdrawals: withdrawals.rows
    });
  } catch {
    res.status(500).json({ error: "Dashboard unavailable" });
  }
});

// START SERVER
async function start() {
  try {
    await pool.query("SELECT 1");
    await initializeDatabase();

    app.listen(PORT, "0.0.0.0", () => {
      console.log(`ROYAL SOCIAL API running on port ${PORT}`);
    });
  } catch (error) {
    console.error("Server startup failed:", error);
    process.exit(1);
  }
}

start();
