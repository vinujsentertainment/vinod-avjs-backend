
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();

app.use(cors());
app.use(express.json({ limit: "5mb" }));

const PORT = process.env.PORT || 10000;
const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").toLowerCase();

if (!JWT_SECRET || !process.env.DATABASE_URL) {
  console.error("DATABASE_URL and JWT_SECRET are required");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes("localhost")
    ? false
    : { rejectUnauthorized: false }
});

const db = (sql, params = []) => pool.query(sql, params);

async function initializeDatabase() {
  await db(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name VARCHAR(100) NOT NULL,
      email VARCHAR(255) UNIQUE NOT NULL,
      password TEXT NOT NULL,
      referral_code VARCHAR(30) UNIQUE NOT NULL,
      referred_by INTEGER REFERENCES users(id),
      role VARCHAR(20) DEFAULT 'user',
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS posts (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      caption TEXT,
      media_url TEXT,
      media_type VARCHAR(20) DEFAULT 'image',
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS likes (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      UNIQUE(user_id, post_id)
    );

    CREATE TABLE IF NOT EXISTS comments (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      comment TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS follows (
      follower_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      following_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMP DEFAULT NOW(),
      PRIMARY KEY(follower_id, following_id),
      CHECK(follower_id <> following_id)
    );

    CREATE TABLE IF NOT EXISTS wallet (
      user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      balance NUMERIC(12,2) DEFAULT 0 CHECK(balance >= 0)
    );

    CREATE TABLE IF NOT EXISTS transactions (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      amount NUMERIC(12,2) NOT NULL CHECK(amount > 0),
      type VARCHAR(30) NOT NULL,
      status VARCHAR(30) DEFAULT 'pending',
      reference VARCHAR(150) UNIQUE NOT NULL,
      description TEXT,
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS withdrawals (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      amount NUMERIC(12,2) NOT NULL CHECK(amount >= 100),
      method VARCHAR(30) NOT NULL,
      payment_details JSONB NOT NULL,
      status VARCHAR(30) DEFAULT 'pending',
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS subscriptions (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      creator_id INTEGER REFERENCES users(id),
      amount NUMERIC(12,2) NOT NULL,
      status VARCHAR(30) DEFAULT 'pending',
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS gifts (
      id SERIAL PRIMARY KEY,
      sender_id INTEGER REFERENCES users(id),
      creator_id INTEGER REFERENCES users(id),
      amount NUMERIC(12,2) NOT NULL,
      status VARCHAR(30) DEFAULT 'pending',
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  console.log("Database tables ready");
}

function tokenFor(user) {
  return jwt.sign(
    { id: user.id, role: user.role },
    JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : null;

  if (!token) {
    return res.status(401).json({ success: false, message: "Login required" });
  }

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ success: false, message: "Invalid or expired token" });
  }
}

function adminOnly(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({ success: false, message: "Admin access required" });
  }
  next();
}

function errorHandler(res, error) {
  console.error(error);
  return res.status(500).json({
    success: false,
    message: "Server error",
    error: process.env.NODE_ENV === "production" ? undefined : error.message
  });
}

// HOME AND HEALTH

app.get("/", (req, res) => {
  res.json({
    success: true,
    app: "VINOD AVJS ROYAL SOCIAL",
    message: "Backend is running successfully",
    status: "LIVE",
    health: "/health"
  });
});

app.get("/health", async (req, res) => {
  try {
    await db("SELECT 1");
    res.json({ success: true, status: "healthy", database: "connected" });
  } catch {
    res.status(503).json({ success: false, status: "unhealthy" });
  }
});

// REGISTER

app.post("/api/auth/register", async (req, res) => {
  try {
    const { name, email, password, referralCode } = req.body;

    if (!name || !email || !password || password.length < 8) {
      return res.status(400).json({
        success: false,
        message: "Name, valid email and password of at least 8 characters required"
      });
    }

    const normalizedEmail = email.trim().toLowerCase();
    const existing = await db("SELECT id FROM users WHERE email=$1", [normalizedEmail]);

    if (existing.rows.length) {
      return res.status(409).json({ success: false, message: "Email already registered" });
    }

    let referrer = null;
    if (referralCode) {
      const result = await db(
        "SELECT id FROM users WHERE referral_code=$1",
        [referralCode.trim()]
      );
      if (!result.rows.length) {
        return res.status(400).json({ success: false, message: "Invalid referral code" });
      }
      referrer = result.rows[0].id;
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const code = "ROYAL" + require("crypto").randomBytes(5).toString("hex").toUpperCase();

    const role = ADMIN_EMAIL && normalizedEmail === ADMIN_EMAIL ? "admin" : "user";

    const result = await db(
      `INSERT INTO users(name,email,password,referral_code,referred_by,role)
       VALUES($1,$2,$3,$4,$5,$6)
       RETURNING id,name,email,referral_code,role`,
      [name.trim(), normalizedEmail, passwordHash, code, referrer, role]
    );

    const user = result.rows[0];

    await db(
      "INSERT INTO wallet(user_id,balance) VALUES($1,0)",
      [user.id]
    );

    res.status(201).json({
      success: true,
      message: "Registration successful",
      token: tokenFor(user),
      user
    });
  } catch (error) {
    errorHandler(res, error);
  }
});

// LOGIN

app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ success: false, message: "Email and password required" });
    }

    const result = await db(
      "SELECT * FROM users WHERE email=$1",
      [email.trim().toLowerCase()]
    );

    if (!result.rows.length ||
        !(await bcrypt.compare(password, result.rows[0].password))) {
      return res.status(401).json({ success: false, message: "Incorrect email or password" });
    }

    const user = result.rows[0];

    res.json({
      success: true,
      message: "Login successful",
      token: tokenFor(user),
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        referral_code: user.referral_code,
        role: user.role
      }
    });
  } catch (error) {
    errorHandler(res, error);
  }
});

// CURRENT USER

app.get("/api/auth/me", auth, async (req, res) => {
  try {
    const result = await db(
      `SELECT id,name,email,referral_code,role,created_at
       FROM users WHERE id=$1`,
      [req.user.id]
    );

    if (!result.rows.length) {
      return res.status(404).json({ success: false, message: "User not found" });
    }

    res.json({ success: true, user: result.rows[0] });
  } catch (error) {
    errorHandler(res, error);
  }
});

// CREATE POST

app.post("/api/posts", auth, async (req, res) => {
  try {
    const { caption, mediaUrl, mediaType } = req.body;

    if (!caption && !mediaUrl) {
      return res.status(400).json({ success: false, message: "Post content required" });
    }

    const result = await db(
      `INSERT INTO posts(user_id,caption,media_url,media_type)
       VALUES($1,$2,$3,$4) RETURNING *`,
      [req.user.id, caption || "", mediaUrl || null, mediaType || "image"]
    );

    res.status(201).json({ success: true, post: result.rows[0] });
  } catch (error) {
    errorHandler(res, error);
  }
});

// FEED

app.get("/api/posts", async (req, res) => {
  try {
    const result = await db(`
      SELECT p.id,p.caption,p.media_url,p.media_type,p.created_at,
        u.id AS user_id,u.name,
        (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) AS likes,
        (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) AS comments
      FROM posts p JOIN users u ON u.id=p.user_id
      ORDER BY p.created_at DESC LIMIT 100
    `);

    res.json({ success: true, posts: result.rows });
  } catch (error) {
    errorHandler(res, error);
  }
});

// LIKE / UNLIKE

app.post("/api/posts/:id/like", auth, async (req, res) => {
  try {
    const postId = Number(req.params.id);
    if (!Number.isInteger(postId) || postId < 1) {
      return res.status(400).json({ success: false, message: "Invalid post ID" });
    }

    const exists = await db("SELECT id FROM posts WHERE id=$1", [postId]);
    if (!exists.rows.length) {
      return res.status(404).json({ success: false, message: "Post not found" });
    }

    const liked = await db(
      "SELECT 1 FROM likes WHERE user_id=$1 AND post_id=$2",
      [req.user.id, postId]
    );

    if (liked.rows.length) {
      await db("DELETE FROM likes WHERE user_id=$1 AND post_id=$2", [req.user.id, postId]);
      return res.json({ success: true, liked: false });
    }

    await db(
      "INSERT INTO likes(user_id,post_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
      [req.user.id, postId]
    );

    res.json({ success: true, liked: true });
  } catch (error) {
    errorHandler(res, error);
  }
});

// COMMENTS

app.post("/api/posts/:id/comments", auth, async (req, res) => {
  try {
    const comment = String(req.body.comment || "").trim();
    const postId = Number(req.params.id);

    if (!comment || comment.length > 2000) {
      return res.status(400).json({ success: false, message: "Valid comment required" });
    }

    const result = await db(
      `INSERT INTO comments(user_id,post_id,comment)
       SELECT $1,p.id,$3 FROM posts p WHERE p.id=$2
       RETURNING *`,
      [req.user.id, postId, comment]
    );

    if (!result.rows.length) {
      return res.status(404).json({ success: false, message: "Post not found" });
    }

    res.status(201).json({ success: true, comment: result.rows[0] });
  } catch (error) {
    errorHandler(res, error);
  }
});

app.get("/api/posts/:id/comments", async (req, res) => {
  try {
    const result = await db(
      `SELECT c.id,c.comment,c.created_at,u.id AS user_id,u.name
       FROM comments c JOIN users u ON u.id=c.user_id
       WHERE c.post_id=$1 ORDER BY c.created_at DESC`,
      [Number(req.params.id)]
    );
    res.json({ success: true, comments: result.rows });
  } catch (error) {
    errorHandler(res, error);
  }
});

// FOLLOW / UNFOLLOW

app.post("/api/users/:id/follow", auth, async (req, res) => {
  try {
    const target = Number(req.params.id);

    if (!Number.isInteger(target) || target === req.user.id) {
      return res.status(400).json({ success: false, message: "Invalid user ID" });
    }

    const user = await db("SELECT id FROM users WHERE id=$1", [target]);
    if (!user.rows.length) {
      return res.status(404).json({ success: false, message: "User not found" });
    }

    const existing = await db(
      "SELECT 1 FROM follows WHERE follower_id=$1 AND following_id=$2",
      [req.user.id, target]
    );

    if (existing.rows.length) {
      await db("DELETE FROM follows WHERE follower_id=$1 AND following_id=$2", [req.user.id, target]);
      return res.json({ success: true, following: false });
    }

    await db(
      "INSERT INTO follows(follower_id,following_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
      [req.user.id, target]
    );

    res.json({ success: true, following: true });
  } catch (error) {
    errorHandler(res, error);
  }
});

// PROFILE

app.get("/api/users/:id", async (req, res) => {
  try {
    const id = Number(req.params.id);
    const result = await db(
      `SELECT u.id,u.name,u.created_at,
       (SELECT COUNT(*) FROM posts WHERE user_id=u.id) AS posts,
       (SELECT COUNT(*) FROM follows WHERE following_id=u.id) AS followers,
       (SELECT COUNT(*) FROM follows WHERE follower_id=u.id) AS following
       FROM users u WHERE u.id=$1`,
      [id]
    );

    if (!result.rows.length) {
      return res.status(404).json({ success: false, message: "User not found" });
    }

    res.json({ success: true, profile: result.rows[0] });
  } catch (error) {
    errorHandler(res, error);
  }
});

// WALLET

app.get("/api/wallet", auth, async (req, res) => {
  try {
    const result = await db(
      "SELECT balance FROM wallet WHERE user_id=$1",
      [req.user.id]
    );

    const transactions = await db(
      `SELECT amount,type,status,reference,description,created_at
       FROM transactions WHERE user_id=$1
       ORDER BY created_at DESC LIMIT 50`,
      [req.user.id]
    );

    res.json({
      success: true,
      balance: result.rows[0]?.balance || "0.00",
      transactions: transactions.rows
    });
  } catch (error) {
    errorHandler(res, error);
  }
});

// REFERRAL INFO

app.get("/api/referrals", auth, async (req, res) => {
  try {
    const result = await db(
      `SELECT referral_code,
       (SELECT COUNT(*) FROM users WHERE referred_by=$1) AS total_referrals
       FROM users WHERE id=$1`,
      [req.user.id]
    );

    res.json({ success: true, referral: result.rows[0] });
  } catch (error) {
    errorHandler(res, error);
  }
});

// WITHDRAWAL REQUEST - MINIMUM ₹100

app.post("/api/withdrawals", auth, async (req, res) => {
  const client = await pool.connect();

  try {
    const { amount, method, paymentDetails } = req.body;
    const value = Number(amount);

    if (!Number.isFinite(value) || value < 100) {
      return res.status(400).json({ success: false, message: "Minimum withdrawal is ₹100" });
    }

    if (!["upi", "bank"].includes(method) || !paymentDetails ||
        typeof paymentDetails !== "object" || Array.isArray(paymentDetails)) {
      return res.status(400).json({ success: false, message: "Valid UPI or bank details required" });
    }

    await client.query("BEGIN");

    const walletResult = await client.query(
      "SELECT balance FROM wallet WHERE user_id=$1 FOR UPDATE",
      [req.user.id]
    );

    if (!walletResult.rows.length ||
        Number(walletResult.rows[0].balance) < value) {
      await client.query("ROLLBACK");
      return res.status(400).json({ success: false, message: "Insufficient wallet balance" });
    }

    await client.query(
      "UPDATE wallet SET balance=balance-$1 WHERE user_id=$2",
      [value, req.user.id]
    );

    const withdrawal = await client.query(
      `INSERT INTO withdrawals(user_id,amount,method,payment_details)
       VALUES($1,$2,$3,$4) RETURNING id,status,amount,method,created_at`,
      [req.user.id, value, method, JSON.stringify(paymentDetails)]
    );

    await client.query(
      `INSERT INTO transactions(user_id,amount,type,status,reference,description)
       VALUES($1,$2,'withdrawal','pending',$3,'Withdrawal request')`,
      [req.user.id, value, "WD-" + withdrawal.rows[0].id]
    );

    await client.query("COMMIT");

    res.status(201).json({
      success: true,
      message: "Withdrawal request submitted for review",
      withdrawal: withdrawal.rows[0]
    });
  } catch (error) {
    await client.query("ROLLBACK");
    errorHandler(res, error);
  } finally {
    client.release();
  }
});

// USER WITHDRAWAL HISTORY

app.get("/api/withdrawals", auth, async (req, res) => {
  try {
    const result = await db(
      `SELECT id,amount,method,status,created_at
       FROM withdrawals WHERE user_id=$1 ORDER BY created_at DESC`,
      [req.user.id]
    );

    res.json({ success: true, withdrawals: result.rows });
  } catch (error) {
    errorHandler(res, error);
  }
});

// ADMIN DASHBOARD

app.get("/api/admin/dashboard", auth, adminOnly, async (req, res) => {
  try {
    const result = await db(`
      SELECT
       (SELECT COUNT(*) FROM users) AS total_users,
       (SELECT COUNT(*) FROM posts) AS total_posts,
       (SELECT COUNT(*) FROM withdrawals WHERE status='pending') AS pending_withdrawals,
       (SELECT COALESCE(SUM(amount),0) FROM transactions
         WHERE type='earning' AND status='approved') AS approved_earnings
    `);

    res.json({ success: true, dashboard: result.rows[0] });
  } catch (error) {
    errorHandler(res, error);
  }
});

// ADMIN: REVIEW WITHDRAWAL

app.patch("/api/admin/withdrawals/:id", auth, adminOnly, async (req, res) => {
  const client = await pool.connect();

  try {
    const { status } = req.body;

    if (!["approved", "paid", "rejected"].includes(status)) {
      return res.status(400).json({ success: false, message: "Invalid status" });
    }

    await client.query("BEGIN");

    const result = await client.query(
      "SELECT * FROM withdrawals WHERE id=$1 FOR UPDATE",
      [Number(req.params.id)]
    );

    if (!result.rows.length || result.rows[0].status !== "pending") {
      await client.query("ROLLBACK");
      return res.status(404).json({ success: false, message: "Pending withdrawal not found" });
    }

    const item = result.rows[0];

    if (status === "rejected") {
      await client.query(
        "UPDATE wallet SET balance=balance+$1 WHERE user_id=$2",
        [item.amount, item.user_id]
      );
      await client.query(
        "UPDATE transactions SET status='rejected' WHERE reference=$1",
        ["WD-" + item.id]
      );
    }

    await client.query(
      "UPDATE withdrawals SET status=$1 WHERE id=$2",
      [status, item.id]
    );

    if (status === "paid") {
      await client.query(
        "UPDATE transactions SET status='paid' WHERE reference=$1",
        ["WD-" + item.id]
      );
    }

    await client.query("COMMIT");
    res.json({ success: true, message: "Withdrawal updated", status });
  } catch (error) {
    await client.query("ROLLBACK");
    errorHandler(res, error);
  } finally {
    client.release();
  }
});

// ADMIN: CREDIT VERIFIED EARNING ONLY

app.post("/api/admin/earnings", auth, adminOnly, async (req, res) => {
  const client = await pool.connect();

  try {
    const { userId, amount, reference, description } = req.body;
    const value = Number(amount);

    if (!Number.isInteger(Number(userId)) ||
        !Number.isFinite(value) || value <= 0 ||
        !reference || !String(reference).trim()) {
      return res.status(400).json({ success: false, message: "Valid user, amount and reference required" });
    }

    await client.query("BEGIN");

    const earning = await client.query(
      `INSERT INTO transactions(user_id,amount,type,status,reference,description)
       VALUES($1,$2,'earning','approved',$3,$4)
       ON CONFLICT(reference) DO NOTHING
       RETURNING id`,
      [Number(userId), value, String(reference).trim(), description || "Verified earning"]
    );

    if (!earning.rows.length) {
      await client.query("ROLLBACK");
      return res.status(409).json({ success: false, message: "Duplicate earning reference" });
    }

    const updated = await client.query(
      "UPDATE wallet SET balance=balance+$1 WHERE user_id=$2 RETURNING balance",
      [value, Number(userId)]
    );

    if (!updated.rows.length) {
      await client.query("ROLLBACK");
      return res.status(404).json({ success: false, message: "User not found" });
    }

    await client.query("COMMIT");

    res.json({
      success: true,
      message: "Verified earning credited",
      balance: updated.rows[0].balance
    });
  } catch (error) {
    await client.query("ROLLBACK");
    errorHandler(res, error);
  } finally {
    client.release();
  }
});

// 404 ROUTE

app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "API route not found",
    path: req.path
  });
});

// START SERVER

initializeDatabase()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log("VINOD AVJS ROYAL SOCIAL running on port " + PORT);
    });
  })
  .catch(error => {
    console.error("Database startup failed:", error);
    process.exit(1);
  });

process.on("SIGTERM", async () => {
  await pool.end();
  process.exit(0);
});
