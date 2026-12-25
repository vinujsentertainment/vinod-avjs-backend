
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();
app.use(cors());
app.use(express.json({ limit: "2mb" }));

const PORT = process.env.PORT || 10000;
const SECRET = process.env.JWT_SECRET;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").toLowerCase();

if (!process.env.DATABASE_URL || !SECRET) {
  console.error("DATABASE_URL and JWT_SECRET are required");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name VARCHAR(100) NOT NULL,
      email VARCHAR(255) UNIQUE NOT NULL,
      password TEXT NOT NULL,
      role VARCHAR(20) DEFAULT 'user',
      referral_code VARCHAR(30) UNIQUE NOT NULL,
      referred_by INTEGER REFERENCES users(id),
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS wallets (
      user_id INTEGER PRIMARY KEY REFERENCES users(id),
      balance NUMERIC(12,2) DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS posts (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      caption TEXT DEFAULT '',
      media_url TEXT,
      media_type VARCHAR(20) DEFAULT 'image',
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS likes (
      user_id INTEGER REFERENCES users(id),
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      PRIMARY KEY(user_id, post_id)
    );

    CREATE TABLE IF NOT EXISTS comments (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      comment TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS follows (
      follower_id INTEGER REFERENCES users(id),
      following_id INTEGER REFERENCES users(id),
      PRIMARY KEY(follower_id, following_id),
      CHECK(follower_id <> following_id)
    );

    CREATE TABLE IF NOT EXISTS transactions (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      type VARCHAR(40) NOT NULL,
      amount NUMERIC(12,2) NOT NULL,
      status VARCHAR(30) DEFAULT 'pending',
      description TEXT,
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS withdrawals (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      amount NUMERIC(12,2) NOT NULL,
      method VARCHAR(20) NOT NULL,
      payment_details JSONB NOT NULL,
      status VARCHAR(30) DEFAULT 'pending',
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  console.log("Database tables ready");
}

function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

  if (!token) {
    return res.status(401).json({ message: "Login required" });
  }

  try {
    req.user = jwt.verify(token, SECRET);
    next();
  } catch {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
}

function admin(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({ message: "Admin access required" });
  }
  next();
}

function makeToken(user) {
  return jwt.sign({
    id: user.id,
    email: user.email,
    role: user.role
  }, SECRET, { expiresIn: "7d" });
}

function publicUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    referral_code: user.referral_code
  };
}

app.get("/", (req, res) => {
  res.send("VINOD AVJS ROYAL SOCIAL Backend is running successfully");
});

app.get("/health", (req, res) => {
  res.json({ status: "healthy", app: "VINOD AVJS ROYAL SOCIAL" });
});

// REGISTER
app.post("/api/auth/register", async (req, res) => {
  try {
    const { name, email, password, referralCode } = req.body;

    if (!name || !email || !password || password.length < 8) {
      return res.status(400).json({
        message: "Name, email and password (minimum 8 characters) required"
      });
    }

    const normalizedEmail = email.trim().toLowerCase();

    const exists = await pool.query(
      "SELECT id FROM users WHERE email=$1",
      [normalizedEmail]
    );

    if (exists.rowCount) {
      return res.status(409).json({ message: "Email already registered" });
    }

    let referrer = null;

    if (referralCode) {
      const ref = await pool.query(
        "SELECT id FROM users WHERE referral_code=$1",
        [referralCode.trim()]
      );

      if (!ref.rowCount) {
        return res.status(400).json({ message: "Invalid referral code" });
      }

      referrer = ref.rows[0].id;
    }

    const hash = await bcrypt.hash(password, 12);
    const code = "ROYAL" + require("crypto").randomBytes(5).toString("hex").toUpperCase();

    const client = await pool.connect();

    try {
      await client.query("BEGIN");

      const result = await client.query(
        `INSERT INTO users(name,email,password,role,referral_code,referred_by)
         VALUES($1,$2,$3,$4,$5,$6) RETURNING *`,
        [
          name.trim(),
          normalizedEmail,
          hash,
          normalizedEmail === ADMIN_EMAIL ? "admin" : "user",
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
        token: makeToken(user),
        user: publicUser(user)
      });
    } catch (e) {
      await client.query("ROLLBACK");
      throw e;
    } finally {
      client.release();
    }
  } catch (e) {
    console.error(e);
    res.status(500).json({ message: "Registration failed" });
  }
});

// LOGIN
app.post("/api/auth/login", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    const result = await pool.query(
      "SELECT * FROM users WHERE email=$1",
      [email]
    );

    if (!result.rowCount ||
        !(await bcrypt.compare(password, result.rows[0].password))) {
      return res.status(401).json({ message: "Incorrect email or password" });
    }

    const user = result.rows[0];

    res.json({
      message: "Login successful",
      token: makeToken(user),
      user: publicUser(user)
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ message: "Login failed" });
  }
});

// CURRENT USER
app.get("/api/auth/me", auth, async (req, res) => {
  const result = await pool.query(
    "SELECT id,name,email,role,referral_code FROM users WHERE id=$1",
    [req.user.id]
  );

  if (!result.rowCount) {
    return res.status(404).json({ message: "User not found" });
  }

  res.json({ user: result.rows[0] });
});

// CREATE POST
app.post("/api/posts", auth, async (req, res) => {
  try {
    const { caption, mediaUrl, mediaType } = req.body;

    if (!String(caption || "").trim() && !mediaUrl) {
      return res.status(400).json({ message: "Post content required" });
    }

    if (mediaUrl &&
        !/^https?:\/\//i.test(mediaUrl)) {
      return res.status(400).json({ message: "Invalid media URL" });
    }

    const result = await pool.query(
      `INSERT INTO posts(user_id,caption,media_url,media_type)
       VALUES($1,$2,$3,$4) RETURNING *`,
      [
        req.user.id,
        String(caption || "").slice(0, 5000),
        mediaUrl || null,
        mediaType === "video" ? "video" : "image"
      ]
    );

    res.status(201).json({
      message: "Post published",
      post: result.rows[0]
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ message: "Could not create post" });
  }
});

// SOCIAL FEED
app.get("/api/posts", async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT p.id,p.user_id,p.caption,p.media_url,p.media_type,
      p.created_at,u.name,
      (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) AS likes,
      (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) AS comments
      FROM posts p JOIN users u ON u.id=p.user_id
      ORDER BY p.created_at DESC LIMIT 100
    `);

    res.json({ posts: result.rows });
  } catch (e) {
    res.status(500).json({ message: "Could not load feed" });
  }
});

// LIKE / UNLIKE
app.post("/api/posts/:id/like", auth, async (req, res) => {
  try {
    const postId = Number(req.params.id);
    const exists = await pool.query(
      "SELECT 1 FROM likes WHERE user_id=$1 AND post_id=$2",
      [req.user.id, postId]
    );

    if (exists.rowCount) {
      await pool.query(
        "DELETE FROM likes WHERE user_id=$1 AND post_id=$2",
        [req.user.id, postId]
      );
      return res.json({ liked: false });
    }

    await pool.query(
      "INSERT INTO likes(user_id,post_id) VALUES($1,$2)",
      [req.user.id, postId]
    );

    res.json({ liked: true });
  } catch (e) {
    res.status(500).json({ message: "Like failed" });
  }
});

// COMMENTS
app.post("/api/posts/:id/comments", auth, async (req, res) => {
  const comment = String(req.body.comment || "").trim();

  if (!comment || comment.length > 1000) {
    return res.status(400).json({ message: "Invalid comment" });
  }

  try {
    const result = await pool.query(
      `INSERT INTO comments(user_id,post_id,comment)
       VALUES($1,$2,$3) RETURNING *`,
      [req.user.id, Number(req.params.id), comment]
    );

    res.status(201).json({ comment: result.rows[0] });
  } catch (e) {
    res.status(500).json({ message: "Comment failed" });
  }
});

// USER PROFILE
app.get("/api/users/:id", async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT u.id,u.name,
      (SELECT COUNT(*) FROM posts WHERE user_id=u.id) AS posts,
      (SELECT COUNT(*) FROM follows WHERE following_id=u.id) AS followers,
      (SELECT COUNT(*) FROM follows WHERE follower_id=u.id) AS following
      FROM users u WHERE u.id=$1
    `, [Number(req.params.id)]);

    if (!result.rowCount) {
      return res.status(404).json({ message: "User not found" });
    }

    res.json({ profile: result.rows[0] });
  } catch {
    res.status(500).json({ message: "Profile unavailable" });
  }
});

// FOLLOW / UNFOLLOW
app.post("/api/users/:id/follow", auth, async (req, res) => {
  try {
    const target = Number(req.params.id);

    if (target === req.user.id) {
      return res.status(400).json({ message: "Cannot follow yourself" });
    }

    const exists = await pool.query(
      "SELECT 1 FROM follows WHERE follower_id=$1 AND following_id=$2",
      [req.user.id, target]
    );

    if (exists.rowCount) {
      await pool.query(
        "DELETE FROM follows WHERE follower_id=$1 AND following_id=$2",
        [req.user.id, target]
      );
      return res.json({ following: false });
    }

    await pool.query(
      "INSERT INTO follows(follower_id,following_id) VALUES($1,$2)",
      [req.user.id, target]
    );

    res.json({ following: true });
  } catch {
    res.status(500).json({ message: "Follow failed" });
  }
});

// WALLET
app.get("/api/wallet", auth, async (req, res) => {
  try {
    const wallet = await pool.query(
      "SELECT balance FROM wallets WHERE user_id=$1",
      [req.user.id]
    );

    const transactions = await pool.query(
      `SELECT id,type,amount,status,description,created_at
       FROM transactions WHERE user_id=$1
       ORDER BY created_at DESC LIMIT 50`,
      [req.user.id]
    );

    res.json({
      balance: wallet.rows[0]?.balance || 0,
      transactions: transactions.rows
    });
  } catch {
    res.status(500).json({ message: "Wallet unavailable" });
  }
});

// WITHDRAWAL REQUEST
app.post("/api/withdrawals", auth, async (req, res) => {
  const amount = Number(req.body.amount);
  const method = req.body.method;
  const details = req.body.paymentDetails;

  if (!Number.isFinite(amount) || amount < 100) {
    return res.status(400).json({ message: "Minimum withdrawal is ₹100" });
  }

  if (!["upi", "bank"].includes(method) || !details ||
      typeof details !== "object" || Array.isArray(details)) {
    return res.status(400).json({ message: "Invalid payment details" });
  }

  if (method === "upi" && !details.upiId) {
    return res.status(400).json({ message: "UPI ID required" });
  }

  if (method === "bank" &&
      (!details.accountHolder || !details.accountNumber || !details.ifsc)) {
    return res.status(400).json({ message: "Complete bank details required" });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const wallet = await client.query(
      "SELECT balance FROM wallets WHERE user_id=$1 FOR UPDATE",
      [req.user.id]
    );

    if (!wallet.rowCount || Number(wallet.rows[0].balance) < amount) {
      await client.query("ROLLBACK");
      return res.status(400).json({ message: "Insufficient wallet balance" });
    }

    await client.query(
      "UPDATE wallets SET balance=balance-$1 WHERE user_id=$2",
      [amount, req.user.id]
    );

    const withdrawal = await client.query(
      `INSERT INTO withdrawals(user_id,amount,method,payment_details)
       VALUES($1,$2,$3,$4) RETURNING id,status`,
      [req.user.id, amount, method, JSON.stringify(details)]
    );

    await client.query(
      `INSERT INTO transactions(user_id,type,amount,status,description)
       VALUES($1,'withdrawal',$2,'pending','Withdrawal request')`,
      [req.user.id, amount]
    );

    await client.query("COMMIT");

    res.status(201).json({
      message: "Withdrawal request submitted",
      withdrawal: withdrawal.rows[0]
    });
  } catch (e) {
    await client.query("ROLLBACK");
    console.error(e);
    res.status(500).json({ message: "Withdrawal request failed" });
  } finally {
    client.release();
  }
});

// WITHDRAWAL HISTORY
app.get("/api/withdrawals", auth, async (req, res) => {
  const result = await pool.query(
    `SELECT id,amount,method,status,created_at
     FROM withdrawals WHERE user_id=$1 ORDER BY created_at DESC`,
    [req.user.id]
  );

  res.json({ withdrawals: result.rows });
});

// REFERRALS
app.get("/api/referrals", auth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT referral_code,
       (SELECT COUNT(*) FROM users u2 WHERE u2.referred_by=u.id) AS total_referrals
       FROM users u WHERE id=$1`,
      [req.user.id]
    );

    res.json({ referral: result.rows[0] });
  } catch {
    res.status(500).json({ message: "Referral data unavailable" });
  }
});

// ADMIN DASHBOARD
app.get("/api/admin/dashboard", auth, admin, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
      (SELECT COUNT(*) FROM users) AS total_users,
      (SELECT COUNT(*) FROM posts) AS total_posts,
      (SELECT COUNT(*) FROM withdrawals WHERE status='pending') AS pending_withdrawals,
      (SELECT COALESCE(SUM(amount),0) FROM transactions
       WHERE type='earning' AND status='approved') AS approved_earnings
    `);

    res.json({ dashboard: result.rows[0] });
  } catch {
    res.status(500).json({ message: "Dashboard unavailable" });
  }
});

// UNKNOWN ROUTE
app.use((req, res) => {
  res.status(404).json({
    message: "API route not found",
    path: req.path
  });
});

initDB().then(() => {
  app.listen(PORT, "0.0.0.0", () => {
    console.log("VINOD AVJS ROYAL SOCIAL running on port " + PORT);
  });
}).catch(err => {
  console.error("Database startup failed:", err);
  process.exit(1);
});
