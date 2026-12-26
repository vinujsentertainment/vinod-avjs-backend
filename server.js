
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const multer = require("multer");

const app = express();
const PORT = process.env.PORT || 10000;

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is missing in Render Environment");
}
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  throw new Error("Set a JWT_SECRET of at least 32 characters");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  connectionTimeoutMillis: 15000
});

app.use(cors());
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 3 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (/^(image\/(jpeg|png|webp|gif)|video\/mp4|video\/webm)$/.test(file.mimetype)) {
      cb(null, true);
    } else {
      cb(new Error("Only JPG, PNG, WEBP, GIF, MP4 and WEBM files are allowed"));
    }
  }
});

const asyncHandler = fn => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

function makeToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function authRequired(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";

  if (!token) {
    return res.status(401).json({ message: "Please login first" });
  }

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch (error) {
    return res.status(401).json({ message: "Invalid or expired login. Login again." });
  }
}

function adminRequired(req, res, next) {
  if (
    !process.env.ADMIN_EMAIL ||
    req.user.email.toLowerCase() !== process.env.ADMIN_EMAIL.toLowerCase() ||
    req.user.role !== "admin"
  ) {
    return res.status(403).json({ message: "Admin access denied" });
  }
  next();
}

async function initializeDatabase() {
  const sql = `
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      phone TEXT DEFAULT '',
      role TEXT DEFAULT 'user',
      referral_code TEXT UNIQUE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    ALTER TABLE users ADD COLUMN IF NOT EXISTS phone TEXT DEFAULT '';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT DEFAULT 'user';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS referral_code TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW();

    CREATE TABLE IF NOT EXISTS wallets (
      user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      balance NUMERIC(14,2) NOT NULL DEFAULT 0,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS posts (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      caption TEXT DEFAULT '',
      media_url TEXT,
      media_type TEXT DEFAULT 'image',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS likes (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      post_id BIGINT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(user_id, post_id)
    );

    CREATE TABLE IF NOT EXISTS follows (
      id BIGSERIAL PRIMARY KEY,
      follower_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      following_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(follower_id, following_id),
      CHECK(follower_id <> following_id)
    );

    CREATE TABLE IF NOT EXISTS wallet_transactions (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      amount NUMERIC(14,2) NOT NULL,
      type TEXT NOT NULL,
      description TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS withdrawals (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      amount NUMERIC(14,2) NOT NULL,
      method TEXT NOT NULL,
      account_name TEXT NOT NULL,
      account_details TEXT NOT NULL,
      ifsc TEXT DEFAULT '',
      status TEXT NOT NULL DEFAULT 'Pending',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS posts_created_idx ON posts(created_at DESC);
    CREATE INDEX IF NOT EXISTS likes_post_idx ON likes(post_id);
    CREATE INDEX IF NOT EXISTS follows_user_idx ON follows(following_id);
    CREATE INDEX IF NOT EXISTS transactions_user_idx ON wallet_transactions(user_id);
    CREATE INDEX IF NOT EXISTS withdrawals_user_idx ON withdrawals(user_id);
  `;

  await pool.query(sql);

  console.log("PostgreSQL database initialized");
}

// Home and health
app.get("/", (req, res) => {
  res.json({
    success: true,
    app: "VINOD AVJS ENTERTAINMENT",
    message: "Backend is running",
    health: "/health"
  });
});

app.get("/health", asyncHandler(async (req, res) => {
  await pool.query("SELECT 1");
  res.json({
    status: "healthy",
    app: "VINOD AVJS ENTERTAINMENT",
    database: "connected"
  });
}));

// Registration
app.post("/api/auth/register", asyncHandler(async (req, res) => {
  const name = String(req.body.name || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const phone = String(req.body.phone || "").trim();

  if (!name || !email || !password) {
    return res.status(400).json({ message: "Name, email and password are required" });
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ message: "Enter a valid email address" });
  }

  if (password.length < 8) {
    return res.status(400).json({ message: "Password must have at least 8 characters" });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const existing = await client.query(
      "SELECT id FROM users WHERE email=$1",
      [email]
    );

    if (existing.rows.length) {
      await client.query("ROLLBACK");
      return res.status(409).json({ message: "Email is already registered. Please login." });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const role = email === String(process.env.ADMIN_EMAIL || "").toLowerCase()
      ? "admin" : "user";
    const referralCode = "VA" + require("crypto").randomBytes(5).toString("hex").toUpperCase();

    const result = await client.query(
      `INSERT INTO users(name,email,password_hash,phone,role,referral_code)
       VALUES($1,$2,$3,$4,$5,$6)
       RETURNING id,name,email,phone,role,referral_code`,
      [name, email, passwordHash, phone, role, referralCode]
    );

    const newUser = result.rows[0];

    await client.query(
      "INSERT INTO wallets(user_id,balance) VALUES($1,0)",
      [newUser.id]
    );

    await client.query("COMMIT");

    res.status(201).json({
      message: "Registration successful",
      token: makeToken(newUser),
      user: newUser
    });
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}));

// Login
app.post("/api/auth/login", asyncHandler(async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");

  const result = await pool.query(
    "SELECT * FROM users WHERE email=$1",
    [email]
  );

  if (!result.rows.length) {
    return res.status(401).json({ message: "Incorrect email or password" });
  }

  const user = result.rows[0];
  const valid = await bcrypt.compare(password, user.password_hash);

  if (!valid) {
    return res.status(401).json({ message: "Incorrect email or password" });
  }

  if (
    process.env.ADMIN_EMAIL &&
    email === process.env.ADMIN_EMAIL.toLowerCase() &&
    user.role !== "admin"
  ) {
    await pool.query("UPDATE users SET role='admin' WHERE id=$1", [user.id]);
    user.role = "admin";
  }

  res.json({
    message: "Login successful",
    token: makeToken(user),
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      phone: user.phone,
      role: user.role,
      referralCode: user.referral_code
    }
  });
}));

// Current user profile
app.get("/api/me", authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT u.id,u.name,u.email,u.phone,u.role,u.referral_code,
      (SELECT COUNT(*) FROM posts p WHERE p.user_id=u.id) AS "postsCount",
      (SELECT COUNT(*) FROM follows f WHERE f.following_id=u.id) AS followers
     FROM users u WHERE u.id=$1`,
    [req.user.id]
  );

  if (!result.rows.length) {
    return res.status(404).json({ message: "User not found" });
  }

  res.json({ user: result.rows[0] });
}));

// Feed
app.get("/api/feed", authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT p.id,p.user_id AS "userId",p.caption,
      p.media_url AS "mediaUrl",p.media_type AS "mediaType",
      p.created_at AS "createdAt",u.name,u.email,
      (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) AS likes
     FROM posts p
     JOIN users u ON u.id=p.user_id
     ORDER BY p.created_at DESC
     LIMIT 100`
  );

  res.json({ posts: result.rows });
}));

// Create post
app.post("/api/posts", authRequired, upload.single("media"),
asyncHandler(async (req, res) => {
  const caption = String(req.body.caption || "").trim();
  let mediaUrl = null;
  let mediaType = "image";

  if (req.file) {
    mediaType = req.file.mimetype.startsWith("video/") ? "video" : "image";
    mediaUrl = `data:${req.file.mimetype};base64,${req.file.buffer.toString("base64")}`;
  }

  if (!caption && !mediaUrl) {
    return res.status(400).json({ message: "Caption or media is required" });
  }

  const result = await pool.query(
    `INSERT INTO posts(user_id,caption,media_url,media_type)
     VALUES($1,$2,$3,$4)
     RETURNING id,user_id AS "userId",caption,media_url AS "mediaUrl",media_type AS "mediaType",created_at`,
    [req.user.id, caption, mediaUrl, mediaType]
  );

  res.status(201).json({
    message: "Post published",
    post: result.rows[0]
  });
}));

// Like / unlike
app.post("/api/posts/:id/like", authRequired, asyncHandler(async (req, res) => {
  const postId = req.params.id;

  const post = await pool.query("SELECT id FROM posts WHERE id=$1", [postId]);

  if (!post.rows.length) {
    return res.status(404).json({ message: "Post not found" });
  }

  const existing = await pool.query(
    "SELECT id FROM likes WHERE user_id=$1 AND post_id=$2",
    [req.user.id, postId]
  );

  if (existing.rows.length) {
    await pool.query(
      "DELETE FROM likes WHERE user_id=$1 AND post_id=$2",
      [req.user.id, postId]
    );
    return res.json({ message: "Like removed", liked: false });
  }

  await pool.query(
    "INSERT INTO likes(user_id,post_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
    [req.user.id, postId]
  );

  res.json({ message: "Post liked", liked: true });
}));

// Follow / unfollow
app.post("/api/users/:id/follow", authRequired, asyncHandler(async (req, res) => {
  const targetId = req.params.id;

  if (String(targetId) === String(req.user.id)) {
    return res.status(400).json({ message: "You cannot follow yourself" });
  }

  const target = await pool.query("SELECT id FROM users WHERE id=$1", [targetId]);

  if (!target.rows.length) {
    return res.status(404).json({ message: "User not found" });
  }

  const existing = await pool.query(
    "SELECT id FROM follows WHERE follower_id=$1 AND following_id=$2",
    [req.user.id, targetId]
  );

  if (existing.rows.length) {
    await pool.query(
      "DELETE FROM follows WHERE follower_id=$1 AND following_id=$2",
      [req.user.id, targetId]
    );
    return res.json({ message: "Unfollowed", following: false });
  }

  await pool.query(
    "INSERT INTO follows(follower_id,following_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
    [req.user.id, targetId]
  );

  res.json({ message: "Following", following: true });
}));

// Creator dashboard
app.get("/api/creator/dashboard", authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT
      COALESCE((SELECT SUM(amount) FROM wallet_transactions
        WHERE user_id=$1 AND type='creator_earning'),0) AS earnings,
      COALESCE((SELECT SUM(amount) FROM wallet_transactions
        WHERE user_id=$1 AND type='creator_view'),0) AS views,
      (SELECT COUNT(*) FROM likes l JOIN posts p ON p.id=l.post_id
        WHERE p.user_id=$1) AS likes,
      (SELECT COUNT(*) FROM follows WHERE following_id=$1) AS followers`,
    [req.user.id]
  );

  res.json({ dashboard: result.rows[0] });
}));

// Wallet and withdrawal history
app.get("/api/wallet", authRequired, asyncHandler(async (req, res) => {
  const wallet = await pool.query(
    "SELECT balance FROM wallets WHERE user_id=$1",
    [req.user.id]
  );

  const history = await pool.query(
    `SELECT id,amount,method,status,created_at AS "createdAt"
     FROM withdrawals WHERE user_id=$1 ORDER BY created_at DESC LIMIT 50`,
    [req.user.id]
  );

  res.json({
    wallet: wallet.rows[0] || { balance: "0.00" },
    withdrawals: history.rows
  });
}));

// Withdrawal request (money is reserved from available balance)
app.post("/api/withdrawals", authRequired, asyncHandler(async (req, res) => {
  const amount = Number(req.body.amount);
  const method = String(req.body.method || "").toUpperCase();
  const accountName = String(req.body.accountName || "").trim();
  const accountDetails = String(req.body.accountDetails || "").trim();
  const ifsc = String(req.body.ifsc || "").trim().toUpperCase();

  if (!Number.isFinite(amount) || amount < 100 || amount > 100000) {
    return res.status(400).json({ message: "Withdrawal must be between ₹100 and ₹100000" });
  }

  if (!["UPI", "BANK"].includes(method) || !accountName || !accountDetails) {
    return res.status(400).json({ message: "Valid payment details are required" });
  }

  if (method === "BANK" && !/^[A-Z]{4}0[A-Z0-9]{6}$/.test(ifsc)) {
    return res.status(400).json({ message: "Enter a valid IFSC code" });
  }

  if (method === "UPI" && !/^[\w.-]+@[\w.-]+$/.test(accountDetails)) {
    return res.status(400).json({ message: "Enter a valid UPI ID" });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const wallet = await client.query(
      "SELECT balance FROM wallets WHERE user_id=$1 FOR UPDATE",
      [req.user.id]
    );

    if (!wallet.rows.length || Number(wallet.rows[0].balance) < amount) {
      await client.query("ROLLBACK");
      return res.status(400).json({ message: "Insufficient wallet balance" });
    }

    await client.query(
      "UPDATE wallets SET balance=balance-$1,updated_at=NOW() WHERE user_id=$2",
      [amount, req.user.id]
    );

    const withdrawal = await client.query(
      `INSERT INTO withdrawals(user_id,amount,method,account_name,account_details,ifsc,status)
       VALUES($1,$2,$3,$4,$5,$6,'Pending')
       RETURNING id,amount,method,status,created_at`,
      [req.user.id, amount, method, accountName, accountDetails, ifsc]
    );

    await client.query(
      `INSERT INTO wallet_transactions(user_id,amount,type,description)
       VALUES($1,$2,'withdrawal_request','Withdrawal requested')`,
      [req.user.id, -amount]
    );

    await client.query("COMMIT");

    res.status(201).json({
      message: "Withdrawal request submitted",
      withdrawal: withdrawal.rows[0]
    });

  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}));

// Referral information
app.get("/api/referrals", authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT u.referral_code AS code,
      (SELECT COUNT(*) FROM users invited
       WHERE invited.id<>u.id AND invited.referral_code=u.referral_code) AS count
     FROM users u WHERE u.id=$1`,
    [req.user.id]
  );

  res.json({
    referral: result.rows[0] || { code: null, count: 0 }
  });
}));

// Admin dashboard
app.get("/api/admin/dashboard", authRequired, adminRequired,
asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT
      (SELECT COUNT(*) FROM users) AS users,
      COALESCE((SELECT SUM(amount) FROM wallet_transactions
        WHERE type='ad_revenue'),0) AS revenue,
      (SELECT COUNT(*) FROM withdrawals) AS withdrawals,
      (SELECT COUNT(*) FROM withdrawals
        WHERE status='Pending') AS "pendingWithdrawals"`
  );

  res.json({ dashboard: result.rows[0] });
}));

// Admin: credit verified earnings only
app.post("/api/admin/credit", authRequired, adminRequired,
asyncHandler(async (req, res) => {
  const userId = Number(req.body.userId);
  const amount = Number(req.body.amount);
  const type = String(req.body.type || "");

  if (!Number.isSafeInteger(userId) || userId <= 0 ||
      !Number.isFinite(amount) || amount <= 0 || amount > 100000 ||
      !["creator_earning", "referral_bonus", "ad_revenue"].includes(type)) {
    return res.status(400).json({ message: "Invalid credit details" });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const userResult = await client.query(
      "SELECT id FROM users WHERE id=$1",
      [userId]
    );

    if (!userResult.rows.length) {
      await client.query("ROLLBACK");
      return res.status(404).json({ message: "User not found" });
    }

    if (type !== "ad_revenue") {
      await client.query(
        "INSERT INTO wallets(user_id,balance) VALUES($1,0) ON CONFLICT DO NOTHING",
        [userId]
      );

      await client.query(
        "UPDATE wallets SET balance=balance+$1,updated_at=NOW() WHERE user_id=$2",
        [amount, userId]
      );
    }

    await client.query(
      `INSERT INTO wallet_transactions(user_id,amount,type,description)
       VALUES($1,$2,$3,'Admin verified credit')`,
      [userId, amount, type]
    );

    await client.query("COMMIT");
    res.json({ message: "Verified transaction recorded" });

  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}));

// Unknown API route
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "API route not found",
    path: req.path
  });
});

// Error handler
app.use((err, req, res, next) => {
  console.error("Backend error:", err.message);

  if (res.headersSent) return next(err);

  const status = err.status || err.statusCode || 500;
  res.status(status).json({
    success: false,
    message: status >= 500 ? "Server error. Check Render logs." : err.message
  });
});

// Start server
async function startServer() {
  try {
    await initializeDatabase();

    app.listen(PORT, "0.0.0.0", () => {
      console.log("VINOD AVJS ENTERTAINMENT running on port " + PORT);
    });
  } catch (error) {
    console.error("Startup failed:", error);
    process.exit(1);
  }
}

startServer();
