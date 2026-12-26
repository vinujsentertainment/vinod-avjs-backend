
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const multer = require("multer");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 10000;

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is missing. Add your Neon PostgreSQL connection string in Render Environment.");
}
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  throw new Error("Set JWT_SECRET to a random secret containing at least 32 characters in Render Environment.");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "false" ? false : { rejectUnauthorized: false },
  connectionTimeoutMillis: 15000,
  idleTimeoutMillis: 30000
});

app.use(cors({
  origin: process.env.ALLOWED_ORIGIN
    ? process.env.ALLOWED_ORIGIN.split(",").map(x => x.trim())
    : true
}));
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true, limit: "2mb" }));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 3 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const ok = /^(image\/(jpeg|png|webp|gif)|video\/mp4|video\/webm)$/.test(file.mimetype);
    cb(ok ? null : new Error("Only JPG, PNG, WEBP, GIF, MP4 and WEBM are allowed"), ok);
  }
});

const asyncHandler = fn => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

const cleanEmail = value => String(value || "").trim().toLowerCase();
const makeReferralCode = () => "VA" + crypto.randomBytes(5).toString("hex").toUpperCase();

function makeToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email, role: user.role || "user" },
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
  } catch {
    res.status(401).json({ message: "Login expired. Please login again." });
  }
}

function adminRequired(req, res, next) {
  const adminEmail = cleanEmail(process.env.ADMIN_EMAIL);

  if (!adminEmail ||
      cleanEmail(req.user.email) !== adminEmail ||
      req.user.role !== "admin") {
    return res.status(403).json({
      message: "Admin access denied. Set ADMIN_EMAIL in Render and login again."
    });
  }

  next();
}

async function tableHasColumn(table, column) {
  const result = await pool.query(
    `SELECT 1 FROM information_schema.columns
     WHERE table_schema = current_schema()
     AND table_name = $1
     AND column_name = $2`,
    [table, column]
  );

  return result.rowCount > 0;
}

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT,
      password TEXT,
      phone TEXT DEFAULT '',
      role TEXT DEFAULT 'user',
      referral_code TEXT UNIQUE,
      referred_by BIGINT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    ALTER TABLE users ADD COLUMN IF NOT EXISTS password_hash TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS password TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS phone TEXT DEFAULT '';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT DEFAULT 'user';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS referral_code TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS referred_by BIGINT;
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

    ALTER TABLE posts ADD COLUMN IF NOT EXISTS caption TEXT DEFAULT '';
    ALTER TABLE posts ADD COLUMN IF NOT EXISTS media_url TEXT;
    ALTER TABLE posts ADD COLUMN IF NOT EXISTS media_type TEXT DEFAULT 'image';
    ALTER TABLE posts ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW();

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

    CREATE TABLE IF NOT EXISTS comments (
      id BIGSERIAL PRIMARY KEY,
      post_id BIGINT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      comment TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS wallet_transactions (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      amount NUMERIC(14,2) NOT NULL,
      type TEXT NOT NULL,
      description TEXT DEFAULT '',
      status TEXT DEFAULT 'Recorded',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    ALTER TABLE wallet_transactions
    ADD COLUMN IF NOT EXISTS status TEXT DEFAULT 'Recorded';

    CREATE TABLE IF NOT EXISTS withdrawals (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      amount NUMERIC(14,2) NOT NULL,
      method TEXT NOT NULL,
      account_name TEXT NOT NULL,
      account_details TEXT NOT NULL,
      ifsc TEXT DEFAULT '',
      status TEXT NOT NULL DEFAULT 'Pending',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    ALTER TABLE withdrawals
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW();

    CREATE INDEX IF NOT EXISTS posts_created_idx ON posts(created_at DESC);
    CREATE INDEX IF NOT EXISTS likes_post_idx ON likes(post_id);
    CREATE INDEX IF NOT EXISTS follows_user_idx ON follows(following_id);
    CREATE INDEX IF NOT EXISTS comments_post_idx ON comments(post_id, created_at);
    CREATE INDEX IF NOT EXISTS transactions_user_idx ON wallet_transactions(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS withdrawals_user_idx ON withdrawals(user_id, created_at DESC);
  `);

  const hasPassword = await tableHasColumn("users", "password");
  const hasHash = await tableHasColumn("users", "password_hash");

  if (hasPassword && hasHash) {
    await pool.query(
      "UPDATE users SET password_hash = password WHERE password_hash IS NULL AND password IS NOT NULL"
    );
    await pool.query(
      "UPDATE users SET password = password_hash WHERE password IS NULL AND password_hash IS NOT NULL"
    );
  }

  await pool.query("UPDATE users SET role='user' WHERE role IS NULL");

  console.log("Database schema ready");
}

// HOME AND HEALTH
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

// REGISTER
app.post("/api/auth/register", asyncHandler(async (req, res) => {
  const name = String(req.body.name || "").trim();
  const email = cleanEmail(req.body.email);
  const password = String(req.body.password || "");
  const phone = String(req.body.phone || "").trim();
  const referralInput = String(req.body.referralCode || "").trim().toUpperCase();

  if (!name || !email || !password) {
    return res.status(400).json({
      message: "Name, email and password are required."
    });
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ message: "Enter a valid email." });
  }

  if (password.length < 8) {
    return res.status(400).json({
      message: "Password must contain at least 8 characters."
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const exists = await client.query(
      "SELECT id FROM users WHERE lower(email)=lower($1)",
      [email]
    );

    if (exists.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({
        message: "This email is already registered. Please login."
      });
    }

    let referredBy = null;

    if (referralInput) {
      const ref = await client.query(
        "SELECT id FROM users WHERE upper(referral_code)=$1",
        [referralInput]
      );

      if (!ref.rowCount) {
        await client.query("ROLLBACK");
        return res.status(400).json({ message: "Referral code not found." });
      }

      referredBy = ref.rows[0].id;
    }

    const hash = await bcrypt.hash(password, 12);
    const role =
      email === cleanEmail(process.env.ADMIN_EMAIL) && process.env.ADMIN_EMAIL
        ? "admin"
        : "user";

    const code = makeReferralCode();

    const inserted = await client.query(
      `INSERT INTO users
       (name,email,password_hash,password,phone,role,referral_code,referred_by)
       VALUES($1,$2,$3,$3,$4,$5,$6,$7)
       RETURNING id,name,email,phone,role,referral_code`,
      [name, email, hash, phone, role, code, referredBy]
    );

    const user = inserted.rows[0];

    await client.query(
      "INSERT INTO wallets(user_id,balance) VALUES($1,0)",
      [user.id]
    );

    await client.query("COMMIT");

    res.status(201).json({
      message: "Registration successful",
      token: makeToken(user),
      user
    });
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}));

// LOGIN
app.post("/api/auth/login", asyncHandler(async (req, res) => {
  const email = cleanEmail(req.body.email);
  const password = String(req.body.password || "");

  const result = await pool.query(
    `SELECT id,name,email,phone,role,referral_code,password_hash,password
     FROM users WHERE lower(email)=lower($1)`,
    [email]
  );

  if (!result.rowCount) {
    return res.status(401).json({ message: "Invalid email or password." });
  }

  const user = result.rows[0];
  const storedHash = user.password_hash || user.password || "";
  const valid = storedHash
    ? await bcrypt.compare(password, storedHash).catch(() => false)
    : false;

  if (!valid) {
    return res.status(401).json({ message: "Invalid email or password." });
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
      referral_code: user.referral_code
    }
  });
}));

// CURRENT USER
app.get("/api/auth/me", authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT id,name,email,phone,role,referral_code,created_at
     FROM users WHERE id=$1`,
    [req.user.id]
  );

  if (!result.rowCount) {
    return res.status(404).json({ message: "User not found." });
  }

  res.json({ user: result.rows[0] });
}));

// USER DIRECTORY
app.get("/api/users", authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT id,name,created_at,
      (SELECT COUNT(*) FROM follows WHERE following_id=users.id) AS followers
     FROM users WHERE id <> $1
     ORDER BY created_at DESC LIMIT 100`,
    [req.user.id]
  );

  res.json({ users: result.rows });
}));

// CREATE POST
app.post("/api/posts", authRequired, asyncHandler(async (req, res) => {
  const caption = String(req.body.caption || "").trim();
  const mediaUrl = String(req.body.mediaUrl || "").trim();
  const mediaType = String(req.body.mediaType || "image").toLowerCase();

  if (caption.length > 2000) {
    return res.status(400).json({ message: "Caption is too long." });
  }

  if (!caption && !mediaUrl) {
    return res.status(400).json({ message: "Add a caption or media URL." });
  }

  if (mediaUrl && !/^https?:\/\//i.test(mediaUrl) && !mediaUrl.startsWith("data:image/")) {
    return res.status(400).json({ message: "Media URL must be a valid HTTP or HTTPS URL." });
  }

  const result = await pool.query(
    `INSERT INTO posts(user_id,caption,media_url,media_type)
     VALUES($1,$2,$3,$4)
     RETURNING id,caption,media_url,media_type,created_at`,
    [req.user.id, caption, mediaUrl || null, mediaType]
  );

  res.status(201).json({
    message: "Post created",
    post: result.rows[0]
  });
}));

// FEED
app.get("/api/posts", authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT p.id,p.caption,p.media_url,p.media_type,p.created_at,
      u.id AS user_id,u.name,
      (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) AS likes_count,
      (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) AS comments_count,
      EXISTS(SELECT 1 FROM likes l WHERE l.post_id=p.id AND l.user_id=$1) AS liked
     FROM posts p JOIN users u ON u.id=p.user_id
     ORDER BY p.created_at DESC LIMIT 100`,
    [req.user.id]
  );

  res.json({ posts: result.rows });
}));

// DELETE OWN POST
app.delete("/api/posts/:id", authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    "DELETE FROM posts WHERE id=$1 AND user_id=$2 RETURNING id",
    [req.params.id, req.user.id]
  );

  if (!result.rowCount) {
    return res.status(404).json({ message: "Post not found or not yours." });
  }

  res.json({ message: "Post deleted." });
}));

// LIKE / UNLIKE
app.post("/api/posts/:id/like", authRequired, asyncHandler(async (req, res) => {
  const post = await pool.query("SELECT id FROM posts WHERE id=$1", [req.params.id]);

  if (!post.rowCount) {
    return res.status(404).json({ message: "Post not found." });
  }

  const existing = await pool.query(
    "SELECT id FROM likes WHERE user_id=$1 AND post_id=$2",
    [req.user.id, req.params.id]
  );

  if (existing.rowCount) {
    await pool.query(
      "DELETE FROM likes WHERE user_id=$1 AND post_id=$2",
      [req.user.id, req.params.id]
    );

    return res.json({ liked: false, message: "Like removed." });
  }

  await pool.query(
    "INSERT INTO likes(user_id,post_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
    [req.user.id, req.params.id]
  );

  res.json({ liked: true, message: "Post liked." });
}));

// COMMENTS
app.get("/api/posts/:id/comments", authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT c.id,c.comment,c.created_at,u.id AS user_id,u.name
     FROM comments c JOIN users u ON u.id=c.user_id
     WHERE c.post_id=$1 ORDER BY c.created_at ASC LIMIT 100`,
    [req.params.id]
  );

  res.json({ comments: result.rows });
}));

app.post("/api/posts/:id/comments", authRequired, asyncHandler(async (req, res) => {
  const comment = String(req.body.comment || "").trim();

  if (!comment || comment.length > 1000) {
    return res.status(400).json({
      message: "Comment must be 1 to 1000 characters."
    });
  }

  const post = await pool.query("SELECT id FROM posts WHERE id=$1", [req.params.id]);

  if (!post.rowCount) {
    return res.status(404).json({ message: "Post not found." });
  }

  const result = await pool.query(
    `INSERT INTO comments(post_id,user_id,comment)
     VALUES($1,$2,$3) RETURNING id,comment,created_at`,
    [req.params.id, req.user.id, comment]
  );

  res.status(201).json({
    comment: result.rows[0],
    message: "Comment added."
  });
}));

// FOLLOW / UNFOLLOW
app.post("/api/users/:id/follow", authRequired, asyncHandler(async (req, res) => {
  const target = String(req.params.id);

  if (target === String(req.user.id)) {
    return res.status(400).json({ message: "You cannot follow yourself." });
  }

  const existsUser = await pool.query(
    "SELECT id FROM users WHERE id=$1",
    [target]
  );

  if (!existsUser.rowCount) {
    return res.status(404).json({ message: "User not found." });
  }

  const existing = await pool.query(
    "SELECT id FROM follows WHERE follower_id=$1 AND following_id=$2",
    [req.user.id, target]
  );

  if (existing.rowCount) {
    await pool.query(
      "DELETE FROM follows WHERE follower_id=$1 AND following_id=$2",
      [req.user.id, target]
    );

    return res.json({ following: false, message: "Unfollowed." });
  }

  await pool.query(
    "INSERT INTO follows(follower_id,following_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
    [req.user.id, target]
  );

  res.json({ following: true, message: "Following." });
}));

// WALLET
app.get("/api/wallet", authRequired, asyncHandler(async (req, res) => {
  await pool.query(
    "INSERT INTO wallets(user_id,balance) VALUES($1,0) ON CONFLICT(user_id) DO NOTHING",
    [req.user.id]
  );

  const wallet = await pool.query(
    "SELECT balance FROM wallets WHERE user_id=$1",
    [req.user.id]
  );

  const transactions = await pool.query(
    `SELECT id,amount,type,description,status,created_at
     FROM wallet_transactions
     WHERE user_id=$1 ORDER BY created_at DESC LIMIT 50`,
    [req.user.id]
  );

  const withdrawals = await pool.query(
    `SELECT id,amount,method,status,created_at
     FROM withdrawals
     WHERE user_id=$1 ORDER BY created_at DESC LIMIT 50`,
    [req.user.id]
  );

  res.json({
    balance: Number(wallet.rows[0]?.balance || 0),
    wallet: wallet.rows[0] || { balance: "0.00" },
    transactions: transactions.rows,
    withdrawals: withdrawals.rows
  });
}));

app.get("/api/withdrawals", authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT id,amount,method,status,created_at
     FROM withdrawals WHERE user_id=$1
     ORDER BY created_at DESC LIMIT 50`,
    [req.user.id]
  );

  res.json({ withdrawals: result.rows });
}));

// WITHDRAWAL REQUEST
app.post("/api/withdrawals", authRequired, asyncHandler(async (req, res) => {
  const amount = Number(req.body.amount);
  const method = String(req.body.method || "").toUpperCase();
  const details = req.body.paymentDetails || {};

  const accountName = String(
    details.accountHolder || req.body.accountName || req.user.email
  ).trim();

  const accountDetails = String(
    details.upiId || details.accountNumber || req.body.accountDetails || ""
  ).trim();

  const ifsc = String(details.ifsc || req.body.ifsc || "").trim().toUpperCase();

  if (!Number.isFinite(amount) || amount < 100 || amount > 100000) {
    return res.status(400).json({
      message: "Withdrawal must be between ₹100 and ₹100000."
    });
  }

  if (!["UPI", "BANK"].includes(method) || !accountDetails) {
    return res.status(400).json({
      message: "Enter valid UPI or bank details."
    });
  }

  if (method === "UPI" && !/^[\w.-]+@[\w.-]+$/.test(accountDetails)) {
    return res.status(400).json({
      message: "Enter a valid UPI ID, for example name@upi."
    });
  }

  if (method === "BANK" &&
      (!accountName || !/^[A-Z]{4}0[A-Z0-9]{6}$/.test(ifsc))) {
    return res.status(400).json({
      message: "Enter account holder name and valid IFSC code."
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    await client.query(
      "INSERT INTO wallets(user_id,balance) VALUES($1,0) ON CONFLICT(user_id) DO NOTHING",
      [req.user.id]
    );

    const wallet = await client.query(
      "SELECT balance FROM wallets WHERE user_id=$1 FOR UPDATE",
      [req.user.id]
    );

    if (Number(wallet.rows[0].balance) < amount) {
      await client.query("ROLLBACK");
      return res.status(400).json({
        message: "Insufficient wallet balance."
      });
    }

    await client.query(
      "UPDATE wallets SET balance=balance-$1,updated_at=NOW() WHERE user_id=$2",
      [amount, req.user.id]
    );

    const withdrawal = await client.query(
      `INSERT INTO withdrawals
       (user_id,amount,method,account_name,account_details,ifsc,status)
       VALUES($1,$2,$3,$4,$5,$6,'Pending')
       RETURNING id,amount,method,status,created_at`,
      [req.user.id, amount, method, accountName, accountDetails, ifsc]
    );

    await client.query(
      `INSERT INTO wallet_transactions
       (user_id,amount,type,description,status)
       VALUES($1,$2,'withdrawal_request',
       'Withdrawal request submitted','Pending')`,
      [req.user.id, -amount]
    );

    await client.query("COMMIT");

    res.status(201).json({
      message: "Withdrawal request submitted. Payment is not automatic; admin must verify and pay it.",
      withdrawal: withdrawal.rows[0]
    });
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}));

// REFERRALS
app.get("/api/referrals", authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT referral_code,
      (SELECT COUNT(*) FROM users invited
       WHERE invited.referred_by=users.id) AS total_referrals
     FROM users WHERE id=$1`,
    [req.user.id]
  );

  res.json({
    referral: result.rows[0] || {
      referral_code: null,
      total_referrals: 0
    }
  });
}));

// CREATOR DASHBOARD
app.get("/api/creator/dashboard", authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT
      COALESCE((SELECT SUM(amount) FROM wallet_transactions
       WHERE user_id=$1 AND type='creator_earning'),0) AS earnings,
      (SELECT COUNT(*) FROM likes l
       JOIN posts p ON p.id=l.post_id WHERE p.user_id=$1) AS likes,
      (SELECT COUNT(*) FROM follows
       WHERE following_id=$1) AS followers`,
    [req.user.id]
  );

  res.json({ dashboard: result.rows[0] });
}));

// ADMIN DASHBOARD
app.get("/api/admin/dashboard", authRequired, adminRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(`
    SELECT
      (SELECT COUNT(*) FROM users) AS total_users,
      (SELECT COUNT(*) FROM posts) AS total_posts,
      (SELECT COUNT(*) FROM withdrawals
       WHERE status='Pending') AS pending_withdrawals,
      COALESCE((SELECT SUM(amount) FROM wallet_transactions
       WHERE type IN ('creator_earning','referral_bonus')),0) AS approved_earnings
  `);

  res.json({ dashboard: result.rows[0] });
}));

app.get("/api/admin/withdrawals", authRequired, adminRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT w.id,w.user_id,w.amount,w.method,w.account_name,
      w.account_details,w.ifsc,w.status,w.created_at,u.email,u.name
     FROM withdrawals w JOIN users u ON u.id=w.user_id
     ORDER BY w.created_at ASC LIMIT 100`
  );

  res.json({ withdrawals: result.rows });
}));

app.post("/api/admin/withdrawals/:id/status", authRequired, adminRequired, asyncHandler(async (req, res) => {
  const status = String(req.body.status || "");

  if (!["Paid", "Rejected"].includes(status)) {
    return res.status(400).json({
      message: "Status must be Paid or Rejected."
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const result = await client.query(
      "SELECT * FROM withdrawals WHERE id=$1 FOR UPDATE",
      [req.params.id]
    );

    if (!result.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ message: "Withdrawal not found." });
    }

    const withdrawal = result.rows[0];

    if (withdrawal.status !== "Pending") {
      await client.query("ROLLBACK");
      return res.status(409).json({
        message: "This request has already been processed."
      });
    }

    await client.query(
      "UPDATE withdrawals SET status=$1,updated_at=NOW() WHERE id=$2",
      [status, withdrawal.id]
    );

    if (status === "Rejected") {
      await client.query(
        "UPDATE wallets SET balance=balance+$1,updated_at=NOW() WHERE user_id=$2",
        [withdrawal.amount, withdrawal.user_id]
      );

      await client.query(
        `INSERT INTO wallet_transactions
         (user_id,amount,type,description,status)
         VALUES($1,$2,'withdrawal_refund',
         'Withdrawal rejected; amount refunded','Completed')`,
        [withdrawal.user_id, withdrawal.amount]
      );
    }

    await client.query("COMMIT");

    res.json({ message: `Withdrawal marked ${status}.` });
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}));

// ERROR HANDLING
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "API route not found",
    path: req.path
  });
});

app.use((err, req, res, next) => {
  console.error("Request error:", err.stack || err.message || err);

  if (res.headersSent) return next(err);

  const status = err.status || err.statusCode || 500;

  res.status(status).json({
    success: false,
    message: status >= 500
      ? "Server error. Check Render logs."
      : err.message
  });
});

// START SERVER
async function start() {
  try {
    await initializeDatabase();

    app.listen(PORT, "0.0.0.0", () => {
      console.log(`VINOD AVJS ENTERTAINMENT API listening on ${PORT}`);
    });
  } catch (error) {
    console.error("Startup failed:", error);
    process.exit(1);
  }
}

start();
