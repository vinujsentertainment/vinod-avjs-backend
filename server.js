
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

const API_VERSION = "5.0.0";
const PORT = process.env.PORT || 10000;
const SECRET = process.env.JWT_SECRET;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();

const allowedOrigins = [
  "https://vinu-js-frontend.vercel.app",
  "https://vinod-avjs-frontend.vercel.app",
  "http://localhost:3000",
  "http://127.0.0.1:5500"
];

app.use(helmet({ crossOriginResourcePolicy: false }));

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    callback(new Error("Origin not allowed"));
  },
  methods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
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

async function db(sql, params = []) {
  return pool.query(sql, params);
}

function asyncRoute(fn) {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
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
    res.status(401).json({ error: "Invalid or expired login" });
  }
}

function optionalAuth(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.replace(/^Bearer\s+/i, "");

    if (token) req.user = jwt.verify(token, SECRET);
  } catch {}

  next();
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

function validUrl(value) {
  try {
    const u = new URL(String(value || ""));
    return ["http:", "https:"].includes(u.protocol) ? u.href : "";
  } catch {
    return "";
  }
}

async function notify(userId, actorId, kind, body, entityId = null) {
  if (!userId || Number(userId) === Number(actorId)) return;

  await db(
    `INSERT INTO notifications
     (user_id,actor_id,kind,body,entity_id)
     VALUES($1,$2,$3,$4,$5)`,
    [userId, actorId, kind, body, entityId]
  );
}

// ==========================================
// DATABASE SETUP - OLD DATA WILL BE PRESERVED
// ==========================================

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
      PRIMARY KEY(follower_id,following_id),
      CHECK(follower_id<>following_id)
    );

    CREATE TABLE IF NOT EXISTS likes (
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      PRIMARY KEY(user_id,post_id)
    );

    CREATE TABLE IF NOT EXISTS wallet (
      user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      balance NUMERIC(12,2) NOT NULL DEFAULT 0
      CHECK(balance>=0)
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

    CREATE TABLE IF NOT EXISTS comments (
      id BIGSERIAL PRIMARY KEY,
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      content TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS stories (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      media_url TEXT NOT NULL,
      caption TEXT DEFAULT '',
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS messages (
      id BIGSERIAL PRIMARY KEY,
      sender_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      receiver_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      content TEXT NOT NULL,
      read_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS notifications (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      kind TEXT NOT NULL,
      body TEXT NOT NULL,
      entity_id BIGINT,
      read_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS saved_posts (
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      PRIMARY KEY(user_id,post_id)
    );

    CREATE TABLE IF NOT EXISTS blocks (
      blocker_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      blocked_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      PRIMARY KEY(blocker_id,blocked_id),
      CHECK(blocker_id<>blocked_id)
    );

    CREATE TABLE IF NOT EXISTS reports (
      id BIGSERIAL PRIMARY KEY,
      reporter_id INTEGER REFERENCES users(id),
      target_type TEXT NOT NULL,
      target_id BIGINT NOT NULL,
      reason TEXT NOT NULL,
      status TEXT DEFAULT 'Open',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS live_sessions (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      stream_url TEXT DEFAULT '',
      status TEXT DEFAULT 'live',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      ended_at TIMESTAMPTZ
    );

    CREATE TABLE IF NOT EXISTS creator_earnings (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      amount NUMERIC(12,2) NOT NULL,
      source TEXT NOT NULL,
      reference TEXT UNIQUE NOT NULL,
      status TEXT DEFAULT 'Pending',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS gifts (
      id BIGSERIAL PRIMARY KEY,
      sender_id INTEGER REFERENCES users(id),
      creator_id INTEGER REFERENCES users(id),
      gift_name TEXT NOT NULL,
      amount NUMERIC(12,2) NOT NULL,
      payment_reference TEXT UNIQUE,
      status TEXT DEFAULT 'Pending',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS memberships (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      creator_id INTEGER REFERENCES users(id),
      amount NUMERIC(12,2) NOT NULL,
      payment_reference TEXT UNIQUE,
      status TEXT DEFAULT 'Pending',
      expires_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  // SAFE ADDITIONS TO EXISTING TABLES

  await db(`
    ALTER TABLE users
      ADD COLUMN IF NOT EXISTS bio TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS avatar_url TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS is_private BOOLEAN DEFAULT FALSE,
      ADD COLUMN IF NOT EXISTS verified BOOLEAN DEFAULT FALSE;

    ALTER TABLE posts
      ADD COLUMN IF NOT EXISTS content TEXT NOT NULL DEFAULT '',
      ADD COLUMN IF NOT EXISTS image_url TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS video_url TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS post_type TEXT DEFAULT 'post',
      ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW(),
      ADD COLUMN IF NOT EXISTS user_id INTEGER REFERENCES users(id);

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

    CREATE INDEX IF NOT EXISTS comments_post_idx
      ON comments(post_id,id DESC);

    CREATE INDEX IF NOT EXISTS stories_expiry_idx
      ON stories(expires_at);

    CREATE INDEX IF NOT EXISTS messages_pair_idx
      ON messages(sender_id,receiver_id,id DESC);

    CREATE INDEX IF NOT EXISTS notifications_user_idx
      ON notifications(user_id,id DESC);
  `);

  console.log("Database migrations completed");
}

// ==========================================
// HOME AND HEALTH
// ==========================================

app.get("/", (req, res) => {
  res.json({
    app: "VINOD AVJS ENTERTAINMENT",
    status: "Live",
    version: API_VERSION
  });
});

app.get("/api/health", asyncRoute(async (req, res) => {
  await db("SELECT 1");
  res.json({
    status: "ok",
    database: "connected",
    version: API_VERSION
  });
}));

// ==========================================
// REGISTER
// ==========================================

app.post("/api/register", asyncRoute(async (req, res) => {
  const name = String(req.body.name || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const referralCode = String(req.body.referralCode || "")
    .trim().toUpperCase();

  if (
    !name ||
    name.length > 100 ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
    password.length < 8 ||
    password.length > 100
  ) {
    return res.status(400).json({
      error: "Valid name, email and password required"
    });
  }

  const hash = await bcrypt.hash(password, 12);
  const code = crypto.randomBytes(5).toString("hex").toUpperCase();

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    let referredBy = null;

    if (referralCode) {
      const ref = await client.query(
        "SELECT id FROM users WHERE referral_code=$1",
        [referralCode]
      );

      if (ref.rowCount) referredBy = ref.rows[0].id;
    }

    const result = await client.query(
      `INSERT INTO users
       (name,email,password,referral_code,referred_by)
       VALUES($1,$2,$3,$4,$5)
       RETURNING id,name,email,referral_code`,
      [name,email,hash,code,referredBy]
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

    if (e.code === "23505") {
      return res.status(409).json({
        error: "Email already registered"
      });
    }

    throw e;
  } finally {
    client.release();
  }
}));

// ==========================================
// LOGIN
// ==========================================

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

  if (!await bcrypt.compare(password,user.password)) {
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

// ==========================================
// PROFILE
// ==========================================

app.get("/api/me", auth, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT u.id,u.name,u.email,u.referral_code,
      u.bio,u.avatar_url,u.is_private,u.verified,
      COALESCE(w.balance,0) AS balance,
      (SELECT COUNT(*) FROM follows
       WHERE following_id=u.id) AS followers,
      (SELECT COUNT(*) FROM follows
       WHERE follower_id=u.id) AS following
    FROM users u
    LEFT JOIN wallet w ON w.user_id=u.id
    WHERE u.id=$1
  `, [req.user.id]);

  if (!r.rowCount) {
    return res.status(404).json({ error: "User not found" });
  }

  res.json(r.rows[0]);
}));

app.patch("/api/me", auth, asyncRoute(async (req, res) => {
  const name = String(req.body.name || "").trim().slice(0,100);
  const bio = String(req.body.bio || "").trim().slice(0,300);
  const avatar = String(req.body.avatar_url || "").trim();

  if (!name) {
    return res.status(400).json({ error: "Name required" });
  }

  if (avatar && !validUrl(avatar)) {
    return res.status(400).json({ error: "Invalid avatar URL" });
  }

  const r = await db(`
    UPDATE users
    SET name=$1,bio=$2,avatar_url=$3,is_private=$4
    WHERE id=$5
    RETURNING id,name,email,bio,avatar_url,is_private,verified
  `, [name,bio,avatar,!!req.body.is_private,req.user.id]);

  res.json(r.rows[0]);
}));

// ==========================================
// COMMUNITY FEED
// ==========================================

app.get("/api/posts", optionalAuth, asyncRoute(async (req, res) => {
  const userId = req.user?.id || 0;

  const r = await db(`
    SELECT p.id,p.content,p.image_url,p.video_url,
      p.post_type,p.created_at,
      u.id AS user_id,u.name,u.avatar_url,u.verified,
      COUNT(DISTINCT l.user_id)::int AS likes,
      COUNT(DISTINCT c.id)::int AS comments,
      EXISTS(
        SELECT 1 FROM likes x
        WHERE x.post_id=p.id AND x.user_id=$1
      ) AS liked
    FROM posts p
    JOIN users u ON u.id=p.user_id
    LEFT JOIN likes l ON l.post_id=p.id
    LEFT JOIN comments c ON c.post_id=p.id
    WHERE
      (u.is_private=FALSE OR u.id=$1 OR EXISTS(
        SELECT 1 FROM follows f
        WHERE f.follower_id=$1 AND f.following_id=u.id
      ))
      AND NOT EXISTS(
        SELECT 1 FROM blocks b
        WHERE (b.blocker_id=$1 AND b.blocked_id=u.id)
        OR (b.blocker_id=u.id AND b.blocked_id=$1)
      )
    GROUP BY p.id,u.id
    ORDER BY p.created_at DESC
    LIMIT 100
  `, [userId]);

  res.json(r.rows);
}));

// ==========================================
// CREATE POSTS AND REELS
// ==========================================

app.post("/api/posts", auth, asyncRoute(async (req, res) => {
  const content = String(req.body.content || "").trim();
  const image = String(req.body.image_url || "").trim();
  const video = String(req.body.video_url || "").trim();
  const type = String(req.body.post_type || (video ? "reel" : "post"));

  if (!content && !image && !video) {
    return res.status(400).json({ error: "Post content required" });
  }

  if (content.length > 5000) {
    return res.status(400).json({ error: "Post too long" });
  }

  if (image && !validUrl(image)) {
    return res.status(400).json({ error: "Invalid image URL" });
  }

  if (video && !validUrl(video)) {
    return res.status(400).json({ error: "Invalid video URL" });
  }

  if (!["post","reel"].includes(type)) {
    return res.status(400).json({ error: "Invalid post type" });
  }

  const r = await db(`
    INSERT INTO posts(user_id,content,image_url,video_url,post_type)
    VALUES($1,$2,$3,$4,$5)
    RETURNING *
  `, [req.user.id,content,image,video,type]);

  res.status(201).json(r.rows[0]);
}));

// ==========================================
// LIKE / UNLIKE
// ==========================================

app.post("/api/posts/:id/like", auth, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isInteger(id) || id < 1) {
    return res.status(400).json({ error: "Invalid post" });
  }

  const post = await db(
    "SELECT user_id FROM posts WHERE id=$1",
    [id]
  );

  if (!post.rowCount) {
    return res.status(404).json({ error: "Post not found" });
  }

  const old = await db(
    "DELETE FROM likes WHERE user_id=$1 AND post_id=$2 RETURNING user_id",
    [req.user.id,id]
  );

  if (old.rowCount) {
    return res.json({ liked: false });
  }

  await db(
    "INSERT INTO likes(user_id,post_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
    [req.user.id,id]
  );

  await notify(post.rows[0].user_id,req.user.id,
    "like","liked your post",id);

  res.json({ liked: true });
}));

// ==========================================
// COMMENTS
// ==========================================

app.get("/api/posts/:id/comments", asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT c.id,c.content,c.created_at,
      u.id AS user_id,u.name,u.avatar_url
    FROM comments c
    JOIN users u ON u.id=c.user_id
    WHERE c.post_id=$1
    ORDER BY c.id DESC
    LIMIT 100
  `, [Number(req.params.id)]);

  res.json(r.rows);
}));

app.post("/api/posts/:id/comments", auth, asyncRoute(async (req, res) => {
  const postId = Number(req.params.id);
  const content = String(req.body.content || "").trim().slice(0,1000);

  if (!content) {
    return res.status(400).json({ error: "Comment required" });
  }

  const post = await db(
    "SELECT user_id FROM posts WHERE id=$1",
    [postId]
  );

  if (!post.rowCount) {
    return res.status(404).json({ error: "Post not found" });
  }

  const r = await db(`
    INSERT INTO comments(post_id,user_id,content)
    VALUES($1,$2,$3) RETURNING *
  `, [postId,req.user.id,content]);

  await notify(post.rows[0].user_id,req.user.id,
    "comment","commented on your post",postId);

  res.status(201).json(r.rows[0]);
}));

// ==========================================
// FOLLOW / UNFOLLOW
// ==========================================

app.post("/api/users/:id/follow", auth, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isInteger(id) || id < 1 || id === req.user.id) {
    return res.status(400).json({ error: "Invalid user" });
  }

  const user = await db(
    "SELECT id FROM users WHERE id=$1",
    [id]
  );

  if (!user.rowCount) {
    return res.status(404).json({ error: "User not found" });
  }

  const old = await db(
    "DELETE FROM follows WHERE follower_id=$1 AND following_id=$2 RETURNING follower_id",
    [req.user.id,id]
  );

  if (old.rowCount) {
    return res.json({ following: false });
  }

  await db(
    "INSERT INTO follows(follower_id,following_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
    [req.user.id,id]
  );

  await notify(id,req.user.id,"follow","started following you");

  res.json({ following: true });
}));

// ==========================================
// USER SEARCH
// ==========================================

app.get("/api/users/search", auth, asyncRoute(async (req, res) => {
  const search = "%" +
    String(req.query.q || "").trim().slice(0,60)
      .replace(/[%_]/g,"") + "%";

  const r = await db(`
    SELECT u.id,u.name,u.bio,u.avatar_url,u.verified,
      (SELECT COUNT(*)::int FROM follows
       WHERE following_id=u.id) AS followers,
      EXISTS(
        SELECT 1 FROM follows
        WHERE follower_id=$2 AND following_id=u.id
      ) AS following
    FROM users u
    WHERE u.name ILIKE $1
      AND u.id<>$2
      AND NOT EXISTS(
        SELECT 1 FROM blocks b
        WHERE (b.blocker_id=$2 AND b.blocked_id=u.id)
        OR (b.blocker_id=u.id AND b.blocked_id=$2)
      )
    ORDER BY followers DESC
    LIMIT 30
  `, [search,req.user.id]);

  res.json(r.rows);
}));

// ==========================================
// EXPLORE
// ==========================================

app.get("/api/explore", auth, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT p.id,p.content,p.image_url,p.video_url,p.post_type,
      p.created_at,u.id AS user_id,u.name,u.avatar_url,
      COUNT(DISTINCT l.user_id)::int AS likes,
      COUNT(DISTINCT c.id)::int AS comments
    FROM posts p
    JOIN users u ON u.id=p.user_id
    LEFT JOIN likes l ON l.post_id=p.id
    LEFT JOIN comments c ON c.post_id=p.id
    WHERE NOT EXISTS(
      SELECT 1 FROM blocks b
      WHERE (b.blocker_id=$1 AND b.blocked_id=u.id)
      OR (b.blocker_id=u.id AND b.blocked_id=$1)
    )
    GROUP BY p.id,u.id
    ORDER BY likes DESC,p.created_at DESC
    LIMIT 60
  `, [req.user.id]);

  res.json(r.rows);
}));

// ==========================================
// STORIES - 24 HOURS
// ==========================================

app.post("/api/stories", auth, asyncRoute(async (req, res) => {
  const media = validUrl(req.body.media_url);
  const caption = String(req.body.caption || "").slice(0,300);

  if (!media) {
    return res.status(400).json({ error: "Valid media URL required" });
  }

  const r = await db(`
    INSERT INTO stories(user_id,media_url,caption,expires_at)
    VALUES($1,$2,$3,NOW()+INTERVAL '24 hours')
    RETURNING *
  `, [req.user.id,media,caption]);

  res.status(201).json(r.rows[0]);
}));

app.get("/api/stories", auth, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT s.id,s.user_id,s.media_url,s.caption,
      s.created_at,s.expires_at,u.name,u.avatar_url
    FROM stories s
    JOIN users u ON u.id=s.user_id
    WHERE s.expires_at>NOW()
      AND (
        u.is_private=FALSE OR u.id=$1 OR EXISTS(
          SELECT 1 FROM follows f
          WHERE f.follower_id=$1 AND f.following_id=u.id
        )
      )
      AND NOT EXISTS(
        SELECT 1 FROM blocks b
        WHERE (b.blocker_id=$1 AND b.blocked_id=u.id)
        OR (b.blocker_id=u.id AND b.blocked_id=$1)
      )
    ORDER BY s.created_at DESC
    LIMIT 100
  `, [req.user.id]);

  res.json(r.rows);
}));

// ==========================================
// SAVE / UNSAVE POSTS
// ==========================================

app.post("/api/posts/:id/save", auth, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);

  const old = await db(
    "DELETE FROM saved_posts WHERE user_id=$1 AND post_id=$2 RETURNING post_id",
    [req.user.id,id]
  );

  if (old.rowCount) {
    return res.json({ saved: false });
  }

  await db(
    "INSERT INTO saved_posts(user_id,post_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
    [req.user.id,id]
  );

  res.json({ saved: true });
}));

app.get("/api/saved", auth, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT p.*,u.name,u.avatar_url
    FROM saved_posts s
    JOIN posts p ON p.id=s.post_id
    JOIN users u ON u.id=p.user_id
    WHERE s.user_id=$1
    ORDER BY s.created_at DESC
  `, [req.user.id]);

  res.json(r.rows);
}));

// ==========================================
// DIRECT MESSAGES
// ==========================================

app.post("/api/messages/:userId", auth, asyncRoute(async (req, res) => {
  const to = Number(req.params.userId);
  const content = String(req.body.content || "").trim();

  if (
    !Number.isInteger(to) ||
    to < 1 ||
    to === req.user.id ||
    !content ||
    content.length > 2000
  ) {
    return res.status(400).json({ error: "Invalid message" });
  }

  const blocked = await db(`
    SELECT 1 FROM blocks
    WHERE (blocker_id=$1 AND blocked_id=$2)
       OR (blocker_id=$2 AND blocked_id=$1)
  `, [req.user.id,to]);

  if (blocked.rowCount) {
    return res.status(403).json({ error: "Messaging unavailable" });
  }

  const user = await db(
    "SELECT id,is_private FROM users WHERE id=$1",
    [to]
  );

  if (!user.rowCount) {
    return res.status(404).json({ error: "User not found" });
  }

  const r = await db(`
    INSERT INTO messages(sender_id,receiver_id,content)
    VALUES($1,$2,$3) RETURNING *
  `, [req.user.id,to,content]);

  await notify(to,req.user.id,"message","sent you a message",r.rows[0].id);

  res.status(201).json(r.rows[0]);
}));

app.get("/api/messages/:userId", auth, asyncRoute(async (req, res) => {
  const to = Number(req.params.userId);

  const blocked = await db(`
    SELECT 1 FROM blocks
    WHERE (blocker_id=$1 AND blocked_id=$2)
       OR (blocker_id=$2 AND blocked_id=$1)
  `, [req.user.id,to]);

  if (blocked.rowCount) {
    return res.status(403).json({ error: "Messaging unavailable" });
  }

  const r = await db(`
    SELECT id,sender_id,receiver_id,content,created_at,read_at
    FROM messages
    WHERE (sender_id=$1 AND receiver_id=$2)
       OR (sender_id=$2 AND receiver_id=$1)
    ORDER BY id ASC LIMIT 300
  `, [req.user.id,to]);

  await db(`
    UPDATE messages SET read_at=NOW()
    WHERE sender_id=$1 AND receiver_id=$2 AND read_at IS NULL
  `, [to,req.user.id]);

  res.json(r.rows);
}));

// ==========================================
// NOTIFICATIONS
// ==========================================

app.get("/api/notifications", auth, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT n.*,u.name AS actor_name,u.avatar_url AS actor_avatar
    FROM notifications n
    LEFT JOIN users u ON u.id=n.actor_id
    WHERE n.user_id=$1
    ORDER BY n.id DESC LIMIT 100
  `, [req.user.id]);

  res.json(r.rows);
}));

app.post("/api/notifications/read", auth, asyncRoute(async (req, res) => {
  await db(`
    UPDATE notifications SET read_at=NOW()
    WHERE user_id=$1 AND read_at IS NULL
  `, [req.user.id]);

  res.json({ ok: true });
}));

// ==========================================
// BLOCK / UNBLOCK
// ==========================================

app.post("/api/users/:id/block", auth, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isInteger(id) || id < 1 || id === req.user.id) {
    return res.status(400).json({ error: "Invalid user" });
  }

  await db(
    "INSERT INTO blocks(blocker_id,blocked_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
    [req.user.id,id]
  );

  await db(`
    DELETE FROM follows
    WHERE (follower_id=$1 AND following_id=$2)
       OR (follower_id=$2 AND following_id=$1)
  `, [req.user.id,id]);

  res.json({ blocked: true });
}));

app.delete("/api/users/:id/block", auth, asyncRoute(async (req, res) => {
  await db(
    "DELETE FROM blocks WHERE blocker_id=$1 AND blocked_id=$2",
    [req.user.id,Number(req.params.id)]
  );

  res.json({ blocked: false });
}));

// ==========================================
// REPORT POSTS / USERS / COMMENTS
// ==========================================

app.post("/api/reports", auth, asyncRoute(async (req, res) => {
  const type = String(req.body.target_type || "");
  const target = Number(req.body.target_id);
  const reason = String(req.body.reason || "").trim().slice(0,500);

  if (
    !["post","user","comment"].includes(type) ||
    !Number.isInteger(target) ||
    target < 1 ||
    !reason
  ) {
    return res.status(400).json({ error: "Invalid report details" });
  }

  await db(`
    INSERT INTO reports(reporter_id,target_type,target_id,reason)
    VALUES($1,$2,$3,$4)
  `, [req.user.id,type,target,reason]);

  res.status(201).json({ message: "Report submitted for review" });
}));

// ==========================================
// LIVE STREAM SESSION MANAGEMENT
// ==========================================

app.get("/api/live", asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT l.id,l.user_id,l.title,l.stream_url,l.created_at,
      u.name,u.avatar_url
    FROM live_sessions l
    JOIN users u ON u.id=l.user_id
    WHERE l.status='live'
    ORDER BY l.id DESC LIMIT 50
  `);

  res.json(r.rows);
}));

app.post("/api/live", auth, asyncRoute(async (req, res) => {
  const title = String(req.body.title || "").trim().slice(0,120);
  const stream = String(req.body.stream_url || "").trim();

  if (!title) {
    return res.status(400).json({ error: "Live title required" });
  }

  if (stream && !validUrl(stream)) {
    return res.status(400).json({ error: "Invalid stream URL" });
  }

  const r = await db(`
    INSERT INTO live_sessions(user_id,title,stream_url)
    VALUES($1,$2,$3) RETURNING *
  `, [req.user.id,title,stream]);

  res.status(201).json(r.rows[0]);
}));

app.post("/api/live/:id/end", auth, asyncRoute(async (req, res) => {
  const r = await db(`
    UPDATE live_sessions
    SET status='ended',ended_at=NOW()
    WHERE id=$1 AND user_id=$2 AND status='live'
    RETURNING id
  `, [Number(req.params.id),req.user.id]);

  if (!r.rowCount) {
    return res.status(404).json({ error: "Live session not found" });
  }

  res.json({ ended: true });
}));

// ==========================================
// WALLET
// ==========================================

app.get("/api/wallet", auth, asyncRoute(async (req, res) => {
  const [w,t] = await Promise.all([
    db("SELECT balance FROM wallet WHERE user_id=$1",[req.user.id]),
    db(`
      SELECT amount,type,description,created_at
      FROM transactions
      WHERE user_id=$1 ORDER BY id DESC LIMIT 50
    `, [req.user.id])
  ]);

  res.json({
    balance: w.rows[0]?.balance || 0,
    transactions: t.rows
  });
}));

// ==========================================
// WITHDRAWAL REQUEST
// ==========================================

app.post("/api/withdraw", auth, asyncRoute(async (req, res) => {
  const amount = Number(req.body.amount);
  const method = String(req.body.method || "");
  const details = String(req.body.account_details || "").trim();

  if (
    !Number.isFinite(amount) ||
    amount < 100 ||
    amount > 100000 ||
    !["UPI","Bank"].includes(method) ||
    details.length < 5 ||
    details.length > 500
  ) {
    return res.status(400).json({
      error: "Minimum withdrawal ₹100. Enter valid UPI or bank details."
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
      [amount,req.user.id]
    );

    const r = await client.query(`
      INSERT INTO withdrawals(user_id,amount,method,account_details)
      VALUES($1,$2,$3,$4) RETURNING id,status
    `, [req.user.id,amount,method,details]);

    await client.query(`
      INSERT INTO transactions
      (user_id,amount,type,description,reference)
      VALUES($1,$2,'withdrawal','Withdrawal request',$3)
    `, [req.user.id,-amount,"WD-"+r.rows[0].id]);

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

app.get("/api/withdrawals", auth, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT id,amount,method,status,created_at
    FROM withdrawals
    WHERE user_id=$1 ORDER BY id DESC
  `, [req.user.id]);

  res.json(r.rows);
}));

// ==========================================
// REFERRAL INFORMATION
// ==========================================

app.get("/api/referral", auth, asyncRoute(async (req, res) => {
  const user = await db(
    "SELECT referral_code FROM users WHERE id=$1",
    [req.user.id]
  );

  const count = await db(
    "SELECT COUNT(*)::int AS total FROM users WHERE referred_by=$1",
    [req.user.id]
  );

  res.json({
    referral_code: user.rows[0]?.referral_code,
    referrals: count.rows[0]?.total || 0,
    reward_status: "Verification required"
  });
}));

// ==========================================
// ADMIN DASHBOARD
// ==========================================

app.get("/api/admin/dashboard", auth, admin, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT
      (SELECT COUNT(*) FROM users)::int AS users,
      (SELECT COUNT(*) FROM posts)::int AS posts,
      (SELECT COUNT(*) FROM stories WHERE expires_at>NOW())::int AS active_stories,
      (SELECT COUNT(*) FROM live_sessions WHERE status='live')::int AS live_now,
      (SELECT COALESCE(SUM(balance),0) FROM wallet) AS wallet_balance,
      (SELECT COUNT(*) FROM withdrawals WHERE status='Pending')::int AS pending_withdrawals,
      (SELECT COUNT(*) FROM reports WHERE status='Open')::int AS open_reports
  `);

  res.json(r.rows[0]);
}));

// ==========================================
// ADMIN - CREDIT VERIFIED EARNINGS
// ==========================================

app.post("/api/admin/credit", auth, admin, asyncRoute(async (req, res) => {
  const userId = Number(req.body.user_id);
  const amount = Number(req.body.amount);
  const description = String(
    req.body.description || "Verified earning"
  ).slice(0,200);
  const reference = String(req.body.reference || "").trim();

  if (
    !Number.isInteger(userId) ||
    userId < 1 ||
    !Number.isFinite(amount) ||
    amount <= 0 ||
    amount > 100000 ||
    !reference ||
    reference.length > 200
  ) {
    return res.status(400).json({ error: "Invalid earning details" });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const user = await client.query(
      "SELECT id FROM users WHERE id=$1",
      [userId]
    );

    if (!user.rowCount) {
      throw new Error("User not found");
    }

    const existing = await client.query(
      "SELECT id FROM transactions WHERE reference=$1",
      [reference]
    );

    if (existing.rowCount) {
      throw new Error("Duplicate earning reference");
    }

    await client.query(`
      INSERT INTO transactions
      (user_id,amount,type,description,reference)
      VALUES($1,$2,'earning',$3,$4)
    `, [userId,amount,description,reference]);

    await client.query(`
      INSERT INTO wallet(user_id,balance)
      VALUES($1,$2)
      ON CONFLICT(user_id)
      DO UPDATE SET balance=wallet.balance+EXCLUDED.balance
    `, [userId,amount]);

    await client.query("COMMIT");

    res.json({ message: "Verified earning credited" });

  } catch (e) {
    await client.query("ROLLBACK");

    if (e.message.includes("Duplicate")) {
      return res.status(409).json({ error: e.message });
    }

    throw e;
  } finally {
    client.release();
  }
}));

// ==========================================
// ADMIN - VIEW WITHDRAWALS
// ==========================================

app.get("/api/admin/withdrawals", auth, admin, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT w.id,w.user_id,w.amount,w.method,w.status,
      w.created_at,u.name,u.email
    FROM withdrawals w
    JOIN users u ON u.id=w.user_id
    ORDER BY w.id DESC LIMIT 200
  `);

  res.json(r.rows);
}));

// ==========================================
// ADMIN - APPROVE / PAY / REJECT
// ==========================================

app.patch("/api/admin/withdrawals/:id", auth, admin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  const status = String(req.body.status || "");

  if (
    !Number.isInteger(id) ||
    id < 1 ||
    !["Approved","Paid","Rejected"].includes(status)
  ) {
    return res.status(400).json({ error: "Invalid request" });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const r = await client.query(
      "SELECT * FROM withdrawals WHERE id=$1 FOR UPDATE",
      [id]
    );

    if (!r.rowCount) {
      throw new Error("Withdrawal not found");
    }

    const item = r.rows[0];

    if (["Paid","Rejected"].includes(item.status)) {
      throw new Error("Withdrawal already closed");
    }

    if (status === "Rejected") {
      await client.query(
        "UPDATE wallet SET balance=balance+$1 WHERE user_id=$2",
        [item.amount,item.user_id]
      );

      await client.query(`
        INSERT INTO transactions
        (user_id,amount,type,description,reference)
        VALUES($1,$2,'refund','Withdrawal rejected',$3)
        ON CONFLICT(reference) DO NOTHING
      `, [item.user_id,item.amount,"WR-"+item.id]);
    }

    await client.query(
      "UPDATE withdrawals SET status=$1 WHERE id=$2",
      [status,id]
    );

    await client.query("COMMIT");

    res.json({ message: "Withdrawal updated",status });

  } catch (e) {
    await client.query("ROLLBACK");

    if (
      e.message === "Withdrawal not found" ||
      e.message === "Withdrawal already closed"
    ) {
      return res.status(400).json({ error: e.message });
    }

    throw e;
  } finally {
    client.release();
  }
}));

// ==========================================
// ADMIN - REPORT MANAGEMENT
// ==========================================

app.get("/api/admin/reports", auth, admin, asyncRoute(async (req, res) => {
  const r = await db(
    "SELECT * FROM reports WHERE status='Open' ORDER BY id DESC LIMIT 200"
  );

  res.json(r.rows);
}));

app.patch("/api/admin/reports/:id", auth, admin, asyncRoute(async (req, res) => {
  const status = String(req.body.status || "");

  if (!["Reviewed","Resolved","Dismissed"].includes(status)) {
    return res.status(400).json({ error: "Invalid report status" });
  }

  const r = await db(
    "UPDATE reports SET status=$1 WHERE id=$2 RETURNING id,status",
    [status,Number(req.params.id)]
  );

  if (!r.rowCount) {
    return res.status(404).json({ error: "Report not found" });
  }

  res.json(r.rows[0]);
}));

// ==========================================
// 404
// ==========================================

app.use((req, res) => {
  res.status(404).json({ error: "API route not found" });
}));

// ==========================================
// ERROR HANDLER
// ==========================================

app.use((err, req, res, next) => {
  console.error("API error:",err.message);

  if (res.headersSent) return next(err);

  if (err.code === "23505") {
    return res.status(409).json({ error: "Duplicate record" });
  }

  res.status(500).json({
    error: "Server error. Please try again."
  });
});


/* ==========================================
   START SERVER - RENDER FIX
========================================== */

async function start() {
  try {
    if (!SECRET || SECRET.length < 32) {
      throw new Error("JWT_SECRET must be at least 32 characters");
    }

    if (!process.env.DATABASE_URL) {
      throw new Error("DATABASE_URL is missing");
    }

    // Database connection check
    await db("SELECT 1");
    console.log("PostgreSQL connected successfully");

    // Create tables and run migrations
    await setup();
    console.log("Database setup completed");

    // Render provides PORT automatically
    const PORT = Number(process.env.PORT) || 10000;

    const server = app.listen(PORT, "0.0.0.0", () => {
      console.log("VINOD AVJS ENTERTAINMENT is LIVE");
      console.log("Listening on port:", PORT);
    });

    server.on("error", (err) => {
      console.error("SERVER LISTEN ERROR:", err);
      process.exit(1);
    });

    server.keepAliveTimeout = 65000;
    server.headersTimeout = 66000;

  } catch (err) {
    console.error("SERVER STARTUP FAILED:", err);
    process.exit(1);
  }
}

start();
