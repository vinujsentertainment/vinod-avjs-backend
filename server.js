'use strict';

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

const PORT = process.env.PORT || 10000;
const SECRET = process.env.JWT_SECRET;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();

const allowedOrigins = [
  "https://vinu-js-frontend.vercel.app",
  "https://vinod-avjs-frontend.vercel.app",
  "http://localhost:3000",
  "http://127.0.0.1:5500",
  ...(process.env.FRONTEND_URL ? [process.env.FRONTEND_URL] : [])
];

app.use(helmet({ crossOriginResourcePolicy: false }));

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    return callback(new Error("Origin not allowed by CORS"));
  },
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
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
  return (req, res, next) =>
    Promise.resolve(fn(req, res, next)).catch(next);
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
    return res.status(401).json({
      error: "Invalid or expired login"
    });
  }
}

function admin(req, res, next) {
  if (!ADMIN_EMAIL || req.user.email !== ADMIN_EMAIL) {
    return res.status(403).json({
      error: "Admin access denied"
    });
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

function validId(value) {
  const id = Number(value);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
}

function cleanText(value, max = 5000) {
  return String(value || "").trim().slice(0, max);
}

function makeCode() {
  return crypto.randomBytes(5).toString("hex").toUpperCase();
}

async function notify(userId, actorId, type, message, postId = null) {
  if (!userId || userId === actorId) return;

  await db(
    `INSERT INTO notifications
     (user_id,actor_id,type,message,post_id)
     VALUES($1,$2,$3,$4,$5)`,
    [userId, actorId, type, message, postId]
  );
}

// DATABASE SETUP
// Existing tables and records are preserved.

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
      PRIMARY KEY (follower_id,following_id),
      CHECK (follower_id <> following_id)
    );

    CREATE TABLE IF NOT EXISTS likes (
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      PRIMARY KEY (user_id,post_id)
    );

    CREATE TABLE IF NOT EXISTS wallet (
      user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      balance NUMERIC(12,2) NOT NULL DEFAULT 0 CHECK(balance >= 0)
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

  await db(`
    ALTER TABLE users ADD COLUMN IF NOT EXISTS username TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS bio TEXT DEFAULT '';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar TEXT DEFAULT '';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS website TEXT DEFAULT '';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS is_private BOOLEAN DEFAULT FALSE;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS verified BOOLEAN DEFAULT FALSE;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS referral_code TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS referred_by INTEGER REFERENCES users(id);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW();

    ALTER TABLE posts ADD COLUMN IF NOT EXISTS content TEXT NOT NULL DEFAULT '';
    ALTER TABLE posts ADD COLUMN IF NOT EXISTS image_url TEXT DEFAULT '';
    ALTER TABLE posts ADD COLUMN IF NOT EXISTS media_type TEXT DEFAULT 'image';
    ALTER TABLE posts ADD COLUMN IF NOT EXISTS location TEXT DEFAULT '';
    ALTER TABLE posts ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW();
    ALTER TABLE posts ADD COLUMN IF NOT EXISTS user_id INTEGER REFERENCES users(id);

    ALTER TABLE wallet ADD COLUMN IF NOT EXISTS balance NUMERIC(12,2) DEFAULT 0;
    ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS status TEXT DEFAULT 'Pending';
  `);

  // Fill missing usernames without changing existing usernames.
  await db(`
    UPDATE users
    SET username = 'user' || id
    WHERE username IS NULL OR TRIM(username) = ''
  `);

  // Fill missing referral codes for older accounts.
  const missingCodes = await db(
    "SELECT id FROM users WHERE referral_code IS NULL OR referral_code=''"
  );

  for (const user of missingCodes.rows) {
    await db(
      "UPDATE users SET referral_code=$1 WHERE id=$2",
      [makeCode(), user.id]
    );
  }

  await db(`
    CREATE TABLE IF NOT EXISTS comments (
      id BIGSERIAL PRIMARY KEY,
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      content TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS saved_posts (
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      PRIMARY KEY(user_id,post_id)
    );

    CREATE TABLE IF NOT EXISTS stories (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      media_url TEXT NOT NULL,
      caption TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      expires_at TIMESTAMPTZ DEFAULT (NOW() + INTERVAL '24 hours')
    );

    CREATE TABLE IF NOT EXISTS story_views (
      story_id BIGINT REFERENCES stories(id) ON DELETE CASCADE,
      viewer_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      viewed_at TIMESTAMPTZ DEFAULT NOW(),
      PRIMARY KEY(story_id,viewer_id)
    );

    CREATE TABLE IF NOT EXISTS notifications (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      type TEXT NOT NULL,
      message TEXT NOT NULL,
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      is_read BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS messages (
      id BIGSERIAL PRIMARY KEY,
      sender_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      receiver_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      content TEXT NOT NULL,
      is_read BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      CHECK(sender_id <> receiver_id)
    );

    CREATE TABLE IF NOT EXISTS post_reports (
      id BIGSERIAL PRIMARY KEY,
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      reporter_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      reason TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(post_id,reporter_id)
    );
  `);

  await db(`
    CREATE INDEX IF NOT EXISTS posts_created_idx
      ON posts(created_at DESC);
    CREATE INDEX IF NOT EXISTS posts_user_idx
      ON posts(user_id,created_at DESC);
    CREATE INDEX IF NOT EXISTS transactions_user_idx
      ON transactions(user_id,id DESC);
    CREATE INDEX IF NOT EXISTS withdrawals_user_idx
      ON withdrawals(user_id,id DESC);
    CREATE INDEX IF NOT EXISTS comments_post_idx
      ON comments(post_id,created_at);
    CREATE INDEX IF NOT EXISTS stories_expiry_idx
      ON stories(expires_at);
    CREATE INDEX IF NOT EXISTS notifications_user_idx
      ON notifications(user_id,id DESC);
    CREATE INDEX IF NOT EXISTS messages_pair_idx
      ON messages(sender_id,receiver_id,id DESC);
  `);

  // This index is safe because username is populated above.
  await db(`
    CREATE UNIQUE INDEX IF NOT EXISTS users_username_unique_idx
    ON users(LOWER(username))
    WHERE username IS NOT NULL
  `);

  console.log("Database setup and migrations completed");
}

// HOME AND HEALTH

app.get("/", (req, res) => {
  res.json({
    app: "VINOD AVJS ENTERTAINMENT",
    status: "Live",
    version: "6.0.0"
  });
});

app.get("/api/health", asyncRoute(async (req, res) => {
  await db("SELECT 1");
  res.json({
    success: true,
    status: "ok",
    database: "connected",
    version: "6.0.0"
  });
}));

// REGISTER

app.post("/api/register", asyncRoute(async (req, res) => {
  const name = cleanText(req.body.name, 100);
  const email = cleanText(req.body.email, 200).toLowerCase();
  const password = String(req.body.password || "");
  const referralCode = cleanText(
    req.body.referralCode || req.body.referral_code,
    50
  ).toUpperCase();

  if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      password.length < 8) {
    return res.status(400).json({
      error: "Valid name, email and password of at least 8 characters required"
    });
  }

  const existing = await db(
    "SELECT id FROM users WHERE email=$1",
    [email]
  );

  if (existing.rowCount) {
    return res.status(409).json({ error: "Email already registered" });
  }

  let referredBy = null;

  if (referralCode) {
    const ref = await db(
      "SELECT id FROM users WHERE referral_code=$1",
      [referralCode]
    );
    if (ref.rowCount) referredBy = ref.rows[0].id;
  }

  const hash = await bcrypt.hash(password, 12);
  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const code = makeCode();

    const result = await client.query(
      `INSERT INTO users
       (name,email,password,referral_code,referred_by,username)
       VALUES($1,$2,$3,$4,$5,$6)
       RETURNING id,name,email,referral_code,username`,
      [name, email, hash, code, referredBy, "user" + makeCode().toLowerCase()]
    );

    const user = result.rows[0];

    await client.query(
      "INSERT INTO wallet(user_id,balance) VALUES($1,0) ON CONFLICT DO NOTHING",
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
      return res.status(409).json({ error: "Email or username already exists" });
    }
    throw e;
  } finally {
    client.release();
  }
}));

// LOGIN

app.post("/api/login", asyncRoute(async (req, res) => {
  const email = cleanText(req.body.email, 200).toLowerCase();
  const password = String(req.body.password || "");

  const result = await db(
    "SELECT * FROM users WHERE email=$1",
    [email]
  );

  if (!result.rowCount ||
      !await bcrypt.compare(password, result.rows[0].password)) {
    return res.status(401).json({ error: "Invalid login" });
  }

  const user = result.rows[0];

  res.json({
    token: tokenFor(user),
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      username: user.username,
      referral_code: user.referral_code
    }
  });
}));

// MY PROFILE

app.get("/api/me", auth, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT u.id,u.name,u.email,u.username,u.bio,u.avatar,u.website,
      u.is_private,u.verified,u.referral_code,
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

// UPDATE PROFILE

app.patch("/api/me", auth, asyncRoute(async (req, res) => {
  const name = req.body.name === undefined
    ? null : cleanText(req.body.name, 100);

  const username = req.body.username === undefined
    ? null : cleanText(req.body.username, 30).toLowerCase();

  const bio = req.body.bio === undefined
    ? null : cleanText(req.body.bio, 500);

  const avatar = req.body.avatar === undefined
    ? (req.body.avatar_url === undefined ? null : cleanText(req.body.avatar_url, 2000))
    : cleanText(req.body.avatar, 2000);

  const website = req.body.website === undefined
    ? null : cleanText(req.body.website, 500);

  const isPrivate = req.body.is_private === undefined
    ? null : Boolean(req.body.is_private);

  if (username && !/^[a-z0-9_.]{3,30}$/.test(username)) {
    return res.status(400).json({
      error: "Username must be 3-30 characters: letters, numbers, dot or underscore"
    });
  }

  try {
    const r = await db(`
      UPDATE users SET
        name=COALESCE($1,name),
        username=COALESCE($2,username),
        bio=COALESCE($3,bio),
        avatar=COALESCE($4,avatar),
        website=COALESCE($5,website),
        is_private=COALESCE($6,is_private)
      WHERE id=$7
      RETURNING id,name,email,username,bio,avatar,website,is_private,verified,referral_code
    `, [name, username, bio, avatar, website, isPrivate, req.user.id]);

    res.json(r.rows[0]);
  } catch (e) {
    if (e.code === "23505") {
      return res.status(409).json({ error: "Username already taken" });
    }
    throw e;
  }
}));

// SEARCH USERS

app.get("/api/users/search", auth, asyncRoute(async (req, res) => {
  const q = cleanText(req.query.q, 50);

  if (!q) return res.json([]);

  const r = await db(`
    SELECT id,name,username,avatar,verified
    FROM users
    WHERE id<>$1 AND (
      name ILIKE $2 OR username ILIKE $2
    )
    ORDER BY name
    LIMIT 30
  `, [req.user.id, "%" + q + "%"]);

  res.json(r.rows);
}));

// USER PROFILE

app.get("/api/users/:id", auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  if (!id) return res.status(400).json({ error: "Invalid user" });

  const r = await db(`
    SELECT u.id,u.name,u.username,u.bio,u.avatar,u.website,u.verified,
      u.is_private,
      (SELECT COUNT(*)::int FROM posts p WHERE p.user_id=u.id) AS posts_count,
      (SELECT COUNT(*)::int FROM follows f WHERE f.following_id=u.id) AS followers_count,
      (SELECT COUNT(*)::int FROM follows f WHERE f.follower_id=u.id) AS following_count,
      EXISTS(
        SELECT 1 FROM follows f
        WHERE f.follower_id=$2 AND f.following_id=u.id
      ) AS is_following
    FROM users u WHERE u.id=$1
  `, [id, req.user.id]);

  if (!r.rowCount) return res.status(404).json({ error: "User not found" });

  const profile = r.rows[0];
  const canView = !profile.is_private || profile.is_following || id === req.user.id;

  res.json({ ...profile, can_view_posts: canView });
}));

// FOLLOW / UNFOLLOW

app.post("/api/users/:id/follow", auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);

  if (!id || id === Number(req.user.id)) {
    return res.status(400).json({ error: "Invalid user" });
  }

  const target = await db(
    "SELECT id FROM users WHERE id=$1",
    [id]
  );

  if (!target.rowCount) {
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

  await notify(id, req.user.id, "follow", "Started following you");

  res.json({ following: true });
}));

// FOLLOWERS / FOLLOWING

app.get("/api/users/:id/followers", auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  if (!id) return res.status(400).json({ error: "Invalid user" });

  const r = await db(`
    SELECT u.id,u.name,u.username,u.avatar,u.verified
    FROM follows f JOIN users u ON u.id=f.follower_id
    WHERE f.following_id=$1
    ORDER BY u.name LIMIT 200
  `, [id]);

  res.json(r.rows);
}));

app.get("/api/users/:id/following", auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  if (!id) return res.status(400).json({ error: "Invalid user" });

  const r = await db(`
    SELECT u.id,u.name,u.username,u.avatar,u.verified
    FROM follows f JOIN users u ON u.id=f.following_id
    WHERE f.follower_id=$1
    ORDER BY u.name LIMIT 200
  `, [id]);

  res.json(r.rows);
}));

// COMMUNITY FEED

app.get("/api/posts", asyncRoute(async (req, res) => {
  const viewerId = validId(req.query.viewer_id);

  const r = await db(`
    SELECT p.id,p.content,p.image_url,p.media_type,p.location,p.created_at,
      u.id AS user_id,u.name,u.username,u.avatar,u.verified,
      COUNT(DISTINCT l.user_id)::int AS likes,
      COUNT(DISTINCT c.id)::int AS comments,
      EXISTS(
        SELECT 1 FROM likes my
        WHERE my.post_id=p.id AND my.user_id=$1
      ) AS liked
    FROM posts p
    JOIN users u ON u.id=p.user_id
    LEFT JOIN likes l ON l.post_id=p.id
    LEFT JOIN comments c ON c.post_id=p.id
    WHERE u.is_private=FALSE
       OR u.id=$1
       OR EXISTS(
          SELECT 1 FROM follows f
          WHERE f.follower_id=$1 AND f.following_id=u.id
       )
    GROUP BY p.id,u.id
    ORDER BY p.created_at DESC
    LIMIT 100
  `, [viewerId]);

  res.json(r.rows);
}));

// CREATE POST

app.post("/api/posts", auth, asyncRoute(async (req, res) => {
  const content = cleanText(req.body.content, 5000);
  const image = cleanText(req.body.image_url || req.body.media_url, 2000);
  const mediaType = cleanText(req.body.media_type || "image", 20);
  const location = cleanText(req.body.location, 150);

  if (!content && !image) {
    return res.status(400).json({ error: "Post content required" });
  }

  if (image && !/^https?:\/\//i.test(image)) {
    return res.status(400).json({ error: "Image URL must use HTTP or HTTPS" });
  }

  const r = await db(`
    INSERT INTO posts(user_id,content,image_url,media_type,location)
    VALUES($1,$2,$3,$4,$5) RETURNING *
  `, [req.user.id, content, image, mediaType, location]);

  res.status(201).json(r.rows[0]);
}));

// USER POSTS

app.get("/api/users/:id/posts", auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  if (!id) return res.status(400).json({ error: "Invalid user" });

  const access = await db(`
    SELECT is_private FROM users WHERE id=$1
  `, [id]);

  if (!access.rowCount) return res.status(404).json({ error: "User not found" });

  if (access.rows[0].is_private && id !== Number(req.user.id)) {
    const follow = await db(
      "SELECT 1 FROM follows WHERE follower_id=$1 AND following_id=$2",
      [req.user.id, id]
    );
    if (!follow.rowCount) {
      return res.status(403).json({ error: "Private account" });
    }
  }

  const r = await db(`
    SELECT p.*,u.name,u.username,u.avatar,
      (SELECT COUNT(*)::int FROM likes l WHERE l.post_id=p.id) AS likes,
      (SELECT COUNT(*)::int FROM comments c WHERE c.post_id=p.id) AS comments
    FROM posts p JOIN users u ON u.id=p.user_id
    WHERE p.user_id=$1 ORDER BY p.created_at DESC LIMIT 100
  `, [id]);

  res.json(r.rows);
}));

// DELETE OWN POST

app.delete("/api/posts/:id", auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  if (!id) return res.status(400).json({ error: "Invalid post" });

  const r = await db(
    "DELETE FROM posts WHERE id=$1 AND user_id=$2 RETURNING id",
    [id, req.user.id]
  );

  if (!r.rowCount) return res.status(404).json({ error: "Post not found or not yours" });

  res.json({ success: true, message: "Post deleted" });
}));

// LIKE / UNLIKE

app.post("/api/posts/:id/like", auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  if (!id) return res.status(400).json({ error: "Invalid post" });

  const post = await db(
    "SELECT user_id FROM posts WHERE id=$1",
    [id]
  );

  if (!post.rowCount) return res.status(404).json({ error: "Post not found" });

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

  await notify(post.rows[0].user_id, req.user.id, "like", "Liked your post", id);

  res.json({ liked: true });
}));

// COMMENTS

app.get("/api/posts/:id/comments", auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  if (!id) return res.status(400).json({ error: "Invalid post" });

  const r = await db(`
    SELECT c.id,c.post_id,c.user_id,c.content,c.created_at,
      u.name,u.username,u.avatar
    FROM comments c JOIN users u ON u.id=c.user_id
    WHERE c.post_id=$1 ORDER BY c.created_at ASC LIMIT 200
  `, [id]);

  res.json(r.rows);
}));

app.post("/api/posts/:id/comments", auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  const content = cleanText(req.body.content, 2000);

  if (!id || !content) {
    return res.status(400).json({ error: "Post and comment are required" });
  }

  const post = await db(
    "SELECT user_id FROM posts WHERE id=$1",
    [id]
  );

  if (!post.rowCount) return res.status(404).json({ error: "Post not found" });

  const r = await db(`
    INSERT INTO comments(post_id,user_id,content)
    VALUES($1,$2,$3) RETURNING *
  `, [id, req.user.id, content]);

  await notify(post.rows[0].user_id, req.user.id, "comment", "Commented on your post", id);

  res.status(201).json(r.rows[0]);
}));

app.delete("/api/comments/:id", auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  if (!id) return res.status(400).json({ error: "Invalid comment" });

  const r = await db(
    "DELETE FROM comments WHERE id=$1 AND user_id=$2 RETURNING id",
    [id, req.user.id]
  );

  if (!r.rowCount) return res.status(404).json({ error: "Comment not found or not yours" });

  res.json({ success: true });
}));

// SAVE / UNSAVE POSTS

app.post("/api/posts/:id/save", auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  if (!id) return res.status(400).json({ error: "Invalid post" });

  const post = await db("SELECT id FROM posts WHERE id=$1", [id]);
  if (!post.rowCount) return res.status(404).json({ error: "Post not found" });

  const old = await db(
    "SELECT 1 FROM saved_posts WHERE user_id=$1 AND post_id=$2",
    [req.user.id, id]
  );

  if (old.rowCount) {
    await db(
      "DELETE FROM saved_posts WHERE user_id=$1 AND post_id=$2",
      [req.user.id, id]
    );
    return res.json({ saved: false });
  }

  await db(
    "INSERT INTO saved_posts(user_id,post_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
    [req.user.id, id]
  );

  res.json({ saved: true });
}));

app.get("/api/saved", auth, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT p.*,u.name,u.username,u.avatar,s.created_at AS saved_at
    FROM saved_posts s
    JOIN posts p ON p.id=s.post_id
    JOIN users u ON u.id=p.user_id
    WHERE s.user_id=$1 ORDER BY s.created_at DESC LIMIT 100
  `, [req.user.id]);

  res.json(r.rows);
}));

// STORIES: 24-HOUR STORIES

app.post("/api/stories", auth, asyncRoute(async (req, res) => {
  const mediaUrl = cleanText(req.body.media_url || req.body.image_url, 2000);
  const caption = cleanText(req.body.caption, 500);

  if (!mediaUrl || !/^https?:\/\//i.test(mediaUrl)) {
    return res.status(400).json({ error: "Valid story media URL required" });
  }

  const r = await db(`
    INSERT INTO stories(user_id,media_url,caption)
    VALUES($1,$2,$3) RETURNING *
  `, [req.user.id, mediaUrl, caption]);

  res.status(201).json(r.rows[0]);
}));

app.get("/api/stories", auth, asyncRoute(async (req, res) => {
  await db("DELETE FROM stories WHERE expires_at <= NOW()");

  const r = await db(`
    SELECT s.id,s.user_id,s.media_url,s.caption,s.created_at,s.expires_at,
      u.name,u.username,u.avatar,
      (SELECT COUNT(*)::int FROM story_views v WHERE v.story_id=s.id) AS views
    FROM stories s JOIN users u ON u.id=s.user_id
    WHERE s.expires_at>NOW()
      AND (
        s.user_id=$1 OR u.is_private=FALSE OR EXISTS(
          SELECT 1 FROM follows f
          WHERE f.follower_id=$1 AND f.following_id=s.user_id
        )
      )
    ORDER BY s.created_at DESC LIMIT 100
  `, [req.user.id]);

  res.json(r.rows);
}));

app.post("/api/stories/:id/view", auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  if (!id) return res.status(400).json({ error: "Invalid story" });

  const story = await db(
    "SELECT user_id FROM stories WHERE id=$1 AND expires_at>NOW()",
    [id]
  );

  if (!story.rowCount) return res.status(404).json({ error: "Story not found or expired" });

  await db(`
    INSERT INTO story_views(story_id,viewer_id)
    VALUES($1,$2) ON CONFLICT DO NOTHING
  `, [id, req.user.id]);

  res.json({ viewed: true });
}));

app.get("/api/stories/:id/views", auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  if (!id) return res.status(400).json({ error: "Invalid story" });

  const owner = await db(
    "SELECT user_id FROM stories WHERE id=$1",
    [id]
  );

  if (!owner.rowCount) return res.status(404).json({ error: "Story not found" });

  if (Number(owner.rows[0].user_id) !== Number(req.user.id)) {
    return res.status(403).json({ error: "Only story owner can see viewers" });
  }

  const r = await db(`
    SELECT u.id,u.name,u.username,u.avatar,v.viewed_at
    FROM story_views v JOIN users u ON u.id=v.viewer_id
    WHERE v.story_id=$1 ORDER BY v.viewed_at DESC
  `, [id]);

  res.json(r.rows);
}));

// NOTIFICATIONS

app.get("/api/notifications", auth, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT n.*,u.name AS actor_name,u.username AS actor_username,u.avatar AS actor_avatar
    FROM notifications n
    LEFT JOIN users u ON u.id=n.actor_id
    WHERE n.user_id=$1 ORDER BY n.id DESC LIMIT 100
  `, [req.user.id]);

  res.json(r.rows);
}));

app.patch("/api/notifications/:id/read", auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  if (!id) return res.status(400).json({ error: "Invalid notification" });

  const r = await db(
    "UPDATE notifications SET is_read=TRUE WHERE id=$1 AND user_id=$2 RETURNING id",
    [id, req.user.id]
  );

  if (!r.rowCount) return res.status(404).json({ error: "Notification not found" });

  res.json({ success: true });
}));

app.patch("/api/notifications/read-all", auth, asyncRoute(async (req, res) => {
  await db(
    "UPDATE notifications SET is_read=TRUE WHERE user_id=$1",
    [req.user.id]
  );
  res.json({ success: true });
}));

// DIRECT MESSAGES

app.post("/api/messages", auth, asyncRoute(async (req, res) => {
  const receiverId = validId(req.body.receiver_id);
  const content = cleanText(req.body.content, 4000);

  if (!receiverId || receiverId === Number(req.user.id) || !content) {
    return res.status(400).json({ error: "Valid receiver and message required" });
  }

  const receiver = await db(
    "SELECT id FROM users WHERE id=$1",
    [receiverId]
  );

  if (!receiver.rowCount) return res.status(404).json({ error: "Receiver not found" });

  const r = await db(`
    INSERT INTO messages(sender_id,receiver_id,content)
    VALUES($1,$2,$3) RETURNING *
  `, [req.user.id, receiverId, content]);

  await notify(receiverId, req.user.id, "message", "Sent you a message");

  res.status(201).json(r.rows[0]);
}));

app.get("/api/messages/:userId", auth, asyncRoute(async (req, res) => {
  const otherId = validId(req.params.userId);

  if (!otherId || otherId === Number(req.user.id)) {
    return res.status(400).json({ error: "Invalid conversation" });
  }

  const r = await db(`
    SELECT m.*,s.name AS sender_name,s.username AS sender_username,
      r.name AS receiver_name
    FROM messages m
    JOIN users s ON s.id=m.sender_id
    JOIN users r ON r.id=m.receiver_id
    WHERE (m.sender_id=$1 AND m.receiver_id=$2)
       OR (m.sender_id=$2 AND m.receiver_id=$1)
    ORDER BY m.created_at ASC LIMIT 500
  `, [req.user.id, otherId]);

  await db(`
    UPDATE messages SET is_read=TRUE
    WHERE sender_id=$1 AND receiver_id=$2
  `, [otherId, req.user.id]);

  res.json(r.rows);
}));

app.get("/api/conversations", auth, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT DISTINCT ON (other_user.id)
      other_user.id,other_user.name,other_user.username,other_user.avatar,
      m.content AS last_message,m.created_at AS last_message_at,
      m.sender_id,m.is_read
    FROM messages m
    JOIN users other_user ON other_user.id =
      CASE WHEN m.sender_id=$1 THEN m.receiver_id ELSE m.sender_id END
    WHERE m.sender_id=$1 OR m.receiver_id=$1
    ORDER BY other_user.id,m.created_at DESC
  `, [req.user.id]);

  res.json(r.rows);
}));

// REPORT POST

app.post("/api/posts/:id/report", auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  const reason = cleanText(req.body.reason, 500);

  if (!id || !reason) {
    return res.status(400).json({ error: "Post and report reason required" });
  }

  const post = await db("SELECT id FROM posts WHERE id=$1", [id]);
  if (!post.rowCount) return res.status(404).json({ error: "Post not found" });

  try {
    await db(
      "INSERT INTO post_reports(post_id,reporter_id,reason) VALUES($1,$2,$3)",
      [id, req.user.id, reason]
    );
  } catch (e) {
    if (e.code === "23505") {
      return res.status(409).json({ error: "You already reported this post" });
    }
    throw e;
  }

  res.status(201).json({ success: true, message: "Report submitted" });
}));

// WALLET

app.get("/api/wallet", auth, asyncRoute(async (req, res) => {
  const [w, t] = await Promise.all([
    db("SELECT balance FROM wallet WHERE user_id=$1", [req.user.id]),
    db(`
      SELECT amount,type,description,reference,created_at
      FROM transactions WHERE user_id=$1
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
  const method = cleanText(req.body.method, 20);
  const details = cleanText(req.body.account_details, 500);

  if (!Number.isFinite(amount) || amount < 100 || amount > 100000 ||
      !["UPI", "Bank"].includes(method) ||
      !details || details.length < 5) {
    return res.status(400).json({
      error: "Minimum withdrawal ₹100. Valid UPI or bank details required"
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

    const r = await client.query(`
      INSERT INTO withdrawals(user_id,amount,method,account_details)
      VALUES($1,$2,$3,$4) RETURNING id,status
    `, [req.user.id, amount, method, details]);

    await client.query(`
      INSERT INTO transactions(user_id,amount,type,description,reference)
      VALUES($1,$2,'withdrawal','Withdrawal request',$3)
    `, [req.user.id, -amount, "WD-" + r.rows[0].id]);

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
    FROM withdrawals WHERE user_id=$1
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
      (SELECT COUNT(*) FROM comments)::int AS comments,
      (SELECT COALESCE(SUM(balance),0) FROM wallet) AS wallet_balance,
      (SELECT COUNT(*) FROM withdrawals WHERE status='Pending')::int AS pending_withdrawals,
      (SELECT COUNT(*) FROM post_reports)::int AS reports
  `);

  res.json(r.rows[0]);
}));

// ADMIN: CREDIT VERIFIED EARNINGS
// Never expose this route to ordinary users.

app.post("/api/admin/credit", auth, admin, asyncRoute(async (req, res) => {
  const userId = validId(req.body.user_id);
  const amount = Number(req.body.amount);
  const description = cleanText(req.body.description || "Verified earning", 200);
  const reference = cleanText(req.body.reference, 150);

  if (!userId || !Number.isFinite(amount) ||
      amount <= 0 || amount > 100000 || !reference) {
    return res.status(400).json({
      error: "Valid user, amount and unique reference required"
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

    const inserted = await client.query(`
      INSERT INTO transactions(user_id,amount,type,description,reference)
      VALUES($1,$2,'earning',$3,$4)
      ON CONFLICT(reference) DO NOTHING RETURNING id
    `, [userId, amount, description, reference]);

    if (!inserted.rowCount) throw new Error("Duplicate earning reference");

    await client.query(`
      INSERT INTO wallet(user_id,balance) VALUES($1,$2)
      ON CONFLICT(user_id)
      DO UPDATE SET balance=wallet.balance+EXCLUDED.balance
    `, [userId, amount]);

    await client.query("COMMIT");

    res.json({ success: true, message: "Verified earning credited" });
  } catch (e) {
    await client.query("ROLLBACK");
    throw e;
  } finally {
    client.release();
  }
}));

// ADMIN: WITHDRAWALS

app.get("/api/admin/withdrawals", auth, admin, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT w.id,w.user_id,w.amount,w.method,w.status,w.created_at,
      u.name,u.email
    FROM withdrawals w JOIN users u ON u.id=w.user_id
    ORDER BY w.id DESC LIMIT 200
  `);

  res.json(r.rows);
}));

app.patch("/api/admin/withdrawals/:id", auth, admin, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  const status = cleanText(req.body.status, 20);

  if (!id || !["Approved", "Paid", "Rejected"].includes(status)) {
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
      await client.query(`
        UPDATE wallet SET balance=balance+$1 WHERE user_id=$2
      `, [item.amount, item.user_id]);

      await client.query(`
        INSERT INTO transactions(user_id,amount,type,description,reference)
        VALUES($1,$2,'refund','Withdrawal rejected',$3)
        ON CONFLICT(reference) DO NOTHING
      `, [item.user_id, item.amount, "WR-" + item.id]);
    }

    await client.query(
      "UPDATE withdrawals SET status=$1 WHERE id=$2",
      [status, id]
    );

    await client.query("COMMIT");

    res.json({ success: true, message: "Withdrawal updated", status });
  } catch (e) {
    await client.query("ROLLBACK");
    throw e;
  } finally {
    client.release();
  }
}));

// ADMIN: VIEW REPORTS

app.get("/api/admin/reports", auth, admin, asyncRoute(async (req, res) => {
  const r = await db(`
    SELECT pr.*,p.content,p.image_url,u.name AS reporter_name,u.email
    FROM post_reports pr
    JOIN posts p ON p.id=pr.post_id
    JOIN users u ON u.id=pr.reporter_id
    ORDER BY pr.created_at DESC LIMIT 200
  `);

  res.json(r.rows);
}));

// 404

app.use((req, res) => {
  res.status(404).json({ error: "API route not found" });
}));

// ERROR HANDLER

app.use((err, req, res, next) => {
  console.error("API error:", err.message || err);

  if (res.headersSent) return next(err);

  if (err.message === "Origin not allowed by CORS") {
    return res.status(403).json({ error: "Origin not allowed" });
  }

  if (err.message === "User not found" ||
      err.message === "Withdrawal not found" ||
      err.message === "Duplicate earning reference" ||
      err.message === "Withdrawal already closed") {
    return res.status(400).json({ error: err.message });
  }

  res.status(500).json({
    error: "Server error. Please try again."
  });
});

// START SERVER

async function start() {
  try {
    if (!SECRET || !process.env.DATABASE_URL) {
      throw new Error("DATABASE_URL and JWT_SECRET are required");
    }

    await setup();

    app.listen(PORT, "0.0.0.0", () => {
      console.log("VINOD AVJS ENTERTAINMENT backend running on port " + PORT);
    });
  } catch (err) {
    console.error("Server startup failed:", err);
    process.exit(1);
  }
}

start();
