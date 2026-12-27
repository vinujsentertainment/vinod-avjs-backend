
'use strict';

require('dotenv').config();

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 10000;

const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').toLowerCase().trim();

if (!DATABASE_URL) {
  console.error('ERROR: DATABASE_URL is missing');
  process.exit(1);
}

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error('ERROR: JWT_SECRET must be at least 32 characters');
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

app.set('trust proxy', 1);
app.use(helmet({
  crossOriginResourcePolicy: { policy: 'cross-origin' }
}));

const allowedOrigins = [
  'https://vinu-js-frontend.vercel.app',
  'https://vinod-avjs-frontend.vercel.app',
  ...(process.env.FRONTEND_URL || '')
    .split(',')
    .map(x => x.trim())
    .filter(Boolean)
];

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    return callback(new Error('Origin not allowed by CORS'));
  },
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true, limit: '2mb' }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: 'draft-7',
  legacyHeaders: false
});

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: 'draft-7',
  legacyHeaders: false
});

app.use('/api', apiLimiter);

function asyncHandler(fn) {
  return (req, res, next) =>
    Promise.resolve(fn(req, res, next)).catch(next);
}

function makeReferralCode() {
  return 'VIN' + crypto.randomBytes(4).toString('hex').toUpperCase();
}

function makeToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email },
    JWT_SECRET,
    { expiresIn: '7d' }
  );
}

function safeUser(user) {
  return {
    id: user.id,
    name: user.name,
    username: user.username,
    email: user.email,
    bio: user.bio || '',
    avatar: user.avatar || '',
    website: user.website || '',
    is_private: user.is_private || false,
    verified: user.verified || false,
    referral_code: user.referral_code || ''
  };
}

function authRequired(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ')
    ? header.slice(7)
    : '';

  if (!token) {
    return res.status(401).json({ error: 'Login required' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function adminRequired(req, res, next) {
  if (!ADMIN_EMAIL) {
    return res.status(503).json({
      error: 'ADMIN_EMAIL is not configured on the server'
    });
  }

  if ((req.user.email || '').toLowerCase() !== ADMIN_EMAIL) {
    return res.status(403).json({ error: 'Admin access denied' });
  }

  next();
}

async function ensureWallet(client, userId) {
  await client.query(
    `INSERT INTO wallets (user_id, balance)
     VALUES ($1, 0)
     ON CONFLICT (user_id) DO NOTHING`,
    [userId]
  );
}

async function setupDatabase() {
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    // USERS
    await client.query(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        name VARCHAR(100) NOT NULL,
        username VARCHAR(50) UNIQUE NOT NULL,
        email VARCHAR(255) UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        bio TEXT DEFAULT '',
        avatar TEXT DEFAULT '',
        website TEXT DEFAULT '',
        is_private BOOLEAN DEFAULT FALSE,
        verified BOOLEAN DEFAULT FALSE,
        referral_code VARCHAR(30) UNIQUE,
        referred_by INTEGER,
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    await client.query(`
      ALTER TABLE users
      ADD COLUMN IF NOT EXISTS name VARCHAR(100) DEFAULT '',
      ADD COLUMN IF NOT EXISTS username VARCHAR(50) DEFAULT '',
      ADD COLUMN IF NOT EXISTS email VARCHAR(255) DEFAULT '',
      ADD COLUMN IF NOT EXISTS password_hash TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS bio TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS avatar TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS website TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS is_private BOOLEAN DEFAULT FALSE,
      ADD COLUMN IF NOT EXISTS verified BOOLEAN DEFAULT FALSE,
      ADD COLUMN IF NOT EXISTS referral_code VARCHAR(30),
      ADD COLUMN IF NOT EXISTS referred_by INTEGER,
      ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW()
    `);

    // POSTS
    await client.query(`
      CREATE TABLE IF NOT EXISTS posts (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        content TEXT DEFAULT '',
        image_url TEXT DEFAULT '',
        video_url TEXT DEFAULT '',
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    await client.query(`
      ALTER TABLE posts
      ADD COLUMN IF NOT EXISTS user_id INTEGER,
      ADD COLUMN IF NOT EXISTS content TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS image_url TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS video_url TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW()
    `);

    // COMMENTS
    await client.query(`
      CREATE TABLE IF NOT EXISTS comments (
        id SERIAL PRIMARY KEY,
        post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        content TEXT NOT NULL,
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    // LIKES
    await client.query(`
      CREATE TABLE IF NOT EXISTS likes (
        id SERIAL PRIMARY KEY,
        post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE(post_id, user_id)
      )
    `);

    // FOLLOWS
    await client.query(`
      CREATE TABLE IF NOT EXISTS follows (
        id SERIAL PRIMARY KEY,
        follower_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        following_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE(follower_id, following_id),
        CHECK (follower_id <> following_id)
      )
    `);

    // SAVED POSTS
    await client.query(`
      CREATE TABLE IF NOT EXISTS saved_posts (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE(user_id, post_id)
      )
    `);

    // STORIES
    await client.query(`
      CREATE TABLE IF NOT EXISTS stories (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        media_url TEXT NOT NULL,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        expires_at TIMESTAMPTZ DEFAULT (NOW() + INTERVAL '24 hours')
      )
    `);

    // NOTIFICATIONS
    await client.query(`
      CREATE TABLE IF NOT EXISTS notifications (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
        type VARCHAR(50) NOT NULL,
        message TEXT DEFAULT '',
        post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
        is_read BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    // WALLETS
    await client.query(`
      CREATE TABLE IF NOT EXISTS wallets (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
        balance NUMERIC(12,2) NOT NULL DEFAULT 0,
        updated_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    await client.query(`
      ALTER TABLE wallets
      ADD COLUMN IF NOT EXISTS balance NUMERIC(12,2) DEFAULT 0,
      ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW()
    `);

    // LEDGER
    await client.query(`
      CREATE TABLE IF NOT EXISTS transactions (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        amount NUMERIC(12,2) NOT NULL,
        type VARCHAR(30) NOT NULL,
        description TEXT DEFAULT '',
        reference VARCHAR(100) UNIQUE,
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    // WITHDRAWALS
    await client.query(`
      CREATE TABLE IF NOT EXISTS withdrawals (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        amount NUMERIC(12,2) NOT NULL,
        method VARCHAR(30) NOT NULL,
        account_details TEXT NOT NULL,
        status VARCHAR(30) DEFAULT 'pending',
        admin_note TEXT DEFAULT '',
        created_at TIMESTAMPTZ DEFAULT NOW(),
        updated_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    await client.query(`
      ALTER TABLE withdrawals
      ADD COLUMN IF NOT EXISTS amount NUMERIC(12,2) DEFAULT 0,
      ADD COLUMN IF NOT EXISTS method VARCHAR(30) DEFAULT 'upi',
      ADD COLUMN IF NOT EXISTS account_details TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS status VARCHAR(30) DEFAULT 'pending',
      ADD COLUMN IF NOT EXISTS admin_note TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW()
    `);

    // AD EVENTS: records only; no automatic wallet credit.
    await client.query(`
      CREATE TABLE IF NOT EXISTS ad_events (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
        provider VARCHAR(100) DEFAULT '',
        event_type VARCHAR(50) DEFAULT '',
        provider_reference VARCHAR(150) UNIQUE,
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    // BASIC INDEXES
    await client.query(`
      CREATE UNIQUE INDEX IF NOT EXISTS users_email_unique_idx
      ON users (LOWER(email))
    `);

    await client.query(`
      CREATE UNIQUE INDEX IF NOT EXISTS users_username_unique_idx
      ON users (LOWER(username))
    `);

    await client.query(`
      CREATE UNIQUE INDEX IF NOT EXISTS users_referral_code_unique_idx
      ON users (referral_code)
      WHERE referral_code IS NOT NULL
    `);

    await client.query(`
      CREATE INDEX IF NOT EXISTS posts_created_idx
      ON posts (created_at DESC)
    `);

    await client.query(`
      CREATE INDEX IF NOT EXISTS posts_user_idx
      ON posts (user_id)
    `);

    await client.query(`
      CREATE INDEX IF NOT EXISTS comments_post_idx
      ON comments (post_id)
    `);

    await client.query(`
      CREATE INDEX IF NOT EXISTS notifications_user_idx
      ON notifications (user_id, created_at DESC)
    `);

    await client.query(`
      CREATE INDEX IF NOT EXISTS withdrawals_user_idx
      ON withdrawals (user_id, created_at DESC)
    `);

    // Create missing wallets for existing users.
    await client.query(`
      INSERT INTO wallets (user_id, balance)
      SELECT id, 0 FROM users
      ON CONFLICT (user_id) DO NOTHING
    `);

    await client.query('COMMIT');
    console.log('Database setup and migrations completed');
  } catch (error) {
    await client.query('ROLLBACK');
    console.error('Database setup failed:', error);
    throw error;
  } finally {
    client.release();
  }
}

// HEALTH CHECK
app.get('/', (req, res) => {
  res.json({
    success: true,
    app: 'VINOD AVJS ENTERTAINMENT',
    status: 'live',
    version: '5.0.0'
  });
});

app.get('/api/health', asyncHandler(async (req, res) => {
  await pool.query('SELECT 1');
  res.json({ success: true, database: 'connected' });
}));

// REGISTER
app.post('/api/register', authLimiter, asyncHandler(async (req, res) => {
  const name = String(req.body.name || '').trim();
  const username = String(req.body.username || '').trim().toLowerCase();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const referralCode = String(req.body.referral_code || '').trim();

  if (!name || !username || !email || !password) {
    return res.status(400).json({ error: 'All required fields are needed' });
  }

  if (name.length > 100 || username.length > 30 || email.length > 255) {
    return res.status(400).json({ error: 'Input is too long' });
  }

  if (!/^[a-z0-9_.]{3,30}$/.test(username)) {
    return res.status(400).json({
      error: 'Username must be 3-30 characters: letters, numbers, _ or .'
    });
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'Invalid email address' });
  }

  if (password.length < 8 || Buffer.byteLength(password, 'utf8') > 72) {
    return res.status(400).json({
      error: 'Password must be at least 8 characters and no more than 72 bytes'
    });
  }

  const passwordHash = await bcrypt.hash(password, 12);
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    let referredBy = null;

    if (referralCode) {
      const referrer = await client.query(
        `SELECT id FROM users
         WHERE UPPER(referral_code) = UPPER($1)
         LIMIT 1`,
        [referralCode]
      );

      if (referrer.rows.length) {
        referredBy = referrer.rows[0].id;
      }
    }

    const code = makeReferralCode();

    const result = await client.query(
      `INSERT INTO users
       (name, username, email, password_hash, referral_code, referred_by)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING *`,
      [name, username, email, passwordHash, code, referredBy]
    );

    const user = result.rows[0];

    await ensureWallet(client, user.id);

    if (referredBy) {
      await client.query(
        `INSERT INTO notifications
         (user_id, actor_id, type, message)
         VALUES ($1, $2, 'referral', $3)`,
        [referredBy, user.id, 'A new user joined using your referral code']
      );
    }

    await client.query('COMMIT');

    res.status(201).json({
      success: true,
      token: makeToken(user),
      user: safeUser(user)
    });
  } catch (error) {
    await client.query('ROLLBACK');

    if (error.code === '23505') {
      return res.status(409).json({
        error: 'Email or username is already registered'
      });
    }
    throw error;
  } finally {
    client.release();
  }
}));

// LOGIN
app.post('/api/login', authLimiter, asyncHandler(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required' });
  }

  const result = await pool.query(
    `SELECT * FROM users WHERE LOWER(email) = $1 LIMIT 1`,
    [email]
  );

  if (!result.rows.length) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }

  const user = result.rows[0];
  const valid = await bcrypt.compare(password, user.password_hash || '');

  if (!valid) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }

  await pool.query(
    `INSERT INTO wallets (user_id, balance)
     VALUES ($1, 0)
     ON CONFLICT (user_id) DO NOTHING`,
    [user.id]
  );

  res.json({
    success: true,
    token: makeToken(user),
    user: safeUser(user)
  });
}));

// CURRENT USER PROFILE
app.get('/api/me', authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT * FROM users WHERE id = $1`,
    [req.user.id]
  );

  if (!result.rows.length) {
    return res.status(404).json({ error: 'User not found' });
  }

  res.json(safeUser(result.rows[0]));
}));

// UPDATE PROFILE
app.put('/api/me', authRequired, asyncHandler(async (req, res) => {
  const name = String(req.body.name || '').trim();
  const bio = String(req.body.bio || '').trim();
  const avatar = String(req.body.avatar || '').trim();
  const website = String(req.body.website || '').trim();

  if (name.length > 100 || bio.length > 500) {
    return res.status(400).json({ error: 'Profile text is too long' });
  }

  const result = await pool.query(
    `UPDATE users
     SET name = $1, bio = $2, avatar = $3, website = $4
     WHERE id = $5
     RETURNING *`,
    [name, bio, avatar, website, req.user.id]
  );

  res.json({ success: true, user: safeUser(result.rows[0]) });
}));

// USER SEARCH
app.get('/api/users/search', authRequired, asyncHandler(async (req, res) => {
  const q = String(req.query.q || '').trim().slice(0, 50);

  if (!q) return res.json([]);

  const result = await pool.query(
    `SELECT u.id, u.name, u.username, u.avatar, u.verified,
       EXISTS (
         SELECT 1 FROM follows f
         WHERE f.follower_id = $2 AND f.following_id = u.id
       ) AS is_following
     FROM users u
     WHERE u.id <> $2
       AND (u.username ILIKE $1 OR u.name ILIKE $1)
     ORDER BY u.username
     LIMIT 30`,
    [`%${q}%`, req.user.id]
  );

  res.json(result.rows);
}));

// FOLLOW / UNFOLLOW
app.post('/api/users/:id/follow', authRequired, asyncHandler(async (req, res) => {
  const targetId = Number(req.params.id);

  if (!Number.isInteger(targetId) || targetId <= 0) {
    return res.status(400).json({ error: 'Invalid user ID' });
  }

  if (targetId === Number(req.user.id)) {
    return res.status(400).json({ error: 'You cannot follow yourself' });
  }

  const target = await pool.query(
    `SELECT id FROM users WHERE id = $1`,
    [targetId]
  );

  if (!target.rows.length) {
    return res.status(404).json({ error: 'User not found' });
  }

  const existing = await pool.query(
    `SELECT id FROM follows WHERE follower_id = $1 AND following_id = $2`,
    [req.user.id, targetId]
  );

  if (existing.rows.length) {
    await pool.query(
      `DELETE FROM follows WHERE follower_id = $1 AND following_id = $2`,
      [req.user.id, targetId]
    );
    return res.json({ success: true, following: false });
  }

  await pool.query(
    `INSERT INTO follows (follower_id, following_id)
     VALUES ($1, $2)
     ON CONFLICT DO NOTHING`,
    [req.user.id, targetId]
  );

  await pool.query(
    `INSERT INTO notifications (user_id, actor_id, type, message)
     VALUES ($1, $2, 'follow', 'started following you')`,
    [targetId, req.user.id]
  );

  res.json({ success: true, following: true });
}));

// CREATE POST
app.post('/api/posts', authRequired, asyncHandler(async (req, res) => {
  const content = String(req.body.content || '').trim();
  const imageUrl = String(req.body.image_url || '').trim();
  const videoUrl = String(req.body.video_url || '').trim();

  if (!content && !imageUrl && !videoUrl) {
    return res.status(400).json({ error: 'Post content or media is required' });
  }

  if (content.length > 5000 || imageUrl.length > 2000 || videoUrl.length > 2000) {
    return res.status(400).json({ error: 'Post is too large' });
  }

  const result = await pool.query(
    `INSERT INTO posts (user_id, content, image_url, video_url)
     VALUES ($1, $2, $3, $4)
     RETURNING *`,
    [req.user.id, content, imageUrl, videoUrl]
  );

  res.status(201).json({ success: true, post: result.rows[0] });
}));

// FEED
app.get('/api/posts', authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT
       p.id, p.user_id, p.content, p.image_url, p.video_url, p.created_at,
       u.name, u.username, u.avatar, u.verified,
       (SELECT COUNT(*)::int FROM likes l WHERE l.post_id = p.id) AS likes,
       (SELECT COUNT(*)::int FROM comments c WHERE c.post_id = p.id) AS comments,
       EXISTS (
         SELECT 1 FROM likes l
         WHERE l.post_id = p.id AND l.user_id = $1
       ) AS liked,
       EXISTS (
         SELECT 1 FROM saved_posts s
         WHERE s.post_id = p.id AND s.user_id = $1
       ) AS saved
     FROM posts p
     JOIN users u ON u.id = p.user_id
     ORDER BY p.created_at DESC
     LIMIT 100`,
    [req.user.id]
  );

  res.json(result.rows);
}));

// LIKE / UNLIKE
app.post('/api/posts/:id/like', authRequired, asyncHandler(async (req, res) => {
  const postId = Number(req.params.id);

  if (!Number.isInteger(postId) || postId <= 0) {
    return res.status(400).json({ error: 'Invalid post ID' });
  }

  const post = await pool.query(
    `SELECT user_id FROM posts WHERE id = $1`,
    [postId]
  );

  if (!post.rows.length) {
    return res.status(404).json({ error: 'Post not found' });
  }

  const existing = await pool.query(
    `SELECT id FROM likes WHERE post_id = $1 AND user_id = $2`,
    [postId, req.user.id]
  );

  if (existing.rows.length) {
    await pool.query(
      `DELETE FROM likes WHERE post_id = $1 AND user_id = $2`,
      [postId, req.user.id]
    );
    return res.json({ success: true, liked: false });
  }

  await pool.query(
    `INSERT INTO likes (post_id, user_id)
     VALUES ($1, $2)
     ON CONFLICT DO NOTHING`,
    [postId, req.user.id]
  );

  if (Number(post.rows[0].user_id) !== Number(req.user.id)) {
    await pool.query(
      `INSERT INTO notifications (user_id, actor_id, type, message, post_id)
       VALUES ($1, $2, 'like', 'liked your post', $3)`,
      [post.rows[0].user_id, req.user.id, postId]
    );
  }

  res.json({ success: true, liked: true });
}));

// ADD COMMENT
app.post('/api/posts/:id/comments', authRequired, asyncHandler(async (req, res) => {
  const postId = Number(req.params.id);
  const content = String(req.body.content || '').trim();

  if (!Number.isInteger(postId) || postId <= 0 || !content || content.length > 2000) {
    return res.status(400).json({ error: 'Valid post ID and comment are required' });
  }

  const post = await pool.query(
    `SELECT user_id FROM posts WHERE id = $1`,
    [postId]
  );

  if (!post.rows.length) {
    return res.status(404).json({ error: 'Post not found' });
  }

  const result = await pool.query(
    `INSERT INTO comments (post_id, user_id, content)
     VALUES ($1, $2, $3)
     RETURNING *`,
    [postId, req.user.id, content]
  );

  if (Number(post.rows[0].user_id) !== Number(req.user.id)) {
    await pool.query(
      `INSERT INTO notifications (user_id, actor_id, type, message, post_id)
       VALUES ($1, $2, 'comment', 'commented on your post', $3)`,
      [post.rows[0].user_id, req.user.id, postId]
    );
  }

  res.status(201).json({ success: true, comment: result.rows[0] });
}));

// GET COMMENTS
app.get('/api/posts/:id/comments', authRequired, asyncHandler(async (req, res) => {
  const postId = Number(req.params.id);

  const result = await pool.query(
    `SELECT c.id, c.post_id, c.user_id, c.content, c.created_at,
       u.name, u.username, u.avatar
     FROM comments c
     JOIN users u ON u.id = c.user_id
     WHERE c.post_id = $1
     ORDER BY c.created_at ASC
     LIMIT 100`,
    [postId]
  );

  res.json(result.rows);
}));

// SAVE / UNSAVE POST
app.post('/api/posts/:id/save', authRequired, asyncHandler(async (req, res) => {
  const postId = Number(req.params.id);

  const post = await pool.query(
    `SELECT id FROM posts WHERE id = $1`,
    [postId]
  );

  if (!post.rows.length) {
    return res.status(404).json({ error: 'Post not found' });
  }

  const existing = await pool.query(
    `SELECT id FROM saved_posts WHERE user_id = $1 AND post_id = $2`,
    [req.user.id, postId]
  );

  if (existing.rows.length) {
    await pool.query(
      `DELETE FROM saved_posts WHERE user_id = $1 AND post_id = $2`,
      [req.user.id, postId]
    );
    return res.json({ success: true, saved: false });
  }

  await pool.query(
    `INSERT INTO saved_posts (user_id, post_id)
     VALUES ($1, $2)
     ON CONFLICT DO NOTHING`,
    [req.user.id, postId]
  );

  res.json({ success: true, saved: true });
}));

// MY SAVED POSTS
app.get('/api/saved', authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT p.*, u.name, u.username, u.avatar, u.verified
     FROM saved_posts s
     JOIN posts p ON p.id = s.post_id
     JOIN users u ON u.id = p.user_id
     WHERE s.user_id = $1
     ORDER BY s.created_at DESC`,
    [req.user.id]
  );

  res.json(result.rows);
}));

// CREATE STORY
app.post('/api/stories', authRequired, asyncHandler(async (req, res) => {
  const mediaUrl = String(req.body.media_url || '').trim();

  if (!mediaUrl || mediaUrl.length > 2000) {
    return res.status(400).json({ error: 'Valid media_url is required' });
  }

  const result = await pool.query(
    `INSERT INTO stories (user_id, media_url)
     VALUES ($1, $2)
     RETURNING *`,
    [req.user.id, mediaUrl]
  );

  res.status(201).json({ success: true, story: result.rows[0] });
}));

// ACTIVE STORIES
app.get('/api/stories', authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT s.id, s.user_id, s.media_url, s.created_at, s.expires_at,
       u.name, u.username, u.avatar
     FROM stories s
     JOIN users u ON u.id = s.user_id
     WHERE s.expires_at > NOW()
     ORDER BY s.created_at DESC
     LIMIT 100`,
    []
  );

  res.json(result.rows);
}));

// NOTIFICATIONS
app.get('/api/notifications', authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT n.*, u.name AS actor_name, u.username AS actor_username, u.avatar AS actor_avatar
     FROM notifications n
     LEFT JOIN users u ON u.id = n.actor_id
     WHERE n.user_id = $1
     ORDER BY n.created_at DESC
     LIMIT 100`,
    [req.user.id]
  );

  res.json(result.rows);
}));

// MARK NOTIFICATIONS READ
app.post('/api/notifications/read', authRequired, asyncHandler(async (req, res) => {
  await pool.query(
    `UPDATE notifications SET is_read = TRUE
     WHERE user_id = $1`,
    [req.user.id]
  );

  res.json({ success: true });
}));

// WALLET
app.get('/api/wallet', authRequired, asyncHandler(async (req, res) => {
  await pool.query(
    `INSERT INTO wallets (user_id, balance)
     VALUES ($1, 0)
     ON CONFLICT (user_id) DO NOTHING`,
    [req.user.id]
  );

  const wallet = await pool.query(
    `SELECT balance, updated_at FROM wallets WHERE user_id = $1`,
    [req.user.id]
  );

  const transactions = await pool.query(
    `SELECT id, amount, type, description, reference, created_at
     FROM transactions
     WHERE user_id = $1
     ORDER BY created_at DESC
     LIMIT 50`,
    [req.user.id]
  );

  res.json({
    balance: wallet.rows[0].balance,
    updated_at: wallet.rows[0].updated_at,
    transactions: transactions.rows
  });
}));

// REFERRAL DETAILS
app.get('/api/referral', authRequired, asyncHandler(async (req, res) => {
  const userResult = await pool.query(
    `SELECT referral_code FROM users WHERE id = $1`,
    [req.user.id]
  );

  const countResult = await pool.query(
    `SELECT COUNT(*)::int AS total
     FROM users WHERE referred_by = $1`,
    [req.user.id]
  );

  res.json({
    referral_code: userResult.rows[0]?.referral_code || '',
    total_referrals: countResult.rows[0]?.total || 0,
    reward_status: 'Referral rewards require verified reward rules and approval.'
  });
}));

// REQUEST WITHDRAWAL
app.post('/api/withdraw', authRequired, asyncHandler(async (req, res) => {
  const amount = Number(req.body.amount);
  const method = String(req.body.method || '').trim().toLowerCase();
  const accountDetails = String(req.body.account_details || '').trim();

  if (!Number.isFinite(amount) || amount < 100 || amount > 100000) {
    return res.status(400).json({
      error: 'Minimum withdrawal is ₹100; maximum is ₹100000'
    });
  }

  if (!['upi', 'bank', 'phonepe', 'googlepay'].includes(method)) {
    return res.status(400).json({ error: 'Unsupported withdrawal method' });
  }

  if (!accountDetails || accountDetails.length > 500) {
    return res.status(400).json({ error: 'Account details are required' });
  }

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    await ensureWallet(client, req.user.id);

    const wallet = await client.query(
      `SELECT balance FROM wallets WHERE user_id = $1 FOR UPDATE`,
      [req.user.id]
    );

    const balance = Number(wallet.rows[0].balance);

    if (balance < amount) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Insufficient wallet balance' });
    }

    await client.query(
      `UPDATE wallets
       SET balance = balance - $1, updated_at = NOW()
       WHERE user_id = $2`,
      [amount, req.user.id]
    );

    const withdrawal = await client.query(
      `INSERT INTO withdrawals
       (user_id, amount, method, account_details, status)
       VALUES ($1, $2, $3, $4, 'pending')
       RETURNING id, amount, method, status, created_at`,
      [req.user.id, amount, method, accountDetails]
    );

    await client.query(
      `INSERT INTO transactions
       (user_id, amount, type, description, reference)
       VALUES ($1, $2, 'withdrawal', 'Withdrawal request submitted', $3)`,
      [req.user.id, -amount, 'WD-' + withdrawal.rows[0].id]
    );

    await client.query('COMMIT');

    res.status(201).json({
      success: true,
      message: 'Withdrawal request submitted. Payment is not automatic.',
      withdrawal: withdrawal.rows[0]
    });
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}));

// MY WITHDRAWAL HISTORY
app.get('/api/withdrawals', authRequired, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT id, amount, method, status, admin_note, created_at, updated_at
     FROM withdrawals
     WHERE user_id = $1
     ORDER BY created_at DESC
     LIMIT 100`,
    [req.user.id]
  );

  res.json(result.rows);
}));

// ADMIN DASHBOARD
app.get('/api/admin/dashboard', authRequired, adminRequired,
  asyncHandler(async (req, res) => {
    const [users, posts, wallet, pending, withdrawals] = await Promise.all([
      pool.query(`SELECT COUNT(*)::int AS total FROM users`),
      pool.query(`SELECT COUNT(*)::int AS total FROM posts`),
      pool.query(`SELECT COALESCE(SUM(balance), 0) AS total FROM wallets`),
      pool.query(`SELECT COUNT(*)::int AS total FROM withdrawals WHERE status = 'pending'`),
      pool.query(`
        SELECT w.id, w.user_id, u.name, u.email,
          w.amount, w.method, w.account_details, w.status,
          w.admin_note, w.created_at
        FROM withdrawals w
        JOIN users u ON u.id = w.user_id
        ORDER BY w.created_at DESC
        LIMIT 100
      `)
    ]);

    res.json({
      total_users: users.rows[0].total,
      total_posts: posts.rows[0].total,
      total_wallet_balance: wallet.rows[0].total,
      pending_withdrawals: pending.rows[0].total,
      withdrawals: withdrawals.rows
    });
  })
);

// ADMIN: CREDIT WALLET
app.post('/api/admin/credit', authRequired, adminRequired,
  asyncHandler(async (req, res) => {
    const userId = Number(req.body.user_id);
    const amount = Number(req.body.amount);
    const description = String(req.body.description || 'Admin wallet credit').trim();
    const reference = String(req.body.reference || '').trim();

    if (!Number.isInteger(userId) || userId <= 0) {
      return res.status(400).json({ error: 'Valid user_id is required' });
    }

    if (!Number.isFinite(amount) || amount <= 0 || amount > 100000) {
      return res.status(400).json({ error: 'Invalid credit amount' });
    }

    if (!reference || reference.length > 100) {
      return res.status(400).json({
        error: 'Unique transaction reference is required'
      });
    }

    const client = await pool.connect();

    try {
      await client.query('BEGIN');

      const user = await client.query(
        `SELECT id FROM users WHERE id = $1`,
        [userId]
      );

      if (!user.rows.length) {
        await client.query('ROLLBACK');
        return res.status(404).json({ error: 'User not found' });
      }

      await ensureWallet(client, userId);

      await client.query(
        `UPDATE wallets
         SET balance = balance + $1, updated_at = NOW()
         WHERE user_id = $2`,
        [amount, userId]
      );

      await client.query(
        `INSERT INTO transactions
         (user_id, amount, type, description, reference)
         VALUES ($1, $2, 'credit', $3, $4)`,
        [userId, amount, description, reference]
      );

      await client.query('COMMIT');

      res.json({ success: true, message: 'Wallet credited' });
    } catch (error) {
      await client.query('ROLLBACK');

      if (error.code === '23505') {
        return res.status(409).json({
          error: 'This transaction reference has already been used'
        });
      }
      throw error;
    } finally {
      client.release();
    }
  })
);

// ADMIN: UPDATE WITHDRAWAL STATUS
app.patch('/api/admin/withdrawals/:id', authRequired, adminRequired,
  asyncHandler(async (req, res) => {
    const withdrawalId = Number(req.params.id);
    const newStatus = String(req.body.status || '').trim().toLowerCase();
    const adminNote = String(req.body.admin_note || '').trim();

    if (!Number.isInteger(withdrawalId) || withdrawalId <= 0) {
      return res.status(400).json({ error: 'Invalid withdrawal ID' });
    }

    if (!['approved', 'rejected', 'paid'].includes(newStatus)) {
      return res.status(400).json({ error: 'Invalid withdrawal status' });
    }

    const client = await pool.connect();

    try {
      await client.query('BEGIN');

      const result = await client.query(
        `SELECT * FROM withdrawals WHERE id = $1 FOR UPDATE`,
        [withdrawalId]
      );

      if (!result.rows.length) {
        await client.query('ROLLBACK');
        return res.status(404).json({ error: 'Withdrawal not found' });
      }

      const withdrawal = result.rows[0];

      const allowed =
        (withdrawal.status === 'pending' &&
          ['approved', 'rejected'].includes(newStatus)) ||
        (withdrawal.status === 'approved' && newStatus === 'paid');

      if (!allowed) {
        await client.query('ROLLBACK');
        return res.status(400).json({
          error: `Cannot change withdrawal from ${withdrawal.status} to ${newStatus}`
        });
      }

      if (newStatus === 'rejected') {
        await ensureWallet(client, withdrawal.user_id);

        await client.query(
          `UPDATE wallets
           SET balance = balance + $1, updated_at = NOW()
           WHERE user_id = $2`,
          [withdrawal.amount, withdrawal.user_id]
        );

        await client.query(
          `INSERT INTO transactions
           (user_id, amount, type, description, reference)
           VALUES ($1, $2, 'refund', 'Rejected withdrawal refund', $3)`,
          [
            withdrawal.user_id,
            withdrawal.amount,
            'WR-' + withdrawal.id
          ]
        );
      }

      const updated = await client.query(
        `UPDATE withdrawals
         SET status = $1, admin_note = $2, updated_at = NOW()
         WHERE id = $3
         RETURNING id, user_id, amount, method, status, admin_note, updated_at`,
        [newStatus, adminNote, withdrawalId]
      );

      await client.query(
        `INSERT INTO notifications (user_id, type, message)
         VALUES ($1, 'withdrawal', $2)`,
        [
          withdrawal.user_id,
          `Your withdrawal request is now ${newStatus}`
        ]
      );

      await client.query('COMMIT');

      res.json({
        success: true,
        withdrawal: updated.rows[0],
        message: newStatus === 'paid'
          ? 'Marked as paid. Confirm the actual payment separately.'
          : 'Withdrawal status updated'
      });
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  })
);

// DELETE OWN POST
app.delete('/api/posts/:id', authRequired, asyncHandler(async (req, res) => {
  const postId = Number(req.params.id);

  const result = await pool.query(
    `DELETE FROM posts
     WHERE id = $1 AND user_id = $2
     RETURNING id`,
    [postId, req.user.id]
  );

  if (!result.rows.length) {
    return res.status(404).json({
      error: 'Post not found or you do not own this post'
    });
  }

  res.json({ success: true });
}));

// CLEAN EXPIRED STORIES
app.post('/api/maintenance/cleanup-stories', authRequired, adminRequired,
  asyncHandler(async (req, res) => {
    const result = await pool.query(
      `DELETE FROM stories WHERE expires_at <= NOW()`
    );

    res.json({
      success: true,
      deleted: result.rowCount
    });
  })
);

// 404
app.use((req, res) => {
  res.status(404).json({ error: 'API route not found' });
});

// ERROR HANDLER
app.use((error, req, res, next) => {
  console.error('API error:', error);

  if (res.headersSent) return next(error);

  if (error.message === 'Origin not allowed by CORS') {
    return res.status(403).json({ error: 'This website is not allowed' });
  }

  res.status(500).json({
    error: 'Internal server error'
  });
});

// START SERVER AFTER DATABASE SETUP
async function start() {
  try {
    await setupDatabase();

    app.listen(PORT, '0.0.0.0', () => {
      console.log(`VINOD AVJS ENTERTAINMENT API running on port ${PORT}`);
    });
  } catch (error) {
    console.error('Server startup failed:', error);
    process.exit(1);
  }
}

process.on('unhandledRejection', error => {
  console.error('Unhandled rejection:', error);
});

process.on('uncaughtException', error => {
  console.error('Uncaught exception:', error);
  process.exit(1);
});

start();
