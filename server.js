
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
app.set('trust proxy', 1);

const PORT = process.env.PORT || 10000;
const SECRET = process.env.JWT_SECRET;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();

if (!process.env.DATABASE_URL || !SECRET || SECRET.length < 32) {
  console.error('DATABASE_URL and JWT_SECRET (minimum 32 characters) are required.');
  process.exit(1);
}

const allowedOrigins = [
  'https://vinu-js-frontend.vercel.app',
  'https://vinod-avjs-frontend.vercel.app',
  ...(process.env.FRONTEND_URL || '')
    .split(',')
    .map(x => x.trim())
    .filter(Boolean),
  'http://localhost:3000',
  'http://127.0.0.1:5500'
];

app.use(helmet({ crossOriginResourcePolicy: false }));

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

app.use('/api', rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: true,
  legacyHeaders: false
}));

app.use(['/api/login', '/api/auth/login', '/api/register', '/api/auth/register'],
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 20,
    standardHeaders: true,
    legacyHeaders: false
  })
);

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  connectionTimeoutMillis: 15000,
  idleTimeoutMillis: 30000,
  max: 10
});

const db = (sql, params = []) => pool.query(sql, params);

const asyncRoute = fn => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

const clean = (value, max = 5000) =>
  String(value ?? '').trim().slice(0, max);

const validId = value => {
  const n = Number(value);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
};

const validMoney = value => {
  const n = Number(value);
  return Number.isFinite(n) &&
    n > 0 &&
    n <= 100000 &&
    Math.round(n * 100) === n * 100
      ? n
      : null;
};

const makeCode = () =>
  crypto.randomBytes(5).toString('hex').toUpperCase();

function tokenFor(user) {
  return jwt.sign(
    { id: user.id, email: user.email },
    SECRET,
    { expiresIn: '7d', issuer: 'vinod-avjs-entertainment' }
  );
}

function auth(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const match = header.match(/^Bearer\s+(.+)$/i);

    if (!match) {
      return res.status(401).json({ error: 'Login required' });
    }

    const decoded = jwt.verify(match[1], SECRET, {
      issuer: 'vinod-avjs-entertainment'
    });

    const id = validId(decoded.id);
    if (!id) {
      return res.status(401).json({ error: 'Invalid login' });
    }

    req.user = {
      id,
      email: clean(decoded.email, 200).toLowerCase()
    };

    next();
  } catch {
    return res.status(401).json({
      error: 'Invalid or expired login'
    });
  }
}

function admin(req, res, next) {
  if (!ADMIN_EMAIL || req.user.email !== ADMIN_EMAIL) {
    return res.status(403).json({ error: 'Admin access denied' });
  }
  next();
}

async function notify(userId, actorId, type, message, postId = null) {
  if (!userId || Number(userId) === Number(actorId)) return;

  await db(
    `INSERT INTO notifications
      (user_id,actor_id,type,message,post_id)
     VALUES($1,$2,$3,$4,$5)`,
    [userId, actorId, type, message, postId]
  );
}

async function canViewUserPosts(viewerId, ownerId) {
  if (Number(viewerId) === Number(ownerId)) return true;

  const result = await db(`
    SELECT u.is_private,
      EXISTS(
        SELECT 1 FROM follows
        WHERE follower_id=$1 AND following_id=u.id
      ) AS following
    FROM users u
    WHERE u.id=$2
  `, [viewerId, ownerId]);

  if (!result.rowCount) return false;

  return !result.rows[0].is_private || result.rows[0].following;
}

async function canViewPost(viewerId, postId) {
  const result = await db(
    'SELECT user_id FROM posts WHERE id=$1',
    [postId]
  );

  if (!result.rowCount) return false;

  return canViewUserPosts(viewerId, result.rows[0].user_id);
}

// DATABASE SETUP

async function setup() {
  await db(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      referral_code TEXT UNIQUE,
      referred_by INTEGER REFERENCES users(id),
      username TEXT,
      bio TEXT DEFAULT '',
      avatar TEXT DEFAULT '',
      website TEXT DEFAULT '',
      is_private BOOLEAN DEFAULT FALSE,
      verified BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS posts (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      content TEXT NOT NULL DEFAULT '',
      image_url TEXT DEFAULT '',
      media_type TEXT DEFAULT 'image',
      location TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS follows (
      follower_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      following_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      PRIMARY KEY(follower_id,following_id),
      CHECK(follower_id <> following_id)
    );

    CREATE TABLE IF NOT EXISTS likes (
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      PRIMARY KEY(user_id,post_id)
    );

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

    ALTER TABLE posts ADD COLUMN IF NOT EXISTS media_type TEXT DEFAULT 'image';
    ALTER TABLE posts ADD COLUMN IF NOT EXISTS location TEXT DEFAULT '';

    ALTER TABLE wallet ADD COLUMN IF NOT EXISTS balance NUMERIC(12,2) DEFAULT 0;
  `);

  await db(`
    UPDATE users
    SET username='user'||id
    WHERE username IS NULL OR TRIM(username)='';
  `);

  const missing = await db(`
    SELECT id FROM users
    WHERE referral_code IS NULL OR referral_code=''
  `);

  for (const user of missing.rows) {
    await db(
      'UPDATE users SET referral_code=$1 WHERE id=$2',
      [makeCode(), user.id]
    );
  }

  await db(`
    CREATE UNIQUE INDEX IF NOT EXISTS users_username_unique_idx
    ON users(LOWER(username))
    WHERE username IS NOT NULL;

    CREATE INDEX IF NOT EXISTS posts_created_idx
    ON posts(created_at DESC);

    CREATE INDEX IF NOT EXISTS posts_user_idx
    ON posts(user_id,created_at DESC);

    CREATE INDEX IF NOT EXISTS comments_post_idx
    ON comments(post_id,created_at);

    CREATE INDEX IF NOT EXISTS notifications_user_idx
    ON notifications(user_id,id DESC);

    CREATE INDEX IF NOT EXISTS transactions_user_idx
    ON transactions(user_id,id DESC);

    CREATE INDEX IF NOT EXISTS withdrawals_user_idx
    ON withdrawals(user_id,id DESC);

    CREATE INDEX IF NOT EXISTS stories_expiry_idx
    ON stories(expires_at);

    CREATE INDEX IF NOT EXISTS messages_sender_receiver_idx
    ON messages(sender_id,receiver_id,created_at DESC);
  `);

  console.log('Database setup completed');
}

// HOME AND HEALTH

app.get('/', (req, res) => {
  res.json({
    app: 'VINOD AVJS ENTERTAINMENT',
    version: '8.0.0',
    status: 'Live'
  });
});

app.get('/api/health', asyncRoute(async (req, res) => {
  await db('SELECT 1');
  res.json({
    success: true,
    status: 'ok',
    database: 'connected',
    version: '8.0.0'
  });
}));

// REGISTER

const registerHandler = asyncRoute(async (req, res) => {
  const name = clean(req.body.name, 100);
  const email = clean(req.body.email, 200).toLowerCase();
  const password = String(req.body.password || '');
  const referral = clean(
    req.body.referralCode || req.body.referral_code,
    50
  ).toUpperCase();

  if (
    !name ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
    password.length < 8 ||
    password.length > 128
  ) {
    return res.status(400).json({
      error: 'Valid name, email and password (8-128 characters) required'
    });
  }

  const exists = await db(
    'SELECT id FROM users WHERE email=$1',
    [email]
  );

  if (exists.rowCount) {
    return res.status(409).json({ error: 'Email already registered' });
  }

  let referredBy = null;

  if (referral) {
    const ref = await db(
      'SELECT id FROM users WHERE referral_code=$1',
      [referral]
    );

    if (ref.rowCount) referredBy = ref.rows[0].id;
  }

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const hash = await bcrypt.hash(password, 12);
    const code = makeCode();
    const username = 'user' + makeCode().toLowerCase();

    const result = await client.query(`
      INSERT INTO users
        (name,email,password,referral_code,referred_by,username)
      VALUES($1,$2,$3,$4,$5,$6)
      RETURNING id,name,email,username,referral_code
    `, [name, email, hash, code, referredBy, username]);

    const user = result.rows[0];

    await client.query(
      `INSERT INTO wallet(user_id,balance)
       VALUES($1,0)
       ON CONFLICT(user_id) DO NOTHING`,
      [user.id]
    );

    await client.query('COMMIT');

    res.status(201).json({
      message: 'Registration successful',
      token: tokenFor(user),
      user
    });
  } catch (e) {
    await client.query('ROLLBACK');

    if (e.code === '23505') {
      return res.status(409).json({
        error: 'Email, referral code or username already exists'
      });
    }

    throw e;
  } finally {
    client.release();
  }
});

app.post('/api/register', registerHandler);
app.post('/api/auth/register', registerHandler);

// LOGIN

const loginHandler = asyncRoute(async (req, res) => {
  const email = clean(req.body.email, 200).toLowerCase();
  const password = String(req.body.password || '');

  const result = await db(
    'SELECT * FROM users WHERE email=$1',
    [email]
  );

  if (
    !result.rowCount ||
    !await bcrypt.compare(password, result.rows[0].password)
  ) {
    return res.status(401).json({ error: 'Invalid login' });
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
});

app.post('/api/login', loginHandler);
app.post('/api/auth/login', loginHandler);

// MY PROFILE

app.get('/api/me', auth, asyncRoute(async (req, res) => {
  const result = await db(`
    SELECT u.id,u.name,u.email,u.username,u.bio,u.avatar,u.website,
      u.is_private,u.verified,u.referral_code,
      COALESCE(w.balance,0) AS balance
    FROM users u
    LEFT JOIN wallet w ON w.user_id=u.id
    WHERE u.id=$1
  `, [req.user.id]);

  if (!result.rowCount) {
    return res.status(404).json({ error: 'User not found' });
  }

  res.json(result.rows[0]);
}));

app.patch('/api/me', auth, asyncRoute(async (req, res) => {
  const name = req.body.name === undefined
    ? null : clean(req.body.name, 100);

  const username = req.body.username === undefined
    ? null : clean(req.body.username, 30).toLowerCase();

  const bio = req.body.bio === undefined
    ? null : clean(req.body.bio, 500);

  const avatar = req.body.avatar === undefined
    ? null : clean(req.body.avatar, 2000);

  const website = req.body.website === undefined
    ? null : clean(req.body.website, 500);

  const privacy = req.body.is_private === undefined
    ? null : req.body.is_private === true;

  if (name !== null && !name) {
    return res.status(400).json({ error: 'Name cannot be empty' });
  }

  if (username !== null && !/^[a-z0-9_.]{3,30}$/.test(username)) {
    return res.status(400).json({ error: 'Invalid username format' });
  }

  try {
    const result = await db(`
      UPDATE users SET
        name=COALESCE($1,name),
        username=COALESCE($2,username),
        bio=COALESCE($3,bio),
        avatar=COALESCE($4,avatar),
        website=COALESCE($5,website),
        is_private=COALESCE($6,is_private)
      WHERE id=$7
      RETURNING id,name,email,username,bio,avatar,website,
        is_private,verified,referral_code
    `, [
      name, username, bio, avatar,
      website, privacy, req.user.id
    ]);

    if (!result.rowCount) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.json(result.rows[0]);
  } catch (e) {
    if (e.code === '23505') {
      return res.status(409).json({ error: 'Username already taken' });
    }
    throw e;
  }
}));

// SEARCH USERS

app.get('/api/users/search', auth, asyncRoute(async (req, res) => {
  const q = clean(req.query.q, 50);

  if (!q) return res.json([]);

  const result = await db(`
    SELECT id,name,username,avatar,verified
    FROM users
    WHERE id<>$1
      AND (name ILIKE $2 OR username ILIKE $2)
    ORDER BY name
    LIMIT 30
  `, [req.user.id, '%' + q + '%']);

  res.json(result.rows);
}));

// USER PROFILE

app.get('/api/users/:id', auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);

  if (!id) {
    return res.status(400).json({ error: 'Invalid user' });
  }

  const result = await db(`
    SELECT u.id,u.name,u.username,u.bio,u.avatar,u.website,
      u.verified,u.is_private,
      (SELECT COUNT(*)::int FROM posts WHERE user_id=u.id) AS posts_count,
      (SELECT COUNT(*)::int FROM follows WHERE following_id=u.id) AS followers_count,
      (SELECT COUNT(*)::int FROM follows WHERE follower_id=u.id) AS following_count,
      EXISTS(
        SELECT 1 FROM follows
        WHERE follower_id=$2 AND following_id=u.id
      ) AS is_following
    FROM users u
    WHERE u.id=$1
  `, [id, req.user.id]);

  if (!result.rowCount) {
    return res.status(404).json({ error: 'User not found' });
  }

  const profile = result.rows[0];

  res.json({
    ...profile,
    can_view_posts:
      !profile.is_private ||
      profile.is_following ||
      Number(id) === Number(req.user.id)
  });
}));

app.get('/api/users/:id/posts', auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);

  if (!id) {
    return res.status(400).json({ error: 'Invalid user' });
  }

  const allowed = await canViewUserPosts(req.user.id, id);

  const exists = await db(
    'SELECT id FROM users WHERE id=$1',
    [id]
  );

  if (!exists.rowCount) {
    return res.status(404).json({ error: 'User not found' });
  }

  if (!allowed) {
    return res.status(403).json({ error: 'Private account' });
  }

  const result = await db(`
    SELECT p.*,u.name,u.username,u.avatar,
      (SELECT COUNT(*)::int FROM likes WHERE post_id=p.id) AS likes,
      (SELECT COUNT(*)::int FROM comments WHERE post_id=p.id) AS comments
    FROM posts p
    JOIN users u ON u.id=p.user_id
    WHERE p.user_id=$1
    ORDER BY p.created_at DESC
    LIMIT 100
  `, [id]);

  res.json(result.rows);
}));

// FOLLOW / UNFOLLOW

app.post('/api/users/:id/follow', auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);

  if (!id || Number(id) === Number(req.user.id)) {
    return res.status(400).json({ error: 'Invalid user' });
  }

  const target = await db(
    'SELECT id FROM users WHERE id=$1',
    [id]
  );

  if (!target.rowCount) {
    return res.status(404).json({ error: 'User not found' });
  }

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const old = await client.query(
      'SELECT 1 FROM follows WHERE follower_id=$1 AND following_id=$2 FOR UPDATE',
      [req.user.id, id]
    );

    if (old.rowCount) {
      await client.query(
        'DELETE FROM follows WHERE follower_id=$1 AND following_id=$2',
        [req.user.id, id]
      );

      await client.query('COMMIT');
      return res.json({ following: false });
    }

    await client.query(
      `INSERT INTO follows(follower_id,following_id)
       VALUES($1,$2) ON CONFLICT DO NOTHING`,
      [req.user.id, id]
    );

    await client.query('COMMIT');

    await notify(id, req.user.id, 'follow', 'Started following you');

    res.json({ following: true });
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally {
    client.release();
  }
}));

app.get('/api/users/:id/followers', auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);

  if (!id) return res.status(400).json({ error: 'Invalid user' });

  const result = await db(`
    SELECT u.id,u.name,u.username,u.avatar,u.verified
    FROM follows f
    JOIN users u ON u.id=f.follower_id
    WHERE f.following_id=$1
    ORDER BY u.name
    LIMIT 200
  `, [id]);

  res.json(result.rows);
}));

app.get('/api/users/:id/following', auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);

  if (!id) return res.status(400).json({ error: 'Invalid user' });

  const result = await db(`
    SELECT u.id,u.name,u.username,u.avatar,u.verified
    FROM follows f
    JOIN users u ON u.id=f.following_id
    WHERE f.follower_id=$1
    ORDER BY u.name
    LIMIT 200
  `, [id]);

  res.json(result.rows);
}));

// FEED

app.get(['/api/posts', '/api/feed'], asyncRoute(async (req, res) => {
  let viewerId = 0;
  const header = req.headers.authorization || '';

  if (header) {
    try {
      const match = header.match(/^Bearer\s+(.+)$/i);
      if (!match) {
        return res.status(401).json({ error: 'Invalid login' });
      }

      const decoded = jwt.verify(match[1], SECRET, {
        issuer: 'vinod-avjs-entertainment'
      });

      viewerId = validId(decoded.id) || 0;
    } catch {
      return res.status(401).json({ error: 'Invalid or expired login' });
    }
  }

  const result = await db(`
    SELECT p.id,p.user_id,p.content,p.image_url,p.media_type,
      p.location,p.created_at,
      u.name,u.username,u.avatar,u.verified,
      (SELECT COUNT(*)::int FROM likes l WHERE l.post_id=p.id) AS likes,
      (SELECT COUNT(*)::int FROM comments c WHERE c.post_id=p.id) AS comments,
      EXISTS(
        SELECT 1 FROM likes l
        WHERE l.post_id=p.id AND l.user_id=$1
      ) AS liked
    FROM posts p
    JOIN users u ON u.id=p.user_id
    WHERE u.is_private=FALSE
      OR u.id=$1
      OR EXISTS(
        SELECT 1 FROM follows f
        WHERE f.follower_id=$1 AND f.following_id=u.id
      )
    ORDER BY p.created_at DESC
    LIMIT 100
  `, [viewerId]);

  res.json(result.rows);
}));

// CREATE POST

app.post('/api/posts', auth, asyncRoute(async (req, res) => {
  const content = clean(req.body.content, 5000);
  const image = clean(
    req.body.image_url || req.body.media_url,
    2000
  );
  const type = clean(req.body.media_type || 'image', 20);
  const location = clean(req.body.location, 150);

  if (!content && !image) {
    return res.status(400).json({ error: 'Post content required' });
  }

  if (image && !/^https?:\/\//i.test(image)) {
    return res.status(400).json({
      error: 'Media URL must use HTTP or HTTPS'
    });
  }

  if (!['image', 'video', 'reel'].includes(type)) {
    return res.status(400).json({ error: 'Invalid media type' });
  }

  const result = await db(`
    INSERT INTO posts(user_id,content,image_url,media_type,location)
    VALUES($1,$2,$3,$4,$5)
    RETURNING *
  `, [req.user.id, content, image, type, location]);

  res.status(201).json(result.rows[0]);
}));

app.delete('/api/posts/:id', auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);

  if (!id) return res.status(400).json({ error: 'Invalid post' });

  const result = await db(
    'DELETE FROM posts WHERE id=$1 AND user_id=$2 RETURNING id',
    [id, req.user.id]
  );

  if (!result.rowCount) {
    return res.status(404).json({
      error: 'Post not found or not yours'
    });
  }

  res.json({ success: true });
}));

// LIKE / UNLIKE

app.post('/api/posts/:id/like', auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);

  if (!id) return res.status(400).json({ error: 'Invalid post' });

  const post = await db(
    'SELECT user_id FROM posts WHERE id=$1',
    [id]
  );

  if (!post.rowCount) {
    return res.status(404).json({ error: 'Post not found' });
  }

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const old = await client.query(
      'SELECT 1 FROM likes WHERE user_id=$1 AND post_id=$2',
      [req.user.id, id]
    );

    if (old.rowCount) {
      await client.query(
        'DELETE FROM likes WHERE user_id=$1 AND post_id=$2',
        [req.user.id, id]
      );

      await client.query('COMMIT');
      return res.json({ liked: false });
    }

    await client.query(
      `INSERT INTO likes(user_id,post_id)
       VALUES($1,$2) ON CONFLICT DO NOTHING`,
      [req.user.id, id]
    );

    await client.query('COMMIT');

    await notify(
      post.rows[0].user_id,
      req.user.id,
      'like',
      'Liked your post',
      id
    );

    res.json({ liked: true });
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally {
    client.release();
  }
}));

// COMMENTS

app.get('/api/posts/:id/comments', auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);

  if (!id) return res.status(400).json({ error: 'Invalid post' });

  if (!await canViewPost(req.user.id, id)) {
    return res.status(403).json({ error: 'Post not found or private' });
  }

  const result = await db(`
    SELECT c.*,u.name,u.username,u.avatar
    FROM comments c
    JOIN users u ON u.id=c.user_id
    WHERE c.post_id=$1
    ORDER BY c.created_at ASC
    LIMIT 200
  `, [id]);

  res.json(result.rows);
}));

app.post('/api/posts/:id/comments', auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  const content = clean(req.body.content, 2000);

  if (!id || !content) {
    return res.status(400).json({
      error: 'Post and comment required'
    });
  }

  if (!await canViewPost(req.user.id, id)) {
    return res.status(403).json({ error: 'Post not found or private' });
  }

  const post = await db(
    'SELECT user_id FROM posts WHERE id=$1',
    [id]
  );

  const result = await db(`
    INSERT INTO comments(post_id,user_id,content)
    VALUES($1,$2,$3)
    RETURNING *
  `, [id, req.user.id, content]);

  await notify(
    post.rows[0].user_id,
    req.user.id,
    'comment',
    'Commented on your post',
    id
  );

  res.status(201).json(result.rows[0]);
}));

app.delete('/api/comments/:id', auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);

  if (!id) return res.status(400).json({ error: 'Invalid comment' });

  const result = await db(
    'DELETE FROM comments WHERE id=$1 AND user_id=$2 RETURNING id',
    [id, req.user.id]
  );

  if (!result.rowCount) {
    return res.status(404).json({
      error: 'Comment not found or not yours'
    });
  }

  res.json({ success: true });
}));

// SAVE POSTS

app.post('/api/posts/:id/save', auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);

  if (!id) return res.status(400).json({ error: 'Invalid post' });

  if (!await canViewPost(req.user.id, id)) {
    return res.status(403).json({ error: 'Post not found or private' });
  }

  const old = await db(
    'SELECT 1 FROM saved_posts WHERE user_id=$1 AND post_id=$2',
    [req.user.id, id]
  );

  if (old.rowCount) {
    await db(
      'DELETE FROM saved_posts WHERE user_id=$1 AND post_id=$2',
      [req.user.id, id]
    );

    return res.json({ saved: false });
  }

  await db(
    `INSERT INTO saved_posts(user_id,post_id)
     VALUES($1,$2) ON CONFLICT DO NOTHING`,
    [req.user.id, id]
  );

  res.json({ saved: true });
}));

app.get('/api/saved', auth, asyncRoute(async (req, res) => {
  const result = await db(`
    SELECT p.*,u.name,u.username,u.avatar,
      s.created_at AS saved_at
    FROM saved_posts s
    JOIN posts p ON p.id=s.post_id
    JOIN users u ON u.id=p.user_id
    WHERE s.user_id=$1
      AND (
        u.is_private=FALSE
        OR u.id=$1
        OR EXISTS(
          SELECT 1 FROM follows f
          WHERE f.follower_id=$1 AND f.following_id=u.id
        )
      )
    ORDER BY s.created_at DESC
    LIMIT 100
  `, [req.user.id]);

  res.json(result.rows);
}));

// STORIES

app.post('/api/stories', auth, asyncRoute(async (req, res) => {
  const url = clean(
    req.body.media_url || req.body.image_url,
    2000
  );

  const caption = clean(req.body.caption, 500);

  if (!/^https?:\/\//i.test(url)) {
    return res.status(400).json({
      error: 'Valid story media URL required'
    });
  }

  const result = await db(`
    INSERT INTO stories(user_id,media_url,caption)
    VALUES($1,$2,$3)
    RETURNING *
  `, [req.user.id, url, caption]);

  res.status(201).json(result.rows[0]);
}));

app.get('/api/stories', auth, asyncRoute(async (req, res) => {
  await db('DELETE FROM stories WHERE expires_at<=NOW()');

  const result = await db(`
    SELECT s.*,u.name,u.username,u.avatar,
      (SELECT COUNT(*)::int FROM story_views v
       WHERE v.story_id=s.id) AS views
    FROM stories s
    JOIN users u ON u.id=s.user_id
    WHERE s.expires_at>NOW()
      AND (
        s.user_id=$1
        OR u.is_private=FALSE
        OR EXISTS(
          SELECT 1 FROM follows f
          WHERE f.follower_id=$1 AND f.following_id=s.user_id
        )
      )
    ORDER BY s.created_at DESC
    LIMIT 100
  `, [req.user.id]);

  res.json(result.rows);
}));

app.post('/api/stories/:id/view', auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);

  if (!id) return res.status(400).json({ error: 'Invalid story' });

  const story = await db(`
    SELECT id,user_id FROM stories
    WHERE id=$1 AND expires_at>NOW()
  `, [id]);

  if (!story.rowCount) {
    return res.status(404).json({
      error: 'Story not found or expired'
    });
  }

  if (!await canViewUserPosts(req.user.id, story.rows[0].user_id)) {
    return res.status(403).json({ error: 'Private account' });
  }

  await db(`
    INSERT INTO story_views(story_id,viewer_id)
    VALUES($1,$2)
    ON CONFLICT DO NOTHING
  `, [id, req.user.id]);

  res.json({ viewed: true });
}));

app.get('/api/stories/:id/views', auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);

  if (!id) return res.status(400).json({ error: 'Invalid story' });

  const story = await db(
    'SELECT user_id FROM stories WHERE id=$1',
    [id]
  );

  if (!story.rowCount) {
    return res.status(404).json({ error: 'Story not found' });
  }

  if (Number(story.rows[0].user_id) !== Number(req.user.id)) {
    return res.status(403).json({
      error: 'Only owner can view story viewers'
    });
  }

  const result = await db(`
    SELECT u.id,u.name,u.username,u.avatar,v.viewed_at
    FROM story_views v
    JOIN users u ON u.id=v.viewer_id
    WHERE v.story_id=$1
    ORDER BY v.viewed_at DESC
  `, [id]);

  res.json(result.rows);
}));

// NOTIFICATIONS

app.get('/api/notifications', auth, asyncRoute(async (req, res) => {
  const result = await db(`
    SELECT n.*,u.name AS actor_name,
      u.username AS actor_username,
      u.avatar AS actor_avatar
    FROM notifications n
    LEFT JOIN users u ON u.id=n.actor_id
    WHERE n.user_id=$1
    ORDER BY n.id DESC
    LIMIT 100
  `, [req.user.id]);

  res.json(result.rows);
}));

app.patch('/api/notifications/:id/read', auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);

  if (!id) {
    return res.status(400).json({ error: 'Invalid notification' });
  }

  const result = await db(`
    UPDATE notifications
    SET is_read=TRUE
    WHERE id=$1 AND user_id=$2
    RETURNING id
  `, [id, req.user.id]);

  if (!result.rowCount) {
    return res.status(404).json({ error: 'Notification not found' });
  }

  res.json({ success: true });
}));

app.patch('/api/notifications/read-all', auth, asyncRoute(async (req, res) => {
  await db(
    'UPDATE notifications SET is_read=TRUE WHERE user_id=$1',
    [req.user.id]
  );

  res.json({ success: true });
}));

// DIRECT MESSAGES

app.post('/api/messages', auth, asyncRoute(async (req, res) => {
  const receiver = validId(req.body.receiver_id);
  const content = clean(req.body.content, 4000);

  if (
    !receiver ||
    receiver === Number(req.user.id) ||
    !content
  ) {
    return res.status(400).json({
      error: 'Valid receiver and message required'
    });
  }

  const user = await db(
    'SELECT id FROM users WHERE id=$1',
    [receiver]
  );

  if (!user.rowCount) {
    return res.status(404).json({ error: 'Receiver not found' });
  }

  const result = await db(`
    INSERT INTO messages(sender_id,receiver_id,content)
    VALUES($1,$2,$3)
    RETURNING *
  `, [req.user.id, receiver, content]);

  await notify(receiver, req.user.id, 'message', 'Sent you a message');

  res.status(201).json(result.rows[0]);
}));

app.get('/api/messages/:userId', auth, asyncRoute(async (req, res) => {
  const other = validId(req.params.userId);

  if (!other || other === Number(req.user.id)) {
    return res.status(400).json({ error: 'Invalid conversation' });
  }

  const result = await db(`
    SELECT m.*,s.name AS sender_name,
      s.username AS sender_username
    FROM messages m
    JOIN users s ON s.id=m.sender_id
    WHERE (m.sender_id=$1 AND m.receiver_id=$2)
       OR (m.sender_id=$2 AND m.receiver_id=$1)
    ORDER BY m.created_at ASC
    LIMIT 500
  `, [req.user.id, other]);

  await db(`
    UPDATE messages
    SET is_read=TRUE
    WHERE sender_id=$1 AND receiver_id=$2
  `, [other, req.user.id]);

  res.json(result.rows);
}));

app.get('/api/conversations', auth, asyncRoute(async (req, res) => {
  const result = await db(`
    SELECT DISTINCT ON (u.id)
      u.id,u.name,u.username,u.avatar,
      m.content AS last_message,
      m.created_at AS last_message_at,
      m.sender_id,m.is_read
    FROM messages m
    JOIN users u ON u.id=
      CASE
        WHEN m.sender_id=$1 THEN m.receiver_id
        ELSE m.sender_id
      END
    WHERE m.sender_id=$1 OR m.receiver_id=$1
    ORDER BY u.id,m.created_at DESC
  `, [req.user.id]);

  res.json(result.rows);
}));

// REPORT POSTS

app.post('/api/posts/:id/report', auth, asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  const reason = clean(req.body.reason, 500);

  if (!id || !reason) {
    return res.status(400).json({
      error: 'Post and reason required'
    });
  }

  const post = await db(
    'SELECT id FROM posts WHERE id=$1',
    [id]
  );

  if (!post.rowCount) {
    return res.status(404).json({ error: 'Post not found' });
  }

  try {
    await db(`
      INSERT INTO post_reports(post_id,reporter_id,reason)
      VALUES($1,$2,$3)
    `, [id, req.user.id, reason]);
  } catch (e) {
    if (e.code === '23505') {
      return res.status(409).json({ error: 'Already reported' });
    }
    throw e;
  }

  res.status(201).json({ success: true });
}));

// WALLET

app.get('/api/wallet', auth, asyncRoute(async (req, res) => {
  const [wallet, transactions] = await Promise.all([
    db(
      'SELECT balance FROM wallet WHERE user_id=$1',
      [req.user.id]
    ),
    db(`
      SELECT amount,type,description,reference,created_at
      FROM transactions
      WHERE user_id=$1
      ORDER BY id DESC
      LIMIT 50
    `, [req.user.id])
  ]);

  res.json({
    balance: wallet.rows[0]?.balance || 0,
    transactions: transactions.rows
  });
}));

// WITHDRAWAL

app.post('/api/withdraw', auth, asyncRoute(async (req, res) => {
  const amount = validMoney(req.body.amount);
  const method = clean(req.body.method, 20);
  const details = clean(
    req.body.account_details || req.body.details,
    500
  );

  if (
    !amount ||
    amount < 100 ||
    !['UPI', 'Bank'].includes(method) ||
    details.length < 5
  ) {
    return res.status(400).json({
      error: 'Minimum withdrawal ₹100. Valid UPI or Bank details required'
    });
  }

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const wallet = await client.query(`
      SELECT balance FROM wallet
      WHERE user_id=$1
      FOR UPDATE
    `, [req.user.id]);

    if (
      !wallet.rowCount ||
      Number(wallet.rows[0].balance) < amount
    ) {
      throw new Error('Insufficient wallet balance');
    }

    await client.query(`
      UPDATE wallet
      SET balance=balance-$1
      WHERE user_id=$2
    `, [amount, req.user.id]);

    const withdrawal = await client.query(`
      INSERT INTO withdrawals
        (user_id,amount,method,account_details,status)
      VALUES($1,$2,$3,$4,'Pending')
      RETURNING id,status,amount,method,created_at
    `, [req.user.id, amount, method, details]);

    await client.query(`
      INSERT INTO transactions
        (user_id,amount,type,description,reference)
      VALUES($1,$2,'withdrawal','Withdrawal request',$3)
    `, [
      req.user.id,
      -amount,
      'WD-' + withdrawal.rows[0].id
    ]);

    await client.query('COMMIT');

    res.status(201).json({
      message: 'Withdrawal request submitted',
      withdrawal: withdrawal.rows[0]
    });
  } catch (e) {
    await client.query('ROLLBACK');

    if (e.message === 'Insufficient wallet balance') {
      return res.status(400).json({ error: e.message });
    }

    throw e;
  } finally {
    client.release();
  }
}));

app.get('/api/withdrawals', auth, asyncRoute(async (req, res) => {
  const result = await db(`
    SELECT id,amount,method,status,created_at
    FROM withdrawals
    WHERE user_id=$1
    ORDER BY id DESC
  `, [req.user.id]);

  res.json(result.rows);
}));

// REFERRALS

app.get('/api/referrals', auth, asyncRoute(async (req, res) => {
  const result = await db(`
    SELECT u.referral_code,
      (SELECT COUNT(*)::int
       FROM users x
       WHERE x.referred_by=u.id) AS referrals
    FROM users u
    WHERE u.id=$1
  `, [req.user.id]);

  res.json(result.rows[0] || {});
}));

// CREATOR DASHBOARD

app.get('/api/creator/dashboard', auth, asyncRoute(async (req, res) => {
  const result = await db(`
    SELECT
      COALESCE(
        (SELECT SUM(amount)
         FROM transactions
         WHERE user_id=$1 AND type='earning'),
        0
      ) AS total_earnings,

      (SELECT COUNT(*)::int
       FROM posts WHERE user_id=$1) AS posts,

      (SELECT COUNT(*)::int
       FROM follows WHERE following_id=$1) AS followers
  `, [req.user.id]);

  res.json(result.rows[0]);
}));

// ADMIN DASHBOARD

app.get('/api/admin/dashboard', auth, admin, asyncRoute(async (req, res) => {
  const result = await db(`
    SELECT
      (SELECT COUNT(*) FROM users)::int AS users,
      (SELECT COUNT(*) FROM posts)::int AS posts,
      (SELECT COUNT(*) FROM comments)::int AS comments,
      (SELECT COALESCE(SUM(balance),0) FROM wallet) AS wallet_balance,
      (SELECT COUNT(*) FROM withdrawals
       WHERE status='Pending')::int AS pending_withdrawals,
      (SELECT COUNT(*) FROM post_reports)::int AS reports
  `);

  res.json(result.rows[0]);
}));

app.get('/api/admin/withdrawals', auth, admin, asyncRoute(async (req, res) => {
  const result = await db(`
    SELECT w.id,w.user_id,w.amount,w.method,
      w.account_details,w.status,w.created_at,
      u.name,u.email
    FROM withdrawals w
    JOIN users u ON u.id=w.user_id
    ORDER BY w.id DESC
    LIMIT 200
  `);

  res.json(result.rows);
}));

// ADMIN WITHDRAWAL STATUS

app.patch('/api/admin/withdrawals/:id', auth, admin,
asyncRoute(async (req, res) => {
  const id = validId(req.params.id);
  const status = clean(req.body.status, 20);

  if (
    !id ||
    !['Approved', 'Paid', 'Rejected'].includes(status)
  ) {
    return res.status(400).json({ error: 'Invalid request' });
  }

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const result = await client.query(
      'SELECT * FROM withdrawals WHERE id=$1 FOR UPDATE',
      [id]
    );

    if (!result.rowCount) {
      throw new Error('Withdrawal not found');
    }

    const item = result.rows[0];

    if (['Paid', 'Rejected'].includes(item.status)) {
      throw new Error('Withdrawal already closed');
    }

    if (item.status === 'Pending' && status === 'Paid') {
      throw new Error('Approve withdrawal before marking Paid');
    }

    if (item.status === 'Approved' && status === 'Pending') {
      throw new Error('Invalid withdrawal status change');
    }

    if (status === 'Rejected') {
      const refund = await client.query(`
        INSERT INTO transactions
          (user_id,amount,type,description,reference)
        VALUES($1,$2,'refund','Withdrawal rejected',$3)
        ON CONFLICT(reference) DO NOTHING
        RETURNING id
      `, [
        item.user_id,
        item.amount,
        'WR-' + item.id
      ]);

      if (refund.rowCount) {
        await client.query(`
          UPDATE wallet
          SET balance=balance+$1
          WHERE user_id=$2
        `, [item.amount, item.user_id]);
      }
    }

    await client.query(
      'UPDATE withdrawals SET status=$1 WHERE id=$2',
      [status, id]
    );

    await client.query('COMMIT');

    res.json({ success: true, status });
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally {
    client.release();
  }
}));

// ADMIN REPORTS

app.get('/api/admin/reports', auth, admin, asyncRoute(async (req, res) => {
  const result = await db(`
    SELECT pr.*,p.content,p.image_url,
      u.name AS reporter_name,u.email
    FROM post_reports pr
    JOIN posts p ON p.id=pr.post_id
    JOIN users u ON u.id=pr.reporter_id
    ORDER BY pr.created_at DESC
    LIMIT 200
  `);

  res.json(result.rows);
}));

// ADMIN VERIFIED EARNING CREDIT
// This is a manual admin credit endpoint.
// It is NOT an automatic ad network callback.

app.post('/api/admin/credit', auth, admin, asyncRoute(async (req, res) => {
  const userId = validId(req.body.user_id);
  const amount = validMoney(req.body.amount);
  const description = clean(
    req.body.description || 'Verified earning',
    200
  );
  const reference = clean(req.body.reference, 150);

  if (!userId || !amount || !reference) {
    return res.status(400).json({
      error: 'Valid user, amount and unique reference required'
    });
  }

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const user = await client.query(
      'SELECT id FROM users WHERE id=$1',
      [userId]
    );

    if (!user.rowCount) {
      throw new Error('User not found');
    }

    const inserted = await client.query(`
      INSERT INTO transactions
        (user_id,amount,type,description,reference)
      VALUES($1,$2,'earning',$3,$4)
      ON CONFLICT(reference) DO NOTHING
      RETURNING id
    `, [userId, amount, description, reference]);

    if (!inserted.rowCount) {
      throw new Error('Duplicate earning reference');
    }

    await client.query(`
      INSERT INTO wallet(user_id,balance)
      VALUES($1,$2)
      ON CONFLICT(user_id)
      DO UPDATE SET balance=wallet.balance+EXCLUDED.balance
    `, [userId, amount]);

    await client.query('COMMIT');

    res.json({
      success: true,
      message: 'Verified earning credited'
    });
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally {
    client.release();
  }
}));

// 404

app.use((req, res) => {
  res.status(404).json({ error: 'API route not found' });
});

// ERROR HANDLER

app.use((err, req, res, next) => {
  console.error('API error:', err.message || err);

  if (res.headersSent) return next(err);

  if (err.message === 'Origin not allowed by CORS') {
    return res.status(403).json({ error: 'Origin not allowed' });
  }

  const clientErrors = [
    'User not found',
    'Withdrawal not found',
    'Withdrawal already closed',
    'Duplicate earning reference',
    'Approve withdrawal before marking Paid',
    'Invalid withdrawal status change'
  ];

  if (clientErrors.includes(err.message)) {
    return res.status(400).json({ error: err.message });
  }

  res.status(500).json({
    error: 'Server error. Please try again.'
  });
});

// START SERVER

async function start() {
  try {
    await setup();

    app.listen(PORT, '0.0.0.0', () => {
      console.log(
        'VINOD AVJS ENTERTAINMENT v8.0 running on port ' + PORT
      );
    });
  } catch (err) {
    console.error('Server startup failed:', err);
    process.exit(1);
  }
}

start();
