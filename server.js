/**
 * JEST — minimal production-oriented backend
 * Node.js 22.5+ (uses the built-in node:sqlite module)
 *
 * Files:
 *   index.html
 *   server.js
 *   data.db
 *
 * Environment variables:
 *   PORT=3000
 *   JEST_ADMIN_KEY=change-this-to-a-long-random-secret
 *   JEST_CORS_ORIGIN=*              (or your exact frontend origin)
 *
 * Public receiving wallet (USDT / BSC):
 *   0xafa01fC139C8D83BB023B19B6E50D780C13af322
 *
 * IMPORTANT:
 * - This application NEVER needs a private key to receive USDT.
 * - Payments are manually approved by the administrator.
 * - A submitted transaction hash NEVER credits a wallet by itself.
 */

const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const DB_FILE = path.join(__dirname, "data.db");
const INDEX_FILE = path.join(__dirname, "index.html");

const CONFIG = Object.freeze({
  membershipFee: 10,
  minTopup: 10,
  publishFee: 1,
  useFee: 1,
  creatorShare: 0.50,
  chain: "BSC",
  asset: "USDT",
  receiveAddress: "0xafa01fC139C8D83BB023B19B6E50D780C13af322",
  sessionDays: 30,
  maxBodyBytes: 100 * 1024
});

if (!process.env.JEST_ADMIN_KEY) {
  console.warn(
    "WARNING: JEST_ADMIN_KEY is not set. Admin actions will be unavailable."
  );
}

const db = new DatabaseSync(DB_FILE);

db.exec(`
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
`);

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  handle TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  bio TEXT NOT NULL DEFAULT '',
  balance REAL NOT NULL DEFAULT 0 CHECK(balance >= 0),
  membership_paid INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS posts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  text TEXT NOT NULL,
  publish_fee REAL NOT NULL DEFAULT 1,
  shares INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS likes (
  post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY(post_id, user_id)
);

CREATE TABLE IF NOT EXISTS follows (
  follower_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  following_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY(follower_id, following_id)
);

CREATE TABLE IF NOT EXISTS purchases (
  id TEXT PRIMARY KEY,
  post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  buyer_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  creator_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  amount REAL NOT NULL DEFAULT 1,
  creator_share REAL NOT NULL DEFAULT 0.5,
  platform_share REAL NOT NULL DEFAULT 0.5,
  status TEXT NOT NULL
    CHECK(status IN ('completed','refunded','cancelled')),
  created_at TEXT NOT NULL,
  UNIQUE(post_id, buyer_id)
);

CREATE TABLE IF NOT EXISTS payment_requests (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL
    CHECK(kind IN ('membership','topup')),
  amount REAL NOT NULL,
  asset TEXT NOT NULL DEFAULT 'USDT',
  chain TEXT NOT NULL DEFAULT 'BSC',
  receive_address TEXT NOT NULL,
  tx_hash TEXT UNIQUE,
  status TEXT NOT NULL
    CHECK(status IN (
      'awaiting_payment',
      'pending',
      'confirmed',
      'rejected'
    )),
  created_at TEXT NOT NULL,
  submitted_at TEXT,
  reviewed_at TEXT,
  reviewed_by TEXT,
  rejection_reason TEXT
);

CREATE TABLE IF NOT EXISTS admin_actions (
  id TEXT PRIMARY KEY,
  admin_action TEXT NOT NULL,
  payment_id TEXT,
  user_id TEXT,
  note TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_posts_created
ON posts(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_posts_user
ON posts(user_id);

CREATE INDEX IF NOT EXISTS idx_purchases_post
ON purchases(post_id);

CREATE INDEX IF NOT EXISTS idx_purchases_creator
ON purchases(creator_id);

CREATE INDEX IF NOT EXISTS idx_payment_status
ON payment_requests(status);

CREATE INDEX IF NOT EXISTS idx_payment_user
ON payment_requests(user_id);
`);

function id(prefix = "") {
  return prefix + crypto.randomBytes(10).toString("hex");
}

function now() {
  return new Date().toISOString();
}

function round2(n) {
  return Math.round((Number(n) + Number.EPSILON) * 100) / 100;
}

function clean(v, max = 5000) {
  return String(v ?? "").trim().slice(0, max);
}

function normalizeHandle(v) {
  return clean(v, 30)
    .replace(/^@/, "")
    .toLowerCase()
    .replace(/[^a-z0-9_]/g, "");
}

function normalizeEmail(v) {
  return clean(v, 190).toLowerCase();
}

function passwordHash(
  password,
  salt = crypto.randomBytes(16).toString("hex")
) {
  return {
    salt,
    hash: crypto
      .scryptSync(String(password), salt, 64)
      .toString("hex")
  };
}

function passwordOK(password, salt, expected) {
  const got = crypto.scryptSync(String(password), salt, 64);
  const exp = Buffer.from(expected, "hex");

  return (
    got.length === exp.length &&
    crypto.timingSafeEqual(got, exp)
  );
}

function newToken() {
  return crypto.randomBytes(32).toString("hex");
}

function userRow(idOrHandle) {
  return db
    .prepare(`
      SELECT *
      FROM users
      WHERE id = ? OR handle = ?
      LIMIT 1
    `)
    .get(
      idOrHandle,
      String(idOrHandle).replace(/^@/, "")
    );
}

function publicUser(u) {
  return {
    id: u.id,
    name: u.name,
    handle: "@" + u.handle,
    bio: u.bio,
    createdAt: u.created_at
  };
}

function walletOf(userId) {
  const u = db
    .prepare(`SELECT balance FROM users WHERE id = ?`)
    .get(userId);

  const credited = db
    .prepare(`
      SELECT COALESCE(SUM(amount), 0) AS n
      FROM payment_requests
      WHERE user_id = ?
        AND status = 'confirmed'
        AND kind = 'topup'
    `)
    .get(userId).n;

  const spent = db
    .prepare(`
      SELECT COALESCE(SUM(amount), 0) AS n
      FROM purchases
      WHERE buyer_id = ?
        AND status = 'completed'
    `)
    .get(userId).n;

  const publishing = db
    .prepare(`
      SELECT COALESCE(SUM(publish_fee), 0) AS n
      FROM posts
      WHERE user_id = ?
    `)
    .get(userId).n;

  const creator = db
    .prepare(`
      SELECT COALESCE(SUM(creator_share), 0) AS n
      FROM purchases
      WHERE creator_id = ?
        AND status = 'completed'
    `)
    .get(userId).n;

  const creatorGross = db
    .prepare(`
      SELECT COALESCE(SUM(amount), 0) AS n
      FROM purchases
      WHERE creator_id = ?
        AND status = 'completed'
    `)
    .get(userId).n;

  return {
    balance: round2(u?.balance || 0),
    confirmedDeposits: round2(credited),
    spentOnJokes: round2(spent),
    publishingSpent: round2(publishing),
    creatorGross: round2(creatorGross),
    creatorShare: round2(creator)
  };
}

function publicPost(p, viewerId = null) {
  const author = db
    .prepare(`SELECT * FROM users WHERE id = ?`)
    .get(p.user_id);

  const likes = db
    .prepare(`
      SELECT COUNT(*) AS n
      FROM likes
      WHERE post_id = ?
    `)
    .get(p.id).n;

  const buyers = db
    .prepare(`
      SELECT COUNT(*) AS n
      FROM purchases
      WHERE post_id = ?
        AND status = 'completed'
    `)
    .get(p.id).n;

  const liked = viewerId
    ? !!db
        .prepare(`
          SELECT 1
          FROM likes
          WHERE post_id = ?
            AND user_id = ?
          LIMIT 1
        `)
        .get(p.id, viewerId)
    : false;

  const purchased = viewerId
    ? !!db
        .prepare(`
          SELECT 1
          FROM purchases
          WHERE post_id = ?
            AND buyer_id = ?
            AND status = 'completed'
        `)
        .get(p.id, viewerId)
    : false;

  return {
    id: p.id,
    author: author ? publicUser(author) : null,
    text: p.text,
    createdAt: p.created_at,
    likes,
    liked,
    shares: p.shares,
    buyers,
    purchasedByMe: purchased,
    price: CONFIG.useFee
  };
}

function sessionUser(req) {
  const h = req.headers.authorization || "";

  if (!h.startsWith("Bearer ")) {
    return null;
  }

  const token = h.slice(7);

  const s = db
    .prepare(`SELECT * FROM sessions WHERE token = ?`)
    .get(token);

  if (!s || new Date(s.expires_at) <= new Date()) {
    return null;
  }

  return (
    db
      .prepare(`SELECT * FROM users WHERE id = ?`)
      .get(s.user_id) || null
  );
}

function auth(req, res) {
  const u = sessionUser(req);

  if (!u) {
    send(res, 401, {
      error: "Authentication required."
    });

    return null;
  }

  return u;
}

function admin(req, res) {
  const key = req.headers["x-admin-key"];

  if (
    !process.env.JEST_ADMIN_KEY ||
    key !== process.env.JEST_ADMIN_KEY
  ) {
    send(res, 403, {
      error: "Admin access denied."
    });

    return false;
  }

  return true;
}

function parseJSON(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    let size = 0;

    req.on("data", chunk => {
      size += chunk.length;

      if (size > CONFIG.maxBodyBytes) {
        reject(
          Object.assign(
            new Error("Request too large."),
            { status: 413 }
          )
        );

        req.destroy();
        return;
      }

      raw += chunk;
    });

    req.on("end", () => {
      if (!raw) {
        return resolve({});
      }

      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(
          Object.assign(
            new Error("Invalid JSON."),
            { status: 400 }
          )
        );
      }
    });

    req.on("error", reject);
  });
}

function send(res, status, data) {
  const body = JSON.stringify(data);

  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store"
  });

  res.end(body);
}

function serveIndex(res) {
  if (!fs.existsSync(INDEX_FILE)) {
    return send(res, 404, {
      error: "index.html not found."
    });
  }

  const body = fs.readFileSync(INDEX_FILE);

  res.writeHead(200, {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Length": body.length
  });

  res.end(body);
}

function okOrNotFound(value, res) {
  if (value) {
    return value;
  }

  send(res, 404, {
    error: "Not found."
  });

  return null;
}

async function api(req, res, url) {
  const p = url.pathname;
  const method = req.method;

  /*
   * HEALTH
   */

  if (
    method === "GET" &&
    p === "/api/health"
  ) {
    return send(res, 200, {
      ok: true,
      service: "JEST",
      time: now(),
      database: "sqlite",
      chain: CONFIG.chain,
      asset: CONFIG.asset
    });
  }

  /*
   * PUBLIC CONFIG
   */

  if (
    method === "GET" &&
    p === "/api/config"
  ) {
    return send(res, 200, {
      membershipFee: CONFIG.membershipFee,
      minTopup: CONFIG.minTopup,
      publishFee: CONFIG.publishFee,
      useFee: CONFIG.useFee,
      creatorShare: CONFIG.creatorShare,
      chain: CONFIG.chain,
      asset: CONFIG.asset,
      receiveAddress: CONFIG.receiveAddress
    });
  }

  /*
   * REGISTER
   */

  if (
    method === "POST" &&
    p === "/api/auth/register"
  ) {
    const b = await parseJSON(req);

    const name = clean(b.name, 80);
    const h = normalizeHandle(b.handle);
    const e = normalizeEmail(b.email);
    const pw = String(b.password || "");

    if (
      name.length < 1 ||
      h.length < 3 ||
      !e.includes("@") ||
      pw.length < 8
    ) {
      return send(res, 400, {
        error:
          "Name, handle, valid email and password (8+ characters) are required."
      });
    }

    if (
      db
        .prepare(`
          SELECT 1
          FROM users
          WHERE email = ? OR handle = ?
          LIMIT 1
        `)
        .get(e, h)
    ) {
      return send(res, 409, {
        error: "Email or handle already exists."
      });
    }

    const ph = passwordHash(pw);
    const uid = id("usr_");
    const created = now();

    db.prepare(`
      INSERT INTO users
      (
        id,
        name,
        handle,
        email,
        password_hash,
        password_salt,
        created_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(
      uid,
      name,
      h,
      e,
      ph.hash,
      ph.salt,
      created
    );

    const u = db
      .prepare(`SELECT * FROM users WHERE id = ?`)
      .get(uid);

    /*
     * Every new account gets a $10 membership
     * payment request.
     */

    const requestId = id("pay_");

    db.prepare(`
      INSERT INTO payment_requests
      (
        id,
        user_id,
        kind,
        amount,
        asset,
        chain,
        receive_address,
        status,
        created_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      requestId,
      uid,
      "membership",
      CONFIG.membershipFee,
      CONFIG.asset,
      CONFIG.chain,
      CONFIG.receiveAddress,
      "awaiting_payment",
      created
    );

    return send(res, 201, {
      user: publicUser(u),

      membershipPayment: {
        id: requestId,
        amount: CONFIG.membershipFee,
        asset: CONFIG.asset,
        chain: CONFIG.chain,
        receiveAddress: CONFIG.receiveAddress,
        status: "awaiting_payment"
      }
    });
  }

  /*
   * LOGIN
   */

  if (
    method === "POST" &&
    p === "/api/auth/login"
  ) {
    const b = await parseJSON(req);

    const login = normalizeEmail(b.login);

    const u = db
      .prepare(`
        SELECT *
        FROM users
        WHERE email = ? OR handle = ?
        LIMIT 1
      `)
      .get(
        login,
        login.replace(/^@/, "")
      );

    if (
      !u ||
      !passwordOK(
        String(b.password || ""),
        u.password_salt,
        u.password_hash
      )
    ) {
      return send(res, 401, {
        error: "Invalid login."
      });
    }

    const t = newToken();
    const created = now();

    const exp = new Date(
      Date.now() +
      CONFIG.sessionDays * 86400000
    ).toISOString();

    db.prepare(`
      INSERT INTO sessions
      (
        token,
        user_id,
        created_at,
        expires_at
      )
      VALUES (?, ?, ?, ?)
    `).run(
      t,
      u.id,
      created,
      exp
    );

    return send(res, 200, {
      token: t,
      user: publicUser(u),
      wallet: walletOf(u.id),
      membershipPaid: !!u.membership_paid
    });
  }

  /*
   * LOGOUT
   */

  if (
    method === "POST" &&
    p === "/api/auth/logout"
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    const t =
      req.headers.authorization.slice(7);

    db
      .prepare(`DELETE FROM sessions WHERE token = ?`)
      .run(t);

    return send(res, 200, {
      ok: true
    });
  }

  /*
   * CURRENT USER
   */

  if (
    method === "GET" &&
    p === "/api/me"
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    return send(res, 200, {
      user: publicUser(u),
      wallet: walletOf(u.id),
      membershipPaid: !!u.membership_paid
    });
  }

  /*
   * FEED
   */

  if (
    method === "GET" &&
    p === "/api/feed"
  ) {
    const u = sessionUser(req);

    const rows = db
      .prepare(`
        SELECT *
        FROM posts
        ORDER BY created_at DESC
        LIMIT 100
      `)
      .all();

    return send(res, 200, {
      posts: rows.map(x =>
        publicPost(x, u?.id)
      )
    });
  }

  /*
   * EXPLORE
   */

  if (
    method === "GET" &&
    p === "/api/explore"
  ) {
    const u = sessionUser(req);

    const rows = db
      .prepare(`
        SELECT
          p.*,
          (
            SELECT COUNT(*)
            FROM likes l
            WHERE l.post_id = p.id
          ) AS like_count,
          (
            (
              SELECT COUNT(*)
              FROM likes l
              WHERE l.post_id = p.id
            ) + p.shares
          ) AS score
        FROM posts p
        ORDER BY score DESC, p.created_at DESC
        LIMIT 100
      `)
      .all();

    return send(res, 200, {
      posts: rows.map(x =>
        publicPost(x, u?.id)
      )
    });
  }

  /*
   * USER PROFILE
   */

  const userPath =
    p.match(/^\/api\/users\/([^/]+)$/);

  if (
    method === "GET" &&
    userPath
  ) {
    const u =
      okOrNotFound(
        userRow(userPath[1]),
        res
      );

    if (!u) {
      return;
    }

    const viewer = sessionUser(req);

    const posts = db
      .prepare(`
        SELECT *
        FROM posts
        WHERE user_id = ?
        ORDER BY created_at DESC
      `)
      .all(u.id);

    return send(res, 200, {
      user: publicUser(u),

      followers:
        db
          .prepare(`
            SELECT COUNT(*) AS n
            FROM follows
            WHERE following_id = ?
          `)
          .get(u.id).n,

      following:
        db
          .prepare(`
            SELECT COUNT(*) AS n
            FROM follows
            WHERE follower_id = ?
          `)
          .get(u.id).n,

      followedByViewer:
        viewer
          ? !!db
              .prepare(`
                SELECT 1
                FROM follows
                WHERE follower_id = ?
                  AND following_id = ?
              `)
              .get(viewer.id, u.id)
          : false,

      posts: posts.map(x =>
        publicPost(x, viewer?.id)
      )
    });
  }

  /*
   * CREATE POST / JOKE
   */

  if (
    method === "POST" &&
    p === "/api/posts"
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    if (!u.membership_paid) {
      return send(res, 403, {
        error:
          "Membership has not been confirmed yet."
      });
    }

    if (u.balance < CONFIG.publishFee) {
      return send(res, 402, {
        error:
          "Insufficient wallet balance. Add at least $10, then use $1 to publish."
      });
    }

    const b = await parseJSON(req);

    const text = clean(
      b.text,
      10000
    );

    if (!text) {
      return send(res, 400, {
        error: "Text is required."
      });
    }

    const postId = id("j_");
    const t = now();

    const tx = db.transaction(() => {
      db.prepare(`
        UPDATE users
        SET balance = ROUND(balance - ?, 2)
        WHERE id = ?
          AND balance >= ?
      `).run(
        CONFIG.publishFee,
        u.id,
        CONFIG.publishFee
      );

      db.prepare(`
        INSERT INTO posts
        (
          id,
          user_id,
          text,
          publish_fee,
          created_at
        )
        VALUES (?, ?, ?, ?, ?)
      `).run(
        postId,
        u.id,
        text,
        CONFIG.publishFee,
        t
      );
    });

    tx();

    const post = db
      .prepare(`SELECT * FROM posts WHERE id = ?`)
      .get(postId);

    return send(res, 201, {
      post: publicPost(post, u.id),
      wallet: walletOf(u.id)
    });
  }

  /*
   * SINGLE POST
   */

  const postPath =
    p.match(/^\/api\/posts\/([^/]+)$/);

  if (
    method === "GET" &&
    postPath
  ) {
    const post =
      okOrNotFound(
        db
          .prepare(`SELECT * FROM posts WHERE id = ?`)
          .get(postPath[1]),
        res
      );

    if (!post) {
      return;
    }

    const viewer = sessionUser(req);

    const buyers = db
      .prepare(`
        SELECT u.*
        FROM purchases x
        JOIN users u
          ON u.id = x.buyer_id
        WHERE x.post_id = ?
          AND x.status = 'completed'
        ORDER BY x.created_at DESC
      `)
      .all(post.id)
      .map(publicUser);

    return send(res, 200, {
      post: publicPost(
        post,
        viewer?.id
      ),
      buyers
    });
  }

  /*
   * LIKE
   */

  const likePath =
    p.match(/^\/api\/posts\/([^/]+)\/like$/);

  if (
    method === "POST" &&
    likePath
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    if (
      !db
        .prepare(`SELECT 1 FROM posts WHERE id = ?`)
        .get(likePath[1])
    ) {
      return send(res, 404, {
        error: "Post not found."
      });
    }

    const exists =
      db
        .prepare(`
          SELECT 1
          FROM likes
          WHERE post_id = ?
            AND user_id = ?
        `)
        .get(
          likePath[1],
          u.id
        );

    if (exists) {
      db.prepare(`
        DELETE FROM likes
        WHERE post_id = ?
          AND user_id = ?
      `).run(
        likePath[1],
        u.id
      );
    } else {
      db.prepare(`
        INSERT INTO likes
        (
          post_id,
          user_id,
          created_at
        )
        VALUES (?, ?, ?)
      `).run(
        likePath[1],
        u.id,
        now()
      );
    }

    const n =
      db
        .prepare(`
          SELECT COUNT(*) AS n
          FROM likes
          WHERE post_id = ?
        `)
        .get(likePath[1]).n;

    return send(res, 200, {
      liked: !exists,
      likes: n
    });
  }

  /*
   * SHARE
   */

  const sharePath =
    p.match(/^\/api\/posts\/([^/]+)\/share$/);

  if (
    method === "POST" &&
    sharePath
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    const post =
      okOrNotFound(
        db
          .prepare(`SELECT * FROM posts WHERE id = ?`)
          .get(sharePath[1]),
        res
      );

    if (!post) {
      return;
    }

    db
      .prepare(`
        UPDATE posts
        SET shares = shares + 1
        WHERE id = ?
      `)
      .run(post.id);

    return send(res, 200, {
      shares: post.shares + 1
    });
  }

  /*
   * BUY / USE JOKE
   */

  const buyPath =
    p.match(/^\/api\/posts\/([^/]+)\/buy$/);

  if (
    method === "POST" &&
    buyPath
  ) {
    const buyer = auth(req, res);

    if (!buyer) {
      return;
    }

    const post =
      okOrNotFound(
        db
          .prepare(`SELECT * FROM posts WHERE id = ?`)
          .get(buyPath[1]),
        res
      );

    if (!post) {
      return;
    }

    if (post.user_id === buyer.id) {
      return send(res, 400, {
        error:
          "You cannot buy your own joke."
      });
    }

    if (
      db
        .prepare(`
          SELECT 1
          FROM purchases
          WHERE post_id = ?
            AND buyer_id = ?
            AND status = 'completed'
        `)
        .get(
          post.id,
          buyer.id
        )
    ) {
      return send(res, 409, {
        error:
          "You already purchased this joke."
      });
    }

    if (buyer.balance < CONFIG.useFee) {
      return send(res, 402, {
        error:
          "Insufficient wallet balance."
      });
    }

    const purchaseId = id("buy_");
    const creatorShare =
      round2(
        CONFIG.useFee *
        CONFIG.creatorShare
      );

    const platformShare =
      round2(
        CONFIG.useFee -
        creatorShare
      );

    const t = now();

    const tx = db.transaction(() => {
      db.prepare(`
        UPDATE users
        SET balance = ROUND(balance - ?, 2)
        WHERE id = ?
          AND balance >= ?
      `).run(
        CONFIG.useFee,
        buyer.id,
        CONFIG.useFee
      );

      db.prepare(`
        INSERT INTO purchases
        (
          id,
          post_id,
          buyer_id,
          creator_id,
          amount,
          creator_share,
          platform_share,
          status,
          created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        purchaseId,
        post.id,
        buyer.id,
        post.user_id,
        CONFIG.useFee,
        creatorShare,
        platformShare,
        "completed",
        t
      );
    });

    tx();

    return send(res, 201, {
      purchaseId,
      amount: CONFIG.useFee,
      creatorShare,
      platformShare,
      wallet: walletOf(buyer.id)
    });
  }

  /*
   * BUYERS OF A JOKE
   */

  const buyersPath =
    p.match(/^\/api\/posts\/([^/]+)\/buyers$/);

  if (
    method === "GET" &&
    buyersPath
  ) {
    if (
      !db
        .prepare(`SELECT 1 FROM posts WHERE id = ?`)
        .get(buyersPath[1])
    ) {
      return send(res, 404, {
        error: "Post not found."
      });
    }

    const buyers =
      db
        .prepare(`
          SELECT u.*
          FROM purchases x
          JOIN users u
            ON u.id = x.buyer_id
          WHERE x.post_id = ?
            AND x.status = 'completed'
          ORDER BY x.created_at DESC
        `)
        .all(buyersPath[1])
        .map(publicUser);

    return send(res, 200, {
      buyers
    });
  }

  /*
   * FOLLOW / UNFOLLOW
   */

  const followPath =
    p.match(/^\/api\/users\/([^/]+)\/follow$/);

  if (
    method === "POST" &&
    followPath
  ) {
    const me = auth(req, res);

    if (!me) {
      return;
    }

    const target =
      okOrNotFound(
        userRow(followPath[1]),
        res
      );

    if (!target) {
      return;
    }

    if (target.id === me.id) {
      return send(res, 400, {
        error:
          "You cannot follow yourself."
      });
    }

    const exists =
      db
        .prepare(`
          SELECT 1
          FROM follows
          WHERE follower_id = ?
            AND following_id = ?
        `)
        .get(
          me.id,
          target.id
        );

    if (exists) {
      db.prepare(`
        DELETE FROM follows
        WHERE follower_id = ?
          AND following_id = ?
      `).run(
        me.id,
        target.id
      );
    } else {
      db.prepare(`
        INSERT INTO follows
        (
          follower_id,
          following_id,
          created_at
        )
        VALUES (?, ?, ?)
      `).run(
        me.id,
        target.id,
        now()
      );
    }

    return send(res, 200, {
      following: !exists
    });
  }

  /*
   * WALLET
   */

  if (
    method === "GET" &&
    p === "/api/wallet"
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    return send(
      res,
      200,
      walletOf(u.id)
    );
  }

  /*
   * CREATE TOP-UP REQUEST
   */

  if (
    method === "POST" &&
    p === "/api/wallet/topup-intent"
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    const b = await parseJSON(req);

    const amount =
      round2(Number(b.amount));

    if (
      !Number.isFinite(amount) ||
      amount < CONFIG.minTopup
    ) {
      return send(res, 400, {
        error:
          `Minimum top-up is $${CONFIG.minTopup}.`
      });
    }

    const paymentId = id("pay_");
    const t = now();

    db.prepare(`
      INSERT INTO payment_requests
      (
        id,
        user_id,
        kind,
        amount,
        asset,
        chain,
        receive_address,
        status,
        created_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      paymentId,
      u.id,
      "topup",
      amount,
      CONFIG.asset,
      CONFIG.chain,
      CONFIG.receiveAddress,
      "awaiting_payment",
      t
    );

    return send(res, 201, {
      payment: {
        id: paymentId,
        amount,
        asset: CONFIG.asset,
        chain: CONFIG.chain,
        receiveAddress:
          CONFIG.receiveAddress,
        status:
          "awaiting_payment"
      }
    });
  }

  /*
   * SUBMIT TRANSACTION HASH
   *
   * IMPORTANT:
   * This ONLY changes the payment to "pending".
   * It NEVER adds money to the user's balance.
   */

  if (
    method === "POST" &&
    p === "/api/wallet/submit-tx"
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    const b = await parseJSON(req);

    const txHash =
      clean(b.txHash, 100);

    if (
      !/^0x[a-fA-F0-9]{64}$/.test(
        txHash
      )
    ) {
      return send(res, 400, {
        error:
          "Invalid BSC transaction hash."
      });
    }

    const payment =
      db
        .prepare(`
          SELECT *
          FROM payment_requests
          WHERE id = ?
            AND user_id = ?
        `)
        .get(
          b.paymentId,
          u.id
        );

    if (!payment) {
      return send(res, 404, {
        error:
          "Payment request not found."
      });
    }

    if (payment.status === "confirmed") {
      return send(res, 409, {
        error:
          "Payment is already confirmed."
      });
    }

    if (
      db
        .prepare(`
          SELECT 1
          FROM payment_requests
          WHERE tx_hash = ?
        `)
        .get(txHash)
    ) {
      return send(res, 409, {
        error:
          "This transaction hash has already been submitted."
      });
    }

    db.prepare(`
      UPDATE payment_requests
      SET
        tx_hash = ?,
        status = 'pending',
        submitted_at = ?
      WHERE id = ?
    `).run(
      txHash,
      now(),
      payment.id
    );

    return send(res, 202, {
      ok: true,
      status: "pending",
      message:
        "Payment is waiting for manual confirmation."
    });
  }

  /*
   * ADMIN — PENDING PAYMENTS
   */

  if (
    method === "GET" &&
    p === "/api/admin/payments"
  ) {
    if (!admin(req, res)) {
      return;
    }

    const rows =
      db
        .prepare(`
          SELECT
            p.*,
            u.name,
            u.handle,
            u.email
          FROM payment_requests p
          JOIN users u
            ON u.id = p.user_id
          WHERE p.status = 'pending'
          ORDER BY p.submitted_at ASC
        `)
        .all();

    return send(res, 200, {
      payments:
        rows.map(x => ({
          id: x.id,
          userId: x.user_id,
          name: x.name,
          handle: "@" + x.handle,
          email: x.email,
          kind: x.kind,
          amount: x.amount,
          asset: x.asset,
          chain: x.chain,
          receiveAddress:
            x.receive_address,
          txHash: x.tx_hash,
          status: x.status,
          submittedAt:
            x.submitted_at
        }))
    });
  }

  /*
   * ADMIN — CONFIRM PAYMENT
   *
   * For:
   *   membership -> membership_paid = 1
   *   topup      -> balance += amount
   *
   * Exactly once.
   */

  const confirmPath =
    p.match(
      /^\/api\/admin\/payments\/([^/]+)\/confirm$/
    );

  if (
    method === "POST" &&
    confirmPath
  ) {
    if (!admin(req, res)) {
      return;
    }

    const payment =
      db
        .prepare(`
          SELECT *
          FROM payment_requests
          WHERE id = ?
        `)
        .get(confirmPath[1]);

    if (!payment) {
      return send(res, 404, {
        error:
          "Payment not found."
      });
    }

    if (payment.status === "confirmed") {
      return send(res, 409, {
        error:
          "Payment already confirmed."
      });
    }

    if (payment.status !== "pending") {
      return send(res, 400, {
        error:
          "Only pending payments can be confirmed."
      });
    }

    const user =
      db
        .prepare(`
          SELECT *
          FROM users
          WHERE id = ?
        `)
        .get(payment.user_id);

    const t = now();

    const tx = db.transaction(() => {

      if (payment.kind === "membership") {

        db.prepare(`
          UPDATE users
          SET membership_paid = 1
          WHERE id = ?
        `).run(user.id);

      } else {

        db.prepare(`
          UPDATE users
          SET balance =
            ROUND(balance + ?, 2)
          WHERE id = ?
        `).run(
          payment.amount,
          user.id
        );
      }

      db.prepare(`
        UPDATE payment_requests
        SET
          status = 'confirmed',
          reviewed_at = ?,
          reviewed_by = ?
        WHERE id = ?
      `).run(
        t,
        "admin",
        payment.id
      );

      db.prepare(`
        INSERT INTO admin_actions
        (
          id,
          admin_action,
          payment_id,
          user_id,
          note,
          created_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(
        id("adm_"),
        "confirm_payment",
        payment.id,
        user.id,
        "Manual payment confirmation",
        t
      );
    });

    tx();

    return send(res, 200, {
      ok: true,
      paymentId: payment.id,
      user: publicUser(user),
      wallet: walletOf(user.id)
    });
  }

  /*
   * ADMIN — REJECT PAYMENT
   */

  const rejectPath =
    p.match(
      /^\/api\/admin\/payments\/([^/]+)\/reject$/
    );

  if (
    method === "POST" &&
    rejectPath
  ) {
    if (!admin(req, res)) {
      return;
    }

    const payment =
      db
        .prepare(`
          SELECT *
          FROM payment_requests
          WHERE id = ?
        `)
        .get(rejectPath[1]);

    if (!payment) {
      return send(res, 404, {
        error:
          "Payment not found."
      });
    }

    if (payment.status !== "pending") {
      return send(res, 400, {
        error:
          "Only pending payments can be rejected."
      });
    }

    const b = await parseJSON(req);

    const reason =
      clean(b.reason, 500) ||
      "Payment rejected.";

    const t = now();

    db.prepare(`
      UPDATE payment_requests
      SET
        status = 'rejected',
        reviewed_at = ?,
        reviewed_by = ?,
        rejection_reason = ?
      WHERE id = ?
    `).run(
      t,
      "admin",
      reason,
      payment.id
    );

    db.prepare(`
      INSERT INTO admin_actions
      (
        id,
        admin_action,
        payment_id,
        user_id,
        note,
        created_at
      )
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(
      id("adm_"),
      "reject_payment",
      payment.id,
      payment.user_id,
      reason,
      t
    );

    return send(res, 200, {
      ok: true,
      paymentId: payment.id,
      status: "rejected"
    });
  }

  /*
   * ADMIN — MONTHLY ACCOUNTING
   */

  if (
    method === "GET" &&
    p === "/api/admin/monthly"
  ) {
    if (!admin(req, res)) {
      return;
    }

    const month =
      new URL(
        req.url,
        `http://${req.headers.host || "x"}`
      )
        .searchParams
        .get("month") ||
      now().slice(0, 7);

    const rows =
      db
        .prepare(`
          SELECT
            p.creator_id,
            u.name,
            u.handle,
            COUNT(*) AS sales,
            ROUND(SUM(p.amount), 2) AS gross,
            ROUND(
              SUM(p.creator_share),
              2
            ) AS creator_share,
            ROUND(
              SUM(p.platform_share),
              2
            ) AS platform_share
          FROM purchases p
          JOIN users u
            ON u.id = p.creator_id
          WHERE p.status = 'completed'
            AND substr(
              p.created_at,
              1,
              7
            ) = ?
          GROUP BY p.creator_id
          ORDER BY gross DESC
        `)
        .all(month);

    const totals =
      db
        .prepare(`
          SELECT
            COUNT(*) AS sales,
            COALESCE(
              SUM(amount),
              0
            ) AS gross,
            COALESCE(
              SUM(creator_share),
              0
            ) AS creators,
            COALESCE(
              SUM(platform_share),
              0
            ) AS platform
          FROM purchases
          WHERE status = 'completed'
            AND substr(
              created_at,
              1,
              7
            ) = ?
        `)
        .get(month);

    return send(res, 200, {
      month,

      totals: {
        sales: totals.sales,
        gross: round2(
          totals.gross
        ),
        creators: round2(
          totals.creators
        ),
        platform: round2(
          totals.platform
        )
      },

      creators:
        rows.map(x => ({
          ...x,
          gross: round2(x.gross),
          creator_share:
            round2(x.creator_share),
          platform_share:
            round2(x.platform_share)
        }))
    });
  }

  send(res, 404, {
    error: "API route not found."
  });
}

const server =
  http.createServer(
    async (req, res) => {

      try {

        const url =
          new URL(
            req.url,
            `http://${req.headers.host || "localhost"}`
          );

        /*
         * CORS preflight
         */

        if (req.method === "OPTIONS") {

          res.writeHead(204, {
            "Access-Control-Allow-Origin":
              process.env.JEST_CORS_ORIGIN || "*",

            "Access-Control-Allow-Headers":
              "Content-Type,Authorization,X-Admin-Key",

            "Access-Control-Allow-Methods":
              "GET,POST,OPTIONS"
          });

          return res.end();
        }

        res.setHeader(
          "Access-Control-Allow-Origin",
          process.env.JEST_CORS_ORIGIN || "*"
        );

        res.setHeader(
          "Access-Control-Allow-Headers",
          "Content-Type,Authorization,X-Admin-Key"
        );

        res.setHeader(
          "Access-Control-Allow-Methods",
          "GET,POST,OPTIONS"
        );

        /*
         * API
         */

        if (
          url.pathname.startsWith("/api/")
        ) {
          return await api(
            req,
            res,
            url
          );
        }

        /*
         * Frontend
         */

        if (
          req.method === "GET" &&
          (
            url.pathname === "/" ||
            url.pathname === "/index.html"
          )
        ) {
          return serveIndex(res);
        }

        send(res, 404, {
          error: "Not found."
        });

      } catch (e) {

        console.error(e);

        send(
          res,
          e.status || 500,
          {
            error:
              e.status
                ? e.message
                : "Internal server error."
          }
        );
      }
    }
  );

server.listen(
  PORT,
  HOST,
  () => {
    console.log(
      `JEST running on http://${HOST}:${PORT}`
    );
  }
);

process.on(
  "SIGINT",
  () => {
    try {
      db.close();
    } finally {
      process.exit(0);
    }
  }
);

process.on(
  "SIGTERM",
  () => {
    try {
      db.close();
    } finally {
      process.exit(0);
    }
  }
);/**
 * JEST — minimal production-oriented backend
 * Node.js 22.5+ (uses the built-in node:sqlite module)
 *
 * Files:
 *   index.html
 *   server.js
 *   data.db
 *
 * Environment variables:
 *   PORT=3000
 *   JEST_ADMIN_KEY=change-this-to-a-long-random-secret
 *   JEST_CORS_ORIGIN=*              (or your exact frontend origin)
 *
 * Public receiving wallet (USDT / BSC):
 *   0xafa01fC139C8D83BB023B19B6E50D780C13af322
 *
 * IMPORTANT:
 * - This application NEVER needs a private key to receive USDT.
 * - Payments are manually approved by the administrator.
 * - A submitted transaction hash NEVER credits a wallet by itself.
 */

const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const DB_FILE = path.join(__dirname, "data.db");
const INDEX_FILE = path.join(__dirname, "index.html");

const CONFIG = Object.freeze({
  membershipFee: 10,
  minTopup: 10,
  publishFee: 1,
  useFee: 1,
  creatorShare: 0.50,
  chain: "BSC",
  asset: "USDT",
  receiveAddress: "0xafa01fC139C8D83BB023B19B6E50D780C13af322",
  sessionDays: 30,
  maxBodyBytes: 100 * 1024
});

if (!process.env.JEST_ADMIN_KEY) {
  console.warn(
    "WARNING: JEST_ADMIN_KEY is not set. Admin actions will be unavailable."
  );
}

const db = new DatabaseSync(DB_FILE);

db.exec(`
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
`);

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  handle TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  bio TEXT NOT NULL DEFAULT '',
  balance REAL NOT NULL DEFAULT 0 CHECK(balance >= 0),
  membership_paid INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS posts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  text TEXT NOT NULL,
  publish_fee REAL NOT NULL DEFAULT 1,
  shares INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS likes (
  post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY(post_id, user_id)
);

CREATE TABLE IF NOT EXISTS follows (
  follower_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  following_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY(follower_id, following_id)
);

CREATE TABLE IF NOT EXISTS purchases (
  id TEXT PRIMARY KEY,
  post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  buyer_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  creator_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  amount REAL NOT NULL DEFAULT 1,
  creator_share REAL NOT NULL DEFAULT 0.5,
  platform_share REAL NOT NULL DEFAULT 0.5,
  status TEXT NOT NULL
    CHECK(status IN ('completed','refunded','cancelled')),
  created_at TEXT NOT NULL,
  UNIQUE(post_id, buyer_id)
);

CREATE TABLE IF NOT EXISTS payment_requests (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL
    CHECK(kind IN ('membership','topup')),
  amount REAL NOT NULL,
  asset TEXT NOT NULL DEFAULT 'USDT',
  chain TEXT NOT NULL DEFAULT 'BSC',
  receive_address TEXT NOT NULL,
  tx_hash TEXT UNIQUE,
  status TEXT NOT NULL
    CHECK(status IN (
      'awaiting_payment',
      'pending',
      'confirmed',
      'rejected'
    )),
  created_at TEXT NOT NULL,
  submitted_at TEXT,
  reviewed_at TEXT,
  reviewed_by TEXT,
  rejection_reason TEXT
);

CREATE TABLE IF NOT EXISTS admin_actions (
  id TEXT PRIMARY KEY,
  admin_action TEXT NOT NULL,
  payment_id TEXT,
  user_id TEXT,
  note TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_posts_created
ON posts(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_posts_user
ON posts(user_id);

CREATE INDEX IF NOT EXISTS idx_purchases_post
ON purchases(post_id);

CREATE INDEX IF NOT EXISTS idx_purchases_creator
ON purchases(creator_id);

CREATE INDEX IF NOT EXISTS idx_payment_status
ON payment_requests(status);

CREATE INDEX IF NOT EXISTS idx_payment_user
ON payment_requests(user_id);
`);

function id(prefix = "") {
  return prefix + crypto.randomBytes(10).toString("hex");
}

function now() {
  return new Date().toISOString();
}

function round2(n) {
  return Math.round((Number(n) + Number.EPSILON) * 100) / 100;
}

function clean(v, max = 5000) {
  return String(v ?? "").trim().slice(0, max);
}

function normalizeHandle(v) {
  return clean(v, 30)
    .replace(/^@/, "")
    .toLowerCase()
    .replace(/[^a-z0-9_]/g, "");
}

function normalizeEmail(v) {
  return clean(v, 190).toLowerCase();
}

function passwordHash(
  password,
  salt = crypto.randomBytes(16).toString("hex")
) {
  return {
    salt,
    hash: crypto
      .scryptSync(String(password), salt, 64)
      .toString("hex")
  };
}

function passwordOK(password, salt, expected) {
  const got = crypto.scryptSync(String(password), salt, 64);
  const exp = Buffer.from(expected, "hex");

  return (
    got.length === exp.length &&
    crypto.timingSafeEqual(got, exp)
  );
}

function newToken() {
  return crypto.randomBytes(32).toString("hex");
}

function userRow(idOrHandle) {
  return db
    .prepare(`
      SELECT *
      FROM users
      WHERE id = ? OR handle = ?
      LIMIT 1
    `)
    .get(
      idOrHandle,
      String(idOrHandle).replace(/^@/, "")
    );
}

function publicUser(u) {
  return {
    id: u.id,
    name: u.name,
    handle: "@" + u.handle,
    bio: u.bio,
    createdAt: u.created_at
  };
}

function walletOf(userId) {
  const u = db
    .prepare(`SELECT balance FROM users WHERE id = ?`)
    .get(userId);

  const credited = db
    .prepare(`
      SELECT COALESCE(SUM(amount), 0) AS n
      FROM payment_requests
      WHERE user_id = ?
        AND status = 'confirmed'
        AND kind = 'topup'
    `)
    .get(userId).n;

  const spent = db
    .prepare(`
      SELECT COALESCE(SUM(amount), 0) AS n
      FROM purchases
      WHERE buyer_id = ?
        AND status = 'completed'
    `)
    .get(userId).n;

  const publishing = db
    .prepare(`
      SELECT COALESCE(SUM(publish_fee), 0) AS n
      FROM posts
      WHERE user_id = ?
    `)
    .get(userId).n;

  const creator = db
    .prepare(`
      SELECT COALESCE(SUM(creator_share), 0) AS n
      FROM purchases
      WHERE creator_id = ?
        AND status = 'completed'
    `)
    .get(userId).n;

  const creatorGross = db
    .prepare(`
      SELECT COALESCE(SUM(amount), 0) AS n
      FROM purchases
      WHERE creator_id = ?
        AND status = 'completed'
    `)
    .get(userId).n;

  return {
    balance: round2(u?.balance || 0),
    confirmedDeposits: round2(credited),
    spentOnJokes: round2(spent),
    publishingSpent: round2(publishing),
    creatorGross: round2(creatorGross),
    creatorShare: round2(creator)
  };
}

function publicPost(p, viewerId = null) {
  const author = db
    .prepare(`SELECT * FROM users WHERE id = ?`)
    .get(p.user_id);

  const likes = db
    .prepare(`
      SELECT COUNT(*) AS n
      FROM likes
      WHERE post_id = ?
    `)
    .get(p.id).n;

  const buyers = db
    .prepare(`
      SELECT COUNT(*) AS n
      FROM purchases
      WHERE post_id = ?
        AND status = 'completed'
    `)
    .get(p.id).n;

  const liked = viewerId
    ? !!db
        .prepare(`
          SELECT 1
          FROM likes
          WHERE post_id = ?
            AND user_id = ?
          LIMIT 1
        `)
        .get(p.id, viewerId)
    : false;

  const purchased = viewerId
    ? !!db
        .prepare(`
          SELECT 1
          FROM purchases
          WHERE post_id = ?
            AND buyer_id = ?
            AND status = 'completed'
        `)
        .get(p.id, viewerId)
    : false;

  return {
    id: p.id,
    author: author ? publicUser(author) : null,
    text: p.text,
    createdAt: p.created_at,
    likes,
    liked,
    shares: p.shares,
    buyers,
    purchasedByMe: purchased,
    price: CONFIG.useFee
  };
}

function sessionUser(req) {
  const h = req.headers.authorization || "";

  if (!h.startsWith("Bearer ")) {
    return null;
  }

  const token = h.slice(7);

  const s = db
    .prepare(`SELECT * FROM sessions WHERE token = ?`)
    .get(token);

  if (!s || new Date(s.expires_at) <= new Date()) {
    return null;
  }

  return (
    db
      .prepare(`SELECT * FROM users WHERE id = ?`)
      .get(s.user_id) || null
  );
}

function auth(req, res) {
  const u = sessionUser(req);

  if (!u) {
    send(res, 401, {
      error: "Authentication required."
    });

    return null;
  }

  return u;
}

function admin(req, res) {
  const key = req.headers["x-admin-key"];

  if (
    !process.env.JEST_ADMIN_KEY ||
    key !== process.env.JEST_ADMIN_KEY
  ) {
    send(res, 403, {
      error: "Admin access denied."
    });

    return false;
  }

  return true;
}

function parseJSON(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    let size = 0;

    req.on("data", chunk => {
      size += chunk.length;

      if (size > CONFIG.maxBodyBytes) {
        reject(
          Object.assign(
            new Error("Request too large."),
            { status: 413 }
          )
        );

        req.destroy();
        return;
      }

      raw += chunk;
    });

    req.on("end", () => {
      if (!raw) {
        return resolve({});
      }

      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(
          Object.assign(
            new Error("Invalid JSON."),
            { status: 400 }
          )
        );
      }
    });

    req.on("error", reject);
  });
}

function send(res, status, data) {
  const body = JSON.stringify(data);

  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store"
  });

  res.end(body);
}

function serveIndex(res) {
  if (!fs.existsSync(INDEX_FILE)) {
    return send(res, 404, {
      error: "index.html not found."
    });
  }

  const body = fs.readFileSync(INDEX_FILE);

  res.writeHead(200, {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Length": body.length
  });

  res.end(body);
}

function okOrNotFound(value, res) {
  if (value) {
    return value;
  }

  send(res, 404, {
    error: "Not found."
  });

  return null;
}

async function api(req, res, url) {
  const p = url.pathname;
  const method = req.method;

  /*
   * HEALTH
   */

  if (
    method === "GET" &&
    p === "/api/health"
  ) {
    return send(res, 200, {
      ok: true,
      service: "JEST",
      time: now(),
      database: "sqlite",
      chain: CONFIG.chain,
      asset: CONFIG.asset
    });
  }

  /*
   * PUBLIC CONFIG
   */

  if (
    method === "GET" &&
    p === "/api/config"
  ) {
    return send(res, 200, {
      membershipFee: CONFIG.membershipFee,
      minTopup: CONFIG.minTopup,
      publishFee: CONFIG.publishFee,
      useFee: CONFIG.useFee,
      creatorShare: CONFIG.creatorShare,
      chain: CONFIG.chain,
      asset: CONFIG.asset,
      receiveAddress: CONFIG.receiveAddress
    });
  }

  /*
   * REGISTER
   */

  if (
    method === "POST" &&
    p === "/api/auth/register"
  ) {
    const b = await parseJSON(req);

    const name = clean(b.name, 80);
    const h = normalizeHandle(b.handle);
    const e = normalizeEmail(b.email);
    const pw = String(b.password || "");

    if (
      name.length < 1 ||
      h.length < 3 ||
      !e.includes("@") ||
      pw.length < 8
    ) {
      return send(res, 400, {
        error:
          "Name, handle, valid email and password (8+ characters) are required."
      });
    }

    if (
      db
        .prepare(`
          SELECT 1
          FROM users
          WHERE email = ? OR handle = ?
          LIMIT 1
        `)
        .get(e, h)
    ) {
      return send(res, 409, {
        error: "Email or handle already exists."
      });
    }

    const ph = passwordHash(pw);
    const uid = id("usr_");
    const created = now();

    db.prepare(`
      INSERT INTO users
      (
        id,
        name,
        handle,
        email,
        password_hash,
        password_salt,
        created_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(
      uid,
      name,
      h,
      e,
      ph.hash,
      ph.salt,
      created
    );

    const u = db
      .prepare(`SELECT * FROM users WHERE id = ?`)
      .get(uid);

    /*
     * Every new account gets a $10 membership
     * payment request.
     */

    const requestId = id("pay_");

    db.prepare(`
      INSERT INTO payment_requests
      (
        id,
        user_id,
        kind,
        amount,
        asset,
        chain,
        receive_address,
        status,
        created_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      requestId,
      uid,
      "membership",
      CONFIG.membershipFee,
      CONFIG.asset,
      CONFIG.chain,
      CONFIG.receiveAddress,
      "awaiting_payment",
      created
    );

    return send(res, 201, {
      user: publicUser(u),

      membershipPayment: {
        id: requestId,
        amount: CONFIG.membershipFee,
        asset: CONFIG.asset,
        chain: CONFIG.chain,
        receiveAddress: CONFIG.receiveAddress,
        status: "awaiting_payment"
      }
    });
  }

  /*
   * LOGIN
   */

  if (
    method === "POST" &&
    p === "/api/auth/login"
  ) {
    const b = await parseJSON(req);

    const login = normalizeEmail(b.login);

    const u = db
      .prepare(`
        SELECT *
        FROM users
        WHERE email = ? OR handle = ?
        LIMIT 1
      `)
      .get(
        login,
        login.replace(/^@/, "")
      );

    if (
      !u ||
      !passwordOK(
        String(b.password || ""),
        u.password_salt,
        u.password_hash
      )
    ) {
      return send(res, 401, {
        error: "Invalid login."
      });
    }

    const t = newToken();
    const created = now();

    const exp = new Date(
      Date.now() +
      CONFIG.sessionDays * 86400000
    ).toISOString();

    db.prepare(`
      INSERT INTO sessions
      (
        token,
        user_id,
        created_at,
        expires_at
      )
      VALUES (?, ?, ?, ?)
    `).run(
      t,
      u.id,
      created,
      exp
    );

    return send(res, 200, {
      token: t,
      user: publicUser(u),
      wallet: walletOf(u.id),
      membershipPaid: !!u.membership_paid
    });
  }

  /*
   * LOGOUT
   */

  if (
    method === "POST" &&
    p === "/api/auth/logout"
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    const t =
      req.headers.authorization.slice(7);

    db
      .prepare(`DELETE FROM sessions WHERE token = ?`)
      .run(t);

    return send(res, 200, {
      ok: true
    });
  }

  /*
   * CURRENT USER
   */

  if (
    method === "GET" &&
    p === "/api/me"
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    return send(res, 200, {
      user: publicUser(u),
      wallet: walletOf(u.id),
      membershipPaid: !!u.membership_paid
    });
  }

  /*
   * FEED
   */

  if (
    method === "GET" &&
    p === "/api/feed"
  ) {
    const u = sessionUser(req);

    const rows = db
      .prepare(`
        SELECT *
        FROM posts
        ORDER BY created_at DESC
        LIMIT 100
      `)
      .all();

    return send(res, 200, {
      posts: rows.map(x =>
        publicPost(x, u?.id)
      )
    });
  }

  /*
   * EXPLORE
   */

  if (
    method === "GET" &&
    p === "/api/explore"
  ) {
    const u = sessionUser(req);

    const rows = db
      .prepare(`
        SELECT
          p.*,
          (
            SELECT COUNT(*)
            FROM likes l
            WHERE l.post_id = p.id
          ) AS like_count,
          (
            (
              SELECT COUNT(*)
              FROM likes l
              WHERE l.post_id = p.id
            ) + p.shares
          ) AS score
        FROM posts p
        ORDER BY score DESC, p.created_at DESC
        LIMIT 100
      `)
      .all();

    return send(res, 200, {
      posts: rows.map(x =>
        publicPost(x, u?.id)
      )
    });
  }

  /*
   * USER PROFILE
   */

  const userPath =
    p.match(/^\/api\/users\/([^/]+)$/);

  if (
    method === "GET" &&
    userPath
  ) {
    const u =
      okOrNotFound(
        userRow(userPath[1]),
        res
      );

    if (!u) {
      return;
    }

    const viewer = sessionUser(req);

    const posts = db
      .prepare(`
        SELECT *
        FROM posts
        WHERE user_id = ?
        ORDER BY created_at DESC
      `)
      .all(u.id);

    return send(res, 200, {
      user: publicUser(u),

      followers:
        db
          .prepare(`
            SELECT COUNT(*) AS n
            FROM follows
            WHERE following_id = ?
          `)
          .get(u.id).n,

      following:
        db
          .prepare(`
            SELECT COUNT(*) AS n
            FROM follows
            WHERE follower_id = ?
          `)
          .get(u.id).n,

      followedByViewer:
        viewer
          ? !!db
              .prepare(`
                SELECT 1
                FROM follows
                WHERE follower_id = ?
                  AND following_id = ?
              `)
              .get(viewer.id, u.id)
          : false,

      posts: posts.map(x =>
        publicPost(x, viewer?.id)
      )
    });
  }

  /*
   * CREATE POST / JOKE
   */

  if (
    method === "POST" &&
    p === "/api/posts"
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    if (!u.membership_paid) {
      return send(res, 403, {
        error:
          "Membership has not been confirmed yet."
      });
    }

    if (u.balance < CONFIG.publishFee) {
      return send(res, 402, {
        error:
          "Insufficient wallet balance. Add at least $10, then use $1 to publish."
      });
    }

    const b = await parseJSON(req);

    const text = clean(
      b.text,
      10000
    );

    if (!text) {
      return send(res, 400, {
        error: "Text is required."
      });
    }

    const postId = id("j_");
    const t = now();

    const tx = db.transaction(() => {
      db.prepare(`
        UPDATE users
        SET balance = ROUND(balance - ?, 2)
        WHERE id = ?
          AND balance >= ?
      `).run(
        CONFIG.publishFee,
        u.id,
        CONFIG.publishFee
      );

      db.prepare(`
        INSERT INTO posts
        (
          id,
          user_id,
          text,
          publish_fee,
          created_at
        )
        VALUES (?, ?, ?, ?, ?)
      `).run(
        postId,
        u.id,
        text,
        CONFIG.publishFee,
        t
      );
    });

    tx();

    const post = db
      .prepare(`SELECT * FROM posts WHERE id = ?`)
      .get(postId);

    return send(res, 201, {
      post: publicPost(post, u.id),
      wallet: walletOf(u.id)
    });
  }

  /*
   * SINGLE POST
   */

  const postPath =
    p.match(/^\/api\/posts\/([^/]+)$/);

  if (
    method === "GET" &&
    postPath
  ) {
    const post =
      okOrNotFound(
        db
          .prepare(`SELECT * FROM posts WHERE id = ?`)
          .get(postPath[1]),
        res
      );

    if (!post) {
      return;
    }

    const viewer = sessionUser(req);

    const buyers = db
      .prepare(`
        SELECT u.*
        FROM purchases x
        JOIN users u
          ON u.id = x.buyer_id
        WHERE x.post_id = ?
          AND x.status = 'completed'
        ORDER BY x.created_at DESC
      `)
      .all(post.id)
      .map(publicUser);

    return send(res, 200, {
      post: publicPost(
        post,
        viewer?.id
      ),
      buyers
    });
  }

  /*
   * LIKE
   */

  const likePath =
    p.match(/^\/api\/posts\/([^/]+)\/like$/);

  if (
    method === "POST" &&
    likePath
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    if (
      !db
        .prepare(`SELECT 1 FROM posts WHERE id = ?`)
        .get(likePath[1])
    ) {
      return send(res, 404, {
        error: "Post not found."
      });
    }

    const exists =
      db
        .prepare(`
          SELECT 1
          FROM likes
          WHERE post_id = ?
            AND user_id = ?
        `)
        .get(
          likePath[1],
          u.id
        );

    if (exists) {
      db.prepare(`
        DELETE FROM likes
        WHERE post_id = ?
          AND user_id = ?
      `).run(
        likePath[1],
        u.id
      );
    } else {
      db.prepare(`
        INSERT INTO likes
        (
          post_id,
          user_id,
          created_at
        )
        VALUES (?, ?, ?)
      `).run(
        likePath[1],
        u.id,
        now()
      );
    }

    const n =
      db
        .prepare(`
          SELECT COUNT(*) AS n
          FROM likes
          WHERE post_id = ?
        `)
        .get(likePath[1]).n;

    return send(res, 200, {
      liked: !exists,
      likes: n
    });
  }

  /*
   * SHARE
   */

  const sharePath =
    p.match(/^\/api\/posts\/([^/]+)\/share$/);

  if (
    method === "POST" &&
    sharePath
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    const post =
      okOrNotFound(
        db
          .prepare(`SELECT * FROM posts WHERE id = ?`)
          .get(sharePath[1]),
        res
      );

    if (!post) {
      return;
    }

    db
      .prepare(`
        UPDATE posts
        SET shares = shares + 1
        WHERE id = ?
      `)
      .run(post.id);

    return send(res, 200, {
      shares: post.shares + 1
    });
  }

  /*
   * BUY / USE JOKE
   */

  const buyPath =
    p.match(/^\/api\/posts\/([^/]+)\/buy$/);

  if (
    method === "POST" &&
    buyPath
  ) {
    const buyer = auth(req, res);

    if (!buyer) {
      return;
    }

    const post =
      okOrNotFound(
        db
          .prepare(`SELECT * FROM posts WHERE id = ?`)
          .get(buyPath[1]),
        res
      );

    if (!post) {
      return;
    }

    if (post.user_id === buyer.id) {
      return send(res, 400, {
        error:
          "You cannot buy your own joke."
      });
    }

    if (
      db
        .prepare(`
          SELECT 1
          FROM purchases
          WHERE post_id = ?
            AND buyer_id = ?
            AND status = 'completed'
        `)
        .get(
          post.id,
          buyer.id
        )
    ) {
      return send(res, 409, {
        error:
          "You already purchased this joke."
      });
    }

    if (buyer.balance < CONFIG.useFee) {
      return send(res, 402, {
        error:
          "Insufficient wallet balance."
      });
    }

    const purchaseId = id("buy_");
    const creatorShare =
      round2(
        CONFIG.useFee *
        CONFIG.creatorShare
      );

    const platformShare =
      round2(
        CONFIG.useFee -
        creatorShare
      );

    const t = now();

    const tx = db.transaction(() => {
      db.prepare(`
        UPDATE users
        SET balance = ROUND(balance - ?, 2)
        WHERE id = ?
          AND balance >= ?
      `).run(
        CONFIG.useFee,
        buyer.id,
        CONFIG.useFee
      );

      db.prepare(`
        INSERT INTO purchases
        (
          id,
          post_id,
          buyer_id,
          creator_id,
          amount,
          creator_share,
          platform_share,
          status,
          created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        purchaseId,
        post.id,
        buyer.id,
        post.user_id,
        CONFIG.useFee,
        creatorShare,
        platformShare,
        "completed",
        t
      );
    });

    tx();

    return send(res, 201, {
      purchaseId,
      amount: CONFIG.useFee,
      creatorShare,
      platformShare,
      wallet: walletOf(buyer.id)
    });
  }

  /*
   * BUYERS OF A JOKE
   */

  const buyersPath =
    p.match(/^\/api\/posts\/([^/]+)\/buyers$/);

  if (
    method === "GET" &&
    buyersPath
  ) {
    if (
      !db
        .prepare(`SELECT 1 FROM posts WHERE id = ?`)
        .get(buyersPath[1])
    ) {
      return send(res, 404, {
        error: "Post not found."
      });
    }

    const buyers =
      db
        .prepare(`
          SELECT u.*
          FROM purchases x
          JOIN users u
            ON u.id = x.buyer_id
          WHERE x.post_id = ?
            AND x.status = 'completed'
          ORDER BY x.created_at DESC
        `)
        .all(buyersPath[1])
        .map(publicUser);

    return send(res, 200, {
      buyers
    });
  }

  /*
   * FOLLOW / UNFOLLOW
   */

  const followPath =
    p.match(/^\/api\/users\/([^/]+)\/follow$/);

  if (
    method === "POST" &&
    followPath
  ) {
    const me = auth(req, res);

    if (!me) {
      return;
    }

    const target =
      okOrNotFound(
        userRow(followPath[1]),
        res
      );

    if (!target) {
      return;
    }

    if (target.id === me.id) {
      return send(res, 400, {
        error:
          "You cannot follow yourself."
      });
    }

    const exists =
      db
        .prepare(`
          SELECT 1
          FROM follows
          WHERE follower_id = ?
            AND following_id = ?
        `)
        .get(
          me.id,
          target.id
        );

    if (exists) {
      db.prepare(`
        DELETE FROM follows
        WHERE follower_id = ?
          AND following_id = ?
      `).run(
        me.id,
        target.id
      );
    } else {
      db.prepare(`
        INSERT INTO follows
        (
          follower_id,
          following_id,
          created_at
        )
        VALUES (?, ?, ?)
      `).run(
        me.id,
        target.id,
        now()
      );
    }

    return send(res, 200, {
      following: !exists
    });
  }

  /*
   * WALLET
   */

  if (
    method === "GET" &&
    p === "/api/wallet"
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    return send(
      res,
      200,
      walletOf(u.id)
    );
  }

  /*
   * CREATE TOP-UP REQUEST
   */

  if (
    method === "POST" &&
    p === "/api/wallet/topup-intent"
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    const b = await parseJSON(req);

    const amount =
      round2(Number(b.amount));

    if (
      !Number.isFinite(amount) ||
      amount < CONFIG.minTopup
    ) {
      return send(res, 400, {
        error:
          `Minimum top-up is $${CONFIG.minTopup}.`
      });
    }

    const paymentId = id("pay_");
    const t = now();

    db.prepare(`
      INSERT INTO payment_requests
      (
        id,
        user_id,
        kind,
        amount,
        asset,
        chain,
        receive_address,
        status,
        created_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      paymentId,
      u.id,
      "topup",
      amount,
      CONFIG.asset,
      CONFIG.chain,
      CONFIG.receiveAddress,
      "awaiting_payment",
      t
    );

    return send(res, 201, {
      payment: {
        id: paymentId,
        amount,
        asset: CONFIG.asset,
        chain: CONFIG.chain,
        receiveAddress:
          CONFIG.receiveAddress,
        status:
          "awaiting_payment"
      }
    });
  }

  /*
   * SUBMIT TRANSACTION HASH
   *
   * IMPORTANT:
   * This ONLY changes the payment to "pending".
   * It NEVER adds money to the user's balance.
   */

  if (
    method === "POST" &&
    p === "/api/wallet/submit-tx"
  ) {
    const u = auth(req, res);

    if (!u) {
      return;
    }

    const b = await parseJSON(req);

    const txHash =
      clean(b.txHash, 100);

    if (
      !/^0x[a-fA-F0-9]{64}$/.test(
        txHash
      )
    ) {
      return send(res, 400, {
        error:
          "Invalid BSC transaction hash."
      });
    }

    const payment =
      db
        .prepare(`
          SELECT *
          FROM payment_requests
          WHERE id = ?
            AND user_id = ?
        `)
        .get(
          b.paymentId,
          u.id
        );

    if (!payment) {
      return send(res, 404, {
        error:
          "Payment request not found."
      });
    }

    if (payment.status === "confirmed") {
      return send(res, 409, {
        error:
          "Payment is already confirmed."
      });
    }

    if (
      db
        .prepare(`
          SELECT 1
          FROM payment_requests
          WHERE tx_hash = ?
        `)
        .get(txHash)
    ) {
      return send(res, 409, {
        error:
          "This transaction hash has already been submitted."
      });
    }

    db.prepare(`
      UPDATE payment_requests
      SET
        tx_hash = ?,
        status = 'pending',
        submitted_at = ?
      WHERE id = ?
    `).run(
      txHash,
      now(),
      payment.id
    );

    return send(res, 202, {
      ok: true,
      status: "pending",
      message:
        "Payment is waiting for manual confirmation."
    });
  }

  /*
   * ADMIN — PENDING PAYMENTS
   */

  if (
    method === "GET" &&
    p === "/api/admin/payments"
  ) {
    if (!admin(req, res)) {
      return;
    }

    const rows =
      db
        .prepare(`
          SELECT
            p.*,
            u.name,
            u.handle,
            u.email
          FROM payment_requests p
          JOIN users u
            ON u.id = p.user_id
          WHERE p.status = 'pending'
          ORDER BY p.submitted_at ASC
        `)
        .all();

    return send(res, 200, {
      payments:
        rows.map(x => ({
          id: x.id,
          userId: x.user_id,
          name: x.name,
          handle: "@" + x.handle,
          email: x.email,
          kind: x.kind,
          amount: x.amount,
          asset: x.asset,
          chain: x.chain,
          receiveAddress:
            x.receive_address,
          txHash: x.tx_hash,
          status: x.status,
          submittedAt:
            x.submitted_at
        }))
    });
  }

  /*
   * ADMIN — CONFIRM PAYMENT
   *
   * For:
   *   membership -> membership_paid = 1
   *   topup      -> balance += amount
   *
   * Exactly once.
   */

  const confirmPath =
    p.match(
      /^\/api\/admin\/payments\/([^/]+)\/confirm$/
    );

  if (
    method === "POST" &&
    confirmPath
  ) {
    if (!admin(req, res)) {
      return;
    }

    const payment =
      db
        .prepare(`
          SELECT *
          FROM payment_requests
          WHERE id = ?
        `)
        .get(confirmPath[1]);

    if (!payment) {
      return send(res, 404, {
        error:
          "Payment not found."
      });
    }

    if (payment.status === "confirmed") {
      return send(res, 409, {
        error:
          "Payment already confirmed."
      });
    }

    if (payment.status !== "pending") {
      return send(res, 400, {
        error:
          "Only pending payments can be confirmed."
      });
    }

    const user =
      db
        .prepare(`
          SELECT *
          FROM users
          WHERE id = ?
        `)
        .get(payment.user_id);

    const t = now();

    const tx = db.transaction(() => {

      if (payment.kind === "membership") {

        db.prepare(`
          UPDATE users
          SET membership_paid = 1
          WHERE id = ?
        `).run(user.id);

      } else {

        db.prepare(`
          UPDATE users
          SET balance =
            ROUND(balance + ?, 2)
          WHERE id = ?
        `).run(
          payment.amount,
          user.id
        );
      }

      db.prepare(`
        UPDATE payment_requests
        SET
          status = 'confirmed',
          reviewed_at = ?,
          reviewed_by = ?
        WHERE id = ?
      `).run(
        t,
        "admin",
        payment.id
      );

      db.prepare(`
        INSERT INTO admin_actions
        (
          id,
          admin_action,
          payment_id,
          user_id,
          note,
          created_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(
        id("adm_"),
        "confirm_payment",
        payment.id,
        user.id,
        "Manual payment confirmation",
        t
      );
    });

    tx();

    return send(res, 200, {
      ok: true,
      paymentId: payment.id,
      user: publicUser(user),
      wallet: walletOf(user.id)
    });
  }

  /*
   * ADMIN — REJECT PAYMENT
   */

  const rejectPath =
    p.match(
      /^\/api\/admin\/payments\/([^/]+)\/reject$/
    );

  if (
    method === "POST" &&
    rejectPath
  ) {
    if (!admin(req, res)) {
      return;
    }

    const payment =
      db
        .prepare(`
          SELECT *
          FROM payment_requests
          WHERE id = ?
        `)
        .get(rejectPath[1]);

    if (!payment) {
      return send(res, 404, {
        error:
          "Payment not found."
      });
    }

    if (payment.status !== "pending") {
      return send(res, 400, {
        error:
          "Only pending payments can be rejected."
      });
    }

    const b = await parseJSON(req);

    const reason =
      clean(b.reason, 500) ||
      "Payment rejected.";

    const t = now();

    db.prepare(`
      UPDATE payment_requests
      SET
        status = 'rejected',
        reviewed_at = ?,
        reviewed_by = ?,
        rejection_reason = ?
      WHERE id = ?
    `).run(
      t,
      "admin",
      reason,
      payment.id
    );

    db.prepare(`
      INSERT INTO admin_actions
      (
        id,
        admin_action,
        payment_id,
        user_id,
        note,
        created_at
      )
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(
      id("adm_"),
      "reject_payment",
      payment.id,
      payment.user_id,
      reason,
      t
    );

    return send(res, 200, {
      ok: true,
      paymentId: payment.id,
      status: "rejected"
    });
  }

  /*
   * ADMIN — MONTHLY ACCOUNTING
   */

  if (
    method === "GET" &&
    p === "/api/admin/monthly"
  ) {
    if (!admin(req, res)) {
      return;
    }

    const month =
      new URL(
        req.url,
        `http://${req.headers.host || "x"}`
      )
        .searchParams
        .get("month") ||
      now().slice(0, 7);

    const rows =
      db
        .prepare(`
          SELECT
            p.creator_id,
            u.name,
            u.handle,
            COUNT(*) AS sales,
            ROUND(SUM(p.amount), 2) AS gross,
            ROUND(
              SUM(p.creator_share),
              2
            ) AS creator_share,
            ROUND(
              SUM(p.platform_share),
              2
            ) AS platform_share
          FROM purchases p
          JOIN users u
            ON u.id = p.creator_id
          WHERE p.status = 'completed'
            AND substr(
              p.created_at,
              1,
              7
            ) = ?
          GROUP BY p.creator_id
          ORDER BY gross DESC
        `)
        .all(month);

    const totals =
      db
        .prepare(`
          SELECT
            COUNT(*) AS sales,
            COALESCE(
              SUM(amount),
              0
            ) AS gross,
            COALESCE(
              SUM(creator_share),
              0
            ) AS creators,
            COALESCE(
              SUM(platform_share),
              0
            ) AS platform
          FROM purchases
          WHERE status = 'completed'
            AND substr(
              created_at,
              1,
              7
            ) = ?
        `)
        .get(month);

    return send(res, 200, {
      month,

      totals: {
        sales: totals.sales,
        gross: round2(
          totals.gross
        ),
        creators: round2(
          totals.creators
        ),
        platform: round2(
          totals.platform
        )
      },

      creators:
        rows.map(x => ({
          ...x,
          gross: round2(x.gross),
          creator_share:
            round2(x.creator_share),
          platform_share:
            round2(x.platform_share)
        }))
    });
  }

  send(res, 404, {
    error: "API route not found."
  });
}

const server =
  http.createServer(
    async (req, res) => {

      try {

        const url =
          new URL(
            req.url,
            `http://${req.headers.host || "localhost"}`
          );

        /*
         * CORS preflight
         */

        if (req.method === "OPTIONS") {

          res.writeHead(204, {
            "Access-Control-Allow-Origin":
              process.env.JEST_CORS_ORIGIN || "*",

            "Access-Control-Allow-Headers":
              "Content-Type,Authorization,X-Admin-Key",

            "Access-Control-Allow-Methods":
              "GET,POST,OPTIONS"
          });

          return res.end();
        }

        res.setHeader(
          "Access-Control-Allow-Origin",
          process.env.JEST_CORS_ORIGIN || "*"
        );

        res.setHeader(
          "Access-Control-Allow-Headers",
          "Content-Type,Authorization,X-Admin-Key"
        );

        res.setHeader(
          "Access-Control-Allow-Methods",
          "GET,POST,OPTIONS"
        );

        /*
         * API
         */

        if (
          url.pathname.startsWith("/api/")
        ) {
          return await api(
            req,
            res,
            url
          );
        }

        /*
         * Frontend
         */

        if (
          req.method === "GET" &&
          (
            url.pathname === "/" ||
            url.pathname === "/index.html"
          )
        ) {
          return serveIndex(res);
        }

        send(res, 404, {
          error: "Not found."
        });

      } catch (e) {

        console.error(e);

        send(
          res,
          e.status || 500,
          {
            error:
              e.status
                ? e.message
                : "Internal server error."
          }
        );
      }
    }
  );

server.listen(
  PORT,
  HOST,
  () => {
    console.log(
      `JEST running on http://${HOST}:${PORT}`
    );
  }
);

process.on(
  "SIGINT",
  () => {
    try {
      db.close();
    } finally {
      process.exit(0);
    }
  }
);

process.on(
  "SIGTERM",
  () => {
    try {
      db.close();
    } finally {
      process.exit(0);
    }
  }
);