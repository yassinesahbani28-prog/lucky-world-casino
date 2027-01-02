
const encoder = new TextEncoder();
const ROLES = ["super_admin", "admin", "sub_admin", "player"];

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": "*",
      "access-control-allow-headers": "content-type, authorization",
      "access-control-allow-methods": "GET, POST, OPTIONS"
    }
  });
}

function id() {
  return crypto.randomUUID();
}

function b64u(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromB64u(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), c => c.charCodeAt(0));
}

async function hashPassword(password, salt = crypto.getRandomValues(new Uint8Array(16))) {
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
    key,
    256
  );

  return `${b64u(salt)}.${b64u(bits)}`;
}

async function verifyPassword(password, stored) {
  const [saltText, expected] = (stored || "").split(".");
  if (!saltText || !expected) return false;

  const actual = await hashPassword(password, fromB64u(saltText));
  return actual.split(".")[1] === expected;
}

async function sign(payload, secret) {
  const head = b64u(
    encoder.encode(JSON.stringify({ alg: "HS256", typ: "JWT" }))
  );
  const body = b64u(encoder.encode(JSON.stringify(payload)));
  const data = `${head}.${body}`;

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const sig = await crypto.subtle.sign(
    "HMAC", key, encoder.encode(data)
  );

  return `${data}.${b64u(sig)}`;
}

async function readToken(token, secret) {
  try {
    const [h, p, s] = token.split(".");
    if (!h || !p || !s) return null;

    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      fromB64u(s),
      encoder.encode(`${h}.${p}`)
    );

    if (!valid) return null;

    const payload = JSON.parse(
      new TextDecoder().decode(fromB64u(p))
    );

    if (payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

function bearer(req) {
  return (req.headers.get("authorization") || "")
    .replace(/^Bearer\s+/i, "");
}

async function auth(req, env) {
  if (!env.JWT_SECRET) return null;

  const payload = await readToken(bearer(req), env.JWT_SECRET);
  if (!payload) return null;

  const user = await env.DB.prepare(`
    SELECT id, username, role, parent_id, balance, status
    FROM users WHERE id=?
  `).bind(payload.sub).first();

  if (!user || user.status !== "active") return null;
  return user;
}

async function isInTree(db, actor, targetId) {
  if (actor.role === "super_admin") return true;

  let current = await db.prepare(
    "SELECT id,parent_id FROM users WHERE id=?"
  ).bind(targetId).first();

  for (let i = 0; current && i < 20; i++) {
    if (current.parent_id === actor.id) return true;
    if (!current.parent_id) return false;

    current = await db.prepare(
      "SELECT id,parent_id FROM users WHERE id=?"
    ).bind(current.parent_id).first();
  }

  return false;
}

async function handle(req, env) {
  if (req.method === "OPTIONS") return json({ ok: true });

  const url = new URL(req.url);
  const path = url.pathname;

  if (!path.startsWith("/api/")) {
    return env.ASSETS.fetch(req);
  }

  // HEALTH
  if (path === "/api/health") {
    try {
      const result = await env.DB.prepare(
        "SELECT COUNT(*) AS total FROM users"
      ).first();

      return json({
        ok: true,
        database: "connected",
        usersTable: "found",
        totalUsers: result.total
      });
    } catch (e) {
      console.error("Health error:", e?.stack || e);
      return json({ ok: false, database: "error" }, 500);
    }
  }

  // BOOTSTRAP
  if (path === "/api/bootstrap" && req.method === "POST") {
    if (!env.BOOTSTRAP_KEY || !env.JWT_SECRET) {
      return json({ error: "Server secrets are not configured." }, 500);
    }

    const body = await req.json();

    if (body.bootstrapKey !== env.BOOTSTRAP_KEY) {
      return json({ error: "Invalid bootstrap key." }, 403);
    }

    const exists = await env.DB.prepare(
      "SELECT id FROM users WHERE role='super_admin' LIMIT 1"
    ).first();

    if (exists) {
      return json({
        error: "The Super Admin has already been created."
      }, 409);
    }

    if (
      !/^[a-zA-Z0-9_.-]{3,24}$/.test(body.username || "") ||
      (body.password || "").length < 12
    ) {
      return json({
        error: "Use a 3–24 character username and a password of at least 12 characters."
      }, 400);
    }

    const userId = id();
    const passwordHash = await hashPassword(body.password);

    await env.DB.prepare(`
      INSERT INTO users
      (id,username,password_hash,role,parent_id,balance)
      VALUES (?,?,?,'super_admin',NULL,0)
    `).bind(userId, body.username, passwordHash).run();

    return json({
      ok: true,
      message: "Super Admin created. Sign in now."
    }, 201);
  }

  // LOGIN
  if (path === "/api/login" && req.method === "POST") {
    const body = await req.json();

    const user = await env.DB.prepare(
      "SELECT * FROM users WHERE username=? COLLATE NOCASE"
    ).bind(body.username || "").first();

    if (
      !user ||
      user.status !== "active" ||
      !(await verifyPassword(body.password || "", user.password_hash))
    ) {
      return json({ error: "Incorrect username or password." }, 401);
    }

    const token = await sign({
      sub: user.id,
      exp: Math.floor(Date.now() / 1000) + 60 * 60 * 8
    }, env.JWT_SECRET);

    return json({
      token,
      user: {
        id: user.id,
        username: user.username,
        role: user.role,
        balance: user.balance,
        balanceUnlimited: user.role === "super_admin"
      }
    });
  }

  const actor = await auth(req, env);
  if (!actor) {
    return json({ error: "Please sign in again." }, 401);
  }

  // CURRENT USER
  if (path === "/api/me" && req.method === "GET") {
    return json({
      id: actor.id,
      username: actor.username,
      role: actor.role,
      balance: actor.balance,
      balanceUnlimited: actor.role === "super_admin"
    });
  }

  // LIST USERS
  if (path === "/api/users" && req.method === "GET") {
    let rows;

    if (actor.role === "super_admin") {
      rows = await env.DB.prepare(`
        SELECT id,username,role,parent_id,balance,status,created_at
        FROM users
        ORDER BY created_at DESC
        LIMIT 500
      `).all();
    } else {
      rows = await env.DB.prepare(`
        WITH RECURSIVE team(id) AS (
          SELECT id FROM users WHERE parent_id=?
          UNION ALL
          SELECT u.id FROM users u
          JOIN team t ON u.parent_id=t.id
        )
        SELECT id,username,role,parent_id,balance,status,created_at
        FROM users
        WHERE id IN (SELECT id FROM team)
        ORDER BY created_at DESC
        LIMIT 500
      `).bind(actor.id).all();
    }

    return json(rows.results || []);
  }

  // CREATE USERS
  if (path === "/api/users" && req.method === "POST") {
    const body = await req.json();
    const role = body.role;

    const allowed =
      actor.role === "super_admin"
        ? ["admin", "sub_admin", "player"]
        : actor.role === "admin"
        ? ["sub_admin", "player"]
        : actor.role === "sub_admin"
        ? ["player"]
        : [];

    if (!allowed.includes(role)) {
      return json({
        error: "You do not have permission to create this role."
      }, 403);
    }

    if (
      !/^[a-zA-Z0-9_.-]{3,24}$/.test(body.username || "") ||
      (body.password || "").length < 12
    ) {
      return json({
        error: "Username must be 3–24 characters; password must be at least 12 characters."
      }, 400);
    }

    try {
      const userId = id();
      const passwordHash = await hashPassword(body.password);

      await env.DB.prepare(`
        INSERT INTO users
        (id,username,password_hash,role,parent_id,balance)
        VALUES (?,?,?,?,?,0)
      `).bind(
        userId,
        body.username,
        passwordHash,
        role,
        actor.id
      ).run();

      return json({
        ok: true,
        id: userId,
        username: body.username,
        role,
        balance: 0
      }, 201);
    } catch (e) {
      console.error("Create user error:", e?.stack || e);
      return json({
        error: "Username already exists or account could not be created."
      }, 409);
    }
  }

  // CREDIT / DEBIT
  if (
    path.startsWith("/api/users/") &&
    path.endsWith("/credits") &&
    req.method === "POST"
  ) {
    if (!["super_admin", "admin", "sub_admin"].includes(actor.role)) {
      return json({ error: "Not allowed." }, 403);
    }

    const targetId = path.split("/")[3];
    const body = await req.json();
    const amount = Number(body.amount);
    const action = body.action;

    if (
      !Number.isSafeInteger(amount) ||
      amount <= 0 ||
      amount > 100000000 ||
      !["credit", "debit"].includes(action)
    ) {
      return json({
        error: "Enter a valid positive virtual-credit amount."
      }, 400);
    }

    if (!(await isInTree(env.DB, actor, targetId))) {
      return json({
        error: "This account is outside your management scope."
      }, 403);
    }

    const target = await env.DB.prepare(`
      SELECT id,username,balance,role
      FROM users WHERE id=?
    `).bind(targetId).first();

    if (!target) {
      return json({ error: "Account not found." }, 404);
    }

    if (ROLES.indexOf(target.role) <= ROLES.indexOf(actor.role)) {
      return json({
        error: "You can only adjust accounts below your rank."
      }, 403);
    }

    const note = String(body.note || "").slice(0, 160);
    let results;

    if (action === "credit") {
      if (actor.role === "super_admin") {
        results = await env.DB.batch([
          env.DB.prepare(`
            UPDATE users
            SET balance=balance+?
            WHERE id=?
          `).bind(amount, targetId),

          env.DB.prepare(`
            INSERT INTO ledger
            (id,player_id,actor_id,amount,operation,balance_after,note)
            SELECT ?,?,?,?,?,balance,?
            FROM users
            WHERE id=? AND changes()=1
          `).bind(
            id(), targetId, actor.id, amount,
            "credit", note, targetId
          )
        ]);
      } else {
        results = await env.DB.batch([
          env.DB.prepare(`
            UPDATE users
            SET balance=balance-?
            WHERE id=? AND balance>=?
          `).bind(amount, actor.id, amount),

          env.DB.prepare(`
            UPDATE users
            SET balance=balance+?
            WHERE id=? AND changes()=1
          `).bind(amount, targetId),

          env.DB.prepare(`
            INSERT INTO ledger
            (id,player_id,actor_id,amount,operation,balance_after,note)
            SELECT ?,?,?,?,?,balance,?
            FROM users
            WHERE id=? AND changes()=1
          `).bind(
            id(), targetId, actor.id, amount,
            "credit", note, targetId
          )
        ]);
      }

      if (results[0].meta.changes !== 1) {
        return json({
          error: "Insufficient virtual balance or account update failed."
        }, 400);
      }

      if (
        actor.role !== "super_admin" &&
        results[1].meta.changes !== 1
      ) {
        return json({ error: "Transfer failed." }, 400);
      }
    }

    if (action === "debit") {
      if (actor.role === "super_admin") {
        results = await env.DB.batch([
          env.DB.prepare(`
            UPDATE users
            SET balance=balance-?
            WHERE id=? AND balance>=?
          `).bind(amount, targetId, amount),

          env.DB.prepare(`
            INSERT INTO ledger
            (id,player_id,actor_id,amount,operation,balance_after,note)
            SELECT ?,?,?,?,?,balance,?
            FROM users
            WHERE id=? AND changes()=1
          `).bind(
            id(), targetId, actor.id, amount,
            "debit", note, targetId
          )
        ]);
      } else {
        results = await env.DB.batch([
          env.DB.prepare(`
            UPDATE users
            SET balance=balance-?
            WHERE id=? AND balance>=?
          `).bind(amount, targetId, amount),

          env.DB.prepare(`
            UPDATE users
            SET balance=balance+?
            WHERE id=? AND changes()=1
          `).bind(amount, actor.id),

          env.DB.prepare(`
            INSERT INTO ledger
            (id,player_id,actor_id,amount,operation,balance_after,note)
            SELECT ?,?,?,?,?,balance,?
            FROM users
            WHERE id=? AND changes()=1
          `).bind(
            id(), targetId, actor.id, amount,
            "debit", note, targetId
          )
        ]);
      }

      if (results[0].meta.changes !== 1) {
        return json({
          error: "Insufficient virtual balance in target account."
        }, 400);
      }

      if (
        actor.role !== "super_admin" &&
        results[1].meta.changes !== 1
      ) {
        return json({ error: "Transfer failed." }, 400);
      }
    }

    const updated = await env.DB.prepare(
      "SELECT balance FROM users WHERE id=?"
    ).bind(targetId).first();

    return json({
      ok: true,
      balance: updated.balance,
      balanceUnlimited: actor.role === "super_admin"
    });
  }

  // CHANGE PLAYER STATUS
  if (
    path.startsWith("/api/users/") &&
    path.endsWith("/status") &&
    req.method === "POST"
  ) {
    const targetId = path.split("/")[3];
    const body = await req.json();

    if (!(await isInTree(env.DB, actor, targetId))) {
      return json({ error: "Outside your management scope." }, 403);
    }

    if (!["active", "suspended"].includes(body.status)) {
      return json({ error: "Invalid status." }, 400);
    }

    const target = await env.DB.prepare(
      "SELECT role FROM users WHERE id=?"
    ).bind(targetId).first();

    if (!target || target.role !== "player") {
      return json({
        error: "Only player accounts can be changed here."
      }, 400);
    }

    await env.DB.prepare(
      "UPDATE users SET status=? WHERE id=?"
    ).bind(body.status, targetId).run();

    return json({ ok: true });
  }

  // LEDGER
  if (path === "/api/ledger" && req.method === "GET") {
    const userId = url.searchParams.get("userId");

    if (!userId) {
      return json({ error: "userId is required." }, 400);
    }

    if (
      !(await isInTree(env.DB, actor, userId)) &&
      actor.id !== userId
    ) {
      return json({ error: "Not allowed." }, 403);
    }

    const rows = await env.DB.prepare(`
      SELECT
        l.id,
        l.operation AS action,
        l.amount,
        l.balance_after,
        l.note,
        l.created_at,
        u.username AS player,
        a.username AS actor
      FROM ledger l
      JOIN users u ON u.id=l.player_id
      JOIN users a ON a.id=l.actor_id
      WHERE l.player_id=?
      ORDER BY l.created_at DESC
      LIMIT 100
    `).bind(userId).all();

    return json(rows.results || []);
  }

  return json({ error: "Not found." }, 404);
}

export default {
  async fetch(req, env) {
    try {
      return await handle(req, env);
    } catch (e) {
      console.error("Lucky World Casino error:", e?.stack || e);
      return json({
        error: "Server error. Check Worker logs."
      }, 500);
    }
  }
};
