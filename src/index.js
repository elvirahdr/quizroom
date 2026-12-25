const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...headers },
  });

const cookie = (value, maxAge) =>
  `qr_session=${value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;

function getCookie(request, name) {
  const raw = request.headers.get("Cookie") || "";
  const item = raw.split(";").map(v => v.trim()).find(v => v.startsWith(name + "="));
  return item ? item.slice(name.length + 1) : null;
}

function randomId() {
  return crypto.randomUUID();
}

function bytesToHex(bytes) {
  return [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, "0")).join("");
}

async function hashSecret(secret, saltHex) {
  const salt = saltHex
    ? new Uint8Array(saltHex.match(/.{1,2}/g).map(x => parseInt(x, 16)))
    : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 210000, hash: "SHA-256" },
    key,
    256
  );
  return { salt: bytesToHex(salt), hash: bytesToHex(bits) };
}

async function verifySecret(secret, stored) {
  const [salt, expected] = String(stored || "").split(":");
  if (!salt || !expected) return false;
  const result = await hashSecret(secret, salt);
  return result.hash === expected;
}

async function currentUser(request, env) {
  const sessionId = getCookie(request, "qr_session");
  if (!sessionId) return null;
  const row = await env.DB.prepare(
    `SELECT u.id, u.current_nick, u.points, u.nickname_color
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.id = ? AND s.revoked_at IS NULL
       AND (s.expires_at IS NULL OR s.expires_at > datetime('now'))
     LIMIT 1`
  ).bind(sessionId).first();
  return row || null;
}

async function handleApi(request, env, url) {
  if (url.pathname === "/api/health" && request.method === "GET") {
    const row = await env.DB.prepare("SELECT COUNT(*) AS count FROM rooms").first();
    return json({ ok: true, database: "connected", rooms: row?.count ?? 0 });
  }

  if (url.pathname === "/api/register" && request.method === "POST") {
    const body = await request.json();
    const nick = String(body.nick || "").trim();
    const password = String(body.password || "");
    const question = String(body.secretQuestion || "").trim();
    const answer = String(body.secretAnswer || "").trim();

    if (!/^[A-Za-zА-Яа-яЁё0-9_]{3,20}$/.test(nick))
      return json({ error: "Ник: 3–20 символов, буквы, цифры и _." }, 400);
    if (password.length < 8)
      return json({ error: "Пароль должен содержать минимум 8 символов." }, 400);
    if (question.length < 3 || answer.length < 2)
      return json({ error: "Заполни секретный вопрос и ответ." }, 400);

    const existing = await env.DB.prepare(
      "SELECT id FROM users WHERE current_nick = ? COLLATE NOCASE"
    ).bind(nick).first();
    if (existing) return json({ error: "Этот ник уже занят." }, 409);

    const userId = randomId();
    const passwordHash = await hashSecret(password);
    const answerHash = await hashSecret(answer.toLocaleLowerCase("ru-RU"));
    const passwordStored = `${passwordHash.salt}:${passwordHash.hash}`;
    const answerStored = `${answerHash.salt}:${answerHash.hash}`;

    try {
      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO users
           (id, password_hash, secret_question, secret_answer_hash, current_nick)
           VALUES (?, ?, ?, ?, ?)`
        ).bind(userId, passwordStored, question, answerStored, nick),
        env.DB.prepare(
          `INSERT INTO user_nicknames (id, user_id, nick, slot)
           VALUES (?, ?, ?, 1)`
        ).bind(randomId(), userId, nick),
      ]);
    } catch {
      return json({ error: "Не удалось создать аккаунт. Возможно, ник уже занят." }, 409);
    }

    return createSession(userId, env);
  }

  if (url.pathname === "/api/login" && request.method === "POST") {
    const body = await request.json();
    const nick = String(body.nick || "").trim();
    const password = String(body.password || "");
    const user = await env.DB.prepare(
      "SELECT id, password_hash FROM users WHERE current_nick = ? COLLATE NOCASE"
    ).bind(nick).first();
    if (!user || !(await verifySecret(password, user.password_hash)))
      return json({ error: "Неверный ник или пароль." }, 401);
    return createSession(user.id, env);
  }

  if (url.pathname === "/api/logout" && request.method === "POST") {
    const sessionId = getCookie(request, "qr_session");
    if (sessionId) {
      await env.DB.prepare(
        "UPDATE sessions SET revoked_at = datetime('now') WHERE id = ?"
      ).bind(sessionId).run();
    }
    return json({ ok: true }, 200, { "set-cookie": cookie("", 0) });
  }

  if (url.pathname === "/api/me" && request.method === "GET") {
    const user = await currentUser(request, env);
    return json({ user });
  }

  if (url.pathname === "/api/messages" && request.method === "GET") {
    const room = url.searchParams.get("room") === "quiz" ? "quiz" : "general";
    const rows = await env.DB.prepare(
      `SELECT m.id, m.content, m.message_type, m.created_at,
              COALESCE(u.current_nick, 'Гость') AS nick, u.nickname_color
       FROM messages m LEFT JOIN users u ON u.id = m.sender_user_id
       WHERE m.room_id = ? AND m.message_type IN ('public', 'system')
       ORDER BY m.created_at DESC LIMIT 100`
    ).bind(room).all();
    return json({ messages: (rows.results || []).reverse() });
  }

  if (url.pathname === "/api/messages" && request.method === "POST") {
    const user = await currentUser(request, env);
    if (!user) return json({ error: "Войди в аккаунт, чтобы отправлять сообщения." }, 401);
    const body = await request.json();
    const content = String(body.content || "").trim();
    const room = body.room === "quiz" ? "quiz" : "general";
    if (!content) return json({ error: "Пустое сообщение." }, 400);
    if (content.length > 500) return json({ error: "Максимум 500 символов." }, 400);
    if (/https?:\/\/|www\./i.test(content))
      return json({ error: "Отправка ссылок запрещена." }, 400);

    await env.DB.prepare(
      `INSERT INTO messages (id, room_id, sender_user_id, message_type, content)
       VALUES (?, ?, ?, 'public', ?)`
    ).bind(randomId(), room, user.id, content).run();

    await env.DB.prepare(
      "UPDATE sessions SET last_message_at = datetime('now') WHERE id = ?"
    ).bind(getCookie(request, "qr_session")).run();

    return json({ ok: true });
  }

  return json({ error: "Not found" }, 404);
}

async function createSession(userId, env) {
  const id = randomId();
  await env.DB.prepare(
    `INSERT INTO sessions (id, user_id, created_at, last_message_at, expires_at)
     VALUES (?, ?, datetime('now'), datetime('now'), datetime('now', '+1 hour'))`
  ).bind(id, userId).run();

  const user = await env.DB.prepare(
    "SELECT id, current_nick, points, nickname_color FROM users WHERE id = ?"
  ).bind(userId).first();

  return json({ ok: true, user }, 200, { "set-cookie": cookie(id, 3600) });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      try {
        return await handleApi(request, env, url);
      } catch (error) {
        return json({ error: "Внутренняя ошибка сервера." }, 500);
      }
    }
    return env.ASSETS.fetch(request);
  },
};
