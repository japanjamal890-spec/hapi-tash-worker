const PROJECT_ID = "hapi-tash-5c13a";

const JWKS_URL =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

let cachedKeys = null;
let keysExpiry = 0;

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json",
    },
  });
}

function decodeBase64Url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64);
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

async function getGoogleKeys(force = false) {
  if (cachedKeys && Date.now() < keysExpiry && !force) {
    return cachedKeys;
  }

  const response = await fetch(JWKS_URL);

  if (!response.ok) {
    throw new Error("Unable to verify Firebase keys");
  }

  const data = await response.json();
  cachedKeys = data.keys;

  const cacheHeader = response.headers.get("Cache-Control") || "";
  const match = cacheHeader.match(/max-age=(\d+)/);
  const seconds = match ? Number(match[1]) : 3600;

  keysExpiry = Date.now() + Math.min(seconds, 3600) * 1000;

  return cachedKeys;
}

async function verifyFirebaseToken(token) {
  const parts = token.split(".");

  if (parts.length !== 3) {
    throw new Error("Invalid token");
  }

  const header = JSON.parse(
    new TextDecoder().decode(decodeBase64Url(parts[0]))
  );

  const claims = JSON.parse(
    new TextDecoder().decode(decodeBase64Url(parts[1]))
  );

  if (header.alg !== "RS256" || !header.kid) {
    throw new Error("Invalid token algorithm");
  }

  let keys = await getGoogleKeys();
  let jwk = keys.find((key) => key.kid === header.kid);

  if (!jwk) {
    keys = await getGoogleKeys(true);
    jwk = keys.find((key) => key.kid === header.kid);
  }

  if (!jwk) {
    throw new Error("Signing key not found");
  }

  const publicKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256",
    },
    false,
    ["verify"]
  );

  const signature = decodeBase64Url(parts[2]);
  const signedData = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);

  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    signature,
    signedData
  );

  const now = Math.floor(Date.now() / 1000);

  if (
    !valid ||
    claims.aud !== PROJECT_ID ||
    claims.iss !== `https://securetoken.google.com/${PROJECT_ID}` ||
    typeof claims.sub !== "string" ||
    !claims.sub ||
    claims.sub.length > 128 ||
    typeof claims.exp !== "number" ||
    claims.exp <= now ||
    typeof claims.iat !== "number" ||
    claims.iat > now + 60
  ) {
    throw new Error("Firebase authentication failed");
  }

  return claims;
}

function cleanString(value, maxLength) {
  if (typeof value !== "string") return "";
  return value.trim().slice(0, maxLength);
}

function characterCount(value) {
  if (typeof Intl.Segmenter === "function") {
    return [...new Intl.Segmenter("en", { granularity: "grapheme" }).segment(value)].length;
  }
  return Array.from(value).length;
}

async function ensureNameChangeEventsTable(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS name_change_events (
      event_id TEXT PRIMARY KEY,
      uid TEXT NOT NULL,
      changed_at INTEGER NOT NULL
    )
  `).run();
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_name_change_events_uid_time ON name_change_events(uid, changed_at)`).run();
}

function cleanPhoto(value) {
  if (typeof value !== "string" || !value.trim()) return null;

  try {
    const url = new URL(value);
    return url.protocol === "https:" ? url.href.slice(0, 2048) : null;
  } catch {
    return null;
  }
}

async function readBody(request) {
  try {
    const body = await request.json();

    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return null;
    }

    return body;
  } catch {
    return null;
  }
}

async function ensureCosmeticsTable(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS profile_cosmetics (
      uid TEXT PRIMARY KEY,
      frame TEXT DEFAULT '',
      card TEXT DEFAULT '',
      ornament TEXT DEFAULT '',
      theme TEXT DEFAULT '',
      entry TEXT DEFAULT ''
    )
  `).run();
  const columns = await env.DB.prepare('PRAGMA table_info(profile_cosmetics)').all();
  if (!(columns.results || []).some(column => column.name === 'entry')) {
    try {
      await env.DB.prepare("ALTER TABLE profile_cosmetics ADD COLUMN entry TEXT DEFAULT ''").run();
    } catch (error) {
      // Another request may have completed the same migration.
      const current = await env.DB.prepare('PRAGMA table_info(profile_cosmetics)').all();
      if (!(current.results || []).some(column => column.name === 'entry')) throw error;
    }
  }
}

async function getCosmetics(env, uid) {
  await ensureCosmeticsTable(env);
  const row = await env.DB.prepare(`
    SELECT frame, card, ornament, theme, entry
    FROM profile_cosmetics WHERE uid = ?
  `).bind(uid).first();
  return row || { frame: '', card: '', ornament: '', theme: '', entry: '' };
}

async function getOwnProfile(env, uid) {
  const profile = await env.DB.prepare(`
    SELECT
      public_id,
      name,
      photo_url,
      bio,
      gender,
      country,
      birth_date,
      followers_count,
      following_count,
      visitors_count,
      created_at,
      updated_at
    FROM users
    WHERE uid = ?
  `).bind(uid).first();

  if (!profile) return null;

  const cosmetics = await getCosmetics(env, uid);

  return {
    ...profile,
    cosmetics
  };
}

async function createProfile(env, uid, claims, body) {
  const rawName = cleanString(
    body.name ?? claims.name ?? "Hapi Tash User",
    160
  );
  const name = typeof Intl.Segmenter === "function"
    ? [...new Intl.Segmenter("en", { granularity: "grapheme" }).segment(rawName)].slice(0, 20).map((part) => part.segment).join("")
    : Array.from(rawName).slice(0, 20).join("");

  const photo = cleanPhoto(body.photoUrl ?? claims.picture ?? "");

  for (let attempt = 0; attempt < 10; attempt++) {
    await env.DB.prepare(`
      INSERT OR IGNORE INTO users
        (uid, public_id, name, photo_url, bio, gender, country)
      VALUES (
        ?1,
        CASE
          WHEN NOT EXISTS (
            SELECT 1 FROM users WHERE public_id = '111123'
          ) THEN '111123'
          WHEN NOT EXISTS (
            SELECT 1 FROM users WHERE public_id = '111124'
          ) THEN '111124'
          ELSE printf(
            '%010d',
            (random() & 9223372036854775807) % 10000000000
          )
        END,
        ?2, ?3, '', 'Non', ''
      )
    `).bind(uid, name, photo).run();

    const profile = await getOwnProfile(env, uid);
    if (profile) return profile;
  }

  throw new Error("Unable to allocate a unique user ID");
}

async function updateProfile(env, uid, body) {
  const allowed = {
    name: "name",
    photoUrl: "photo_url",
    bio: "bio",
    gender: "gender",
    country: "country",
    birthDate: "birth_date",
  };

  const keys = Object.keys(body);
  if (!keys.length || keys.some((key) => !allowed[key])) {
    throw new Error("Invalid profile fields");
  }

  const values = [];
  let requestedName = null;
  for (const key of keys) {
    let value = body[key];
    if (key === "name") {
      if (typeof value !== "string") throw new Error("Name cannot be empty");
      value = value.trim();
      if (!value) throw new Error("Name cannot be empty");
      if (characterCount(value) > 20) throw new Error("Name must be 20 characters or less");
      requestedName = value;
    } else if (key === "bio") {
      if (typeof value !== "string" || characterCount(value) > 80) {
        throw new Error("Bio must be 80 characters or less");
      }
    } else if (key === "gender") {
      if (!["Male", "Female", "Non"].includes(value)) {
        throw new Error("Invalid gender");
      }
    } else if (key === "country") {
      value = cleanString(value, 80);
    } else if (key === "photoUrl") {
      value = value === null ? null : cleanPhoto(value);
      if (body.photoUrl && !value) throw new Error("Invalid photo URL");
    } else if (key === "birthDate") {
      if (value !== null && (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value))) {
        throw new Error("Invalid birth date");
      }
      if (value !== null) {
        const date = new Date(value);
        if (Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== value) {
          throw new Error("Invalid birth date");
        }
      }
      value = value || null;
    }
    values.push(value);
  }

  const assignments = keys.map((key) => `${allowed[key]} = ?`);
  const current = requestedName === null
    ? null
    : await env.DB.prepare(`SELECT name FROM users WHERE uid = ?`).bind(uid).first();
  const nameActuallyChanges = requestedName !== null && current?.name !== requestedName;

  if (nameActuallyChanges) {
    await ensureNameChangeEventsTable(env);
    const eventId = crypto.randomUUID();
    const now = Math.floor(Date.now() / 1000);
    const resetExpiredWindow = env.DB.prepare(`
      DELETE FROM name_change_events
      WHERE uid = ? AND (
        SELECT MAX(changed_at) FROM name_change_events WHERE uid = ?
      ) <= ?
    `).bind(uid, uid, now - 86400);
    const insertEvent = env.DB.prepare(`
      INSERT INTO name_change_events (event_id, uid, changed_at)
      SELECT ?, ?, ?
      WHERE (
        SELECT COUNT(*) FROM name_change_events WHERE uid = ?
      ) < 3
    `).bind(eventId, uid, now, uid);
    const updateUser = env.DB.prepare(`
      UPDATE users
      SET ${assignments.join(", ")}, updated_at = CURRENT_TIMESTAMP
      WHERE uid = ? AND EXISTS (
        SELECT 1 FROM name_change_events WHERE event_id = ? AND uid = ?
      )
    `).bind(...values, uid, eventId, uid);
    const results = await env.DB.batch([resetExpiredWindow, insertEvent, updateUser]);
    if (!results[1]?.meta?.changes) {
      throw new Error("Name change limit reached. You can change your name again 24 hours after your third name change.");
    }
  } else {
    await env.DB.prepare(`
      UPDATE users
      SET ${assignments.join(", ")}, updated_at = CURRENT_TIMESTAMP
      WHERE uid = ?
    `).bind(...values, uid).run();
  }

  return await getOwnProfile(env, uid);
}

// -------------------------------------
// FRIEND REQUEST READ RECEIPTS
// -------------------------------------

async function ensureFriendRequestReadsTable(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS friend_request_reads (
      user_uid TEXT NOT NULL,
      request_id INTEGER NOT NULL,
      read_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (user_uid, request_id)
    )
  `).run();
}

// -------------------------------------
// SEND FRIEND REQUEST
// POST /friends/request
// -------------------------------------

async function sendFriendRequest(env, uid, body) {
  const publicId = cleanString(body.publicId, 10);

  if (!/^(?:\d{6}|\d{10})$/.test(publicId)) {
    return json({ error: "Valid public ID required" }, 400);
  }

  const target = await env.DB.prepare(`
    SELECT uid, public_id, name, photo_url
    FROM users
    WHERE public_id = ?
  `).bind(publicId).first();

  if (!target) {
    return json({ error: "User not found" }, 404);
  }

  if (target.uid === uid) {
    return json({ error: "You cannot add yourself" }, 400);
  }

  const existingFriend = await env.DB.prepare(`
    SELECT id
    FROM friendships
    WHERE
      (user_one_uid = ? AND user_two_uid = ?)
      OR (user_one_uid = ? AND user_two_uid = ?)
    LIMIT 1
  `).bind(uid, target.uid, target.uid, uid).first();

  if (existingFriend) {
    return json({ error: "Already friends" }, 409);
  }

  const reverseRequest = await env.DB.prepare(`
    SELECT id
    FROM friend_requests
    WHERE sender_uid = ?
      AND receiver_uid = ?
      AND status = 'pending'
    LIMIT 1
  `).bind(target.uid, uid).first();

  if (reverseRequest) {
    return json({
      error: "This user has already sent you a request. Check Friend Requests.",
    }, 409);
  }

  const existingRequest = await env.DB.prepare(`
    SELECT id
    FROM friend_requests
    WHERE sender_uid = ?
      AND receiver_uid = ?
      AND status = 'pending'
    LIMIT 1
  `).bind(uid, target.uid).first();

  if (existingRequest) {
    return json({ error: "Friend request already sent" }, 409);
  }

  const result = await env.DB.prepare(`
    INSERT INTO friend_requests (sender_uid, receiver_uid, status)
    VALUES (?, ?, 'pending')
  `).bind(uid, target.uid).run();

  return json({
    ok: true,
    message: "Friend request sent",
    requestId: result.meta.last_row_id,
  }, 201);
}

// -------------------------------------
// GET INCOMING FRIEND REQUESTS
// GET /friends/requests
// -------------------------------------

async function getFriendRequests(env, uid) {
  const result = await env.DB.prepare(`
    SELECT
      fr.id AS request_id,
      fr.created_at,
      u.public_id,
      u.name,
      u.photo_url
    FROM friend_requests fr
    JOIN users u ON u.uid = fr.sender_uid
    WHERE fr.receiver_uid = ?
      AND fr.status = 'pending'
    ORDER BY fr.created_at DESC
  `).bind(uid).all();

  return json({
    ok: true,
    requests: result.results || [],
  });
}

// -------------------------------------
// GET UNREAD FRIEND REQUEST COUNT
// GET /friends/requests/count
// -------------------------------------

async function getFriendRequestCount(env, uid) {
  await ensureFriendRequestReadsTable(env);

  const result = await env.DB.prepare(`
    SELECT COUNT(*) AS count
    FROM friend_requests fr
    WHERE fr.receiver_uid = ?
      AND fr.status = 'pending'
      AND NOT EXISTS (
        SELECT 1
        FROM friend_request_reads rr
        WHERE rr.user_uid = ?
          AND rr.request_id = fr.id
      )
  `).bind(uid, uid).first();

  return json({
    ok: true,
    count: result?.count || 0,
  });
}

// -------------------------------------
// MARK CURRENT PENDING REQUESTS AS READ
// POST /friends/requests/read
// -------------------------------------

async function markFriendRequestsRead(env, uid) {
  await ensureFriendRequestReadsTable(env);

  await env.DB.prepare(`
    INSERT OR IGNORE INTO friend_request_reads (user_uid, request_id)
    SELECT ?, id
    FROM friend_requests
    WHERE receiver_uid = ?
      AND status = 'pending'
  `).bind(uid, uid).run();

  return json({
    ok: true,
    message: "Friend requests marked as read",
  });
}

// -------------------------------------
// GET FRIEND STATUS BY PUBLIC ID
// GET /friends/status?publicId=123456
// -------------------------------------

async function getFriendStatus(env, uid, publicId) {
  if (typeof publicId !== "string" || !/^(?:\d{6}|\d{10})$/.test(publicId)) {
    return json({ error: "Valid public ID required" }, 400);
  }

  const target = await env.DB.prepare(`
    SELECT
      uid,
      public_id,
      name,
      photo_url,
      bio,
      gender,
      country,
      birth_date,
      followers_count,
      following_count,
      visitors_count,
      created_at,
      updated_at
    FROM users
    WHERE public_id = ?
  `).bind(publicId).first();

  if (!target) {
    return json({ error: "User not found" }, 404);
  }

  const profile = {
    public_id: target.public_id,
    name: target.name,
    photo_url: target.photo_url,
    bio: target.bio,
    gender: target.gender,
    country: target.country,
    birth_date: target.birth_date,
    followers_count: target.followers_count,
    following_count: target.following_count,
    visitors_count: target.visitors_count,
    created_at: target.created_at,
    updated_at: target.updated_at,
  };

  if (target.uid === uid) {
    return json({ ok: true, status: "self", profile });
  }

  const friendship = await env.DB.prepare(`
    SELECT id
    FROM friendships
    WHERE
      (user_one_uid = ? AND user_two_uid = ?)
      OR (user_one_uid = ? AND user_two_uid = ?)
    LIMIT 1
  `).bind(uid, target.uid, target.uid, uid).first();

  if (friendship) {
    return json({ ok: true, status: "friend", profile });
  }

  const outgoing = await env.DB.prepare(`
    SELECT id
    FROM friend_requests
    WHERE sender_uid = ?
      AND receiver_uid = ?
      AND status = 'pending'
    LIMIT 1
  `).bind(uid, target.uid).first();

  if (outgoing) {
    return json({ ok: true, status: "request_sent", profile });
  }

  const incoming = await env.DB.prepare(`
    SELECT id
    FROM friend_requests
    WHERE sender_uid = ?
      AND receiver_uid = ?
      AND status = 'pending'
    LIMIT 1
  `).bind(target.uid, uid).first();

  if (incoming) {
    return json({ ok: true, status: "request_received", profile });
  }

  return json({ ok: true, status: "not_added", profile });
}

// -------------------------------------
// ACCEPT OR REJECT FRIEND REQUEST
// POST /friends/respond
// -------------------------------------

async function respondToFriendRequest(env, uid, body) {
  const requestId = Number(body.requestId);
  const action = cleanString(body.action, 10).toLowerCase();

  if (
    !Number.isSafeInteger(requestId) ||
    requestId <= 0 ||
    !["accept", "reject"].includes(action)
  ) {
    return json({ error: "Valid requestId and action required" }, 400);
  }

  const request = await env.DB.prepare(`
    SELECT id, sender_uid, receiver_uid
    FROM friend_requests
    WHERE id = ?
      AND receiver_uid = ?
      AND status = 'pending'
  `).bind(requestId, uid).first();

  if (!request) {
    return json({
      error: "Friend request not found or already handled",
    }, 404);
  }

  if (action === "reject") {
    const result = await env.DB.prepare(`
      UPDATE friend_requests
      SET status = 'rejected',
          updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
        AND receiver_uid = ?
        AND status = 'pending'
    `).bind(requestId, uid).run();

    if (!result.meta.changes) {
      return json({ error: "Request already handled" }, 409);
    }

    return json({
      ok: true,
      message: "Friend request rejected",
    });
  }

  const firstUid = [uid, request.sender_uid].sort()[0];
  const secondUid = [uid, request.sender_uid].sort()[1];

  const results = await env.DB.batch([
    env.DB.prepare(`
      UPDATE friend_requests
      SET status = 'accepted',
          updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
        AND receiver_uid = ?
        AND status = 'pending'
    `).bind(requestId, uid),

    env.DB.prepare(`
      INSERT OR IGNORE INTO friendships (user_one_uid, user_two_uid)
      SELECT ?, ?
      WHERE EXISTS (
        SELECT 1
        FROM friend_requests
        WHERE id = ?
          AND receiver_uid = ?
          AND status = 'accepted'
      )
    `).bind(firstUid, secondUid, requestId, uid),
  ]);

  if (!results[0].meta.changes) {
    return json({ error: "Request already handled" }, 409);
  }

  return json({
    ok: true,
    message: "Friend request accepted",
  });
}

// -------------------------------------
// GET ACCEPTED FRIENDS
// GET /friends
// -------------------------------------

async function getFriends(env, uid) {
  await ensurePrivateFriendNicknamesTable(env);

  const result = await env.DB.prepare(`
    SELECT
      u.public_id,
      u.name,
      u.photo_url,
      u.bio,
      p.nickname AS nickname,
      f.created_at AS friends_since
    FROM friendships f
    JOIN users u
      ON u.uid = CASE
        WHEN f.user_one_uid = ? THEN f.user_two_uid
        ELSE f.user_one_uid
      END
    LEFT JOIN private_friend_nicknames p
      ON p.owner_uid = ? AND p.friend_uid = u.uid
    WHERE f.user_one_uid = ?
       OR f.user_two_uid = ?
    ORDER BY f.created_at DESC
  `).bind(uid, uid, uid, uid).all();

  return json({
    ok: true,
    friends: result.results || [],
  });
}

// -------------------------------------
// PRIVATE FRIEND NICKNAMES
// Each nickname belongs only to the authenticated owner.
// -------------------------------------

async function ensurePrivateFriendNicknamesTable(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS private_friend_nicknames (
      owner_uid TEXT NOT NULL,
      friend_uid TEXT NOT NULL,
      nickname TEXT NOT NULL,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (owner_uid, friend_uid)
    )
  `).run();
}

async function savePrivateFriendNickname(env, uid, body) {
  await ensurePrivateFriendNicknamesTable(env);

  const publicId = cleanString(body.publicId, 10);
  if (!/^(?:\d{6}|\d{10})$/.test(publicId)) {
    return json({ error: "Valid public ID required" }, 400);
  }

  if (typeof body.nickname !== "string") {
    return json({ error: "Nickname must be text" }, 400);
  }

  const nickname = body.nickname.trim();
  if (nickname.length > 40) {
    return json({ error: "Nickname must be 40 characters or less" }, 400);
  }

  const target = await getFriendUidByPublicId(env, uid, publicId);
  if (!target) {
    return json({ error: "Friend not found" }, 404);
  }

  if (!nickname) {
    await env.DB.prepare(`
      DELETE FROM private_friend_nicknames
      WHERE owner_uid = ? AND friend_uid = ?
    `).bind(uid, target.uid).run();

    return json({ ok: true, nickname: null, message: "Private nickname removed" });
  }

  await env.DB.prepare(`
    INSERT INTO private_friend_nicknames
      (owner_uid, friend_uid, nickname, updated_at)
    VALUES (?, ?, ?, CURRENT_TIMESTAMP)
    ON CONFLICT(owner_uid, friend_uid)
    DO UPDATE SET
      nickname = excluded.nickname,
      updated_at = CURRENT_TIMESTAMP
  `).bind(uid, target.uid, nickname).run();

  return json({ ok: true, nickname, message: "Private nickname saved" });
}

// -------------------------------------
// DELETE FRIENDSHIP AND ONLY THAT PAIR'S CHAT
// User accounts and every other user's data remain untouched.
// -------------------------------------

async function deleteFriendship(env, uid, body) {
  const publicId = cleanString(body.publicId, 10);
  if (!/^(?:\d{6}|\d{10})$/.test(publicId)) {
    return json({ error: "Valid public ID required" }, 400);
  }

  const target = await env.DB.prepare(`
    SELECT uid FROM users WHERE public_id = ?
  `).bind(publicId).first();

  if (!target || target.uid === uid) {
    return json({ error: "Friend not found" }, 404);
  }

  await ensurePrivateFriendNicknamesTable(env);
  await ensureMessagesTables(env);

  const friendship = await env.DB.prepare(`
    SELECT id FROM friendships
    WHERE (user_one_uid = ? AND user_two_uid = ?)
       OR (user_one_uid = ? AND user_two_uid = ?)
    LIMIT 1
  `).bind(uid, target.uid, target.uid, uid).first();

  if (!friendship) {
    return json({ error: "Friendship not found" }, 404);
  }

  // D1 batch executes these pair-scoped deletes atomically.
  // No users row is ever deleted, and no third-party data is touched.
  await env.DB.batch([
    env.DB.prepare(`
      DELETE FROM messages
      WHERE (sender_uid = ? AND receiver_uid = ?)
         OR (sender_uid = ? AND receiver_uid = ?)
    `).bind(uid, target.uid, target.uid, uid),
    env.DB.prepare(`
      DELETE FROM friendships
      WHERE (user_one_uid = ? AND user_two_uid = ?)
         OR (user_one_uid = ? AND user_two_uid = ?)
    `).bind(uid, target.uid, target.uid, uid),
    env.DB.prepare(`
      DELETE FROM private_friend_nicknames
      WHERE (owner_uid = ? AND friend_uid = ?)
         OR (owner_uid = ? AND friend_uid = ?)
    `).bind(uid, target.uid, target.uid, uid),
  ]);

  return json({
    ok: true,
    message: "Friendship and chat history deleted for these two users only",
    chatHistoryDeleted: true,
    accountsPreserved: true,
  });
}

// -------------------------------------
// PRIVATE MESSAGING
// -------------------------------------

async function ensureMessagesTables(env) {
  await env.DB.batch([
    env.DB.prepare(`
      CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sender_uid TEXT NOT NULL,
        receiver_uid TEXT NOT NULL,
        message TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        read_at TEXT
      )
    `),
    env.DB.prepare(`
      CREATE INDEX IF NOT EXISTS idx_messages_receiver_read
      ON messages(receiver_uid, read_at, sender_uid)
    `),
    env.DB.prepare(`
      CREATE INDEX IF NOT EXISTS idx_messages_pair_id
      ON messages(sender_uid, receiver_uid, id)
    `),
  ]);

  // Add the idempotency key to databases created by older Worker versions.
  try {
    await env.DB.prepare(`
      ALTER TABLE messages ADD COLUMN client_message_id TEXT
    `).run();
  } catch (_) {
    // Column already exists.
  }

  await env.DB.prepare(`
    CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_client_id
    ON messages(sender_uid, client_message_id)
    WHERE client_message_id IS NOT NULL
  `).run();
}

async function getFriendUidByPublicId(env, uid, publicId) {
  if (
    typeof publicId !== "string" ||
    !/^(?:\d{6}|\d{10})$/.test(publicId)
  ) {
    return null;
  }

  const target = await env.DB.prepare(`
    SELECT uid, public_id, name, photo_url
    FROM users
    WHERE public_id = ?
  `).bind(publicId).first();

  if (!target || target.uid === uid) return null;

  const friendship = await env.DB.prepare(`
    SELECT id
    FROM friendships
    WHERE
      (user_one_uid = ? AND user_two_uid = ?)
      OR (user_one_uid = ? AND user_two_uid = ?)
    LIMIT 1
  `).bind(uid, target.uid, target.uid, uid).first();

  return friendship ? target : null;
}

async function sendPrivateMessage(env, uid, body) {
  await ensureMessagesTables(env);

  const publicId = cleanString(body.receiverPublicId, 10);
  const message = cleanString(body.message, 2000);

  if (!message) {
    return json({ error: "Message cannot be empty" }, 400);
  }

  if (typeof body.message !== "string" || body.message.trim().length > 2000) {
    return json({ error: "Message is too long" }, 400);
  }

  const target = await getFriendUidByPublicId(env, uid, publicId);

  if (!target) {
    return json({
      error: "You can message accepted friends only",
    }, 403);
  }

  const clientMessageId = cleanString(body.clientMessageId, 80);
  let messageId;

  if (clientMessageId) {
    // A retry after a timeout returns the original row instead of sending twice.
    await env.DB.prepare(`
      INSERT OR IGNORE INTO messages
        (sender_uid, receiver_uid, message, client_message_id)
      VALUES (?, ?, ?, ?)
    `).bind(uid, target.uid, message, clientMessageId).run();

    const saved = await env.DB.prepare(`
      SELECT id FROM messages
      WHERE sender_uid = ? AND client_message_id = ?
      LIMIT 1
    `).bind(uid, clientMessageId).first();
    messageId = saved?.id ?? null;
  } else {
    const result = await env.DB.prepare(`
      INSERT INTO messages (sender_uid, receiver_uid, message)
      VALUES (?, ?, ?)
    `).bind(uid, target.uid, message).run();
    messageId = result.meta.last_row_id;
  }

  return json({
    ok: true,
    messageId,
  }, 201);
}

async function getMessageCount(env, uid) {
  await ensureMessagesTables(env);

  const row = await env.DB.prepare(`
    SELECT COUNT(*) AS count
    FROM messages m
    JOIN friendships f
      ON (f.user_one_uid = m.sender_uid AND f.user_two_uid = m.receiver_uid)
      OR (f.user_one_uid = m.receiver_uid AND f.user_two_uid = m.sender_uid)
    WHERE m.receiver_uid = ?
      AND m.read_at IS NULL
  `).bind(uid).first();

  return json({
    ok: true,
    count: row?.count || 0,
  });
}

async function getMessageUnread(env, uid) {
  await ensureMessagesTables(env);

  const result = await env.DB.prepare(`
    SELECT
      u.public_id,
      u.name,
      u.photo_url,
      COUNT(m.id) AS unread_count
    FROM messages m
    JOIN users u ON u.uid = m.sender_uid
    JOIN friendships f
      ON (f.user_one_uid = m.sender_uid AND f.user_two_uid = m.receiver_uid)
      OR (f.user_one_uid = m.receiver_uid AND f.user_two_uid = m.sender_uid)
    WHERE m.receiver_uid = ?
      AND m.read_at IS NULL
    GROUP BY m.sender_uid, u.public_id, u.name, u.photo_url
  `).bind(uid).all();

  return json({
    ok: true,
    unread: result.results || [],
  });
}

async function getConversations(env, uid) {
  await ensureMessagesTables(env);

  const result = await env.DB.prepare(`
    WITH conversation_peers AS (
      SELECT
        CASE
          WHEN sender_uid = ? THEN receiver_uid
          ELSE sender_uid
        END AS peer_uid,
        MAX(id) AS last_id
      FROM messages
      WHERE sender_uid = ? OR receiver_uid = ?
      GROUP BY peer_uid
    )
    SELECT
      u.public_id,
      u.name,
      u.photo_url,
      m.message AS last_message,
      m.created_at,
      (
        SELECT COUNT(*)
        FROM messages unread
        WHERE unread.sender_uid = cp.peer_uid
          AND unread.receiver_uid = ?
          AND unread.read_at IS NULL
      ) AS unread_count
    FROM conversation_peers cp
    JOIN users u ON u.uid = cp.peer_uid
    JOIN messages m ON m.id = cp.last_id
    JOIN friendships f
      ON (f.user_one_uid = ? AND f.user_two_uid = cp.peer_uid)
      OR (f.user_one_uid = cp.peer_uid AND f.user_two_uid = ?)
    ORDER BY cp.last_id DESC
  `).bind(uid, uid, uid, uid, uid, uid).all();

  return json({
    ok: true,
    conversations: result.results || [],
  });
}

async function markChatMessagesRead(env, uid, body) {
  await ensureMessagesTables(env);

  const publicId = cleanString(body.publicId, 10);
  const target = await getFriendUidByPublicId(env, uid, publicId);

  if (!target) {
    return json({ error: "Friend not found" }, 404);
  }

  await env.DB.prepare(`
    UPDATE messages
    SET read_at = CURRENT_TIMESTAMP
    WHERE sender_uid = ?
      AND receiver_uid = ?
      AND read_at IS NULL
  `).bind(target.uid, uid).run();

  return json({ ok: true });
}

async function getChatMessages(env, uid, publicId) {
  await ensureMessagesTables(env);

  const target = await getFriendUidByPublicId(env, uid, publicId);

  if (!target) {
    return json({ error: "Friend not found" }, 404);
  }

  const result = await env.DB.prepare(`
    SELECT
      m.id,
      m.sender_uid,
      m.receiver_uid,
      m.message,
      m.created_at,
      m.client_message_id,
      CASE WHEN m.sender_uid = ? THEN 1 ELSE 0 END AS is_mine,
      u.name AS sender_name,
      u.photo_url AS sender_photo_url
    FROM messages m
    JOIN users u ON u.uid = m.sender_uid
    WHERE
      (m.sender_uid = ? AND m.receiver_uid = ?)
      OR (m.sender_uid = ? AND m.receiver_uid = ?)
    ORDER BY m.id ASC
    LIMIT 500
  `).bind(uid, uid, target.uid, target.uid, uid).all();

  return json({
    ok: true,
    messages: result.results || [],
  });
}


// -------------------------------------
// ROOMS: persistent rooms, follows and fifteen member seats
// -------------------------------------
let roomsTablesReady = false;
async function ensureRoomsTables(env) {
  if (roomsTablesReady) return;
  await initializeRoomsTables(env);
  roomsTablesReady = true;
}

async function initializeRoomsTables(env) {
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS rooms (
      id TEXT PRIMARY KEY,
      owner_uid TEXT NOT NULL,
      room_name TEXT NOT NULL CHECK(length(room_name) BETWEEN 1 AND 60),
      description TEXT NOT NULL DEFAULT '' CHECK(length(description) <= 300),
      country TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_rooms_created ON rooms(created_at DESC)`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_rooms_owner ON rooms(owner_uid, created_at DESC)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS room_members (
      room_id TEXT NOT NULL,
      user_uid TEXT NOT NULL,
      seat_no INTEGER NOT NULL CHECK(seat_no BETWEEN 1 AND 15),
      joined_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY(room_id, user_uid),
      UNIQUE(room_id, seat_no),
      FOREIGN KEY(room_id) REFERENCES rooms(id) ON DELETE CASCADE
    )`),


    env.DB.prepare(`CREATE TABLE IF NOT EXISTS room_mic_seats (
  room_id TEXT NOT NULL,
  user_uid TEXT NOT NULL,
  seat_no INTEGER NOT NULL CHECK(seat_no BETWEEN 1 AND 15),
  joined_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  is_muted INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(room_id, user_uid),
  UNIQUE(room_id, seat_no),
  FOREIGN KEY(room_id) REFERENCES rooms(id) ON DELETE CASCADE
)`),
env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_room_mic_seats_room ON room_mic_seats(room_id, seat_no)`),


    
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS room_crew (
      room_id TEXT NOT NULL,
      user_uid TEXT NOT NULL,
      joined_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY(room_id, user_uid),
      FOREIGN KEY(room_id) REFERENCES rooms(id) ON DELETE CASCADE
    )`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_room_crew_room_joined ON room_crew(room_id, joined_at)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS room_crew_roles (
      room_id TEXT NOT NULL,
      user_uid TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('deputy','incharge')),
      assigned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY(room_id, user_uid, role),
      FOREIGN KEY(room_id) REFERENCES rooms(id) ON DELETE CASCADE
    )`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_room_crew_roles_room ON room_crew_roles(room_id, role)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS room_presence (
      room_id TEXT NOT NULL,
      user_uid TEXT NOT NULL,
      last_seen_at INTEGER NOT NULL,
      entered_at INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY(room_id, user_uid),
      FOREIGN KEY(room_id) REFERENCES rooms(id) ON DELETE CASCADE
    )`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_room_presence_room_seen ON room_presence(room_id, last_seen_at)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS room_chat_messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      room_id TEXT NOT NULL,
      sender_uid TEXT NOT NULL,
      sender_name TEXT NOT NULL DEFAULT '',
      sender_photo_url TEXT NOT NULL DEFAULT '',
      message TEXT NOT NULL,
      reply_to_id INTEGER,
      reply_sender_name TEXT NOT NULL DEFAULT '',
      reply_message TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      FOREIGN KEY(room_id) REFERENCES rooms(id) ON DELETE CASCADE
    )`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_room_chat_room_created ON room_chat_messages(room_id, created_at, id)`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_room_members_room ON room_members(room_id, seat_no)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS room_follows (
      room_id TEXT NOT NULL,
      user_uid TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY(room_id, user_uid),
      FOREIGN KEY(room_id) REFERENCES rooms(id) ON DELETE CASCADE
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS room_owner_slots (
      owner_uid TEXT PRIMARY KEY,
      room_id TEXT NOT NULL UNIQUE
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS room_visits (
      room_id TEXT NOT NULL,
      user_uid TEXT NOT NULL,
      last_visited_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY(room_id, user_uid),
      FOREIGN KEY(room_id) REFERENCES rooms(id) ON DELETE CASCADE
    )`),
  ]);

  // Backward-compatible microphone mute-state migration for existing databases.
  const micSeatColumns = await env.DB.prepare('PRAGMA table_info(room_mic_seats)').all();
  if (!(micSeatColumns.results || []).some(column => column.name === 'is_muted')) {
    await env.DB.prepare('ALTER TABLE room_mic_seats ADD COLUMN is_muted INTEGER NOT NULL DEFAULT 0').run();
  }

  const roomColumns = await env.DB.prepare('PRAGMA table_info(rooms)').all();
  if (!(roomColumns.results || []).some(column => column.name === 'country')) {
    await env.DB.prepare("ALTER TABLE rooms ADD COLUMN country TEXT NOT NULL DEFAULT ''").run();
  }

  // Add a permanent Room DP snapshot, independent from the owner's Profile DP.
  const hadRoomPhotoColumn = (roomColumns.results || []).some(column => column.name === 'room_photo_url');
  if (!hadRoomPhotoColumn) {
    await env.DB.prepare("ALTER TABLE rooms ADD COLUMN room_photo_url TEXT NOT NULL DEFAULT ''").run();
  }

  // Persistent owner-editable Room Profile settings.
  if (!(roomColumns.results || []).some(column => column.name === 'room_languages')) {
    await env.DB.prepare("ALTER TABLE rooms ADD COLUMN room_languages TEXT NOT NULL DEFAULT '[]'").run();
  }
  if (!(roomColumns.results || []).some(column => column.name === 'club_name')) {
    await env.DB.prepare("ALTER TABLE rooms ADD COLUMN club_name TEXT NOT NULL DEFAULT ''").run();
  }
  if (!(roomColumns.results || []).some(column => column.name === 'club_name_updated_at')) {
    await env.DB.prepare("ALTER TABLE rooms ADD COLUMN club_name_updated_at TEXT").run();
  }

  const presenceColumns = await env.DB.prepare('PRAGMA table_info(room_presence)').all();
  if (!(presenceColumns.results || []).some(column => column.name === 'entered_at')) {
    await env.DB.prepare('ALTER TABLE room_presence ADD COLUMN entered_at INTEGER NOT NULL DEFAULT 0').run();
    await env.DB.prepare('UPDATE room_presence SET entered_at = last_seen_at WHERE entered_at = 0').run();
  }

  // Backfill legacy rooms and any previously empty snapshots from the owner's Profile DP.
  // Existing non-empty snapshots are never overwritten when the owner changes their DP.
  await env.DB.prepare(`
    UPDATE rooms
    SET room_photo_url = COALESCE(
      (SELECT photo_url FROM users WHERE users.uid = rooms.owner_uid),
      ''
    )
    WHERE room_photo_url IS NULL OR TRIM(room_photo_url) = ''
  `).run();

  // Upgrade older five-seat room tables without losing existing members.
  const roomMembersSchema = await env.DB.prepare(`
    SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'room_members'
  `).first();
  if (roomMembersSchema?.sql && /BETWEEN\s+1\s+AND\s+5/i.test(roomMembersSchema.sql)) {
    await env.DB.batch([
      env.DB.prepare(`CREATE TABLE room_members_v2 (
        room_id TEXT NOT NULL,
        user_uid TEXT NOT NULL,
        seat_no INTEGER NOT NULL CHECK(seat_no BETWEEN 1 AND 15),
        joined_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(room_id, user_uid),
        UNIQUE(room_id, seat_no),
        FOREIGN KEY(room_id) REFERENCES rooms(id) ON DELETE CASCADE
      )`),
      env.DB.prepare(`INSERT INTO room_members_v2 (room_id, user_uid, seat_no, joined_at)
        SELECT room_id, user_uid, seat_no, joined_at FROM room_members`),
      env.DB.prepare(`DROP TABLE room_members`),
      env.DB.prepare(`ALTER TABLE room_members_v2 RENAME TO room_members`),
      env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_room_members_room ON room_members(room_id, seat_no)`),
    ]);
  }

  // Crew membership is independent from the 15 microphone-seat layout.
  // Migrate existing owners and joined members without changing their seats.
  await env.DB.prepare(`
    INSERT OR IGNORE INTO room_crew (room_id, user_uid, joined_at)
    SELECT id, owner_uid, created_at FROM rooms
  `).run();
  await env.DB.prepare(`
    INSERT OR IGNORE INTO room_crew (room_id, user_uid, joined_at)
    SELECT room_id, user_uid, joined_at FROM room_members
  `).run();

  // Keep one permanent room slot per account. Existing duplicate rooms are
  // left untouched; the oldest room remains the account's My Room.
  await env.DB.prepare(`
    INSERT OR IGNORE INTO room_owner_slots (owner_uid, room_id)
    SELECT r.owner_uid, r.id
    FROM rooms r
    WHERE r.id = (
      SELECT r2.id FROM rooms r2
      WHERE r2.owner_uid = r.owner_uid
      ORDER BY r2.created_at ASC, r2.id ASC LIMIT 1
    )
  `).run();
}

async function createRoom(env, uid, body) {
  await ensureRoomsTables(env);
  const roomName = typeof body.roomName === 'string' ? body.roomName.trim() : '';
  const description = typeof body.description === 'string' ? body.description.trim() : '';
  const country = typeof body.country === 'string' ? body.country.trim().slice(0, 60) : '';
  if (!roomName) return json({ error: 'Room name is required' }, 400);
  if (roomName.length > 60) return json({ error: 'Room name must be 60 characters or less' }, 400);
  if (description.length > 300) return json({ error: 'Description must be 300 characters or less' }, 400);

  const existingSlot = await env.DB.prepare(
    'SELECT room_id FROM room_owner_slots WHERE owner_uid = ?'
  ).bind(uid).first();
  if (existingSlot?.room_id) {
    const existingRoom = await getRoomDetailsData(env, uid, existingSlot.room_id);
    return json({ error: 'You have already created your room', room: existingRoom }, 409);
  }

  const roomId = crypto.randomUUID();
  // The owner slot is claimed first. Its primary key prevents two simultaneous
  // create requests from producing two rooms for the same account.
  await env.DB.batch([
    env.DB.prepare(`INSERT OR IGNORE INTO room_owner_slots (owner_uid, room_id) VALUES (?, ?)`)
      .bind(uid, roomId),
    env.DB.prepare(`INSERT INTO rooms (id, owner_uid, room_name, description, country, room_photo_url)
      SELECT ?, ?, ?, ?, ?, (SELECT photo_url FROM users WHERE uid = ?)
      WHERE EXISTS (
        SELECT 1 FROM room_owner_slots WHERE owner_uid = ? AND room_id = ?
      )`)
      .bind(roomId, uid, roomName, description, country, uid, uid, roomId),
    env.DB.prepare(`INSERT INTO room_members (room_id, user_uid, seat_no)
      SELECT ?, ?, 1 WHERE EXISTS (SELECT 1 FROM rooms WHERE id = ? AND owner_uid = ?)`)
      .bind(roomId, uid, roomId, uid),
    env.DB.prepare(`INSERT OR IGNORE INTO room_crew (room_id, user_uid)
      SELECT ?, ? WHERE EXISTS (SELECT 1 FROM rooms WHERE id = ? AND owner_uid = ?)`)
      .bind(roomId, uid, roomId, uid),
  ]);

  const claimed = await env.DB.prepare(
    'SELECT room_id FROM room_owner_slots WHERE owner_uid = ?'
  ).bind(uid).first();
  if (!claimed || claimed.room_id !== roomId) {
    const existingRoom = claimed?.room_id ? await getRoomDetailsData(env, uid, claimed.room_id) : null;
    return json({ error: 'You have already created your room', room: existingRoom }, 409);
  }
  return json({ ok: true, roomId, message: 'Room created', room: await getRoomDetailsData(env, uid, roomId) }, 201);
}

async function getRoomDetailsData(env, uid, roomId) {
  const room = await env.DB.prepare(`
    SELECT r.id AS room_id, r.room_name, r.description, r.country, r.owner_uid, r.created_at,
      owner.public_id AS owner_public_id, owner.name AS owner_name, owner.photo_url AS owner_photo_url,
      r.room_photo_url AS room_photo_url,
      r.room_languages AS room_languages, r.room_languages AS languages,
      r.club_name AS club_name, r.club_name_updated_at AS club_name_updated_at,
      (SELECT COUNT(*) FROM room_crew rc WHERE rc.room_id = r.id AND rc.user_uid != r.owner_uid) AS player_count,
      (SELECT COUNT(*) FROM room_crew rc WHERE rc.room_id = r.id AND rc.user_uid != r.owner_uid) AS joined_count,
      (SELECT COUNT(*) FROM room_presence rp WHERE rp.room_id = r.id AND rp.last_seen_at >= ?) AS online_count,
      (SELECT COUNT(*) FROM room_follows rf WHERE rf.room_id = r.id) AS follow_count,
      EXISTS(SELECT 1 FROM room_follows rf WHERE rf.room_id = r.id AND rf.user_uid = ?) AS is_following,
      EXISTS(SELECT 1 FROM room_crew rc WHERE rc.room_id = r.id AND rc.user_uid = ?) AS is_member
    FROM rooms r JOIN users owner ON owner.uid = r.owner_uid WHERE r.id = ?
  `).bind(Math.floor(Date.now() / 1000) - 75, uid, uid, roomId).first();
  if (!room) return null;
  const presenceCutoff = Math.floor(Date.now() / 1000) - 75;
  await env.DB.prepare(
    'DELETE FROM room_presence WHERE room_id = ? AND last_seen_at < ?'
  ).bind(roomId, presenceCutoff).run();
  await env.DB.prepare(`
    DELETE FROM room_mic_seats
    WHERE room_id = ? AND NOT EXISTS (
      SELECT 1 FROM room_presence rp
      WHERE rp.room_id = room_mic_seats.room_id
        AND rp.user_uid = room_mic_seats.user_uid
        AND rp.last_seen_at >= ?
    )
  `).bind(roomId, presenceCutoff).run();
  const activePresence = await env.DB.prepare(
    'SELECT COUNT(*) AS count FROM room_presence WHERE room_id = ?'
  ).bind(roomId).first();
  if (!(activePresence?.count || 0)) {
    await env.DB.prepare('DELETE FROM room_chat_messages WHERE room_id = ?').bind(roomId).run();
  }
  const members = await env.DB.prepare(`
    SELECT rm.seat_no, u.public_id, u.name, u.photo_url, rm.user_uid = ? AS is_me,
      rm.user_uid = ? AS is_owner
    FROM room_members rm JOIN users u ON u.uid = rm.user_uid
    WHERE rm.room_id = ? ORDER BY rm.seat_no ASC
  `).bind(uid, room.owner_uid, roomId).all();
  const seats = Array.from({length:15}, (_, i) => {
    const member = (members.results || []).find(x => x.seat_no === i + 1);
    return member || { seat_no: i + 1, empty: true };
  });
  const micResult = await env.DB.prepare(`
  SELECT ms.seat_no, ms.user_uid, ms.is_muted,
    u.public_id, u.name, u.photo_url,
    EXISTS(
      SELECT 1 FROM room_moderation m
      WHERE m.room_id = ms.room_id
        AND m.target_uid = ms.user_uid
        AND m.action = 'ban'
        AND m.active = 1
    ) AS is_banned,
    ms.user_uid = ? AS is_me,
    ms.user_uid = ? AS is_owner
  FROM room_mic_seats ms
  JOIN users u ON u.uid = ms.user_uid
  WHERE ms.room_id = ?
  ORDER BY ms.seat_no ASC
`).bind(uid, room.owner_uid, roomId).all();

const micSeats = Array.from({ length: 15 }, (_, i) => {
  const member = (micResult.results || []).find(x => x.seat_no === i + 1);
  return member || { seat_no: i + 1, empty: true };
});
  
    await ensureCosmeticsTable(env);

  const crewResult = await env.DB.prepare(`
    SELECT rc.user_uid, rc.joined_at,
      u.public_id, u.name, u.photo_url,
      COALESCE(pc.frame, '') AS frame,
      rc.user_uid = ? AS is_me,
      rc.user_uid = ? AS is_owner,
      (SELECT role FROM room_crew_roles rr
        WHERE rr.room_id = rc.room_id
        AND rr.user_uid = rc.user_uid
        AND rr.role = 'deputy'
        LIMIT 1) AS is_deputy,
      (SELECT role FROM room_crew_roles rr
        WHERE rr.room_id = rc.room_id
        AND rr.user_uid = rc.user_uid
        AND rr.role = 'incharge'
        LIMIT 1) AS is_incharge
    FROM room_crew rc
    JOIN users u ON u.uid = rc.user_uid
    LEFT JOIN profile_cosmetics pc
      ON pc.uid = rc.user_uid
    WHERE rc.room_id = ?
    ORDER BY CASE WHEN rc.user_uid = ? THEN 0 ELSE 1 END,
      rc.joined_at ASC
  `).bind(uid, room.owner_uid, roomId, room.owner_uid).all();

  const visitorsResult = await env.DB.prepare(`
    SELECT rp.user_uid, rp.last_seen_at,
      u.public_id, u.name, u.photo_url,
      COALESCE(pc.frame, '') AS frame,
      COALESCE(pc.entry, '') AS entry,
      EXISTS(
        SELECT 1 FROM room_moderation m
        WHERE m.room_id = rp.room_id
        AND m.target_uid = rp.user_uid
        AND m.action = 'ban' AND m.active = 1
      ) AS is_banned,
      rp.user_uid = ? AS is_me,
      rp.user_uid = ? AS is_owner
    FROM room_presence rp
    JOIN users u ON u.uid = rp.user_uid
    LEFT JOIN profile_cosmetics pc
      ON pc.uid = rp.user_uid
    WHERE rp.room_id = ? AND rp.last_seen_at >= ?
    ORDER BY CASE WHEN rp.user_uid = ? THEN 0 ELSE 1 END,
      rp.last_seen_at DESC
  `).bind(uid, room.owner_uid, roomId, presenceCutoff, uid).all();
  await ensureModeration(env);
  const myRole = await roomRole(env,roomId,uid);
  const permissionRows = await env.DB.prepare('SELECT permission FROM room_permissions WHERE room_id=? AND role=? AND enabled=1').bind(roomId,myRole).all();
  return {
    ...room,
    mic_layout: await getMicLayout(env, roomId),
    mic_mode: await getMicMode(env, roomId),
    my_banned: !!(await env.DB.prepare("SELECT 1 FROM room_moderation WHERE room_id=? AND target_uid=? AND action='ban' AND active=1").bind(roomId,uid).first()),
    my_permissions: myRole === 'leader' ? moderationPermissions : (room.is_member ? (permissionRows.results || []).map(x=>x.permission) : []),
    members: seats,
    mic_seats: micSeats,
    crew: crewResult.results || [],
    visitors: visitorsResult.results || [],
    online_count: (visitorsResult.results || []).length,
  };
}

async function getRoomDetails(env, uid, roomId) {
  await ensureRoomsTables(env);
  const room = await getRoomDetailsData(env, uid, roomId);
  if (!room) return json({ error: 'Room not found' }, 404);

  // Opening another user's room counts as a visit, even if no seat is joined.
  // A user's own room is deliberately excluded from Recently Joined.
  if (room.owner_uid !== uid) {
    await env.DB.prepare(`
      INSERT INTO room_visits (room_id, user_uid, last_visited_at)
      VALUES (?, ?, CURRENT_TIMESTAMP)
      ON CONFLICT(room_id, user_uid)
      DO UPDATE SET last_visited_at = CURRENT_TIMESTAMP
    `).bind(roomId, uid).run();
  }

  return json({ ok: true, room });
}

async function getRooms(env, uid, url) {
  await ensureRoomsTables(env);
  const tab = url.searchParams.get('tab') || 'all';
  const search = (url.searchParams.get('search') || '').trim().slice(0, 80);
  if (!['all','popular','new','my','recently_joined','join','follow','friend'].includes(tab)) return json({ error: 'Invalid room tab' }, 400);
  let order = 'r.created_at DESC';
  let where = [];
  const binds = [];
  if (tab === 'my') { where.push('r.id = (SELECT room_id FROM room_owner_slots WHERE owner_uid = ?)'); binds.push(uid); }
  if (tab === 'recently_joined') {
    where.push('r.owner_uid != ?');
    where.push('EXISTS (SELECT 1 FROM room_visits rv WHERE rv.room_id = r.id AND rv.user_uid = ?)');
    binds.push(uid, uid);
    order = '(SELECT MAX(rv.last_visited_at) FROM room_visits rv WHERE rv.room_id = r.id AND rv.user_uid = ?) DESC';
    binds.push(uid);
  }
  if (tab === 'join') {
    where.push('NOT EXISTS (SELECT 1 FROM room_members rm WHERE rm.room_id = r.id AND rm.user_uid = ?)');
    where.push('r.owner_uid != ?');
    binds.push(uid, uid);
  }
  if (tab === 'follow') {
    where.push('EXISTS (SELECT 1 FROM room_follows rf WHERE rf.room_id = r.id AND rf.user_uid = ?)');
    binds.push(uid);
    order = '(SELECT MAX(rf.created_at) FROM room_follows rf WHERE rf.room_id = r.id AND rf.user_uid = ?) DESC';
    binds.push(uid);
  }
  if (tab === 'friend') {
    where.push(`EXISTS (
      SELECT 1 FROM friendships f
      WHERE (f.user_one_uid = ? AND f.user_two_uid = r.owner_uid)
         OR (f.user_two_uid = ? AND f.user_one_uid = r.owner_uid)
    )`);
    binds.push(uid, uid);
  }
  if (search) { where.push('(r.room_name LIKE ? OR r.id LIKE ?)'); binds.push(`%${search}%`, `%${search}%`); }
  if (tab === 'popular') order = 'player_count DESC, r.created_at DESC';
  const sql = `
    SELECT r.id AS room_id, r.room_name, r.description, r.country, r.created_at,
      owner.public_id AS owner_public_id, owner.name AS owner_name, owner.photo_url AS owner_photo_url,
      r.room_photo_url AS room_photo_url,
      r.room_languages AS room_languages, r.room_languages AS languages,
      r.club_name AS club_name,
      (SELECT COUNT(*) FROM room_crew rc WHERE rc.room_id = r.id AND rc.user_uid != r.owner_uid) AS player_count,
      (SELECT COUNT(*) FROM room_follows rf WHERE rf.room_id = r.id) AS follow_count,
      EXISTS(SELECT 1 FROM room_follows rf WHERE rf.room_id = r.id AND rf.user_uid = ?) AS is_following,
      EXISTS(SELECT 1 FROM room_crew rc WHERE rc.room_id = r.id AND rc.user_uid = ?) AS is_member
    FROM rooms r JOIN users owner ON owner.uid = r.owner_uid
    ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
    ORDER BY ${order} LIMIT 100`;
  const result = await env.DB.prepare(sql).bind(uid, uid, ...binds).all();
  return json({ ok: true, rooms: result.results || [] });
}

async function followRoom(env, uid, body) {
  await ensureRoomsTables(env);
  const roomId = cleanString(body.roomId, 64);
  const action = cleanString(body.action || 'follow', 10).toLowerCase();
  if (!roomId || !['follow','unfollow'].includes(action)) return json({ error: 'Valid roomId and action required' }, 400);
  const room = await env.DB.prepare('SELECT id FROM rooms WHERE id = ?').bind(roomId).first();
  if (!room) return json({ error: 'Room not found' }, 404);
  if (action === 'follow') {
    await env.DB.prepare('INSERT OR IGNORE INTO room_follows (room_id, user_uid) VALUES (?, ?)').bind(roomId, uid).run();
  } else {
    await env.DB.prepare('DELETE FROM room_follows WHERE room_id = ? AND user_uid = ?').bind(roomId, uid).run();
  }
  const count = await env.DB.prepare('SELECT COUNT(*) AS count FROM room_follows WHERE room_id = ?').bind(roomId).first();
  return json({ ok: true, isFollowing: action === 'follow', followCount: count?.count || 0 });
}

async function joinRoom(env, uid, body) {
  await ensureRoomsTables(env);
  const roomId = cleanString(body.roomId, 64);
  if (!roomId) return json({ error: 'Room ID required' }, 400);
  const room = await env.DB.prepare('SELECT id FROM rooms WHERE id = ?').bind(roomId).first();
  if (!room) return json({ error: 'Room not found' }, 404);

  // The owner occupies slot 1. Crew capacity is 1,000 members including the owner.
  const alreadyMember = await env.DB.prepare(
    'SELECT 1 AS ok FROM room_crew WHERE room_id = ? AND user_uid = ?'
  ).bind(roomId, uid).first();

  if (!alreadyMember) {
    const inserted = await env.DB.prepare(`
      INSERT OR IGNORE INTO room_crew (room_id, user_uid)
      SELECT ?, ?
      WHERE (SELECT COUNT(*) FROM room_crew WHERE room_id = ?) < 1000
    `).bind(roomId, uid, roomId).run();

    if (!inserted.meta.changes) {
      const current = await env.DB.prepare(
        'SELECT COUNT(*) AS count FROM room_crew WHERE room_id = ?'
      ).bind(roomId).first();
      if ((current?.count || 0) >= 1000) {
        return json({ error: 'This room Crew is full (1,000/1,000).' }, 409);
      }
    }
  }

  return json({ ok: true, joined: true, room: await getRoomDetailsData(env, uid, roomId) });
}

async function publishRoomState(env, roomId, event) {
  if (!env.ROOM_HUB) return;
  const room = await env.DB.prepare(`
    SELECT r.id AS room_id, r.room_name, r.owner_uid,
      owner.public_id AS owner_public_id, owner.name AS owner_name,
      owner.photo_url AS owner_photo_url, r.room_photo_url
    FROM rooms r JOIN users owner ON owner.uid = r.owner_uid
    WHERE r.id = ?
  `).bind(roomId).first();
  if (!room) return;
  room.mic_layout = await getMicLayout(env, roomId);
  room.mic_mode = await getMicMode(env, roomId);
  const now = Math.floor(Date.now() / 1000);
  const people = await env.DB.prepare(`
    SELECT rp.user_uid, u.public_id, u.name, u.photo_url,
      rp.entered_at, rp.last_seen_at,
      CASE WHEN rp.user_uid = ? THEN 1 ELSE 0 END AS is_owner
    FROM room_presence rp JOIN users u ON u.uid = rp.user_uid
    WHERE rp.room_id = ? AND rp.last_seen_at >= ?
    ORDER BY CASE WHEN rp.user_uid = ? THEN 0 ELSE 1 END, rp.entered_at ASC
  `).bind(room.owner_uid, roomId, now - 75, room.owner_uid).all();
  await env.DB.prepare(`
    DELETE FROM room_mic_seats
    WHERE room_id = ? AND NOT EXISTS (
      SELECT 1 FROM room_presence rp
      WHERE rp.room_id = room_mic_seats.room_id
        AND rp.user_uid = room_mic_seats.user_uid
        AND rp.last_seen_at >= ?
    )
  `).bind(roomId, now - 75).run();
  const micResult = await env.DB.prepare(`
    SELECT ms.seat_no, ms.user_uid, ms.is_muted, u.public_id, u.name, u.photo_url,
      CASE WHEN ms.user_uid = ? THEN 1 ELSE 0 END AS is_owner
    FROM room_mic_seats ms
    JOIN users u ON u.uid = ms.user_uid
    JOIN room_presence rp ON rp.room_id = ms.room_id AND rp.user_uid = ms.user_uid
    WHERE ms.room_id = ? AND rp.last_seen_at >= ?
    ORDER BY ms.seat_no ASC
  `).bind(room.owner_uid, roomId, now - 75).all();
  const micSeats = Array.from({ length: 15 }, (_, index) => {
    const occupied = (micResult.results || []).find(item => item.seat_no === index + 1);
    return occupied || { seat_no: index + 1, empty: true };
  });
  const snapshot = {
    room,
    users: people.results || [],
    mic_seats: micSeats,
    count: people.results?.length || 0,
    updatedAt: Date.now(),
  };
  const id = env.ROOM_HUB.idFromName(roomId);
  const stub = env.ROOM_HUB.get(id);
  try {
    await stub.fetch('https://room-hub.internal/publish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ snapshot, event: event || null }),
    });
  } catch (error) {
    console.error('RoomHub publish failed:', error?.message || error);
  }
}

async function enterRoomPresence(env, uid, body) {
  await ensureRoomsTables(env);
  const roomId = cleanString(body.roomId, 64);
  if (!roomId) return json({ error: 'Room ID required' }, 400);
  const room = await env.DB.prepare('SELECT id FROM rooms WHERE id = ?').bind(roomId).first();
  if (!room) return json({ error: 'Room not found' }, 404);

  await ensureModeration(env);
  const owner = await env.DB.prepare('SELECT owner_uid FROM rooms WHERE id=?').bind(roomId).first();
  const restricted = await env.DB.prepare(`SELECT action FROM room_moderation WHERE room_id=? AND target_uid=? AND active=1 AND action = 'kick' LIMIT 1`).bind(roomId,uid).first();
  if (restricted && owner.owner_uid !== uid) return json({error:'You were kicked from this room.',kicked:true},403);
  const lock = await env.DB.prepare('SELECT code FROM room_locks WHERE room_id=?').bind(roomId).first();
  const alreadyInside = await env.DB.prepare('SELECT 1 FROM room_presence WHERE room_id=? AND user_uid=? AND last_seen_at>=?').bind(roomId,uid,Math.floor(Date.now()/1000)-75).first();
  if (lock && owner.owner_uid !== uid && !alreadyInside && String(body.code || '') !== lock.code)
    return json({error:'Room code required',codeRequired:true},403);
  const now = Math.floor(Date.now() / 1000);
  const nowMs = Date.now();
  const cutoff = now - 75;
  await env.DB.prepare('DELETE FROM room_presence WHERE room_id = ? AND last_seen_at < ?').bind(roomId, cutoff).run();
  const before = await env.DB.prepare('SELECT COUNT(*) AS count FROM room_presence WHERE room_id = ?').bind(roomId).first();
  const existingPresence = await env.DB.prepare(
    'SELECT 1 AS ok FROM room_presence WHERE room_id = ? AND user_uid = ?'
  ).bind(roomId, uid).first();
  if (!(before?.count || 0)) {
    await env.DB.prepare('DELETE FROM room_chat_messages WHERE room_id = ?').bind(roomId).run();
  }
  await env.DB.prepare(`
    INSERT INTO room_presence (room_id, user_uid, last_seen_at, entered_at)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(room_id, user_uid)
    DO UPDATE SET last_seen_at = excluded.last_seen_at
  `).bind(roomId, uid, now, nowMs).run();

  if (!existingPresence) {
    const entrant = await env.DB.prepare('SELECT public_id, name, photo_url FROM users WHERE uid = ?').bind(uid).first();
    const cosmetics = await getCosmetics(env, uid);
    await publishRoomState(env, roomId, {
      type: 'user_entered',
      user: {
        uid, public_id: entrant?.public_id || '', name: entrant?.name || 'User',
        photo_url: entrant?.photo_url || '', entry: cosmetics.entry || ''
      },
      at: Date.now()
    });
  } else {
    await publishRoomState(env, roomId, { type: 'presence_heartbeat', uid, at: Date.now() });
  }
  return json({ ok: true, present: true, room: await getRoomDetailsData(env, uid, roomId) });
}

async function exitRoomPresence(env, uid, body) {
  await ensureRoomsTables(env);
  const roomId = cleanString(body.roomId, 64);
  if (!roomId) return json({ error: 'Room ID required' }, 400);
  const room = await env.DB.prepare('SELECT id FROM rooms WHERE id = ?').bind(roomId).first();
  if (!room) return json({ error: 'Room not found' }, 404);

  await env.DB.batch([
    env.DB.prepare('DELETE FROM room_mic_seats WHERE room_id = ? AND user_uid = ?').bind(roomId, uid),
    env.DB.prepare('DELETE FROM room_presence WHERE room_id = ? AND user_uid = ?').bind(roomId, uid),
  ]);
  const remaining = await env.DB.prepare(
    'SELECT COUNT(*) AS count FROM room_presence WHERE room_id = ? AND last_seen_at >= ?'
  ).bind(roomId, Math.floor(Date.now() / 1000) - 75).first();
  if (!(remaining?.count || 0)) {
    await env.DB.prepare('DELETE FROM room_chat_messages WHERE room_id = ?').bind(roomId).run();
  }
  await publishRoomState(env, roomId, { type: 'user_exited', uid, at: Date.now() });
  return json({ ok: true, exited: true, roomEmpty: !(remaining?.count || 0) });
}


async function updateRoomMic(env, uid, body, ctx) {
  await ensureRoomsTables(env);
  const roomId = cleanString(body.roomId, 64);
  const action = cleanString(body.action, 12).toLowerCase();
  const seatNo = Number(body.seatNo);
  if (!roomId || !['take', 'leave', 'mute', 'unmute'].includes(action)) {
    return json({ error: 'Invalid microphone request.' }, 400);
  }

  const room = await env.DB.prepare('SELECT id FROM rooms WHERE id = ?').bind(roomId).first();
  if (!room) return json({ error: 'Room not found.' }, 404);

  const now = Math.floor(Date.now() / 1000);
  const presence = await env.DB.prepare(`
    SELECT 1 AS ok FROM room_presence
    WHERE room_id = ? AND user_uid = ? AND last_seen_at >= ?
  `).bind(roomId, uid, now - 75).first();
  if (!presence) return json({ error: 'Enter the room before using a microphone.' }, 403);

  await ensureModeration(env);
  const banned = await env.DB.prepare("SELECT 1 FROM room_moderation WHERE room_id=? AND target_uid=? AND action='ban' AND active=1").bind(roomId,uid).first();
  if (banned && action !== 'leave') return json({error:'You are banned from room actions.'},403);

  let assignedSeatNo = null;
  let isMuted = false;

  if (action === 'leave') {
    const current = await env.DB.prepare(
      'SELECT seat_no FROM room_mic_seats WHERE room_id = ? AND user_uid = ?'
    ).bind(roomId, uid).first();
    assignedSeatNo = current?.seat_no ?? null;
    if (current) {
      await env.DB.prepare(
        'DELETE FROM room_mic_seats WHERE room_id = ? AND user_uid = ?'
      ).bind(roomId, uid).run();
    }
  } else if (action === 'mute' || action === 'unmute') {
    const current = await env.DB.prepare(
      'SELECT seat_no, is_muted FROM room_mic_seats WHERE room_id = ? AND user_uid = ?'
    ).bind(roomId, uid).first();
    if (!current) return json({ error: 'Take a microphone seat before changing mute status.' }, 409);

    assignedSeatNo = current.seat_no;
    isMuted = action === 'mute';
    await env.DB.prepare(`
      UPDATE room_mic_seats SET is_muted = ?
      WHERE room_id = ? AND user_uid = ?
    `).bind(isMuted ? 1 : 0, roomId, uid).run();
  } else {
    if (!Number.isInteger(seatNo) || seatNo < 1 || seatNo > await getMicLayout(env, roomId)) {
      return json({ error: 'Invalid microphone number.' }, 400);
    }

    const occupied = await env.DB.prepare(`
      SELECT user_uid FROM room_mic_seats WHERE room_id = ? AND seat_no = ?
    `).bind(roomId, seatNo).first();
    if (occupied && occupied.user_uid !== uid) {
      return json({ error: 'This microphone is already occupied.' }, 409);
    }

    // Taking or moving a seat preserves the current mute state for this user.
    await env.DB.prepare(`
      INSERT INTO room_mic_seats (room_id, user_uid, seat_no)
      SELECT ?, ?, ?
      WHERE NOT EXISTS (
        SELECT 1 FROM room_mic_seats
        WHERE room_id = ? AND seat_no = ? AND user_uid != ?
      )
      ON CONFLICT(room_id, user_uid)
      DO UPDATE SET seat_no = excluded.seat_no, joined_at = CURRENT_TIMESTAMP
      WHERE NOT EXISTS (
        SELECT 1 FROM room_mic_seats occupied
        WHERE occupied.room_id = excluded.room_id
          AND occupied.seat_no = excluded.seat_no
          AND occupied.user_uid != excluded.user_uid
      )
    `).bind(roomId, uid, seatNo, roomId, seatNo, uid).run();

    const assigned = await env.DB.prepare(
      'SELECT seat_no, is_muted FROM room_mic_seats WHERE room_id = ? AND user_uid = ?'
    ).bind(roomId, uid).first();
    if (!assigned || assigned.seat_no !== seatNo) {
      return json({ error: 'This microphone is already occupied.' }, 409);
    }
    assignedSeatNo = assigned.seat_no;
    isMuted = Number(assigned.is_muted) === 1;
  }

  const eventType = {
    take: 'mic_taken',
    leave: 'mic_left',
    mute: 'mic_muted',
    unmute: 'mic_unmuted',
  }[action];
  const event = {
    type: eventType,
    uid,
    seat_no: assignedSeatNo,
    is_muted: action === 'leave' ? null : (isMuted ? 1 : 0),
    at: Date.now(),
  };

  // Acknowledge the microphone write immediately; fan-out continues in background.
  const publishTask = publishRoomState(env, roomId, event);
  if (ctx && typeof ctx.waitUntil === 'function') {
    ctx.waitUntil(publishTask);
  } else {
    await publishTask;
  }

  return json({
    ok: true,
    action,
    seatNo: assignedSeatNo,
    isMuted: action === 'leave' ? false : isMuted,
  });
}

async function getRoomChat(env, uid, roomId) {
  await ensureRoomsTables(env);
  const id = cleanString(roomId, 64);
  if (!id) return json({ error: 'Room ID required' }, 400);
  const presence = await env.DB.prepare(
    'SELECT entered_at, last_seen_at FROM room_presence WHERE room_id = ? AND user_uid = ?'
  ).bind(id, uid).first();
  const now = Math.floor(Date.now() / 1000);
  if (!presence || presence.last_seen_at < now - 75) return json({ error: 'You are not currently in this room.' }, 403);
  const result = await env.DB.prepare(`
    SELECT id, sender_uid, sender_name, sender_photo_url, message,
      reply_to_id, reply_sender_name, reply_message, created_at
    FROM room_chat_messages
    WHERE room_id = ? AND created_at >= ?
    ORDER BY id ASC
  `).bind(id, presence.entered_at || presence.last_seen_at).all();
  return json({ ok: true, messages: result.results || [] });
}

async function sendRoomChatMessage(env, uid, body) {
  await ensureRoomsTables(env);
  const roomId = cleanString(body.roomId, 64);
  const message = cleanString(body.message, 500);
  const replyToId = Number.isInteger(Number(body.replyToId)) ? Number(body.replyToId) : null;
  if (!roomId || !message) return json({ error: 'Room ID and message are required.' }, 400);
  if (message.length > 500) return json({ error: 'Message must be 500 characters or less.' }, 400);
  const now = Date.now();
  const presence = await env.DB.prepare(
    'SELECT 1 AS ok FROM room_presence WHERE room_id = ? AND user_uid = ? AND last_seen_at >= ?'
  ).bind(roomId, uid, Math.floor(now / 1000) - 75).first();
  if (!presence) return json({ error: 'Enter the room before sending a message.' }, 403);
  await ensureModeration(env);
  const banned = await env.DB.prepare("SELECT 1 FROM room_moderation WHERE room_id=? AND target_uid=? AND action='ban' AND active=1").bind(roomId,uid).first();
  if (banned) return json({error:'You are banned from chatting.'},403);
  const user = await env.DB.prepare('SELECT name, photo_url FROM users WHERE uid = ?').bind(uid).first();
  let replyName = '';
  let replyMessage = '';
  if (replyToId) {
    const reply = await env.DB.prepare(`SELECT sender_name, message FROM room_chat_messages WHERE id = ? AND room_id = ?`).bind(replyToId, roomId).first();
    if (reply) { replyName = reply.sender_name || ''; replyMessage = reply.message || ''; }
  }
  const inserted = await env.DB.prepare(`
    INSERT INTO room_chat_messages
      (room_id, sender_uid, sender_name, sender_photo_url, message, reply_to_id, reply_sender_name, reply_message, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).bind(roomId, uid, user?.name || 'User', user?.photo_url || '', message, replyToId, replyName, replyMessage, now).run();
  return json({ ok: true, message: {
    id: inserted.meta?.last_row_id || null, sender_uid: uid,
    sender_name: user?.name || 'User', sender_photo_url: user?.photo_url || '',
    message, reply_to_id: replyToId, reply_sender_name: replyName,
    reply_message: replyMessage, created_at: now
  } }, 201);
}

// Backwards-compatible endpoint: "leave" means leaving the live room, not Crew.
async function leaveRoom(env, uid, body) {
  return exitRoomPresence(env, uid, body);
}

async function setRoomCrewRole(env, uid, body) {
  await ensureRoomsTables(env);
  const roomId = cleanString(body.roomId, 64);
  const targetUid = cleanString(body.userUid, 128);
  const role = cleanString(body.role, 16).toLowerCase();
  if (!roomId || !targetUid || !['deputy','incharge'].includes(role)) return json({ error: 'Room, member and valid role are required' }, 400);
  const room = await env.DB.prepare('SELECT owner_uid FROM rooms WHERE id = ?').bind(roomId).first();
  if (!room) return json({ error: 'Room not found' }, 404);
  if (room.owner_uid !== uid) return json({ error: 'Only the room owner can manage Crew roles' }, 403);
  if (targetUid === uid) return json({ error: 'The room owner already has the Leader role' }, 400);
  const member = await env.DB.prepare('SELECT 1 AS ok FROM room_crew WHERE room_id = ? AND user_uid = ?').bind(roomId, targetUid).first();
  if (!member) return json({ error: 'This user is not a Crew member' }, 404);
  await env.DB.prepare('DELETE FROM room_crew_roles WHERE room_id = ? AND user_uid = ? AND role = ?').bind(roomId, targetUid, role === 'deputy' ? 'incharge' : 'deputy').run();
  await env.DB.prepare(`INSERT OR IGNORE INTO room_crew_roles (room_id, user_uid, role) VALUES (?, ?, ?)`).bind(roomId, targetUid, role).run();
  return json({ ok: true, room: await getRoomDetailsData(env, uid, roomId) });
}

async function removeRoomCrewRole(env, uid, body) {
  await ensureRoomsTables(env);
  const roomId = cleanString(body.roomId, 64);
  const targetUid = cleanString(body.userUid, 128);
  const role = cleanString(body.role, 16).toLowerCase();
  if (!roomId || !targetUid || !['deputy','incharge'].includes(role)) return json({ error: 'Room, member and valid role are required' }, 400);
  const room = await env.DB.prepare('SELECT owner_uid FROM rooms WHERE id = ?').bind(roomId).first();
  if (!room) return json({ error: 'Room not found' }, 404);
  if (room.owner_uid !== uid) return json({ error: 'Only the room owner can manage Crew roles' }, 403);
  await env.DB.prepare('DELETE FROM room_crew_roles WHERE room_id = ? AND user_uid = ? AND role = ?').bind(roomId, targetUid, role).run();
  return json({ ok: true, room: await getRoomDetailsData(env, uid, roomId) });
}

async function removeRoomCrewMember(env, uid, body) {
  await ensureRoomsTables(env);
  const roomId = cleanString(body.roomId, 64);
  const targetUid = cleanString(body.userUid, 128);
  if (!roomId || !targetUid) return json({ error: 'Room and member are required' }, 400);
  const room = await env.DB.prepare('SELECT owner_uid FROM rooms WHERE id = ?').bind(roomId).first();
  if (!room) return json({ error: 'Room not found' }, 404);
  if (room.owner_uid !== uid) return json({ error: 'Only the room owner can remove Crew members' }, 403);
  if (targetUid === uid) return json({ error: 'The room owner cannot be removed from Crew' }, 400);
  await env.DB.batch([
    env.DB.prepare('DELETE FROM room_crew_roles WHERE room_id = ? AND user_uid = ?').bind(roomId, targetUid),
    env.DB.prepare('DELETE FROM room_crew WHERE room_id = ? AND user_uid = ?').bind(roomId, targetUid),
  ]);
  return json({ ok: true, room: await getRoomDetailsData(env, uid, roomId) });
}

async function updateRoomDescription(env, uid, body) {
  await ensureRoomsTables(env);
  const roomId = cleanString(body.roomId, 64);
  if (typeof body.description !== 'string') return json({ error: 'Description is required' }, 400);
  const description = body.description.trim();
  if (description.length > 300) return json({ error: 'Description must be 300 characters or less' }, 400);
  const result = await env.DB.prepare(`UPDATE rooms SET description = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND owner_uid = ?`).bind(description, roomId, uid).run();
  if (!result.meta.changes) return json({ error: 'Room not found or you are not the owner' }, 404);
  return json({ ok: true, description });
}


async function updateRoomSettings(env, uid, body) {
  await ensureRoomsTables(env);
  const roomId = cleanString(body.roomId, 64);
  if (!roomId) return json({ error: 'Room ID is required' }, 400);

  const room = await env.DB.prepare('SELECT * FROM rooms WHERE id = ? AND owner_uid = ?')
    .bind(roomId, uid).first();
  if (!room) return json({ error: 'Room not found or you are not the owner' }, 404);

  const updates = [];
  const values = [];
  if (Object.prototype.hasOwnProperty.call(body, 'roomName')) {
    const roomName = typeof body.roomName === 'string' ? body.roomName.trim() : '';
    if (!roomName) return json({ error: 'Room name is required' }, 400);
    if (roomName.length > 30) return json({ error: 'Room name must be 30 characters or less' }, 400);
    updates.push('room_name = ?'); values.push(roomName);
  }
  if (Object.prototype.hasOwnProperty.call(body, 'languages')) {
    const allowed = ['Urdu','Pashto','Hindi','Arabic','Bangali','English','Turkish','Irani'];
    if (!Array.isArray(body.languages) || body.languages.length > 3 ||
        body.languages.some(x => typeof x !== 'string' || !allowed.includes(x)) ||
        new Set(body.languages).size !== body.languages.length) {
      return json({ error: 'Select up to 3 valid room languages' }, 400);
    }
    updates.push('room_languages = ?'); values.push(JSON.stringify(body.languages));
  }
  if (Object.prototype.hasOwnProperty.call(body, 'roomPhotoUrl')) {
    const photoUrl = typeof body.roomPhotoUrl === 'string' ? body.roomPhotoUrl.trim() : '';
    if (photoUrl && (!/^https:\/\//i.test(photoUrl) || photoUrl.length > 2048)) {
      return json({ error: 'A valid HTTPS Room DP URL is required' }, 400);
    }
    updates.push('room_photo_url = ?'); values.push(photoUrl);
  }
  if (Object.prototype.hasOwnProperty.call(body, 'clubName')) {
    const clubName = typeof body.clubName === 'string' ? body.clubName.trim() : '';
    if (!clubName) return json({ error: 'Club name is required' }, 400);
    if (clubName.length > 6) return json({ error: 'Club name must be 6 characters or less' }, 400);
    const allowedToChange = !room.club_name_updated_at ||
      (await env.DB.prepare("SELECT datetime(?) <= datetime('now', '-30 days') AS allowed")
        .bind(room.club_name_updated_at).first())?.allowed === 1;
    if (!allowedToChange) {
      const next = await env.DB.prepare("SELECT datetime(?, '+30 days') AS next_change_at")
        .bind(room.club_name_updated_at).first();
      return json({ error: 'Club name can only be changed once every 30 days', nextChangeAt: next?.next_change_at || null }, 429);
    }
    if (clubName !== (room.club_name || '')) {
      const clubUpdate = await env.DB.prepare(`
        UPDATE rooms SET club_name = ?, club_name_updated_at = CURRENT_TIMESTAMP,
          updated_at = CURRENT_TIMESTAMP
        WHERE id = ? AND owner_uid = ?
          AND (club_name_updated_at IS NULL OR datetime(club_name_updated_at) <= datetime('now', '-30 days'))
      `).bind(clubName, roomId, uid).run();
      if (!clubUpdate.meta.changes) {
        const next = await env.DB.prepare("SELECT datetime(club_name_updated_at, '+30 days') AS next_change_at FROM rooms WHERE id = ?")
          .bind(roomId).first();
        return json({ error: 'Club name can only be changed once every 30 days', nextChangeAt: next?.next_change_at || null }, 429);
      }
    }
  }

  if (updates.length) {
    updates.push('updated_at = CURRENT_TIMESTAMP');
    await env.DB.prepare(`UPDATE rooms SET ${updates.join(', ')} WHERE id = ? AND owner_uid = ?`)
      .bind(...values, roomId, uid).run();
  }
  const updated = await getRoomDetailsData(env, uid, roomId);
  return json({ ok: true, room: updated });
}


// -------------------------------------
// ZEGO TOKEN04
// -------------------------------------
function zegoBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function zegoPackBytes(bytes) {
  const packed = new Uint8Array(2 + bytes.length);
  new DataView(packed.buffer).setUint16(0, bytes.length, false);
  packed.set(bytes, 2);
  return packed;
}

async function generateZegoToken04(appId, userId, serverSecret, effectiveSeconds, payload) {
  if (!Number.isSafeInteger(appId) || appId <= 0) {
    throw new Error("Invalid ZEGO App ID");
  }
  if (!userId || userId.length > 64) {
    throw new Error("Invalid ZEGO user ID");
  }
  if (!serverSecret || serverSecret.length !== 32) {
    throw new Error("ZEGO Server Secret must be 32 characters");
  }

  const now = Math.floor(Date.now() / 1000);
  const expire = now + effectiveSeconds;

  const nonceBytes = new Uint8Array(4);
  crypto.getRandomValues(nonceBytes);
  const nonce = new DataView(nonceBytes.buffer).getInt32(0, false);

  const content = JSON.stringify({
    app_id: appId,
    user_id: userId,
    ctime: now,
    expire,
    nonce,
    payload,
  });

  const iv = new Uint8Array(16);
  crypto.getRandomValues(iv);

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(serverSecret),
    { name: "AES-CBC" },
    false,
    ["encrypt"]
  );

  const encrypted = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-CBC", iv },
      key,
      new TextEncoder().encode(content)
    )
  );

  const packedIv = zegoPackBytes(iv);
  const packedContent = zegoPackBytes(encrypted);

  const output = new Uint8Array(
    8 + packedIv.length + packedContent.length
  );

  new DataView(output.buffer).setBigUint64(0, BigInt(expire), false);
  output.set(packedIv, 8);
  output.set(packedContent, 8 + packedIv.length);

  return "04" + zegoBase64(output);
}

async function zegoUserIdFromFirebaseUid(uid) {
  const digest = new Uint8Array(
    await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(uid)
    )
  );

  return Array.from(
    digest.slice(0, 16),
    byte => byte.toString(16).padStart(2, "0")
  ).join("");
}




// -------------------------------------
// ROOM MICROPHONE INVITATIONS
// -------------------------------------
let micInvitesReady = false;
async function ensureMicInvites(env) {
  if (micInvitesReady) return;
  await initializeMicInvites(env);
  micInvitesReady = true;
}

async function initializeMicInvites(env) {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS room_mic_invites (
    id TEXT PRIMARY KEY, room_id TEXT NOT NULL, sender_uid TEXT NOT NULL,
    receiver_uid TEXT NOT NULL, seat_no INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
    FOREIGN KEY(room_id) REFERENCES rooms(id) ON DELETE CASCADE
  )`).run();
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_mic_invites_receiver
    ON room_mic_invites(room_id, receiver_uid, status)`).run();
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_mic_invites_sender
    ON room_mic_invites(room_id, sender_uid, status)`).run();
}

async function micInviteRole(env, roomId, uid) {
  const row = await env.DB.prepare(`SELECT CASE
    WHEN r.owner_uid = ? THEN 'Leader'
    WHEN EXISTS(SELECT 1 FROM room_crew_roles cr WHERE cr.room_id = r.id AND cr.user_uid = ? AND cr.role = 'deputy') THEN 'Deputy'
    WHEN EXISTS(SELECT 1 FROM room_crew_roles cr WHERE cr.room_id = r.id AND cr.user_uid = ? AND cr.role = 'incharge') THEN 'Incharge'
    ELSE '' END AS role FROM rooms r WHERE r.id = ?`)
    .bind(uid, uid, uid, roomId).first();
  return row?.role || '';
}

async function micInviteApi(env, uid, body, operation, ctx) {
  await ensureRoomsTables(env);
  await ensureMicInvites(env);
  const roomId = cleanString(body.roomId, 64);
  const now = Math.floor(Date.now() / 1000);
  if (!roomId) return json({error: 'Room ID required'}, 400);
  const present = await env.DB.prepare(`SELECT 1 AS ok FROM room_presence
    WHERE room_id = ? AND user_uid = ? AND last_seen_at >= ?`)
    .bind(roomId, uid, now - 75).first();
  if (!present) return json({error: 'Enter the room first'}, 403);
  await env.DB.prepare(`UPDATE room_mic_invites SET status = 'expired', updated_at = ?
    WHERE room_id = ? AND status = 'pending' AND created_at < ?`)
    .bind(now, roomId, now - 60).run();

  if (operation === 'poll') {
    const incoming = await env.DB.prepare(`SELECT i.id, i.seat_no, i.created_at,
      u.name AS sender_name, u.photo_url AS sender_photo_url,
      CASE WHEN r.owner_uid = i.sender_uid THEN 'Leader'
        WHEN EXISTS(SELECT 1 FROM room_crew_roles cr WHERE cr.room_id = i.room_id AND cr.user_uid = i.sender_uid AND cr.role = 'deputy') THEN 'Deputy'
        WHEN EXISTS(SELECT 1 FROM room_crew_roles cr WHERE cr.room_id = i.room_id AND cr.user_uid = i.sender_uid AND cr.role = 'incharge') THEN 'Incharge'
        ELSE '' END AS sender_role
      FROM room_mic_invites i JOIN users u ON u.uid = i.sender_uid
      JOIN rooms r ON r.id = i.room_id
      WHERE i.room_id = ? AND i.receiver_uid = ? AND i.status = 'pending'
      ORDER BY i.created_at ASC LIMIT 10`).bind(roomId, uid).all();
    const results = await env.DB.prepare(`SELECT i.id, i.status, u.name AS receiver_name
      FROM room_mic_invites i JOIN users u ON u.uid = i.receiver_uid
      WHERE i.room_id = ? AND i.sender_uid = ? AND i.status IN ('ignored','accepted','expired')
      ORDER BY i.updated_at ASC LIMIT 30`).bind(roomId, uid).all();
    return json({ok: true, incoming: incoming.results || [], results: results.results || []});
  }

  if (operation === 'ack') {
    const id = cleanString(body.inviteId, 64);
    await env.DB.prepare(`UPDATE room_mic_invites SET status = 'delivered', updated_at = ?
      WHERE id = ? AND room_id = ? AND sender_uid = ? AND status IN ('ignored','accepted','expired')`)
      .bind(now, id, roomId, uid).run();
    return json({ok: true});
  }

  if (operation === 'send') {
    const role = await micInviteRole(env, roomId, uid);
    if (!await roomAllowed(env,roomId,uid,'invite_mic')) return json({error: 'Permission denied'}, 403);
    const target = cleanString(body.userUid, 128);
    const seat = Number(body.seatNo);
    if (!target || target === uid || !Number.isInteger(seat) || seat < 1 || seat > 15)
      return json({error: 'Invalid user or microphone'}, 400);
    const banned = await env.DB.prepare("SELECT 1 FROM room_moderation WHERE room_id=? AND target_uid=? AND action='ban' AND active=1").bind(roomId,target).first();
    if (banned) return json({error:'User is banned'},403);
    const available = await env.DB.prepare(`SELECT 1 AS ok WHERE
      EXISTS(SELECT 1 FROM room_presence WHERE room_id = ? AND user_uid = ? AND last_seen_at >= ?)
      AND NOT EXISTS(SELECT 1 FROM room_mic_seats WHERE room_id = ? AND seat_no = ?)
      AND NOT EXISTS(SELECT 1 FROM room_mic_seats WHERE room_id = ? AND user_uid = ?)`)
      .bind(roomId, target, now - 75, roomId, seat, roomId, target).first();
    if (!available) return json({error: 'User or microphone is unavailable'}, 409);
    const id = crypto.randomUUID();
    await env.DB.batch([
      env.DB.prepare(`UPDATE room_mic_invites SET status = 'expired', updated_at = ?
        WHERE room_id = ? AND receiver_uid = ? AND status = 'pending'`).bind(now, roomId, target),
      env.DB.prepare(`INSERT INTO room_mic_invites
        (id,room_id,sender_uid,receiver_uid,seat_no,status,created_at,updated_at)
        VALUES (?,?,?,?,?,'pending',?,?)`).bind(id,roomId,uid,target,seat,now,now)
    ]);
    return json({ok: true, inviteId: id});
  }

  if (operation === 'respond') {
    const id = cleanString(body.inviteId, 64);
    const action = cleanString(body.action, 12).toLowerCase();
    if (!id || !['invite','ignore'].includes(action)) return json({error: 'Invalid response'}, 400);
    const invite = await env.DB.prepare(`SELECT * FROM room_mic_invites
      WHERE id = ? AND room_id = ? AND receiver_uid = ? AND status = 'pending'`)
      .bind(id,roomId,uid).first();
    if (!invite) return json({error: 'Invitation expired or already handled'}, 409);
    if (action === 'ignore') {
      const res = await env.DB.prepare(`UPDATE room_mic_invites SET status = 'ignored', updated_at = ?
        WHERE id = ? AND receiver_uid = ? AND status = 'pending'`).bind(now,id,uid).run();
      if (!res.meta.changes) return json({error: 'Invitation already handled'}, 409);
      return json({ok: true});
    }
    const banned = await env.DB.prepare("SELECT 1 FROM room_moderation WHERE room_id=? AND target_uid=? AND action='ban' AND active=1").bind(roomId,uid).first();
    if (banned) return json({error:'You are banned from room actions'},403);
    if (!(await roomAllowed(env, roomId, invite.sender_uid, 'invite_mic')))
      return json({error: 'Inviter no longer has permission'}, 403);
    // The conditional insert and status update execute in one D1 transaction.
    const results = await env.DB.batch([
      env.DB.prepare(`INSERT OR IGNORE INTO room_mic_seats (room_id,user_uid,seat_no,is_muted)
        SELECT i.room_id,i.receiver_uid,i.seat_no,0 FROM room_mic_invites i
        WHERE i.id = ? AND i.receiver_uid = ? AND i.status = 'pending'
          AND i.created_at >= ?
          AND EXISTS(SELECT 1 FROM room_presence p WHERE p.room_id = i.room_id AND p.user_uid = i.receiver_uid AND p.last_seen_at >= ?)
`)
        .bind(id,uid,now-60,now-75),
      env.DB.prepare(`UPDATE room_mic_invites SET status = 'accepted', updated_at = ?
        WHERE id = ? AND receiver_uid = ? AND status = 'pending' AND changes() = 1`)
        .bind(now,id,uid)
    ]);
    if (!results[0]?.meta?.changes || !results[1]?.meta?.changes)
      return json({error: 'Microphone is no longer available'}, 409);
    const task = publishRoomState(env, roomId, {type:'mic_taken',uid,seat_no:invite.seat_no,is_muted:0,at:Date.now()});
    if (ctx?.waitUntil) ctx.waitUntil(task); else await task;
    return json({ok:true, seatNo:invite.seat_no});
  }
  return json({error:'Invalid operation'},400);
}

// -------------------------------------
// MAIN WORKER
// -------------------------------------


// Room moderation and role permissions
let moderationReady = false;
async function ensureModeration(env) {
  if (moderationReady) return;
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS room_permissions (
      room_id TEXT NOT NULL, role TEXT NOT NULL, permission TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(room_id,role,permission))`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS room_moderation (
      id INTEGER PRIMARY KEY AUTOINCREMENT, room_id TEXT NOT NULL,
      target_uid TEXT NOT NULL, actor_uid TEXT NOT NULL, action TEXT NOT NULL,
      active INTEGER NOT NULL DEFAULT 1, actor_role TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_room_mod ON room_moderation(room_id,target_uid,action,active)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS room_locks (
      room_id TEXT PRIMARY KEY, code TEXT NOT NULL)`)
  ]);
  moderationReady = true;
}
const moderationPermissions = ['give_mic','remove_mic','mute_mic','invite_mic','kick','ban','unban','room_lock','view_records','invite_crew'];
async function getMicMode(env, roomId) {
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS room_mic_modes (room_id TEXT PRIMARY KEY, mode TEXT NOT NULL)').run();
  const row = await env.DB.prepare('SELECT mode FROM room_mic_modes WHERE room_id=?').bind(roomId).first();
  return row?.mode || '';
}
async function getMicLayout(env, roomId) {
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS room_mic_layout (room_id TEXT PRIMARY KEY, seats INTEGER NOT NULL)').run();
  const row = await env.DB.prepare('SELECT seats FROM room_mic_layout WHERE room_id=?').bind(roomId).first();
  return [5,10,11,12,15].includes(Number(row?.seats)) ? Number(row.seats) : 15;
}
async function setMicLayout(env, uid, body, ctx) {
  await ensureRoomsTables(env);
  await ensureModeration(env);
  const roomId = cleanString(body.roomId,64), seats = Number(body.seats);
  const modes = {'chat5':5,'broadcast5':5,'chat10':10,'team10':10,'broadcast11':11,'chat15':15};
  const mode = typeof body.mode === 'string' ? body.mode : '';
  if (!roomId || ![5,10,11,12,15].includes(seats) || (mode && modes[mode] !== seats)) return json({error:'Invalid layout'},400);
  const role = await roomRole(env,roomId,uid);
  if (!['leader','deputy','incharge'].includes(role)) return json({error:'Not allowed'},403);
  await getMicLayout(env,roomId);
  await getMicMode(env,roomId);
  await env.DB.batch([
    env.DB.prepare('INSERT INTO room_mic_layout(room_id,seats) VALUES(?,?) ON CONFLICT(room_id) DO UPDATE SET seats=excluded.seats').bind(roomId,seats),
    env.DB.prepare('INSERT INTO room_mic_modes(room_id,mode) VALUES(?,?) ON CONFLICT(room_id) DO UPDATE SET mode=excluded.mode').bind(roomId,mode),
    env.DB.prepare('DELETE FROM room_mic_seats WHERE room_id=? AND seat_no>?').bind(roomId,seats)
  ]);
  const task = publishRoomState(env,roomId,{type:'layout'});
  if (ctx?.waitUntil) ctx.waitUntil(task); else await task;
  return json({ok:true,seats,mode});
}
async function roomRole(env, roomId, uid) {
  const r = await env.DB.prepare(`SELECT CASE WHEN r.owner_uid = ? THEN 'leader'
    WHEN EXISTS(SELECT 1 FROM room_crew_roles c WHERE c.room_id=r.id AND c.user_uid=? AND c.role='deputy') THEN 'deputy'
    WHEN EXISTS(SELECT 1 FROM room_crew_roles c WHERE c.room_id=r.id AND c.user_uid=? AND c.role='incharge') THEN 'incharge'
    ELSE 'crew' END AS role FROM rooms r WHERE r.id=?`).bind(uid,uid,uid,roomId).first();
  return r?.role || '';
}
async function roomAllowed(env, roomId, uid, permission) {
  await ensureModeration(env);
  const role = await roomRole(env,roomId,uid);
  if (role === 'leader') return true;
  if (!role || role === 'crew') return false;
  const member = await env.DB.prepare('SELECT 1 FROM room_crew WHERE room_id=? AND user_uid=?').bind(roomId,uid).first();
  if (!member) return false;
  const row = await env.DB.prepare('SELECT enabled FROM room_permissions WHERE room_id=? AND role=? AND permission=?').bind(roomId,role,permission).first();
  return Number(row?.enabled) === 1;
}
async function roomModeration(env, uid, body, ctx) {
  await ensureRoomsTables(env); await ensureModeration(env);
  const roomId = cleanString(body.roomId,64), op = cleanString(body.operation,32);
  const room = await env.DB.prepare('SELECT owner_uid FROM rooms WHERE id=?').bind(roomId).first();
  if (!room) return json({error:'Room not found'},404);
  const owner = room.owner_uid === uid;
  if (op === 'access') {
    const role = await roomRole(env,roomId,uid);
    const permissions = [];
    for (const p of moderationPermissions) if (await roomAllowed(env,roomId,uid,p)) permissions.push(p);
    return json({ok:true,role,permissions});
  }
  if (op === 'permissions') {
    if (!owner) return json({error:'Leader only'},403);
    const rows = await env.DB.prepare('SELECT role,permission,enabled FROM room_permissions WHERE room_id=?').bind(roomId).all();
    return json({ok:true, permissions:rows.results || []});
  }
  if (op === 'set_permission') {
    if (!owner) return json({error:'Leader only'},403);
    const role=cleanString(body.role,16), permission=cleanString(body.permission,32);
    if (!['deputy','incharge','crew'].includes(role) || !moderationPermissions.includes(permission) || typeof body.enabled !== 'boolean')
      return json({error:'Invalid permission'},400);
    await env.DB.prepare(`INSERT INTO room_permissions(room_id,role,permission,enabled) VALUES(?,?,?,?)
      ON CONFLICT(room_id,role,permission) DO UPDATE SET enabled=excluded.enabled`).bind(roomId,role,permission,body.enabled?1:0).run();
    return json({ok:true});
  }
  if (op === 'lock') {
    if (!await roomAllowed(env,roomId,uid,'room_lock')) return json({error:'Permission denied'},403);
    if (body.enabled === false) await env.DB.prepare('DELETE FROM room_locks WHERE room_id=?').bind(roomId).run();
    else {
      const code=cleanString(body.code,8);
      if (!/^\d{8}$/.test(code)) return json({error:'Enter an 8 digit code'},400);
      await env.DB.prepare('INSERT INTO room_locks(room_id,code) VALUES(?,?) ON CONFLICT(room_id) DO UPDATE SET code=excluded.code').bind(roomId,code).run();
    }
    return json({ok:true});
  }
  if (op === 'lock_status') {
    const lock=await env.DB.prepare('SELECT 1 AS locked FROM room_locks WHERE room_id=?').bind(roomId).first();
    return json({ok:true,locked:!!lock});
  }
  if (op === 'records') {
    if (!await roomAllowed(env,roomId,uid,'view_records') && !await roomAllowed(env,roomId,uid,'kick') && !await roomAllowed(env,roomId,uid,'ban') && !await roomAllowed(env,roomId,uid,'unban')) return json({error:'Permission denied'},403);
    const rows=await env.DB.prepare(`SELECT m.id,m.action,m.active,m.created_at,m.target_uid,m.actor_uid,
      u.name,u.photo_url,u.public_id,a.name AS actor_name,
      m.actor_role AS actor_role
      FROM room_moderation m JOIN users u ON u.uid=m.target_uid
      LEFT JOIN users a ON a.uid=m.actor_uid JOIN rooms r ON r.id=m.room_id
      WHERE m.room_id=? ORDER BY m.id DESC LIMIT 1000`).bind(roomId).all();
    return json({ok:true,records:rows.results || []});
  }
  const action=cleanString(body.action,20), target=cleanString(body.userUid,128);
  if (op !== 'action' || !['kick','ban','unban','unkick','remove_mic','give_mic','mute_mic'].includes(action) || !target)
    return json({error:'Invalid action'},400);
  const permission=({kick:'kick',ban:'ban',unban:'unban',unkick:'kick',remove_mic:'remove_mic',give_mic:'give_mic',mute_mic:'mute_mic'})[action];
  if (!await roomAllowed(env,roomId,uid,permission)) return json({error:'Permission denied'},403);
  if (target === room.owner_uid || target === uid) return json({error:'Cannot target this user'},400);
  const user=await env.DB.prepare('SELECT uid FROM users WHERE uid=?').bind(target).first();
  if (!user) return json({error:'User not found'},404);
  const targetRole=await roomRole(env,roomId,target), actorRole=await roomRole(env,roomId,uid);
  if (!owner && (targetRole==='deputy' || (targetRole==='incharge' && actorRole!=='deputy')))
    return json({error:'Cannot moderate this role'},403);
  if (action==='give_mic' || action==='mute_mic') {
    const present=await env.DB.prepare('SELECT 1 FROM room_presence WHERE room_id=? AND user_uid=? AND last_seen_at>=?').bind(roomId,target,Math.floor(Date.now()/1000)-75).first();
    if (!present) return json({error:'User is not in room'},409);
    if (action==='mute_mic') {
      const result=await env.DB.prepare('UPDATE room_mic_seats SET is_muted=1 WHERE room_id=? AND user_uid=?').bind(roomId,target).run();
      if (!result.meta.changes) return json({error:'User is not on mic'},409);
    } else {
      const seat=Number(body.seatNo);
      if (!Number.isInteger(seat) || seat<1 || seat>15) return json({error:'Choose a mic seat'},400);
      const result=await env.DB.prepare('INSERT OR IGNORE INTO room_mic_seats(room_id,user_uid,seat_no,is_muted) VALUES(?,?,?,0)').bind(roomId,target,seat).run();
      if (!result.meta.changes) return json({error:'Mic or user already seated'},409);
    }
    await env.DB.prepare('INSERT INTO room_moderation(room_id,target_uid,actor_uid,action,active,actor_role) VALUES(?,?,?,?,0,?)')
      .bind(roomId,target,uid,action,actorRole[0].toUpperCase()+actorRole.slice(1)).run();
    const task=publishRoomState(env,roomId,{type:'moderation',action,uid:target,at:Date.now()});
    if (ctx?.waitUntil) ctx.waitUntil(task); else await task;
    return json({ok:true});
  }
  const statements=[];
  if (action==='unban' || action==='unkick') {
    statements.push(env.DB.prepare('UPDATE room_moderation SET active=0 WHERE room_id=? AND target_uid=? AND action=? AND active=1').bind(roomId,target,action==='unban'?'ban':'kick'));
    statements.push(env.DB.prepare('INSERT INTO room_moderation(room_id,target_uid,actor_uid,action,active,actor_role) VALUES(?,?,?,?,0,?)').bind(roomId,target,uid,action,actorRole[0].toUpperCase()+actorRole.slice(1)));
  } else {
    if (action==='kick') {
      statements.push(env.DB.prepare('DELETE FROM room_presence WHERE room_id=? AND user_uid=?').bind(roomId,target));
    }
    statements.push(env.DB.prepare('DELETE FROM room_mic_seats WHERE room_id=? AND user_uid=?').bind(roomId,target));
    statements.push(env.DB.prepare('INSERT INTO room_moderation(room_id,target_uid,actor_uid,action,active,actor_role) VALUES(?,?,?,?,?,?)').bind(roomId,target,uid,action,action==='remove_mic'?0:1,actorRole[0].toUpperCase()+actorRole.slice(1)));
  }
  await env.DB.batch(statements);
  const task=publishRoomState(env,roomId,{type:'moderation',action,uid:target,at:Date.now()});
  if (ctx?.waitUntil) ctx.waitUntil(task); else await task;
  return json({ok:true});
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeaders,
      });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/health" && request.method === "GET") {
      return json({
        ok: true,
        service: "Hapi Tash API",
      });
    }

    // Authenticated live room WebSocket endpoint.
    if (path === "/rooms/live" && request.method === "GET") {
      const authorization = request.headers.get("Authorization") || "";
      const tokenMatch = authorization.match(/^Bearer (.+)$/i);
      if (!tokenMatch) return json({ error: "Login required" }, 401);
      let liveClaims;
      try { liveClaims = await verifyFirebaseToken(tokenMatch[1]); }
      catch { return json({ error: "Invalid or expired Firebase token" }, 401); }
      const roomId = cleanString(url.searchParams.get("roomId"), 64);
      if (!roomId) return json({ error: "Room ID required" }, 400);
      const present = await env.DB.prepare(`
        SELECT 1 AS ok FROM room_presence
        WHERE room_id = ? AND user_uid = ? AND last_seen_at >= ?
      `).bind(roomId, liveClaims.sub, Math.floor(Date.now() / 1000) - 75).first();
      if (!present) return json({ error: "Enter the room before connecting." }, 403);
      if (!env.ROOM_HUB) return json({ error: "Room live service is not configured." }, 503);
      const hubId = env.ROOM_HUB.idFromName(roomId);
      const hub = env.ROOM_HUB.get(hubId);
      const headers = new Headers(request.headers);
      headers.set("X-Hapi-Room-Id", roomId);
      headers.set("X-Hapi-User-Uid", liveClaims.sub);
      return hub.fetch(new Request("https://room-hub.internal/connect", {
        method: "GET", headers,
      }));
    }

    const allowedRoutes = [
      "/profile",
      "/friends",
      "/friends/request",
      "/friends/requests",
      "/friends/requests/count",
      "/friends/requests/read",
      "/friends/status",
      "/friends/respond",
      "/friends/nickname",
      "/friends/delete",
      "/messages/send",
      "/messages/conversations",
      "/messages/chat",
      "/messages/read",
      "/messages/count",
      "/messages/unread",
      "/rooms",
      "/rooms/create",
      "/rooms/detail",
      "/rooms/follow",
      "/rooms/join",
      "/rooms/enter",
      "/rooms/heartbeat",
      "/rooms/mic",
      "/rooms/reaction",
      "/rooms/mic/invites",
      "/rooms/exit",
      "/rooms/leave",
      "/rooms/chat",
      "/rooms/chat/send",
      "/rooms/description",
      "/rooms/settings",
      "/rooms/moderation",
      "/rooms/mic-layout",
      "/rooms/crew/role",
      "/rooms/crew/role/remove",
      "/rooms/crew/remove",
      "/profile/me",
      "/zego/token",
      "/zego/room-token",
    ];

    if (!allowedRoutes.includes(path)) {
      return json({ error: "Not found" }, 404);
    }

    const authorization = request.headers.get("Authorization") || "";
    const match = authorization.match(/^Bearer (.+)$/i);

    if (!match) {
      return json({ error: "Login required" }, 401);
    }

    let claims;

    try {
      claims = await verifyFirebaseToken(match[1]);
    } catch {
      return json({
        error: "Invalid or expired Firebase token",
      }, 401);
    }

    const uid = claims.sub;

    try {
            // ZEGO LIVE AUDIO TOKEN
      if (path === "/rooms/mic/invites" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await micInviteApi(env, uid, body, cleanString(body.operation, 12), ctx);
      }

      if (path === "/zego/room-token" && request.method === "POST") {
        await ensureRoomsTables(env);
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);

        const roomId = cleanString(body.roomId, 64);
        if (!roomId) return json({ error: "Room ID required" }, 400);

        const appId = Number(env.ZEGO_APP_ID);
        const serverSecret = env.ZEGO_SERVER_SECRET;

        if (!appId || !serverSecret) {
          return json({ error: "ZEGO server configuration is missing." }, 503);
        }

        const cutoff = Math.floor(Date.now() / 1000) - 75;

        const present = await env.DB.prepare(`
          SELECT 1 AS ok FROM room_presence
          WHERE room_id = ? AND user_uid = ? AND last_seen_at >= ?
        `).bind(roomId, uid, cutoff).first();

        if (!present) {
          return json({
            error: "Enter the room before requesting a voice token."
          }, 403);
        }

        const micSeat = await env.DB.prepare(`
          SELECT seat_no, is_muted FROM room_mic_seats
          WHERE room_id = ? AND user_uid = ?
        `).bind(roomId, uid).first();

        const userId = await zegoUserIdFromFirebaseUid(uid);

        const rtcPayload = JSON.stringify({
          room_id: roomId,
          privilege: {
            "1": 1,
            "2": micSeat ? 1 : 0
          },
          stream_id_list: null
        });

        const token = await generateZegoToken04(
          appId,
          userId,
          serverSecret,
          3600,
          rtcPayload
        );

        return json({
          ok: true,
          appId,
          roomId,
          userId,
          token,
          expiresIn: 3600,
          canPublish: !!micSeat,
          isMuted: !!micSeat && Number(micSeat.is_muted) === 1,
          seatNo: micSeat?.seat_no ?? null
        });
      }
      // ROOM API
      if (path === "/rooms" && request.method === "GET") {
        return await getRooms(env, uid, url);
      }
      if (path === "/rooms/create" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await createRoom(env, uid, body);
      }
      if (path === "/rooms/detail" && request.method === "GET") {
        return await getRoomDetails(env, uid, url.searchParams.get("roomId"));
      }
      if (path === "/rooms/follow" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await followRoom(env, uid, body);
      }
      if (path === "/rooms/join" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await joinRoom(env, uid, body);
      }
      if ((path === "/rooms/enter" || path === "/rooms/heartbeat") && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await enterRoomPresence(env, uid, body);
      }
      if (path === "/rooms/mic" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await updateRoomMic(env, uid, body, ctx);
      }
      if ((path === "/rooms/exit" || path === "/rooms/leave") && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await leaveRoom(env, uid, body);
      }
      if (path === "/rooms/reaction" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({error: "Invalid body"}, 400);
        const roomId = cleanString(body.roomId, 64);
        const reaction = Number(body.reaction);
        if (!roomId || !Number.isInteger(reaction) || reaction < 0 || reaction > 15)
          return json({error: "Invalid reaction"}, 400);
        await ensureModeration(env);
        const seat = await env.DB.prepare(`SELECT ms.seat_no FROM room_mic_seats ms
          JOIN room_presence rp ON rp.room_id=ms.room_id AND rp.user_uid=ms.user_uid
          WHERE ms.room_id=? AND ms.user_uid=? AND rp.last_seen_at>=?`)
          .bind(roomId, uid, Math.floor(Date.now()/1000)-75).first();
        const banned = await env.DB.prepare("SELECT 1 FROM room_moderation WHERE room_id=? AND target_uid=? AND action='ban' AND active=1").bind(roomId,uid).first();
        if (!seat || banned) return json({error: "Reaction requires a mic seat"}, 403);
        if (!env.ROOM_HUB) return json({error: "Room live service unavailable"}, 503);
        const hub = env.ROOM_HUB.get(env.ROOM_HUB.idFromName(roomId));
        const result = await hub.fetch("https://room-hub.internal/reaction", {
          method: "POST", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({uid, seatNo: seat.seat_no, reaction, at: Date.now()})
        });
        if (!result.ok) return json({error: "Reaction unavailable"}, 503);
        return json({ok: true});
      }
      if (path === "/rooms/chat" && request.method === "GET") {
        return await getRoomChat(env, uid, url.searchParams.get("roomId"));
      }
      if (path === "/rooms/chat/send" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await sendRoomChatMessage(env, uid, body);
      }
      if (path === "/rooms/description" && request.method === "PATCH") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await updateRoomDescription(env, uid, body);
      }
      if (path === "/rooms/settings" && request.method === "PATCH") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await updateRoomSettings(env, uid, body);
      }
      if (path === "/rooms/mic-layout" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({error:"Invalid body"},400);
        return await setMicLayout(env,uid,body,ctx);
      }
      if (path === "/rooms/moderation" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({error:"Invalid request body"},400);
        return await roomModeration(env,uid,body,ctx);
      }
      if (path === "/rooms/crew/role" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await setRoomCrewRole(env, uid, body);
      }
      if (path === "/rooms/crew/role/remove" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await removeRoomCrewRole(env, uid, body);
      }
      if (path === "/rooms/crew/remove" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await removeRoomCrewMember(env, uid, body);
      }

      // PROFILE API

      if (path === "/profile/me" && request.method === "GET") {
        const profile = await getOwnProfile(env, uid);
        if (!profile) return json({ error: "Profile not found" }, 404);
        return json({ ok: true, profile });
      }

      if (path === "/profile" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);

        let profile = await getOwnProfile(env, uid);
        if (!profile) profile = await createProfile(env, uid, claims, body);

        return json({ ok: true, profile });
      }

            if (path === "/profile" && request.method === "PATCH") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);

        const existing = await getOwnProfile(env, uid);
        if (!existing) return json({ error: "Profile not found" }, 404);

        if (body.cosmetics && typeof body.cosmetics === "object") {
          const c = body.cosmetics;

          await ensureCosmeticsTable(env);
          const fields = ['frame', 'card', 'ornament', 'theme', 'entry'];
          const provided = fields.filter(key => Object.prototype.hasOwnProperty.call(c, key));
          if (provided.length) {
            const values = provided.map(key => cleanString(c[key], 100));
            await env.DB.prepare(`
              INSERT INTO profile_cosmetics (uid) VALUES (?)
              ON CONFLICT(uid) DO NOTHING
            `).bind(uid).run();
            await env.DB.prepare(`
              UPDATE profile_cosmetics SET ${provided.map(key => `${key} = ?`).join(', ')}
              WHERE uid = ?
            `).bind(...values, uid).run();
          }

          return json({
            ok: true,
            profile: await getOwnProfile(env, uid)
          });
        }

        const profile = await updateProfile(env, uid, body);
        return json({ ok: true, profile });
      }

      if (path === "/profile" && request.method === "GET") {
        const publicId = url.searchParams.get("publicId");

        if (!publicId || !/^(?:\d{6}|\d{10})$/.test(publicId)) {
          return json({ error: "Valid publicId required" }, 400);
        }

        const profile = await env.DB.prepare(`
          SELECT
            uid,
            public_id,
            name,
            photo_url,
            bio,
            gender,
            country,
            birth_date,
            followers_count,
            following_count,
            visitors_count,
            created_at,
            updated_at
          FROM users
          WHERE public_id = ?
        `).bind(publicId).first();

        if (!profile) return json({ error: "Profile not found" }, 404);

        const cosmetics = await getCosmetics(env, profile.uid);
        delete profile.uid;

        return json({
          ok: true,
          profile: {
            ...profile,
            cosmetics
          }
        });
      }

      // FRIEND REQUEST API

      if (path === "/friends/request" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await sendFriendRequest(env, uid, body);
      }

      if (path === "/friends/requests" && request.method === "GET") {
        return await getFriendRequests(env, uid);
      }

      if (path === "/friends/requests/count" && request.method === "GET") {
        return await getFriendRequestCount(env, uid);
      }

      if (path === "/friends/requests/read" && request.method === "POST") {
        return await markFriendRequestsRead(env, uid);
      }

      if (path === "/friends/status" && request.method === "GET") {
        const publicId = url.searchParams.get("publicId");
        return await getFriendStatus(env, uid, publicId);
      }

      if (path === "/friends/respond" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await respondToFriendRequest(env, uid, body);
      }

      if (path === "/friends" && request.method === "GET") {
        return await getFriends(env, uid);
      }

      // PRIVATE FRIEND NICKNAME API

      if (path === "/friends/nickname" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await savePrivateFriendNickname(env, uid, body);
      }

      // DELETE FRIENDSHIP AND THE CHAT HISTORY FOR THIS PAIR ONLY.
      if (path === "/friends/delete" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await deleteFriendship(env, uid, body);
      }

      // PRIVATE MESSAGE API

      if (path === "/messages/send" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await sendPrivateMessage(env, uid, body);
      }

      if (path === "/messages/conversations" && request.method === "GET") {
        return await getConversations(env, uid);
      }

      if (path === "/messages/chat" && request.method === "GET") {
        return await getChatMessages(
          env,
          uid,
          url.searchParams.get("publicId")
        );
      }

      if (path === "/messages/read" && request.method === "POST") {
        const body = await readBody(request);
        if (!body) return json({ error: "Invalid request body" }, 400);
        return await markChatMessagesRead(env, uid, body);
      }

      if (path === "/messages/count" && request.method === "GET") {
        return await getMessageCount(env, uid);
      }

      if (path === "/messages/unread" && request.method === "GET") {
        return await getMessageUnread(env, uid);
      }

      return json({ error: "Method not allowed" }, 405);
    } catch (error) {
      console.error("Hapi Tash API error:", error.message);

      const clientErrors = [
        "Invalid profile fields",
        "Invalid gender",
        "Invalid birth date",
        "Name cannot be empty",
        "Name must be 20 characters or less",
        "Bio must be 80 characters or less",
        "Name change limit reached. You can change your name again 24 hours after your third name change.",
        "Invalid photo URL",
        "Nickname must be text",
        "Nickname must be 40 characters or less",
      ];

      if (clientErrors.includes(error.message)) {
        return json({ error: error.message }, 400);
      }

      if (
        error.message &&
        error.message.includes("UNIQUE constraint failed")
      ) {
        return json({
          error: "This friend request already exists",
        }, 409);
      }

      return json({ error: "Server error" }, 500);
    }
  },
};

// One Durable Object instance per room. It stores the latest room snapshot
// and pushes presence changes to connected room clients over WebSockets.
export class RoomHub {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.sessions = new Map();
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/reaction" && request.method === "POST") {
      const event = await request.json();
      const message = JSON.stringify({type: "room_reaction", ...event});
      for (const socket of this.state.getWebSockets()) {
        try { socket.send(message); } catch {}
      }
      return new Response("ok");
    }
    if (url.pathname === "/publish" && request.method === "POST") {
      const payload = await request.json();
if (!payload || !payload.snapshot) {
  return new Response("Invalid payload", { status: 400 });
}

const currentSnapshot = await this.state.storage.get("snapshot");
const incomingUpdatedAt = Number(payload.snapshot.updatedAt) || 0;
const currentUpdatedAt = Number(currentSnapshot?.updatedAt) || 0;

if (currentSnapshot && incomingUpdatedAt <= currentUpdatedAt) {
  return new Response("stale snapshot ignored", { status: 200 });
}

await this.state.storage.put("snapshot", payload.snapshot);
      const message = JSON.stringify({ type: "room_update", snapshot: payload.snapshot, event: payload.event || null });
      for (const socket of this.state.getWebSockets()) {
        try { socket.send(message); } catch { try { socket.close(1011, "Send failed"); } catch {} }
      }
      return new Response("ok");
    }

    if (url.pathname === "/connect" && request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      const uid = request.headers.get("X-Hapi-User-Uid") || "";
      if (!uid) return new Response("Unauthorized", { status: 401 });
      const pair = new WebSocketPair();
      const client = pair[0];
      const server = pair[1];
      this.state.acceptWebSocket(server, [uid]);
      const snapshot = await this.state.storage.get("snapshot");
      server.send(JSON.stringify({ type: "room_snapshot", snapshot: snapshot || { users: [], count: 0 } }));
      return new Response(null, { status: 101, webSocket: client });
    }

    return new Response("Not found", { status: 404 });
  }

  async webSocketMessage(socket, message) {
    // Clients cannot publish room state. Only the authenticated Worker may do so.
    try { socket.send(JSON.stringify({ type: "error", message: "Client messages are not accepted." })); } catch {}
  }

  async webSocketClose(socket) {
    try { socket.close(); } catch {}
  }

  async webSocketError(socket) {
    try { socket.close(1011, "WebSocket error"); } catch {}
  }
}
