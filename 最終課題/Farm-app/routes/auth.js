import { Hono } from "jsr:@hono/hono";

// JWTの有効期間（24時間）
const TOKEN_LIFETIME = 60 * 60 * 24;

// パスワードのハッシュ化に使う回数
const HASH_ITERATIONS = 210000;

// 文字列をBase64URLに変換
function base64url(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

// Base64URLをバイト配列に変換
function fromBase64url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");

  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);

  return Uint8Array.from(atob(padded), (char) => char.charCodeAt(0));
}

// パスワードをハッシュ化
async function hashPassword(password, salt) {
  const encoder = new TextEncoder();

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );

  const hash = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: HASH_ITERATIONS,
      hash: "SHA-256",
    },
    key,
    256,
  );

  return new Uint8Array(hash);
}

// パスワードを比較
function compareHash(a, b) {
  if (a.length !== b.length) return false;

  let result = 0;

  for (let i = 0; i < a.length; i++) {
    result |= a[i] ^ b[i];
  }

  return result === 0;
}

// JWTの署名用キー
async function getJwtKey(secret) {
  return await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    {
      name: "HMAC",
      hash: "SHA-256",
    },
    false,
    ["sign", "verify"],
  );
}

// JWTを発行
async function createToken(user, secret) {
  const header = {
    alg: "HS256",
    typ: "JWT",
  };

  const payload = {
    sub: user.id,
    username: user.username,
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + TOKEN_LIFETIME,
  };

  const encodedHeader = base64url(
    new TextEncoder().encode(JSON.stringify(header)),
  );

  const encodedPayload = base64url(
    new TextEncoder().encode(JSON.stringify(payload)),
  );

  const message = `${encodedHeader}.${encodedPayload}`;

  const key = await getJwtKey(secret);

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(message),
  );

  return `${message}.${base64url(new Uint8Array(signature))}`;
}

// JWTを検証
async function verifyToken(token, secret) {
  try {
    const parts = token.split(".");

    if (parts.length !== 3) return null;

    const [headerPart, payloadPart, signaturePart] = parts;

    const decoder = new TextDecoder();

    const header = JSON.parse(decoder.decode(fromBase64url(headerPart)));

    const payload = JSON.parse(decoder.decode(fromBase64url(payloadPart)));

    if (header.alg !== "HS256" || header.typ !== "JWT") {
      return null;
    }

    const key = await getJwtKey(secret);

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      fromBase64url(signaturePart),
      new TextEncoder().encode(`${headerPart}.${payloadPart}`),
    );

    if (!valid) return null;

    if (
      typeof payload.exp !== "number" ||
      payload.exp <= Math.floor(Date.now() / 1000) ||
      typeof payload.sub !== "string" ||
      typeof payload.username !== "string"
    ) {
      return null;
    }

    return payload;
  } catch {
    return null;
  }
}

// ログイン認証ミドルウェア
export function createAuthMiddleware(secret) {
  return async (c, next) => {
    const authorization = c.req.header("Authorization");

    if (!authorization?.startsWith("Bearer ")) {
      return c.json({ error: "ログインが必要です" }, 401);
    }

    const token = authorization.slice(7);

    const user = await verifyToken(token, secret);

    if (!user) {
      return c.json({ error: "認証に失敗しました" }, 401);
    }

    c.set("user", {
      id: user.sub,
      username: user.username,
    });

    await next();
  };
}

// 認証API
export function createAuthRoutes(kv, secret) {
  const app = new Hono();

  const authMiddleware = createAuthMiddleware(secret);

  // 新規登録
  app.post("/register", async (c) => {
    try {
      const body = await c.req.json();

      const username = body.username?.trim();
      const password = body.password;

      if (
        typeof username !== "string" ||
        username.length < 2 ||
        username.length > 20 ||
        /[\u0000-\u001f\u007f]/.test(username) ||
        typeof password !== "string" ||
        password.length < 8 ||
        password.length > 128
      ) {
        return c.json(
          {
            error:
              "ユーザー名は2～20文字、パスワードは8～128文字で入力してください",
          },
          400,
        );
      }

      const normalizedUsername = username.toLowerCase();

      const userKey = ["users", normalizedUsername];

      const existing = await kv.get(userKey);

      if (existing.value) {
        return c.json({ error: "このユーザー名は既に使われています" }, 409);
      }

      const salt = crypto.getRandomValues(new Uint8Array(16));

      const passwordHash = await hashPassword(password, salt);

      const user = {
        id: crypto.randomUUID(),
        username,
        salt: base64url(salt),
        passwordHash: base64url(passwordHash),
      };

      // 同時登録による重複を防ぐ
      const result = await kv
        .atomic()
        .check(existing)
        .set(userKey, user)
        .commit();

      if (!result.ok) {
        return c.json({ error: "このユーザー名は既に使われています" }, 409);
      }

      return c.json(
        {
          message: "新規登録が完了しました",
          user: {
            id: user.id,
            username: user.username,
          },
        },
        201,
      );
    } catch {
      return c.json({ error: "登録処理に失敗しました" }, 400);
    }
  });

  // ログイン
  app.post("/login", async (c) => {
    try {
      const body = await c.req.json();

      const username = body.username?.trim();
      const password = body.password;

      if (typeof username !== "string" || typeof password !== "string") {
        return c.json({ error: "入力内容を確認してください" }, 400);
      }

      const result = await kv.get(["users", username.toLowerCase()]);

      const user = result.value;

      if (!user) {
        return c.json({ error: "ユーザー名またはパスワードが違います" }, 401);
      }

      const salt = fromBase64url(user.salt);

      const passwordHash = await hashPassword(password, salt);

      const savedHash = fromBase64url(user.passwordHash);

      if (!compareHash(passwordHash, savedHash)) {
        return c.json({ error: "ユーザー名またはパスワードが違います" }, 401);
      }

      const token = await createToken(user, secret);

      return c.json({
        message: "ログインしました",
        token,
        user: {
          id: user.id,
          username: user.username,
        },
      });
    } catch {
      return c.json({ error: "ログイン処理に失敗しました" }, 400);
    }
  });

  // ログイン中のユーザー情報を取得
  app.get("/me", authMiddleware, (c) => {
    const user = c.get("user");

    return c.json({
      user,
    });
  });

  return app;
}
