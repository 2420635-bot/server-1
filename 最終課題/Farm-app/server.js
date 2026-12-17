import { Hono } from "jsr:@hono/hono";
import { serveStatic } from "jsr:@hono/hono/deno";

import { createAuthRoutes } from "./routes/auth.js";

const app = new Hono();

// Deno KVを開く
const kv = await Deno.openKv();

// .envからJWT_SECRETを取得
const jwtSecret = Deno.env.get("JWT_SECRET");

if (!jwtSecret || jwtSecret.length < 32) {
  throw new Error("JWT_SECRETを設定してください");
}

// 認証APIを接続
app.route("/api/auth", createAuthRoutes(kv, jwtSecret));

// HTML・CSS・JavaScriptを配信
app.use("/*", serveStatic({ root: "./public" }));

// トップページ
app.get("/", (c) => {
  return c.redirect("/login.html");
});

// サーバー起動
Deno.serve({
  port: 8000,
  handler: app.fetch,
});
