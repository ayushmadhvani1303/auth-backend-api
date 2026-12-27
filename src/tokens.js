// Simple signed login tokens (JWT-style, built with Node crypto only).
// A token is: base64url(payload) + "." + base64url(HMAC signature).
// The server can verify a token without storing sessions, as long as
// TOKEN_SECRET stays private. This is for learning how tokens work;
// production apps usually use a well-tested JWT library.

const crypto = require("crypto");

const SECRET = process.env.TOKEN_SECRET || "dev-only-change-me";
const TOKEN_TTL_MS = 60 * 60 * 1000; // 1 hour

function sign(data) {
  return crypto.createHmac("sha256", SECRET).update(data).digest("base64url");
}

function createToken(user) {
  const payload = Buffer.from(JSON.stringify({
    sub: user.id,
    username: user.username,
    exp: Date.now() + TOKEN_TTL_MS,
  })).toString("base64url");
  return `${payload}.${sign(payload)}`;
}

function verifyToken(token) {
  const [payload, signature] = String(token).split(".");
  if (!payload || !signature) return null;
  if (sign(payload) !== signature) return null; // tampered or wrong secret
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString());
    if (!data.exp || data.exp < Date.now()) return null; // expired
    return data;
  } catch {
    return null;
  }
}

module.exports = { createToken, verifyToken };
