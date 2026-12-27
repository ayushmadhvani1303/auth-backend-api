// Password hashing using Node's built-in crypto (scrypt).
// We never store plain-text passwords: each password is stored as
// "salt:hash" where salt is random per user, so two users with the
// same password still get different stored values.

const crypto = require("crypto");
const { promisify } = require("util");

const scrypt = promisify(crypto.scrypt);
const KEY_LENGTH = 64;

async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = await scrypt(password, salt, KEY_LENGTH);
  return `${salt}:${derived.toString("hex")}`;
}

async function verifyPassword(password, stored) {
  const [salt, hashHex] = String(stored).split(":");
  if (!salt || !hashHex) return false;
  const derived = await scrypt(password, salt, KEY_LENGTH);
  const expected = Buffer.from(hashHex, "hex");
  // timingSafeEqual avoids leaking how many bytes matched.
  return expected.length === derived.length &&
    crypto.timingSafeEqual(expected, derived);
}

module.exports = { hashPassword, verifyPassword };
