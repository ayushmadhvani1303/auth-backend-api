// Auth Backend API - a small learning project.
//
// Endpoints:
//   POST /api/auth/register  { username, email, password }
//   POST /api/auth/login     { email, password }  -> { token }
//   GET  /api/auth/me        Authorization: Bearer <token>
//
// Users are kept in memory (a Map) so the project runs without a
// database. Restarting the server clears all users. A real app would
// store users in a database such as PostgreSQL or MongoDB.

const express = require("express");
const { hashPassword, verifyPassword } = require("./passwords");
const { createToken, verifyToken } = require("./tokens");

const app = express();
app.use(express.json());

const usersByEmail = new Map();
let nextId = 1;

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function validateRegister(body) {
  const { username, email, password } = body || {};
  if (typeof username !== "string" || username.trim().length < 3) {
    return "Username must be at least 3 characters.";
  }
  if (typeof email !== "string" || !EMAIL_RE.test(email)) {
    return "Please provide a valid email address.";
  }
  if (typeof password !== "string" || password.length < 8) {
    return "Password must be at least 8 characters.";
  }
  return null;
}

app.get("/", (req, res) => {
  res.json({ message: "Auth Backend API is running." });
});

app.post("/api/auth/register", async (req, res) => {
  const error = validateRegister(req.body);
  if (error) return res.status(400).json({ error });

  const username = req.body.username.trim();
  const email = req.body.email.trim().toLowerCase();
  if (usersByEmail.has(email)) {
    return res.status(409).json({ error: "An account with this email already exists." });
  }

  const user = {
    id: nextId++,
    username,
    email,
    passwordHash: await hashPassword(req.body.password),
  };
  usersByEmail.set(email, user);

  // Never send the password hash back to the client.
  res.status(201).json({ id: user.id, username: user.username, email: user.email });
});

app.post("/api/auth/login", async (req, res) => {
  const { email, password } = req.body || {};
  if (typeof email !== "string" || typeof password !== "string") {
    return res.status(400).json({ error: "Email and password are required." });
  }

  const user = usersByEmail.get(email.trim().toLowerCase());
  // Same message whether the email is unknown or the password is wrong,
  // so attackers cannot probe which emails are registered.
  const ok = user && (await verifyPassword(password, user.passwordHash));
  if (!ok) {
    return res.status(401).json({ error: "Invalid email or password." });
  }

  res.json({ token: createToken(user) });
});

function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  const payload = token && verifyToken(token);
  if (!payload) {
    return res.status(401).json({ error: "Missing or invalid token." });
  }
  req.user = payload;
  next();
}

app.get("/api/auth/me", requireAuth, (req, res) => {
  res.json({ id: req.user.sub, username: req.user.username });
});

const PORT = process.env.PORT || 3000;
if (require.main === module) {
  app.listen(PORT, () => console.log(`Server listening on http://localhost:${PORT}`));
}

module.exports = app;
