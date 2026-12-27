# Auth Backend API

A small authentication API built with Node.js and Express:
register, log in, and access a protected route with a signed token.

A back-end practice project focused on secure password handling,
token-based authentication and REST API design.

## How it works

- Passwords are **hashed with scrypt** (Node built-in `crypto`) with a
  random salt per user. Plain-text passwords are never stored.
- On login the server returns a **signed token** (HMAC-SHA256, expires
  in 1 hour). Send it as `Authorization: Bearer <token>`.
- Users are stored **in memory**, so restarting the server clears them.
  A production app would use a database.
- Inputs are validated (username length, email format, password length),
  and login errors do not reveal whether an email is registered.

## Run it

```bash
npm install
cp .env.example .env   # then edit TOKEN_SECRET
npm start
```

The server listens on `http://localhost:3000` (or `$PORT`).

## Endpoints

Register:

```bash
curl -X POST http://localhost:3000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"ayush","email":"ayush@example.com","password":"secret123"}'
```

Log in (returns a token):

```bash
curl -X POST http://localhost:3000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"ayush@example.com","password":"secret123"}'
```

Get the logged-in user:

```bash
curl http://localhost:3000/api/auth/me \
  -H "Authorization: Bearer <token-from-login>"
```

## Project structure

```
src/server.js     Express app and routes
src/passwords.js  scrypt password hashing/verification
src/tokens.js     signed token creation/verification
```

## Concepts practised

- REST endpoints and HTTP status codes (201, 400, 401, 409)
- Password hashing vs encryption
- Token-based authentication and auth middleware
- Keeping secrets in environment variables, not in code
