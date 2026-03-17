// Safe: Using crypto for security tokens
const crypto = require("crypto");

function generateToken() {
  return crypto.randomBytes(32).toString("hex");
}

function generateSessionId() {
  return crypto.randomUUID();
}
