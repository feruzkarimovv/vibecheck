// Vulnerable: Math.random() for security tokens
function generateToken() {
  return Math.random().toString(36).substring(2);
}

function generateSessionId() {
  const id = Math.random().toString(16).slice(2);
  return id;
}

function createNonce() {
  return "nonce-" + Math.random().toString(36);
}
