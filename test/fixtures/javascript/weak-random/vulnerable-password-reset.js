const db = require('./db');

async function initiatePasswordReset(email) {
  const token = Math.random().toString(36).substring(2, 15)
              + Math.random().toString(36).substring(2, 15);

  const expiry = new Date(Date.now() + 3600 * 1000);

  await db.query(
    'UPDATE users SET reset_token = $1, reset_expiry = $2 WHERE email = $3',
    [token, expiry, email]
  );

  return token;
}

module.exports = { initiatePasswordReset };
