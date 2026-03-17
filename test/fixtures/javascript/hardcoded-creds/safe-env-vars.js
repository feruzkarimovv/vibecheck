// Safe: All secrets loaded from environment variables
const jwt_secret = process.env.JWT_SECRET;
const api_key = process.env.API_KEY;
const database_url = process.env.DATABASE_URL;

function authenticate(token) {
  const secret = process.env.AUTH_SECRET;
  return verifyToken(token, secret);
}
