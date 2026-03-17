// Vulnerable: Secrets assigned to clearly-named variables
const jwt_secret = "mySuperSecretKeyThatIsVeryLongAndComplex123!@#";
const api_key = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0";
const database_url = "postgresql://admin:secretpassword123@db.example.com/prod";

function authenticate(token) {
  const auth_token = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretpayload";
  return token === auth_token;
}
