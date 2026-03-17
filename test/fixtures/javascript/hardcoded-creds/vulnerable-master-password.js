// Vulnerable: Hardcoded master password (EvidentEdgeApp pattern)
const MASTER_PASSWORD = "SuperSecretAdmin2024!@#$";
const MASTER_PASSWORDS = [
  'Absolut9802!ev'
];
const API_KEYS = [
  'sk-abc123def456ghi789',
  'sk-def456abc123jkl012'
];
const API_KEY = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6";
const SECRET_KEY = "myAppSecretKeyThatShouldBeInEnvVar123";
let DB_PASSWORD = 'hunter2IsNotSecure!2024';

function checkAccess(inputPassword) {
  if (inputPassword === MASTER_PASSWORD) {
    return true;
  }
  return false;
}
