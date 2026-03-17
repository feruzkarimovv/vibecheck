// Safe: password as property access in validation logic — NOT hardcoded
function validateLogin(req, res) {
  const password = req.body.password;
  if (formData.password === hashedPassword) {
    return true;
  }
  const userPassword = user.password;
  return bcrypt.compare(req.body.password, user.password);
}

function updateProfile(req) {
  const { password } = req.body;
  return db.updateUser({ password: hashPassword(password) });
}
