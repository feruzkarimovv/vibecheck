// Safe: Structured logging
const logger = require("./logger");

function handleLogin(req, res) {
  logger.info("Login attempt", { username: req.body.username });
  console.log("User accessed resource", { userId: req.params.userId });
}
