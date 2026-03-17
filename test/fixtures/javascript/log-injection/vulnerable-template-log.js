// Vulnerable: Log injection via template literals
const logger = require("./logger");

function handleLogin(req, res) {
  console.log(`Login attempt from: ${req.body.username}`);
  logger.info(`User ${req.params.userId} accessed resource`);
}
