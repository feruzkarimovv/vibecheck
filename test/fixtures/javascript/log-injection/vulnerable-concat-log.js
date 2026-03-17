const winston = require('winston');

const logger = winston.createLogger({
  transports: [new winston.transports.Console()],
});

function handleRequest(req, res) {
  const userId = req.body.userId;
  const action = req.body.action;

  // Vulnerable: user input concatenated directly into log message
  logger.info('User action: ' + userId + ' performed ' + action);

  const ip = req.headers['x-forwarded-for'] || req.connection.remoteAddress;
  logger.warn('Request from IP: ' + ip + ' user: ' + userId);

  res.json({ status: 'ok' });
}

module.exports = { handleRequest };
