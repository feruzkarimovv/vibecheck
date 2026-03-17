const fs = require('fs');
const path = require('path');

function loadConfig() {
  const env = process.env.NODE_ENV || 'development';
  const configPath = path.resolve(process.env.CONFIG_PATH || `/etc/myapp/config.${env}.json`);

  if (!fs.existsSync(configPath)) {
    throw new Error(`Config file not found: ${configPath}`);
  }

  const raw = fs.readFileSync(configPath, 'utf8');
  return JSON.parse(raw);
}

const config = loadConfig();

module.exports = {
  dbUrl: config.database.url,
  jwtSecret: config.auth.jwtSecret,
  stripeKey: config.payments.stripeKey,
};
