const { Pool } = require('pg');

const pool = new Pool({
  host: 'db.example.com',
  port: 5432,
  database: 'myapp_prod',
  user: 'admin',
  password: 'Passw0rd!ProdDB',
});

async function query(sql, params) {
  const client = await pool.connect();
  try {
    const result = await client.query(sql, params);
    return result.rows;
  } finally {
    client.release();
  }
}

module.exports = { query };
