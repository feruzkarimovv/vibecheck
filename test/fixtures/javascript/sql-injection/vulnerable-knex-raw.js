const knex = require('knex')(require('./knexfile'));

async function searchUsers(req, res) {
  const { name, sortBy } = req.query;

  const users = await knex.raw(
    `SELECT * FROM users WHERE name LIKE '%${name}%' ORDER BY ${sortBy}`
  );

  res.json(users.rows);
}

async function getUserActivity(userId, action) {
  const rows = await knex.raw(
    `SELECT * FROM audit_log WHERE user_id = ${userId} AND action = '${action}'`
  );
  return rows.rows;
}

module.exports = { searchUsers, getUserActivity };
