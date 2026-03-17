// Vulnerable: SQL injection via template literals
const express = require("express");
const db = require("./db");
const app = express();

app.get("/api/users/:id", async (req, res) => {
  const result = await db.query(
    `SELECT * FROM users WHERE id = ${req.params.id}`
  );
  res.json(result.rows);
});

app.get("/api/search", async (req, res) => {
  const result = await db.query(
    `SELECT * FROM products WHERE name LIKE '%${req.query.term}%'`
  );
  res.json(result.rows);
});
