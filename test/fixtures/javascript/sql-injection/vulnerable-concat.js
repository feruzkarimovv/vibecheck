// Vulnerable: SQL injection via string concatenation
const express = require("express");
const db = require("./db");
const app = express();

app.get("/api/search", async (req, res) => {
  const query = "SELECT * FROM products WHERE name LIKE '%" +
    req.query.term + "%'";
  const result = await db.query(query);
  res.json(result.rows);
});
