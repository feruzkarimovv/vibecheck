// Safe: Parameterized queries
const express = require("express");
const db = require("./db");
const app = express();

app.get("/api/users/:id", async (req, res) => {
  const result = await db.query(
    "SELECT * FROM users WHERE id = $1",
    [req.params.id]
  );
  res.json(result.rows);
});
