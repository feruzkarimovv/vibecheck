// Vulnerable: Routes with no authentication middleware
const express = require("express");
const app = express();

// DELETE without auth — critical
app.delete("/api/users/:id", async (req, res) => {
  await db.query("DELETE FROM users WHERE id = $1", [req.params.id]);
  res.json({ deleted: true });
});

// PUT without auth — critical
app.put("/api/users/:id", async (req, res) => {
  await db.query("UPDATE users SET name = $1 WHERE id = $2", [req.body.name, req.params.id]);
  res.json({ updated: true });
});

// POST to admin route without auth
app.post("/api/admin/settings", async (req, res) => {
  await db.query("UPDATE settings SET value = $1", [req.body.value]);
  res.json({ ok: true });
});

// GET to user profile without auth
app.get("/api/users/:id/profile", async (req, res) => {
  const result = await db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);
  res.json(result.rows[0]);
});
