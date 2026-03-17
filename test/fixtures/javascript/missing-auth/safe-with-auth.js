// Safe: Routes with authentication middleware
const express = require("express");
const { authMiddleware } = require("./auth");
const app = express();

app.delete("/api/users/:id", authMiddleware, async (req, res) => {
  await db.query("DELETE FROM users WHERE id = $1", [req.params.id]);
  res.json({ deleted: true });
});

app.put("/api/users/:id", authMiddleware, async (req, res) => {
  await db.query("UPDATE users SET name = $1 WHERE id = $2", [req.body.name, req.params.id]);
  res.json({ updated: true });
});

app.post("/api/admin/settings", requireAuth(), async (req, res) => {
  await db.query("UPDATE settings SET value = $1", [req.body.value]);
  res.json({ ok: true });
});
