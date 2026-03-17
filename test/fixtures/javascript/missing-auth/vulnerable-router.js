const express = require('express');
const router = express.Router();
const UserService = require('../services/UserService');
const AdminService = require('../services/AdminService');

router.get('/users', async (req, res) => {
  const users = await UserService.findAll();
  res.json(users);
});

router.delete('/users/:id', async (req, res) => {
  await UserService.delete(req.params.id);
  res.json({ deleted: true });
});

router.post('/admin/ban-user', async (req, res) => {
  const { userId, reason } = req.body;
  await AdminService.banUser(userId, reason);
  res.json({ banned: true });
});

router.get('/admin/audit-log', async (req, res) => {
  const logs = await AdminService.getAuditLog();
  res.json(logs);
});

module.exports = router;
