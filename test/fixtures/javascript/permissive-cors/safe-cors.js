// Safe: Properly configured CORS
const express = require("express");
const cors = require("cors");
const app = express();

app.use(cors({
  origin: ["https://example.com", "https://app.example.com"],
  methods: ["GET", "POST"],
  credentials: true,
}));
