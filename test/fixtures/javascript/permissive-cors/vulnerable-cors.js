// Vulnerable: Various permissive CORS configurations
const express = require("express");
const cors = require("cors");
const app = express();

// Pattern 1: cors() with no arguments
app.use(cors());

// Pattern 2: origin wildcard
app.use(cors({ origin: '*' }));

// Pattern 3: origin: true
app.use(cors({ origin: true }));
