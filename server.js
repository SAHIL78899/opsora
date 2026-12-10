const path = require("path");
const crypto = require("crypto");
const express = require("express");

const app = express();
const PORT = process.env.PORT || 3000;

const OWNER_SECRET = process.env.OWNER_SECRET || "ChangeThisOwnerSecret#2026";
const SESSION_SALT = process.env.SESSION_SALT || "opsora_secure_salt_2026";
const PAYEE_NAME = process.env.PAYEE_NAME || "OPSORA Settlement Account";
const PAYEE_UPI = process.env.PAYEE_UPI || "Configure in Vercel Env: PAYEE_UPI";
const PAYEE_BANK_INFO = process.env.PAYEE_BANK_INFO || "Configure in Vercel Env: PAYEE_BANK_INFO";

const ONE_TIME_PRICE = 999;
const ONE_TIME_PLAN_NAME = "OPSORA All-In-One (₹999 One-Time)";

const usersByName = new Map();
const sessionsByToken = new Map();
const sellerDataById = new Map();

app.use(express.json({ limit: "2mb" }));
app.use(express.static(__dirname));

function hashPassword(plain) {
  return crypto
    .createHash("sha256")
    .update(`${SESSION_SALT}:${String(plain)}`)
    .digest("hex");
}

function createToken() {
  return crypto.randomBytes(24).toString("hex");
}

function getOrCreateSellerData(sellerId) {
  if (!sellerDataById.has(sellerId)) {
    sellerDataById.set(sellerId, {
      labels: [],
      stock: [],
      prices: [],
      apis: []
    });
  }
  return sellerDataById.get(sellerId);
}

function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  if (!token || !sessionsByToken.has(token)) {
    return res.status(401).json({ ok: false, error: "Unauthorized. Please log in." });
  }
  const session = sessionsByToken.get(token);
  const user = usersByName.get(session.username);
  if (!user) {
    return res.status(401).json({ ok: false, error: "Session user not found." });
  }
  req.authToken = token;
  req.user = user;
  req.workspace = getOrCreateSellerData(user.id);
  next();
}

app.get("/api/health", (req, res) => {
  res.json({ ok: true, service: "OPSORA", timestamp: new Date().toISOString() });
});

app.get("/api/payment-config", (req, res) => {
  res.json({
    ok: true,
    payeeName: PAYEE_NAME,
    payeeUpi: PAYEE_UPI,
    payeeBankInfo: PAYEE_BANK_INFO,
    price: ONE_TIME_PRICE,
    planName: ONE_TIME_PLAN_NAME
  });
});

app.post("/api/auth/register", (req, res) => {
  const { username = "", password = "", storeName = "", contact = "" } = req.body || {};
  const cleanUser = String(username).trim().toLowerCase();
  const cleanStore = String(storeName).trim() || cleanUser;

  if (!cleanUser || cleanUser.length < 3 || !password || String(password).length < 6) {
    return res.status(400).json({
      ok: false,
      error: "Username (min 3 chars) and Password (min 6 chars) are required."
    });
  }

  if (usersByName.has(cleanUser)) {
    return res.status(409).json({ ok: false, error: "Username already exists. Please log in." });
  }

  const isOwner = String(password) === OWNER_SECRET;

  const newUser = {
    id: `usr_${crypto.randomBytes(8).toString("hex")}`,
    username: cleanUser,
    storeName: cleanStore,
    contact: String(contact).trim(),
    passwordHash: hashPassword(password),
    role: isOwner ? "owner" : "seller",
    plan: isOwner ? "Owner Lifetime Free" : ONE_TIME_PLAN_NAME,
    paid: isOwner ? true : false,
    paymentRef: isOwner ? "OWNER-LIFETIME" : null,
    createdAt: new Date().toISOString()
  };

  usersByName.set(cleanUser, newUser);
  getOrCreateSellerData(newUser.id);

  const token = createToken();
  sessionsByToken.set(token, { username: cleanUser, createdAt: Date.now() });

  return res.json({
    ok: true,
    token,
    user: {
      id: newUser.id,
      username: newUser.username,
      storeName: newUser.storeName,
      role: newUser.role,
      plan: newUser.plan,
      paid: newUser.paid
    }
  });
});

app.post("/api/auth/login", (req, res) => {
  const { username = "", password = "" } = req.body || {};
  const cleanUser = String(username).trim().toLowerCase();

  if (!cleanUser || !password) {
    return res.status(400).json({ ok: false, error: "Username and password are required." });
  }

  const existing = usersByName.get(cleanUser);
  if (!existing || existing.passwordHash !== hashPassword(password)) {
    return res.status(401).json({ ok: false, error: "Invalid username or password." });
  }

  if (String(password) === OWNER_SECRET && existing.role !== "owner") {
    existing.role = "owner";
    existing.plan = "Owner Lifetime Free";
    existing.paid = true;
    existing.paymentRef = "OWNER-LIFETIME";
  }

  const token = createToken();
  sessionsByToken.set(token, { username: cleanUser, createdAt: Date.now() });

  return res.json({
    ok: true,
    token,
    user: {
      id: existing.id,
      username: existing.username,
      storeName: existing.storeName,
      role: existing.role,
      plan: existing.plan,
      paid: existing.paid
    }
  });
});

app.post("/api/payment/confirm", requireAuth, (req, res) => {
  const { paymentRef = "" } = req.body || {};
  const cleanRef = String(paymentRef).trim();

  if (!cleanRef || cleanRef.length < 6) {
    return res.status(400).json({
      ok: false,
      error: "Please enter a valid payment / UTR / transaction reference (min 6 characters)."
    });
  }

  req.user.plan = ONE_TIME_PLAN_NAME;
  req.user.paid = true;
  req.user.paymentRef = cleanRef;

  return res.json({
    ok: true,
    user: {
      id: req.user.id,
      username: req.user.username,
      storeName: req.user.storeName,
      role: req.user.role,
      plan: req.user.plan,
      paid: req.user.paid
    }
  });
});

app.get("/api/workspace", requireAuth, (req, res) => {
  return res.json({
    ok: true,
    user: {
      id: req.user.id,
      username: req.user.username,
      storeName: req.user.storeName,
      role: req.user.role,
      plan: req.user.plan,
      paid: req.user.paid
    },
    data: req.workspace
  });
});

app.post("/api/workspace/stock", requireAuth, (req, res) => {
  if (!req.user.paid && req.user.role !== "owner") {
    return res.status(402).json({ ok: false, error: "₹999 one-time payment required." });
  }
  const { rows = [] } = req.body || {};
  req.workspace.stock = Array.isArray(rows) ? rows : [];
  return res.json({ ok: true, stock: req.workspace.stock });
});

app.post("/api/workspace/prices", requireAuth, (req, res) => {
  if (!req.user.paid && req.user.role !== "owner") {
    return res.status(402).json({ ok: false, error: "₹999 one-time payment required." });
  }
  const { rows = [] } = req.body || {};
  req.workspace.prices = Array.isArray(rows) ? rows : [];
  return res.json({ ok: true, prices: req.workspace.prices });
});

app.post("/api/workspace/labels", requireAuth, (req, res) => {
  if (!req.user.paid && req.user.role !== "owner") {
    return res.status(402).json({ ok: false, error: "₹999 one-time payment required." });
  }
  const { labels = [] } = req.body || {};
  req.workspace.labels = Array.isArray(labels) ? labels : [];
  return res.json({ ok: true, labels: req.workspace.labels });
});

app.post("/api/workspace/apis", requireAuth, (req, res) => {
  if (!req.user.paid && req.user.role !== "owner") {
    return res.status(402).json({ ok: false, error: "₹999 one-time payment required." });
  }
  const { apis = [] } = req.body || {};
  req.workspace.apis = Array.isArray(apis) ? apis : [];
  return res.json({ ok: true, apis: req.workspace.apis });
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.listen(PORT, () => {
  console.log(`OPSORA running on port ${PORT}`);
});