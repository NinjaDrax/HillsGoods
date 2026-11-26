import express from "express";
import mongoose from "mongoose";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";
import { z } from "zod";

dotenv.config();
const required = ["MONGODB_URI", "JWT_SECRET", "FRONTEND_ORIGIN", "SETUP_SECRET"];
for (const key of required) if (!process.env[key]) { console.error(`Missing required environment variable: ${key}`); process.exit(1); }
if (process.env.JWT_SECRET.length < 32) { console.error("JWT_SECRET must be at least 32 characters."); process.exit(1); }

const app = express();
// Render runs Express behind a reverse proxy. Trust the single proxy hop.
app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(helmet());
app.use(cors({ origin: process.env.FRONTEND_ORIGIN.split(",").map(s => s.trim()), methods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"], allowedHeaders: ["Content-Type", "Authorization"] }));
app.use(express.json({ limit: "2mb" }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: "draft-7", legacyHeaders: false }));

/* ---------------- Schemas ---------------- */
const userSchema = new mongoose.Schema({
  name: { type: String, trim: true, default: "Hillsgoods User", maxlength: 100 },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  passwordHash: { type: String, required: true },
  role: { type: String, enum: ["admin", "staff"], default: "staff" },
  isMainAdmin: { type: Boolean, default: false },
  canExport: { type: Boolean, default: false },
  tokenVersion: { type: Number, default: 0 },
  businessName: { type: String, default: "Hillsgoods", maxlength: 120 },
  businessTagline: { type: String, default: "Malamchirakk", maxlength: 200 },
  language: { type: String, enum: ["en", "ml"], default: "en" }
}, { timestamps: true });

const productSchema = new mongoose.Schema({
  name: { type: String, trim: true, default: "", maxlength: 120 },
  nameEn: { type: String, trim: true, default: "", maxlength: 120 },
  nameMl: { type: String, trim: true, default: "", maxlength: 120 },
  category: { type: String, required: true, trim: true, maxlength: 80 },
  unit: { type: String, enum: ["kg", "liter", "pcs"], required: true },
  stock: { type: Number, min: 0, default: 0 },
  purchaseRate: { type: Number, min: 0, default: 0 },
  salesRate: { type: Number, min: 0, default: 0 },
  currentMarketRate: { type: Number, min: 0, default: 0 },
  averageCost: { type: Number, min: 0, default: 0 },
  lowStockThreshold: { type: Number, min: 0, default: 10 },
  imageUrl: { type: String, default: "", maxlength: 1400000 },
  rateUpdatedAt: { type: Date, default: null },
  active: { type: Boolean, default: true }
}, { timestamps: true });

const transactionSchema = new mongoose.Schema({
  invoiceNo: { type: String, required: true, index: true },
  type: { type: String, enum: ["Purchase", "Sale", "Expense"], required: true },
  date: { type: Date, required: true, index: true },
  productId: { type: mongoose.Schema.Types.ObjectId, ref: "Product", default: null },
  productName: { type: String, required: true, trim: true },
  party: { type: String, trim: true, default: "" },
  quantity: { type: Number, min: 0, default: 0 },
  unit: { type: String, enum: ["kg", "liter", "pcs", "none"], default: "none" },
  rate: { type: Number, min: 0, required: true },
  amount: { type: Number, min: 0, required: true },
  costOfGoods: { type: Number, min: 0, default: 0 },
  grossProfit: { type: Number, default: 0 },
  notes: { type: String, trim: true, default: "" },
  createdBy: { type: mongoose.Schema.Types.ObjectId, ref: "User", default: null }
}, { timestamps: true });

const rateSchema = new mongoose.Schema({
  productId: { type: mongoose.Schema.Types.ObjectId, ref: "Product", required: true, index: true },
  productName: { type: String, required: true },
  date: { type: Date, required: true, index: true },
  marketRate: { type: Number, min: 0, required: true },
  purchaseRate: { type: Number, min: 0, required: true },
  salesRate: { type: Number, min: 0, required: true },
  note: { type: String, default: "", maxlength: 250 },
  createdBy: { type: mongoose.Schema.Types.ObjectId, ref: "User" }
}, { timestamps: true });

const User = mongoose.model("User", userSchema);
const Product = mongoose.model("Product", productSchema);
const Transaction = mongoose.model("Transaction", transactionSchema);
const RateHistory = mongoose.model("RateHistory", rateSchema);

/* ---------------- Validation ---------------- */
// Allow "today" in any timezone (IST is ahead of UTC), but no real future dates.
const futureLimit = () => new Date(Date.now() + 36 * 3600 * 1000);
const notFuture = z.coerce.date().refine(d => !isNaN(d) && d <= futureLimit(), { message: "Date cannot be in the future." });

const productInputBase = z.object({
  name: z.string().trim().max(120).optional().default(""),
  nameEn: z.string().trim().max(120).optional().default(""),
  nameMl: z.string().trim().max(120).optional().default(""),
  category: z.string().trim().min(1).max(80),
  unit: z.enum(["kg", "liter", "pcs"]), stock: z.coerce.number().min(0).optional(),
  purchaseRate: z.coerce.number().min(0), salesRate: z.coerce.number().min(0),
  currentMarketRate: z.coerce.number().min(0).optional().default(0),
  lowStockThreshold: z.coerce.number().min(0).optional().default(10),
  imageUrl: z.string().max(1400000).optional().default(""),
  openingDate: notFuture.optional()
});
const productInput = productInputBase.refine(v => Boolean(v.nameEn || v.nameMl || v.name), { message: "Enter an English or Malayalam product name." });
const transactionInput = z.object({
  type: z.enum(["Purchase", "Sale", "Expense"]), date: notFuture,
  productId: z.string().nullable().optional(), productName: z.string().trim().min(1).max(120),
  party: z.string().trim().max(160).optional().default(""), quantity: z.coerce.number().min(0),
  unit: z.enum(["kg", "liter", "pcs", "none"]), rate: z.coerce.number().min(0), amount: z.coerce.number().min(0),
  notes: z.string().trim().max(1000).optional().default("")
});

/* ---------------- Helpers ---------------- */
function publicUser(u) {
  return {
    id: String(u._id), name: u.name, email: u.email, role: u.role,
    isMainAdmin: !!u.isMainAdmin, canExport: u.role === "admin" || !!u.canExport,
    businessName: u.businessName, businessTagline: u.businessTagline, language: u.language || "en"
  };
}
function canManage(actor, target) {
  if (actor.role !== "admin") return false;
  if (String(target._id) === actor.sub) return true;
  if (actor.isMainAdmin) return true;
  return target.role === "staff" && !target.isMainAdmin;
}
function adminUserView(u, actor) {
  return {
    id: String(u._id), name: u.name, email: u.email, role: u.role, isMainAdmin: !!u.isMainAdmin,
    canExport: u.role === "admin" || !!u.canExport, language: u.language || "en", createdAt: u.createdAt,
    manageable: actor ? canManage(actor, u) : false
  };
}
function signToken(u) {
  return jwt.sign({ sub: String(u._id), email: u.email, role: u.role, tv: u.tokenVersion || 0 }, process.env.JWT_SECRET, { expiresIn: "8h" });
}
function productNames(p) { const raw = p?.toObject ? p.toObject() : p; return { ...raw, nameEn: raw.nameEn || raw.name || "", nameMl: raw.nameMl || "", name: raw.name || raw.nameEn || raw.nameMl || "" }; }
function invoiceNo() { return "HG-" + new Date().toISOString().slice(0, 10).replaceAll("-", "") + "-" + Math.random().toString(36).slice(2, 7).toUpperCase(); }
function dateRange(q) {
  const f = {};
  if (q.from) { const d = new Date(String(q.from)); if (!isNaN(d)) f.$gte = d; }
  if (q.to) { const s = String(q.to); const d = new Date(/^\d{4}-\d{2}-\d{2}$/.test(s) ? s + "T23:59:59.999Z" : s); if (!isNaN(d)) f.$lte = d; }
  return Object.keys(f).length ? f : null;
}

// Verifies the token AND reloads the user, so removed users, role changes and
// password resets take effect immediately.
async function auth(req, res, next) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : "";
  if (!token) return res.status(401).json({ error: "Sign in required." });
  let payload;
  try { payload = jwt.verify(token, process.env.JWT_SECRET); }
  catch { return res.status(401).json({ error: "Session expired. Please sign in again." }); }
  if (!mongoose.isValidObjectId(payload.sub)) return res.status(401).json({ error: "Session expired. Please sign in again." });
  const u = await User.findById(payload.sub).select("email role isMainAdmin canExport tokenVersion").lean();
  if (!u || (u.tokenVersion || 0) !== (payload.tv || 0)) return res.status(401).json({ error: "Session expired. Please sign in again." });
  req.user = { sub: String(u._id), email: u.email, role: u.role, isMainAdmin: !!u.isMainAdmin, canExport: u.role === "admin" || !!u.canExport };
  next();
}
function admin(req, res, next) { if (req.user.role !== "admin") return res.status(403).json({ error: "Admin access required." }); next(); }
function exporter(req, res, next) { if (!req.user.canExport) return res.status(403).json({ error: "You do not have export permission. Ask an admin." }); next(); }

/* ---------------- Public routes ---------------- */
app.get("/api/health", (_req, res) => res.json({ ok: true, service: "hillsgoods-api", database: mongoose.connection.readyState === 1 ? "connected" : "disconnected" }));

app.post("/api/setup", rateLimit({ windowMs: 3600000, limit: 5 }), async (req, res) => {
  try {
    if (req.body.setupSecret !== process.env.SETUP_SECRET) return res.status(403).json({ error: "Invalid setup secret." });
    if (await User.countDocuments()) return res.status(409).json({ error: "Initial setup is already complete." });
    const parsed = z.object({ name: z.string().trim().min(1).max(100), email: z.string().email().max(200), password: z.string().min(12).max(200) }).safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Provide a name, valid email, and password with at least 12 characters." });
    const u = await User.create({ name: parsed.data.name, email: parsed.data.email, passwordHash: await bcrypt.hash(parsed.data.password, 12), role: "admin", isMainAdmin: true, canExport: true });
    res.status(201).json({ ok: true, user: publicUser(u), message: "Main admin account created. You can sign in now." });
  } catch (e) { console.error("Setup error:", e.message); res.status(500).json({ error: "Could not complete setup." }); }
});

app.post("/api/login", rateLimit({ windowMs: 900000, limit: 10 }), async (req, res) => {
  try {
    const p = z.object({ email: z.string().email(), password: z.string().min(1).max(200) }).safeParse(req.body);
    if (!p.success) return res.status(400).json({ error: "Enter email and password." });
    const u = await User.findOne({ email: p.data.email.toLowerCase() });
    if (!u || !(await bcrypt.compare(p.data.password, u.passwordHash))) return res.status(401).json({ error: "Incorrect email or password." });
    res.json({ token: signToken(u), user: publicUser(u), expiresIn: 28800 });
  } catch (e) { console.error("Login error:", e.message); res.status(500).json({ error: "Could not sign in." }); }
});

/* ---------------- Authenticated routes ---------------- */
app.use("/api", auth);

// ---- User management (admins) ----
app.get("/api/users", admin, async (req, res) => {
  const users = await User.find().sort({ isMainAdmin: -1, createdAt: 1 });
  res.json(users.map(u => adminUserView(u, req.user)));
});

app.post("/api/users", admin, rateLimit({ windowMs: 3600000, limit: 30 }), async (req, res) => {
  const p = z.object({
    name: z.string().trim().min(1).max(100), email: z.string().email().max(200), password: z.string().min(12).max(200),
    role: z.enum(["admin", "staff"]).default("staff"), language: z.enum(["en", "ml"]).default("en"), canExport: z.boolean().optional().default(false)
  }).safeParse(req.body);
  if (!p.success) return res.status(400).json({ error: "Enter a name, valid email, password (at least 12 characters), role and language." });
  if (p.data.role === "admin" && !req.user.isMainAdmin) return res.status(403).json({ error: "Only the main admin can create admin accounts." });
  try {
    const { password, ...rest } = p.data;
    const u = await User.create({ ...rest, email: rest.email.toLowerCase(), passwordHash: await bcrypt.hash(password, 12), isMainAdmin: false });
    res.status(201).json(adminUserView(u, req.user));
  } catch (e) {
    if (e.code === 11000) return res.status(409).json({ error: "An account with that email already exists." });
    console.error("Create user:", e.message); res.status(500).json({ error: "Could not create user." });
  }
});

app.patch("/api/users/:id", admin, async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(404).json({ error: "User not found." });
  const p = z.object({
    name: z.string().trim().min(1).max(100).optional(), role: z.enum(["admin", "staff"]).optional(),
    language: z.enum(["en", "ml"]).optional(), password: z.string().min(12).max(200).optional(), canExport: z.boolean().optional()
  }).safeParse(req.body);
  if (!p.success) return res.status(400).json({ error: "Invalid user details. Passwords must be at least 12 characters." });
  try {
    const target = await User.findById(req.params.id);
    if (!target) return res.status(404).json({ error: "User not found." });
    if (!canManage(req.user, target)) return res.status(403).json({ error: "You can only manage staff accounts. Ask the main admin." });
    const self = String(target._id) === req.user.sub;
    if (p.data.role && p.data.role !== target.role) {
      if (self) return res.status(400).json({ error: "You cannot change your own role." });
      if (target.isMainAdmin) return res.status(400).json({ error: "The main admin's role cannot be changed." });
      if (!req.user.isMainAdmin) return res.status(403).json({ error: "Only the main admin can change roles." });
      target.role = p.data.role;
    }
    if (p.data.name) target.name = p.data.name;
    if (p.data.language) target.language = p.data.language;
    if (p.data.canExport !== undefined && !self) target.canExport = p.data.canExport;
    if (p.data.password) {
      target.passwordHash = await bcrypt.hash(p.data.password, 12);
      target.tokenVersion = (target.tokenVersion || 0) + 1; // sign out everywhere
    }
    await target.save();
    const body = adminUserView(target, req.user);
    if (p.data.password && self) body.token = signToken(target);
    res.json(body);
  } catch (e) { console.error("Update user:", e.message); res.status(500).json({ error: "Could not update user." }); }
});

app.delete("/api/users/:id", admin, async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(404).json({ error: "User not found." });
  const target = await User.findById(req.params.id);
  if (!target) return res.status(404).json({ error: "User not found." });
  if (String(target._id) === req.user.sub) return res.status(400).json({ error: "You cannot remove your own account." });
  if (target.isMainAdmin) return res.status(400).json({ error: "The main admin cannot be removed." });
  if (!canManage(req.user, target)) return res.status(403).json({ error: "Only the main admin can remove other admins." });
  await target.deleteOne();
  res.json({ ok: true });
});

// ---- Own profile ----
app.get("/api/me", async (req, res) => { const u = await User.findById(req.user.sub); if (!u) return res.status(404).json({ error: "User not found." }); res.json(publicUser(u)); });

app.patch("/api/me", async (req, res) => {
  const parsed = z.object({
    name: z.string().trim().min(1).max(100), email: z.string().email().max(200),
    businessName: z.string().trim().max(120).optional().default("Hillsgoods"), businessTagline: z.string().trim().max(200).optional().default("Malamchirakk"),
    language: z.enum(["en", "ml"]).optional()
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid profile details." });
  try {
    const duplicate = await User.findOne({ email: parsed.data.email.toLowerCase(), _id: { $ne: req.user.sub } });
    if (duplicate) return res.status(409).json({ error: "That email is already in use." });
    const u = await User.findByIdAndUpdate(req.user.sub, { ...parsed.data, email: parsed.data.email.toLowerCase() }, { new: true, runValidators: true });
    res.json(publicUser(u));
  } catch (e) { res.status(500).json({ error: "Could not update profile." }); }
});

// Admins change their own password without the current one. Staff cannot change passwords.
app.patch("/api/me/password", admin, rateLimit({ windowMs: 900000, limit: 10 }), async (req, res) => {
  const p = z.object({ newPassword: z.string().min(12).max(200) }).safeParse(req.body);
  if (!p.success) return res.status(400).json({ error: "New password must be at least 12 characters." });
  const u = await User.findById(req.user.sub);
  if (!u) return res.status(404).json({ error: "User not found." });
  u.passwordHash = await bcrypt.hash(p.data.newPassword, 12);
  u.tokenVersion = (u.tokenVersion || 0) + 1;
  await u.save();
  res.json({ ok: true, message: "Password updated.", token: signToken(u) });
});

// ---- Products ----
app.get("/api/products", async (_req, res) => res.json((await Product.find({ active: true }).sort({ name: 1 }).lean()).map(p => ({ ...p, nameEn: p.nameEn || p.name || "", nameMl: p.nameMl || "", name: p.name || p.nameEn || p.nameMl || "" }))));

app.post("/api/products", async (req, res) => {
  const p = productInput.safeParse(req.body);
  if (!p.success) return res.status(400).json({ error: p.error.issues[0]?.message || "Invalid product details." });
  const { openingDate, ...rest } = p.data;
  const opened = openingDate || new Date();
  try {
    const product = await Product.create({ ...rest, name: rest.name || rest.nameEn || rest.nameMl, stock: rest.stock ?? 0, averageCost: rest.purchaseRate, rateUpdatedAt: opened });
    await RateHistory.create({ productId: product._id, productName: product.name, date: opened, marketRate: product.currentMarketRate, purchaseRate: product.purchaseRate, salesRate: product.salesRate, note: "Initial rates", createdBy: req.user.sub });
    if (product.stock > 0) {
      await Transaction.create({ invoiceNo: invoiceNo(), type: "Purchase", date: opened, productId: product._id, productName: product.name, party: "Opening stock", quantity: product.stock, unit: product.unit, rate: product.purchaseRate, amount: product.stock * product.purchaseRate, notes: "Opening stock", createdBy: req.user.sub });
    }
    res.status(201).json(productNames(product));
  } catch (e) { console.error("Create product:", e.message); res.status(400).json({ error: "Could not create product." }); }
});

app.patch("/api/products/:id", async (req, res) => {
  const p = productInputBase.partial().safeParse(req.body);
  if (!p.success) return res.status(400).json({ error: "Invalid product details." });
  try {
    const update = { ...p.data }; delete update.stock; delete update.openingDate;
    if (update.nameEn || update.nameMl) update.name = update.name || update.nameEn || update.nameMl;
    const product = await Product.findOneAndUpdate({ _id: req.params.id, active: true }, update, { new: true, runValidators: true });
    if (!product) return res.status(404).json({ error: "Product not found." });
    res.json(productNames(product));
  } catch (e) { res.status(400).json({ error: "Could not update product." }); }
});

app.delete("/api/products/:id", async (req, res) => { const p = await Product.findByIdAndUpdate(req.params.id, { active: false }, { new: true }); if (!p) return res.status(404).json({ error: "Product not found." }); res.json({ ok: true }); });

// ---- Rates ----
app.get("/api/rates", async (_req, res) => res.json(await RateHistory.find().sort({ date: -1, createdAt: -1 }).limit(5000).lean()));

app.post("/api/rates", async (req, res) => {
  const p = z.object({ productId: z.string(), marketRate: z.coerce.number().min(0), purchaseRate: z.coerce.number().min(0), salesRate: z.coerce.number().min(0), date: notFuture, note: z.string().trim().max(250).optional().default("") }).safeParse(req.body);
  if (!p.success) return res.status(400).json({ error: p.error.issues[0]?.message || "Invalid rate details." });
  const product = await Product.findOne({ _id: p.data.productId, active: true });
  if (!product) return res.status(404).json({ error: "Product not found." });
  try {
    const hist = await RateHistory.create({ productId: product._id, productName: product.name, ...p.data, createdBy: req.user.sub });
    // Only move the "current" rates forward if this entry is not older than the last update.
    if (!product.rateUpdatedAt || p.data.date >= product.rateUpdatedAt) {
      product.currentMarketRate = p.data.marketRate; product.purchaseRate = p.data.purchaseRate; product.salesRate = p.data.salesRate; product.rateUpdatedAt = p.data.date;
      await product.save();
    }
    res.status(201).json(hist);
  } catch (e) { console.error("Rate save:", e.message); res.status(500).json({ error: "Could not save rates." }); }
});

// ---- Transactions ----
app.get("/api/transactions", async (req, res) => {
  const filter = {};
  if (["Purchase", "Sale", "Expense"].includes(req.query.type)) filter.type = req.query.type;
  const range = dateRange(req.query); if (range) filter.date = range;
  res.json(await Transaction.find(filter).sort({ date: -1, createdAt: -1 }).limit(3000).lean());
});

app.post("/api/transactions", async (req, res) => {
  const parsed = transactionInput.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid transaction details." });
  const d = parsed.data; let product = null;
  if (d.type !== "Expense") {
    if (!d.productId) return res.status(400).json({ error: "Select a product." });
    product = await Product.findOne({ _id: d.productId, active: true });
    if (!product) return res.status(404).json({ error: "Product not found." });
    if (product.unit !== d.unit) return res.status(400).json({ error: "Transaction unit must match the product unit." });
  }
  if (d.type === "Sale" && product.stock < d.quantity) return res.status(409).json({ error: `Not enough stock. Available: ${product.stock} ${product.unit}.` });
  const session = await mongoose.startSession();
  try {
    let saved;
    await session.withTransaction(async () => {
      let costOfGoods = 0, grossProfit = 0;
      if (product && d.type === "Purchase") {
        const oldStock = product.stock, oldCost = product.averageCost || product.purchaseRate;
        const newStock = oldStock + d.quantity;
        const newAverage = newStock > 0 ? ((oldStock * oldCost) + (d.quantity * d.rate)) / newStock : 0;
        await Product.updateOne({ _id: product._id }, { $inc: { stock: d.quantity }, $set: { purchaseRate: d.rate, averageCost: newAverage } }, { session });
      } else if (product && d.type === "Sale") {
        const costRate = product.averageCost || product.purchaseRate;
        costOfGoods = d.quantity * costRate; grossProfit = d.amount - costOfGoods;
        const updated = await Product.updateOne({ _id: product._id, stock: { $gte: d.quantity } }, { $inc: { stock: -d.quantity } }, { session });
        if (updated.modifiedCount !== 1) throw new Error("INSUFFICIENT_STOCK");
      }
      const payload = { ...d, invoiceNo: invoiceNo(), productId: product ? product._id : null, costOfGoods, grossProfit, createdBy: req.user.sub };
      [saved] = await Transaction.create([payload], { session });
    });
    res.status(201).json(saved);
  } catch (e) {
    if (e.message === "INSUFFICIENT_STOCK") return res.status(409).json({ error: "Stock changed before this sale could be saved. Refresh and retry." });
    console.error("Transaction save:", e.message); res.status(500).json({ error: "Could not save transaction." });
  } finally { await session.endSession(); }
});

app.get("/api/summary", async (_req, res) => {
  const [products, txs] = await Promise.all([Product.find({ active: true }).lean(), Transaction.find().lean()]);
  const total = (type, field = "amount") => txs.filter(t => t.type === type).reduce((s, t) => s + (Number(t[field]) || 0), 0);
  res.json({ productCount: products.length, totalPurchases: total("Purchase"), totalSales: total("Sale"), totalExpenses: total("Expense"), grossProfit: total("Sale", "grossProfit"), stockValueAtCost: products.reduce((s, p) => s + p.stock * (p.averageCost || p.purchaseRate), 0), totalStockUnits: products.reduce((s, p) => s + p.stock, 0), transactionCount: txs.length });
});

// ---- Exports (admins always; staff only with permission) ----
app.get("/api/export/stock", exporter, async (_req, res) => {
  res.json(await Product.find({ active: true }).sort({ name: 1 }).select("-imageUrl").lean());
});
app.get("/api/export/transactions", exporter, async (req, res) => {
  const filter = {};
  if (["Purchase", "Sale", "Expense"].includes(req.query.type)) filter.type = req.query.type;
  const range = dateRange(req.query); if (range) filter.date = range;
  res.json(await Transaction.find(filter).sort({ date: 1, createdAt: 1 }).limit(20000).lean());
});

app.use((err, _req, res, _next) => { console.error("Unhandled API error:", err.message); res.status(500).json({ error: "Unexpected server error." }); });

/* ---------------- Startup ---------------- */
async function ensureMainAdmin() {
  if (await User.exists({ isMainAdmin: true })) return;
  const first = await User.findOne({ role: "admin" }).sort({ createdAt: 1 });
  if (first) { first.isMainAdmin = true; first.canExport = true; await first.save(); console.log(`Main admin set to ${first.email}`); }
}
const port = Number(process.env.PORT || 4000);
try {
  await mongoose.connect(process.env.MONGODB_URI);
  console.log("Connected to MongoDB.");
  await ensureMainAdmin();
  app.listen(port, () => console.log(`Hillsgoods API listening on port ${port}`));
} catch (e) { console.error("MongoDB connection failed:", e.message); process.exit(1); }
