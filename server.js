const express = require("express");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const multer = require("multer");
const cors = require("cors");
const cookieParser = require("cookie-parser");

const app = express();
const PORT = process.env.PORT || 3000;
const IS_VERCEL = Boolean(process.env.VERCEL);

const DATA_DIR = path.join(__dirname, "data");
const CONFIG_PATH = path.join(DATA_DIR, "site_config.json");
const PUBLIC_DIR = path.join(__dirname, "public");
const UPLOADS_DIR = path.join(PUBLIC_DIR, "uploads");
const DOWNLOADS_DIR = path.join(PUBLIC_DIR, "downloads");

if (!IS_VERCEL) {
  [DATA_DIR, PUBLIC_DIR, UPLOADS_DIR, DOWNLOADS_DIR].forEach((d) => {
    if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true });
  });
}

app.use(cors());
app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(express.static(PUBLIC_DIR));

// ==================== EXACT JOV+ SECRET CODE ALGORITHM ====================
// Exact deterministic match with JOV_ADMIN_PANEL_v22_FULL/webhook_payment_whatsapp.js
const ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const DUR_INDEX = { "01": 1, "07": 2, "10": 3, "30": 4, "40": 5, "49": 6 };

function generateJovSecretCode(tvId5Digits, durCodeStr, numericOnly = false) {
  const digits = parseInt(String(tvId5Digits).replace(/\D/g, ""), 10);
  if (!digits || digits < 10000 || digits > 99999) {
    throw new Error("TV ID must be exactly 5 digits");
  }
  if (numericOnly) {
    const code = parseInt(durCodeStr, 10);
    const sig = (digits * 37 + code * 539 + 1847) % 10000;
    return String(code).padStart(2, "0") + String(sig).padStart(4, "0");
  }
  const dIdx = DUR_INDEX[durCodeStr] || 3;
  let h = (digits * 7919 + dIdx * 104729 + 31337) & 0x7FFFFFFF;
  let out = ALPHABET[(dIdx * 7 + (digits % 7)) % ALPHABET.length];
  for (let i = 0; i < 5; i++) {
    h = (Math.imul(h, 1103515245) + 12345 + i * 97) & 0x7FFFFFFF;
    out += ALPHABET[(h >>> 8) % ALPHABET.length];
  }
  return out;
}

// ==================== CONFIG & STATELESS HMAC SESSION HELPERS ====================
let cachedConfig = null;
let cacheTs = 0;

function readLocalConfig() {
  const raw = fs.readFileSync(CONFIG_PATH, "utf8");
  return JSON.parse(raw);
}

async function loadConfig() {
  const now = Date.now();
  if (cachedConfig && now - cacheTs < 4000) {
    return cachedConfig;
  }
  const localCfg = readLocalConfig();
  const fb = (localCfg.firebaseUrl || "").trim().replace(/\/+$/, "");
  if (fb.startsWith("http")) {
    try {
      const r = await fetch(`${fb}/config/site_admin.json`);
      if (r.ok) {
        const remote = await r.json();
        if (remote && typeof remote === "object" && remote.siteTitle) {
          cachedConfig = { ...localCfg, ...remote };
          cacheTs = now;
          return cachedConfig;
        }
      }
    } catch {}
  }
  cachedConfig = localCfg;
  cacheTs = now;
  return cachedConfig;
}

function sanitizePublicConfig(cfg) {
  return {
    siteTitle: cfg.siteTitle,
    heroHeadline: cfg.heroHeadline,
    heroDescription: cfg.heroDescription,
    supportWhatsapp: cfg.supportWhatsapp,
    downloaderCode: cfg.downloaderCode,
    apkVersion: cfg.apkVersion,
    apkDownloadUrl: cfg.apkDownloadUrl,
    newsTicker: cfg.newsTicker || [],
    slides: cfg.slides || [],
    offerPopup: cfg.offerPopup || {},
    packages: (cfg.packages || []).filter((p) => p.active !== false),
    faq: cfg.faq || [],
    payments: {
      sandboxMode: Boolean(cfg.payments && cfg.payments.sandboxMode),
      hasCardGateway: Boolean(cfg.payments && cfg.payments.cardGatewayUrl),
      hasCryptoGateway: Boolean(cfg.payments && cfg.payments.cryptoGatewayUrl),
      cardGatewayUrl: (cfg.payments && cfg.payments.cardGatewayUrl) || "",
      cryptoGatewayUrl: (cfg.payments && cfg.payments.cryptoGatewayUrl) || ""
    }
  };
}

async function saveConfig(cfg) {
  cachedConfig = cfg;
  cacheTs = Date.now();
  try {
    if (!IS_VERCEL) {
      fs.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2), "utf8");
    }
  } catch {}

  const fb = (cfg.firebaseUrl || "").trim().replace(/\/+$/, "");
  if (!fb.startsWith("http")) return;
  try {
    await fetch(`${fb}/config/site_admin.json`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(cfg)
    });
    const publicPayload = sanitizePublicConfig(cfg);
    publicPayload.updatedAt = Date.now();
    await fetch(`${fb}/site_config.json`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(publicPayload)
    });
  } catch (err) {
    console.error("Firebase config sync warning:", err.message);
  }
}

function hashPassword(pw) {
  return crypto.createHash("sha256").update(String(pw)).digest("hex");
}

function getSigningSecret(cfg) {
  const base = cfg.adminPasswordHash || hashPassword(cfg.adminPasswordPlain || "JovAdmin2026");
  return crypto.createHash("sha256").update("jov_hmac_" + base).digest("hex");
}

function createSessionToken(cfg) {
  const exp = Date.now() + 24 * 3600 * 1000;
  const sig = crypto.createHmac("sha256", getSigningSecret(cfg)).update(String(exp)).digest("hex");
  return `${exp}.${sig}`;
}

function verifySessionToken(cfg, token) {
  if (!token || typeof token !== "string" || !token.includes(".")) return false;
  const [expStr, sig] = token.split(".");
  const exp = Number(expStr);
  if (!exp || exp < Date.now() || !sig) return false;
  const expected = crypto.createHmac("sha256", getSigningSecret(cfg)).update(expStr).digest("hex");
  try {
    return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
  } catch {
    return false;
  }
}

function verifyPassword(cfg, input) {
  if (cfg.adminPasswordHash) {
    return hashPassword(input) === cfg.adminPasswordHash;
  }
  return input === (cfg.adminPasswordPlain || "JovAdmin2026");
}

async function requireAdmin(req, res, next) {
  const token = req.cookies.jov_admin_session || req.headers["x-admin-token"];
  const cfg = await loadConfig();
  if (!verifySessionToken(cfg, token)) {
    return res.status(401).json({ ok: false, error: "غير مصرح — يرجى تسجيل الدخول" });
  }
  req.jovConfig = cfg;
  next();
}

async function getNextOrderSeq(fbUrl) {
  const fb = fbUrl.trim().replace(/\/+$/, "");
  let nextNum = 1;
  try {
    const res = await fetch(`${fb}/orders/_meta.json`);
    if (res.ok) {
      const meta = await res.json();
      if (meta && typeof meta.nextSeq === "number" && meta.nextSeq >= 1) {
        nextNum = meta.nextSeq;
      }
    }
    await fetch(`${fb}/orders/_meta.json`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ nextSeq: nextNum + 1, updatedAt: Date.now() })
    });
  } catch {}
  return "#" + String(nextNum).padStart(4, "0");
}

async function processPaymentActivation({ tvId, packageId, phone, paymentMethod, customerName }) {
  const cleanTvId = String(tvId || "").replace(/\D/g, "");
  if (!/^\d{5}$/.test(cleanTvId)) {
    throw new Error("رقم التلفزيون يجب أن يتكون من 5 أرقام بالضبط");
  }
  const cfg = await loadConfig();
  const pkg = (cfg.packages || []).find((p) => p.id === packageId) || (cfg.packages || [])[0];
  if (!pkg) throw new Error("الباقة غير موجودة");

  const secretCode = generateJovSecretCode(cleanTvId, pkg.durCode || "10", false);
  const days = Number(pkg.days) || 30;
  const now = Date.now();

  const fb = (cfg.firebaseUrl || "").trim().replace(/\/+$/, "");
  let existingExpiry = 0;
  if (fb.startsWith("http")) {
    try {
      const devRes = await fetch(`${fb}/devices/${cleanTvId}.json`);
      if (devRes.ok) {
        const dev = await devRes.json();
        if (dev && dev.expiryMillis && dev.expiryMillis > now) {
          existingExpiry = dev.expiryMillis;
        }
      }
    } catch {}
  }

  const baseTime = existingExpiry > now ? existingExpiry : now;
  const expiryMillis = baseTime + days * 86_400_000;
  const expiryDate = new Date(expiryMillis).toISOString().split("T")[0];
  const seq = fb.startsWith("http") ? await getNextOrderSeq(fb) : "#" + String(now).slice(-4);
  const cleanPhone = String(phone || "").replace(/\D/g, "");

  if (fb.startsWith("http")) {
    const devicePayload = {
      seq,
      customerName: customerName || (cleanPhone ? `عميل الموقع (${cleanPhone})` : "عميل الموقع"),
      phone: cleanPhone,
      status: "active",
      plan: pkg.name,
      days,
      expiryMillis,
      expiryDate,
      pin: secretCode,
      paymentMethod: paymentMethod || "online",
      updatedAt: now
    };
    await fetch(`${fb}/devices/${cleanTvId}.json`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(devicePayload)
    });

    const orderKey = seq.replace("#", "ord_");
    const orderPayload = {
      seq,
      tvId: cleanTvId,
      phone: cleanPhone,
      customerName: devicePayload.customerName,
      planId: pkg.id,
      planName: pkg.name,
      days,
      priceJod: pkg.priceJod,
      priceUsd: pkg.priceUsd,
      pin: secretCode,
      paymentMethod: paymentMethod || "online",
      status: "paid",
      expiryMillis,
      expiryDate,
      createdAt: now
    };
    await fetch(`${fb}/orders/${orderKey}.json`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(orderPayload)
    });
  }

  const waMsg = encodeURIComponent(
    `مرحباً، تم تفعيل اشتراك JOV+ (${pkg.name})\nرقم الطلب: ${seq}\nرقم التلفزيون: ${cleanTvId}\nكود التفعيل: ${secretCode}\nصالح حتى: ${expiryDate}`
  );
  const whatsappUrl = `https://wa.me/${cfg.supportWhatsapp || "962775562006"}?text=${waMsg}`;

  return {
    ok: true,
    seq,
    tvId: cleanTvId,
    planName: pkg.name,
    days,
    secretCode,
    expiryMillis,
    expiryDate,
    paymentMethod,
    whatsappUrl
  };
}

// ==================== MULTER UPLOADS ====================
const imageStorage = IS_VERCEL
  ? multer.memoryStorage()
  : multer.diskStorage({
      destination: (req, file, cb) => cb(null, UPLOADS_DIR),
      filename: (req, file, cb) => {
        const ext = path.extname(file.originalname || ".png").toLowerCase() || ".png";
        cb(null, `slide_${Date.now()}_${Math.random().toString(36).slice(2, 7)}${ext}`);
      }
    });
const uploadImage = multer({
  storage: imageStorage,
  limits: { fileSize: IS_VERCEL ? 4 * 1024 * 1024 : 15 * 1024 * 1024 }
});

const apkStorage = IS_VERCEL
  ? multer.memoryStorage()
  : multer.diskStorage({
      destination: (req, file, cb) => cb(null, DOWNLOADS_DIR),
      filename: (req, file, cb) => cb(null, "JOV_PLUS_LATEST.apk")
    });
const uploadApk = multer({
  storage: apkStorage,
  limits: { fileSize: 250 * 1024 * 1024 }
});

// ==================== PUBLIC ROUTES ====================
app.get("/", (req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, "index.html"));
});

app.get("/admin", (req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, "admin.html"));
});

app.get("/api/site-config", async (req, res) => {
  try {
    const cfg = await loadConfig();
    res.json({ ok: true, config: sanitizePublicConfig(cfg) });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get("/api/device-status/:tvId", async (req, res) => {
  const cleanTvId = String(req.params.tvId || "").replace(/\D/g, "");
  if (!/^\d{5}$/.test(cleanTvId)) {
    return res.status(400).json({ ok: false, error: "أدخل رقم تلفزيون صحيح مكون من 5 أرقام" });
  }
  const cfg = await loadConfig();
  const fb = (cfg.firebaseUrl || "").trim().replace(/\/+$/, "");
  if (!fb.startsWith("http")) {
    return res.json({ ok: true, tvId: cleanTvId, status: "unknown", remainingDays: 0 });
  }
  try {
    const r = await fetch(`${fb}/devices/${cleanTvId}.json`);
    const dev = r.ok ? await r.json() : null;
    if (!dev) {
      return res.json({ ok: true, tvId: cleanTvId, status: "inactive", remainingDays: 0, message: "الجهاز غير مفعّل بعد" });
    }
    const diff = (dev.expiryMillis || 0) - Date.now();
    const remainingDays = diff > 0 ? Math.ceil(diff / 86_400_000) : 0;
    const effectiveStatus = dev.status === "banned" || dev.status === "deleted"
      ? dev.status
      : (remainingDays > 0 ? "active" : "expired");
    res.json({
      ok: true,
      tvId: cleanTvId,
      status: effectiveStatus,
      remainingDays,
      plan: dev.plan || "",
      expiryDate: dev.expiryDate || (dev.expiryMillis ? new Date(dev.expiryMillis).toISOString().split("T")[0] : "")
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/create-checkout", async (req, res) => {
  const { tvId, packageId, method } = req.body || {};
  const cleanTvId = String(tvId || "").replace(/\D/g, "");
  if (!/^\d{5}$/.test(cleanTvId)) {
    return res.status(400).json({ ok: false, error: "رقم التلفزيون يجب أن يكون 5 أرقام" });
  }
  const cfg = await loadConfig();
  const payments = cfg.payments || {};
  if (payments.sandboxMode) {
    return res.json({ ok: true, mode: "sandbox" });
  }
  const gatewayUrl = method === "crypto" ? payments.cryptoGatewayUrl : payments.cardGatewayUrl;
  if (!gatewayUrl) {
    return res.status(400).json({ ok: false, error: "رابط بوابة الدفع غير مهيأ بعد في لوحة الإدارة (/admin)" });
  }
  const sep = gatewayUrl.includes("?") ? "&" : "?";
  const redirectUrl = `${gatewayUrl}${sep}tvId=${encodeURIComponent(cleanTvId)}&packageId=${encodeURIComponent(packageId || "m1")}`;
  res.json({ ok: true, mode: "live", redirectUrl });
});

app.post("/api/simulate-payment", async (req, res) => {
  try {
    const cfg = await loadConfig();
    if (!cfg.payments || !cfg.payments.sandboxMode) {
      return res.status(403).json({ ok: false, error: "وضع التجربة (Sandbox) معطّل حالياً" });
    }
    const { tvId, packageId, phone, method, customerName } = req.body || {};
    const result = await processPaymentActivation({
      tvId,
      packageId,
      phone,
      customerName,
      paymentMethod: method === "crypto" ? "Crypto (Sandbox)" : "Card (Sandbox)"
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message });
  }
});

app.post("/api/webhook/card", async (req, res) => {
  try {
    const { tvId, packageId, phone, customerName, status } = req.body || {};
    if (status && status !== "paid" && status !== "success" && status !== "completed") {
      return res.status(400).json({ ok: false, error: "Payment not completed" });
    }
    const result = await processPaymentActivation({
      tvId,
      packageId,
      phone,
      customerName,
      paymentMethod: "Mastercard/Visa"
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message });
  }
});

app.post("/api/webhook/crypto", async (req, res) => {
  try {
    const { tvId, packageId, phone, customerName, payment_status, status } = req.body || {};
    const st = payment_status || status;
    if (st && !["finished", "confirmed", "paid", "success"].includes(String(st).toLowerCase())) {
      return res.status(400).json({ ok: false, error: "Crypto payment not confirmed" });
    }
    const result = await processPaymentActivation({
      tvId,
      packageId,
      phone,
      customerName,
      paymentMethod: "Crypto (USDT/BTC)"
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message });
  }
});

// ==================== ADMIN AUTH & CMS ROUTES ====================
app.post("/api/admin/login", async (req, res) => {
  const { password } = req.body || {};
  const cfg = await loadConfig();
  if (!verifyPassword(cfg, password || "")) {
    return res.status(401).json({ ok: false, error: "كلمة المرور غير صحيحة" });
  }
  const token = createSessionToken(cfg);
  res.cookie("jov_admin_session", token, { httpOnly: true, sameSite: "lax", maxAge: 24 * 3600 * 1000 });
  res.json({ ok: true, token });
});

app.post("/api/admin/logout", (req, res) => {
  res.clearCookie("jov_admin_session");
  res.json({ ok: true });
});

app.get("/api/admin/config", requireAdmin, (req, res) => {
  const clone = JSON.parse(JSON.stringify(req.jovConfig));
  delete clone.adminPasswordHash;
  delete clone.adminPasswordPlain;
  res.json({ ok: true, config: clone });
});

app.put("/api/admin/config", requireAdmin, async (req, res) => {
  try {
    const current = req.jovConfig;
    const incoming = req.body || {};
    const merged = {
      ...current,
      ...incoming,
      adminPasswordHash: current.adminPasswordHash,
      adminPasswordPlain: current.adminPasswordPlain
    };
    await saveConfig(merged);
    const clone = JSON.parse(JSON.stringify(merged));
    delete clone.adminPasswordHash;
    delete clone.adminPasswordPlain;
    res.json({ ok: true, config: clone });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post("/api/admin/change-password", requireAdmin, async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if (!newPassword || String(newPassword).length < 6) {
    return res.status(400).json({ ok: false, error: "كلمة المرور الجديدة يجب أن تكون 6 أحرف على الأقل" });
  }
  const cfg = req.jovConfig;
  if (!verifyPassword(cfg, currentPassword || "")) {
    return res.status(401).json({ ok: false, error: "كلمة المرور الحالية غير صحيحة" });
  }
  cfg.adminPasswordHash = hashPassword(newPassword);
  delete cfg.adminPasswordPlain;
  await saveConfig(cfg);
  const newToken = createSessionToken(cfg);
  res.cookie("jov_admin_session", newToken, { httpOnly: true, sameSite: "lax", maxAge: 24 * 3600 * 1000 });
  res.json({ ok: true });
});

app.post("/api/admin/upload-image", requireAdmin, uploadImage.single("image"), (req, res) => {
  if (!req.file) return res.status(400).json({ ok: false, error: "لم يتم رفع أي صورة" });
  if (IS_VERCEL && req.file.buffer) {
    const mime = req.file.mimetype || "image/png";
    const dataUri = `data:${mime};base64,${req.file.buffer.toString("base64")}`;
    return res.json({ ok: true, url: dataUri });
  }
  res.json({ ok: true, url: `/uploads/${req.file.filename}` });
});

app.post("/api/admin/upload-apk", requireAdmin, uploadApk.single("apk"), async (req, res) => {
  if (!req.file) return res.status(400).json({ ok: false, error: "لم يتم رفع ملف APK" });
  if (IS_VERCEL) {
    return res.status(400).json({
      ok: false,
      error: "نظام الملفات في الاستضافة السحابية للقراءة فقط — لتحديث ملف APK، استبدل public/downloads/JOV_PLUS_LATEST.apk في المستودع أو ضع رابط التحميل الخارجي."
    });
  }
  const cfg = req.jovConfig;
  if (req.body && req.body.apkVersion) {
    cfg.apkVersion = String(req.body.apkVersion).trim();
  }
  cfg.apkDownloadUrl = "/downloads/JOV_PLUS_LATEST.apk";
  await saveConfig(cfg);

  // Sync OTA update descriptor to Firebase <FIREBASE_URL>/config/app_update.json
  const fb = (cfg.firebaseUrl || "").trim().replace(/\/+$/, "");
  const versionName = cfg.apkVersion || "22.0";
  const versionCode = parseInt((req.body && req.body.versionCode) || versionName, 10) || 22;
  const notes = (req.body && req.body.updateNotes) ? String(req.body.updateNotes).trim() : "تحديث جديد لتحسين الأداء واستقرار البث";
  const host = req.get("host");
  const fullApkUrl = host ? `${req.protocol}://${host}/downloads/JOV_PLUS_LATEST.apk` : "https://jov-plus-website.onrender.com/downloads/JOV_PLUS_LATEST.apk";
  const otaPayload = { versionCode, versionName, apkUrl: fullApkUrl, notes, updatedAt: Date.now() };
  if (fb.startsWith("http")) {
    try {
      await fetch(`${fb}/config/app_update.json`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(otaPayload)
      });
    } catch {}
  }

  res.json({ ok: true, url: cfg.apkDownloadUrl, size: req.file.size, apkVersion: cfg.apkVersion, appUpdate: otaPayload });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`JOV+ Website & CMS running on http://localhost:${PORT}`);
  });
}

module.exports = app;
