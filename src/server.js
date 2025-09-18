// backend/src/server.js
import express from "express";
import cookieParser from "cookie-parser";
import cors from "cors";
import helmet from "helmet";
import { z, ZodError } from "zod";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import { PrismaClient } from "@prisma/client";

const app = express();
const prisma = new PrismaClient();

app.use(helmet());
app.use(express.json());
app.use(cookieParser());

// --- CORS (allow localhost & 127.0.0.1) ---
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || "http://localhost:5173";
const ALLOWED_ORIGINS = new Set([
  FRONTEND_ORIGIN,
  "http://localhost:5173",
  "http://127.0.0.1:5173",
]);
app.use(
  cors({
    origin: (origin, cb) => {
      if (!origin) return cb(null, true); // same-origin/curl/Postman
      cb(null, ALLOWED_ORIGINS.has(origin));
    },
    credentials: true,
  })
);

// --- Auth cookie/JWT ---
const JWT_SECRET = process.env.JWT_SECRET || "devsecretchange";
const COOKIE_NAME = "token";
const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",
  maxAge: 7 * 24 * 3600 * 1000,
};

function requireAuth(req, res, next) {
  const token = req.cookies[COOKIE_NAME];
  if (!token) return res.sendStatus(401);
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.sendStatus(401);
  }
}

app.get("/api/health", (_req, res) => res.json({ ok: true }));

// -------- Auth --------
app.post("/api/auth/register", async (req, res) => {
  const schema = z.object({ email: z.string().email(), password: z.string().min(6) });
  const { email, password } = schema.parse(req.body);
  const hash = await bcrypt.hash(password, 10);
  try {
    const user = await prisma.user.create({ data: { email, password: hash } });
    const token = jwt.sign({ sub: user.id, email: user.email }, JWT_SECRET, { expiresIn: "7d" });
    res.cookie(COOKIE_NAME, token, COOKIE_OPTIONS);
    return res.status(201).json({ id: user.id, email: user.email });
  } catch (e) {
    if (e.code === "P2002") return res.status(409).json({ message: "Email already exists" });
    console.error(e);
    return res.sendStatus(500);
  }
});

app.post("/api/auth/login", async (req, res) => {
  const schema = z.object({ email: z.string().email(), password: z.string().min(6) });
  const { email, password } = schema.parse(req.body);
  const user = await prisma.user.findUnique({ where: { email } });
  if (!user) return res.sendStatus(401);
  const ok = await bcrypt.compare(password, user.password);
  if (!ok) return res.sendStatus(401);
  const token = jwt.sign({ sub: user.id, email: user.email }, JWT_SECRET, { expiresIn: "7d" });
  res.cookie(COOKIE_NAME, token, COOKIE_OPTIONS);
  res.json({ id: user.id, email: user.email });
});

app.post("/api/auth/logout", (_req, res) => {
  res.clearCookie(COOKIE_NAME, COOKIE_OPTIONS);
  res.sendStatus(204);
});

app.get("/api/auth/me", requireAuth, async (req, res) => {
  res.json({ id: req.user.sub, email: req.user.email });
});

// -------- Leads (CRUD + pagination + filters) --------
const parseNumList = (v) => (v ? String(v).split(",").map(Number) : undefined);

// Accepts "YYYY-MM-DD" or "YYYY-MM-DD HH:mm:ss", normalizes to YYYY-MM-DD
const ymdOnly = (input) => {
  if (!input) return null;
  const s = String(input).trim();
  const m = s.match(/^(\d{4}-\d{2}-\d{2})/);
  if (m) return m[1];
  const d = new Date(s.replace(" ", "T"));
  return isNaN(d) ? null : d.toISOString().slice(0, 10);
};
const dayStart = (yyyy_mm_dd) => new Date(`${yyyy_mm_dd}T00:00:00.000Z`);
const dayEndExclusive = (yyyy_mm_dd) => {
  const d = new Date(`${yyyy_mm_dd}T00:00:00.000Z`);
  d.setUTCDate(d.getUTCDate() + 1);
  return d;
};

const VALID_STATUS = ["new", "contacted", "qualified", "lost", "won"];
const VALID_SOURCE = ["website", "facebook_ads", "google_ads", "referral", "events", "other"];

function applyEnumFilter(req, w, field, qpEquals, qpIn, validList) {
  const rawIn = req.query[qpIn];
  if (rawIn) {
    const vals = String(rawIn)
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter((v) => validList.includes(v));
    if (vals.length) w[field] = { in: vals };
    return;
  }
  const rawEq = req.query[qpEquals];
  if (rawEq) {
    const eq = String(rawEq).trim().toLowerCase();
    if (validList.includes(eq)) {
      w[field] = eq; // exact
      return;
    }
    // partials allowed: "qual" -> ["qualified"]
    const candidates = validList.filter((v) => v.includes(eq));
    if (candidates.length) {
      w[field] = { in: candidates };
    }
  }
}

app.get("/api/leads", requireAuth, async (req, res) => {
  try {
    const page = Math.max(1, parseInt(String(req.query.page ?? "1")));
    const limit = Math.min(100, Math.max(1, parseInt(String(req.query.limit ?? "20"))));
    const skip = (page - 1) * limit;

    const w = {};

    // String contains (MySQL *_ci collation => case-insensitive; do NOT use `mode`)
    const strContains = (field, qp) => {
      const v = req.query[qp];
      if (v) w[field] = { contains: String(v) };
    };
    strContains("email", "email_contains");
    strContains("company", "company_contains");
    strContains("city", "city_contains");
    strContains("first_name", "first_name_contains");
    strContains("last_name", "last_name_contains");

    // Enums (equals, comma-list, partials)
    applyEnumFilter(req, w, "status", "status_equals", "status_in", VALID_STATUS);
    applyEnumFilter(req, w, "source", "source_equals", "source_in", VALID_SOURCE);

    // Numbers
    if (req.query.score_between) {
      const [a, b] = parseNumList(req.query.score_between);
      w.score = { gte: a, lte: b };
    }
    if (req.query.score_gt) w.score = { ...(w.score || {}), gt: Number(req.query.score_gt) };
    if (req.query.score_lt) w.score = { ...(w.score || {}), lt: Number(req.query.score_lt) };

    if (req.query.lead_value_between) {
      const [a, b] = parseNumList(req.query.lead_value_between);
      w.lead_value = { gte: a, lte: b };
    }
    if (req.query.lead_value_gt) w.lead_value = { ...(w.lead_value || {}), gt: Number(req.query.lead_value_gt) };
    if (req.query.lead_value_lt) w.lead_value = { ...(w.lead_value || {}), lt: Number(req.query.lead_value_lt) };

    // Dates: created_at (whole-day handling, tolerant inputs)
    if (req.query.created_on) {
      const on = ymdOnly(req.query.created_on);
      if (on) w.created_at = { gte: dayStart(on), lt: dayEndExclusive(on) };
    }
    if (req.query.created_after || req.query.created_before) {
      const after = ymdOnly(req.query.created_after);
      const before = ymdOnly(req.query.created_before);
      w.created_at = {
        ...(w.created_at || {}),
        ...(after ? { gte: dayStart(after) } : {}),
        ...(before ? { lt: dayEndExclusive(before) } : {}),
      };
    }

    // Dates: last_activity_at (whole-day handling, tolerant inputs)
    if (req.query.last_activity_on) {
      const on = ymdOnly(req.query.last_activity_on);
      if (on) w.last_activity_at = { gte: dayStart(on), lt: dayEndExclusive(on) };
    }
    if (req.query.last_activity_after || req.query.last_activity_before) {
      const after = ymdOnly(req.query.last_activity_after);
      const before = ymdOnly(req.query.last_activity_before);
      w.last_activity_at = {
        ...(w.last_activity_at || {}),
        ...(after ? { gte: dayStart(after) } : {}),
        ...(before ? { lt: dayEndExclusive(before) } : {}),
      };
    }

    // Boolean
    if (req.query.is_qualified !== undefined) {
      w.is_qualified = String(req.query.is_qualified).toLowerCase() === "true";
    }

    const [total, data] = await Promise.all([
      prisma.lead.count({ where: w }),
      prisma.lead.findMany({
        where: w,
        skip,
        take: limit,
        orderBy: { created_at: "desc" },
      }),
    ]);

    return res.json({ data, page, limit, total, totalPages: Math.ceil(total / limit) });
  } catch (err) {
    console.error("Leads filter error:", err);
    return res.status(400).json({ error: "Invalid filter", detail: String(err?.message || err) });
  }
});

app.post("/api/leads", requireAuth, async (req, res) => {
  const schema = z.object({
    first_name: z.string().min(1),
    last_name: z.string().min(1),
    email: z.string().email(),
    phone: z.string().optional().nullable(),
    company: z.string().optional().nullable(),
    city: z.string().optional().nullable(),
    state: z.string().optional().nullable(),
    source: z.enum(["website", "facebook_ads", "google_ads", "referral", "events", "other"]),
    status: z.enum(["new", "contacted", "qualified", "lost", "won"]),
    score: z.coerce.number().int().min(0).max(100),
    lead_value: z.coerce.number(),
    last_activity_at: z.string().optional().nullable(),
    is_qualified: z.coerce.boolean().optional(),
  });

  const payload = schema.parse(req.body);
  const lead = await prisma.lead.create({
    data: {
      ...payload,
      last_activity_at: payload.last_activity_at ? new Date(payload.last_activity_at) : null,
    },
  });
  res.status(201).json(lead);
});

// 🔧 Updated PUT: clear 400/404 errors, coerce types, parse datetime
app.put("/api/leads/:id", requireAuth, async (req, res) => {
  const schema = z.object({
    first_name: z.string().min(1).optional(),
    last_name: z.string().min(1).optional(),
    email: z.string().email().optional(),
    phone: z.string().optional().nullable(),
    company: z.string().optional().nullable(),
    city: z.string().optional().nullable(),
    state: z.string().optional().nullable(),
    source: z.enum(["website","facebook_ads","google_ads","referral","events","other"]).optional(),
    status: z.enum(["new","contacted","qualified","lost","won"]).optional(),
    score: z.coerce.number().int().min(0).max(100).optional(),
    lead_value: z.coerce.number().optional(),
    is_qualified: z.coerce.boolean().optional(),
    last_activity_at: z
      .union([z.string(), z.date()])
      .optional()
      .nullable()
      .transform((v) => {
        if (!v) return null;
        if (v instanceof Date) return v;
        const s = String(v).trim();
        if (s === "") return null;
        const d = new Date(s.replace(" ", "T"));
        return isNaN(d) ? null : d;
      }),
  });

  try {
    const parsed = schema.parse(req.body);
    const lead = await prisma.lead.update({
      where: { id: req.params.id },
      data: parsed,
    });
    res.json(lead);
  } catch (e) {
    console.error("PUT /api/leads/:id error:", e);

    if (e?.code === "P2025") {
      return res.status(404).json({ error: "Lead not found" });
    }
    if (e instanceof ZodError) {
      return res.status(400).json({ error: "Invalid payload", details: e.flatten() });
    }
    return res.status(400).json({ error: String(e?.message || e) });
  }
});

app.get("/api/leads/:id", requireAuth, async (req, res) => {
  const lead = await prisma.lead.findUnique({ where: { id: req.params.id } });
  if (!lead) return res.sendStatus(404);
  res.json(lead);
});

app.delete("/api/leads/:id", requireAuth, async (req, res) => {
  try {
    await prisma.lead.delete({ where: { id: req.params.id } });
  } catch {
    return res.sendStatus(404);
  }
  res.sendStatus(204);
});

const PORT = process.env.PORT || 8080;
app.listen(PORT, () => console.log("API running on :" + PORT));
