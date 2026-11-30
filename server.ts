// منصة توظيف ذكية - الباك اند (TypeScript، بدون أي مكتبات خارجية وقت التشغيل)
// يشتغل على Vercel (دالة serverless عبر api/index.ts) ويشتغل محلياً بـ npm run dev
// الطبقات الأمنية حسب المخطط: CORS + ترويسات أمان + حد الطلبات + CAPTCHA + التحقق من الجلسة (JWT)
// + فحص المدخلات + RLS في قاعدة البيانات (نمرر توكن المستخدم لـ Supabase فتطبّق القواعد عليه).
import { createServer, IncomingMessage, ServerResponse } from "node:http";

// ---------- المطابقة ----------
// منطق المطابقة: المؤهل + المدينة + الخبرة + الراتب + المهارات.
// ملاحظة: الجنس لا يدخل في المطابقة أبداً (اختياري في الملف الشخصي فقط).

interface Profile {
  city?: string | null;
  qualification?: string | null;
  experience_years?: number | null;
  skills?: string[] | null;
  expected_salary?: number | null;
}

interface Job {
  city?: string | null;
  qualification?: string | null;
  min_experience?: number | null;
  min_salary?: number | null;
  max_salary?: number | null;
  required_skills?: string[] | null;
}

const QUAL_ORDER = ["أخرى", "دبلوم", "بكالوريوس", "ماجستير"];

const norm = (s: string) => s.trim().toLowerCase();

function matchScore(p: Profile, j: Job): number {
  // الأوزان: مهارات 40، خبرة 20، مدينة 15، مؤهل 15، راتب 10
  let score = 0;

  const req = (j.required_skills ?? []).map(norm);
  const mine = new Set((p.skills ?? []).map(norm));
  if (req.length === 0) score += 40;
  else score += (40 * req.filter((s) => mine.has(s)).length) / req.length;

  const minExp = j.min_experience ?? 0;
  const exp = p.experience_years ?? 0;
  score += minExp <= 0 || exp >= minExp ? 20 : (20 * exp) / minExp;

  if (!j.city || (p.city && norm(p.city) === norm(j.city))) score += 15;

  if (!j.qualification) score += 15;
  else {
    const need = QUAL_ORDER.indexOf(j.qualification);
    const have = QUAL_ORDER.indexOf(p.qualification ?? "");
    if (need < 0 || have >= need) score += 15;
    else if (have >= 0) score += 7;
  }

  const exp$ = p.expected_salary;
  if (!exp$ || !j.max_salary || exp$ <= j.max_salary) score += 10;
  else if (exp$ <= j.max_salary * 1.15) score += 5;

  return Math.round(score);
}

// ---------- الإعدادات ----------
const env = (k: string, d = "") => process.env[k] ?? d;
const SUPABASE_URL = env("SUPABASE_URL").replace(/\/$/, "");
const SUPABASE_ANON_KEY = env("SUPABASE_ANON_KEY"); // المفتاح العام (publishable) فقط
const TURNSTILE_SECRET = env("TURNSTILE_SECRET"); // اختياري: لو فاضي يتعطل فحص CAPTCHA
const ALLOWED_ORIGINS = env("ALLOWED_ORIGINS", "https://eihssasalrooh224444-crypto.github.io")
  .split(",").map((s) => s.trim()).filter(Boolean);
const PORT = Number(env("PORT", "3000"));

if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
  console.error("لازم تحدد SUPABASE_URL و SUPABASE_ANON_KEY (انظر .env.example)");
  process.exit(1);
}

class HttpError extends Error {
  constructor(public status: number, msg: string) { super(msg); }
}

// ---------- حد الطلبات (في الذاكرة) ----------
const hits = new Map<string, { n: number; reset: number }>();
function rateLimit(key: string, max: number, windowMs: number) {
  const now = Date.now();
  const h = hits.get(key);
  if (!h || h.reset < now) { hits.set(key, { n: 1, reset: now + windowMs }); return; }
  if (++h.n > max) throw new HttpError(429, "طلبات كثيرة، حاول بعد قليل");
}
setInterval(() => { const t = Date.now(); for (const [k, v] of hits) if (v.reset < t) hits.delete(k); }, 60_000).unref();

// ---------- فحص المدخلات ----------
const CITIES = ["الرياض", "جدة", "مكة المكرمة", "المدينة المنورة", "الدمام", "الخبر", "الجبيل", "أبها", "تبوك", "بريدة", "حائل", "جازان", "نجران", "الطائف", "ينبع"];
const QUALS = ["دبلوم", "بكالوريوس", "ماجستير", "أخرى"];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const str = (v: unknown, f: string, max: number, required = true): string | null => {
  if (v == null || v === "") { if (required) throw new HttpError(400, `الحقل ${f} مطلوب`); return null; }
  if (typeof v !== "string" || v.trim().length > max) throw new HttpError(400, `الحقل ${f} غير صالح`);
  return v.trim();
};
const num = (v: unknown, f: string, min: number, max: number): number | null => {
  if (v == null || v === "") return null;
  const n = Number(v);
  if (!Number.isFinite(n) || n < min || n > max) throw new HttpError(400, `الحقل ${f} غير صالح`);
  return n;
};
const oneOf = (v: unknown, f: string, list: string[], required = false): string | null => {
  const s = str(v, f, 50, required);
  if (s !== null && !list.includes(s)) throw new HttpError(400, `قيمة ${f} غير مسموحة`);
  return s;
};
const skills = (v: unknown): string[] => {
  if (v == null) return [];
  if (!Array.isArray(v) || v.length > 30) throw new HttpError(400, "المهارات غير صالحة");
  return v.map((s) => { if (typeof s !== "string" || s.length > 40) throw new HttpError(400, "مهارة غير صالحة"); return s.trim(); }).filter(Boolean);
};
const id = (v: string | undefined) => { if (!v || !UUID.test(v)) throw new HttpError(400, "معرّف غير صالح"); return v; };

// ---------- Supabase (REST + Auth) ----------
async function sb(path: string, token: string | null, init: RequestInit = {}) {
  const res = await fetch(`${SUPABASE_URL}${path}`, {
    ...init,
    headers: {
      apikey: SUPABASE_ANON_KEY,
      Authorization: `Bearer ${token ?? SUPABASE_ANON_KEY}`,
      "Content-Type": "application/json",
      Prefer: "return=representation",
      ...(init.headers as Record<string, string>),
    },
  });
  const text = await res.text();
  const body = text ? JSON.parse(text) : null;
  if (!res.ok) {
    if (res.status === 409 || body?.code === "23505") throw new HttpError(409, "موجود مسبقاً");
    if (res.status === 401 || res.status === 403 || body?.code === "42501") throw new HttpError(403, "غير مسموح");
    throw new HttpError(502, "خطأ في قاعدة البيانات");
  }
  return body;
}

interface User { id: string; token: string }
async function auth(req: IncomingMessage): Promise<User> {
  const h = req.headers.authorization ?? "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : "";
  if (!token) throw new HttpError(401, "سجّل الدخول أولاً");
  const res = await fetch(`${SUPABASE_URL}/auth/v1/user`, { headers: { apikey: SUPABASE_ANON_KEY, Authorization: `Bearer ${token}` } });
  if (!res.ok) throw new HttpError(401, "الجلسة منتهية، سجّل الدخول من جديد");
  const u = (await res.json()) as { id: string };
  return { id: u.id, token };
}

async function getProfile(u: User) {
  const rows = await sb(`/rest/v1/profiles?id=eq.${u.id}&select=*`, u.token);
  return rows[0] ?? null;
}
async function requireRole(u: User, role: "seeker" | "employer") {
  const p = await getProfile(u);
  if (!p || p.role !== role) throw new HttpError(403, role === "employer" ? "للشركات فقط" : "للباحثين عن عمل فقط");
  return p;
}

// ---------- CAPTCHA (Cloudflare Turnstile) ----------
async function captcha(req: IncomingMessage, body: any) {
  if (!TURNSTILE_SECRET) return;
  const t = body?.captchaToken;
  if (typeof t !== "string" || !t) throw new HttpError(400, "أكمل التحقق (CAPTCHA)");
  const ip = String(req.headers["x-forwarded-for"] ?? req.socket.remoteAddress ?? "").split(",")[0].trim();
  const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ secret: TURNSTILE_SECRET, response: t, remoteip: ip }),
  });
  const r = (await res.json()) as { success?: boolean };
  if (!r.success) throw new HttpError(400, "فشل التحقق (CAPTCHA)");
}

// ---------- المسارات ----------
type Ctx = { req: IncomingMessage; body: any; params: string[]; query: URLSearchParams };
type Handler = (c: Ctx) => Promise<unknown>;
const routes: { method: string; re: RegExp; h: Handler; limit: number }[] = [];
const route = (method: string, path: string, h: Handler, limit = 60) =>
  routes.push({ method, re: new RegExp("^" + path.replace(/:id/g, "([^/]+)") + "$"), h, limit });

route("GET", "/health", async () => ({ ok: true }));

// الوظائف المفتوحة (عامة)
route("GET", "/api/jobs", async ({ query }) => {
  const city = oneOf(query.get("city"), "city", CITIES);
  const limit = num(query.get("limit"), "limit", 1, 100) ?? 50;
  let q = `/rest/v1/jobs?status=eq.open&select=*&order=created_at.desc&limit=${limit}`;
  if (city) q += `&city=eq.${encodeURIComponent(city)}`;
  return sb(q, null);
});

// وظائف خارجية من RapidAPI (JSearch) - المفتاح يبقى في السيرفر فقط
const extCache = new Map<string, { at: number; data: unknown }>();
route("GET", "/api/external-jobs", async ({ query }) => {
  // نستخرج المفتاح فقط (حروف وأرقام) حتى لو لُصق معه كلام زائد أو أسطر أو اقتباس
  const rawKey = env("RAPIDAPI_KEY");
  const key = rawKey.match(/(?<![A-Za-z0-9])[A-Za-z0-9]{40,60}(?![A-Za-z0-9])/)?.[0] ?? "";
  if (!rawKey.trim()) throw new HttpError(503, "الخدمة غير مفعلة");
  if (!key) throw new HttpError(503, `قيمة RAPIDAPI_KEY غير صحيحة (الطول ${rawKey.length}، المتوقع ~50 حرف)`);
  const q = (query.get("q") ?? "وظائف في الرياض").trim().slice(0, 100);
  const hit = extCache.get(q);
  if (hit && Date.now() - hit.at < 6 * 3600_000) return hit.data; // كاش 6 ساعات لتوفير الطلبات
  const url = "https://jsearch.p.rapidapi.com/search-v2?" +
    new URLSearchParams({ query: q, page: "1", num_pages: "1", country: "sa", language: "ar" });
  let res: Response;
  try {
    res = await fetch(url, {
      headers: { "X-RapidAPI-Key": key, "X-RapidAPI-Host": "jsearch.p.rapidapi.com" },
    });
  } catch (e) {
    console.error("rapidapi fetch failed:", (e as Error).name);
    throw new HttpError(502, "تعذر الاتصال بالخدمة الخارجية (تحقق من صيغة RAPIDAPI_KEY)");
  }
  if (!res.ok) throw new HttpError(502, `الخدمة الخارجية رفضت الطلب (رمز ${res.status})`);
  let raw: any;
  try { raw = await res.json(); } catch { throw new HttpError(502, "رد الخدمة الخارجية ليس JSON"); }
  // الرد قد يكون مصفوفة مباشرة أو داخل data أو data.jobs حسب إصدار الخدمة
  const list: any[] = Array.isArray(raw) ? raw
    : Array.isArray(raw?.data) ? raw.data
    : Array.isArray(raw?.data?.jobs) ? raw.data.jobs
    : Array.isArray(raw?.jobs) ? raw.jobs
    : Array.isArray(raw?.data?.data) ? raw.data.data
    : [];
  if (!list.length) {
    const keys = raw && typeof raw === "object" ? Object.keys(raw).join(",") : typeof raw;
    const inner = raw?.data && typeof raw.data === "object" && !Array.isArray(raw.data) ? Object.keys(raw.data).join(",") : "";
    throw new HttpError(502, `لا توجد وظائف في الرد (الحقول: ${keys}${inner ? " / data: " + inner : ""})`);
  }
  const data = list.slice(0, 20).map((j) => ({
    id: String(j.job_id ?? j.id ?? ""),
    title: j.job_title ?? j.title ?? "",
    company: j.employer_name ?? j.company ?? "",
    city: j.job_city ?? j.city ?? j.job_location ?? "",
    description: String(j.job_description ?? j.description ?? "").slice(0, 400),
    min_salary: j.job_min_salary ?? null,
    max_salary: j.job_max_salary ?? null,
    apply_link: j.job_apply_link ?? j.apply_link ?? "",
    source: j.job_publisher ?? j.source ?? "RapidAPI",
  }));
  extCache.set(q, { at: Date.now(), data });
  return data;
}, 10);

// الوظائف مع نسبة التطابق للباحث
route("GET", "/api/jobs/matched", async ({ req }) => {
  const u = await auth(req);
  const p = await getProfile(u);
  if (!p) throw new HttpError(404, "أكمل ملفك الشخصي أولاً");
  const jobs = await sb(`/rest/v1/jobs?status=eq.open&select=*&order=created_at.desc&limit=100`, null);
  return jobs.map((j: any) => ({ ...j, match: matchScore(p, j) })).sort((a: any, b: any) => b.match - a.match);
});

// نشر وظيفة (صاحب عمل)
route("POST", "/api/jobs", async ({ req, body }) => {
  const u = await auth(req);
  await captcha(req, body);
  await requireRole(u, "employer");
  const min = num(body?.min_salary, "min_salary", 0, 1_000_000);
  const max = num(body?.max_salary, "max_salary", 0, 1_000_000);
  if (min != null && max != null && min > max) throw new HttpError(400, "الحد الأدنى للراتب أكبر من الأعلى");
  const row = {
    employer_id: u.id,
    title: str(body?.title, "العنوان", 120),
    description: str(body?.description, "الوصف", 4000, false),
    company: str(body?.company, "الشركة", 120, false),
    city: oneOf(body?.city, "المدينة", CITIES, true),
    qualification: oneOf(body?.qualification, "المؤهل", QUALS),
    min_salary: min, max_salary: max,
    min_experience: num(body?.min_experience, "الخبرة", 0, 50) ?? 0,
    required_skills: skills(body?.required_skills),
  };
  return (await sb("/rest/v1/jobs", u.token, { method: "POST", body: JSON.stringify(row) }))[0];
}, 10);

// التقديم على وظيفة (باحث عن عمل)
route("POST", "/api/jobs/:id/apply", async ({ req, body, params }) => {
  const u = await auth(req);
  await captcha(req, body);
  await requireRole(u, "seeker");
  const row = { job_id: id(params[0]), seeker_id: u.id };
  return (await sb("/rest/v1/applications", u.token, { method: "POST", body: JSON.stringify(row) }))[0];
}, 20);

// تقديماتي
route("GET", "/api/me/applications", async ({ req }) => {
  const u = await auth(req);
  return sb(`/rest/v1/applications?seeker_id=eq.${u.id}&select=*,jobs(title,company,city)&order=created_at.desc`, u.token);
});

// ملفي الشخصي
route("GET", "/api/me/profile", async ({ req }) => {
  const p = await getProfile(await auth(req));
  if (!p) throw new HttpError(404, "لا يوجد ملف");
  return p;
});
route("PUT", "/api/me/profile", async ({ req, body }) => {
  const u = await auth(req);
  const existing = await getProfile(u);
  const row = {
    full_name: str(body?.full_name, "الاسم", 100),
    city: oneOf(body?.city, "المدينة", CITIES),
    qualification: oneOf(body?.qualification, "المؤهل", QUALS),
    experience_years: num(body?.experience_years, "الخبرة", 0, 60),
    skills: skills(body?.skills),
    expected_salary: num(body?.expected_salary, "الراتب", 0, 1_000_000),
    gender: oneOf(body?.gender, "الجنس", ["ذكر", "أنثى"]), // اختياري، لا يدخل في المطابقة
  };
  if (existing) {
    return (await sb(`/rest/v1/profiles?id=eq.${u.id}`, u.token, { method: "PATCH", body: JSON.stringify(row) }))[0];
  }
  const role = oneOf(body?.role, "النوع", ["seeker", "employer"], true);
  return (await sb("/rest/v1/profiles", u.token, { method: "POST", body: JSON.stringify({ id: u.id, role, ...row }) }))[0];
}, 20);

// طلبات التقديم على وظيفة (صاحب الوظيفة فقط - الصلاحية من RLS)
route("GET", "/api/jobs/:id/applications", async ({ req, params }) => {
  const u = await auth(req);
  await requireRole(u, "employer");
  const jobId = id(params[0]);
  const jobs = await sb(`/rest/v1/jobs?id=eq.${jobId}&employer_id=eq.${u.id}&select=*`, u.token);
  if (!jobs[0]) throw new HttpError(404, "الوظيفة غير موجودة");
  const apps = await sb(`/rest/v1/applications?job_id=eq.${jobId}&select=*,profiles(*)&order=created_at.desc`, u.token);
  return apps.map((a: any) => ({ ...a, match: a.profiles ? matchScore(a.profiles, jobs[0]) : null }))
    .sort((a: any, b: any) => (b.match ?? 0) - (a.match ?? 0));
});

// قبول/رفض طلب
route("PATCH", "/api/applications/:id", async ({ req, body, params }) => {
  const u = await auth(req);
  await requireRole(u, "employer");
  const status = oneOf(body?.status, "الحالة", ["pending", "accepted", "rejected"], true);
  const rows = await sb(`/rest/v1/applications?id=eq.${id(params[0])}`, u.token, { method: "PATCH", body: JSON.stringify({ status }) });
  if (!rows[0]) throw new HttpError(404, "الطلب غير موجود");
  return rows[0];
}, 30);

// ---------- الخادم ----------
function readBody(req: IncomingMessage): Promise<any> {
  // Vercel يقرأ الـ body مسبقاً ويضعه في req.body
  const pre = (req as any).body;
  if (pre !== undefined && pre !== null) {
    if (typeof pre === "object" && !Buffer.isBuffer(pre)) return Promise.resolve(pre);
    try { return Promise.resolve(JSON.parse(Buffer.isBuffer(pre) ? pre.toString("utf8") : String(pre))); }
    catch { return Promise.reject(new HttpError(400, "JSON غير صالح")); }
  }
  return new Promise((resolve, reject) => {
    let size = 0; const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => { size += c.length; if (size > 100_000) { reject(new HttpError(413, "الطلب كبير")); req.destroy(); } else chunks.push(c); });
    req.on("end", () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString("utf8"))); } catch { reject(new HttpError(400, "JSON غير صالح")); }
    });
    req.on("error", reject);
  });
}

function send(res: ServerResponse, status: number, data: unknown, origin?: string) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'none'",
    "Cache-Control": "no-store",
    ...(origin ? { "Access-Control-Allow-Origin": origin, Vary: "Origin" } : {}),
  });
  res.end(JSON.stringify(data));
}

export default async function handler(req: IncomingMessage, res: ServerResponse) {
  const origin = req.headers.origin;
  const okOrigin = origin && ALLOWED_ORIGINS.includes(origin) ? origin : undefined;
  try {
    if (origin && !okOrigin) throw new HttpError(403, "المصدر غير مسموح");
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": okOrigin ?? "",
        "Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,OPTIONS",
        "Access-Control-Allow-Headers": "Authorization,Content-Type",
        "Access-Control-Max-Age": "600", Vary: "Origin",
      });
      return res.end();
    }
    const url = new URL(req.url ?? "/", "http://x");
    const ip = String(req.headers["x-forwarded-for"] ?? req.socket.remoteAddress ?? "").split(",")[0].trim();
    rateLimit(`g:${ip}`, 300, 60_000);
    for (const r of routes) {
      if (r.method !== req.method) continue;
      const m = (url.searchParams.get("__p") ?? url.pathname).match(r.re);
      if (!m) continue;
      rateLimit(`${r.method}${r.re.source}:${ip}`, r.limit, 60_000);
      const body = req.method === "GET" ? {} : await readBody(req);
      return send(res, 200, await r.h({ req, body, params: m.slice(1), query: url.searchParams }), okOrigin);
    }
    throw new HttpError(404, "غير موجود");
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.status, { error: e.message }, okOrigin);
    console.error(e);
    send(res, 500, { error: "خطأ في الخادم" }, okOrigin);
  }
}

// محلياً فقط: على Vercel الدالة تُستدعى من api/index.ts
if (!process.env.VERCEL) {
  createServer(handler).listen(PORT, () => console.log(`API تشتغل على المنفذ ${PORT}`));
}
