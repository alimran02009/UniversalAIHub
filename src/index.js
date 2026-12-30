const ITERATIONS = 100000;
const SESSION_DAYS = 7;

function escapeHtml(value) { return String(value ?? "").replace(/[&<>]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;"}[c])); }

function json(data, status = 200, headers = {}) {
  return Response.json(data, { status, headers });
}

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64url(value) {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return base64url(new Uint8Array(digest));
}

async function hashPassword(password, saltValue) {
  const salt = saltValue ? fromBase64url(saltValue) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: ITERATIONS, hash: "SHA-256" },
    key,
    256
  );
  return { salt: base64url(salt), hash: base64url(new Uint8Array(bits)) };
}

async function verifyPassword(password, salt, expectedHash) {
  const result = await hashPassword(password, salt);
  return result.hash === expectedHash;
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const entry = cookie.split(";").map((part) => part.trim()).find((part) => part.startsWith(name + "="));
  return entry ? entry.slice(name.length + 1) : null;
}

function sessionCookie(token, maxAge = SESSION_DAYS * 86400) {
  return `uh_session=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

async function createSession(userId, env) {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const token = base64url(bytes);
  const tokenHash = await sha256(token);
  await env.DB.prepare(
    "INSERT INTO sessions (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now', ?))"
  ).bind(userId, tokenHash, `+${SESSION_DAYS} days`).run();
  return token;
}

async function currentUser(request, env) {
  const token = getCookie(request, "uh_session");
  if (!token) return null;
  const tokenHash = await sha256(token);
  return env.DB.prepare(
    "SELECT users.id, users.name, users.email, users.role, users.status FROM sessions JOIN users ON users.id = sessions.user_id WHERE sessions.token_hash = ? AND sessions.expires_at > datetime('now') AND users.status = 'active' LIMIT 1"
  ).bind(tokenHash).first();
}

async function readBody(request) {
  try {
    const body = await request.json();
    return body && typeof body === "object" ? body : null;
  } catch {
    return null;
  }
}

async function handleApi(request, env, url) {
  if (url.pathname === "/api/health" && request.method === "GET") {
    try {
      await env.DB.prepare("SELECT 1 AS ok").first();
      return json({ ok: true, service: "UniversalAIHub API", database: "connected" });
    } catch {
      return json({ ok: false, service: "UniversalAIHub API", database: "unavailable" }, 503);
    }
  }

  if (url.pathname === "/api/auth/register" && request.method === "POST") {
    const registrationSetting = await env.DB.prepare(
      "SELECT setting_value FROM platform_settings WHERE setting_key = 'registration_enabled' LIMIT 1"
    ).first();
    if (registrationSetting?.setting_value === "false") {
      return json({ ok: false, error: "New user registration is currently disabled." }, 403);
    }
    const body = await readBody(request);
    const name = typeof body?.name === "string" ? body.name.trim() : "";
    const email = typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body?.password === "string" ? body.password : "";

    if (name.length < 2 || name.length > 80 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 12 || password.length > 128) {
      return json({ ok: false, error: "Enter a valid name and email. Password must be 12–128 characters." }, 400);
    }
    if (email === String(env.ADMIN_EMAIL || "").trim().toLowerCase()) {
      return json({ ok: false, error: "This email is reserved for the initial administrator setup." }, 403);
    }

    try {
      const credentials = await hashPassword(password);
      const result = await env.DB.prepare(
        "INSERT INTO users (name, email, password_hash, role, status) VALUES (?, ?, ?, 'user', 'active')"
      ).bind(name, email, `${credentials.salt}:${credentials.hash}`).run();
      const userId = result.meta.last_row_id;
      const token = await createSession(userId, env);
      return json(
        { ok: true, user: { id: userId, name, email, role: "user" } },
        201,
        { "Set-Cookie": sessionCookie(token) }
      );
    } catch {
      return json({ ok: false, error: "Registration could not be completed. The email may already be registered." }, 409);
    }
  }

  if (url.pathname === "/api/auth/login" && request.method === "POST") {
    const body = await readBody(request);
    const email = typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body?.password === "string" ? body.password : "";
    if (!email || !password || password.length > 128) {
      return json({ ok: false, error: "Invalid email or password." }, 400);
    }

    const user = await env.DB.prepare(
      "SELECT id, name, email, password_hash, role, status FROM users WHERE email = ? LIMIT 1"
    ).bind(email).first();
    if (!user || user.status !== "active") return json({ ok: false, error: "Invalid email or password." }, 401);

    const separator = user.password_hash.indexOf(":");
    if (separator < 1) return json({ ok: false, error: "Account credentials need to be reset." }, 401);
    const salt = user.password_hash.slice(0, separator);
    const expectedHash = user.password_hash.slice(separator + 1);
    if (!(await verifyPassword(password, salt, expectedHash))) {
      return json({ ok: false, error: "Invalid email or password." }, 401);
    }

    const token = await createSession(user.id, env);
    return json(
      { ok: true, user: { id: user.id, name: user.name, email: user.email, role: user.role } },
      200,
      { "Set-Cookie": sessionCookie(token) }
    );
  }

  if (url.pathname === "/api/auth/me" && request.method === "GET") {
    const user = await currentUser(request, env);
    return user ? json({ ok: true, user }) : json({ ok: false, user: null }, 401);
  }

  if (url.pathname === "/api/auth/logout" && request.method === "POST") {
    const token = getCookie(request, "uh_session");
    if (token) {
      await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(token)).run();
    }
    return json({ ok: true }, 200, { "Set-Cookie": sessionCookie("", 0) });
  }

  if (url.pathname === "/api/admin/bootstrap" && request.method === "POST") {
    const suppliedSecret = request.headers.get("X-Admin-Setup-Secret") || "";
    if (!env.ADMIN_SETUP_SECRET) {
      return json({ ok: false, error: "Setup secret is not configured for this Worker deployment. Check Production secrets and redeploy." }, 503);
    }
    if (suppliedSecret.length < 20 || suppliedSecret !== env.ADMIN_SETUP_SECRET) {
      return json({ ok: false, error: "The setup secret entered in the form does not match the Production secret. Copy the latest saved value exactly; do not include spaces." }, 401);
    }

    const adminEmail = String(env.ADMIN_EMAIL || "").trim().toLowerCase();
    const body = await readBody(request);
    const name = typeof body?.name === "string" ? body.name.trim() : "";
    const password = typeof body?.password === "string" ? body.password : "";
    if (!adminEmail || name.length < 2 || name.length > 80 || password.length < 12 || password.length > 128) {
      return json({ ok: false, error: "Admin email is not configured, or the name/password does not meet the requirements." }, 400);
    }

    const existingAdmin = await env.DB.prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1").first();
    if (existingAdmin) return json({ ok: false, error: "An administrator account has already been created." }, 409);

    const credentials = await hashPassword(password);
    try {
      const result = await env.DB.prepare(
        "INSERT INTO users (name, email, password_hash, role, status) VALUES (?, ?, ?, 'admin', 'active')"
      ).bind(name, adminEmail, `${credentials.salt}:${credentials.hash}`).run();
      const token = await createSession(result.meta.last_row_id, env);
      return json(
        { ok: true, message: "Initial administrator created. Remove ADMIN_SETUP_SECRET from Worker secrets now." },
        201,
        { "Set-Cookie": sessionCookie(token) }
      );
    } catch {
      return json({ ok: false, error: "Admin account could not be created. Check whether the email is already registered." }, 409);
    }
  }

  if (url.pathname === "/api/admin/settings" && (request.method === "GET" || request.method === "PUT")) {
    const user = await currentUser(request, env);
    if (!user) return json({ ok: false, error: "Authentication required." }, 401);
    if (user.role !== "admin") return json({ ok: false, error: "Administrator access required." }, 403);

    if (request.method === "GET") {
      const result = await env.DB.prepare(
        "SELECT setting_key, setting_value FROM platform_settings ORDER BY setting_key"
      ).all();
      const settings = Object.fromEntries((result.results || []).map((row) => [row.setting_key, row.setting_value]));
      return json({ ok: true, settings });
    }

    const body = await readBody(request);
    if (!body) return json({ ok: false, error: "A valid JSON body is required." }, 400);
    const updates = [];
    if (body.platform_name !== undefined) {
      if (typeof body.platform_name !== "string" || body.platform_name.trim().length < 2 || body.platform_name.trim().length > 80) {
        return json({ ok: false, error: "Platform name must be 2–80 characters." }, 400);
      }
      updates.push(["platform_name", body.platform_name.trim()]);
    }
    if (body.registration_enabled !== undefined) {
      if (typeof body.registration_enabled !== "boolean") return json({ ok: false, error: "Registration setting must be true or false." }, 400);
      updates.push(["registration_enabled", String(body.registration_enabled)]);
    }
    if (body.maintenance_mode !== undefined) {
      if (typeof body.maintenance_mode !== "boolean") return json({ ok: false, error: "Maintenance setting must be true or false." }, 400);
      updates.push(["maintenance_mode", String(body.maintenance_mode)]);
    }
    if (body.support_email !== undefined) {
      if (typeof body.support_email !== "string" || body.support_email.length > 254 || (body.support_email.trim() && !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(body.support_email.trim()))) return json({ ok: false, error: "Enter a valid support email address." }, 400);
      updates.push(["support_email", body.support_email.trim().toLowerCase()]);
    }
    for (const [key, maxLength] of [["maintenance_title",100],["maintenance_message",3000],["maintenance_reason",500],["maintenance_extra",1000]]) {
      if (body[key] !== undefined) {
        if (typeof body[key] !== "string" || body[key].length > maxLength) return json({ok:false,error:key+" is too long or invalid."},400);
        updates.push([key,body[key].trim()]);
      }
    }
    for (const key of ["maintenance_start_at","maintenance_end_at"]) {
      if (body[key] !== undefined) {
        if (typeof body[key] !== "string" || (body[key] !== "" && !Number.isFinite(Date.parse(body[key])))) return json({ok:false,error:"Invalid maintenance date/time."},400);
        updates.push([key,body[key]]);
      }
    }
    if (!updates.length) return json({ ok: false, error: "No valid settings were provided." }, 400);

    for (const [key, value] of updates) {
      await env.DB.prepare(
        "INSERT INTO platform_settings (setting_key, setting_value) VALUES (?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_at = CURRENT_TIMESTAMP"
      ).bind(key, value).run();
    }
    return json({ ok: true, updated: updates.map(([key]) => key) });
  }

  if (url.pathname === "/api/admin/users" && request.method === "GET") {
    const user = await currentUser(request, env);
    if (!user) return json({ ok: false, error: "Authentication required." }, 401);
    if (user.role !== "admin") return json({ ok: false, error: "Administrator access required." }, 403);
    const result = await env.DB.prepare(
      "SELECT id, name, email, role, status, created_at FROM users ORDER BY id DESC LIMIT 100"
    ).all();
    return json({ ok: true, users: result.results || [] });
  }

  if (url.pathname === "/api/admin/models" || /^\/api\/admin\/models\/\d+$/.test(url.pathname)) {
    const user = await currentUser(request, env);
    if (!user) return json({ ok: false, error: "Authentication required." }, 401);
    if (user.role !== "admin") return json({ ok: false, error: "Administrator access required." }, 403);

    const columns = await env.DB.prepare("PRAGMA table_info(ai_models)").all();
    if (!(columns.results || []).some((column) => column.name === "version")) {
      await env.DB.prepare("ALTER TABLE ai_models ADD COLUMN version TEXT").run();
    }

    const modelMatch = url.pathname.match(/^\/api\/admin\/models\/(\d+)$/);
    if (modelMatch && request.method === "PATCH") {
      const id = Number(modelMatch[1]);
      const body = await readBody(request);
      const name = typeof body?.name === "string" ? body.name.trim() : "";
      const provider = typeof body?.provider === "string" ? body.provider.trim() : "";
      const modelKey = typeof body?.model_key === "string" ? body.model_key.trim() : "";
      const version = typeof body?.version === "string" ? body.version.trim() : "";
      const description = typeof body?.description === "string" ? body.description.trim() : "";
      if (name.length < 2 || name.length > 100 || provider.length > 100 || modelKey.length > 150 || version.length > 50 || description.length > 500) {
        return json({ ok: false, error: "Check the model fields and their length limits." }, 400);
      }
      const result = await env.DB.prepare(
        "UPDATE ai_models SET name = ?, provider = ?, model_key = ?, version = ?, description = ? WHERE id = ?"
      ).bind(name, provider || null, modelKey || null, version || null, description || null, id).run();
      if (!result.meta.changes) return json({ ok: false, error: "Model not found." }, 404);
      return json({ ok: true });
    }

    if (modelMatch && request.method === "POST") {
      const id = Number(modelMatch[1]);
      const body = await readBody(request);
      if (typeof body?.is_active !== "boolean") return json({ ok: false, error: "Invalid model status." }, 400);
      const result = await env.DB.prepare("UPDATE ai_models SET is_active = ? WHERE id = ?")
        .bind(body.is_active ? 1 : 0, id).run();
      if (!result.meta.changes) return json({ ok: false, error: "Model not found." }, 404);
      return json({ ok: true, is_active: body.is_active ? 1 : 0 });
    }

    if (url.pathname === "/api/admin/models" && request.method === "GET") {
      const result = await env.DB.prepare(
        "SELECT id, name, provider, model_key, version, description, is_active, created_at FROM ai_models ORDER BY id DESC LIMIT 200"
      ).all();
      return json({ ok: true, models: result.results || [] });
    }

    if (url.pathname === "/api/admin/models" && request.method === "POST") {
      const body = await readBody(request);
      const name = typeof body?.name === "string" ? body.name.trim() : "";
      const provider = typeof body?.provider === "string" ? body.provider.trim() : "";
      const modelKey = typeof body?.model_key === "string" ? body.model_key.trim() : "";
      const version = typeof body?.version === "string" ? body.version.trim() : "";
      const description = typeof body?.description === "string" ? body.description.trim() : "";
      if (name.length < 2 || name.length > 100 || provider.length > 100 || modelKey.length > 150 || version.length > 50 || description.length > 500) {
        return json({ ok: false, error: "Enter a model name (2–100 characters); other fields must be within their limits." }, 400);
      }
      const result = await env.DB.prepare(
        "INSERT INTO ai_models (name, provider, model_key, version, description, is_active) VALUES (?, ?, ?, ?, ?, 1)"
      ).bind(name, provider || null, modelKey || null, version || null, description || null).run();
      return json({ ok: true, model: { id: result.meta.last_row_id, name, provider, model_key: modelKey, version, description, is_active: 1 } }, 201);
    }

    return json({ ok: false, error: "Method not allowed." }, 405);
  }

  if (url.pathname === "/api/admin/usage-logs" && request.method === "GET") {
    const user = await currentUser(request, env);
    if (!user) return json({ ok: false, error: "Authentication required." }, 401);
    if (user.role !== "admin") return json({ ok: false, error: "Administrator access required." }, 403);
    const result = await env.DB.prepare(
      "SELECT usage_logs.id, usage_logs.user_id, users.name AS user_name, users.email AS user_email, usage_logs.model_id, ai_models.name AS model_name, usage_logs.action, usage_logs.created_at FROM usage_logs LEFT JOIN users ON users.id = usage_logs.user_id LEFT JOIN ai_models ON ai_models.id = usage_logs.model_id ORDER BY usage_logs.id DESC LIMIT 200"
    ).all();
    return json({ ok: true, logs: result.results || [] });
  }

  if (url.pathname.startsWith("/api/admin/")) {
    const user = await currentUser(request, env);
    if (!user) return json({ ok: false, error: "Authentication required." }, 401);
    if (user.role !== "admin") return json({ ok: false, error: "Administrator access required." }, 403);
    return json({ ok: false, error: "Admin route not implemented yet." }, 404);
  }

  if (url.pathname.startsWith("/api/")) {
    return json({ ok: false, error: "API route not found." }, 404);
  }

  return null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Maintenance mode with editable text and scheduled reopening.
    if (url.pathname !== "/api/health") {
      let maintenanceEnabled = false;
      let maintenanceSettings = {};
      try {
        const result = await env.DB.prepare("SELECT setting_key, setting_value FROM platform_settings WHERE setting_key IN ('maintenance_mode','maintenance_title','maintenance_message','maintenance_reason','maintenance_extra','maintenance_start_at','maintenance_end_at')").all();
        maintenanceSettings = Object.fromEntries((result.results || []).map(row => [row.setting_key,row.setting_value]));
        maintenanceEnabled = maintenanceSettings.maintenance_mode === "true";
        const endTime = maintenanceSettings.maintenance_end_at ? Date.parse(maintenanceSettings.maintenance_end_at) : NaN;
        if (maintenanceEnabled && Number.isFinite(endTime) && Date.now() >= endTime) {
          await env.DB.prepare("INSERT INTO platform_settings (setting_key,setting_value) VALUES ('maintenance_mode','false') ON CONFLICT(setting_key) DO UPDATE SET setting_value='false',updated_at=CURRENT_TIMESTAMP").run();
          maintenanceEnabled = false;
        }
      } catch {}
      if (maintenanceEnabled) {
        const user = await currentUser(request, env).catch(() => null);
        const isAdmin = user?.role === "admin";

        if (url.pathname.startsWith("/api/")) {
          if (!isAdmin && url.pathname !== "/api/auth/login") {
            return json({
              ok: false,
              error: "Universal AI Hub is temporarily under maintenance. Please try again later."
            }, 503, { "Retry-After": "300" });
          }
        } else if (!isAdmin) {
          const title = escapeHtml(maintenanceSettings.maintenance_title || "Maintenance in progress");
          const message = escapeHtml(maintenanceSettings.maintenance_message || "Universal AI Hub is temporarily under maintenance. Please check back soon.").replace(/\\r?\\n/g,"<br>");
          const reason = escapeHtml(maintenanceSettings.maintenance_reason || "");
          const extra = escapeHtml(maintenanceSettings.maintenance_extra || "").replace(/\\r?\\n/g,"<br>");
          const fmt = value => { const d=value?new Date(value):null; return d&&Number.isFinite(d.getTime())?new Intl.DateTimeFormat("en-BD",{dateStyle:"medium",timeStyle:"short",hour12:true,timeZone:"Asia/Dhaka"}).format(d):""; };
          const started=fmt(maintenanceSettings.maintenance_start_at), reopens=fmt(maintenanceSettings.maintenance_end_at);
          const schedule=(started||reopens)?"<section><h2>Maintenance Schedule</h2>"+(started?"<p><b>Started:</b> "+escapeHtml(started)+" (Bangladesh time)</p>":"")+(reopens?"<p><b>Expected reopening:</b> "+escapeHtml(reopens)+" (Bangladesh time)</p>":"")+"</section>":"";
          const reasonBlock=reason?"<section><h2>Reason for maintenance</h2><p>"+reason+"</p></section>":"";
          const extraBlock=extra?"<section><h2>Additional information</h2><p>"+extra+"</p></section>":"";
          const html="<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>"+title+" | Universal AI Hub</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:linear-gradient(135deg,#081329,#17345c);color:#f5f7ff;font-family:Arial,sans-serif}main{width:min(100%,680px);padding:clamp(26px,6vw,48px);text-align:center;background:#101e35;border:1px solid #ffffff25;border-radius:20px;box-shadow:0 20px 60px #0005}.symbol{font-size:46px;margin-bottom:14px}h1{font-size:clamp(25px,5vw,36px)}p{color:#d1def2;line-height:1.75;overflow-wrap:anywhere}section{margin-top:22px;padding:16px;text-align:left;background:#ffffff0c;border:1px solid #ffffff18;border-radius:12px}section h2{font-size:16px}</style></head><body><main><div class='symbol' aria-hidden='true'>🛠️</div><h1>"+title+"</h1><p>"+message+"</p>"+reasonBlock+schedule+extraBlock+"<p>Universal AI Hub</p></main></body></html>";
          return new Response(html, {
            status: 503,
            headers: {
              "Content-Type": "text/html; charset=utf-8",
              "Cache-Control": "no-store",
              "Retry-After": "300"
            }
          });
        }
      }
    }

    const apiResponse = await handleApi(request, env, url);
    if (apiResponse) return apiResponse;
    return env.ASSETS.fetch(request);
  }
};
