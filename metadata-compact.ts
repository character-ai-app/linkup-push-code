// metadata-ping (compact deployable, Round 29)
// Device/country/presence metadata for account safety, exactly
// as disclosed in the live privacy policy: IP kept 30 days,
// device/country/presence 90 days, never for advertising.
// verify_jwt ON; caller resolved from the JWT. The IP is taken
// from x-forwarded-for / cf-connecting-ip SERVER-side — a body
// IP is never trusted. Country prefers the edge header
// (cf-ipcountry), else the client's best-effort code.
// Writes via service-role: user_devices upsert + presence_history
// insert + retention cleanup. Nothing secret logged.
import { serve } from "https://deno.land/std@0.168.0/http/server.ts";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (s: number, o: unknown) =>
  new Response(JSON.stringify(o), { status: s, headers: { ...cors, "Content-Type": "application/json" } });
const err = (s: number, m: string) => json(s, { error: m });

const SB_URL = (Deno.env.get("SUPABASE_URL") || "").replace(/\/$/, "");
const ANON = Deno.env.get("SUPABASE_ANON_KEY") || "";
const SVC = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || Deno.env.get("SERVICE_ROLE_KEY") || "";
const sbH = () => ({ apikey: SVC, Authorization: `Bearer ${SVC}`, "Content-Type": "application/json" });

const cap = (v: unknown, max: number): string | null => {
  if (typeof v !== "string") return null;
  const t = v.trim();
  return t ? t.slice(0, max) : null;
};
const country = (v: unknown): string | null => {
  const c = cap(v, 2);
  return c && /^[A-Za-z]{2}$/.test(c) ? c.toUpperCase() : null;
};

async function callerId(jwt: string): Promise<string | null> {
  try {
    const r = await fetch(`${SB_URL}/auth/v1/user`,
      { headers: { apikey: ANON || SVC, Authorization: `Bearer ${jwt}` } });
    if (!r.ok) return null;
    const d = await r.json().catch(() => null);
    return d && typeof d.id === "string" && d.id ? d.id : null;
  } catch { return null; }
}

async function sbWrite(method: string, path: string, body: unknown,
                       prefer: string): Promise<boolean> {
  try {
    const r = await fetch(`${SB_URL}/rest/v1/${path}`, {
      method, headers: { ...sbH(), Prefer: prefer },
      body: body === null ? undefined : JSON.stringify(body),
    });
    return r.ok;
  } catch { return false; }
}

// Retention: IP nulled after 30d, rows deleted after 90d.
// Runs on each ping; indexed, cheap at this scale. Best-effort.
async function retention(now: number): Promise<void> {
  const d30 = now - 30 * 86400000, d90 = now - 90 * 86400000;
  await sbWrite("PATCH",
    `presence_history?created_at=lt.${d30}&ip=not.is.null`,
    { ip: null }, "return=minimal");
  await sbWrite("DELETE", `presence_history?created_at=lt.${d90}`,
    null, "return=minimal");
  await sbWrite("DELETE", `user_devices?last_seen_at=lt.${d90}`,
    null, "return=minimal");
}

serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return err(405, "Invalid request");
  if (!SB_URL || !SVC) return err(503, "Metadata is unavailable right now");
  const auth = req.headers.get("authorization") || "";
  const jwt = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  const caller = jwt ? await callerId(jwt) : null;
  if (!caller) return err(401, "Sign in again to continue");
  const body = await req.json().catch(() => null);
  if (!body || typeof body !== "object") return err(400, "Invalid request");
  const event = body.event === "offline" ? "offline" : "online";
  const model = cap(body.device_model, 80) || "";
  const resolution = cap(body.resolution, 20) || "";
  const version = cap(body.app_version, 20);
  // Server-side IP + country; client values are hints only.
  const fwd = req.headers.get("x-forwarded-for") || "";
  const ip = cap(req.headers.get("cf-connecting-ip") || fwd.split(",")[0], 64);
  const cc = country(req.headers.get("cf-ipcountry")) || country(body.country);
  const now = Date.now();
  const deviceOk = await sbWrite("POST",
    "user_devices?on_conflict=user_id,device_model,resolution",
    { user_id: caller, device_model: model, resolution,
      app_version: version, country: cc, last_seen_at: now },
    "resolution=merge-duplicates,return=minimal");
  const presenceOk = await sbWrite("POST", "presence_history",
    { id: crypto.randomUUID(), user_id: caller, event,
      ip, country: cc, device_model: model || null, created_at: now },
    "return=minimal");
  await retention(now);
  if (!deviceOk && !presenceOk) return err(503, "Metadata is unavailable right now");
  return json(200, { ok: true });
});
