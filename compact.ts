// push-notify (compact deployable equivalent of index.ts)
// Data-only FCM wake-ups for message/call. Payload carries ids only
// ({kind, chat_id, message_id|call_id, sender_id, recipient_id}) —
// no message text, no names. App wakes, fetches + decrypts itself.
// verify_jwt ON; caller via Auth API. Recipients always derived
// server-side (chat_members / call invites); toUserId only validated.
// Service account: private bucket push-secrets/fcm-service-account.json
// via SERVICE_ROLE_KEY (cached), FCM_SERVICE_ACCOUNT env fallback.
// Nothing secret/token logged or returned; generic errors; no npm deps.
import { serve } from "https://deno.land/std@0.168.0/http/server.ts";

const MAX_RECIPIENTS = 200, MAX_TOKENS = 500;
const OAUTH_URL = "https://oauth2.googleapis.com/token";
const E_BAD = "Invalid request", E_AUTH = "Sign in again to continue";
const E_FORBID = "You cannot send this notification";
const E_UNAVAIL = "Push is unavailable right now, please try again later";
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
const SVC = Deno.env.get("SERVICE_ROLE_KEY") || Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
const sbH = () => ({ apikey: SVC, Authorization: `Bearer ${SVC}`, "Content-Type": "application/json" });
const eq = encodeURIComponent;
const inList = (v: string[]) => `in.(${v.map(eq).join(",")})`;
const nonEmpty = (v: unknown): v is string => typeof v === "string" && v.trim().length > 0;
const validId = (v: unknown): v is string => nonEmpty(v) && v.length <= 128 && !/\s/.test(v);

async function sbGet(path: string): Promise<any> { // throws: fail closed
  const r = await fetch(`${SB_URL}/rest/v1/${path}`, { headers: sbH() }).catch(() => null);
  if (!r || !r.ok) throw new Error("query failed");
  return await r.json().catch(() => null);
}
async function sbWrite(method: string, path: string, body: unknown): Promise<void> {
  try { // best-effort (token pruning); never fails the push
    await fetch(`${SB_URL}/rest/v1/${path}`, {
      method, headers: { ...sbH(), Prefer: "return=minimal" },
      body: body === null ? undefined : JSON.stringify(body),
    });
  } catch { /* advisory */ }
}
async function callerId(jwt: string): Promise<string | null> {
  if (!SB_URL || (!ANON && !SVC)) return null;
  try {
    const r = await fetch(`${SB_URL}/auth/v1/user`,
      { headers: { apikey: ANON || SVC, Authorization: `Bearer ${jwt}` } });
    if (!r.ok) return null;
    const d = await r.json().catch(() => null);
    return d && typeof d.id === "string" && d.id ? d.id : null;
  } catch { return null; }
}
// Recipients from server rows only. Not-found and not-yours both 403.
type Derived = { recipients: string[] } | { response: Response };
const clean = (ids: unknown[], caller: string) =>
  [...new Set(ids)].filter((id): id is string => typeof id === "string" && !!id && id !== caller)
    .slice(0, MAX_RECIPIENTS);

async function forMessage(caller: string, chatId: string, messageId: string): Promise<Derived> {
  let rows: any, members: any;
  try {
    rows = await sbGet(`messages?select=id,chat_id,sender_id&id=eq.${eq(messageId)}&limit=1`);
  } catch { return { response: err(503, E_UNAVAIL) }; }
  const row = Array.isArray(rows) && rows[0] ? rows[0] : null;
  if (!row || row.sender_id !== caller || row.chat_id !== chatId)
    return { response: err(403, E_FORBID) };
  try {
    members = await sbGet(`chat_members?select=user_id&chat_id=eq.${eq(chatId)}&limit=${MAX_RECIPIENTS + 1}`);
  } catch { return { response: err(503, E_UNAVAIL) }; }
  if (!Array.isArray(members)) return { response: err(503, E_UNAVAIL) };
  return { recipients: clean(members.map((m: any) => m.user_id), caller) };
}
async function forCall(caller: string, callId: string): Promise<Derived> {
  let rows: any;
  try {
    rows = await sbGet(`call_signaling?select=to_user&call_id=eq.${eq(callId)}` +
      `&kind=eq.invite&from_user=eq.${eq(caller)}&limit=${MAX_RECIPIENTS + 1}`);
  } catch { return { response: err(503, E_UNAVAIL) }; }
  if (!Array.isArray(rows) || rows.length === 0) return { response: err(403, E_FORBID) };
  const recipients = clean(rows.map((r: any) => r.to_user), caller);
  return recipients.length ? { recipients } : { response: err(403, E_FORBID) };
}
// Tokens: device_tokens first, profiles.fcm_token fallback per user.
interface DevTok { userId: string; token: string }
async function lookupTokens(recipients: string[]): Promise<DevTok[]> {
  if (!recipients.length) return [];
  const found: DevTok[] = [], have = new Set<string>();
  let failed = false;
  try {
    const rows = await sbGet(`device_tokens?select=user_id,token&platform=eq.android` +
      `&user_id=${inList(recipients)}&limit=${MAX_TOKENS}`);
    if (Array.isArray(rows)) for (const r of rows)
      if (r && typeof r.user_id === "string" && nonEmpty(r.token)) {
        found.push({ userId: r.user_id, token: r.token }); have.add(r.user_id);
      }
  } catch { failed = true; }
  const missing = recipients.filter((id) => !have.has(id));
  if (missing.length) try {
    const rows = await sbGet(`profiles?select=user_id,fcm_token&user_id=${inList(missing)}&limit=${MAX_RECIPIENTS}`);
    if (Array.isArray(rows)) for (const r of rows)
      if (r && typeof r.user_id === "string" && nonEmpty(r.fcm_token))
        found.push({ userId: r.user_id, token: r.fcm_token });
  } catch { failed = true; }
  if (!found.length && failed) throw new Error("token lookup failed");
  const seen = new Set<string>(); // one send per physical device
  return found.filter((t) => !seen.has(t.token) && !!seen.add(t.token)).slice(0, MAX_TOKENS);
}
const prune = (t: DevTok) => Promise.all([
  sbWrite("DELETE", `device_tokens?user_id=eq.${eq(t.userId)}&token=eq.${eq(t.token)}`, null),
  sbWrite("PATCH", `profiles?user_id=eq.${eq(t.userId)}&fcm_token=eq.${eq(t.token)}`, { fcm_token: null }),
]);
// FCM service account -> OAuth access token (RS256 JWT, WebCrypto).
interface Cfg { email: string; keyPem: string; project: string }
function parseCfg(raw: string): Cfg | null {
  if (!raw.trim()) return null;
  let o: any; try { o = JSON.parse(raw); } catch { return null; }
  if (!o || typeof o !== "object") return null;
  if (!nonEmpty(o.client_email) || !nonEmpty(o.private_key) || !nonEmpty(o.project_id)) return null;
  if (!/^[A-Za-z0-9._-]+$/.test(o.project_id)) return null;
  return { email: o.client_email, keyPem: o.private_key, project: o.project_id };
}
let cachedCfg: Cfg | null = null; // failed load retries next request
async function getCfg(): Promise<Cfg | null> {
  if (cachedCfg) return cachedCfg;
  if (SB_URL && SVC) try {
    const r = await fetch(`${SB_URL}/storage/v1/object/push-secrets/fcm-service-account.json`,
      { headers: { apikey: SVC, Authorization: `Bearer ${SVC}` } });
    if (r.ok) { const c = parseCfg(await r.text()); if (c) return cachedCfg = c; }
  } catch { /* env fallback */ }
  return parseCfg(Deno.env.get("FCM_SERVICE_ACCOUNT") || "");
}
const enc = new TextEncoder();
const b64url = (b: Uint8Array) => {
  let s = ""; for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
function pemBytes(pem: string): ArrayBuffer {
  const b64 = pem.replace(/\\n/g, "\n").replace(/-----(BEGIN|END) PRIVATE KEY-----/g, "").replace(/\s+/g, "");
  const bin = atob(b64), out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer as ArrayBuffer;
}
async function mintJwt(cfg: Cfg): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const input = `${b64url(enc.encode(JSON.stringify({ alg: "RS256", typ: "JWT" })))}.` +
    b64url(enc.encode(JSON.stringify({
      iss: cfg.email, sub: cfg.email, aud: OAUTH_URL,
      scope: "https://www.googleapis.com/auth/firebase.messaging", iat: now, exp: now + 3600,
    })));
  const key = await crypto.subtle.importKey("pkcs8", pemBytes(cfg.keyPem),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(input) as BufferSource);
  return `${input}.${b64url(new Uint8Array(sig))}`;
}
let tokCache: { key: string; token: string; expMs: number } | null = null;
let tokFlight: Promise<string> | null = null;
async function accessToken(cfg: Cfg): Promise<string> {
  const key = `${cfg.email}|${cfg.project}`;
  if (tokCache?.key === key && tokCache.expMs - 60_000 > Date.now()) return tokCache.token;
  if (tokFlight) return await tokFlight;
  tokFlight = (async () => {
    const r = await fetch(OAUTH_URL, {
      method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: await mintJwt(cfg),
      }).toString(),
    }).catch(() => null);
    if (!r?.ok) throw new Error("fcm auth failed");
    const d = await r.json().catch(() => null);
    if (!d || typeof d.access_token !== "string" || !d.access_token) throw new Error("fcm auth failed");
    const secs = typeof d.expires_in === "number" && d.expires_in > 0 ? d.expires_in : 3600;
    tokCache = { key, token: d.access_token, expMs: Date.now() + secs * 1000 };
    return d.access_token as string;
  })();
  try { return await tokFlight; }
  catch (e) { tokCache = null; throw e; } finally { tokFlight = null; }
}
// Dead token: UNREGISTERED, or INVALID_ARGUMENT about the token only.
function isDead(status: number, text: string): boolean {
  let e: any = null; try { e = JSON.parse(text)?.error; } catch { /* below */ }
  if (!e || typeof e !== "object") return status === 404;
  const codes = [e.status, ...(Array.isArray(e.details) ? e.details.map((d: any) => d?.errorCode) : [])];
  if (codes.includes("UNREGISTERED")) return true;
  return codes.includes("INVALID_ARGUMENT") && /registration token/i.test(e.message || "");
}
interface Payload { kind: "message" | "call"; chatId: string; messageId: string; callId: string; senderId: string }
async function send(cfg: Cfg, token: string, t: DevTok, p: Payload): Promise<boolean> {
  const data: Record<string, string> = {
    kind: p.kind, chat_id: p.chatId, sender_id: p.senderId, recipient_id: t.userId,
  };
  if (p.kind === "message") data.message_id = p.messageId; else data.call_id = p.callId;
  const r = await fetch(`https://fcm.googleapis.com/v1/projects/${cfg.project}/messages:send`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ message: {
      token: t.token, data,
      android: { priority: "HIGH", ttl: p.kind === "call" ? "45s" : "86400s",
        collapse_key: p.kind === "call" ? p.callId : p.chatId },
    } }),
  }).catch(() => null);
  if (!r) return false;
  if (r.ok) { await r.text().catch(() => ""); return true; }
  if (isDead(r.status, await r.text().catch(() => ""))) await prune(t);
  return false;
}
// Body {kind, chatId?, messageId?, callId?, toUserId?} -> {ok, sent}
serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return err(405, E_BAD);
  try {
    const auth = req.headers.get("authorization") || "";
    const jwt = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    const caller = jwt ? await callerId(jwt) : null;
    if (!caller) return err(401, E_AUTH);
    const body = await req.json().catch(() => null);
    if (!body || typeof body !== "object") return err(400, E_BAD);
    const { kind } = body;
    if (kind !== "message" && kind !== "call") return err(400, E_BAD);
    const f = (v: unknown) => v === undefined || v === null ? "" : v;
    const chatId = f(body.chatId), messageId = f(body.messageId);
    const callId = f(body.callId), toUserId = f(body.toUserId);
    for (const v of [chatId, messageId, callId, toUserId])
      if (v !== "" && !validId(v)) return err(400, E_BAD);
    if (kind === "message" && (!chatId || !messageId)) return err(400, E_BAD);
    if (kind === "call" && !callId) return err(400, E_BAD);
    const cfg = await getCfg(); // after auth: probing learns nothing
    if (!cfg || !SB_URL || !SVC) return err(503, E_UNAVAIL);
    const derived = kind === "message"
      ? await forMessage(caller, chatId as string, messageId as string)
      : await forCall(caller, callId as string);
    if ("response" in derived) return derived.response;
    if (toUserId !== "" && !derived.recipients.includes(toUserId as string))
      return err(403, E_FORBID);
    let tokens: DevTok[];
    try { tokens = await lookupTokens(derived.recipients); }
    catch { return err(503, E_UNAVAIL); }
    if (!tokens.length) return json(200, { ok: true, sent: 0 });
    let token: string;
    try { token = await accessToken(cfg); } catch { return err(503, E_UNAVAIL); }
    const p: Payload = { kind, chatId: chatId as string, messageId: messageId as string,
      callId: callId as string, senderId: caller };
    const results = await Promise.all(tokens.map((t) => send(cfg, token, t, p)));
    return json(200, { ok: true, sent: results.filter(Boolean).length });
  } catch { return err(500, E_UNAVAIL); }
});
