// livekit-token (compact deployable; index.ts is identical)
// Mints a LiveKit room-join token for PREMIUM group calls
// (option B: premium call creator, any true group, SFU).
// Invitees join free: the gate is caller premium OR
// chat-creator premium (chats.created_by) OR a live invite
// row for this callId whose marker payload names this chat
// and whose sender (the call creator) is premium. A free
// member can therefore join a premium member's call in a
// free-created group, but cannot mint a room themselves or
// fabricate an invite from a non-premium sender.
// Premium active = profiles.is_premium AND (premium_until <= 0
// = no expiry, OR premium_until epoch-ms still ahead) — same
// rule as media-sign / AdminLogic. Banned accounts never count.
// verify_jwt ON; caller resolved via /auth/v1/user. Caller MUST
// be a chat_members row of a type='group' chat with at most
// 100 members. The invite marker payload
// (<kind>:livekit:v1:<chatId>) binds an invite row to this
// chat server-side even though call_signaling has no chat_id
// column; callId is validated and matched, never trusted
// alone.
// Config: private bucket push-secrets/livekit.json
// {url, apiKey, apiSecret} via SERVICE_ROLE_KEY (cached), env
// fallback LIVEKIT_URL / LIVEKIT_API_KEY / LIVEKIT_API_SECRET.
// Token: HS256 JWT, iss=apiKey, sub=userId, video grants for
// room linkup-<chatId> only, exp 2h. Display name is read from
// the caller's profile row, never from the request body.
// Nothing secret/token logged or returned beyond the caller's
// own token; generic errors; no npm deps.
import { serve } from "https://deno.land/std@0.168.0/http/server.ts";

const TOKEN_TTL_S = 2 * 3600;
const E_BAD = "Invalid request", E_AUTH = "Sign in again to continue";
const E_FORBID = "You cannot join this call";
const E_UNAVAIL = "Group calls are unavailable right now, please try again later";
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
const nonEmpty = (v: unknown): v is string => typeof v === "string" && v.trim().length > 0;
// Ids are client text UUIDs; this charset also keeps the room
// name linkup-<chatId> inside what LiveKit accepts.
const validId = (v: unknown): v is string =>
  typeof v === "string" && v.length <= 128 && /^[A-Za-z0-9._-]+$/.test(v);

async function sbGet(path: string): Promise<any> { // throws: fail closed
  const r = await fetch(`${SB_URL}/rest/v1/${path}`, { headers: sbH() }).catch(() => null);
  if (!r || !r.ok) throw new Error("query failed");
  return await r.json().catch(() => null);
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
// LiveKit config {url, apiKey, apiSecret}; null = not configured.
interface Cfg { url: string; apiKey: string; apiSecret: string }
function parseCfg(o: any): Cfg | null {
  if (!o || typeof o !== "object") return null;
  if (!nonEmpty(o.url) || !nonEmpty(o.apiKey) || !nonEmpty(o.apiSecret)) return null;
  const url = o.url.trim().replace(/\/$/, "");
  if (url.length > 256 || !/^wss?:\/\/[^\s/]+(:\d+)?(\/[^\s]*)?$/.test(url)) return null;
  if (o.apiKey.trim().length > 256 || o.apiSecret.trim().length > 512) return null;
  return { url, apiKey: o.apiKey.trim(), apiSecret: o.apiSecret.trim() };
}
let cachedCfg: Cfg | null = null; // failed load retries next request
async function getCfg(): Promise<Cfg | null> {
  if (cachedCfg) return cachedCfg;
  if (SB_URL && SVC) try {
    const r = await fetch(`${SB_URL}/storage/v1/object/push-secrets/livekit.json`,
      { headers: { apikey: SVC, Authorization: `Bearer ${SVC}` } });
    if (r.ok) {
      const c = parseCfg(await r.json().catch(() => null));
      if (c) return cachedCfg = c;
    }
  } catch { /* env fallback */ }
  return parseCfg({
    url: Deno.env.get("LIVEKIT_URL") || "",
    apiKey: Deno.env.get("LIVEKIT_API_KEY") || "",
    apiSecret: Deno.env.get("LIVEKIT_API_SECRET") || "",
  });
}
const enc = new TextEncoder();
const b64url = (b: Uint8Array) => {
  let s = ""; for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
async function mintToken(cfg: Cfg, caller: string, room: string,
                         name: string, metadata: string): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const claims: Record<string, unknown> = {
    iss: cfg.apiKey, sub: caller, jti: crypto.randomUUID(),
    iat: now, nbf: now - 10, exp: now + TOKEN_TTL_S, // nbf: clock skew
    video: {
      roomJoin: true, room,
      canPublish: true, canSubscribe: true, canPublishData: true,
    },
    metadata,
  };
  if (name) claims.name = name;
  const input = `${b64url(enc.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })))}.` +
    b64url(enc.encode(JSON.stringify(claims)));
  const key = await crypto.subtle.importKey("raw", enc.encode(cfg.apiSecret) as BufferSource,
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(input) as BufferSource);
  return `${input}.${b64url(new Uint8Array(sig))}`;
}
const premiumActive = (row: any, nowMs: number): boolean => {
  if (!row || row.is_premium !== true || row.banned === true) return false;
  const until = row.premium_until == null ? 0 : Number(row.premium_until);
  return Number.isFinite(until) && (until <= 0 || until > nowMs);
};
const cleanName = (v: unknown): string =>
  typeof v === "string" ? v.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 80) : "";

// Body {chatId, callId?, kind?: "voice"|"video"} -> {url, token, room}
// 403 {error, code:"premium_required"} when neither caller,
// chat creator nor the inviting call creator is premium;
// 403 code:"group_too_large" above 100 members. Not-found /
// not-a-member / direct
// chat all return the same generic 403 (no existence probing).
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
    const chatId = body.chatId;
    const callId = body.callId === undefined || body.callId === null ? "" : body.callId;
    const kind = body.kind === undefined || body.kind === null ? "" : body.kind;
    if (!validId(chatId)) return err(400, E_BAD);
    if (callId !== "" && !validId(callId)) return err(400, E_BAD);
    if (kind !== "" && kind !== "voice" && kind !== "video") return err(400, E_BAD);
    if (!SB_URL || !SVC) return err(503, E_UNAVAIL);
    let chats: any, members: any, allMembers: any, invites: any;
    try {
      [chats, members, allMembers, invites] = await Promise.all([
        sbGet(`chats?select=id,type,created_by&id=eq.${eq(chatId)}&limit=1`),
        sbGet(`chat_members?select=user_id&chat_id=eq.${eq(chatId)}` +
          `&user_id=eq.${eq(caller)}&limit=1`),
        sbGet(`chat_members?select=user_id&chat_id=eq.${eq(chatId)}&limit=101`),
        callId
          ? sbGet(`call_signaling?select=from_user,payload,created_at` +
              `&call_id=eq.${eq(callId)}&to_user=eq.${eq(caller)}` +
              `&kind=eq.invite&limit=5`)
          : Promise.resolve([]),
      ]);
    } catch { return err(503, E_UNAVAIL); }
    const chat = Array.isArray(chats) && chats[0] ? chats[0] : null;
    const isMember = Array.isArray(members) && members.length > 0;
    if (!chat || chat.type !== "group" || !isMember) return err(403, E_FORBID);
    if (Array.isArray(allMembers) && allMembers.length > 100)
      return json(403, {
        error: "Group calls hold up to 100 people",
        code: "group_too_large",
      });
    // Invitee-free path: a recent invite for THIS call, marker
    // payload naming THIS chat, from someone other than the
    // caller. That sender must still prove premium below.
    const nowInviteMs = Date.now();
    const invite = (Array.isArray(invites) ? invites : []).find((r: any) =>
      r && typeof r.from_user === "string" && r.from_user !== caller &&
      validId(r.from_user) &&
      (r.payload === `video:livekit:v1:${chatId}` ||
       r.payload === `voice:livekit:v1:${chatId}`) &&
      Number.isFinite(Number(r.created_at)) &&
      nowInviteMs - Number(r.created_at) >= -60000 &&
      nowInviteMs - Number(r.created_at) <= 2 * 3600 * 1000) || null;
    const inviter = invite ? invite.from_user : "";
    const creator = typeof chat.created_by === "string" ? chat.created_by : "";
    const ids = [...new Set([caller, creator, inviter]
      .filter((id) => validId(id)))];
    let profiles: any;
    try {
      profiles = await sbGet(
        `profiles?select=user_id,display_name,is_premium,premium_until,banned` +
        `&user_id=in.(${ids.map(eq).join(",")})&limit=3`);
    } catch { return err(503, E_UNAVAIL); }
    if (!Array.isArray(profiles)) return err(503, E_UNAVAIL);
    const mine = profiles.find((p: any) => p && p.user_id === caller) || null;
    const creators = creator && creator !== caller
      ? profiles.find((p: any) => p && p.user_id === creator) || null : null;
    const inviters = inviter && inviter !== caller
      ? profiles.find((p: any) => p && p.user_id === inviter) || null : null;
    if (mine && mine.banned === true) return err(403, E_FORBID);
    const nowMs = Date.now();
    if (!premiumActive(mine, nowMs) && !premiumActive(creators, nowMs) &&
        !premiumActive(inviters, nowMs))
      return json(403, {
        error: "Premium is required for group calls",
        code: "premium_required",
      });
    const cfg = await getCfg(); // after authz: probing learns nothing
    if (!cfg) return err(503, E_UNAVAIL);
    const room = `linkup-${chatId}`;
    const name = cleanName(mine?.display_name);
    const metadata = JSON.stringify({
      ...(name ? { display_name: name } : {}),
      ...(callId ? { call_id: callId } : {}),
      ...(kind ? { kind } : {}),
    });
    const token = await mintToken(cfg, caller, room, name, metadata);
    return json(200, { url: cfg.url, token, room });
  } catch { return err(500, E_UNAVAIL); }
});
