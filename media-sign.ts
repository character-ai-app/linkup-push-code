// Supabase Edge Function: media-sign (v2 — premium 30-day media, v3.3 round)
// Free media lives under media/<uid>/... + thumb/<uid>/... (1-day
// lifecycle); premium media under premium/<uid>/... +
// premium-thumb/<uid>/... (30-day lifecycle). The prefix is the ONLY
// retention signal, so minting a premium-prefix upload URL is gated
// server-side on the caller's profiles row (is_premium + premium_until
// epoch ms; premium_until 0 = no expiry, still active). Download,
// thumb and revoke take the key from the message row verbatim and are
// deliberately NOT premium-gated: a free recipient must still be able
// to fetch media a premium sender kept for 30 days.
// Mints S3 Signature Version 4 presigned URLs for LinkUp media stored in
// two private S3-compatible buckets: Tigris (primary) and Backblaze B2
// (overflow). The function NEVER sees file bytes — it only signs URLs and
// performs small control-plane calls (multipart create/complete/abort,
// delete). The Android app uploads/downloads bytes directly to the
// provider over HTTPS.
//
// Design: ~/workspace/linkup-app/research/TIGRIS-B2-MEDIA.md §8
// Deploy pattern (Deno serve, CORS, secrets from env): same as the team's
// gemini-chat function (~/workspace/streamvault-apk/supabase-gemini-chat.ts).
//
// Auth: verify_jwt is ON at the platform level. The caller's Supabase
// access token is also read here from the Authorization header and the
// user is resolved via the Supabase Auth API, so a forged/expired token
// cannot reach any action.
//
// Secrets (Supabase Dashboard > Edge Functions > Secrets; never in the
// app, never in a file):
//   TIGRIS_ACCESS_KEY_ID, TIGRIS_SECRET_ACCESS_KEY, TIGRIS_BUCKET,
//   TIGRIS_ENDPOINT (= https://t3.storage.dev),
//   B2_ACCESS_KEY_ID, B2_SECRET_ACCESS_KEY, B2_BUCKET,
//   B2_ENDPOINT (= https://s3.eu-central-003.backblazeb2.com),
//   SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY
//   (SUPABASE_ANON_KEY is used only as the apikey for the /auth/v1/user
//   lookup; if it is not set, the service-role key is used as the apikey
//   for that one call instead. The service-role key is used for the
//   membership / message / usage REST queries, which RLS would block
//   for a normal user token.)
//   NOTE (2026-12-11, curl verification): the first 503s were NOT a
//   missing secret — the function logs proved the service key WAS present
//   (svcLen 219) and the database call failed with HTTP 403 on
//   chat_members: the tables had only ever been GRANTed to the
//   `authenticated` role, never to `service_role` (schema.sql /
//   grants-fix.sql grant only to authenticated). The service-role key
//   bypasses RLS but still needs the table GRANT; fixed 2026-12-11 by
//   running `grant select, insert, update, delete on all tables in
//   schema public to service_role` (+ default privileges) in the SQL
//   Editor. The Secrets form rejects names starting with SUPABASE_, so
//   the service-role key is stored as a custom secret named
//   SERVICE_ROLE_KEY instead. The code reads SERVICE_ROLE_KEY first
//   and falls back to SUPABASE_SERVICE_ROLE_KEY.
//
// B2 NOT YET SET UP (2026-12-11): the B2 signup is blocked, so no B2_*
// secrets exist yet. The function is written to work fully on Tigris
// alone: if any B2 secret is missing, the B2 provider is treated as
// unavailable, the switch rule never selects it, and a Tigris failure
// returns a generic error instead of crashing. The B2 path is fully
// coded, so it activates automatically the moment the B2_* secrets are
// added — no code change needed.
//
// Error rule (same as Round 6's friendly()): the client NEVER sees a
// provider name, a raw provider error, or a stack trace. Every failure
// is one of a few plain, generic messages.
//
// SigV4 is implemented from scratch in this file with Web Crypto only
// (no npm / aws-sdk imports): Deno std only, so the function deploys
// with zero dependencies.
import { serve } from "https://deno.land/std@0.168.0/http/server.ts";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------
const MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024; // 2 GB (spec cap, §7.1)
const MAX_UPLOADS_PER_DAY = 50; // per user (§7.1)
const MAX_CONCURRENT_MULTIPART = 5; // per user (§7.1)
const UPLOAD_URL_EXPIRY_S = 15 * 60; // presigned PUT / part URL: 15 min
const DOWNLOAD_URL_EXPIRY_S = 60 * 60; // presigned GET: 1 h
const MULTIPART_PART_URL_BATCH = 10; // max part URLs per part-url call
const TIGRIS_UPLOAD_LIMIT = 9000; // 90% of 10,000/month (§3)
const TIGRIS_BYTES_LIMIT = Math.floor(4.5 * 1024 * 1024 * 1024); // 90% of 5 GB (§3)
const FREE_RETENTION_DAYS = 1; // media/ + thumb/ lifecycle
const PREMIUM_RETENTION_DAYS = 30; // premium/ + premium-thumb/ lifecycle

// Generic client-facing errors. Nothing else is ever returned.
const ERR_BAD_REQUEST = "Invalid request";
const ERR_UNAUTHORIZED = "Sign in again to continue";
const ERR_FORBIDDEN = "You cannot access this file";
const ERR_QUOTA = "Upload limit reached, try again tomorrow";
const ERR_STORAGE = "Storage is unavailable right now, please try again later";
const ERR_GONE = "This file is no longer available";

// ---------------------------------------------------------------------------
// CORS (same pattern as gemini-chat)
// ---------------------------------------------------------------------------
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function json(status: number, obj: unknown): Response {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { ...cors, "Content-Type": "application/json" },
  });
}
const err = (status: number, message: string) => json(status, { error: message });

// ---------------------------------------------------------------------------
// Environment / provider configuration
// ---------------------------------------------------------------------------
const SUPABASE_URL = (Deno.env.get("SUPABASE_URL") || "").replace(/\/$/, "");
const SUPABASE_ANON_KEY = Deno.env.get("SUPABASE_ANON_KEY") || "";
// SERVICE_ROLE_KEY is the custom secret holding the service-role key
// (see the note in the header comment); SUPABASE_SERVICE_ROLE_KEY is
// the built-in default, kept as fallback.
const SUPABASE_SERVICE_KEY =
  Deno.env.get("SERVICE_ROLE_KEY") || Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";

type ProviderName = "tigris" | "b2";

interface ProviderConfig {
  name: ProviderName;
  accessKeyId: string;
  secretAccessKey: string;
  bucket: string;
  endpoint: string; // e.g. https://t3.storage.dev (no trailing slash)
  host: string; // host part of the endpoint, used in the SigV4 scope
  region: string; // Tigris: "auto"; B2: e.g. "eu-central-003"
}

function hostOf(endpoint: string): string {
  try {
    return new URL(endpoint).host;
  } catch {
    return "";
  }
}

function b2RegionFromEndpoint(endpoint: string): string {
  const m = hostOf(endpoint).match(/^s3\.([^.]+)\.backblazeb2\.com$/);
  return m ? m[1] : "eu-central-003";
}

// Returns null when any required secret for that provider is missing.
// Callers treat a null provider as "unavailable" — never as a crash.
function getProvider(name: ProviderName): ProviderConfig | null {
  if (name === "tigris") {
    const accessKeyId = Deno.env.get("TIGRIS_ACCESS_KEY_ID") || "";
    const secretAccessKey = Deno.env.get("TIGRIS_SECRET_ACCESS_KEY") || "";
    const bucket = Deno.env.get("TIGRIS_BUCKET") || "";
    if (!accessKeyId || !secretAccessKey || !bucket) return null;
    const endpoint = (Deno.env.get("TIGRIS_ENDPOINT") || "https://t3.storage.dev").replace(/\/$/, "");
    return { name, accessKeyId, secretAccessKey, bucket, endpoint, host: hostOf(endpoint), region: "auto" };
  }
  const accessKeyId = Deno.env.get("B2_ACCESS_KEY_ID") || "";
  const secretAccessKey = Deno.env.get("B2_SECRET_ACCESS_KEY") || "";
  const bucket = Deno.env.get("B2_BUCKET") || "";
  if (!accessKeyId || !secretAccessKey || !bucket) return null;
  const endpoint = (Deno.env.get("B2_ENDPOINT") || "https://s3.eu-central-003.backblazeb2.com").replace(/\/$/, "");
  return { name, accessKeyId, secretAccessKey, bucket, endpoint, host: hostOf(endpoint), region: b2RegionFromEndpoint(endpoint) };
}

// ---------------------------------------------------------------------------
// SigV4 helpers (Web Crypto only)
// ---------------------------------------------------------------------------
const enc = new TextEncoder();

function toHex(buf: ArrayBuffer): string {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const bytes = typeof data === "string" ? enc.encode(data) : data;
  return toHex(await crypto.subtle.digest("SHA-256", bytes as BufferSource));
}

async function hmacSha256(key: string | ArrayBuffer, data: string | Uint8Array): Promise<ArrayBuffer> {
  const keyBytes = typeof key === "string" ? enc.encode(key) : key;
  const cryptoKey = await crypto.subtle.importKey("raw", keyBytes as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const msg = typeof data === "string" ? enc.encode(data) : data;
  return await crypto.subtle.sign("HMAC", cryptoKey, msg as BufferSource);
}

async function hmacHex(key: string | ArrayBuffer, data: string | Uint8Array): Promise<string> {
  return toHex(await hmacSha256(key, data));
}

async function signingKey(secret: string, dateStamp: string, region: string): Promise<ArrayBuffer> {
  let k = await hmacSha256("AWS4" + secret, dateStamp);
  k = await hmacSha256(k, region);
  k = await hmacSha256(k, "s3");
  k = await hmacSha256(k, "aws4_request");
  return k;
}

function amzDates(now = new Date()): { dateStamp: string; amzDate: string } {
  const p = (n: number) => String(n).padStart(2, "0");
  const dateStamp = `${now.getUTCFullYear()}${p(now.getUTCMonth() + 1)}${p(now.getUTCDate())}`;
  const amzDate = `${dateStamp}T${p(now.getUTCHours())}${p(now.getUTCMinutes())}${p(now.getUTCSeconds())}Z`;
  return { dateStamp, amzDate };
}

// Canonical URI: each path segment RFC 3986-encoded, slashes kept.
function canonicalUri(key: string): string {
  return "/" + key.split("/").map((s) => encodeURIComponent(s)).join("/");
}

function canonicalQueryString(params: Record<string, string>): string {
  return Object.keys(params)
    .sort()
    .map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(params[k])}`)
    .join("&");
}

// Presigned URL (query-string auth). Only the host header is signed, so
// the app may send any Content-Type on the PUT without breaking the
// signature. Throws on any internal failure — callers map it to ERR_STORAGE.
async function presignUrl(
  cfg: ProviderConfig,
  method: string,
  key: string,
  expiresIn: number,
  extraQuery: Record<string, string> = {},
): Promise<string> {
  const { dateStamp, amzDate } = amzDates();
  const scope = `${dateStamp}/${cfg.region}/s3/aws4_request`;
  const params: Record<string, string> = {
    "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
    "X-Amz-Credential": `${cfg.accessKeyId}/${scope}`,
    "X-Amz-Date": amzDate,
    "X-Amz-Expires": String(expiresIn),
    "X-Amz-SignedHeaders": "host",
    ...extraQuery,
  };
  const canonicalQuery = canonicalQueryString(params);
  // BUG FIX 2026-12-11: S3 path-style addressing requires the bucket in
  // the path (https://<endpoint>/<bucket>/<key>). The old code signed
  // and returned only /<key>, so Tigris read the first segment ("media")
  // as the bucket name and rejected every PUT with 403 (the key only has
  // Editor on "linkup-media"). The same missing bucket broke the signed
  // control-plane calls (multipart init, revoke) with 503.
  const uri = canonicalUri(cfg.bucket + "/" + key);
  const canonicalRequest = [method, uri, canonicalQuery, `host:${cfg.host}\n`, "host", "UNSIGNED-PAYLOAD"].join("\n");
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, await sha256Hex(canonicalRequest)].join("\n");
  const key_ = await signingKey(cfg.secretAccessKey, dateStamp, cfg.region);
  const signature = await hmacHex(key_, stringToSign);
  return `${cfg.endpoint}${uri}?${canonicalQuery}&X-Amz-Signature=${signature}`;
}

// Signed (header-auth) S3 control-plane request: CreateMultipartUpload,
// CompleteMultipartUpload, AbortMultipartUpload, DeleteObject.
// The Host header is NOT set on the fetch itself — fetch sets it from the
// URL, which equals cfg.host, so the signed value still matches.
// Returns the raw Response; callers check res.ok and never surface the body.
async function s3Request(
  cfg: ProviderConfig,
  method: string,
  key: string,
  query: Record<string, string>,
  body: string | null,
  contentType?: string,
): Promise<Response> {
  const { dateStamp, amzDate } = amzDates();
  const scope = `${dateStamp}/${cfg.region}/s3/aws4_request`;
  const payloadHash = await sha256Hex(body ?? "");
  // Same bucket-in-path fix as presignUrl (2026-12-11): without the
  // bucket, Tigris treated the first path segment as the bucket and
  // rejected every control-plane call with 403.
  const uri = canonicalUri(cfg.bucket + "/" + key);
  const canonicalQuery = canonicalQueryString(query);
  const headers: Record<string, string> = {
    host: cfg.host,
    "x-amz-content-sha256": payloadHash,
    "x-amz-date": amzDate,
  };
  if (contentType) headers["content-type"] = contentType;
  const signedHeaders = Object.keys(headers).sort().join(";");
  const canonicalHeaders = Object.keys(headers)
    .sort()
    .map((k) => `${k}:${headers[k].trim()}\n`)
    .join("");
  const canonicalRequest = [method, uri, canonicalQuery, canonicalHeaders, signedHeaders, payloadHash].join("\n");
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, await sha256Hex(canonicalRequest)].join("\n");
  const key_ = await signingKey(cfg.secretAccessKey, dateStamp, cfg.region);
  const signature = await hmacHex(key_, stringToSign);
  const auth = `AWS4-HMAC-SHA256 Credential=${cfg.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  const url = `${cfg.endpoint}${uri}${canonicalQuery ? "?" + canonicalQuery : ""}`;
  const fetchHeaders: Record<string, string> = {
    Authorization: auth,
    "x-amz-content-sha256": payloadHash,
    "x-amz-date": amzDate,
  };
  if (contentType) fetchHeaders["Content-Type"] = contentType;
  return await fetch(url, { method, headers: fetchHeaders, body: body ?? undefined });
}

// Minimal XML value extraction for S3 responses (UploadId, Error Code).
function xmlTag(xml: string, tag: string): string | null {
  const m = xml.match(new RegExp(`<${tag}>([^<]*)</${tag}>`));
  return m ? m[1] : null;
}

// ---------------------------------------------------------------------------
// Supabase helpers (service-role REST; RLS does not apply to these calls)
// ---------------------------------------------------------------------------
function sbHeaders(): Record<string, string> {
  return {
    apikey: SUPABASE_SERVICE_KEY,
    Authorization: `Bearer ${SUPABASE_SERVICE_KEY}`,
    "Content-Type": "application/json",
  };
}

// GET on /rest/v1/<path>. Throws on network failure or non-2xx so the
// caller can fail closed (see the quota rule below).
async function sbGet(path: string): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, { headers: sbHeaders() });
  } catch {
    throw new Error("supabase query failed");
  }
  if (!res.ok) {
    throw new Error("supabase query failed");
  }
  return await res.json().catch(() => null);
}

function restEq(value: string): string {
  return encodeURIComponent(value);
}

// Resolve the caller from their Supabase access token via the Auth API.
// Uses the anon key as the apikey (as the task specifies); if the anon
// key was never set, the service-role key works as the apikey for this
// one call. Returns the user id, or null when the token is not valid.
async function getUserIdFromJwt(jwt: string): Promise<string | null> {
  if (!SUPABASE_URL || (!SUPABASE_ANON_KEY && !SUPABASE_SERVICE_KEY)) return null;
  try {
    const res = await fetch(`${SUPABASE_URL}/auth/v1/user`, {
      headers: {
        apikey: SUPABASE_ANON_KEY || SUPABASE_SERVICE_KEY,
        Authorization: `Bearer ${jwt}`,
      },
    });
    if (!res.ok) return null;
    const data = await res.json().catch(() => null);
    return data && typeof data.id === "string" && data.id ? data.id : null;
  } catch {
    return null;
  }
}

async function isChatMember(chatId: string, userId: string): Promise<boolean> {
  const rows = (await sbGet(
    `chat_members?select=user_id&chat_id=eq.${restEq(chatId)}&user_id=eq.${restEq(userId)}&limit=1`,
  )) as Array<{ user_id: string }>;
  return Array.isArray(rows) && rows.length > 0;
}

// Premium check against the caller's own profiles row (service-role
// read, so a modified client cannot fake it). Active = is_premium true
// AND (premium_until <= 0, i.e. no expiry set, OR premium_until still
// in the future) — same rule as the app's AdminLogic.isPremiumActive.
// Throws when the row cannot be read, so the caller fails closed.
async function isPremiumActive(userId: string): Promise<boolean> {
  const rows = (await sbGet(
    `profiles?select=is_premium,premium_until&user_id=eq.${restEq(userId)}&limit=1`,
  )) as Array<{ is_premium: boolean | null; premium_until: number | string | null }>;
  if (!Array.isArray(rows) || rows.length === 0) return false;
  if (rows[0].is_premium !== true) return false;
  const until = rows[0].premium_until == null ? 0 : Number(rows[0].premium_until);
  return until <= 0 || until > Date.now();
}

interface MessageRow {
  id: string;
  chat_id: string;
  sender_id: string;
  media_url: string | null;
  media_provider: string | null;
  media_thumb: string | null;
  media_status: string | null;
}

async function getMessage(messageId: string): Promise<MessageRow | null> {
  const rows = (await sbGet(
    `messages?select=id,chat_id,sender_id,media_url,media_provider,media_thumb,media_status&id=eq.${restEq(messageId)}&limit=1`,
  )) as MessageRow[];
  return Array.isArray(rows) && rows.length > 0 ? rows[0] : null;
}

// Per-user daily upload quota (§7.1: 50 uploads/day/user).
// Counting method (the design doc does not specify one): count the media
// message rows the user actually sent today (created_at is epoch ms in
// this schema, so "today" is UTC midnight to now). This is a deliberate
// approximation — a presigned upload that is never sent as a message does
// not count, and an upload minted just before midnight may be sent after
// it. It needs no extra table, cannot be gamed by a modified client
// (the count is server-side), and errs on the side of allowing rather
// than blocking a legitimate send. Throws when the count cannot be
// verified, so the caller fails closed.
async function countUserUploadsToday(userId: string): Promise<number> {
  const now = new Date();
  const todayStartMs = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const rows = (await sbGet(
    `messages?select=id&sender_id=eq.${restEq(userId)}&created_at=gte.${todayStartMs}` +
      `&kind=in.(image,video,file,voice)&limit=${MAX_UPLOADS_PER_DAY + 1}`,
  )) as Array<{ id: string }>;
  return Array.isArray(rows) ? rows.length : 0;
}

// ---------------------------------------------------------------------------
// Provider usage counters (media_usage table, one row per provider/month)
// ---------------------------------------------------------------------------
function currentMonth(): string {
  const now = new Date();
  return `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, "0")}`;
}

interface UsageRow {
  uploads: number;
  bytes_stored: number;
  degraded: boolean;
}

async function getUsage(provider: ProviderName): Promise<UsageRow | null> {
  try {
    const rows = (await sbGet(
      `media_usage?select=uploads,bytes_stored,degraded&provider=eq.${provider}&month=eq.${currentMonth()}&limit=1`,
    )) as UsageRow[];
    if (Array.isArray(rows) && rows.length > 0) return rows[0];
    return { uploads: 0, bytes_stored: 0, degraded: false };
  } catch {
    return null; // cannot be verified — caller treats as "unknown"
  }
}

// Best-effort counter bump after a successful mint. A failure here must
// never fail the user's request (counters are advisory; the hard limits
// live in the providers' own free tiers). Upsert on (provider, month).
async function bumpUsage(provider: ProviderName, bytes: number): Promise<void> {
  try {
    const cur = await getUsage(provider);
    if (!cur) return;
    const body = {
      provider,
      month: currentMonth(),
      uploads: cur.uploads + 1,
      bytes_stored: cur.bytes_stored + bytes,
      degraded: cur.degraded,
    };
    await fetch(`${SUPABASE_URL}/rest/v1/media_usage`, {
      method: "POST",
      headers: { ...sbHeaders(), Prefer: "resolution=merge-duplicates" },
      body: JSON.stringify(body),
    }).catch(() => undefined);
  } catch {
    // advisory only — never fail the request for a counter write
  }
}

// Durable record that Tigris failed (clears when the month rolls over and
// a fresh media_usage row is created, per §3 of the design doc).
async function setDegraded(provider: ProviderName): Promise<void> {
  try {
    const cur = (await getUsage(provider)) || { uploads: 0, bytes_stored: 0, degraded: false };
    const body = { provider, month: currentMonth(), uploads: cur.uploads, bytes_stored: cur.bytes_stored, degraded: true };
    await fetch(`${SUPABASE_URL}/rest/v1/media_usage`, {
      method: "POST",
      headers: { ...sbHeaders(), Prefer: "resolution=merge-duplicates" },
      body: JSON.stringify(body),
    }).catch(() => undefined);
  } catch {
    // advisory only
  }
}

// ---------------------------------------------------------------------------
// Degraded flag until next UTC midnight (task requirement).
// media_usage has no timestamp column, so the midnight expiry lives in
// memory (per function instance) alongside the durable DB flag above:
// the in-memory entry is what enforces "until midnight UTC"; the DB flag
// is the durable record and clears on the month rollover (§3).
// ---------------------------------------------------------------------------
const degradedUntil = new Map<ProviderName, number>();

function nextUtcMidnightMs(): number {
  const now = new Date();
  return Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1);
}

function isDegraded(provider: ProviderName): boolean {
  const until = degradedUntil.get(provider);
  return !!until && until > Date.now();
}

function markDegraded(provider: ProviderName): void {
  degradedUntil.set(provider, nextUtcMidnightMs());
  void setDegraded(provider); // durable record; fire-and-forget
}

// ---------------------------------------------------------------------------
// Concurrent multipart tracking (§7.1: max 5 per user).
// No table exists for in-flight uploads, so this is an in-memory,
// per-instance count, pruned of entries older than 24 h. It is
// best-effort across Edge Function instances (a user could exceed 5 if
// their calls land on different instances) — the 1-day
// AbortIncompleteMultipartUpload lifecycle rule is the real cleanup.
// ---------------------------------------------------------------------------
const activeMultiparts = new Map<string, Map<string, number>>(); // userId -> uploadId -> startedAt

function pruneMultiparts(userId: string): void {
  const set = activeMultiparts.get(userId);
  if (!set) return;
  const cutoff = Date.now() - 24 * 60 * 60 * 1000;
  for (const [uploadId, startedAt] of set) {
    if (startedAt < cutoff) set.delete(uploadId);
  }
  if (set.size === 0) activeMultiparts.delete(userId);
}

function multipartCount(userId: string): number {
  pruneMultiparts(userId);
  return activeMultiparts.get(userId)?.size ?? 0;
}

function registerMultipart(userId: string, uploadId: string): void {
  let set = activeMultiparts.get(userId);
  if (!set) {
    set = new Map();
    activeMultiparts.set(userId, set);
  }
  set.set(uploadId, Date.now());
}

function unregisterMultipart(userId: string, uploadId: string): void {
  const set = activeMultiparts.get(userId);
  if (set) {
    set.delete(uploadId);
    if (set.size === 0) activeMultiparts.delete(userId);
  }
}

function unregisterMultipartAnyUser(uploadId: string): void {
  for (const [userId, set] of activeMultiparts) {
    if (set.has(uploadId)) {
      set.delete(uploadId);
      if (set.size === 0) activeMultiparts.delete(userId);
    }
  }
}

// ---------------------------------------------------------------------------
// Provider selection (§3): Tigris until 9,000 uploads/month or 4.5 GB
// stored, then B2. Degraded Tigris also goes to B2. When B2 is not
// configured (its secrets are missing — the current state), the switch
// rule never selects it and Tigris is always returned.
// ---------------------------------------------------------------------------
async function selectProvider(): Promise<ProviderConfig | null> {
  const tigris = getProvider("tigris");
  const b2 = getProvider("b2");
  if (!tigris) return b2; // Tigris secrets missing entirely — use B2 if it exists
  if (!b2) return tigris; // B2 not set up yet: Tigris only
  if (isDegraded("tigris")) return b2;
  const usage = await getUsage("tigris");
  if (usage) {
    if (usage.degraded) return b2;
    if (usage.uploads >= TIGRIS_UPLOAD_LIMIT) return b2;
    if (usage.bytes_stored >= TIGRIS_BYTES_LIMIT) return b2;
  }
  // Usage unknown (DB read failed): default to Tigris rather than
  // failing the upload — the provider's own free tier is the backstop.
  return tigris;
}

// Mint on the primary provider; on failure, retry once on B2 (if it is
// configured) and mark Tigris degraded until midnight UTC. Returns the
// provider that actually minted, or throws when nothing minted.
async function mintWithFallback<T>(
  primary: ProviderConfig,
  mint: (cfg: ProviderConfig) => Promise<T>,
): Promise<{ provider: ProviderConfig; result: T }> {
  try {
    return { provider: primary, result: await mint(primary) };
  } catch {
    if (primary.name !== "tigris") throw new Error("mint failed");
    const b2 = getProvider("b2");
    if (!b2) throw new Error("mint failed");
    markDegraded("tigris");
    return { provider: b2, result: await mint(b2) }; // throws on failure
  }
}

// ---------------------------------------------------------------------------
// Input validation
// ---------------------------------------------------------------------------
function isNonEmptyString(v: unknown): v is string {
  return typeof v === "string" && v.trim().length > 0;
}

// Object keys are namespaced to the caller: media/<uid>/... and
// thumb/<uid>/... (free, 1 day), premium/<uid>/... and
// premium-thumb/<uid>/... (premium, 30 days). A caller can only ever mint URLs for their own prefix,
// so a stolen/modified client cannot write into (or read via presigned
// GET) another user's objects. Rejects "..", leading slashes, spaces and
// anything outside a safe character set.
function isOwnedKey(key: unknown, prefix: string, userId: string): key is string {
  if (typeof key !== "string") return false;
  if (!key.startsWith(`${prefix}/${userId}/`)) return false;
  if (key.includes("..") || key.includes(" ") || key.startsWith("/")) return false;
  const rest = key.slice(`${prefix}/${userId}/`.length);
  return rest.length > 0 && rest.length <= 200 && /^[A-Za-z0-9._\-\/]+$/.test(rest);
}

// Full-file key: free media/ or premium premium/, both caller-owned.
function isOwnedMediaKey(key: unknown, userId: string): key is string {
  return isOwnedKey(key, "media", userId) || isOwnedKey(key, "premium", userId);
}

// Thumbnail key: free thumb/ or premium premium-thumb/, caller-owned.
function isOwnedThumbKey(key: unknown, userId: string): key is string {
  return isOwnedKey(key, "thumb", userId) || isOwnedKey(key, "premium-thumb", userId);
}

function isPremiumKey(key: string, userId: string): boolean {
  return isOwnedKey(key, "premium", userId) || isOwnedKey(key, "premium-thumb", userId);
}

function retentionDaysForKey(key: string, userId: string): number {
  return isPremiumKey(key, userId) ? PREMIUM_RETENTION_DAYS : FREE_RETENTION_DAYS;
}

// Gate for minting premium-prefix upload URLs. Returns an error
// Response to send back, or null when the mint may proceed. Free keys
// never touch the profiles table (free path unchanged). A premium key
// from a non-premium caller gets the same generic 403 as any other
// forbidden file; an unreadable profiles row fails closed with the
// generic storage error. Complete/abort deliberately do NOT call
// this: they mint nothing, the uploadId was only issued after this
// gate passed at init/part-url time, and abort must stay available
// for cleanup even if premium lapses mid-upload.
async function premiumGate(userId: string, keys: Array<string | null | undefined>): Promise<Response | null> {
  const wantsPremium = keys.some((k) => typeof k === "string" && isPremiumKey(k, userId));
  if (!wantsPremium) return null;
  let active: boolean;
  try {
    active = await isPremiumActive(userId);
  } catch {
    return err(503, ERR_STORAGE); // premium could not be verified — fail closed
  }
  if (!active) return err(403, ERR_FORBIDDEN);
  return null;
}

function isValidSize(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v) && v > 0 && v <= MAX_FILE_BYTES;
}

function isValidUploadId(v: unknown): v is string {
  // S3 UploadIds are opaque and commonly base64-like, so they may contain
  // '+', '/' and '=' padding. The earlier charset rejected those, which
  // would have broken multipart for any provider that returns such an id.
  // Safe to allow: the id is URL-encoded when it goes into a signed query
  // string (canonicalQueryString) and into s3Request URLs.
  // Review fix 2026-12-11 — prove the live format in the curl test.
  return typeof v === "string" && /^[A-Za-z0-9+/=._\-~]+$/.test(v) && v.length > 0 && v.length <= 128;
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

// presign-upload { chat_id, key, contentType, size, thumbKey? }
//   -> { provider, putUrl, thumbPutUrl, expiresIn, retentionDays }
// key is media/<uid>/... (free) or premium/<uid>/... (premium, gated);
// thumbKey must match: thumb/ with media/, premium-thumb/ with
// premium/, so a thumbnail never expires before its full file.
// thumbKey is OPTIONAL (review fix 2026-12-11): voice notes and plain
// files have no thumbnail, and the old code rejected their uploads with
// 400 for a missing thumbKey. When thumbKey is absent, thumbPutUrl is
// null and the app sends media_thumb null. When present it must be a
// valid owned thumb key, exactly as before.
async function handlePresignUpload(userId: string, body: Record<string, unknown>): Promise<Response> {
  if (!isNonEmptyString(body.chat_id)) return err(400, ERR_BAD_REQUEST);
  if (!isOwnedMediaKey(body.key, userId)) return err(400, ERR_BAD_REQUEST);
  const hasThumb = body.thumbKey !== undefined && body.thumbKey !== null;
  if (hasThumb && !isOwnedThumbKey(body.thumbKey, userId)) return err(400, ERR_BAD_REQUEST);
  // Matched pair only: premium file + free thumb (or the reverse)
  // would expire the two objects on different days.
  if (hasThumb && isPremiumKey(body.key, userId) !== isPremiumKey(body.thumbKey as string, userId)) {
    return err(400, ERR_BAD_REQUEST);
  }
  if (!isValidSize(body.size)) return err(400, ERR_BAD_REQUEST);
  if (body.contentType !== undefined && typeof body.contentType !== "string") return err(400, ERR_BAD_REQUEST);

  let member: boolean;
  try {
    member = await isChatMember(body.chat_id as string, userId);
  } catch {
    return err(503, ERR_STORAGE); // membership could not be verified — fail closed
  }
  if (!member) return err(403, ERR_FORBIDDEN);

  const gate = await premiumGate(userId, [body.key, hasThumb ? (body.thumbKey as string) : null]);
  if (gate) return gate;

  let todayCount: number;
  try {
    todayCount = await countUserUploadsToday(userId);
  } catch {
    return err(503, ERR_STORAGE); // quota could not be verified — fail closed
  }
  if (todayCount >= MAX_UPLOADS_PER_DAY) return err(429, ERR_QUOTA);

  const provider = await selectProvider();
  if (!provider) return err(503, ERR_STORAGE);

  const key = body.key as string;
  const thumbKey = body.thumbKey as string;
  const size = body.size as number;
  try {
    const minted = await mintWithFallback(provider, async (cfg) => ({
      putUrl: await presignUrl(cfg, "PUT", key, UPLOAD_URL_EXPIRY_S),
      thumbPutUrl: hasThumb ? await presignUrl(cfg, "PUT", thumbKey, UPLOAD_URL_EXPIRY_S) : null,
    }));
    // Advisory counter bump; never blocks the response.
    void bumpUsage(minted.provider.name, size);
    return json(200, {
      provider: minted.provider.name,
      putUrl: minted.result.putUrl,
      thumbPutUrl: minted.result.thumbPutUrl,
      expiresIn: UPLOAD_URL_EXPIRY_S,
      retentionDays: retentionDaysForKey(key, userId),
    });
  } catch {
    return err(503, ERR_STORAGE);
  }
}

// init-multipart { chat_id, key, contentType, size? }
//   -> { provider, uploadId, retentionDays }
// key is media/<uid>/... (free) or premium/<uid>/... (premium, gated).
async function handleInitMultipart(userId: string, body: Record<string, unknown>): Promise<Response> {
  if (!isNonEmptyString(body.chat_id)) return err(400, ERR_BAD_REQUEST);
  if (!isOwnedMediaKey(body.key, userId)) return err(400, ERR_BAD_REQUEST);
  if (body.size !== undefined && !isValidSize(body.size)) return err(400, ERR_BAD_REQUEST);

  let member: boolean;
  try {
    member = await isChatMember(body.chat_id as string, userId);
  } catch {
    return err(503, ERR_STORAGE);
  }
  if (!member) return err(403, ERR_FORBIDDEN);

  const gate = await premiumGate(userId, [body.key]);
  if (gate) return gate;

  let todayCount: number;
  try {
    todayCount = await countUserUploadsToday(userId);
  } catch {
    return err(503, ERR_STORAGE);
  }
  if (todayCount >= MAX_UPLOADS_PER_DAY) return err(429, ERR_QUOTA);

  if (multipartCount(userId) >= MAX_CONCURRENT_MULTIPART) return err(429, ERR_QUOTA);

  const provider = await selectProvider();
  if (!provider) return err(503, ERR_STORAGE);

  const key = body.key as string;
  const size = typeof body.size === "number" ? body.size : 0;
  try {
    const minted = await mintWithFallback(provider, async (cfg) => {
      const res = await s3Request(cfg, "POST", key, { uploads: "" }, null);
      if (!res.ok) throw new Error("create multipart failed");
      const xml = await res.text();
      const uploadId = xmlTag(xml, "UploadId");
      if (!uploadId) throw new Error("no upload id");
      return uploadId;
    });
    registerMultipart(userId, minted.result);
    void bumpUsage(minted.provider.name, size);
    return json(200, {
      provider: minted.provider.name,
      uploadId: minted.result,
      retentionDays: retentionDaysForKey(key, userId),
    });
  } catch {
    return err(503, ERR_STORAGE);
  }
}

// part-url { provider, key, uploadId, partNumbers[] }
//   -> { urls[], retentionDays }
// No chat_id in this shape (§8), so authorization is the key prefix:
// the key must live under media/<caller-uid>/ or premium/<caller-uid>/,
// which only the owner of an in-flight upload knows (the uploadId was
// issued to them). Premium keys are re-gated here on every batch, so
// part URLs stop being minted if premium lapses mid-upload.
async function handlePartUrl(userId: string, body: Record<string, unknown>): Promise<Response> {
  if (body.provider !== "tigris" && body.provider !== "b2") return err(400, ERR_BAD_REQUEST);
  if (!isOwnedMediaKey(body.key, userId)) return err(400, ERR_BAD_REQUEST);
  if (!isValidUploadId(body.uploadId)) return err(400, ERR_BAD_REQUEST);
  if (!Array.isArray(body.partNumbers) || body.partNumbers.length === 0 || body.partNumbers.length > MULTIPART_PART_URL_BATCH) {
    return err(400, ERR_BAD_REQUEST);
  }
  for (const n of body.partNumbers) {
    if (typeof n !== "number" || !Number.isInteger(n) || n < 1 || n > 10000) return err(400, ERR_BAD_REQUEST);
  }

  const cfg = getProvider(body.provider as ProviderName);
  if (!cfg) return err(503, ERR_STORAGE); // provider not configured (B2 not set up yet)

  const gate = await premiumGate(userId, [body.key]);
  if (gate) return gate;

  const key = body.key as string;
  const uploadId = body.uploadId as string;
  try {
    const urls: string[] = [];
    for (const n of body.partNumbers as number[]) {
      urls.push(await presignUrl(cfg, "PUT", key, UPLOAD_URL_EXPIRY_S, { partNumber: String(n), uploadId }));
    }
    return json(200, { urls, retentionDays: retentionDaysForKey(key, userId) });
  } catch {
    return err(503, ERR_STORAGE);
  }
}

// complete-multipart { provider, key, uploadId, parts[] }
//   -> { ok, retentionDays }
// Accepts media/ and premium/ keys; not premium-gated (see premiumGate).
// parts: [{ n, etag }] — the ETag values the provider returned per part.
async function handleCompleteMultipart(userId: string, body: Record<string, unknown>): Promise<Response> {
  if (body.provider !== "tigris" && body.provider !== "b2") return err(400, ERR_BAD_REQUEST);
  if (!isOwnedMediaKey(body.key, userId)) return err(400, ERR_BAD_REQUEST);
  if (!isValidUploadId(body.uploadId)) return err(400, ERR_BAD_REQUEST);
  if (!Array.isArray(body.parts) || body.parts.length === 0 || body.parts.length > 10000) return err(400, ERR_BAD_REQUEST);
  for (const p of body.parts) {
    if (!p || typeof p !== "object") return err(400, ERR_BAD_REQUEST);
    const part = p as Record<string, unknown>;
    if (typeof part.n !== "number" || !Number.isInteger(part.n) || part.n < 1 || part.n > 10000) return err(400, ERR_BAD_REQUEST);
    if (typeof part.etag !== "string" || !/^[A-Za-z0-9\-]{16,64}$/.test(part.etag.replace(/"/g, ""))) return err(400, ERR_BAD_REQUEST);
  }

  const cfg = getProvider(body.provider as ProviderName);
  if (!cfg) return err(503, ERR_STORAGE);

  const key = body.key as string;
  const uploadId = body.uploadId as string;
  // S3 requires parts in ascending PartNumber order. Parts may arrive
  // out of order (parallel part uploads, retries), so sort here instead
  // of trusting the client's order. Review fix 2026-12-11.
  const sortedParts = [...(body.parts as Array<{ n: number; etag: string }>)].sort((a, b) => a.n - b.n);
  const partsXml = sortedParts
    .map((p) => `<Part><PartNumber>${p.n}</PartNumber><ETag>"${p.etag.replace(/"/g, "")}"</ETag></Part>`)
    .join("");
  const xmlBody = `<CompleteMultipartUpload>${partsXml}</CompleteMultipartUpload>`;
  try {
    const res = await s3Request(cfg, "POST", key, { uploadId }, xmlBody, "application/xml");
    unregisterMultipartAnyUser(uploadId);
    if (!res.ok) return err(503, ERR_STORAGE);
    return json(200, { ok: true, retentionDays: retentionDaysForKey(key, userId) });
  } catch {
    unregisterMultipartAnyUser(uploadId);
    return err(503, ERR_STORAGE);
  }
}

// abort-multipart { provider, key, uploadId } -> { ok }
// Accepts media/ and premium/ keys; never premium-gated, so cleanup
// stays possible after premium lapses.
async function handleAbortMultipart(userId: string, body: Record<string, unknown>): Promise<Response> {
  if (body.provider !== "tigris" && body.provider !== "b2") return err(400, ERR_BAD_REQUEST);
  if (!isOwnedMediaKey(body.key, userId)) return err(400, ERR_BAD_REQUEST);
  if (!isValidUploadId(body.uploadId)) return err(400, ERR_BAD_REQUEST);

  const cfg = getProvider(body.provider as ProviderName);
  if (!cfg) return err(503, ERR_STORAGE);

  try {
    const res = await s3Request(cfg, "DELETE", body.key as string, { uploadId: body.uploadId as string }, null);
    unregisterMultipartAnyUser(body.uploadId as string);
    // 404 (already aborted / never existed) is fine — the end state is
    // the same: no in-flight upload.
    if (!res.ok && res.status !== 404) return err(503, ERR_STORAGE);
    return json(200, { ok: true });
  } catch {
    unregisterMultipartAnyUser(body.uploadId as string);
    return err(503, ERR_STORAGE);
  }
}

// Resolve a message row, then authorize against it. Used by the two
// message-based actions. Returns the row, or a Response to send back
// (error) when resolution/authorization fails.
async function resolveMessageFor(
  userId: string,
  body: Record<string, unknown>,
  senderOnly: boolean,
): Promise<{ row: MessageRow } | { response: Response }> {
  if (!isNonEmptyString(body.message_id)) return { response: err(400, ERR_BAD_REQUEST) };
  let row: MessageRow | null;
  try {
    row = await getMessage(body.message_id as string);
  } catch {
    return { response: err(503, ERR_STORAGE) }; // could not be verified — fail closed
  }
  if (!row) return { response: err(404, ERR_GONE) };
  if (senderOnly && row.sender_id !== userId) return { response: err(403, ERR_FORBIDDEN) };
  let member: boolean;
  try {
    member = await isChatMember(row.chat_id, userId);
  } catch {
    return { response: err(503, ERR_STORAGE) };
  }
  if (!member) return { response: err(403, ERR_FORBIDDEN) };
  return { row };
}

// presign-download { message_id } -> { url, expiresIn }
// The provider and key come from the message row itself (§8), so the
// client can never ask for an arbitrary key.
async function handlePresignDownload(userId: string, body: Record<string, unknown>): Promise<Response> {
  const resolved = await resolveMessageFor(userId, body, false);
  if ("response" in resolved) return resolved.response;
  const row = resolved.row;
  if (row.media_status === "revoked" || row.media_status === "expired") return err(410, ERR_GONE);
  if (row.media_provider !== "tigris" && row.media_provider !== "b2") {
    // Legacy Supabase-bucket row (media_provider null): the app keeps
    // using its existing Supabase signed-URL path for these (§7.2).
    return err(410, ERR_GONE);
  }
  if (!row.media_url) return err(410, ERR_GONE);
  const cfg = getProvider(row.media_provider);
  if (!cfg) return err(503, ERR_STORAGE);
  try {
    const url = await presignUrl(cfg, "GET", row.media_url, DOWNLOAD_URL_EXPIRY_S);
    return json(200, { url, expiresIn: DOWNLOAD_URL_EXPIRY_S });
  } catch {
    return err(503, ERR_STORAGE);
  }
}

// presign-thumb { message_id } -> { url, expiresIn }
// Same authorization as presign-download, but for the thumbnail object
// (row.media_thumb). Added in review 2026-12-11: the design (§7.2) says
// thumbnails are downloaded the same way as files, but no action minted
// a GET for the thumb key — without this, the §9 app code has no way to
// fetch a thumbnail through the function at all.
async function handlePresignThumb(userId: string, body: Record<string, unknown>): Promise<Response> {
  const resolved = await resolveMessageFor(userId, body, false);
  if ("response" in resolved) return resolved.response;
  const row = resolved.row;
  if (row.media_status === "revoked" || row.media_status === "expired") return err(410, ERR_GONE);
  if (row.media_provider !== "tigris" && row.media_provider !== "b2") return err(410, ERR_GONE);
  if (!row.media_thumb) return err(410, ERR_GONE);
  const cfg = getProvider(row.media_provider);
  if (!cfg) return err(503, ERR_STORAGE);
  try {
    const url = await presignUrl(cfg, "GET", row.media_thumb, DOWNLOAD_URL_EXPIRY_S);
    return json(200, { url, expiresIn: DOWNLOAD_URL_EXPIRY_S });
  } catch {
    return err(503, ERR_STORAGE);
  }
}

// revoke { message_id } -> { ok } (sender only).
// Deletes the full-file object from the provider. The thumbnail object
// is deliberately NOT deleted (§6) — receivers keep the thumbnail and
// see "download failed" on tap. The app updates the message row's
// media_status to 'revoked' itself afterwards (§6 step 3); this
// function does not write to the messages table.
async function handleRevoke(userId: string, body: Record<string, unknown>): Promise<Response> {
  const resolved = await resolveMessageFor(userId, body, true);
  if ("response" in resolved) return resolved.response;
  const row = resolved.row;
  if (row.media_provider !== "tigris" && row.media_provider !== "b2") {
    // Legacy row: nothing in Tigris/B2 to delete. Still report ok so
    // the app can mark it revoked the same way.
    return json(200, { ok: true });
  }
  if (!row.media_url) return json(200, { ok: true });
  const cfg = getProvider(row.media_provider);
  if (!cfg) return err(503, ERR_STORAGE);
  try {
    const res = await s3Request(cfg, "DELETE", row.media_url, {}, null);
    // 404 (already deleted / expired by lifecycle) is the desired end
    // state, so it counts as success.
    if (!res.ok && res.status !== 404) return err(503, ERR_STORAGE);
    return json(200, { ok: true });
  } catch {
    return err(503, ERR_STORAGE);
  }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------
serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return err(405, ERR_BAD_REQUEST);
  try {
    const auth = req.headers.get("authorization") || "";
    const jwt = auth.startsWith("Bearer ") ? auth.slice("Bearer ".length).trim() : "";
    if (!jwt) return err(401, ERR_UNAUTHORIZED);
    const userId = await getUserIdFromJwt(jwt);
    if (!userId) return err(401, ERR_UNAUTHORIZED);

    const body = (await req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!body || typeof body !== "object") return err(400, ERR_BAD_REQUEST);

    switch (body.action) {
      case "presign-upload":
        return await handlePresignUpload(userId, body);
      case "init-multipart":
        return await handleInitMultipart(userId, body);
      case "part-url":
        return await handlePartUrl(userId, body);
      case "complete-multipart":
        return await handleCompleteMultipart(userId, body);
      case "abort-multipart":
        return await handleAbortMultipart(userId, body);
      case "presign-download":
        return await handlePresignDownload(userId, body);
      case "presign-thumb":
        return await handlePresignThumb(userId, body);
      case "revoke":
        return await handleRevoke(userId, body);
      default:
        return err(400, ERR_BAD_REQUEST);
    }
  } catch {
    // Never leak internals: no provider names, no raw errors, no stacks.
    return err(500, ERR_STORAGE);
  }
});
