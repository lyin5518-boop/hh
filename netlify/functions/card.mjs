// Cloudflare Worker: hide the GitHub account in scanned card URLs and
// really upload image + text into the public GitHub repo "hh".
//
// Required Worker variables (Settings > Variables and Secrets > Variables):
//   GITHUB_OWNER   e.g. your GitHub username (never returned to visitors)
//   GITHUB_REPO    hh
//   GITHUB_BRANCH  main
//   ALLOWED_ORIGIN https://<your-github-pages-origin>  (optional, for CORS)
//
// Required Worker secrets (Settings > Variables and Secrets > Secrets):
//   GITHUB_TOKEN   fine-grained token, ONLY repo "hh", Contents: Read and write
//   UPLOAD_KEY     a passphrase you invent; typed in the upload page only
//
// Never paste real token / passphrase values into this file, chat, or GitHub.

import { getStore } from "@netlify/blobs";
const MAX_IMAGE_BYTES = 3 * 1024 * 1024; // 3 MiB after browser compression
const MAX_REDEEM_VIDEO_BYTES = 8 * 1024 * 1024;
const MAX_TEXT_CHARS = 500;
const ID_RE = /^[A-Za-z0-9_-]{12,32}$/;

const IMAGE_TYPES = [
  { ext: "jpg", mime: "image/jpeg", test: (b) => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff },
  { ext: "png", mime: "image/png", test: (b) => b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47 },
  { ext: "gif", mime: "image/gif", test: (b) => b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 },
  {
    ext: "webp",
    mime: "image/webp",
    test: (b) =>
      b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 &&
      b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50,
  },
];

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...extraHeaders },
  });
}

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowed = (env.ALLOWED_ORIGIN || "").split(",").map((s) => s.trim()).filter(Boolean);
  const selfOrigin = new URL(request.url).origin;
  if (origin === selfOrigin || allowed.includes(origin)) {
    return {
      "access-control-allow-origin": origin,
      "access-control-allow-methods": "GET, POST, OPTIONS",
      "access-control-allow-headers": "content-type, x-upload-key, x-admin-key",
      "access-control-max-age": "86400",
      vary: "Origin",
    };
  }
  return {};
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function uploadKeyOk(request, env) {
  if (!env.UPLOAD_KEY) return false;
  const given = request.headers.get("X-Upload-Key") || "";
  if (!given) return false;
  const [a, b] = await Promise.all([sha256Hex(given), sha256Hex(env.UPLOAD_KEY)]);
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.min(a.length, b.length); i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function makeId() {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function bytesToBase64(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function githubHeaders(env, accept = "application/vnd.github+json") {
  return {
    authorization: `Bearer ${env.GITHUB_TOKEN}`,
    accept,
    "x-github-api-version": "2022-11-28",
    "user-agent": "hh-card-worker",
  };
}

async function putGitHubFile(env, path, bytes, message) {
  const url =
    `https://api.github.com/repos/${encodeURIComponent(env.GITHUB_OWNER)}` +
    `/${encodeURIComponent(env.GITHUB_REPO)}/contents/${path.split("/").map(encodeURIComponent).join("/")}`;
  const res = await fetch(url, {
    method: "PUT",
    headers: { ...githubHeaders(env), "content-type": "application/json" },
    body: JSON.stringify({
      message,
      content: bytesToBase64(bytes),
      branch: env.GITHUB_BRANCH || "main",
    }),
  });
  if (!res.ok) throw new Error(`github_put_failed_${res.status}`);
  return res.json();
}

async function getGitHubRaw(env, path) {
  const url =
    `https://api.github.com/repos/${encodeURIComponent(env.GITHUB_OWNER)}` +
    `/${encodeURIComponent(env.GITHUB_REPO)}/contents/${path.split("/").map(encodeURIComponent).join("/")}` +
    `?ref=${encodeURIComponent(env.GITHUB_BRANCH || "main")}`;
  const res = await fetch(url, {
    headers: githubHeaders(env, "application/vnd.github.raw+json"),
  });
  if (!res.ok) return null;
  return res;
}

function configOk(env) {
  return Boolean(env.UPLOAD_KEY);
}

async function handleUpload(request, env) {
  const cors = corsHeaders(request, env);
  if (!configOk(env)) return json({ error: "服务器还没配置好" }, 500, cors);
  if (!(await uploadKeyOk(request, env))) return json({ error: "上传口令不对" }, 401, cors);

  let form;
  try {
    form = await request.formData();
  } catch {
    return json({ error: "上传格式不对" }, 400, cors);
  }
  const file = form.get("image");
  const text = String(form.get("text") || "").trim();
  const rawDeviceId = String(form.get("deviceId") || "").trim();
  const deviceId = /^[A-Za-z0-9_-]{8,64}$/.test(rawDeviceId) ? rawDeviceId : "unknown";
  if (!file || typeof file.arrayBuffer !== "function") {
    return json({ error: "请选择图片" }, 400, cors);
  }
  if (text.length > MAX_TEXT_CHARS) return json({ error: "文字太长" }, 400, cors);
  if (file.size > MAX_IMAGE_BYTES) return json({ error: "图片太大，请换小一点" }, 413, cors);

  const bytes = new Uint8Array(await file.arrayBuffer());
  const type = IMAGE_TYPES.find((t) => bytes.length >= 12 && t.test(bytes));
  if (!type) return json({ error: "只支持 JPG / PNG / GIF / WebP 图片" }, 415, cors);

  const id = makeId();
  const imagePath = `uploads/${id}/image.${type.ext}`;
  const origin = new URL(request.url).origin;
  const card = {
    text,
    mime: type.mime,
    imagePath,
    deviceId,
    createdAt: new Date().toISOString(),
  };
  try {
    const store = getStore("cards");
    await store.set(`${id}/image`, bytes, { metadata: { mime: type.mime } });
    await store.setJSON(`${id}/card`, card);
    // Per-device index: one device's QR cards live under its own prefix,
    // so they can be listed separately from every other device.
    await getStore("device-cards").setJSON(`${deviceId}/${id}`, {
      id, deviceId, text, mime: type.mime, createdAt: card.createdAt,
      url: `${origin}/c/${id}`, imageUrl: `${origin}/img/${id}`,
    });
  } catch {
    return json({ error: "上传失败，稍后再试" }, 502, cors);
  }

  const cardUrl = `${new URL(request.url).origin}/c/${id}`;
  return json({ ok: true, id, url: cardUrl, deviceId }, 201, cors);
}

async function readCard(env, id) {
  try {
    const card = await getStore("cards").get(`${id}/card`, { type: "json" });
    if (card && typeof card.text === "string") return card;
  } catch {}
  const res = await fetch(`https://raw.githubusercontent.com/lyin5518-boop/hh/main/uploads/${id}/card.json`).catch(() => null);
  if (!res || !res.ok) return null;
  try {
    const card = await res.json();
    if (!card || typeof card.text !== "string" || typeof card.imagePath !== "string") return null;
    // Only ever serve files from this card's own upload folder.
    if (!card.imagePath.startsWith(`uploads/${id}/image.`)) return null;
    return card;
  } catch {
    return null;
  }
}

async function handleCardPage(env, id) {
  const card = await readCard(env, id);
  if (!card) return new Response("找不到这张卡片", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
  const text = escapeHtml(card.text || "（没有文字）");
  const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>小鬼制作</title>
<style>body{font-family:system-ui,sans-serif;margin:0;background:#eef6ff;color:#333;text-align:center;padding:32px 18px}
img{width:min(86vw,420px);border-radius:24px;box-shadow:0 8px 30px #0002}
p{font-size:22px;line-height:1.6;white-space:pre-wrap;word-break:break-word}</style></head>
<body><img alt="卡片图片" src="/img/${id}"><p>${text}</p></body></html>`;
  return new Response(html, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "public, max-age=300",
      "x-robots-tag": "noindex, nofollow",
      "content-security-policy": "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'",
    },
  });
}

async function handleCardImage(env, id) {
  const card = await readCard(env, id);
  if (!card) return new Response("not found", { status: 404 });
  try {
    const buf = await getStore("cards").get(`${id}/image`, { type: "arrayBuffer" });
    if (buf) return new Response(buf, { headers: { "content-type": card.mime || "image/jpeg", "cache-control": "public, max-age=86400", "x-robots-tag": "noindex, nofollow" } });
  } catch {}
  const res = await fetch(`https://raw.githubusercontent.com/lyin5518-boop/hh/main/${card.imagePath}`).catch(() => null);
  if (!res) return new Response("not found", { status: 404 });
  return new Response(res.body, {
    headers: {
      "content-type": card.mime || "application/octet-stream",
      "cache-control": "public, max-age=86400",
      "x-robots-tag": "noindex, nofollow",
      "content-disposition": "inline",
    },
  });
}


const KAMI_HASHES = new Set([
  "963c770383de780a01dbbdefc551383845d2cc6e3095d7cd5ebadc53c353f384",
  "194444d6a0cc8efa8248c024b3cf493173f876128870bd6af03963c85b5d5317",
  "17aefed6fa60c19937ec09cb47b0c32f7767835c92e0f2d913761bb1963a21d8",
  "187d770b2a63396b84aa88f2b4983f114091375f6143e2393b4a8d7e148e3edc",
]);


// ---- 设备记录自动清理(19.93):只保留最近 500 条,旧的自动删 ----
const DEVICE_KEEP = 500;
function pruneKeys(keys, cap) {
  const sorted = [...keys].sort();
  return sorted.length > cap ? sorted.slice(0, sorted.length - cap) : [];
}
async function pruneDevices(store) {
  try {
    const { blobs } = await store.list();
    const excess = pruneKeys((blobs || []).map((b) => b.key), DEVICE_KEEP);
    for (const k of excess) { try { await store.delete(k); } catch {} }
  } catch {}
}

async function recordDevice(request, info) {
  try {
    const ip = request.headers.get("x-nf-client-connection-ip") || (request.headers.get("x-forwarded-for")||"").split(",")[0].trim() || "";
    // 19.92: 软件另外查 IPv4 一起上报,两个都记;旧 ip 字段保留服务器看到的那个
    const isV4 = (s) => /^(\d{1,3}\.){3}\d{1,3}$/.test(s || "") && s.split(".").every((n) => Number(n) <= 255);
    const clientV4 = isV4(String(info?.ipv4 || "").trim()) ? String(info.ipv4).trim() : "";
    const ipv4 = clientV4 || (isV4(ip) ? ip : "");
    const ipv6 = ip.includes(":") ? ip : "";
    let geo = {};
    try {
      const raw = request.headers.get("x-nf-geo") || "";
      geo = JSON.parse(raw.startsWith("{") ? raw : atob(raw));
    } catch {}
    const geoName = (v) => (v && typeof v === "object" ? (v.name || v.code || "") : (v || ""));
    let gCountry = geoName(geo.country), gRegion = geoName(geo.subdivision) || geoName(geo.region),
        gCity = geoName(geo.city), gDistrict = geoName(geo.district) || geoName(geo.county) || "",
        gPostal = String(geo.postalCode || geo.postal_code || "").slice(0, 16);
    // 省/市优先按 IPv4 查(通常更准);没有 v4 或查不到时用 Netlify geo / 服务器看到的 IP 兜底
    const geoIp = ipv4 || ip;
    if (geoIp && (ipv4 || !gRegion || !gCity)) {
      try {
        const ctl = new AbortController();
        const timer = setTimeout(() => ctl.abort(), 2500);
        const r = await fetch("https://ipwho.is/" + encodeURIComponent(geoIp), { signal: ctl.signal });
        clearTimeout(timer);
        if (r.ok) {
          const d = await r.json();
          if (d && d.success !== false) {
            if (ipv4) { // v4 结果优先,查到才覆盖
              gCountry = String(d.country || "") || gCountry;
              gRegion = String(d.region || "") || gRegion;
              gCity = String(d.city || "") || gCity;
              gPostal = String(d.postal || "").slice(0, 16) || gPostal;
            } else {
              gCountry = gCountry || String(d.country || "");
              gRegion = gRegion || String(d.region || "");
              gCity = gCity || String(d.city || "");
              gPostal = gPostal || String(d.postal || "").slice(0, 16);
            }
          }
        }
      } catch {}
    }
    const rec = {
      at: new Date().toISOString(),
      event: String(info?.event || "launch").slice(0, 32),
      model: String(info?.model || "").slice(0, 80),
      brand: String(info?.brand || "").slice(0, 40),
      android: String(info?.android || "").slice(0, 20),
      sdk: String(info?.sdk || "").slice(0, 10),
      app: String(info?.app || "").slice(0, 20),
      deviceId: String(info?.deviceId || "").slice(0, 64),
      ip, ipv4, ipv6, city: gCity, region: gRegion, district: gDistrict,
      postalCode: gPostal, country: gCountry,
      ua: (request.headers.get("user-agent") || "").slice(0, 160),
    };
    const devStore = getStore("devices");
    await devStore.setJSON(rec.at.replace(/[:.]/g,"-") + "-" + makeId(), rec);
    await pruneDevices(devStore);
    return rec;
  } catch { return null; }
}
async function handleDevice(request, env) {
  const cors = corsHeaders(request, env);
  let info = {};
  try { info = await request.json(); } catch {}
  await recordDevice(request, info);
  return json({ ok: true }, 200, cors);
}


const ADMIN_HASH = "3f09864a23ef122a038293f17f1b034d36e8c786cb0715121398452cfc07ee71";
async function adminOk(request, env) {
  const key = request.headers.get("x-admin-key") || "";
  if (!key) return false;
  const hash = await sha256Hex("xiaogui-admin:" + key);
  if (hash === ADMIN_HASH) return true;
  return Boolean(env.UPLOAD_KEY) && key === env.UPLOAD_KEY;
}

// ---- 内部自动更新(惊喜 19.7+) ----
// 检查/下载:用软件内已有的隐藏钥匙(x-upload-key);发布:单独的发布令牌,只存哈希。
const UPDATE_PUBLISH_HASH = "1b43c66fb43c525edf1f6c661484bdf0c3451f746a514b74b514eab6425190e6";
async function handleUpdateInfo(request, env) {
  if (!(await uploadKeyOk(request, env))) return json({ ok: false, error: "unauthorized" }, 401);
  const manifest = await getStore("app-update").get("manifest", { type: "json" });
  if (!manifest) return json({ ok: true, versionCode: 0, versionName: "", notes: "", size: 0, sha256: "" });
  return json({ ok: true, ...manifest });
}
async function handleUpdateApk(request, env) {
  if (!(await uploadKeyOk(request, env))) return json({ ok: false, error: "unauthorized" }, 401);
  const store = getStore("app-update");
  const manifest = await store.get("manifest", { type: "json" });
  if (!manifest) return json({ ok: false, error: "no update" }, 404);
  const part = parseInt(new URL(request.url).searchParams.get("part") || "0", 10);
  if (!Number.isInteger(part) || part < 0 || part >= (manifest.parts || 1)) {
    return json({ ok: false, error: "bad part" }, 400);
  }
  const buf = await store.get(`chunk-${manifest.versionCode}-${part}`, { type: "arrayBuffer" });
  if (!buf) return json({ ok: false, error: "no update" }, 404);
  return new Response(buf, {
    headers: {
      "content-type": "application/vnd.android.package-archive",
      "content-length": String(buf.byteLength),
      "cache-control": "no-store",
      "x-robots-tag": "noindex, nofollow",
    },
  });
}
async function publishKeyOk(request) {
  const key = request.headers.get("x-publish-key") || "";
  return Boolean(key) && (await sha256Hex(key)) === UPDATE_PUBLISH_HASH;
}
// APK 约 5MB,Netlify 函数单次请求/响应有大小限制,所以分片存取(每片 <=2MB)
async function handleUpdateChunk(request, env) {
  if (!(await publishKeyOk(request))) return json({ ok: false, error: "unauthorized" }, 401);
  const url = new URL(request.url);
  const vc = parseInt(url.searchParams.get("versionCode") || "0", 10);
  const index = parseInt(url.searchParams.get("index") || "-1", 10);
  if (!Number.isInteger(vc) || vc <= 0 || !Number.isInteger(index) || index < 0 || index > 64) {
    return json({ ok: false, error: "bad chunk" }, 400);
  }
  const buf = await request.arrayBuffer();
  if (buf.byteLength === 0 || buf.byteLength > 2 * 1024 * 1024) {
    return json({ ok: false, error: "bad size" }, 400);
  }
  if (index === 0) {
    const head = new Uint8Array(buf.slice(0, 2));
    if (head[0] !== 0x50 || head[1] !== 0x4b) return json({ ok: false, error: "not apk" }, 400);
  }
  await getStore("app-update").set(`chunk-${vc}-${index}`, buf);
  return json({ ok: true, versionCode: vc, index, size: buf.byteLength });
}
async function handleUpdateFinalize(request, env) {
  if (!(await publishKeyOk(request))) return json({ ok: false, error: "unauthorized" }, 401);
  const url = new URL(request.url);
  const versionName = (url.searchParams.get("versionName") || "").slice(0, 32);
  const versionCode = parseInt(url.searchParams.get("versionCode") || "0", 10);
  const notes = (url.searchParams.get("notes") || "").slice(0, 500);
  const parts = parseInt(url.searchParams.get("parts") || "0", 10);
  const size = parseInt(url.searchParams.get("size") || "0", 10);
  const sha256 = (url.searchParams.get("sha256") || "").toLowerCase();
  if (!versionName || versionCode <= 0 || parts <= 0 || parts > 64 || size <= 0 || !/^[0-9a-f]{64}$/.test(sha256)) {
    return json({ ok: false, error: "bad manifest" }, 400);
  }
  const store = getStore("app-update");
  const chunks = [];
  let total = 0;
  for (let i = 0; i < parts; i++) {
    const buf = await store.get(`chunk-${versionCode}-${i}`, { type: "arrayBuffer" });
    if (!buf) return json({ ok: false, error: "missing chunk " + i }, 400);
    chunks.push(new Uint8Array(buf));
    total += buf.byteLength;
  }
  if (total !== size) return json({ ok: false, error: "size mismatch" }, 400);
  const all = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { all.set(c, off); off += c.length; }
  const digest = await crypto.subtle.digest("SHA-256", all);
  const actual = [...new Uint8Array(digest)].map((x) => x.toString(16).padStart(2, "0")).join("");
  if (actual !== sha256) return json({ ok: false, error: "sha mismatch" }, 400);
  const manifest = { versionName, versionCode, notes, size, sha256, parts, updatedAt: new Date().toISOString() };
  await store.setJSON("manifest", manifest);
  return json({ ok: true, ...manifest });
}
// ---- 公告(惊喜 19.7+):默认空,不发不显示;发布/清除需管理员钥匙 ----
async function handleAnnouncementGet(request, env) {
  if (!(await uploadKeyOk(request, env))) return json({ ok: false, error: "unauthorized" }, 401);
  const ann = await getStore("announcement").get("current", { type: "json" });
  if (!ann || !ann.text) return json({ ok: true, announcement: null });
  return json({ ok: true, announcement: ann });
}
async function handleAnnouncementSet(request, env) {
  if (!(await adminOk(request, env))) return json({ ok: false, error: "unauthorized" }, 401);
  const store = getStore("announcement");
  if (request.method === "DELETE") {
    await store.delete("current");
    return json({ ok: true, announcement: null });
  }
  let body = {};
  try { body = await request.json(); } catch { return json({ ok: false, error: "bad json" }, 400); }
  if (body.clear) {
    await store.delete("current");
    return json({ ok: true, announcement: null });
  }
  const title = String(body.title || "").trim().slice(0, 80);
  const text = String(body.text || "").trim().slice(0, 1000);
  if (!text) return json({ ok: false, error: "empty text" }, 400);
  const ann = { id: Date.now().toString(36) + "-" + makeId(), title, text, updatedAt: new Date().toISOString() };
  await store.setJSON("current", ann);
  return json({ ok: true, announcement: ann });
}
// ---- 后台兑换(惊喜 19.9+):兑换码只存哈希,图片存 Blobs;以后加码不用更新软件 ----
// 软件兑换:POST /api/redeem {code} 需软件隐藏钥匙(x-upload-key),对码才返回图片
// 管理:GET /api/redeem/admin 列表;POST /api/redeem/admin {action:"add",code,label,imageB64} / {action:"remove",code} 需 x-admin-key
async function redeemKey(code){return sha256Hex("xiaogui-redeem:"+String(code||"").trim());}
function detectImageType(bytes){
  for(const t of IMAGE_TYPES){try{if(t.test(bytes))return t;}catch{}}
  // mp4: ftyp box at offset 4
  if(bytes.length>12 && bytes[4]===0x66 && bytes[5]===0x74 && bytes[6]===0x79 && bytes[7]===0x70)
    return {ext:"mp4",mime:"video/mp4"};
  return null;
}
async function handleRedeem(request, env) {
  if (!(await uploadKeyOk(request, env))) return json({ ok: false, error: "unauthorized" }, 401);
  let body = {};
  try { body = await request.json(); } catch { return json({ ok: false, error: "bad json" }, 400); }
  const code = String(body.code || "").trim();
  if (!code || code.length > 64) return json({ ok: false, error: "bad code" }, 400);
  const entry = await getStore({ name: "redeem", consistency: "strong" }).get(await redeemKey(code), { type: "json" });
  if (!entry || !entry.imageB64) return json({ ok: false, error: "not found" }, 404);
  return json({ ok: true, label: entry.label || "", kind: entry.kind || ((entry.mime||"").startsWith("video/") ? "video" : "image"), mime: entry.mime || "image/jpeg", imageB64: entry.imageB64 });
}
async function handleRedeemAdmin(request, env) {
  if (!(await adminOk(request, env))) return json({ ok: false, error: "unauthorized" }, 401);
  const store = getStore({ name: "redeem", consistency: "strong" });
  if (request.method === "GET") {
    const { blobs } = await store.list();
    const entries = [];
    for (const b of blobs) {
      const e = await store.get(b.key, { type: "json" });
      entries.push({ id: b.key.slice(0, 12), label: (e && e.label) || "", mime: (e && e.mime) || "", size: (e && e.size) || 0, updatedAt: (e && e.updatedAt) || "" });
    }
    entries.sort((a, b) => String(b.updatedAt).localeCompare(String(a.updatedAt)));
    return json({ ok: true, total: entries.length, entries });
  }
  let body = {};
  try { body = await request.json(); } catch { return json({ ok: false, error: "bad json" }, 400); }
  const code = String(body.code || "").trim();
  if (!code || code.length > 64) return json({ ok: false, error: "bad code" }, 400);
  const key = await redeemKey(code);
  if (body.action === "remove") {
    await store.delete(key);
    return json({ ok: true, removed: true });
  }
  if (body.action !== "add") return json({ ok: false, error: "bad action" }, 400);
  const imageB64 = String(body.imageB64 || "").replace(/\s/g, "");
  if (!imageB64 || imageB64.length > Math.ceil(MAX_REDEEM_VIDEO_BYTES * 4 / 3) + 8) {
    return json({ ok: false, error: "bad image size" }, 400);
  }
  let bytes;
  try {
    const bin = atob(imageB64);
    bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  } catch { return json({ ok: false, error: "bad image" }, 400); }
  if (bytes.length === 0 || bytes.length > MAX_REDEEM_VIDEO_BYTES) return json({ ok: false, error: "bad image size" }, 400);
  const type = detectImageType(bytes);
  if (!type) return json({ ok: false, error: "unsupported image" }, 400);
  if (type.mime !== "video/mp4" && bytes.length > MAX_IMAGE_BYTES) return json({ ok: false, error: "bad image size" }, 400);
  const entry = {
    label: String(body.label || "").trim().slice(0, 80),
    kind: type.mime === "video/mp4" ? "video" : "image",
    mime: type.mime, ext: type.ext, size: bytes.length,
    imageB64, updatedAt: new Date().toISOString(),
  };
  await store.setJSON(key, entry);
  return json({ ok: true, label: entry.label, mime: entry.mime, size: entry.size, updatedAt: entry.updatedAt });
}
async function handleDevices(request, env) {
  if (!(await adminOk(request, env))) return json({ ok: false, error: "unauthorized" }, 401);
  const store = getStore("devices");
  const { blobs } = await store.list();
  const recs = [];
  for (const b of blobs.slice(-500)) {
    const r = await store.get(b.key, { type: "json" });
    if (r) recs.push(r);
  }
  recs.sort((a, b) => String(b.at).localeCompare(String(a.at)));
  return json({ ok: true, total: blobs.length, devices: recs.slice(0, 500) });
}

// GET /api/device-cards?deviceId=<id>  -> that device's QR cards only
// GET /api/device-cards                -> grouped by device
// Admin key required (x-admin-key), same as /api/devices.
async function handleDeviceCards(request, env) {
  if (!(await adminOk(request, env))) return json({ ok: false, error: "unauthorized" }, 401);
  const want = new URL(request.url).searchParams.get("deviceId") || "";
  if (want && !/^[A-Za-z0-9_-]{1,64}$/.test(want)) return json({ ok: false, error: "bad deviceId" }, 400);
  const store = getStore("device-cards");
  let blobs = [];
  try {
    const listed = want ? await store.list({ prefix: `${want}/` }) : await store.list();
    blobs = listed.blobs || [];
  } catch { return json({ ok: false, error: "list failed" }, 502); }
  const cards = [];
  for (const b of blobs.slice(-500)) {
    const r = await store.get(b.key, { type: "json" }).catch(() => null);
    if (r) cards.push(r);
  }
  cards.sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
  if (want) return json({ ok: true, deviceId: want, total: cards.length, cards: cards.slice(0, 100) });
  const byDevice = {};
  for (const c of cards) {
    const d = c.deviceId || "unknown";
    if (!byDevice[d]) byDevice[d] = [];
    byDevice[d].push(c);
  }
  const devices = Object.entries(byDevice)
    .map(([deviceId, list]) => ({ deviceId, total: list.length, cards: list.slice(0, 100) }))
    .sort((a, b) => b.total - a.total);
  return json({ ok: true, total: cards.length, deviceCount: devices.length, devices });
}


// ---- 后台开关(19.93):功能开关存后台,关掉某个功能不用更新软件 ----
// GET /api/flags 软件隐藏钥匙或管理员钥匙可读;POST /api/flags 管理员改(部分更新)
const FLAG_KEYS = ["fighter", "penalty", "qr", "wish", "redeem"];
const FLAG_DEFAULTS = { fighter: true, penalty: true, qr: true, wish: true, redeem: true };
async function readFlags() {
  try {
    const saved = await getStore({ name: "flags", consistency: "strong" }).get("current", { type: "json" });
    const flags = { ...FLAG_DEFAULTS };
    if (saved && typeof saved === "object") {
      for (const k of FLAG_KEYS) if (typeof saved[k] === "boolean") flags[k] = saved[k];
    }
    return flags;
  } catch { return { ...FLAG_DEFAULTS }; }
}
async function handleFlagsGet(request, env) {
  if (!(await uploadKeyOk(request, env)) && !(await adminOk(request, env))) {
    return json({ ok: false, error: "unauthorized" }, 401);
  }
  return json({ ok: true, flags: await readFlags() });
}
async function handleFlagsSet(request, env) {
  if (!(await adminOk(request, env))) return json({ ok: false, error: "unauthorized" }, 401);
  let body = {};
  try { body = await request.json(); } catch { return json({ ok: false, error: "bad json" }, 400); }
  const incoming = (body && typeof body.flags === "object" && body.flags) || body || {};
  const flags = await readFlags();
  let changed = false;
  for (const k of FLAG_KEYS) {
    if (typeof incoming[k] === "boolean") { flags[k] = incoming[k]; changed = true; }
  }
  if (!changed) return json({ ok: false, error: "no flags" }, 400);
  await getStore({ name: "flags", consistency: "strong" }).setJSON("current", { ...flags, updatedAt: new Date().toISOString() });
  return json({ ok: true, flags });
}
// 看板总览:公告+更新版本+开关,管理员钥匙
async function handleAdminOverview(request, env) {
  if (!(await adminOk(request, env))) return json({ ok: false, error: "unauthorized" }, 401);
  const ann = await getStore("announcement").get("current", { type: "json" }).catch(() => null);
  const manifest = await getStore("app-update").get("manifest", { type: "json" }).catch(() => null);
  return json({
    ok: true,
    announcement: ann && ann.text ? ann : null,
    update: manifest ? { versionName: manifest.versionName, versionCode: manifest.versionCode, notes: manifest.notes || "", size: manifest.size || 0, updatedAt: manifest.updatedAt || "" } : null,
    flags: await readFlags(),
    deviceKeep: DEVICE_KEEP,
  });
}

// ---- 后台图片画廊(gallery+pagination):二维码图片 + 兑换奖励图片/视频,全部需管理员口令 ----
// GET /api/admin/images 列表(不含兑换码/哈希);GET /api/admin/image?src=card|redeem&ref=.. 取图
async function listRedeemEntries(){
  const store=getStore({name:"redeem",consistency:"strong"});
  const {blobs}=await store.list();
  const entries=[];
  for(const b of blobs){
    const e=await store.get(b.key,{type:"json"}).catch(()=>null);
    if(e&&e.imageB64)entries.push(e);
  }
  entries.sort((a,b)=>String(b.updatedAt||"").localeCompare(String(a.updatedAt||"")));
  return entries;
}
async function listCardImages(){
  const items=[];const seen=new Set();
  try{
    const store=getStore("cards");
    const {blobs}=await store.list();
    for(const b of blobs){
      if(!b.key.endsWith("/card"))continue;
      const id=b.key.slice(0,-5);
      const c=await store.get(b.key,{type:"json"}).catch(()=>null);
      if(!c)continue;
      seen.add(id);
      items.push({src:"card",ref:id,kind:"image",mime:c.mime||"image/jpeg",
        title:c.text||"（没有文字）",deviceId:c.deviceId||"",createdAt:c.createdAt||"",legacy:false});
    }
  }catch{}
  // 旧卡片(19.3 前存在公开仓库 uploads/ 里),尽量列出,失败不影响其他
  let legacyError="";
  try{
    const res=await fetch("https://api.github.com/repos/lyin5518-boop/hh/contents/uploads",
      {headers:{"accept":"application/vnd.github+json","user-agent":"xiaogui-admin"}});
    if(!res.ok)throw new Error("github "+res.status);
    const dirs=await res.json();
    for(const d of (Array.isArray(dirs)?dirs:[])){
      if(d.type!=="dir"||seen.has(d.name))continue;
      const card=await readCard(null,d.name).catch(()=>null);
      if(!card)continue;
      items.push({src:"card",ref:d.name,kind:"image",mime:card.mime||"image/jpeg",
        title:card.text||"（没有文字）",deviceId:"",createdAt:card.createdAt||"",legacy:true});
    }
  }catch(e){legacyError=String(e&&e.message||e);}
  items.sort((a,b)=>String(b.createdAt).localeCompare(String(a.createdAt)));
  return {items,legacyError};
}
async function handleAdminImages(request,env){
  if(!(await adminOk(request,env)))return json({ok:false,error:"unauthorized"},401);
  const cards=await listCardImages();
  const redeem=await listRedeemEntries();
  const redeemItems=redeem.map((e,i)=>({src:"redeem",ref:String(i),
    kind:e.kind||((e.mime||"").startsWith("video/")?"video":"image"),
    mime:e.mime||"image/jpeg",title:e.label||"兑换奖励",size:e.size||0,createdAt:e.updatedAt||""}));
  return json({ok:true,total:cards.items.length+redeemItems.length,
    cardTotal:cards.items.length,redeemTotal:redeemItems.length,
    legacyError:cards.legacyError,images:[...redeemItems,...cards.items]});
}
async function handleAdminImage(request,env){
  if(!(await adminOk(request,env)))return json({ok:false,error:"unauthorized"},401);
  const q=new URL(request.url).searchParams;
  const src=q.get("src")||"",ref=q.get("ref")||"";
  const dl=q.get("dl")==="1";
  const headers={"cache-control":"private, no-store","x-robots-tag":"noindex, nofollow"};
  if(src==="redeem"){
    const idx=Number(ref);
    if(!Number.isInteger(idx)||idx<0)return json({ok:false,error:"bad ref"},400);
    const entries=await listRedeemEntries();
    const e=entries[idx];
    if(!e)return json({ok:false,error:"not found"},404);
    const bin=atob(e.imageB64);const bytes=new Uint8Array(bin.length);
    for(let i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);
    headers["content-type"]=e.mime||"image/jpeg";
    if(dl)headers["content-disposition"]="attachment; filename=\"redeem-"+idx+"."+(e.ext||"jpg")+"\"";
    return new Response(bytes,{headers});
  }
  if(src==="card"){
    if(!/^[A-Za-z0-9_-]{1,64}$/.test(ref))return json({ok:false,error:"bad ref"},400);
    const card=await readCard(env,ref);
    if(!card)return json({ok:false,error:"not found"},404);
    headers["content-type"]=card.mime||"image/jpeg";
    if(dl)headers["content-disposition"]="attachment; filename=\"card-"+ref+".jpg\"";
    try{
      const buf=await getStore("cards").get(ref+"/image",{type:"arrayBuffer"});
      if(buf)return new Response(buf,{headers});
    }catch{}
    const res=await fetch("https://raw.githubusercontent.com/lyin5518-boop/hh/main/"+card.imagePath).catch(()=>null);
    if(!res||!res.ok)return json({ok:false,error:"not found"},404);
    return new Response(res.body,{headers});
  }
  return json({ok:false,error:"bad src"},400);
}
// ---- 后台看板(19.93):/admin 页面本身不含任何数据/口令,输口令后才调受保护接口 ----
function adminPage() {
  const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>惊喜后台看板</title>
<style>
*{box-sizing:border-box}body{font-family:system-ui,-apple-system,sans-serif;margin:0;background:#eef2ff;color:#1f2a44}
header{background:linear-gradient(120deg,#6366f1,#ec4899);color:#fff;padding:22px 18px}
header h1{margin:0;font-size:24px}header p{margin:6px 0 0;opacity:.9;font-size:14px}
main{max-width:760px;margin:0 auto;padding:16px 14px 40px}
.card{background:#fff;border-radius:18px;padding:16px;margin:14px 0;box-shadow:0 4px 18px #312e8122}
.card h2{margin:0 0 12px;font-size:18px}
input[type=password]{width:100%;font-size:17px;padding:13px;border:1.5px solid #c7d2fe;border-radius:12px}
button{border:0;border-radius:12px;padding:13px 18px;font-size:16px;font-weight:700;cursor:pointer}
.primary{width:100%;margin-top:12px;background:linear-gradient(120deg,#6366f1,#8b5cf6);color:#fff}
.ghost{background:#e0e7ff;color:#3730a3}
#msg{min-height:22px;color:#dc2626;margin:10px 2px 0}
.row{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:11px 0;border-bottom:1px solid #eef2ff}
.row:last-child{border-bottom:0}
.small{font-size:13px;color:#64748b;word-break:break-all}
.badge{display:inline-block;background:#e0e7ff;color:#3730a3;border-radius:999px;padding:2px 10px;font-size:13px;font-weight:700}
.switch{position:relative;width:56px;height:32px;flex:none}
.switch input{opacity:0;width:100%;height:100%;position:absolute;margin:0;cursor:pointer;z-index:2}
.track{position:absolute;inset:0;background:#cbd5e1;border-radius:999px;transition:.2s}
.track:after{content:"";position:absolute;width:26px;height:26px;border-radius:50%;background:#fff;top:3px;left:3px;transition:.2s;box-shadow:0 1px 4px #0003}
.switch input:checked + .track{background:#14b8a6}
.switch input:checked + .track:after{left:27px}
.thumb{width:72px;height:72px;object-fit:cover;border-radius:12px;flex:none}
a{color:#4f46e5}
.topbar{display:flex;gap:10px;justify-content:flex-end;margin-top:4px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(104px,1fr));gap:10px}
.tile{border:1px solid #e0e7ff;border-radius:14px;overflow:hidden;background:#f8faff;cursor:pointer;padding:0;text-align:left;font-weight:400}
.tile img,.tile video{width:100%;height:104px;object-fit:cover;display:block;background:#e0e7ff}
.tile .cap{padding:7px 8px;font-size:12px;color:#475569;line-height:1.45;word-break:break-all}
.srcbadge{display:inline-block;border-radius:999px;padding:1px 8px;font-size:11px;font-weight:700;color:#fff}
.src-card{background:#6366f1}.src-redeem{background:#ec4899}
#lightbox{position:fixed;inset:0;background:#0f172acc;display:none;align-items:center;justify-content:center;flex-direction:column;gap:12px;z-index:50;padding:18px}
#lightbox img,#lightbox video{max-width:94vw;max-height:76vh;border-radius:14px;background:#000}
#lbCap{color:#fff;font-size:14px;text-align:center;word-break:break-all}
#lightbox .bar{display:flex;gap:10px}
.moreBtn{width:100%;margin-top:12px;background:#e0e7ff;color:#3730a3}
.moreBtn:disabled{opacity:.55;cursor:default}
</style></head><body>
<header><h1>🎁 惊喜后台看板</h1><p>谁打开了、二维码、公告、功能开关，一页看完</p></header>
<main>
<section class="card" id="loginCard">
<h2>先输后台口令</h2>
<input id="key" type="password" autocomplete="current-password" placeholder="请输入后台口令">
<button class="primary" id="loginBtn">进入看板</button>
<p id="msg"></p>
<p class="small">口令只存在你这台设备的浏览器会话里，关掉页面就没了，不会上传到别处。</p>
</section>
<div id="board" style="display:none">
<div class="topbar"><button class="ghost" id="refreshBtn">刷新</button><button class="ghost" id="logoutBtn">退出</button></div>
<section class="card"><h2>🔀 功能开关</h2><div id="flags"></div>
<p class="small">关掉后，软件下次打开（或重新打开）那个入口就会藏起来；打开开关就恢复。不用更新软件。</p></section>
<section class="card"><h2>📢 公告与更新</h2><div id="overview"></div></section>
<section class="card"><h2>📱 打开记录</h2><div id="devices"></div></section>
<section class="card"><h2>🖼️ 图片</h2><div id="gallery"><p class="small">加载中…</p></div>
<p class="small">二维码里上传的图片 + 兑换奖励的图片/视频，点开看大图。兑换码本身不会显示在这里。</p></section>
<section class="card"><h2>🔳 二维码卡片（按设备）</h2><div id="cards"></div></section>
</div>
</main>
<div id="lightbox"><div id="lbMedia"></div><div id="lbCap"></div>
<div class="bar"><button class="ghost" id="lbDl">下载原图</button><button class="ghost" id="lbClose">关闭</button></div></div>
<script>
var FLAG_LABELS={fighter:"🥊 足球格斗",penalty:"⚽ 点球游戏",qr:"🔳 文字二维码",wish:"🏮 愿望灯留言",redeem:"🎟️ 兑换码"};
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})}
function fmtTime(iso){try{return new Date(iso).toLocaleString("zh-CN",{timeZone:"Asia/Shanghai",hour12:false})}catch(e){return iso||""}}
function getKey(){return sessionStorage.getItem("xg_admin_key")||""}
function api(path,opts){opts=opts||{};opts.headers=Object.assign({"x-admin-key":getKey()},opts.headers||{});
  return fetch(path,opts).then(function(r){return r.json().then(function(d){if(!r.ok)throw new Error(d.error||("HTTP "+r.status));return d})})}
function renderFlags(flags){
  var box=document.getElementById("flags");box.innerHTML="";
  Object.keys(FLAG_LABELS).forEach(function(k){
    var row=document.createElement("div");row.className="row";
    row.innerHTML="<div><b>"+esc(FLAG_LABELS[k])+"</b><div class=small>"+(flags[k]?"开着":"已关闭")+"</div></div>"+
      "<label class=switch><input type=checkbox data-flag="+k+(flags[k]?" checked":"")+"><span class=track></span></label>";
    box.appendChild(row);
  });
  box.querySelectorAll("input[data-flag]").forEach(function(inp){
    inp.addEventListener("change",function(){
      var body={flags:{}};body.flags[inp.dataset.flag]=inp.checked;
      inp.disabled=true;
      api("/api/flags",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(body)})
        .then(function(d){renderFlags(d.flags)})
        .catch(function(e){alert("开关没改成："+e.message);load()});
    });
  });
}
function renderOverview(d){
  var ann=d.announcement?("<b>"+esc(d.announcement.title||"公告")+"</b><br>"+esc(d.announcement.text)):"没有公告（软件里不显示）";
  var upd=d.update?("最新版本 <span class=badge>"+esc(d.update.versionName)+"</span> "+esc(d.update.notes||"")):"还没发布更新包";
  document.getElementById("overview").innerHTML=
    "<div class=row><div>📢 "+ann+"</div></div><div class=row><div>⬆️ "+upd+"</div></div>"+
    "<div class=row><div class=small>打开记录自动保留最近 "+esc(d.deviceKeep||500)+" 条，旧的自动清理。</div></div>";
}
var deviceList=[],deviceShown=0,deviceTotal=0;
var DEVICE_PAGE=10;
function deviceRow(r){
  var place=[r.region,r.city].filter(Boolean).join(" ")||"未知地区";
  return "<div class=row><div><b>"+esc((r.brand||"")+" "+(r.model||""))+"</b> <span class=badge>"+esc(r.app||"")+"</span>"+
    "<div class=small>"+esc(fmtTime(r.at))+" · "+esc(place)+(r.event&&r.event!=="launch"?" · "+esc(r.event):"")+"</div>"+
    "<div class=small>IPv4："+esc(r.ipv4||"无")+"<br>IPv6："+esc(r.ipv6||r.ip||"无")+"</div></div></div>";
}
function renderDevices(d){
  deviceList=(d&&d.devices)||[];deviceTotal=(d&&d.total)||deviceList.length;deviceShown=0;
  var box=document.getElementById("devices");
  if(!deviceList.length){box.innerHTML="<p class=small>还没有记录</p>";return}
  box.innerHTML="<p class=small>共 "+esc(deviceTotal)+" 条，最新在最上面</p><div id=deviceRows></div>"+
    "<button class='moreBtn' id=deviceMore>显示更多</button>";
  document.getElementById("deviceMore").addEventListener("click",showMoreDevices);
  showMoreDevices();
}
function showMoreDevices(){
  var rows=document.getElementById("deviceRows");if(!rows)return;
  var next=deviceList.slice(deviceShown,deviceShown+DEVICE_PAGE);
  rows.insertAdjacentHTML("beforeend",next.map(deviceRow).join(""));
  deviceShown+=next.length;
  var btn=document.getElementById("deviceMore");if(!btn)return;
  if(deviceShown>=deviceList.length){
    btn.textContent="已全部显示（"+deviceList.length+" 条）";btn.disabled=true;
  }else{
    btn.textContent="显示更多（还剩 "+(deviceList.length-deviceShown)+" 条）";btn.disabled=false;
  }
}
function renderCards(d){
  var box=document.getElementById("cards");
  if(!d.devices||!d.devices.length){box.innerHTML="<p class=small>还没有二维码卡片</p>";return}
  box.innerHTML=d.devices.map(function(g){
    return "<p><b>设备 …"+esc(String(g.deviceId).slice(-6))+"</b> <span class=badge>"+esc(g.total)+" 张</span></p>"+
      g.cards.map(function(c){
        return "<div class=row>"+(c.imageUrl?"<img class=thumb src='"+esc(c.imageUrl)+"' alt=''>":"")+
          "<div style='flex:1'><b>"+esc(c.text||"（没有文字）")+"</b><div class=small>"+esc(fmtTime(c.createdAt))+"</div>"+
          (c.url?"<div class=small><a href='"+esc(c.url)+"' target=_blank rel=noopener>打开卡片</a></div>":"")+"</div></div>";
      }).join("");
  }).join("");
}

var galleryItems=[],galleryUrls=[],galleryShown=0;var GALLERY_PAGE=12;
function fetchMedia(item,dl){
  return fetch("/api/admin/image?src="+encodeURIComponent(item.src)+"&ref="+encodeURIComponent(item.ref)+(dl?"&dl=1":""),
    {headers:{"x-admin-key":getKey()}}).then(function(r){if(!r.ok)throw new Error("HTTP "+r.status);return r.blob()});
}
function galleryTile(it,i){
  var badge=it.src==="redeem"?"<span class='srcbadge src-redeem'>兑换奖励</span>":"<span class='srcbadge src-card'>二维码</span>";
  return "<button class=tile data-i='"+i+"'><span class=media data-i='"+i+"'></span>"+
    "<span class=cap>"+badge+"<br><b>"+esc(it.title||"")+"</b><br>"+esc(fmtTime(it.createdAt))+
    (it.deviceId?"<br>设备 …"+esc(String(it.deviceId).slice(-6)):"")+(it.legacy?"<br>旧卡片":"")+"</span></button>";
}
function renderGallery(d){
  var box=document.getElementById("gallery");
  galleryItems=d.images||[];galleryShown=0;
  galleryUrls.forEach(function(u){URL.revokeObjectURL(u)});galleryUrls=[];
  if(!galleryItems.length){box.innerHTML="<p class=small>还没有图片</p>";return}
  box.innerHTML="<p class=small>共 "+esc(d.total)+" 个（二维码 "+esc(d.cardTotal)+" · 兑换奖励 "+esc(d.redeemTotal)+"），最新在最上面</p>"+
    "<div class=grid id=galleryGrid></div>"+
    (d.legacyError?"<p class=small>旧卡片暂时列不出来（"+esc(d.legacyError)+"），其他图片不受影响。</p>":"")+
    "<button class='moreBtn' id=galleryMore>显示更多</button>";
  document.getElementById("galleryMore").addEventListener("click",showMoreGallery);
  showMoreGallery();
}
function showMoreGallery(){
  var grid=document.getElementById("galleryGrid");if(!grid)return;
  var start=galleryShown;
  var batch=galleryItems.slice(start,start+GALLERY_PAGE);
  grid.insertAdjacentHTML("beforeend",batch.map(function(it,j){return galleryTile(it,start+j)}).join(""));
  galleryShown+=batch.length;
  batch.forEach(function(it,j){
    var i=start+j;
    fetchMedia(it).then(function(blob){
      var url=URL.createObjectURL(blob);galleryUrls.push(url);
      var holder=grid.querySelector(".media[data-i='"+i+"']");if(!holder)return;
      holder.innerHTML=it.kind==="video"
        ?"<video src='"+url+"' muted playsinline preload=metadata></video>"
        :"<img src='"+url+"' alt=''>";
    }).catch(function(){
      var holder=grid.querySelector(".media[data-i='"+i+"']");
      if(holder)holder.innerHTML="<span class=cap>加载失败</span>";
    });
  });
  grid.querySelectorAll(".tile:not([data-bound])").forEach(function(t){
    t.setAttribute("data-bound","1");
    t.addEventListener("click",function(){openLightbox(galleryItems[Number(t.dataset.i)])});
  });
  var btn=document.getElementById("galleryMore");if(!btn)return;
  if(galleryShown>=galleryItems.length){
    btn.textContent="已全部显示（"+galleryItems.length+" 个）";btn.disabled=true;
  }else{
    btn.textContent="显示更多（还剩 "+(galleryItems.length-galleryShown)+" 个）";btn.disabled=false;
  }
}
var lbItem=null,lbUrl="";
function openLightbox(it){
  if(!it)return;lbItem=it;
  var lb=document.getElementById("lightbox");
  document.getElementById("lbCap").textContent=(it.src==="redeem"?"兑换奖励":"二维码")+" · "+(it.title||"")+" · "+fmtTime(it.createdAt);
  document.getElementById("lbMedia").innerHTML="<p style='color:#fff'>加载中…</p>";
  lb.style.display="flex";
  fetchMedia(it).then(function(blob){
    if(lbUrl)URL.revokeObjectURL(lbUrl);
    lbUrl=URL.createObjectURL(blob);
    document.getElementById("lbMedia").innerHTML=it.kind==="video"
      ?"<video src='"+lbUrl+"' controls autoplay playsinline></video>"
      :"<img src='"+lbUrl+"' alt=''>";
  }).catch(function(){document.getElementById("lbMedia").innerHTML="<p style='color:#fff'>加载失败</p>"});
}
function closeLightbox(){
  document.getElementById("lightbox").style.display="none";
  document.getElementById("lbMedia").innerHTML="";
  if(lbUrl){URL.revokeObjectURL(lbUrl);lbUrl=""}
}
document.getElementById("lbClose").addEventListener("click",closeLightbox);
document.getElementById("lightbox").addEventListener("click",function(e){if(e.target.id==="lightbox")closeLightbox()});
document.getElementById("lbDl").addEventListener("click",function(){
  if(!lbItem)return;
  fetchMedia(lbItem,true).then(function(blob){
    var a=document.createElement("a");a.href=URL.createObjectURL(blob);
    a.download=(lbItem.src==="redeem"?"兑换奖励":"二维码图片")+(lbItem.kind==="video"?".mp4":".jpg");
    document.body.appendChild(a);a.click();a.remove();
  }).catch(function(){alert("下载失败，检查网络")});
});
function load(){
  return Promise.all([api("/api/admin/overview"),api("/api/devices"),api("/api/device-cards"),api("/api/admin/images")])
    .then(function(rs){
      document.getElementById("loginCard").style.display="none";
      document.getElementById("board").style.display="block";
      renderFlags(rs[0].flags);renderOverview(rs[0]);renderDevices(rs[1]);renderCards(rs[2]);renderGallery(rs[3]);
    });
}
document.getElementById("loginBtn").addEventListener("click",function(){
  var k=document.getElementById("key").value.trim();
  var msg=document.getElementById("msg");
  if(!k){msg.textContent="先输口令";return}
  sessionStorage.setItem("xg_admin_key",k);
  msg.textContent="正在打开…";
  load().then(function(){msg.textContent=""}).catch(function(e){
    sessionStorage.removeItem("xg_admin_key");
    msg.textContent="口令不对，或者网络有问题，再试一次。";
  });
});
document.getElementById("key").addEventListener("keydown",function(e){if(e.key==="Enter")document.getElementById("loginBtn").click()});
document.getElementById("refreshBtn").addEventListener("click",function(){load().catch(function(){alert("刷新失败，检查网络")})});
document.getElementById("logoutBtn").addEventListener("click",function(){
  sessionStorage.removeItem("xg_admin_key");location.reload();
});
if(getKey())load().catch(function(){sessionStorage.removeItem("xg_admin_key")});
</script></body></html>`;
  return new Response(html, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-robots-tag": "noindex, nofollow",
      "content-security-policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'",
    },
  });
}

async function handleKami(request, env) {
  const cors = corsHeaders(request, env);
  let code = ""; let body = {};
  try { body = await request.json(); code = String(body.code || "").trim().toLowerCase(); } catch {}
  if (!code) return json({ ok: false, error: "请输入卡密" }, 400, cors);
  const hash = await sha256Hex("xiaogui-kami:" + code);
  if (!KAMI_HASHES.has(hash)) return json({ ok: false, error: "卡密不正确" }, 401, cors);
  try {
    const store = getStore("kami");
    const used = await store.get(hash, { type: "json" });
    if (used) return json({ ok: false, error: "卡密已被使用" }, 409, cors);
    await store.setJSON(hash, { usedAt: new Date().toISOString() });
    await recordDevice(request, { ...(body.device || {}), event: "kami" });
  } catch {
    return json({ ok: false, error: "验证失败，检查网络再试" }, 502, cors);
  }
  return json({ ok: true }, 200, cors);
}

function uploadPage() {
  const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>文字＋图片二维码</title>
<style>body{font-family:system-ui,sans-serif;margin:0;background:#fff7e6;color:#333;padding:20px}
.card{max-width:520px;margin:auto;background:#fff;border-radius:20px;padding:20px;box-shadow:0 4px 20px #0002}
label{display:block;font-weight:700;margin:16px 0 8px}
.pick{position:relative;display:block;background:#ffd94d;border-radius:14px;padding:18px;text-align:center;font-size:18px;font-weight:700}
.pick input{position:absolute;inset:0;opacity:.01;width:100%;height:100%}
textarea,input[type=password]{width:100%;box-sizing:border-box;font-size:17px;padding:12px;border:1px solid #ccc;border-radius:12px}
button{width:100%;margin-top:18px;padding:16px;border:0;border-radius:14px;background:#ff7a45;color:#fff;font-size:19px;font-weight:700}
#preview{display:none;width:100%;border-radius:14px;margin-top:12px}#msg{min-height:24px;line-height:1.6}
#result{display:none;word-break:break-all;background:#eef6ff;border-radius:12px;padding:12px;line-height:1.7;text-align:center}
#qr{width:min(78vw,340px);border-radius:12px;background:#fff}</style></head>
<body><div class="card"><h1 style="text-align:center">文字＋图片卡片</h1>
<label>1. 选图片</label><span class="pick">点这里选图片<input id="file" type="file" accept="image/*"></span>
<img id="preview" alt="预览">
<label>2. 写文字</label><textarea id="text" rows="4" maxlength="500" placeholder="比如：生日快乐！"></textarea>
<label>3. 上传口令（你自己在 Netlify 里设的那个）</label>
<input id="key" type="password" autocomplete="current-password" placeholder="只填在这里，不要发给任何人">
<button id="go">上传并生成二维码</button><p id="msg"></p><div id="result"></div></div>
<script>
/* QR 库内嵌（qrcode-generator, MIT, Kazuhiko Arase），不用 CDN，断网也能生成 */
//---------------------------------------------------------------------
//
// QR Code Generator for JavaScript
//
// Copyright (c) 2009 Kazuhiko Arase
//
// URL: http://www.d-project.com/
//
// Licensed under the MIT license:
//  http://www.opensource.org/licenses/mit-license.php
//
// The word 'QR Code' is registered trademark of
// DENSO WAVE INCORPORATED
//  http://www.denso-wave.com/qrcode/faqpatent-e.html
//
//---------------------------------------------------------------------

var qrcode = function() {

  //---------------------------------------------------------------------
  // qrcode
  //---------------------------------------------------------------------

  /**
   * qrcode
   * @param typeNumber 1 to 40
   * @param errorCorrectionLevel 'L','M','Q','H'
   */
  var qrcode = function(typeNumber, errorCorrectionLevel) {

    var PAD0 = 0xEC;
    var PAD1 = 0x11;

    var _typeNumber = typeNumber;
    var _errorCorrectionLevel = QRErrorCorrectionLevel[errorCorrectionLevel];
    var _modules = null;
    var _moduleCount = 0;
    var _dataCache = null;
    var _dataList = [];

    var _this = {};

    var makeImpl = function(test, maskPattern) {

      _moduleCount = _typeNumber * 4 + 17;
      _modules = function(moduleCount) {
        var modules = new Array(moduleCount);
        for (var row = 0; row < moduleCount; row += 1) {
          modules[row] = new Array(moduleCount);
          for (var col = 0; col < moduleCount; col += 1) {
            modules[row][col] = null;
          }
        }
        return modules;
      }(_moduleCount);

      setupPositionProbePattern(0, 0);
      setupPositionProbePattern(_moduleCount - 7, 0);
      setupPositionProbePattern(0, _moduleCount - 7);
      setupPositionAdjustPattern();
      setupTimingPattern();
      setupTypeInfo(test, maskPattern);

      if (_typeNumber >= 7) {
        setupTypeNumber(test);
      }

      if (_dataCache == null) {
        _dataCache = createData(_typeNumber, _errorCorrectionLevel, _dataList);
      }

      mapData(_dataCache, maskPattern);
    };

    var setupPositionProbePattern = function(row, col) {

      for (var r = -1; r <= 7; r += 1) {

        if (row + r <= -1 || _moduleCount <= row + r) continue;

        for (var c = -1; c <= 7; c += 1) {

          if (col + c <= -1 || _moduleCount <= col + c) continue;

          if ( (0 <= r && r <= 6 && (c == 0 || c == 6) )
              || (0 <= c && c <= 6 && (r == 0 || r == 6) )
              || (2 <= r && r <= 4 && 2 <= c && c <= 4) ) {
            _modules[row + r][col + c] = true;
          } else {
            _modules[row + r][col + c] = false;
          }
        }
      }
    };

    var getBestMaskPattern = function() {

      var minLostPoint = 0;
      var pattern = 0;

      for (var i = 0; i < 8; i += 1) {

        makeImpl(true, i);

        var lostPoint = QRUtil.getLostPoint(_this);

        if (i == 0 || minLostPoint > lostPoint) {
          minLostPoint = lostPoint;
          pattern = i;
        }
      }

      return pattern;
    };

    var setupTimingPattern = function() {

      for (var r = 8; r < _moduleCount - 8; r += 1) {
        if (_modules[r][6] != null) {
          continue;
        }
        _modules[r][6] = (r % 2 == 0);
      }

      for (var c = 8; c < _moduleCount - 8; c += 1) {
        if (_modules[6][c] != null) {
          continue;
        }
        _modules[6][c] = (c % 2 == 0);
      }
    };

    var setupPositionAdjustPattern = function() {

      var pos = QRUtil.getPatternPosition(_typeNumber);

      for (var i = 0; i < pos.length; i += 1) {

        for (var j = 0; j < pos.length; j += 1) {

          var row = pos[i];
          var col = pos[j];

          if (_modules[row][col] != null) {
            continue;
          }

          for (var r = -2; r <= 2; r += 1) {

            for (var c = -2; c <= 2; c += 1) {

              if (r == -2 || r == 2 || c == -2 || c == 2
                  || (r == 0 && c == 0) ) {
                _modules[row + r][col + c] = true;
              } else {
                _modules[row + r][col + c] = false;
              }
            }
          }
        }
      }
    };

    var setupTypeNumber = function(test) {

      var bits = QRUtil.getBCHTypeNumber(_typeNumber);

      for (var i = 0; i < 18; i += 1) {
        var mod = (!test && ( (bits >> i) & 1) == 1);
        _modules[Math.floor(i / 3)][i % 3 + _moduleCount - 8 - 3] = mod;
      }

      for (var i = 0; i < 18; i += 1) {
        var mod = (!test && ( (bits >> i) & 1) == 1);
        _modules[i % 3 + _moduleCount - 8 - 3][Math.floor(i / 3)] = mod;
      }
    };

    var setupTypeInfo = function(test, maskPattern) {

      var data = (_errorCorrectionLevel << 3) | maskPattern;
      var bits = QRUtil.getBCHTypeInfo(data);

      // vertical
      for (var i = 0; i < 15; i += 1) {

        var mod = (!test && ( (bits >> i) & 1) == 1);

        if (i < 6) {
          _modules[i][8] = mod;
        } else if (i < 8) {
          _modules[i + 1][8] = mod;
        } else {
          _modules[_moduleCount - 15 + i][8] = mod;
        }
      }

      // horizontal
      for (var i = 0; i < 15; i += 1) {

        var mod = (!test && ( (bits >> i) & 1) == 1);

        if (i < 8) {
          _modules[8][_moduleCount - i - 1] = mod;
        } else if (i < 9) {
          _modules[8][15 - i - 1 + 1] = mod;
        } else {
          _modules[8][15 - i - 1] = mod;
        }
      }

      // fixed module
      _modules[_moduleCount - 8][8] = (!test);
    };

    var mapData = function(data, maskPattern) {

      var inc = -1;
      var row = _moduleCount - 1;
      var bitIndex = 7;
      var byteIndex = 0;
      var maskFunc = QRUtil.getMaskFunction(maskPattern);

      for (var col = _moduleCount - 1; col > 0; col -= 2) {

        if (col == 6) col -= 1;

        while (true) {

          for (var c = 0; c < 2; c += 1) {

            if (_modules[row][col - c] == null) {

              var dark = false;

              if (byteIndex < data.length) {
                dark = ( ( (data[byteIndex] >>> bitIndex) & 1) == 1);
              }

              var mask = maskFunc(row, col - c);

              if (mask) {
                dark = !dark;
              }

              _modules[row][col - c] = dark;
              bitIndex -= 1;

              if (bitIndex == -1) {
                byteIndex += 1;
                bitIndex = 7;
              }
            }
          }

          row += inc;

          if (row < 0 || _moduleCount <= row) {
            row -= inc;
            inc = -inc;
            break;
          }
        }
      }
    };

    var createBytes = function(buffer, rsBlocks) {

      var offset = 0;

      var maxDcCount = 0;
      var maxEcCount = 0;

      var dcdata = new Array(rsBlocks.length);
      var ecdata = new Array(rsBlocks.length);

      for (var r = 0; r < rsBlocks.length; r += 1) {

        var dcCount = rsBlocks[r].dataCount;
        var ecCount = rsBlocks[r].totalCount - dcCount;

        maxDcCount = Math.max(maxDcCount, dcCount);
        maxEcCount = Math.max(maxEcCount, ecCount);

        dcdata[r] = new Array(dcCount);

        for (var i = 0; i < dcdata[r].length; i += 1) {
          dcdata[r][i] = 0xff & buffer.getBuffer()[i + offset];
        }
        offset += dcCount;

        var rsPoly = QRUtil.getErrorCorrectPolynomial(ecCount);
        var rawPoly = qrPolynomial(dcdata[r], rsPoly.getLength() - 1);

        var modPoly = rawPoly.mod(rsPoly);
        ecdata[r] = new Array(rsPoly.getLength() - 1);
        for (var i = 0; i < ecdata[r].length; i += 1) {
          var modIndex = i + modPoly.getLength() - ecdata[r].length;
          ecdata[r][i] = (modIndex >= 0)? modPoly.getAt(modIndex) : 0;
        }
      }

      var totalCodeCount = 0;
      for (var i = 0; i < rsBlocks.length; i += 1) {
        totalCodeCount += rsBlocks[i].totalCount;
      }

      var data = new Array(totalCodeCount);
      var index = 0;

      for (var i = 0; i < maxDcCount; i += 1) {
        for (var r = 0; r < rsBlocks.length; r += 1) {
          if (i < dcdata[r].length) {
            data[index] = dcdata[r][i];
            index += 1;
          }
        }
      }

      for (var i = 0; i < maxEcCount; i += 1) {
        for (var r = 0; r < rsBlocks.length; r += 1) {
          if (i < ecdata[r].length) {
            data[index] = ecdata[r][i];
            index += 1;
          }
        }
      }

      return data;
    };

    var createData = function(typeNumber, errorCorrectionLevel, dataList) {

      var rsBlocks = QRRSBlock.getRSBlocks(typeNumber, errorCorrectionLevel);

      var buffer = qrBitBuffer();

      for (var i = 0; i < dataList.length; i += 1) {
        var data = dataList[i];
        buffer.put(data.getMode(), 4);
        buffer.put(data.getLength(), QRUtil.getLengthInBits(data.getMode(), typeNumber) );
        data.write(buffer);
      }

      // calc num max data.
      var totalDataCount = 0;
      for (var i = 0; i < rsBlocks.length; i += 1) {
        totalDataCount += rsBlocks[i].dataCount;
      }

      if (buffer.getLengthInBits() > totalDataCount * 8) {
        throw 'code length overflow. ('
          + buffer.getLengthInBits()
          + '>'
          + totalDataCount * 8
          + ')';
      }

      // end code
      if (buffer.getLengthInBits() + 4 <= totalDataCount * 8) {
        buffer.put(0, 4);
      }

      // padding
      while (buffer.getLengthInBits() % 8 != 0) {
        buffer.putBit(false);
      }

      // padding
      while (true) {

        if (buffer.getLengthInBits() >= totalDataCount * 8) {
          break;
        }
        buffer.put(PAD0, 8);

        if (buffer.getLengthInBits() >= totalDataCount * 8) {
          break;
        }
        buffer.put(PAD1, 8);
      }

      return createBytes(buffer, rsBlocks);
    };

    _this.addData = function(data, mode) {

      mode = mode || 'Byte';

      var newData = null;

      switch(mode) {
      case 'Numeric' :
        newData = qrNumber(data);
        break;
      case 'Alphanumeric' :
        newData = qrAlphaNum(data);
        break;
      case 'Byte' :
        newData = qr8BitByte(data);
        break;
      case 'Kanji' :
        newData = qrKanji(data);
        break;
      default :
        throw 'mode:' + mode;
      }

      _dataList.push(newData);
      _dataCache = null;
    };

    _this.isDark = function(row, col) {
      if (row < 0 || _moduleCount <= row || col < 0 || _moduleCount <= col) {
        throw row + ',' + col;
      }
      return _modules[row][col];
    };

    _this.getModuleCount = function() {
      return _moduleCount;
    };

    _this.make = function() {
      if (_typeNumber < 1) {
        var typeNumber = 1;

        for (; typeNumber < 40; typeNumber++) {
          var rsBlocks = QRRSBlock.getRSBlocks(typeNumber, _errorCorrectionLevel);
          var buffer = qrBitBuffer();

          for (var i = 0; i < _dataList.length; i++) {
            var data = _dataList[i];
            buffer.put(data.getMode(), 4);
            buffer.put(data.getLength(), QRUtil.getLengthInBits(data.getMode(), typeNumber) );
            data.write(buffer);
          }

          var totalDataCount = 0;
          for (var i = 0; i < rsBlocks.length; i++) {
            totalDataCount += rsBlocks[i].dataCount;
          }

          if (buffer.getLengthInBits() <= totalDataCount * 8) {
            break;
          }
        }

        _typeNumber = typeNumber;
      }

      makeImpl(false, getBestMaskPattern() );
    };

    _this.createTableTag = function(cellSize, margin) {

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      var qrHtml = '';

      qrHtml += '<table style="';
      qrHtml += ' border-width: 0px; border-style: none;';
      qrHtml += ' border-collapse: collapse;';
      qrHtml += ' padding: 0px; margin: ' + margin + 'px;';
      qrHtml += '">';
      qrHtml += '<tbody>';

      for (var r = 0; r < _this.getModuleCount(); r += 1) {

        qrHtml += '<tr>';

        for (var c = 0; c < _this.getModuleCount(); c += 1) {
          qrHtml += '<td style="';
          qrHtml += ' border-width: 0px; border-style: none;';
          qrHtml += ' border-collapse: collapse;';
          qrHtml += ' padding: 0px; margin: 0px;';
          qrHtml += ' width: ' + cellSize + 'px;';
          qrHtml += ' height: ' + cellSize + 'px;';
          qrHtml += ' background-color: ';
          qrHtml += _this.isDark(r, c)? '#000000' : '#ffffff';
          qrHtml += ';';
          qrHtml += '"/>';
        }

        qrHtml += '</tr>';
      }

      qrHtml += '</tbody>';
      qrHtml += '</table>';

      return qrHtml;
    };

    _this.createSvgTag = function(cellSize, margin, alt, title) {

      var opts = {};
      if (typeof arguments[0] == 'object') {
        // Called by options.
        opts = arguments[0];
        // overwrite cellSize and margin.
        cellSize = opts.cellSize;
        margin = opts.margin;
        alt = opts.alt;
        title = opts.title;
      }

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      // Compose alt property surrogate
      alt = (typeof alt === 'string') ? {text: alt} : alt || {};
      alt.text = alt.text || null;
      alt.id = (alt.text) ? alt.id || 'qrcode-description' : null;

      // Compose title property surrogate
      title = (typeof title === 'string') ? {text: title} : title || {};
      title.text = title.text || null;
      title.id = (title.text) ? title.id || 'qrcode-title' : null;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var c, mc, r, mr, qrSvg='', rect;

      rect = 'l' + cellSize + ',0 0,' + cellSize +
        ' -' + cellSize + ',0 0,-' + cellSize + 'z ';

      qrSvg += '<svg version="1.1" xmlns="http://www.w3.org/2000/svg"';
      qrSvg += !opts.scalable ? ' width="' + size + 'px" height="' + size + 'px"' : '';
      qrSvg += ' viewBox="0 0 ' + size + ' ' + size + '" ';
      qrSvg += ' preserveAspectRatio="xMinYMin meet"';
      qrSvg += (title.text || alt.text) ? ' role="img" aria-labelledby="' +
          escapeXml([title.id, alt.id].join(' ').trim() ) + '"' : '';
      qrSvg += '>';
      qrSvg += (title.text) ? '<title id="' + escapeXml(title.id) + '">' +
          escapeXml(title.text) + '</title>' : '';
      qrSvg += (alt.text) ? '<description id="' + escapeXml(alt.id) + '">' +
          escapeXml(alt.text) + '</description>' : '';
      qrSvg += '<rect width="100%" height="100%" fill="white" cx="0" cy="0"/>';
      qrSvg += '<path d="';

      for (r = 0; r < _this.getModuleCount(); r += 1) {
        mr = r * cellSize + margin;
        for (c = 0; c < _this.getModuleCount(); c += 1) {
          if (_this.isDark(r, c) ) {
            mc = c*cellSize+margin;
            qrSvg += 'M' + mc + ',' + mr + rect;
          }
        }
      }

      qrSvg += '" stroke="transparent" fill="black"/>';
      qrSvg += '</svg>';

      return qrSvg;
    };

    _this.createDataURL = function(cellSize, margin) {

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var min = margin;
      var max = size - margin;

      return createDataURL(size, size, function(x, y) {
        if (min <= x && x < max && min <= y && y < max) {
          var c = Math.floor( (x - min) / cellSize);
          var r = Math.floor( (y - min) / cellSize);
          return _this.isDark(r, c)? 0 : 1;
        } else {
          return 1;
        }
      } );
    };

    _this.createImgTag = function(cellSize, margin, alt) {

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;

      var img = '';
      img += '<img';
      img += '\\u0020src="';
      img += _this.createDataURL(cellSize, margin);
      img += '"';
      img += '\\u0020width="';
      img += size;
      img += '"';
      img += '\\u0020height="';
      img += size;
      img += '"';
      if (alt) {
        img += '\\u0020alt="';
        img += escapeXml(alt);
        img += '"';
      }
      img += '/>';

      return img;
    };

    var escapeXml = function(s) {
      var escaped = '';
      for (var i = 0; i < s.length; i += 1) {
        var c = s.charAt(i);
        switch(c) {
        case '<': escaped += '&lt;'; break;
        case '>': escaped += '&gt;'; break;
        case '&': escaped += '&amp;'; break;
        case '"': escaped += '&quot;'; break;
        default : escaped += c; break;
        }
      }
      return escaped;
    };

    var _createHalfASCII = function(margin) {
      var cellSize = 1;
      margin = (typeof margin == 'undefined')? cellSize * 2 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var min = margin;
      var max = size - margin;

      var y, x, r1, r2, p;

      var blocks = {
        '██': '█',
        '█ ': '▀',
        ' █': '▄',
        '  ': ' '
      };

      var blocksLastLineNoMargin = {
        '██': '▀',
        '█ ': '▀',
        ' █': ' ',
        '  ': ' '
      };

      var ascii = '';
      for (y = 0; y < size; y += 2) {
        r1 = Math.floor((y - min) / cellSize);
        r2 = Math.floor((y + 1 - min) / cellSize);
        for (x = 0; x < size; x += 1) {
          p = '█';

          if (min <= x && x < max && min <= y && y < max && _this.isDark(r1, Math.floor((x - min) / cellSize))) {
            p = ' ';
          }

          if (min <= x && x < max && min <= y+1 && y+1 < max && _this.isDark(r2, Math.floor((x - min) / cellSize))) {
            p += ' ';
          }
          else {
            p += '█';
          }

          // Output 2 characters per pixel, to create full square. 1 character per pixels gives only half width of square.
          ascii += (margin < 1 && y+1 >= max) ? blocksLastLineNoMargin[p] : blocks[p];
        }

        ascii += '\\n';
      }

      if (size % 2 && margin > 0) {
        return ascii.substring(0, ascii.length - size - 1) + Array(size+1).join('▀');
      }

      return ascii.substring(0, ascii.length-1);
    };

    _this.createASCII = function(cellSize, margin) {
      cellSize = cellSize || 1;

      if (cellSize < 2) {
        return _createHalfASCII(margin);
      }

      cellSize -= 1;
      margin = (typeof margin == 'undefined')? cellSize * 2 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var min = margin;
      var max = size - margin;

      var y, x, r, p;

      var white = Array(cellSize+1).join('██');
      var black = Array(cellSize+1).join('  ');

      var ascii = '';
      var line = '';
      for (y = 0; y < size; y += 1) {
        r = Math.floor( (y - min) / cellSize);
        line = '';
        for (x = 0; x < size; x += 1) {
          p = 1;

          if (min <= x && x < max && min <= y && y < max && _this.isDark(r, Math.floor((x - min) / cellSize))) {
            p = 0;
          }

          // Output 2 characters per pixel, to create full square. 1 character per pixels gives only half width of square.
          line += p ? white : black;
        }

        for (r = 0; r < cellSize; r += 1) {
          ascii += line + '\\n';
        }
      }

      return ascii.substring(0, ascii.length-1);
    };

    _this.renderTo2dContext = function(context, cellSize) {
      cellSize = cellSize || 2;
      var length = _this.getModuleCount();
      for (var row = 0; row < length; row++) {
        for (var col = 0; col < length; col++) {
          context.fillStyle = _this.isDark(row, col) ? 'black' : 'white';
          context.fillRect(row * cellSize, col * cellSize, cellSize, cellSize);
        }
      }
    }

    return _this;
  };

  //---------------------------------------------------------------------
  // qrcode.stringToBytes
  //---------------------------------------------------------------------

  qrcode.stringToBytesFuncs = {
    'default' : function(s) {
      var bytes = [];
      for (var i = 0; i < s.length; i += 1) {
        var c = s.charCodeAt(i);
        bytes.push(c & 0xff);
      }
      return bytes;
    }
  };

  qrcode.stringToBytes = qrcode.stringToBytesFuncs['default'];

  //---------------------------------------------------------------------
  // qrcode.createStringToBytes
  //---------------------------------------------------------------------

  /**
   * @param unicodeData base64 string of byte array.
   * [16bit Unicode],[16bit Bytes], ...
   * @param numChars
   */
  qrcode.createStringToBytes = function(unicodeData, numChars) {

    // create conversion map.

    var unicodeMap = function() {

      var bin = base64DecodeInputStream(unicodeData);
      var read = function() {
        var b = bin.read();
        if (b == -1) throw 'eof';
        return b;
      };

      var count = 0;
      var unicodeMap = {};
      while (true) {
        var b0 = bin.read();
        if (b0 == -1) break;
        var b1 = read();
        var b2 = read();
        var b3 = read();
        var k = String.fromCharCode( (b0 << 8) | b1);
        var v = (b2 << 8) | b3;
        unicodeMap[k] = v;
        count += 1;
      }
      if (count != numChars) {
        throw count + ' != ' + numChars;
      }

      return unicodeMap;
    }();

    var unknownChar = '?'.charCodeAt(0);

    return function(s) {
      var bytes = [];
      for (var i = 0; i < s.length; i += 1) {
        var c = s.charCodeAt(i);
        if (c < 128) {
          bytes.push(c);
        } else {
          var b = unicodeMap[s.charAt(i)];
          if (typeof b == 'number') {
            if ( (b & 0xff) == b) {
              // 1byte
              bytes.push(b);
            } else {
              // 2bytes
              bytes.push(b >>> 8);
              bytes.push(b & 0xff);
            }
          } else {
            bytes.push(unknownChar);
          }
        }
      }
      return bytes;
    };
  };

  //---------------------------------------------------------------------
  // QRMode
  //---------------------------------------------------------------------

  var QRMode = {
    MODE_NUMBER :    1 << 0,
    MODE_ALPHA_NUM : 1 << 1,
    MODE_8BIT_BYTE : 1 << 2,
    MODE_KANJI :     1 << 3
  };

  //---------------------------------------------------------------------
  // QRErrorCorrectionLevel
  //---------------------------------------------------------------------

  var QRErrorCorrectionLevel = {
    L : 1,
    M : 0,
    Q : 3,
    H : 2
  };

  //---------------------------------------------------------------------
  // QRMaskPattern
  //---------------------------------------------------------------------

  var QRMaskPattern = {
    PATTERN000 : 0,
    PATTERN001 : 1,
    PATTERN010 : 2,
    PATTERN011 : 3,
    PATTERN100 : 4,
    PATTERN101 : 5,
    PATTERN110 : 6,
    PATTERN111 : 7
  };

  //---------------------------------------------------------------------
  // QRUtil
  //---------------------------------------------------------------------

  var QRUtil = function() {

    var PATTERN_POSITION_TABLE = [
      [],
      [6, 18],
      [6, 22],
      [6, 26],
      [6, 30],
      [6, 34],
      [6, 22, 38],
      [6, 24, 42],
      [6, 26, 46],
      [6, 28, 50],
      [6, 30, 54],
      [6, 32, 58],
      [6, 34, 62],
      [6, 26, 46, 66],
      [6, 26, 48, 70],
      [6, 26, 50, 74],
      [6, 30, 54, 78],
      [6, 30, 56, 82],
      [6, 30, 58, 86],
      [6, 34, 62, 90],
      [6, 28, 50, 72, 94],
      [6, 26, 50, 74, 98],
      [6, 30, 54, 78, 102],
      [6, 28, 54, 80, 106],
      [6, 32, 58, 84, 110],
      [6, 30, 58, 86, 114],
      [6, 34, 62, 90, 118],
      [6, 26, 50, 74, 98, 122],
      [6, 30, 54, 78, 102, 126],
      [6, 26, 52, 78, 104, 130],
      [6, 30, 56, 82, 108, 134],
      [6, 34, 60, 86, 112, 138],
      [6, 30, 58, 86, 114, 142],
      [6, 34, 62, 90, 118, 146],
      [6, 30, 54, 78, 102, 126, 150],
      [6, 24, 50, 76, 102, 128, 154],
      [6, 28, 54, 80, 106, 132, 158],
      [6, 32, 58, 84, 110, 136, 162],
      [6, 26, 54, 82, 110, 138, 166],
      [6, 30, 58, 86, 114, 142, 170]
    ];
    var G15 = (1 << 10) | (1 << 8) | (1 << 5) | (1 << 4) | (1 << 2) | (1 << 1) | (1 << 0);
    var G18 = (1 << 12) | (1 << 11) | (1 << 10) | (1 << 9) | (1 << 8) | (1 << 5) | (1 << 2) | (1 << 0);
    var G15_MASK = (1 << 14) | (1 << 12) | (1 << 10) | (1 << 4) | (1 << 1);

    var _this = {};

    var getBCHDigit = function(data) {
      var digit = 0;
      while (data != 0) {
        digit += 1;
        data >>>= 1;
      }
      return digit;
    };

    _this.getBCHTypeInfo = function(data) {
      var d = data << 10;
      while (getBCHDigit(d) - getBCHDigit(G15) >= 0) {
        d ^= (G15 << (getBCHDigit(d) - getBCHDigit(G15) ) );
      }
      return ( (data << 10) | d) ^ G15_MASK;
    };

    _this.getBCHTypeNumber = function(data) {
      var d = data << 12;
      while (getBCHDigit(d) - getBCHDigit(G18) >= 0) {
        d ^= (G18 << (getBCHDigit(d) - getBCHDigit(G18) ) );
      }
      return (data << 12) | d;
    };

    _this.getPatternPosition = function(typeNumber) {
      return PATTERN_POSITION_TABLE[typeNumber - 1];
    };

    _this.getMaskFunction = function(maskPattern) {

      switch (maskPattern) {

      case QRMaskPattern.PATTERN000 :
        return function(i, j) { return (i + j) % 2 == 0; };
      case QRMaskPattern.PATTERN001 :
        return function(i, j) { return i % 2 == 0; };
      case QRMaskPattern.PATTERN010 :
        return function(i, j) { return j % 3 == 0; };
      case QRMaskPattern.PATTERN011 :
        return function(i, j) { return (i + j) % 3 == 0; };
      case QRMaskPattern.PATTERN100 :
        return function(i, j) { return (Math.floor(i / 2) + Math.floor(j / 3) ) % 2 == 0; };
      case QRMaskPattern.PATTERN101 :
        return function(i, j) { return (i * j) % 2 + (i * j) % 3 == 0; };
      case QRMaskPattern.PATTERN110 :
        return function(i, j) { return ( (i * j) % 2 + (i * j) % 3) % 2 == 0; };
      case QRMaskPattern.PATTERN111 :
        return function(i, j) { return ( (i * j) % 3 + (i + j) % 2) % 2 == 0; };

      default :
        throw 'bad maskPattern:' + maskPattern;
      }
    };

    _this.getErrorCorrectPolynomial = function(errorCorrectLength) {
      var a = qrPolynomial([1], 0);
      for (var i = 0; i < errorCorrectLength; i += 1) {
        a = a.multiply(qrPolynomial([1, QRMath.gexp(i)], 0) );
      }
      return a;
    };

    _this.getLengthInBits = function(mode, type) {

      if (1 <= type && type < 10) {

        // 1 - 9

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 10;
        case QRMode.MODE_ALPHA_NUM : return 9;
        case QRMode.MODE_8BIT_BYTE : return 8;
        case QRMode.MODE_KANJI     : return 8;
        default :
          throw 'mode:' + mode;
        }

      } else if (type < 27) {

        // 10 - 26

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 12;
        case QRMode.MODE_ALPHA_NUM : return 11;
        case QRMode.MODE_8BIT_BYTE : return 16;
        case QRMode.MODE_KANJI     : return 10;
        default :
          throw 'mode:' + mode;
        }

      } else if (type < 41) {

        // 27 - 40

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 14;
        case QRMode.MODE_ALPHA_NUM : return 13;
        case QRMode.MODE_8BIT_BYTE : return 16;
        case QRMode.MODE_KANJI     : return 12;
        default :
          throw 'mode:' + mode;
        }

      } else {
        throw 'type:' + type;
      }
    };

    _this.getLostPoint = function(qrcode) {

      var moduleCount = qrcode.getModuleCount();

      var lostPoint = 0;

      // LEVEL1

      for (var row = 0; row < moduleCount; row += 1) {
        for (var col = 0; col < moduleCount; col += 1) {

          var sameCount = 0;
          var dark = qrcode.isDark(row, col);

          for (var r = -1; r <= 1; r += 1) {

            if (row + r < 0 || moduleCount <= row + r) {
              continue;
            }

            for (var c = -1; c <= 1; c += 1) {

              if (col + c < 0 || moduleCount <= col + c) {
                continue;
              }

              if (r == 0 && c == 0) {
                continue;
              }

              if (dark == qrcode.isDark(row + r, col + c) ) {
                sameCount += 1;
              }
            }
          }

          if (sameCount > 5) {
            lostPoint += (3 + sameCount - 5);
          }
        }
      };

      // LEVEL2

      for (var row = 0; row < moduleCount - 1; row += 1) {
        for (var col = 0; col < moduleCount - 1; col += 1) {
          var count = 0;
          if (qrcode.isDark(row, col) ) count += 1;
          if (qrcode.isDark(row + 1, col) ) count += 1;
          if (qrcode.isDark(row, col + 1) ) count += 1;
          if (qrcode.isDark(row + 1, col + 1) ) count += 1;
          if (count == 0 || count == 4) {
            lostPoint += 3;
          }
        }
      }

      // LEVEL3

      for (var row = 0; row < moduleCount; row += 1) {
        for (var col = 0; col < moduleCount - 6; col += 1) {
          if (qrcode.isDark(row, col)
              && !qrcode.isDark(row, col + 1)
              &&  qrcode.isDark(row, col + 2)
              &&  qrcode.isDark(row, col + 3)
              &&  qrcode.isDark(row, col + 4)
              && !qrcode.isDark(row, col + 5)
              &&  qrcode.isDark(row, col + 6) ) {
            lostPoint += 40;
          }
        }
      }

      for (var col = 0; col < moduleCount; col += 1) {
        for (var row = 0; row < moduleCount - 6; row += 1) {
          if (qrcode.isDark(row, col)
              && !qrcode.isDark(row + 1, col)
              &&  qrcode.isDark(row + 2, col)
              &&  qrcode.isDark(row + 3, col)
              &&  qrcode.isDark(row + 4, col)
              && !qrcode.isDark(row + 5, col)
              &&  qrcode.isDark(row + 6, col) ) {
            lostPoint += 40;
          }
        }
      }

      // LEVEL4

      var darkCount = 0;

      for (var col = 0; col < moduleCount; col += 1) {
        for (var row = 0; row < moduleCount; row += 1) {
          if (qrcode.isDark(row, col) ) {
            darkCount += 1;
          }
        }
      }

      var ratio = Math.abs(100 * darkCount / moduleCount / moduleCount - 50) / 5;
      lostPoint += ratio * 10;

      return lostPoint;
    };

    return _this;
  }();

  //---------------------------------------------------------------------
  // QRMath
  //---------------------------------------------------------------------

  var QRMath = function() {

    var EXP_TABLE = new Array(256);
    var LOG_TABLE = new Array(256);

    // initialize tables
    for (var i = 0; i < 8; i += 1) {
      EXP_TABLE[i] = 1 << i;
    }
    for (var i = 8; i < 256; i += 1) {
      EXP_TABLE[i] = EXP_TABLE[i - 4]
        ^ EXP_TABLE[i - 5]
        ^ EXP_TABLE[i - 6]
        ^ EXP_TABLE[i - 8];
    }
    for (var i = 0; i < 255; i += 1) {
      LOG_TABLE[EXP_TABLE[i] ] = i;
    }

    var _this = {};

    _this.glog = function(n) {

      if (n < 1) {
        throw 'glog(' + n + ')';
      }

      return LOG_TABLE[n];
    };

    _this.gexp = function(n) {

      while (n < 0) {
        n += 255;
      }

      while (n >= 256) {
        n -= 255;
      }

      return EXP_TABLE[n];
    };

    return _this;
  }();

  //---------------------------------------------------------------------
  // qrPolynomial
  //---------------------------------------------------------------------

  function qrPolynomial(num, shift) {

    if (typeof num.length == 'undefined') {
      throw num.length + '/' + shift;
    }

    var _num = function() {
      var offset = 0;
      while (offset < num.length && num[offset] == 0) {
        offset += 1;
      }
      var _num = new Array(num.length - offset + shift);
      for (var i = 0; i < num.length - offset; i += 1) {
        _num[i] = num[i + offset];
      }
      return _num;
    }();

    var _this = {};

    _this.getAt = function(index) {
      return _num[index];
    };

    _this.getLength = function() {
      return _num.length;
    };

    _this.multiply = function(e) {

      var num = new Array(_this.getLength() + e.getLength() - 1);

      for (var i = 0; i < _this.getLength(); i += 1) {
        for (var j = 0; j < e.getLength(); j += 1) {
          num[i + j] ^= QRMath.gexp(QRMath.glog(_this.getAt(i) ) + QRMath.glog(e.getAt(j) ) );
        }
      }

      return qrPolynomial(num, 0);
    };

    _this.mod = function(e) {

      if (_this.getLength() - e.getLength() < 0) {
        return _this;
      }

      var ratio = QRMath.glog(_this.getAt(0) ) - QRMath.glog(e.getAt(0) );

      var num = new Array(_this.getLength() );
      for (var i = 0; i < _this.getLength(); i += 1) {
        num[i] = _this.getAt(i);
      }

      for (var i = 0; i < e.getLength(); i += 1) {
        num[i] ^= QRMath.gexp(QRMath.glog(e.getAt(i) ) + ratio);
      }

      // recursive call
      return qrPolynomial(num, 0).mod(e);
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // QRRSBlock
  //---------------------------------------------------------------------

  var QRRSBlock = function() {

    var RS_BLOCK_TABLE = [

      // L
      // M
      // Q
      // H

      // 1
      [1, 26, 19],
      [1, 26, 16],
      [1, 26, 13],
      [1, 26, 9],

      // 2
      [1, 44, 34],
      [1, 44, 28],
      [1, 44, 22],
      [1, 44, 16],

      // 3
      [1, 70, 55],
      [1, 70, 44],
      [2, 35, 17],
      [2, 35, 13],

      // 4
      [1, 100, 80],
      [2, 50, 32],
      [2, 50, 24],
      [4, 25, 9],

      // 5
      [1, 134, 108],
      [2, 67, 43],
      [2, 33, 15, 2, 34, 16],
      [2, 33, 11, 2, 34, 12],

      // 6
      [2, 86, 68],
      [4, 43, 27],
      [4, 43, 19],
      [4, 43, 15],

      // 7
      [2, 98, 78],
      [4, 49, 31],
      [2, 32, 14, 4, 33, 15],
      [4, 39, 13, 1, 40, 14],

      // 8
      [2, 121, 97],
      [2, 60, 38, 2, 61, 39],
      [4, 40, 18, 2, 41, 19],
      [4, 40, 14, 2, 41, 15],

      // 9
      [2, 146, 116],
      [3, 58, 36, 2, 59, 37],
      [4, 36, 16, 4, 37, 17],
      [4, 36, 12, 4, 37, 13],

      // 10
      [2, 86, 68, 2, 87, 69],
      [4, 69, 43, 1, 70, 44],
      [6, 43, 19, 2, 44, 20],
      [6, 43, 15, 2, 44, 16],

      // 11
      [4, 101, 81],
      [1, 80, 50, 4, 81, 51],
      [4, 50, 22, 4, 51, 23],
      [3, 36, 12, 8, 37, 13],

      // 12
      [2, 116, 92, 2, 117, 93],
      [6, 58, 36, 2, 59, 37],
      [4, 46, 20, 6, 47, 21],
      [7, 42, 14, 4, 43, 15],

      // 13
      [4, 133, 107],
      [8, 59, 37, 1, 60, 38],
      [8, 44, 20, 4, 45, 21],
      [12, 33, 11, 4, 34, 12],

      // 14
      [3, 145, 115, 1, 146, 116],
      [4, 64, 40, 5, 65, 41],
      [11, 36, 16, 5, 37, 17],
      [11, 36, 12, 5, 37, 13],

      // 15
      [5, 109, 87, 1, 110, 88],
      [5, 65, 41, 5, 66, 42],
      [5, 54, 24, 7, 55, 25],
      [11, 36, 12, 7, 37, 13],

      // 16
      [5, 122, 98, 1, 123, 99],
      [7, 73, 45, 3, 74, 46],
      [15, 43, 19, 2, 44, 20],
      [3, 45, 15, 13, 46, 16],

      // 17
      [1, 135, 107, 5, 136, 108],
      [10, 74, 46, 1, 75, 47],
      [1, 50, 22, 15, 51, 23],
      [2, 42, 14, 17, 43, 15],

      // 18
      [5, 150, 120, 1, 151, 121],
      [9, 69, 43, 4, 70, 44],
      [17, 50, 22, 1, 51, 23],
      [2, 42, 14, 19, 43, 15],

      // 19
      [3, 141, 113, 4, 142, 114],
      [3, 70, 44, 11, 71, 45],
      [17, 47, 21, 4, 48, 22],
      [9, 39, 13, 16, 40, 14],

      // 20
      [3, 135, 107, 5, 136, 108],
      [3, 67, 41, 13, 68, 42],
      [15, 54, 24, 5, 55, 25],
      [15, 43, 15, 10, 44, 16],

      // 21
      [4, 144, 116, 4, 145, 117],
      [17, 68, 42],
      [17, 50, 22, 6, 51, 23],
      [19, 46, 16, 6, 47, 17],

      // 22
      [2, 139, 111, 7, 140, 112],
      [17, 74, 46],
      [7, 54, 24, 16, 55, 25],
      [34, 37, 13],

      // 23
      [4, 151, 121, 5, 152, 122],
      [4, 75, 47, 14, 76, 48],
      [11, 54, 24, 14, 55, 25],
      [16, 45, 15, 14, 46, 16],

      // 24
      [6, 147, 117, 4, 148, 118],
      [6, 73, 45, 14, 74, 46],
      [11, 54, 24, 16, 55, 25],
      [30, 46, 16, 2, 47, 17],

      // 25
      [8, 132, 106, 4, 133, 107],
      [8, 75, 47, 13, 76, 48],
      [7, 54, 24, 22, 55, 25],
      [22, 45, 15, 13, 46, 16],

      // 26
      [10, 142, 114, 2, 143, 115],
      [19, 74, 46, 4, 75, 47],
      [28, 50, 22, 6, 51, 23],
      [33, 46, 16, 4, 47, 17],

      // 27
      [8, 152, 122, 4, 153, 123],
      [22, 73, 45, 3, 74, 46],
      [8, 53, 23, 26, 54, 24],
      [12, 45, 15, 28, 46, 16],

      // 28
      [3, 147, 117, 10, 148, 118],
      [3, 73, 45, 23, 74, 46],
      [4, 54, 24, 31, 55, 25],
      [11, 45, 15, 31, 46, 16],

      // 29
      [7, 146, 116, 7, 147, 117],
      [21, 73, 45, 7, 74, 46],
      [1, 53, 23, 37, 54, 24],
      [19, 45, 15, 26, 46, 16],

      // 30
      [5, 145, 115, 10, 146, 116],
      [19, 75, 47, 10, 76, 48],
      [15, 54, 24, 25, 55, 25],
      [23, 45, 15, 25, 46, 16],

      // 31
      [13, 145, 115, 3, 146, 116],
      [2, 74, 46, 29, 75, 47],
      [42, 54, 24, 1, 55, 25],
      [23, 45, 15, 28, 46, 16],

      // 32
      [17, 145, 115],
      [10, 74, 46, 23, 75, 47],
      [10, 54, 24, 35, 55, 25],
      [19, 45, 15, 35, 46, 16],

      // 33
      [17, 145, 115, 1, 146, 116],
      [14, 74, 46, 21, 75, 47],
      [29, 54, 24, 19, 55, 25],
      [11, 45, 15, 46, 46, 16],

      // 34
      [13, 145, 115, 6, 146, 116],
      [14, 74, 46, 23, 75, 47],
      [44, 54, 24, 7, 55, 25],
      [59, 46, 16, 1, 47, 17],

      // 35
      [12, 151, 121, 7, 152, 122],
      [12, 75, 47, 26, 76, 48],
      [39, 54, 24, 14, 55, 25],
      [22, 45, 15, 41, 46, 16],

      // 36
      [6, 151, 121, 14, 152, 122],
      [6, 75, 47, 34, 76, 48],
      [46, 54, 24, 10, 55, 25],
      [2, 45, 15, 64, 46, 16],

      // 37
      [17, 152, 122, 4, 153, 123],
      [29, 74, 46, 14, 75, 47],
      [49, 54, 24, 10, 55, 25],
      [24, 45, 15, 46, 46, 16],

      // 38
      [4, 152, 122, 18, 153, 123],
      [13, 74, 46, 32, 75, 47],
      [48, 54, 24, 14, 55, 25],
      [42, 45, 15, 32, 46, 16],

      // 39
      [20, 147, 117, 4, 148, 118],
      [40, 75, 47, 7, 76, 48],
      [43, 54, 24, 22, 55, 25],
      [10, 45, 15, 67, 46, 16],

      // 40
      [19, 148, 118, 6, 149, 119],
      [18, 75, 47, 31, 76, 48],
      [34, 54, 24, 34, 55, 25],
      [20, 45, 15, 61, 46, 16]
    ];

    var qrRSBlock = function(totalCount, dataCount) {
      var _this = {};
      _this.totalCount = totalCount;
      _this.dataCount = dataCount;
      return _this;
    };

    var _this = {};

    var getRsBlockTable = function(typeNumber, errorCorrectionLevel) {

      switch(errorCorrectionLevel) {
      case QRErrorCorrectionLevel.L :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 0];
      case QRErrorCorrectionLevel.M :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 1];
      case QRErrorCorrectionLevel.Q :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 2];
      case QRErrorCorrectionLevel.H :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 3];
      default :
        return undefined;
      }
    };

    _this.getRSBlocks = function(typeNumber, errorCorrectionLevel) {

      var rsBlock = getRsBlockTable(typeNumber, errorCorrectionLevel);

      if (typeof rsBlock == 'undefined') {
        throw 'bad rs block @ typeNumber:' + typeNumber +
            '/errorCorrectionLevel:' + errorCorrectionLevel;
      }

      var length = rsBlock.length / 3;

      var list = [];

      for (var i = 0; i < length; i += 1) {

        var count = rsBlock[i * 3 + 0];
        var totalCount = rsBlock[i * 3 + 1];
        var dataCount = rsBlock[i * 3 + 2];

        for (var j = 0; j < count; j += 1) {
          list.push(qrRSBlock(totalCount, dataCount) );
        }
      }

      return list;
    };

    return _this;
  }();

  //---------------------------------------------------------------------
  // qrBitBuffer
  //---------------------------------------------------------------------

  var qrBitBuffer = function() {

    var _buffer = [];
    var _length = 0;

    var _this = {};

    _this.getBuffer = function() {
      return _buffer;
    };

    _this.getAt = function(index) {
      var bufIndex = Math.floor(index / 8);
      return ( (_buffer[bufIndex] >>> (7 - index % 8) ) & 1) == 1;
    };

    _this.put = function(num, length) {
      for (var i = 0; i < length; i += 1) {
        _this.putBit( ( (num >>> (length - i - 1) ) & 1) == 1);
      }
    };

    _this.getLengthInBits = function() {
      return _length;
    };

    _this.putBit = function(bit) {

      var bufIndex = Math.floor(_length / 8);
      if (_buffer.length <= bufIndex) {
        _buffer.push(0);
      }

      if (bit) {
        _buffer[bufIndex] |= (0x80 >>> (_length % 8) );
      }

      _length += 1;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qrNumber
  //---------------------------------------------------------------------

  var qrNumber = function(data) {

    var _mode = QRMode.MODE_NUMBER;
    var _data = data;

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return _data.length;
    };

    _this.write = function(buffer) {

      var data = _data;

      var i = 0;

      while (i + 2 < data.length) {
        buffer.put(strToNum(data.substring(i, i + 3) ), 10);
        i += 3;
      }

      if (i < data.length) {
        if (data.length - i == 1) {
          buffer.put(strToNum(data.substring(i, i + 1) ), 4);
        } else if (data.length - i == 2) {
          buffer.put(strToNum(data.substring(i, i + 2) ), 7);
        }
      }
    };

    var strToNum = function(s) {
      var num = 0;
      for (var i = 0; i < s.length; i += 1) {
        num = num * 10 + chatToNum(s.charAt(i) );
      }
      return num;
    };

    var chatToNum = function(c) {
      if ('0' <= c && c <= '9') {
        return c.charCodeAt(0) - '0'.charCodeAt(0);
      }
      throw 'illegal char :' + c;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qrAlphaNum
  //---------------------------------------------------------------------

  var qrAlphaNum = function(data) {

    var _mode = QRMode.MODE_ALPHA_NUM;
    var _data = data;

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return _data.length;
    };

    _this.write = function(buffer) {

      var s = _data;

      var i = 0;

      while (i + 1 < s.length) {
        buffer.put(
          getCode(s.charAt(i) ) * 45 +
          getCode(s.charAt(i + 1) ), 11);
        i += 2;
      }

      if (i < s.length) {
        buffer.put(getCode(s.charAt(i) ), 6);
      }
    };

    var getCode = function(c) {

      if ('0' <= c && c <= '9') {
        return c.charCodeAt(0) - '0'.charCodeAt(0);
      } else if ('A' <= c && c <= 'Z') {
        return c.charCodeAt(0) - 'A'.charCodeAt(0) + 10;
      } else {
        switch (c) {
        case ' ' : return 36;
        case '$' : return 37;
        case '%' : return 38;
        case '*' : return 39;
        case '+' : return 40;
        case '-' : return 41;
        case '.' : return 42;
        case '/' : return 43;
        case ':' : return 44;
        default :
          throw 'illegal char :' + c;
        }
      }
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qr8BitByte
  //---------------------------------------------------------------------

  var qr8BitByte = function(data) {

    var _mode = QRMode.MODE_8BIT_BYTE;
    var _data = data;
    var _bytes = qrcode.stringToBytes(data);

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return _bytes.length;
    };

    _this.write = function(buffer) {
      for (var i = 0; i < _bytes.length; i += 1) {
        buffer.put(_bytes[i], 8);
      }
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qrKanji
  //---------------------------------------------------------------------

  var qrKanji = function(data) {

    var _mode = QRMode.MODE_KANJI;
    var _data = data;

    var stringToBytes = qrcode.stringToBytesFuncs['SJIS'];
    if (!stringToBytes) {
      throw 'sjis not supported.';
    }
    !function(c, code) {
      // self test for sjis support.
      var test = stringToBytes(c);
      if (test.length != 2 || ( (test[0] << 8) | test[1]) != code) {
        throw 'sjis not supported.';
      }
    }('\\u53cb', 0x9746);

    var _bytes = stringToBytes(data);

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return ~~(_bytes.length / 2);
    };

    _this.write = function(buffer) {

      var data = _bytes;

      var i = 0;

      while (i + 1 < data.length) {

        var c = ( (0xff & data[i]) << 8) | (0xff & data[i + 1]);

        if (0x8140 <= c && c <= 0x9FFC) {
          c -= 0x8140;
        } else if (0xE040 <= c && c <= 0xEBBF) {
          c -= 0xC140;
        } else {
          throw 'illegal char at ' + (i + 1) + '/' + c;
        }

        c = ( (c >>> 8) & 0xff) * 0xC0 + (c & 0xff);

        buffer.put(c, 13);

        i += 2;
      }

      if (i < data.length) {
        throw 'illegal char at ' + (i + 1);
      }
    };

    return _this;
  };

  //=====================================================================
  // GIF Support etc.
  //

  //---------------------------------------------------------------------
  // byteArrayOutputStream
  //---------------------------------------------------------------------

  var byteArrayOutputStream = function() {

    var _bytes = [];

    var _this = {};

    _this.writeByte = function(b) {
      _bytes.push(b & 0xff);
    };

    _this.writeShort = function(i) {
      _this.writeByte(i);
      _this.writeByte(i >>> 8);
    };

    _this.writeBytes = function(b, off, len) {
      off = off || 0;
      len = len || b.length;
      for (var i = 0; i < len; i += 1) {
        _this.writeByte(b[i + off]);
      }
    };

    _this.writeString = function(s) {
      for (var i = 0; i < s.length; i += 1) {
        _this.writeByte(s.charCodeAt(i) );
      }
    };

    _this.toByteArray = function() {
      return _bytes;
    };

    _this.toString = function() {
      var s = '';
      s += '[';
      for (var i = 0; i < _bytes.length; i += 1) {
        if (i > 0) {
          s += ',';
        }
        s += _bytes[i];
      }
      s += ']';
      return s;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // base64EncodeOutputStream
  //---------------------------------------------------------------------

  var base64EncodeOutputStream = function() {

    var _buffer = 0;
    var _buflen = 0;
    var _length = 0;
    var _base64 = '';

    var _this = {};

    var writeEncoded = function(b) {
      _base64 += String.fromCharCode(encode(b & 0x3f) );
    };

    var encode = function(n) {
      if (n < 0) {
        // error.
      } else if (n < 26) {
        return 0x41 + n;
      } else if (n < 52) {
        return 0x61 + (n - 26);
      } else if (n < 62) {
        return 0x30 + (n - 52);
      } else if (n == 62) {
        return 0x2b;
      } else if (n == 63) {
        return 0x2f;
      }
      throw 'n:' + n;
    };

    _this.writeByte = function(n) {

      _buffer = (_buffer << 8) | (n & 0xff);
      _buflen += 8;
      _length += 1;

      while (_buflen >= 6) {
        writeEncoded(_buffer >>> (_buflen - 6) );
        _buflen -= 6;
      }
    };

    _this.flush = function() {

      if (_buflen > 0) {
        writeEncoded(_buffer << (6 - _buflen) );
        _buffer = 0;
        _buflen = 0;
      }

      if (_length % 3 != 0) {
        // padding
        var padlen = 3 - _length % 3;
        for (var i = 0; i < padlen; i += 1) {
          _base64 += '=';
        }
      }
    };

    _this.toString = function() {
      return _base64;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // base64DecodeInputStream
  //---------------------------------------------------------------------

  var base64DecodeInputStream = function(str) {

    var _str = str;
    var _pos = 0;
    var _buffer = 0;
    var _buflen = 0;

    var _this = {};

    _this.read = function() {

      while (_buflen < 8) {

        if (_pos >= _str.length) {
          if (_buflen == 0) {
            return -1;
          }
          throw 'unexpected end of file./' + _buflen;
        }

        var c = _str.charAt(_pos);
        _pos += 1;

        if (c == '=') {
          _buflen = 0;
          return -1;
        } else if (c.match(/^\\s$/) ) {
          // ignore if whitespace.
          continue;
        }

        _buffer = (_buffer << 6) | decode(c.charCodeAt(0) );
        _buflen += 6;
      }

      var n = (_buffer >>> (_buflen - 8) ) & 0xff;
      _buflen -= 8;
      return n;
    };

    var decode = function(c) {
      if (0x41 <= c && c <= 0x5a) {
        return c - 0x41;
      } else if (0x61 <= c && c <= 0x7a) {
        return c - 0x61 + 26;
      } else if (0x30 <= c && c <= 0x39) {
        return c - 0x30 + 52;
      } else if (c == 0x2b) {
        return 62;
      } else if (c == 0x2f) {
        return 63;
      } else {
        throw 'c:' + c;
      }
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // gifImage (B/W)
  //---------------------------------------------------------------------

  var gifImage = function(width, height) {

    var _width = width;
    var _height = height;
    var _data = new Array(width * height);

    var _this = {};

    _this.setPixel = function(x, y, pixel) {
      _data[y * _width + x] = pixel;
    };

    _this.write = function(out) {

      //---------------------------------
      // GIF Signature

      out.writeString('GIF87a');

      //---------------------------------
      // Screen Descriptor

      out.writeShort(_width);
      out.writeShort(_height);

      out.writeByte(0x80); // 2bit
      out.writeByte(0);
      out.writeByte(0);

      //---------------------------------
      // Global Color Map

      // black
      out.writeByte(0x00);
      out.writeByte(0x00);
      out.writeByte(0x00);

      // white
      out.writeByte(0xff);
      out.writeByte(0xff);
      out.writeByte(0xff);

      //---------------------------------
      // Image Descriptor

      out.writeString(',');
      out.writeShort(0);
      out.writeShort(0);
      out.writeShort(_width);
      out.writeShort(_height);
      out.writeByte(0);

      //---------------------------------
      // Local Color Map

      //---------------------------------
      // Raster Data

      var lzwMinCodeSize = 2;
      var raster = getLZWRaster(lzwMinCodeSize);

      out.writeByte(lzwMinCodeSize);

      var offset = 0;

      while (raster.length - offset > 255) {
        out.writeByte(255);
        out.writeBytes(raster, offset, 255);
        offset += 255;
      }

      out.writeByte(raster.length - offset);
      out.writeBytes(raster, offset, raster.length - offset);
      out.writeByte(0x00);

      //---------------------------------
      // GIF Terminator
      out.writeString(';');
    };

    var bitOutputStream = function(out) {

      var _out = out;
      var _bitLength = 0;
      var _bitBuffer = 0;

      var _this = {};

      _this.write = function(data, length) {

        if ( (data >>> length) != 0) {
          throw 'length over';
        }

        while (_bitLength + length >= 8) {
          _out.writeByte(0xff & ( (data << _bitLength) | _bitBuffer) );
          length -= (8 - _bitLength);
          data >>>= (8 - _bitLength);
          _bitBuffer = 0;
          _bitLength = 0;
        }

        _bitBuffer = (data << _bitLength) | _bitBuffer;
        _bitLength = _bitLength + length;
      };

      _this.flush = function() {
        if (_bitLength > 0) {
          _out.writeByte(_bitBuffer);
        }
      };

      return _this;
    };

    var getLZWRaster = function(lzwMinCodeSize) {

      var clearCode = 1 << lzwMinCodeSize;
      var endCode = (1 << lzwMinCodeSize) + 1;
      var bitLength = lzwMinCodeSize + 1;

      // Setup LZWTable
      var table = lzwTable();

      for (var i = 0; i < clearCode; i += 1) {
        table.add(String.fromCharCode(i) );
      }
      table.add(String.fromCharCode(clearCode) );
      table.add(String.fromCharCode(endCode) );

      var byteOut = byteArrayOutputStream();
      var bitOut = bitOutputStream(byteOut);

      // clear code
      bitOut.write(clearCode, bitLength);

      var dataIndex = 0;

      var s = String.fromCharCode(_data[dataIndex]);
      dataIndex += 1;

      while (dataIndex < _data.length) {

        var c = String.fromCharCode(_data[dataIndex]);
        dataIndex += 1;

        if (table.contains(s + c) ) {

          s = s + c;

        } else {

          bitOut.write(table.indexOf(s), bitLength);

          if (table.size() < 0xfff) {

            if (table.size() == (1 << bitLength) ) {
              bitLength += 1;
            }

            table.add(s + c);
          }

          s = c;
        }
      }

      bitOut.write(table.indexOf(s), bitLength);

      // end code
      bitOut.write(endCode, bitLength);

      bitOut.flush();

      return byteOut.toByteArray();
    };

    var lzwTable = function() {

      var _map = {};
      var _size = 0;

      var _this = {};

      _this.add = function(key) {
        if (_this.contains(key) ) {
          throw 'dup key:' + key;
        }
        _map[key] = _size;
        _size += 1;
      };

      _this.size = function() {
        return _size;
      };

      _this.indexOf = function(key) {
        return _map[key];
      };

      _this.contains = function(key) {
        return typeof _map[key] != 'undefined';
      };

      return _this;
    };

    return _this;
  };

  var createDataURL = function(width, height, getPixel) {
    var gif = gifImage(width, height);
    for (var y = 0; y < height; y += 1) {
      for (var x = 0; x < width; x += 1) {
        gif.setPixel(x, y, getPixel(x, y) );
      }
    }

    var b = byteArrayOutputStream();
    gif.write(b);

    var base64 = base64EncodeOutputStream();
    var bytes = b.toByteArray();
    for (var i = 0; i < bytes.length; i += 1) {
      base64.writeByte(bytes[i]);
    }
    base64.flush();

    return 'data:image/gif;base64,' + base64;
  };

  //---------------------------------------------------------------------
  // returns qrcode function.

  return qrcode;
}();

// multibyte support
!function() {

  qrcode.stringToBytesFuncs['UTF-8'] = function(s) {
    // http://stackoverflow.com/questions/18729405/how-to-convert-utf8-string-to-byte-array
    function toUTF8Array(str) {
      var utf8 = [];
      for (var i=0; i < str.length; i++) {
        var charcode = str.charCodeAt(i);
        if (charcode < 0x80) utf8.push(charcode);
        else if (charcode < 0x800) {
          utf8.push(0xc0 | (charcode >> 6),
              0x80 | (charcode & 0x3f));
        }
        else if (charcode < 0xd800 || charcode >= 0xe000) {
          utf8.push(0xe0 | (charcode >> 12),
              0x80 | ((charcode>>6) & 0x3f),
              0x80 | (charcode & 0x3f));
        }
        // surrogate pair
        else {
          i++;
          // UTF-16 encodes 0x10000-0x10FFFF by
          // subtracting 0x10000 and splitting the
          // 20 bits of 0x0-0xFFFFF into two halves
          charcode = 0x10000 + (((charcode & 0x3ff)<<10)
            | (str.charCodeAt(i) & 0x3ff));
          utf8.push(0xf0 | (charcode >>18),
              0x80 | ((charcode>>12) & 0x3f),
              0x80 | ((charcode>>6) & 0x3f),
              0x80 | (charcode & 0x3f));
        }
      }
      return utf8;
    }
    return toUTF8Array(s);
  };

}();

(function (factory) {
  if (typeof define === 'function' && define.amd) {
      define([], factory);
  } else if (typeof exports === 'object') {
      module.exports = factory();
  }
}(function () {
    return qrcode;
}));

//---------------------------------------------------------------------
//
// QR Code Generator for JavaScript UTF8 Support (optional)
//
// Copyright (c) 2011 Kazuhiko Arase
//
// URL: http://www.d-project.com/
//
// Licensed under the MIT license:
//  http://www.opensource.org/licenses/mit-license.php
//
// The word 'QR Code' is registered trademark of
// DENSO WAVE INCORPORATED
//  http://www.denso-wave.com/qrcode/faqpatent-e.html
//
//---------------------------------------------------------------------

!function(qrcode) {

  //---------------------------------------------------------------------
  // overwrite qrcode.stringToBytes
  //---------------------------------------------------------------------

  qrcode.stringToBytes = qrcode.stringToBytesFuncs['UTF-8'];

}(qrcode);

function drawQR(text){
  var qr=qrcode(0,'M');qr.addData(text);qr.make();
  var n=qr.getModuleCount(),quiet=4,scale=Math.max(4,Math.floor(560/(n+quiet*2)));
  var size=(n+quiet*2)*scale;
  var c=document.createElement('canvas');c.width=size;c.height=size;
  var ctx=c.getContext('2d');
  ctx.fillStyle='#ffffff';ctx.fillRect(0,0,size,size);
  ctx.fillStyle='#000000';
  for(var y=0;y<n;y++)for(var x=0;x<n;x++)
    if(qr.isDark(y,x))ctx.fillRect((x+quiet)*scale,(y+quiet)*scale,scale,scale);
  return c.toDataURL('image/png');
}
const $=id=>document.getElementById(id);
$('file').addEventListener('change',()=>{const f=$('file').files[0];if(!f)return;
$('preview').src=URL.createObjectURL(f);$('preview').style.display='block';});
async function compress(file){
  try{
    const bmp=await createImageBitmap(file);
    const scale=Math.min(1,1280/Math.max(bmp.width,bmp.height));
    if(scale>=1&&file.size<=1500000&&/image\\/(jpeg|png|webp|gif)/.test(file.type))return file;
    const c=document.createElement('canvas');
    c.width=Math.round(bmp.width*scale);c.height=Math.round(bmp.height*scale);
    c.getContext('2d').drawImage(bmp,0,0,c.width,c.height);
    return await new Promise(r=>c.toBlob(r,'image/jpeg',0.82));
  }catch(e){return file;}
}
$('go').addEventListener('click',async()=>{
  const f=$('file').files[0],msg=$('msg'),box=$('result');
  box.style.display='none';
  if(!f){msg.textContent='先选图片';return;}
  if(!$('key').value){msg.textContent='填上传口令';return;}
  msg.textContent='上传中…';
  try{
    const img=await compress(f);
    const fd=new FormData();fd.append('image',img,'image.jpg');fd.append('text',$('text').value.trim());
    const res=await fetch('/api/cards',{method:'POST',headers:{'X-Upload-Key':$('key').value},body:fd});
    const data=await res.json().catch(()=>({}));
    if(!res.ok)throw new Error(data.error||('上传失败 '+res.status));
    msg.textContent='成功！微信扫下面二维码，就是你的图片＋文字。长按二维码可保存。';
    box.innerHTML='<img id="qr" alt="二维码" src="'+drawQR(data.url)+'"><br>卡片链接：<br><a href="'+data.url+'">'+data.url+'</a>';
    box.style.display='block';
    box.scrollIntoView({behavior:'smooth',block:'center'});
  }catch(e){msg.textContent=e.message||'上传失败，检查网络再试';}
});
</script></body></html>`;
  return new Response(html, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-robots-tag": "noindex, nofollow",
    },
  });
}

export default async (request) => {
    const env = process.env;
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "OPTIONS" && (path === "/api/cards" || path === "/api/kami" || path === "/api/device")) {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }
    if (request.method === "GET" && path === "/" || path === "/upload") return uploadPage();
    if (request.method === "GET" && path === "/health") return json({ ok: true, configured: configOk(env) });
    if (request.method === "POST" && path === "/api/cards") return handleUpload(request, env);
    if (request.method === "POST" && path === "/api/kami") return handleKami(request, env);
    if (request.method === "POST" && path === "/api/device") return handleDevice(request, env);
    if (request.method === "GET" && path === "/api/devices") return handleDevices(request, env);
    if (request.method === "POST" && path === "/api/redeem") return handleRedeem(request, env);
    if ((request.method === "GET" || request.method === "POST") && path === "/api/redeem/admin") return handleRedeemAdmin(request, env);
    if (request.method === "GET" && path === "/api/update") return handleUpdateInfo(request, env);
    if (request.method === "GET" && path === "/api/update/apk") return handleUpdateApk(request, env);
    if (request.method === "POST" && path === "/api/update/chunk") return handleUpdateChunk(request, env);
    if (request.method === "POST" && path === "/api/update/finalize") return handleUpdateFinalize(request, env);
    if (request.method === "GET" && path === "/api/announcement") return handleAnnouncementGet(request, env);
    if ((request.method === "POST" || request.method === "DELETE") && path === "/api/announcement") return handleAnnouncementSet(request, env);
    if (request.method === "GET" && path === "/api/device-cards") return handleDeviceCards(request, env);
    if (request.method === "GET" && path === "/api/flags") return handleFlagsGet(request, env);
    if (request.method === "POST" && path === "/api/flags") return handleFlagsSet(request, env);
    if (request.method === "GET" && path === "/api/admin/overview") return handleAdminOverview(request, env);
    if (request.method === "GET" && path === "/api/admin/images") return handleAdminImages(request, env);
    if (request.method === "GET" && path === "/api/admin/image") return handleAdminImage(request, env);
    if (request.method === "GET" && path === "/admin") return adminPage();

    const cardMatch = path.match(/^\/c\/([A-Za-z0-9_-]+)$/);
    if (request.method === "GET" && cardMatch && ID_RE.test(cardMatch[1])) {
      return handleCardPage(env, cardMatch[1]);
    }
    const imgMatch = path.match(/^\/img\/([A-Za-z0-9_-]+)$/);
    if (request.method === "GET" && imgMatch && ID_RE.test(imgMatch[1])) {
      return handleCardImage(env, imgMatch[1]);
    }
    return new Response("not found", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
};
export const config = { path: ["/", "/upload", "/health", "/api/cards", "/api/kami", "/api/device", "/api/devices", "/api/device-cards", "/api/update", "/api/update/apk", "/api/update/chunk", "/api/update/finalize", "/api/announcement", "/api/redeem", "/api/redeem/admin", "/api/flags", "/api/admin/overview", "/api/admin/images", "/api/admin/image", "/admin", "/c/*", "/img/*"] };
