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

const MAX_IMAGE_BYTES = 3 * 1024 * 1024; // 3 MiB after browser compression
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
      "access-control-allow-methods": "POST, OPTIONS",
      "access-control-allow-headers": "content-type, x-upload-key",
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
  return Boolean(env.GITHUB_OWNER && env.GITHUB_REPO && env.GITHUB_TOKEN && env.UPLOAD_KEY);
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
  const card = {
    text,
    mime: type.mime,
    imagePath,
    createdAt: new Date().toISOString(),
  };
  try {
    // Image first, card.json last: card.json is the "published" marker.
    await putGitHubFile(env, imagePath, bytes, `Add card image ${id}`);
    await putGitHubFile(
      env,
      `uploads/${id}/card.json`,
      new TextEncoder().encode(JSON.stringify(card)),
      `Add card ${id}`,
    );
  } catch {
    // Do not forward GitHub's response: it can contain account/repo details.
    return json({ error: "上传到仓库失败，稍后再试" }, 502, cors);
  }

  const cardUrl = `${new URL(request.url).origin}/c/${id}`;
  return json({ ok: true, id, url: cardUrl }, 201, cors);
}

async function readCard(env, id) {
  const res = await getGitHubRaw(env, `uploads/${id}/card.json`);
  if (!res) return null;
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
<meta name="robots" content="noindex,nofollow"><title>图片＋文字卡片</title>
<style>body{font-family:system-ui,sans-serif;margin:0;background:#eef6ff;color:#333;text-align:center;padding:32px 18px}
img{width:min(86vw,420px);border-radius:24px;box-shadow:0 8px 30px #0002}
p{font-size:22px;line-height:1.6;white-space:pre-wrap;word-break:break-word}</style></head>
<body><h1>图片＋文字卡片</h1><img alt="卡片图片" src="/img/${id}"><p>${text}</p></body></html>`;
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
  const res = await getGitHubRaw(env, card.imagePath);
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
#result{display:none;word-break:break-all;background:#eef6ff;border-radius:12px;padding:12px;line-height:1.7}</style></head>
<body><div class="card"><h1 style="text-align:center">文字＋图片卡片</h1>
<label>1. 选图片</label><span class="pick">点这里选图片<input id="file" type="file" accept="image/*"></span>
<img id="preview" alt="预览">
<label>2. 写文字</label><textarea id="text" rows="4" maxlength="500" placeholder="比如：生日快乐！"></textarea>
<label>3. 上传口令（你自己在 Cloudflare 里设的那个）</label>
<input id="key" type="password" autocomplete="current-password" placeholder="只填在这里，不要发给任何人">
<button id="go">上传并生成卡片链接</button><p id="msg"></p><div id="result"></div></div>
<script>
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
    msg.textContent='成功！这个链接扫开就是你的图片＋文字，不显示 GitHub 账号。';
    box.innerHTML='卡片链接：<br><a href="'+data.url+'">'+data.url+'</a>';
    box.style.display='block';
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "OPTIONS" && path === "/api/cards") {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }
    if (request.method === "GET" && path === "/") return uploadPage();
    if (request.method === "GET" && path === "/health") return json({ ok: true, configured: configOk(env) });
    if (request.method === "POST" && path === "/api/cards") return handleUpload(request, env);

    const cardMatch = path.match(/^\/c\/([A-Za-z0-9_-]+)$/);
    if (request.method === "GET" && cardMatch && ID_RE.test(cardMatch[1])) {
      return handleCardPage(env, cardMatch[1]);
    }
    const imgMatch = path.match(/^\/img\/([A-Za-z0-9_-]+)$/);
    if (request.method === "GET" && imgMatch && ID_RE.test(imgMatch[1])) {
      return handleCardImage(env, imgMatch[1]);
    }
    return new Response("not found", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
  },
};
