import { sha256 } from '../js/sha256.js';

const SOURCE_HOST = /\.(pages\.dev|workers\.dev)$/i;

async function checkOriginGuard(request, secret) {
  const host = (request.headers.get("host") || new URL(request.url).host).toLowerCase();
  if (!SOURCE_HOST.test(host)) return null;
  const ts = request.headers.get("x-nubia-ts") || "";
  const sig = (request.headers.get("x-nubia-sig") || "").toLowerCase();
  if (!ts || !sig) return "missing";
  if (Math.abs(Date.now() - Number(ts)) > 120000) return "stale";
  const url = new URL(request.url);
  const payload = request.method + "\n" + url.pathname + url.search + "\n" + ts;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload)));
  const hex = Array.from(mac).map((b) => b.toString(16).padStart(2, "0")).join("");
  return hex === sig ? null : "bad-sig";
}

export async function onRequest(context) {
  const { request, env, next } = context;

  // 源站直连防护：只接受经 nubia 转发并签名的请求
  if ((env.ORIGIN_ENFORCE ?? "1") !== "0") {
    const secret = env.ORIGIN_SECRET || "";
    if (!secret) {
      return new Response("origin guard misconfigured", { status: 503 });
    }
    const bad = await checkOriginGuard(request, secret);
    if (bad) {
      return new Response("forbidden", {
        status: 403,
        headers: { "x-origin-guard": bad, "cache-control": "no-store" },
      });
    }
  }

  const response = await next();
  const contentType = response.headers.get("content-type") || "";
  
  if (contentType.includes("text/html")) {
    let html = await response.text();
    
    // 处理普通密码
    const password = env.PASSWORD || "";
    let passwordHash = "";
    if (password) {
      passwordHash = await sha256(password);
    }
    html = html.replace('window.__ENV__.PASSWORD = "{{PASSWORD}}";', 
      `window.__ENV__.PASSWORD = "${passwordHash}";`);

    // 移除 ADMINPASSWORD 占位符
    html = html.replace('window.__ENV__.ADMINPASSWORD = "{{ADMINPASSWORD}}";',
      'window.__ENV__.ADMINPASSWORD = "";');
    
    return new Response(html, {
      headers: response.headers,
      status: response.status,
      statusText: response.statusText,
    });
  }
  
  return response;
}