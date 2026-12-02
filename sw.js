// Decrypts the site's files inside the browser. Every request for a file of the site (app/…)
// is answered with the encrypted copy in e/<name>.bin, opened with the keys that index.html saved after the password.
// Without those keys nothing is served: the visitor is sent to index.html, which asks for the password.
// (Same scheme as anthropeum-web, with its own names: «sfs-vault», «idi:».)
const PUBLIC = new Set(["", "index.html", "404.html", "sw.js", "vault.json", ".nojekyll",
  "icon.svg", "icon-app.svg", "favicon.ico", "favicon-16.png", "favicon-32.png", "apple-touch-icon.png", "icon-192.png", "icon-512.png", "manifest.webmanifest"]);
const TYPES = { html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", json: "application/json", txt: "text/plain; charset=utf-8",
  jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", svg: "image/svg+xml", webp: "image/webp", css: "text/css; charset=utf-8",
  woff2: "font/woff2", mp3: "audio/mpeg" };
const SCOPE = new URL(self.registration.scope).pathname;
let KEYS = null;

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("message", e => {
  if (e.data === "keys-changed") KEYS = null;
  if (e.data?.q === "check") { KEYS = null; e.waitUntil(getKeys().then(k => e.ports[0]?.postMessage(!!k), () => e.ports[0]?.postMessage(false))); }
});

function idb() {
  return new Promise((res, rej) => { const r = indexedDB.open("sfs-vault", 1); r.onupgradeneeded = () => r.result.createObjectStore("k"); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
const read = (db, key) => new Promise(res => { try { const q = db.transaction("k").objectStore("k").get(key); q.onsuccess = () => res(q.result || null); q.onerror = () => res(null); } catch { res(null); } });
async function getKeys() {
  if (KEYS) return KEYS;
  const db = await idb();
  try {
    const k = await read(db, "keys");
    let usable = false;
    if (k?.enc && k?.mac) try { await crypto.subtle.sign("HMAC", k.mac, new Uint8Array(1)); usable = true; } catch {}
    if (usable) KEYS = k;
    else {
      // Safari can't read saved CryptoKeys inside a service worker: index.html then also leaves the raw keys here
      const raw = await read(db, "raw");
      if (raw?.length === 64) KEYS = {
        enc: await crypto.subtle.importKey("raw", raw.slice(0, 32), "AES-GCM", false, ["decrypt"]),
        mac: await crypto.subtle.importKey("raw", raw.slice(32, 64), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
      };
    }
  } finally { db.close(); }
  return KEYS;
}
async function nameOf(k, rel) {
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", k.mac, new TextEncoder().encode("sfs:" + rel)));
  return [...h].map(b => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
}

self.addEventListener("fetch", e => {
  const req = e.request, u = new URL(req.url);
  if (req.method !== "GET" || u.origin !== location.origin || !u.pathname.startsWith(SCOPE)) return;
  let rel = decodeURIComponent(u.pathname.slice(SCOPE.length));
  if (PUBLIC.has(rel) || rel.startsWith("e/") || rel.startsWith("ico/")) return;   // ico/<lang>/: each page's own icons
  if (rel.endsWith("/")) rel += "index.html"; // de/ → de/index.html
  e.respondWith(serve(rel, req, u));
});

async function serve(rel, req, u) {
  const k = await getKeys();
  const toLogin = bad => Response.redirect(SCOPE + "index.html?next=" + encodeURIComponent(rel + u.search) + (bad ? "&bad=1" : "") + u.hash, 302);
  if (!k) return req.mode === "navigate" ? toLogin() : new Response("locked", { status: 403 });
  // a language folder without the slash (…/de) → …/de/, so the page's relative files resolve inside it
  if (req.mode === "navigate" && !/\.[a-z0-9]+$/i.test(rel)) return Response.redirect(SCOPE + rel + "/" + u.search + u.hash, 302);
  // pages ask GitHub each time whether there is a newer version (a quick check), so a change shows at once, not after
  // the 10 minutes GitHub Pages lets browsers keep a file; data files may come from the browser's copy
  const r = await fetch(SCOPE + "e/" + await nameOf(k, rel) + ".bin", { cache: u.search || req.mode === "navigate" || /\.html$/.test(rel) ? "no-cache" : "default" });
  if (!r.ok) return new Response("not found", { status: 404 });
  let body;
  try { const b = new Uint8Array(await r.arrayBuffer()); body = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b.slice(0, 12) }, k.enc, b.slice(12)); }
  catch { return req.mode === "navigate" ? toLogin(true) : new Response("wrong key", { status: 403 }); }
  const ext = rel.split(".").pop().toLowerCase();
  return new Response(body, { headers: { "Content-Type": TYPES[ext] || "application/octet-stream", "Cache-Control": "no-store" } });
}
