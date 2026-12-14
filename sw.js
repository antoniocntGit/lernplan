/* Lernplan – Service Worker für den Offline-Modus.
   Bei jeder neuen Version der Seite CACHE hochzählen (z. B. lernplan-v2). */
const CACHE = "lernplan-v1";
const CORE = ["./", "./index.html", "./manifest.webmanifest", "./apple-touch-icon.png", "./icon-192.png", "./icon-512.png"];

self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(CORE)).then(() => self.skipWaiting()));
});
self.addEventListener("activate", e => {
  e.waitUntil(caches.keys()
    .then(ks => Promise.all(ks.filter(k => k.startsWith("lernplan-") && k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener("fetch", e => {
  const r = e.request;
  if (r.method !== "GET") return;
  const u = new URL(r.url);
  /* Seite selbst: zuerst aus dem Netz (damit Updates ankommen), offline aus dem Speicher */
  if (r.mode === "navigate") {
    e.respondWith(fetch(r).then(res => {
      if (res.ok) { const c = res.clone(); caches.open(CACHE).then(ca => ca.put("./index.html", c)); }
      return res;
    }).catch(() => caches.match("./index.html").then(m => m || caches.match("./"))));
    return;
  }
  /* Videos (Range-Anfragen) und API-Abfragen nicht zwischenspeichern */
  if (r.destination === "video" || r.destination === "audio" || r.headers.has("range") || u.pathname.startsWith("/api/")) return;
  const ok = u.origin === location.origin
    || /^(fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net)$/.test(u.hostname)
    || (u.hostname === "wger.de" && u.pathname.startsWith("/media/"));
  if (!ok) return;
  /* Dateien: sofort aus dem Speicher, im Hintergrund auffrischen */
  e.respondWith(caches.match(r).then(m => {
    const net = fetch(r).then(res => {
      if (res && (res.ok || res.type === "opaque")) { const c = res.clone(); caches.open(CACHE).then(ca => ca.put(r, c)); }
      return res;
    }).catch(() => m);
    return m || net;
  }));
});
